//! Records every input event and every resulting action of each Sumeragi core in a set of
//! deterministic simulator scenarios, projected to the line format that the Makoto reducer
//! replay reads (`libraries/iroha_sumeragi/conformance/reducer/FORMAT.md`).
//!
//! The recorder wraps the simulator's own fake driver ([`FakeHost`]) and changes nothing about
//! it: it observes `start`, `crash` and every `handle` call of every replica, with the
//! `next_wakeup` after each. Hashes are written as `h<hex>` tokens; the comparison script maps
//! them to order-preserving integers per scenario. Keys are written as canonical committee
//! indices.

use std::{cell::RefCell, fmt::Write as _};

use iroha_sumeragi::{
    api::{
        Action, ApplicationControlContext, Event, ExecOutcome, HaltReason, Init, LocalFault,
        SigningKind,
    },
    availability::AvailableBody,
    crypto::{Crypto, SigningError, Verifier},
    message::{
        ApplicationControl, BlockHeader, Echo, Evidence, MAX_BITMAP_BYTES, PayloadManifest,
        Proposal, Qc, Status, SyncEntry, TimeoutCert, TrafficClass, VoteKind, WireMessage,
    },
    safety::{RecordState, SafetyRecord},
    sim::{
        Scenario, World,
        byz::{NetRule, Strategy},
        crypto::SimCrypto,
        driver::Clock,
        host::{FakeHost, Host, Start},
        scenario::{Churn, CrashPoint, Fault, IoKill, Profile, Workload},
    },
    types::{
        AppliedConfig, Committee, ConfigSlot, ControlWitness, EpochId, Hash32,
        MAX_CONTROL_WITNESS_BYTES, MAX_PUBLIC_KEY_LEN, Millis, PublicKey,
    },
};

thread_local! {
    /// Time spent inside `Core::new` and `Core::handle` (nanoseconds) and the number of calls.
    static CORE_TIME: RefCell<(u128, u64)> = const { RefCell::new((0, 0)) };
    static LOG: RefCell<Vec<(usize, String)>> = const { RefCell::new(Vec::new()) };
    static COMMITTEE: RefCell<Option<Committee>> = const { RefCell::new(None) };
    /// The recorded replicas' instance and epoch: signature verdicts are computed under them.
    static AUTHORITY: RefCell<Option<(Hash32, EpochId)>> = const { RefCell::new(None) };
    /// Driver behaviour of the current scenario outside the simulator's own host.
    static DRIVER: RefCell<Driver> = const { RefCell::new(Driver { control: false, corrupt_tc_to: None }) };
    /// Bench mode: every recorded replica lifetime's start inputs and events, for replaying the
    /// same inputs through fresh cores outside the simulator.
    static CAPTURE: RefCell<Option<Capture>> = const { RefCell::new(None) };
}

/// One replica lifetime as the core saw it: its start inputs and every handled event.
struct Lifetime {
    replica: usize,
    local: iroha_sumeragi::api::LocalParams,
    init: Init,
    signers: Vec<std::sync::Arc<dyn iroha_sumeragi::crypto::Signer>>,
    budget: iroha_allocation::AllocationBudget,
    now: Millis,
    events: Vec<(Millis, Event)>,
}

#[derive(Default)]
struct Capture {
    lifetimes: Vec<Lifetime>,
    current: std::collections::HashMap<usize, usize>,
}

/// Signature operations as no-ops; the chain hash stays the simulator's (block, payload and
/// manifest identities in the recorded inputs depend on it).
struct NoopCrypto(SimCrypto);

impl Crypto for NoopCrypto {
    fn hash_chunks(&self, chunks: &[&[u8]]) -> Hash32 {
        self.0.hash_chunks(chunks)
    }
    fn verify(&self, _pk: &PublicKey, _msg: &[u8], _sig: &iroha_sumeragi::types::Signature) -> bool {
        true
    }
    fn aggregate(
        &self,
        _sigs: &[iroha_sumeragi::types::Signature],
    ) -> Result<iroha_sumeragi::types::AggregateSignature, iroha_sumeragi::crypto::AggregationError> {
        Ok(iroha_sumeragi::types::AggregateSignature([0; iroha_sumeragi::types::SIGNATURE_LEN]))
    }
    fn verify_aggregate(
        &self,
        _pks: &[&PublicKey],
        _msg: &[u8],
        _agg: &iroha_sumeragi::types::AggregateSignature,
    ) -> bool {
        true
    }
    fn verify_aggregate_multi(
        &self,
        _groups: &[(Vec<&PublicKey>, Vec<u8>)],
        _agg: &iroha_sumeragi::types::AggregateSignature,
    ) -> bool {
        true
    }
}

/// A signer that returns a zero signature (the reducer signs nothing either).
struct NoopSigner(PublicKey);

impl iroha_sumeragi::crypto::Signer for NoopSigner {
    fn public_key(&self) -> &PublicKey {
        &self.0
    }
    fn sign(&self, _preimage: &[u8]) -> Result<iroha_sumeragi::types::Signature, SigningError> {
        Ok(iroha_sumeragi::types::Signature([0; iroha_sumeragi::types::SIGNATURE_LEN]))
    }
}

/// This thread's CPU time in nanoseconds.
fn thread_cpu_ns() -> u128 {
    #[repr(C)]
    struct Timespec {
        sec: i64,
        nsec: i64,
    }
    unsafe extern "C" {
        fn clock_gettime(clock: u32, tp: *mut Timespec) -> i32;
    }
    const CLOCK_THREAD_CPUTIME_ID: u32 = 16;
    let mut t = Timespec { sec: 0, nsec: 0 };
    // SAFETY: `t` is a valid, writable timespec for the duration of the call.
    let rc = unsafe { clock_gettime(CLOCK_THREAD_CPUTIME_ID, &mut t) };
    assert_eq!(rc, 0, "clock_gettime");
    (t.sec as u128) * 1_000_000_000 + t.nsec as u128
}

/// Replay every captured lifetime through fresh cores with no-op signature crypto `passes`
/// times; returns (thread CPU ns, elapsed ns, actions per pass). Input clones are made before
/// each pass's clocks start.
fn replay_passes(lifetimes: &[Lifetime], passes: usize) -> (u128, u128, usize) {
    let mut cpu = 0u128;
    let mut elapsed = 0u128;
    let mut actions = 0usize;
    for _ in 0..passes {
        let mut work = Vec::with_capacity(lifetimes.len());
        for l in lifetimes {
            let signers: Vec<std::sync::Arc<dyn iroha_sumeragi::crypto::Signer>> = l
                .signers
                .iter()
                .map(|s| {
                    std::sync::Arc::new(NoopSigner(s.public_key().clone()))
                        as std::sync::Arc<dyn iroha_sumeragi::crypto::Signer>
                })
                .collect();
            work.push((l.init.clone(), signers, l.budget.clone(), l.events.clone()));
        }
        actions = 0;
        let c0 = thread_cpu_ns();
        let t0 = std::time::Instant::now();
        for (l, (init, signers, budget, events)) in lifetimes.iter().zip(work) {
            let crypto: Box<dyn Crypto> = Box::new(NoopCrypto(SimCrypto::new()));
            let (mut core, start) =
                iroha_sumeragi::Core::new(l.local, init, signers, crypto, budget, l.now).expect("replayed start");
            actions += start.len();
            for (now, event) in events {
                actions += core.handle(now, event).len();
            }
        }
        elapsed += t0.elapsed().as_nanos();
        cpu += thread_cpu_ns() - c0;
    }
    (cpu, elapsed, actions)
}

/// Scenario-selected driver behaviour of the recorder's host wrapper (the simulator's fake
/// driver ignores application control, and its network adversary has no signature tampering).
#[derive(Clone, Copy)]
struct Driver {
    /// Answer every `DriveApplicationControl` with an `ApplicationControlBuilt`: genuine bytes,
    /// except a stale source (parent result zeroed) at heights 1 mod 4 and empty bytes at heights
    /// 2 mod 4, both of which the core must drop.
    control: bool,
    /// Flip one aggregate-signature byte of every TC without a `PrepareQC` (bare or in a
    /// `Status`) that reaches this machine, and drop every timeout vote to it, so it can leave a
    /// view only through a TC: only the signature verdict can reject the flipped ones.
    corrupt_tc_to: Option<usize>,
}

fn driver() -> Driver {
    DRIVER.with(|d| *d.borrow())
}

/// The application-control completion the recorder's driver delivers for one drive.
fn control_completion(machine: usize, context: &ApplicationControlContext) -> Event {
    let mut context = *context;
    let bytes = match context.height % 4 {
        1 => {
            context.parent_result = Hash32([0; 32]);
            format!("control {machine} {}", context.height).into_bytes()
        }
        2 => Vec::new(),
        _ => format!("control {machine} {}", context.height).into_bytes(),
    };
    Event::ApplicationControlBuilt {
        message: ApplicationControl {
            context,
            bytes: ControlWitness::try_from_slice(&bytes).expect("short control bytes"),
        },
    }
}

fn corrupt_tc(tc: &mut TimeoutCert) {
    if tc.high_pqc.is_none() {
        tc.agg_sig.0[0] ^= 1;
    }
}

fn push(replica: usize, line: String) {
    LOG.with(|log| log.borrow_mut().push((replica, line)));
}

fn crypto() -> SimCrypto {
    SimCrypto::new()
}

/// Index of `key` in the static committee, or 999 for a key outside it.
fn index(key: &PublicKey) -> u64 {
    COMMITTEE.with(|c| {
        c.borrow()
            .as_ref()
            .and_then(|committee| committee.index_of(key))
            .map_or(999, u64::from)
    })
}

/// The sync buffer charge of an entry, as Rust's private `entry_bytes` computes it: the exact
/// canonical encoded length, the native allowances of its inline fields and skipped-leader
/// key records, and the prepaid responder and alternate-donor slot.
fn entry_charge(entry: &SyncEntry) -> u64 {
    let skipped = entry.manifest.header.skipped_leaders.len();
    let held = norito::codec::Encode::encoded_len(entry)
        + 1024
        + MAX_CONTROL_WITNESS_BYTES
        + skipped * 64;
    (held + 512 + MAX_BITMAP_BYTES + 2 * MAX_PUBLIC_KEY_LEN) as u64
}

/// Signature verdicts of event inputs (FORMAT v2), computed with the simulator's crypto and the
/// same `Verifier` calls the core makes, under the recorded instance, epoch and committee.
fn with_verifier<T>(f: impl FnOnce(&Verifier<'_>) -> T) -> T {
    let c = crypto();
    let (instance, epoch) = AUTHORITY.with(|a| a.borrow().clone().expect("authority"));
    let committee = COMMITTEE.with(|c| c.borrow().clone().expect("committee"));
    let verifier = Verifier::new(&c, &instance, &epoch, &committee);
    f(&verifier)
}

fn qc_ok(qc: &Qc) -> bool {
    with_verifier(|v| v.verify_qc(qc).is_ok())
}

fn tc_ok(tc: &TimeoutCert) -> bool {
    with_verifier(|v| v.verify_tc_with_verified_high_qc(tc).is_ok())
}

/// The echo's epoch is the recorded one and its signature over `echo_preimage(nonce, height)`
/// verifies under the named key (the checks of `on_echo` after its cheap filters).
fn echo_ok(echo: &Echo, height: u64) -> bool {
    let (instance, epoch) = AUTHORITY.with(|a| a.borrow().clone().expect("authority"));
    let msg = iroha_sumeragi::preimage::echo_preimage(&instance, &echo.epoch, echo.nonce, height);
    echo.epoch == epoch && crypto().verify(&echo.key, &msg, &echo.sig)
}

/// The committee seat whose key signed the proposal (999 if none).
fn proposal_signer(p: &Proposal) -> u64 {
    let n = COMMITTEE.with(|c| c.borrow().as_ref().map_or(0, Committee::n));
    with_verifier(|v| {
        (0..n)
            .find(|i| {
                v.verify_proposal_signature(u32::try_from(*i).unwrap(), p)
                    .is_ok()
            })
            .map_or(999, |i| i as u64)
    })
}

/// One output line. Attachment digests of proposals are written only in event lines: in an
/// action they are derived (a hash of the justify TC and parent QC, both written in full).
struct W(String, bool);

impl W {
    fn new(tag: &str) -> Self {
        Self(tag.to_owned(), tag == "E")
    }
    fn n(&mut self, value: u64) -> &mut Self {
        write!(self.0, " {value}").unwrap();
        self
    }
    /// A verdict word, written only in event lines.
    fn flag(&mut self, verdict: impl FnOnce() -> bool) -> &mut Self {
        if self.1 {
            let value = verdict();
            self.b(value);
        }
        self
    }
    fn b(&mut self, value: bool) -> &mut Self {
        self.n(u64::from(value))
    }
    fn h(&mut self, hash: &Hash32) -> &mut Self {
        self.0.push_str(" h");
        for byte in hash.0 {
            write!(self.0, "{byte:02x}").unwrap();
        }
        self
    }
    /// Opaque byte strings (control witnesses) are identified by their hash.
    fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        let digest = crypto().hash(bytes);
        self.h(&digest)
    }
    fn key(&mut self, key: &PublicKey) -> &mut Self {
        self.n(index(key))
    }
    fn keys(&mut self, keys: &[PublicKey]) -> &mut Self {
        self.n(keys.len() as u64);
        for key in keys {
            self.key(key);
        }
        self
    }
    fn qc(&mut self, qc: Option<&Qc>) -> &mut Self {
        match qc {
            None => self.n(0),
            Some(qc) => {
                let mut bits: u64 = 0;
                for signer in qc.signers.ones() {
                    bits |= 1u64 << signer;
                }
                self.n(1)
                    .b(qc.kind == VoteKind::Commit)
                    .n(qc.height)
                    .n(qc.view)
                    .h(&qc.block_hash)
                    .h(&qc.result)
                    .n(bits);
                if self.1 {
                    self.b(qc_ok(qc));
                }
                self
            }
        }
    }
    fn tc(&mut self, tc: Option<&TimeoutCert>) -> &mut Self {
        match tc {
            None => self.n(0),
            Some(tc) => {
                self.n(1).n(tc.height).n(tc.view).n(tc.entries.len() as u64);
                for entry in &tc.entries {
                    self.n(u64::from(entry.signer))
                        .b(entry.hq.is_some())
                        .n(entry.hq.unwrap_or(0));
                }
                self.qc(tc.high_pqc.as_ref());
                if self.1 {
                    self.b(tc_ok(tc));
                }
                self
            }
        }
    }
    /// Header fields without the hash (the hash of a header the core builds is not its input).
    fn header_fields(&mut self, header: &BlockHeader) -> &mut Self {
        self.n(header.height)
            .n(header.origin_view)
            .n(u64::from(header.proposer))
            .h(&header.parent_hash)
            .h(&header.parent_result)
            .h(&header.payload_hash)
            .n(u64::from(header.payload_len))
            .raw(header.control_witness.as_slice())
            .h(&header.availability_digest)
            .keys(&header.skipped_leaders)
            .n(header.epoch.epoch)
    }
    fn header(&mut self, header: &BlockHeader) -> &mut Self {
        let c = crypto();
        self.h(&header.hash(&c)).header_fields(header)
    }
    fn body(&mut self, body: &AvailableBody) -> &mut Self {
        self.header(body.header())
    }
    fn proposal(&mut self, p: &Proposal) -> &mut Self {
        let c = crypto();
        self.n(p.height).n(p.view).h(&p.block_hash(&c));
        if self.1 {
            self.h(&p.att_digest(&c));
        }
        self.tc(p.justify.as_ref())
            .qc(p.parent_qc.as_ref())
            .header(&p.header);
        if self.1 {
            self.n(proposal_signer(p));
        }
        self
    }
    fn status(&mut self, s: &Status) -> &mut Self {
        self.n(s.height)
            .n(s.view)
            .qc(s.committed_qc.as_ref())
            .qc(s.high_pqc.as_ref())
            .tc(s.high_tc.as_ref());
        match &s.proposal_hash {
            Some(bh) => self.n(1).h(bh),
            None => self.n(0),
        };
        self.b(s.want_proposal);
        match s.probe {
            Some(nonce) => self.n(1).n(nonce),
            None => self.n(0),
        };
        match &s.echo {
            Some(echo) => self
                .n(1)
                .n(echo.nonce)
                .key(&echo.key)
                .flag(|| echo_ok(echo, s.height)),
            None => self.n(0),
        }
    }
    fn manifest(&mut self, m: &PayloadManifest) -> &mut Self {
        self.h(&m.hash(&crypto()))
            .b(m.availability.has_valid_structure())
            .header(&m.header)
    }
    fn msg(&mut self, msg: &WireMessage) -> &mut Self {
        match msg {
            WireMessage::Proposal(p) => self.n(0).proposal(&p.proposal),
            WireMessage::Vote(v) => self
                .n(1)
                .b(v.kind == VoteKind::Commit)
                .n(v.height)
                .n(v.view)
                .h(&v.block_hash)
                .h(&v.result)
                .n(u64::from(v.signer))
                .flag(|| with_verifier(|verifier| verifier.verify_vote(v).is_ok())),
            WireMessage::Qc(qc) => self.n(2).qc(Some(qc)),
            WireMessage::Timeout(t) => self
                .n(3)
                .n(t.height)
                .n(t.view)
                .qc(t.high_pqc.as_ref())
                .n(u64::from(t.signer))
                .flag(|| with_verifier(|verifier| verifier.verify_timeout_signature(t).is_ok())),
            WireMessage::Tc(tc) => self.n(4).tc(Some(tc)),
            WireMessage::Status(s) => self.n(5).status(s),
            WireMessage::SyncRequest(r) => self
                .n(6)
                .n(r.from_height)
                .n(u64::from(r.max_count))
                .n(u64::from(r.max_bytes)),
            WireMessage::SyncResponse(r) => {
                self.n(7).n(r.blocks.len() as u64);
                for entry in &r.blocks {
                    self.manifest(&entry.manifest)
                        .qc(Some(&entry.commit_qc))
                        .n(entry_charge(entry));
                }
                self
            }
            WireMessage::PayloadRequest(r) => self.n(8).n(r.height).h(&r.block_hash),
            WireMessage::PayloadManifest(m) => self.n(9).manifest(m),
            WireMessage::ApplicationControl(a) => self
                .n(10)
                .n(a.context.height)
                .h(&a.context.parent_hash)
                .h(&a.context.parent_result)
                .n(a.bytes.len() as u64)
                .raw(a.bytes.as_slice()),
            WireMessage::PayloadChunk(chunk) => self
                .n(11)
                .n(chunk.height)
                .h(&chunk.block_hash)
                .n(u64::from(chunk.index)),
        }
    }
    fn record(&mut self, r: &SafetyRecord) -> &mut Self {
        self.n(r.height).qc(r.parent_commit_qc.as_ref());
        match &r.proposal {
            Some(p) => self.n(1).n(p.view).h(&p.block_hash).tc(p.justify.as_ref()),
            None => self.n(0),
        };
        self.b(r.proposal_signature.is_some());
        match &r.prepare {
            Some(v) => self.n(1).n(v.view).h(&v.block_hash).h(&v.result),
            None => self.n(0),
        };
        self.b(r.prepare_signature.is_some());
        match &r.timeout {
            Some(t) => self.n(1).n(t.view).qc(t.high_pqc.as_ref()),
            None => self.n(0),
        };
        self.qc(r.lock.as_ref()).tc(r.high_tc.as_ref())
    }
    fn done(self) -> String {
        self.0
    }
}

fn event_line(now: Millis, event: &Event) -> String {
    let mut w = W::new("E");
    w.n(now);
    match event {
        Event::Tick => {
            w.n(0);
        }
        Event::Message { from, msg } => {
            w.n(1).key(from).msg(msg);
        }
        Event::PayloadBuilt { req, payload } => {
            w.n(2).n(*req);
            match payload {
                Some(built) => {
                    let bytes = built.payload.as_slice();
                    let hash = iroha_sumeragi::preimage::payload_hash(&crypto(), bytes);
                    w.n(1).h(&hash).n(bytes.len() as u64);
                }
                None => {
                    w.n(0);
                }
            }
        }
        Event::PayloadReady { req } => {
            w.n(3).n(*req);
        }
        Event::ControlWitnessBuilt {
            req,
            context,
            witness,
        } => {
            w.n(4)
                .n(*req)
                .n(context.height)
                .n(context.view)
                .h(&context.parent_hash)
                .h(&context.parent_result)
                .raw(witness.as_slice());
        }
        Event::ApplicationControlBuilt { message } => {
            w.n(5)
                .n(message.context.height)
                .h(&message.context.parent_hash)
                .h(&message.context.parent_result)
                .n(message.bytes.len() as u64)
                .raw(message.bytes.as_slice());
        }
        Event::Executed {
            block_hash,
            req,
            outcome,
        } => {
            w.n(6).h(block_hash).n(*req);
            match outcome {
                ExecOutcome::Valid { result, admission } => {
                    w.n(0).h(result).b(admission.result() == *result);
                }
                ExecOutcome::Invalid => {
                    w.n(1);
                }
                ExecOutcome::Failed(_) => {
                    w.n(2);
                }
                ExecOutcome::Cancelled => {
                    w.n(3);
                }
            }
        }
        Event::BodyAvailable { block } => {
            w.n(7).body(block);
        }
        Event::PayloadAuthored { req, body } => {
            w.n(8).n(*req).body(body);
        }
        Event::ProposalAdmissionRecovered { req, admission } => {
            w.n(9).n(*req).b(admission.is_some());
        }
        Event::SigningFailed {
            kind, height, view, ..
        } => {
            w.n(10).n(*kind as u64).n(*height).n(*view);
        }
        Event::ManifestRejected { manifest } => {
            w.n(11).manifest(manifest);
        }
        Event::BlockApplied {
            height,
            block_hash,
            header,
            config,
        } => {
            w.n(12).n(*height).h(block_hash).header(header);
            match config {
                AppliedConfig::Continuation {
                    after_next: ConfigSlot::Ready(_),
                } => {
                    w.n(0);
                }
                AppliedConfig::Continuation { .. } => {
                    w.n(1);
                }
                AppliedConfig::Boundary { .. } => {
                    w.n(2);
                }
            }
        }
        Event::PublicationRecoveryRequired { height } => {
            w.n(13).n(*height);
        }
        Event::ApplyDiverged { height, .. } => {
            w.n(14).n(*height);
        }
    }
    w.done()
}

fn halt_code(reason: &HaltReason) -> (u64, u64) {
    match reason {
        HaltReason::SafetyRecordCorrupt => (0, 0),
        HaltReason::SafetyRecordInconsistent => (1, 0),
        HaltReason::SafetyViolation { height } => (2, *height),
        HaltReason::ApplyDiverged { height } => (3, *height),
        HaltReason::PublicationRecoveryRequired { height } => (4, *height),
        HaltReason::DriverAnomaly => (5, 0),
    }
}

fn action_line(action: &Action) -> String {
    let mut w = W::new("A");
    match action {
        Action::PersistSafety(r) => {
            w.n(0).record(r);
        }
        Action::StoreBody { block } => {
            w.n(1).h(&block.hash(&crypto()));
        }
        Action::Send { to, msg } => {
            w.n(2).key(to).msg(msg);
        }
        Action::Broadcast { to, msg } => {
            w.n(3).keys(to).msg(msg);
        }
        Action::BuildControlWitness { req, context } => {
            w.n(4)
                .n(*req)
                .n(context.height)
                .n(context.view)
                .h(&context.parent_hash)
                .h(&context.parent_result);
        }
        Action::DriveApplicationControl { context } => {
            w.n(5)
                .n(context.height)
                .h(&context.parent_hash)
                .h(&context.parent_result);
        }
        Action::ReceiveApplicationControl { from, message } => {
            w.n(6)
                .key(from)
                .n(message.context.height)
                .h(&message.context.parent_hash)
                .h(&message.context.parent_result)
                .n(message.bytes.len() as u64)
                .raw(message.bytes.as_slice());
        }
        Action::BuildPayload {
            req,
            height,
            view,
            max_bytes,
            exec_budget_ms,
        } => {
            w.n(7)
                .n(*req)
                .n(*height)
                .n(*view)
                .n(u64::from(*max_bytes))
                .n(u64::from(*exec_budget_ms));
        }
        Action::AuthorPayload {
            req,
            header,
            payload,
            ..
        } => {
            let hash = iroha_sumeragi::preimage::payload_hash(&crypto(), payload.as_slice());
            w.n(8).n(*req).header_fields(header).h(&hash);
        }
        Action::RecoverProposalAdmission { req, body } => {
            w.n(9).n(*req).h(&body.hash(&crypto()));
        }
        Action::AcquirePayload { source, manifest } => {
            w.n(10)
                .n(source.height())
                .h(&source.block_hash())
                .h(&manifest.hash(&crypto()));
        }
        Action::ReceivePayloadChunk { from, chunk } => {
            w.n(11)
                .key(from)
                .n(chunk.height)
                .h(&chunk.block_hash)
                .n(u64::from(chunk.index));
        }
        Action::DisseminatePayload { peers, body } => {
            w.n(12).keys(peers).h(&body.hash(&crypto()));
        }
        Action::Execute {
            block,
            req,
            certified,
        } => {
            w.n(13).h(&block.hash(&crypto())).n(*req).b(*certified);
        }
        Action::DiscardExecution { height, keep } => {
            w.n(14).n(*height).n(keep.len() as u64);
            for bh in keep {
                w.h(bh);
            }
        }
        Action::CommitBlock { block, commit_qc } => {
            w.n(15).h(&block.hash(&crypto())).qc(Some(commit_qc));
        }
        Action::FetchPayload { source, peers } => {
            w.n(16)
                .n(source.height())
                .h(&source.block_hash())
                .keys(peers);
        }
        Action::ServePayload {
            to,
            height,
            block_hash,
        } => {
            w.n(17).key(to).n(*height).h(block_hash);
        }
        Action::ServeBlocks {
            to,
            from_height,
            max_count,
            max_bytes,
        } => {
            w.n(18)
                .key(to)
                .n(*from_height)
                .n(u64::from(*max_count))
                .n(u64::from(*max_bytes));
        }
        Action::PayloadRejected {
            height,
            view,
            block_hash,
        } => {
            w.n(19).n(*height).n(*view).h(block_hash);
        }
        Action::ReportEvidence(evidence) => {
            let kind = match evidence.as_ref() {
                Evidence::ProposalEquivocation(..) => 0,
                Evidence::VoteEquivocation(..) => 1,
                Evidence::TimeoutEquivocation(..) => 2,
                Evidence::InvalidProposal { .. } => 3,
                Evidence::ConflictingCertificates(..) => 4,
            };
            w.n(20).n(kind);
        }
        Action::LocalFault(fault) => {
            w.n(21);
            match fault {
                LocalFault::SigningFailed {
                    kind, height, view, ..
                } => {
                    w.n(0).n(*kind as u64).n(*height).n(*view);
                }
                LocalFault::AggregationFailed {
                    kind, height, view, ..
                } => {
                    w.n(1).n(*kind as u64).n(*height).n(*view);
                }
                LocalFault::ExecutionMismatch { height, view } => {
                    w.n(2).n(*height).n(*view);
                }
                LocalFault::ExecutorFailed { height } => {
                    w.n(3).n(*height);
                }
                LocalFault::RecordMissing => {
                    w.n(4);
                }
                LocalFault::StoreBehindRecord { record_height } => {
                    w.n(5).n(*record_height);
                }
                LocalFault::KeyConflict { height } => {
                    w.n(6).n(*height);
                }
                LocalFault::ConfigTooTight { t_req } => {
                    w.n(7).n(*t_req);
                }
            }
        }
        Action::Halt(reason) => {
            let (code, height) = halt_code(reason);
            w.n(22).n(code).n(height);
        }
    }
    w.done()
}

fn init_line(start: &Start) -> String {
    let init: &Init = &start.init;
    let c = crypto();
    let t = init.tip.height;
    let first = init
        .configs
        .iter()
        .find(|(h, _)| *h == t + 1)
        .and_then(|(_, slot)| slot.ready())
        .expect("t + 1 configuration")
        .clone();
    COMMITTEE.with(|cell| *cell.borrow_mut() = Some(first.committee.clone()));
    AUTHORITY.with(|cell| *cell.borrow_mut() = Some((init.instance, first.epoch.id)));
    assert_eq!(init.records.len(), 1, "one key per replica in these scenarios");
    let (key, state, retired) = &init.records[0];
    let me = first.committee.index_of(key);
    let local = &start.local;
    let params = &first.params;
    let mut w = W::new("S");
    w.n(start.now)
        .n(first.committee.n() as u64)
        .b(me.is_some())
        .n(me.map_or(0, u64::from))
        .b(*retired)
        .n(init.genesis_height)
        .n(init.demotion_window)
        .n(init.nonce)
        .n(first.epoch.id.epoch)
        .n(first.epoch.first_height)
        .n(first.epoch.last_height);
    w.n(local.t_base)
        .n(local.t_max)
        .n(u64::from(local.start_cap))
        .n(u64::from(local.decay_after))
        .n(local.rebroadcast_interval)
        .n(local.status_keepalive)
        .n(local.build_timeout)
        .n(local.fetch_retry)
        .n(u64::from(local.sync_batch))
        .n(local.sync_retry)
        .n(u64::from(local.sync_max_bytes))
        .n(u64::from(local.max_observers));
    w.n(params.block_time)
        .n(params.payload_retry_interval)
        .n(params.e_max)
        .n(params.a_max)
        .n(u64::from(params.max_block_bytes));
    w.n(init.tip.height)
        .h(&init.tip.block_hash)
        .h(&init.tip.result);
    match &init.tip.header {
        Some(header) => {
            w.n(1).header(header);
        }
        None => {
            w.n(0);
        }
    }
    w.qc(init.tip.commit_qc.as_ref());
    w.n(init.configs.len() as u64);
    for (height, slot) in &init.configs {
        let ready = match slot {
            ConfigSlot::Ready(config) => {
                assert!(
                    config.same_authority(&first) && config.params == first.params,
                    "static committee, epoch and parameters in these scenarios"
                );
                1
            }
            ConfigSlot::PendingBoundary { .. } => 0,
        };
        w.n(*height).n(ready);
    }
    let perm = iroha_sumeragi::topology::committee_permutation(
        &c,
        &init.instance,
        &first.epoch,
        &first.committee,
    );
    for index in &perm {
        w.n(u64::from(*index));
    }
    w.n(init.recent_headers.len() as u64);
    for header in &init.recent_headers {
        w.n(header.height).keys(&header.skipped_leaders);
    }
    match state {
        RecordState::Absent => {
            w.n(0);
        }
        RecordState::Present(bytes) => match SafetyRecord::decode(&c, bytes) {
            Ok(record) => {
                w.n(1).record(&record);
            }
            Err(_) => {
                w.n(2);
            }
        },
    }
    w.done()
}

fn charge(t0: std::time::Instant) {
    let dt = t0.elapsed().as_nanos();
    CORE_TIME.with(|t| {
        let mut t = t.borrow_mut();
        t.0 += dt;
        t.1 += 1;
    });
}

struct Recorder {
    r: usize,
    inner: FakeHost,
}

impl Recorder {
    /// The recorder's application producer: one completion per drive, queued behind the
    /// actions that asked for it.
    fn produce(&mut self, actions: &[Action]) {
        if !driver().control {
            return;
        }
        for action in actions {
            if let Action::DriveApplicationControl { context } = action {
                self.inner.deliver(control_completion(self.r, context));
            }
        }
    }
}

impl Host for Recorder {
    fn start(&mut self, start: Start) -> Result<Vec<Action>, Box<dyn std::error::Error>> {
        let line = init_line(&start);
        CAPTURE.with(|c| {
            if let Some(c) = c.borrow_mut().as_mut() {
                c.current.insert(self.r, c.lifetimes.len());
                c.lifetimes.push(Lifetime {
                    replica: self.r,
                    local: start.local,
                    init: start.init.clone(),
                    signers: start.signers.clone(),
                    budget: start.budget.clone(),
                    now: start.now,
                    events: Vec::new(),
                });
            }
        });
        let t0 = std::time::Instant::now();
        let actions = self.inner.start(start)?;
        charge(t0);
        push(self.r, line);
        for action in &actions {
            push(self.r, action_line(action));
        }
        push(self.r, format!("W {}", self.inner.next_wakeup()));
        self.produce(&actions);
        Ok(actions)
    }
    fn crash(&mut self) {
        if self.inner.running() {
            push(self.r, "C".to_owned());
        }
        self.inner.crash();
    }
    fn running(&self) -> bool {
        self.inner.running()
    }
    fn receive(&mut self, from: PublicKey, mut msg: WireMessage, class: TrafficClass) {
        if driver().corrupt_tc_to == Some(self.r) {
            if matches!(msg, WireMessage::Timeout(_)) {
                return;
            }
            match &mut msg {
                WireMessage::Tc(tc) => corrupt_tc(tc),
                WireMessage::Status(status) => {
                    if let Some(tc) = status.high_tc.as_mut() {
                        corrupt_tc(tc);
                    }
                }
                _ => {}
            }
        }
        self.inner.receive(from, msg, class);
    }
    fn deliver(&mut self, event: Event) {
        self.inner.deliver(event);
    }
    fn has_input(&self) -> bool {
        self.inner.has_input()
    }
    fn next_input(&mut self, now: Millis) -> Option<Event> {
        self.inner.next_input(now)
    }
    fn handle(&mut self, now: Millis, event: Event) -> Vec<Action> {
        if !self.inner.running() {
            return self.inner.handle(now, event);
        }
        let line = event_line(now, &event);
        CAPTURE.with(|c| {
            if let Some(c) = c.borrow_mut().as_mut() {
                if let Some(&i) = c.current.get(&self.r) {
                    c.lifetimes[i].events.push((now, event.clone()));
                }
            }
        });
        let t0 = std::time::Instant::now();
        let actions = self.inner.handle(now, event);
        charge(t0);
        push(self.r, line);
        for action in &actions {
            push(self.r, action_line(action));
        }
        push(self.r, format!("W {}", self.inner.next_wakeup()));
        self.produce(&actions);
        actions
    }
    fn next_wakeup(&self) -> Millis {
        self.inner.next_wakeup()
    }
    fn persisting(&mut self, write: u64) {
        self.inner.persisting(write);
    }
    fn gate(&mut self, effect: Action) -> Option<Action> {
        self.inner.gate(effect)
    }
    fn durable(&mut self, write: u64) -> Vec<Action> {
        self.inner.durable(write)
    }
    fn core(&self) -> Option<&iroha_sumeragi::Core> {
        self.inner.core()
    }
    fn held(&self) -> Vec<Action> {
        self.inner.held()
    }
    fn ingress_drops(&self) -> u64 {
        self.inner.ingress_drops()
    }
}

fn factory(machine: usize, _instance: usize) -> Box<dyn Host> {
    Box::new(Recorder {
        r: machine,
        inner: FakeHost::default(),
    })
}

/// A short scenario without progress or liveness oracles: the trace, not the run's length,
/// is the subject. Safety oracles still run on every event.
fn quiet(name: &str, seed: u64, n: usize, duration: Millis) -> Scenario {
    let mut sc = Scenario::base(name, seed, n);
    sc.duration = duration;
    sc.checks.liveness = false;
    sc.checks.progress = 0;
    sc.host = factory;
    sc
}

fn leader_of(sc: &Scenario, height: u64, view: u64) -> usize {
    let (topology, machine_of) = iroha_sumeragi::sim::world::preview(sc, height);
    machine_of[usize::try_from(topology.leader(view)).unwrap()]
}

/// `churn-4` or `churn-4-<seed>-<ppm>` (exploration of crash points).
fn churn_variant(name: &str) -> (u64, u32) {
    let mut parts = name.split('-').skip(2);
    let seed = parts.next().and_then(|s| s.parse().ok()).unwrap_or(17);
    let ppm = parts.next().and_then(|s| s.parse().ok()).unwrap_or(150_000);
    (seed, ppm)
}

fn scenario(name: &str) -> Scenario {
    match name {
        "normal-4" => quiet(name, 1, 4, 5_000),
        "normal-7" => quiet(name, 2, 7, 5_000),
        "normal-31" => quiet(name, 3, 31, 3_500),
        "silent-leader-4" => {
            let mut sc = quiet(name, 4, 4, 9_000);
            let leader = leader_of(&sc, 1, 0);
            sc.script.push((0, Fault::Crash(leader)));
            sc
        }
        "silent-leader-7" => {
            let mut sc = quiet(name, 5, 7, 9_000);
            let leader = leader_of(&sc, 1, 0);
            sc.script.push((0, Fault::Crash(leader)));
            sc
        }
        "lossy-4" => {
            let mut sc = quiet(name, 6, 4, 8_000);
            sc.net.loss_ppm = 80_000;
            sc.net.reorder_ppm = 100_000;
            sc.net.reorder_extra = 150;
            sc.net.dup_ppm = 20_000;
            sc.net.delay_max = 120;
            sc.heal_at = 6_000;
            sc
        }
        "lossy-7" => {
            let mut sc = quiet(name, 7, 7, 8_000);
            sc.net.loss_ppm = 50_000;
            sc.net.tail_ppm = 30_000;
            sc.net.reorder_ppm = 50_000;
            sc.heal_at = 6_000;
            sc
        }
        "restart-4" => {
            let mut sc = quiet(name, 8, 4, 9_000);
            let victim = leader_of(&sc, 3, 0);
            sc.script.push((2_500, Fault::Crash(victim)));
            sc.script.push((4_000, Fault::Restart(victim)));
            sc
        }
        // Commit votes are lost for 6.5 s: PrepareQCs lock blocks, timeouts carry the locks,
        // TCs justify re-proposals of the locked block, and locks move to higher views.
        "locked-4" => {
            let mut sc = quiet(name, 9, 4, 14_000);
            sc.net_rules = vec![NetRule::DropCommitVotes {
                from: 1_500,
                until: 8_000,
            }];
            // Network rules apply only to packets departing before the heal.
            sc.heal_at = 8_000;
            sc
        }
        "locked-7" => {
            let mut sc = quiet(name, 10, 7, 14_000);
            sc.net_rules = vec![NetRule::DropCommitVotes {
                from: 1_500,
                until: 8_000,
            }];
            // Network rules apply only to packets departing before the heal.
            sc.heal_at = 8_000;
            sc
        }
        // A silent first leader and one honest replica whose clock runs 25% slow: it joins the
        // view change from f + 1 timeouts before its own timer fires.
        "slow-clock-4" | "slow-clock-7" => {
            let n = if name == "slow-clock-4" { 4 } else { 7 };
            let seed = if n == 4 { 11 } else { 12 };
            let mut sc = quiet(name, seed, n, 9_000);
            let leader = leader_of(&sc, 1, 0);
            sc.script.push((0, Fault::Crash(leader)));
            let slow = (leader + 1) % n;
            sc.clocks = vec![Clock::default(); n];
            sc.clocks[slow].drift_ppm = -250_000;
            sc
        }
        // A non-leader crashes in the middle of a round and restarts from its record (R4).
        "restart-resume-4" => {
            let mut sc = quiet(name, 14, 4, 9_000);
            let leader = leader_of(&sc, 3, 0);
            let victim = (leader + 1) % 4;
            sc.script.push((3_180, Fault::Crash(victim)));
            sc.script.push((4_000, Fault::Restart(victim)));
            sc
        }
        // Transactions arrive seldom: empty builds, `PayloadReady` once work arrives.
        "sparse-4" => {
            let mut sc = quiet(name, 15, 4, 9_000);
            sc.workload = Some(Workload {
                every_min: 1_500,
                every_max: 3_000,
                ..Workload::default()
            });
            sc
        }
        // No workload at all: every build answers `EMPTY` and the chain stays at its tip.
        "idle-4" => {
            let mut sc = quiet(name, 16, 4, 6_000);
            sc.workload = None;
            sc
        }
        // Crashes right after proposal, vote and timeout records and after durability: restarts
        // resume recorded proposals (admission recovery) and votes.
        churn if churn.starts_with("churn-4") => {
            let (seed, ppm) = churn_variant(churn);
            let mut sc = quiet(name, seed, 4, 12_000);
            sc.churn = Some(Churn {
                from: 1_000,
                until: 8_000,
                ppm,
                down_min: 100,
                down_max: 900,
                max_down: 1,
                points: vec![
                    CrashPoint::ProposalRecord,
                    CrashPoint::VoteRecord,
                    CrashPoint::TimeoutRecord,
                    CrashPoint::AfterDurable,
                ],
                targets: Vec::new(),
            });
            sc
        }
        // The process dies right after its `nth` write became durable, before anything waiting
        // for it leaves (§13.5 O2); `iokill-4-<machine>-<nth>`.
        kill if kill.starts_with("iokill-4-") => {
            let mut parts = kill.split('-').skip(2);
            let machine: usize = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let nth: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(1);
            let mut sc = quiet(name, 50, 4, 8_000);
            sc.io_kill = Some(IoKill {
                machine,
                nth,
                before_durable: false,
                down: 400,
            });
            sc
        }
        // The signing worker of one replica reports a refusal (only telemetry results).
        "signing-failed-4" => {
            let mut sc = quiet(name, 18, 4, 4_000);
            sc.script.push((
                2_000,
                Fault::Custom(Box::new(|w| {
                    w.replicas[0].host.deliver(Event::SigningFailed {
                        kind: SigningKind::Prepare,
                        height: 3,
                        view: 0,
                        error: SigningError::Refused,
                    });
                    w.refresh(0);
                })),
            ));
            sc
        }
        // One replica's driver reports an irrecoverable publication: it halts and serves.
        "publication-4" => {
            let mut sc = quiet(name, 19, 4, 7_000);
            sc.script.push((
                2_500,
                Fault::Custom(Box::new(|w| {
                    let height = w.replicas[1].height;
                    w.replicas[1]
                        .host
                        .deliver(Event::PublicationRecoveryRequired { height });
                    w.refresh(1);
                })),
            ));
            sc.checks.may_halt = vec![1];
            sc
        }
        // A nondeterministic executor at one replica while Commit votes are lost (F21): local
        // mismatches, then `ApplyDiverged` and a halt; the halted replica keeps serving.
        "divergent-4" => {
            let mut sc = quiet(name, 20, 4, 12_000);
            let m = 2;
            sc.net_rules = vec![NetRule::DropCommitVotes {
                from: 2_000,
                until: 6_000,
            }];
            sc.script.push((
                2_000,
                Fault::Custom(Box::new(move |w| {
                    w.machines[m].profile.divergent = true;
                })),
            ));
            sc.heal_at = 8_000;
            sc.checks.may_halt = vec![m];
            sc.checks.may_fault = vec![m];
            sc
        }
        // R1: a corrupt record halts the restarted replica, which keeps serving.
        "corrupt-record-4" => {
            let mut sc = quiet(name, 21, 4, 7_000);
            sc.script.push((2_000, Fault::Crash(1)));
            sc.script.push((2_100, Fault::CorruptRecord(1, 0)));
            sc.script.push((2_500, Fault::Restart(1)));
            sc.checks.may_halt = vec![1];
            sc
        }
        // R2: a deleted record; the replica restarts unanchored and probes.
        "delete-record-4" => {
            let mut sc = quiet(name, 22, 4, 9_000);
            sc.script.push((2_000, Fault::Crash(1)));
            sc.script.push((2_100, Fault::DeleteRecord(1, 0)));
            sc.script.push((2_500, Fault::Restart(1)));
            sc
        }
        // R5/R6: block-store tail loss under the record.
        "truncate-1-4" | "truncate-3-4" => {
            let k = if name == "truncate-1-4" { 1 } else { 3 };
            let mut sc = quiet(name, 22 + k as u64, 4, 9_000);
            sc.script.push((3_000, Fault::Crash(2)));
            sc.script.push((3_100, Fault::TruncateStore(2, 0, k)));
            sc.script.push((3_500, Fault::Restart(2)));
            sc.checks.may_halt = vec![2];
            sc.checks.may_fault = vec![2];
            sc
        }
        // Every executor rejects transaction payloads for 3 s (F19): Invalid outcomes.
        "reject-4" => {
            let mut sc = quiet(name, 26, 4, 10_000);
            sc.script.push((
                2_000,
                Fault::Custom(Box::new(|w| {
                    for m in &mut w.machines {
                        m.profile.reject_nonempty = true;
                    }
                })),
            ));
            sc.script.push((
                5_000,
                Fault::Custom(Box::new(|w| {
                    for m in &mut w.machines {
                        m.profile.reject_nonempty = false;
                    }
                })),
            ));
            sc.checks.may_fault = (0..4).collect();
            sc
        }
        // 10% of executions fail (F15 variant 2): Failed outcomes and retries.
        "exec-fail-4" => {
            let mut sc = quiet(name, 27, 4, 8_000);
            for m in 0..4 {
                sc.set_profile(
                    m,
                    Profile {
                        exec_fail_ppm: 300_000,
                        ..Profile::default()
                    },
                );
            }
            sc.checks.may_fault = (0..4).collect();
            sc
        }
        // Transaction blocks take longer than a view and discarded work is aborted at once
        // (F15 variant 5): Cancelled outcomes.
        "abort-4" => {
            let mut sc = quiet(name, 28, 4, 16_000);
            let e = sc.local.t_base * 3 / 2 + 200;
            for m in 0..4 {
                sc.set_profile(
                    m,
                    Profile {
                        exec_nonempty: e,
                        abort_discarded: true,
                        ..Profile::default()
                    },
                );
            }
            sc
        }
        // A Byzantine leader sends twin proposals (F5): proposal equivocation evidence.
        "equivocate-4" | "equivocate-7" => {
            let n = if name == "equivocate-4" { 4 } else { 7 };
            let mut sc = quiet(name, 29 + n as u64, n, 8_000);
            sc.byz = vec![(1, vec![Strategy::Equivocate])];
            sc
        }
        // A Byzantine leader's proposals carry signed defects: invalid-proposal evidence.
        "invalid-4" => {
            let mut sc = quiet(name, 37, 4, 8_000);
            sc.byz = vec![(1, vec![Strategy::InvalidProposals])];
            sc
        }
        // Commit votes lost while Prepare votes are reordered and delayed: replicas form their
        // PrepareQCs from different first-q vote subsets, and timeouts carry equal-view locks
        // with other signer sets (the lock must move only to a strictly higher view).
        "locked-lossy-4" | "locked-lossy-7" => {
            let n = if name == "locked-lossy-4" { 4 } else { 7 };
            let mut sc = quiet(name, 40 + n as u64, n, 14_000);
            sc.net.reorder_ppm = 300_000;
            sc.net.reorder_extra = 60;
            sc.net.delay_max = 80;
            sc.net_rules = vec![NetRule::DropCommitVotes {
                from: 1_500,
                until: 8_000,
            }];
            sc.heal_at = 8_000;
            sc
        }
        // The recorder's driver answers every application-control drive (stale sources and empty
        // bytes included): `ApplicationControlBuilt`, peer partials and their receipt.
        "control-4" => {
            let mut sc = quiet(name, 70, 4, 6_000);
            DRIVER.with(|d| d.borrow_mut().control = true);
            sc.net.reorder_ppm = 100_000;
            sc.net.dup_ppm = 50_000;
            sc
        }
        // R2 with one member down for the whole run: only 2f echoes can arrive, so the restarted
        // replica stays unanchored (2f + 1 are needed).
        "delete-record-down-4" => {
            let mut sc = quiet(name, 71, 4, 9_000);
            sc.script.push((1_000, Fault::Crash(3)));
            sc.script.push((2_000, Fault::Crash(1)));
            sc.script.push((2_100, Fault::DeleteRecord(1, 0)));
            sc.script.push((2_500, Fault::Restart(1)));
            sc
        }
        // A Byzantine member answers the probes of a replica restarted without its record (R2)
        // with forged, replayed and low echoes (F24).
        "byz-forge-echoes-4" => {
            let mut sc = quiet(name, 72, 4, 9_000);
            sc.byz = vec![(1, vec![Strategy::ForgeEchoes])];
            sc.script.push((2_000, Fault::Crash(2)));
            sc.script.push((2_100, Fault::DeleteRecord(2, 0)));
            sc.script.push((2_500, Fault::Restart(2)));
            sc
        }
        // As byz-forge-echoes-4 with machine 3 down from 1000 ms: genuine echoes alone never reach
        // 2f + 1, so only a forged one counted would anchor.
        "byz-forge-echoes-down-4" => {
            let mut sc = quiet(name, 75, 4, 9_000);
            sc.byz = vec![(1, vec![Strategy::ForgeEchoes])];
            sc.script.push((1_000, Fault::Crash(3)));
            sc.script.push((2_000, Fault::Crash(2)));
            sc.script.push((2_100, Fault::DeleteRecord(2, 0)));
            sc.script.push((2_500, Fault::Restart(2)));
            sc
        }
        // The proxy tail of height 1 view 0 is down and Commit votes are lost: members broadcast
        // their Prepare votes (stage 2), each forms its own PrepareQC from the first q votes it
        // holds, and timeouts carry equal-view PrepareQCs with other signer sets.
        "split-pqc-7" => {
            let mut sc = quiet(name, 73, 7, 12_000);
            let (topology, machine_of) = iroha_sumeragi::sim::world::preview(&sc, 1);
            let tail = machine_of[usize::try_from(topology.round(0).proxy_tail()).unwrap()];
            sc.script.push((0, Fault::Crash(tail)));
            sc.net.reorder_ppm = 400_000;
            sc.net.reorder_extra = 60;
            sc.net.delay_max = 80;
            sc.net_rules = vec![NetRule::DropCommitVotes {
                from: 0,
                until: 6_000,
            }];
            sc.heal_at = 6_000;
            sc
        }
        // A silent first leader: the view change's TCs carry no PrepareQC; every such TC that
        // reaches machine 0 has a flipped aggregate-signature byte, and no timeout vote reaches it.
        "forged-tc-4" => {
            let mut sc = quiet(name, 74, 4, 9_000);
            let leader = leader_of(&sc, 1, 0);
            sc.script.push((0, Fault::Crash(leader)));
            DRIVER.with(|d| d.borrow_mut().corrupt_tc_to = Some(if leader == 0 { 1 } else { 0 }));
            sc
        }
        // One member applies every block a_max after its block-store write (F34 variant 0): while
        // it awaits the application, the others' votes of the next height reach its pool, where
        // formation is refused; its own vote after the application finds more than q matching
        // votes, and the certificate takes exactly the first q seats.
        "slow-apply-4" | "slow-apply-7" => {
            let n = if name == "slow-apply-4" { 4 } else { 7 };
            let mut sc = quiet(name, 72 + n as u64, n, 9_000);
            let a_max = sc.params.a_max;
            let slow = leader_of(&sc, 2, 0);
            sc.set_profile(
                slow,
                Profile {
                    apply_ms: a_max,
                    ..Profile::default()
                },
            );
            sc
        }
        // Proposal payloads stripped (15%) or corrupted (15%) in flight before heal (F25): body
        // fetches, payload chunks that fail reconstruction, rejected manifests.
        "tamper-payloads-4" => {
            let mut sc = quiet(name, 80, 4, 9_000);
            sc.net_rules = vec![NetRule::TamperPayloads {
                strip_ppm: 150_000,
                corrupt_ppm: 150_000,
            }];
            sc.heal_at = 6_000;
            sc
        }
        // Byzantine members (§13 F-series strategies), one per scenario.
        byz if byz.starts_with("byz-") => {
            let (strategy, n): (Strategy, usize) = match byz {
                "byz-over-aggregate-4" => (Strategy::OverAggregate, 4),
                "byz-over-aggregate-7" => (Strategy::OverAggregate, 7),
                "byz-short-qcs-4" => (Strategy::ShortQcs, 4),
                "byz-short-qcs-7" => (Strategy::ShortQcs, 7),
                "byz-tc-min-hq-4" => (Strategy::TcMinHq, 4),
                "byz-replay-old-pqc-4" => (Strategy::ReplayOldPqc, 4),
                "byz-flood-4" => (Strategy::Flood, 4),
                "byz-forge-commit-qc-4" => (Strategy::ForgeCommitQc, 4),
                "byz-forge-votes-4" => (Strategy::ForgeVotes, 4),
                "byz-cpu-flood-4" => (Strategy::CpuFlood, 4),
                "byz-stale-parent-4" => (Strategy::StaleParent, 4),
                "byz-race-proposals-4" => (Strategy::RaceProposals, 4),
                "byz-rewrite-result-4" => (Strategy::RewriteResult, 4),
                "byz-withhold-votes-4" => (Strategy::WithholdVotes, 4),
                "byz-hidden-pqc-4" => (Strategy::HiddenPqc, 4),
                "byz-forge-bodies-4" => (Strategy::ForgeBodies, 4),
                "byz-tamper-relay-4" => (Strategy::TamperRelay, 4),
                "byz-forge-sync-4" => (Strategy::ForgeSync, 4),
                other => panic!("unknown Byzantine scenario {other}"),
            };
            let seed = 60 + byz.len() as u64;
            let mut sc = quiet(name, seed, n, 9_000);
            sc.byz = vec![(1, vec![strategy])];
            if byz.contains("tc-min-hq") || byz.contains("hidden-pqc") || byz.contains("replay") {
                // Lost Commit votes give the strategy locks and timeouts to work with.
                sc.net_rules = vec![NetRule::DropCommitVotes {
                    from: 1_500,
                    until: 6_000,
                }];
                sc.heal_at = 6_000;
            }
            sc
        }
        other => panic!("unknown scenario {other}"),
    }
}

const ALL: &[&str] = &[
    "normal-4",
    "normal-7",
    "normal-31",
    "silent-leader-4",
    "silent-leader-7",
    "lossy-4",
    "lossy-7",
    "restart-4",
    "locked-4",
    "locked-7",
    "slow-clock-4",
    "slow-clock-7",
    "restart-resume-4",
    "sparse-4",
    "idle-4",
    "churn-4",
    "signing-failed-4",
    "publication-4",
    "divergent-4",
    "corrupt-record-4",
    "delete-record-4",
    "truncate-1-4",
    "truncate-3-4",
    "reject-4",
    "exec-fail-4",
    "abort-4",
    "equivocate-4",
    "equivocate-7",
    "invalid-4",
    "iokill-4-0-21",
    "iokill-4-1-2",
    "iokill-4-2-14",
    "locked-lossy-4",
    "locked-lossy-7",
    "byz-over-aggregate-4",
    "byz-over-aggregate-7",
    "byz-short-qcs-4",
    "byz-short-qcs-7",
    "byz-tc-min-hq-4",
    "byz-replay-old-pqc-4",
    "byz-flood-4",
    "byz-forge-commit-qc-4",
    "byz-forge-votes-4",
    "byz-cpu-flood-4",
    "byz-stale-parent-4",
    "byz-race-proposals-4",
    "byz-rewrite-result-4",
    "byz-withhold-votes-4",
    "byz-hidden-pqc-4",
    "control-4",
    "delete-record-down-4",
    "byz-forge-echoes-4",
    "split-pqc-7",
    "forged-tc-4",
    "byz-forge-echoes-down-4",
    "slow-apply-4",
    "slow-apply-7",
    "tamper-payloads-4",
    "byz-forge-bodies-4",
    "byz-tamper-relay-4",
    "byz-forge-sync-4",
];

/// `--bench <scenario> <passes>`: run the scenario once in the simulator, then replay the
/// recorded replicas' inputs `passes` times through fresh cores with no-op signature crypto and
/// print `cpu_ns elapsed_ns actions_per_pass recorded_actions`.
fn bench(name: &str, passes: usize) {
    CAPTURE.with(|c| *c.borrow_mut() = Some(Capture::default()));
    let sc = scenario(name);
    let mut world = World::new(sc);
    let _ = world.run();
    drop(world);
    let mut capture = CAPTURE.with(|c| c.borrow_mut().take()).expect("capture");
    // The Makoto replay reads the trace replica by replica, each in its own order.
    capture.lifetimes.sort_by_key(|l| l.replica);
    let recorded = LOG.with(|log| log.borrow().iter().filter(|(_, line)| line.starts_with("A ")).count());
    let (cpu, elapsed, actions) = replay_passes(&capture.lifetimes, passes);
    println!("{cpu} {elapsed} {actions} {recorded}");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--bench") {
        let name = args.get(1).expect("scenario");
        let passes = args.get(2).and_then(|p| p.parse().ok()).unwrap_or(1);
        bench(name, passes);
        return;
    }
    let out = std::path::PathBuf::from(args.first().expect("output directory"));
    let names: Vec<&str> = if args.len() > 1 {
        args[1..].iter().map(String::as_str).collect()
    } else {
        ALL.to_vec()
    };
    std::fs::create_dir_all(&out).unwrap();
    for name in names {
        LOG.with(|log| log.borrow_mut().clear());
        CORE_TIME.with(|t| *t.borrow_mut() = (0, 0));
        DRIVER.with(|d| {
            *d.borrow_mut() = Driver {
                control: false,
                corrupt_tc_to: None,
            }
        });
        let sc = scenario(name);
        let n = sc.n;
        let mut world = World::new(sc);
        let result = world.run();
        let mut text = String::new();
        let verdict = if result.is_ok() { "ok" } else { "oracle-failure" };
        writeln!(text, "# scenario {name} n {n} run {verdict}").unwrap();
        let mut lines = LOG.with(|log| std::mem::take(&mut *log.borrow_mut()));
        // Stable sort: keeps each replica's own order.
        lines.sort_by_key(|(replica, _)| *replica);
        let mut current = usize::MAX;
        for (replica, line) in lines {
            if replica != current {
                writeln!(text, "R {replica}").unwrap();
                current = replica;
            }
            text.push_str(&line);
            text.push('\n');
        }
        std::fs::write(out.join(format!("{name}.raw")), text).unwrap();
        let (ns, calls) = CORE_TIME.with(|t| *t.borrow());
        eprintln!("{name}: core time {ns} ns over {calls} recorded calls");
        match result {
            Ok(()) => eprintln!("{name}: recorded"),
            Err(failure) => {
                let head: Vec<&str> = failure.lines().take(3).collect();
                eprintln!("{name}: recorded; oracle: {}", head.join(" | "));
            }
        }
    }
}
