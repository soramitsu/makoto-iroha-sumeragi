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
    api::{Action, Event, ExecOutcome, HaltReason, Init, LocalFault},
    availability::AvailableBody,
    crypto::Crypto,
    message::{
        BlockHeader, Evidence, PayloadManifest, Proposal, Qc, Status, TimeoutCert, TrafficClass,
        VoteKind, WireMessage,
    },
    safety::{RecordState, SafetyRecord},
    sim::{
        Scenario, World,
        byz::NetRule,
        crypto::SimCrypto,
        driver::Clock,
        host::{FakeHost, Host, Start},
        scenario::Fault,
    },
    types::{AppliedConfig, Committee, ConfigSlot, Hash32, Millis, PublicKey},
};

thread_local! {
    /// Time spent inside `Core::new` and `Core::handle` (nanoseconds) and the number of calls.
    static CORE_TIME: RefCell<(u128, u64)> = const { RefCell::new((0, 0)) };
    static LOG: RefCell<Vec<(usize, String)>> = const { RefCell::new(Vec::new()) };
    static COMMITTEE: RefCell<Option<Committee>> = const { RefCell::new(None) };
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
                    .n(bits)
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
                self.qc(tc.high_pqc.as_ref())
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
            .header(&p.header)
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
            Some(echo) => self.n(1).n(echo.nonce).key(&echo.key),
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
                .n(u64::from(v.signer)),
            WireMessage::Qc(qc) => self.n(2).qc(Some(qc)),
            WireMessage::Timeout(t) => self
                .n(3)
                .n(t.height)
                .n(t.view)
                .qc(t.high_pqc.as_ref())
                .n(u64::from(t.signer)),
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
                    self.manifest(&entry.manifest).qc(Some(&entry.commit_qc));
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

impl Host for Recorder {
    fn start(&mut self, start: Start) -> Result<Vec<Action>, Box<dyn std::error::Error>> {
        let line = init_line(&start);
        let t0 = std::time::Instant::now();
        let actions = self.inner.start(start)?;
        charge(t0);
        push(self.r, line);
        for action in &actions {
            push(self.r, action_line(action));
        }
        push(self.r, format!("W {}", self.inner.next_wakeup()));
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
    fn receive(&mut self, from: PublicKey, msg: WireMessage, class: TrafficClass) {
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
        let t0 = std::time::Instant::now();
        let actions = self.inner.handle(now, event);
        charge(t0);
        push(self.r, line);
        for action in &actions {
            push(self.r, action_line(action));
        }
        push(self.r, format!("W {}", self.inner.next_wakeup()));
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
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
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
