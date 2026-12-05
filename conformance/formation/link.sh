#!/bin/sh
# Link the formation reference with rustc against an existing release build of the same Iroha
# sources (iroha_sumeragi, iroha_crypto with BLS, norito), without a Cargo target directory:
#   DEPS=<target>/release/deps SUMERAGI=<rlib> CRYPTO=<rlib> NORITO=<rlib> OUT=<binary> ./link.sh
set -e
cd "$(dirname "$0")"
RUSTUP_TOOLCHAIN=1.99.1 rustc --edition=2024 -C opt-level=3 --crate-name formation_reference \
  formation_reference.rs -o "$OUT" -L "dependency=$DEPS" \
  --extern "iroha_sumeragi=$SUMERAGI" --extern "iroha_crypto=$CRYPTO" --extern "norito=$NORITO"
