#!/bin/sh
# Link the recorder with rustc against an existing release build of the same Iroha sources
# (`iroha_sumeragi` with feature `sim`), without creating a Cargo target directory:
#   DEPS=<target>/release/deps SUMERAGI=<libiroha_sumeragi-*.rlib> NORITO=<libnorito-*.rlib> \
#     ALLOCATION=<libiroha_allocation-*.rlib> ./link.sh
# NORITO and ALLOCATION must be the rlibs that SUMERAGI links (the wrong one fails with E0277).
set -e
cd "$(dirname "$0")"
mkdir -p bin
RUSTUP_TOOLCHAIN=1.99.1 rustc --edition=2024 -C opt-level=3 --crate-name sumeragi_recorder \
  src/main.rs -o bin/sumeragi_recorder -L "dependency=$DEPS" \
  --extern "iroha_sumeragi=$SUMERAGI" --extern "norito=$NORITO" \
  --extern "iroha_allocation=$ALLOCATION"
