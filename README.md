# TokenScope Framework

TokenScope Framework is the Rust workspace for deterministic local SVM
execution, token behavior checks, campaign generation and replay, and report
formats. It is part of [TokenScope](https://github.com/Zerovant-Labs/tokenscope)
and also builds independently.

## Build and verify

Install the [pinned toolchain](docs/toolchain.md) for host and fixture builds.
From the repository root, run:

```sh
./scripts/build-programs.sh
export TOKENSCOPE_PROGRAM_DIR="$PWD/target/sbf-programs"
python3 scripts/verify-programs.py "$TOKENSCOPE_PROGRAM_DIR"
cargo build --locked --workspace
cargo test --locked --workspace
cargo test --locked -p tokenscope-executor --features sbf-coverage --test ext_memo_transfer
./scripts/fuzz.sh parse_scenario 30
```

The Framework fixture script builds and verifies six SBF programs from
detached, locked manifests. The faulty escrow and share-ledger variants
are for controlled local tests. The product maintains its own installation
and archive procedure.

## R3 / Local operations

The model crate defines two frozen contracts for local jobs:
[EXEC-1](contracts/r3/EXEC-1.json) (runtime identity, capabilities, fixtures,
requests and observations) and [PROGRESS-1](contracts/r3/PROGRESS-1.json)
(engine progress). [Contract guide](docs/r3/f01.md). The v1 formats are unchanged.

The executor runs EXEC-1 requests on in-process Mollusk sessions with snapshot
and restore ([backend guide](docs/r3/f02.md)), and can emit PROGRESS-1 updates.
Assessment v2 projects saved campaign evidence into JSON, text, JUnit and SARIF
([report guide](docs/r3/f03.md)). No job service or command uses them yet.

## R3 / Target assessment

[PROPERTY-1](contracts/r3/PROPERTY-1.json) defines security properties as bounded
data, with typed evidence needs, severity, confidence and explicit undecided
verdicts. [Guide](docs/r3/f08.md). No command uses it yet.

`tokenscope_invariants::r3::accounts` (feature `r3`) checks declared account and
authority contracts with it. [Guide](docs/r3/f09.md).

`tokenscope_adapter::r3::onboarding` assesses those properties on a TARGET-1 target with source, as a
binary or without an IDL, and lists what a missing declaration leaves out ([guide](docs/r3/f13.md)).

`tokenscope_adapter::r3::native` compares a serialized transaction with a declared signing intent for
native programs, memo and associated token accounts, with no signing or network access.
[Guide](docs/r3/f12.md). No command uses it yet.

Accounting checks compare observed amounts with an independent integer ledger:
bounds, units, rounding, fees, conservation, solvency and shares.
[Guide](docs/r3/f10.md). No command uses them yet.

Composition and lifecycle checks compare a declared plan with observed steps. [Guide](docs/r3/f11.md).

## R3 / Transactions and reference

`tokenscope_executor::r3::litesvm` runs signed legacy and v0 transactions on LiteSVM 0.15.2 in a
separate worker process. It checks signatures and blockhashes, and charges fees.
[Guide](docs/r3/f04.md). `tokenscope_executor::r3::transactions` records the accounts, roles and
balance changes of one such transaction ([guide](docs/r3/f06.md)). No command uses them yet.

## R3 / Token compatibility

[TOKEN-1](contracts/r3/TOKEN-1.json) records the pinned Token-2022 extension inventory, the observed
lifecycle of owned SPL Token and Token-2022 accounts and a compatibility disposition for one token
profile. Missing evidence gives `indeterminate`. [Guide](docs/r3/f19.md). No command uses it yet.

## R3 / Protocol packs

[PACK-1](contracts/r3/PACK-1.json) describes protocol packs: coverage, properties, an independent
reference model and fixtures, resolved by identifier and version. The owned demo escrow is the one
pack so far. [Guide](docs/r3/f24.md). No command uses it yet.

`tokenscope_report::r3::pack_report` groups what packs found into JSON and Markdown and keeps every
undecided and refused case visible ([report guide](docs/r3/f25.md)).

## R3 / Campaigns

`tokenscope_core::r3::feedback` runs campaign rounds, lets observed instruction
locations choose later cases and keeps a bounded corpus. It never reports a
coverage percentage. [Guide](docs/r3/f15.md). No command uses it yet.

`tokenscope_core::r3::checkpoint` runs a campaign in worker processes, survives killed workers,
cancellation and a restart, and records lost cases. [Guide](docs/r3/f16.md). No command uses it yet.

`tokenscope_shrinker::r3::semantic_replay` (feature `semantic-replay`) reduces a violating scenario
only while its finding and a clean control stay the same. [Guide](docs/r3/f17.md). No command uses it
yet.

## References

- [Architecture and workspace crates](docs/architecture.md)
- [Invariant catalog](docs/invariants.md) and [Token-2022 extension coverage](docs/supported-extensions.md)
- [Fixture and demonstration setup](docs/toolchain.md)
- [Generic targets](docs/guides/generic-targets.md)
- [Changes](CHANGELOG.md)
- [Benchmarks](docs/benchmarks.md) and [fuzz harness](fuzz/README.md)
- [Product formats and schema](https://github.com/Zerovant-Labs/tokenscope/blob/main/FORMAT.md)

[Apache-2.0 license](LICENSE) · [Security policy](SECURITY.md)
