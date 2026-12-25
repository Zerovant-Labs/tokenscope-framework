# Architecture

TokenScope uses a pinned Mollusk SVM to execute SBF and observe account state.
The host workspace separates runtime execution, target provisioning,
property evaluation, and presentation.

## Execution modes

| Entry point | Inputs and responsibilities |
| --- | --- |
| Campaigns | `run`, `replay`, `minimize`, and `corpus` use `Engine` with a built-in escrow or registered generic target. The engine evaluates its invariant registry and assembles versioned campaign records. |
| Generic batches and sessions | `sbf-run` loads a declared spec, executes its calls and evaluates its declarative checks. `sbf-session` exposes the generic adapter over newline-delimited JSON-RPC, including session snapshot and restore. The web batch endpoint uses the same adapter. |
| AutoScan | `scan` and the web scanner resolve program metadata, bytecode and optional Anchor IDL through read-only RPC. Local SVM profiling and fee comparisons use the layouts and witness paths AutoScan supports. Profile-only requests skip those automatic checks. |

A batch spec supplies the accounts, calls, and watched fields needed to observe
a target. Its `checks` belong to batch execution. Campaign invariants come
from the engine registry. [Generic target onboarding](guides/generic-targets.md)

## Data flow

```text
Scenario and target configuration
  -> adapter provisions the local accounts and programs
  -> executor runs the instruction or transaction in Mollusk
  -> trace records execution status, account observations, logs and provenance
  -> registry evaluates applicable invariants
  -> campaign records outcomes and findings for reports, replay and corpus
```

Setup errors stop before invariant evaluation. Execution failures, expected
rejections, and invariant violations have separate evidence. Applicable
verdicts are recorded independently of the legacy run outcome. Reports also
distinguish absent applicability evidence in older artifacts.
[Schema, provenance, and exit-code contracts](https://github.com/Zerovant-Labs/tokenscope/blob/main/FORMAT.md)

Serial and bounded parallel campaigns preserve input order. Guided generation
in the CLI explores declared action prefixes and compatible corpus cases for
registered generic specs. The shrinker re-executes candidates to preserve the
finding predicate.
Saved-campaign replay can compare provenance, outcome, and invariant IDs.
The adapter records the consuming application's Cargo.lock SHA-256 when the
application sets it through `tokenscope_adapter::set_runtime_dependency_lock_sha256`
at startup. A standalone application that omits the digest records
`unavailable`. The lock digest is independent of deterministic artifact IDs.

## Crates

| Crate | Responsibility |
| --- | --- |
| [`tokenscope-model`](../crates/tokenscope-model) | Validated scenarios, traces, findings, campaigns, corpus cases, and content-derived IDs. |
| [`tokenscope-executor`](../crates/tokenscope-executor) | Mollusk harness, pinned program loading, Token-2022 setup, execution, and decoded state. |
| [`tokenscope-adapter`](../crates/tokenscope-adapter) | Target registration interface, escrow and generic provisioning, and before/after observations. |
| [`tokenscope-invariants`](../crates/tokenscope-invariants) | Applicability, verdicts, and findings through the invariant registry. |
| [`tokenscope-scenarios`](../crates/tokenscope-scenarios) | Built-in suites, seeded generation, stateful sequences, and input-space dimensions. |
| [`tokenscope-shrinker`](../crates/tokenscope-shrinker) | Bounded deterministic minimization using a caller-supplied failure predicate. |
| [`tokenscope-core`](../crates/tokenscope-core) | Engine, campaign workers, replay, and the on-disk corpus. |
| [`tokenscope-report`](../crates/tokenscope-report) | JSON, text, Markdown, JUnit and SARIF projections, plus reproduction artifacts. |
| [`tokenscope-scan`](https://github.com/Zerovant-Labs/tokenscope-scan/tree/main/crates/tokenscope-scan) | RPC and IDL handling, program profiling, and AutoScan comparisons. |
| [`tokenscope-cli`](https://github.com/Zerovant-Labs/tokenscope/tree/main/crates/tokenscope-cli) | CLI, exit codes, HTTP routes, web scanner, and TUI entry point. |
| [`tokenscope-tui`](https://github.com/Zerovant-Labs/tokenscope/tree/main/crates/tokenscope-tui) | Ratatui application state, campaign worker, rendering, and terminal driver. |
| [`tokenscope-fuzz-harness`](../crates/tokenscope-fuzz-harness) | Host fuzz target bodies shared by libFuzzer and stable Rust tests. |

The escrow, hook, forwarder, and synthetic share-ledger programs compile
separately with platform-tools and their own lockfiles.
[Fixture build and distribution](toolchain.md)

## Decisions

- Mollusk executes the loaded target and bundled Token-2022 ELF. It
  commits state per successful instruction or transaction and rolls back
  failed multi-instruction transactions. The reference model supplies an
  independent comparison in differential tests.
- Campaigns and serialized artifacts carry deterministic IDs. Observations
  include the loaded ELF hashes and runtime lockfile fingerprint where recorded.
- Guided selection uses scenario inputs. The optional executor feature
  records observed instruction locations and caps retention after the runtime
  allocates its transient register trace. [SBF instruction locations](https://github.com/Zerovant-Labs/tokenscope/blob/main/docs/roadmap.md#optional-sbf-instruction-locations)

## Trust boundaries

The harness supplies signer flags, accounts, and the simulation environment.
The in-process model covers execution within that environment. Live validator
signature verification, consensus, transaction fees, and network behavior
are outside its scope. RPC metadata and IDL provide inputs to AutoScan. The
quality of the provisioning, observed fields, and declared property determines
what any result supports.

A generic spec can refer to local ELF paths. Use specs and corpus files from
trusted sources and supply the matching target configuration when replaying.
A run with no applicable verdicts records execution evidence. For the tested
extension matrix and remaining assumptions, see the
[supported extensions](supported-extensions.md) and [threat model](https://github.com/Zerovant-Labs/tokenscope/blob/main/docs/threat-model.md).

## R3 execution and progress contracts

`tokenscope_model::r3` holds the types of EXEC-1 and PROGRESS-1, and the traits that a backend and
a progress sink implement (`ExecutionBackend`, `ExecutionControl`, `ProgressSink`). The schemas are in
`contracts/r3` and the fixtures in `fixtures/r3`. A v2 runtime identity contains the v1 identity
unchanged and has its own key, so a v1 expectation never applies to a v2 runtime. The current
engine still uses the v1 types. [Contract guide](r3/f01.md)

`tokenscope_executor::r3::mollusk` implements `ExecutionBackend` over `Harness`. The engine still uses
`Harness` directly. [Backend guide](r3/f02.md)

`tokenscope_report::r3::assessment_v2` derives case status and conclusion from required-property
ledgers. Consumers read them and do not recompute them. `tokenscope_executor::r3::progress` emits at
the executor call boundary and cannot change a result. [Report guide](r3/f03.md)

`tokenscope_adapter::r3::properties` reads property presets, evaluates them on decoded observations
and reports every property. A preset cannot supply code. [Guide](r3/f08.md)

`tokenscope_adapter::r3::native` decodes a serialized transaction and compares it with a declared
signing intent. It executes nothing. [Guide](r3/f12.md)

`tokenscope_scenarios::r3::campaign_v1` holds the CAMPAIGN-1 records: plan, round, results, corpus,
assignment and checkpoint. A case depends only on the plan, its position and its parent.
[Guide](r3/f14.md)

`tokenscope_shrinker::r3::semantic_replay` shrinks a scenario only while the same property violation
replays and a control holds it. [Guide](r3/f17.md)

The LiteSVM backend starts one worker process per session and exchanges length-prefixed EXEC-1
envelopes with it. Worker output is untrusted. A crash, timeout or protocol error ends the session
without an observation. The product workspace does not link LiteSVM. [Guide](r3/f04.md)

`tokenscope_adapter::r3::pack_registry` resolves PACK-1 protocol packs and compares their reference
models with observations. A pack is data and a model and has no engine of its own.
[Guide](r3/f24.md)

`tokenscope_report::r3::pack_report` plans each case through that registry and groups the results
without evaluating them again. [Guide](r3/f25.md)

## Extension points

- Register a custom `TargetAdapter` with `Engine::register_target` or a
  `GenericBatchSpec` with `Engine::register_sbf_target`. Generic actions refer
  to call slots. The adapter supplies raw snapshots and objective observations
  such as value flows, state deltas, and privilege changes.
- Register a property with `Engine::register_invariant`. Use
  `Invariant::is_applicable` to declare the traces it can assess. The core
  registry has six invariants, with 13 in the extended registry.
  `INV-PRIV-001` is registered separately. [Invariant catalog](invariants.md)
- Use the [roadmap](https://github.com/Zerovant-Labs/tokenscope/blob/main/docs/roadmap.md) for future compatibility and execution work.

## Instruction coverage in reports

Executed instruction locations are a harness-level observation. Only a harness built with
the opt-in `sbf-coverage` feature collects them (`Harness::sbf_coverage`,
`SbfCoverage::to_observation`), and CI exercises that path only in `ext_memo_transfer`.

* **What carries it.** The `InstructionCoverageObservation` field of an execution trace, when
  something sets it, and the JSON report's `instruction_coverage` on each run, which is read
  from the trace. Saved trace JSON carries it for the same reason.
* **What does not.** The campaign engine, adapters and core never set the trace field, so a
  campaign run does not contain coverage. The text, Markdown, JUnit, SARIF, view and redacted
  outputs do not show it.
* **Reading absence.** A missing record means collection was unavailable. It does not mean
  nothing executed, and the record carries no denominator, so it is not a percentage.

Decision (Q15, replacement proposal adopted by the owner's delegate): coverage stays a
harness-level observation and is not wired into the engine. See the
[Q15 finding](research/q15-coverage-premise-finding.md).

## E13 validator fidelity control

The owned control executed a System Program transfer of 1,000,000 lamports
on Darwin arm64 in the pinned Mollusk 0.16.2 / Solana program runtime 4.3.2
instruction model and on a temporary Agave test validator 3.1.11
(`f3d3324c`, feature identity `4140108451`). The Mollusk session provisioned
two system accounts and loaded the verified corrected escrow ELF as its
primary fixture. The transfer selected the System Program.

| Observation | Mollusk instruction model | Agave local validator |
| --- | --- | --- |
| Successful transfer | Sender loses 1,000,000 lamports and recipient gains 1,000,000. | Sender loses 1,005,000 lamports and recipient gains 1,000,000. Confirmed transaction metadata records a 5,000 lamport fee. |
| Signer boundary | Removing the sender's signer flag reverts the instruction and preserves both raw snapshots. | Simulation with signature verification enabled and an invalid signature returns `SignatureFailure`. |
| Blockhash boundary | The instruction adapter does not accept a transaction blockhash. | A validly signed message carrying an unknown blockhash returns `BlockhashNotFound`. |

The validator used a temporary genesis ledger, synthetic system accounts,
loopback RPC and an unfunded faucet with zero request allowances. The working
sandbox initially prevented socket binding. The local control ran with
authorized socket access, and its process and ledger were cleaned up
afterward. Observations come from the confirmed transaction's balance metadata
and the two simulation results. These observations cover the stated control
and builds. Consensus, cluster behavior and other runtime/version pairs remain
unmeasured. [Transaction pipeline](https://solana.com/developers/docs/core/transactions/transaction-pipeline) · [Fee semantics](https://solana.com/developers/docs/core/fees)

The core acceptance test always exercises the Mollusk boundary. When
`TOKENSCOPE_VALIDATOR_CONTROL` points to an owned validator receipt, it also
checks the recorded comparison. The receipt is UTF-8 `key=value` lines for
`validator`, `principal_lamports`, `recipient_credit`, `payer_debit`,
`fee_lamports`, `invalid_signature`, and `unknown_blockhash`. The default
Framework suite needs only its verified SBF fixtures.
