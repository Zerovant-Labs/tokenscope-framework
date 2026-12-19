# What a pilot assessment may and may not claim

This page restates limits that already exist in other Framework documents, for use when a pilot
assessment is written. It adds no measurement, no new claim and no new support. Each section names
its source. If this page and a source disagree, the source is right and this page is wrong.

Several sources below are **replacement objectives** adopted by the owner's delegate (A07, S13,
E18, Q15, Q16, Q25, X23, X24, S12), not recovered original briefs. Their own status notes say so,
and this page does not claim any historical requirement was met.

## The general rule

An assessment may state only: a named property held, was violated, or was inapplicable with a
recorded reason, on a named run, scenario set and runtime identity. It may not state a safety
score, "no bugs found", coverage of a program, or anything about a program, runtime, extension or
host that was not run. [evaluation.md](guides/evaluation.md#what-an-evaluation-can-claim)

Keep held, violated, inapplicable, missing, unknown, untested, unsupported and inconclusive
separate. Do not merge them into pass or fail. Say what was not measured.

## Invariants

* The default registry has six core checks and the extended registry seven more, 13 in total.
  Each step receives held, violated or not applicable. [invariants.md](invariants.md)
* Core and extended registries apply to campaigns on escrow or registered generic targets. A
  standalone `sbf-run` batch evaluates only its declared checks. [invariants.md](invariants.md)
* A legacy `pass` outcome can have no applicable verdict. Check `has_applicable_verdicts`. A pass
  with none applicable is not evidence that anything held. [invariants.md](invariants.md)
* Only held and a justified exclusion count as evidence. Missing observations, missing
  evaluations, unresolved definitions and exclusions without a reason or not allowed by the
  declaration are gaps, and are reported as gaps. [invariants.md](invariants.md#reading-a-positions-result)
* **Validated on owned synthetic programs only.** Real violated steps were measured on the owned
  demo escrows and fault programs for 12 of 13 invariants. ATOM has none and cannot be measured
  this way. FREEZE, CPI and HOOK rest on one defect each. The data is tiny, and the faulty
  programs and expectations share one author and one specification. These numbers show the
  detectors fire on those defects. They do not support a claim of high sensitivity or of accuracy
  on any other program. [evaluation.md](guides/evaluation.md#limits)
* A saved campaign that never recorded a declaration reads as unknown, not as held.
  [invariants.md](invariants.md)

## Runtimes

* Everything measured is for one pinned identity: Token-2022 ELF from
  `mollusk-svm-programs-token-2022` 0.16.2, Mollusk 0.16.2, Rust 1.99.0 and the locked
  dependency graph. [toolchain.md](toolchain.md#e12-runtime-control-matrix),
  [supported-extensions.md](supported-extensions.md)
* Two hosts were measured for the two owned controls: Darwin arm64 and hosted Ubuntu x86-64. Their
  canonical bytes were equal. Other Mollusk, compiler or feature-set revisions are **unmeasured**.
  [toolchain.md](toolchain.md#e12-runtime-control-matrix)
* A green workflow reports execution on its own host and runtime. Cross-host parity needs verified
  matching captures. [toolchain.md](toolchain.md#e12-runtime-control-matrix)
* A local Agave validator control is a different runtime with its own recorded differences in fee,
  signature and blockhash. It is not evidence for the pinned graph. [toolchain.md](toolchain.md#e12-runtime-control-matrix)
* The pinned ELF predates `spl-token-2022-interface` 3.1.2. Where they disagree, the pinned ELF's
  behavior applies to the pinned identity only and the row is inconclusive.
  [evidence-classes.md](specifications/evidence-classes.md)

## Token-2022 extensions

The inventory in [supported-extensions.md](supported-extensions.md#extension-inventory-x25) is the
only authority. Its rules:

* **Supported** means a checked-in test exercises the stated behavior on the pinned ELF, for the
  stated scope only. Unsupported means no claim, and the runtime may still process the extension.
* Supported behavior covers the extensions listed in its table: transfer fee, freeze and thaw,
  default account state, pausable, transfer hook (two classified layouts supported, seven not),
  CPI guard, delegates, permanent delegate, multisig, required memo, the pointer and metadata
  extensions, non-transferable, immutable owner, mint close authority, account closure and
  reallocation, interest-bearing and scaled UI amount, and selected combinations.
* **Confidential-transfer extensions are not supported for behavior.** Only configuration decoding
  (X23) and initialization and combination dispositions on the pinned runtime (X24) are observed.
  No confidential transfer, deposit, withdrawal, fee, mint or burn is observed. Key and ciphertext
  values in those probes are all-zero placeholders. [unobservable-amounts.md](specifications/unobservable-amounts.md)
* `PermissionedBurn` is rejected by the pinned ELF at initialization (code 12) and is unsupported.
  `NonTransferable` with `ConfidentialTransferMint` is inconclusive. [supported-extensions.md](supported-extensions.md)
* Another ELF, interface version or harness revision needs a new inventory. A row never extends
  to another identity. [evidence-classes.md](specifications/evidence-classes.md)

## Confidential amounts are unobservable (S12)

* An account carrying the confidential-transfer account extension, or whose data cannot be
  decoded, reports its amount as `balance_unobservable`. The seven amount invariants (ACCT, SOLV,
  CONS, CUST, ZERO, DILUT, SYMM) are then not applicable with a recorded reason. A batch check on
  such an account cannot be evaluated and says so. An unobservable amount is never held and never
  violated. [unobservable-amounts.md](specifications/unobservable-amounts.md)
* An account that a call creates or closes, with no data on one side, is not an unobservable
  amount. [unobservable-amounts.md](specifications/unobservable-amounts.md)
* The only confidential account fixture is **synthetic**, because the pinned runtime lists the
  extension only after a step that needs a zero-knowledge proof. No proof is generated and no
  confidential amount is recovered. The escrow observation model reads public amounts only and
  does not model confidential vaults. [unobservable-amounts.md](specifications/unobservable-amounts.md)
* So an assessment must say, for any token that may use confidential transfers, that its amounts
  are not covered.

## What the evidence classes allow (A07)

[evidence-classes.md](specifications/evidence-classes.md) is the vocabulary. Only **Observed**
(held or violated) and **Excluded** (with its reason) count toward completeness. Absent, Missing,
Unavailable, Unknown, Redacted, Unsupported, Prohibited, Untested, Inconclusive and Out of scope
are not evidence of behavior and are reported as gaps. Specifically:

* `Unavailable` on an identity comparison means "not established", not equal.
* "Unsupported" in a matrix means no claim is made, which includes never having looked. In a
  profile it means a producer explicitly reported the operation unsupported.
* "Untested" means in scope with no observation recorded.
* A Prohibited row says whether the rule is interface-only or observed on the runtime.

## Runtime-keyed scope (S13)

An assurance statement holds for the runtime it was measured on and for no other.
[runtime-keyed-assurance.md](specifications/runtime-keyed-assurance.md)

* A run is **scoped** only if it records an observed runtime name and version and the SHA-256 of
  the dependency lock. Otherwise it is unscoped, with a stated reason. `assurance_scope` reports
  this on read and is not part of any rendered report format.
* Unscoped never means another runtime would behave the same. A scoped statement never extends to
  an unmeasured runtime.
* A compatibility profile keys to the exact binary, runtime, issuer policy and scope. An
  unavailable or different runtime gives an inconclusive disposition. [compatibility-profile.md](specifications/compatibility-profile.md)

## Importing evidence from another runtime (E18)

[cross-runtime-import.md](specifications/cross-runtime-import.md): no mismatch was hidden. Changing the
runtime name, version or features, the dependency lock, the host OS or architecture, or the compute
limit alone makes a comparison **incompatible**, with no values compared. A runtime recorded as
unknown, unavailable, missing or redacted, or a missing lock, makes it not eligible.

* Eligible means the recorded identity matches. It does not mean behavior is the same elsewhere.
* The matrix was measured on synthetic fixtures. No second real runtime was measured.
* Redacted reports and legacy summaries lack the context for numeric comparison.
  [saved-comparison.md](specifications/saved-comparison.md)

## Strategy comparison and coverage (Q25, Q16, Q15)

* **Q25.** Seeded, guided and stateful generation, 3 seeds of 24 scenarios each on the two owned
  demo escrows: every strategy detected every labeled deviation, with no unlabeled detection and no flag on
  the corrected escrow. This does **not** rank the strategies for finding unknown defects. The
  labeled defect is one construction, the sample is three seeds, and the numbers apply to these
  fixtures only. [evaluation.md](guides/evaluation.md#strategy-comparison-and-coverage-informed-selection-q25-q16)
* **Q16.** The coverage-ranked selection was run on one program (the bundled SPL Memo) and fixed
  inputs. It measures location coverage, not defect detection, and selects nothing in the engine.
  Unavailable or truncated coverage keeps generation order and says so.
  [evaluation.md](guides/evaluation.md#strategy-comparison-and-coverage-informed-selection-q25-q16)
* **Coverage is harness-level.** No producer wires instruction coverage into a trace, and the
  engine does not carry it. A report states instruction coverage only where its own coverage
  section exists, and absence of that section is not zero coverage.
  [architecture.md](architecture.md#instruction-coverage-in-reports),
  [q15-coverage-premise-finding.md](research/q15-coverage-premise-finding.md)
* A pilot assessment may not state a coverage percentage for a partner program.

## Call graph, economic checks and runtime identity

* **Invocation graph.** It shows the calls one step's runtime log recorded: depth, caller-to-callee edges and the programs
  each program invoked. A call with no established caller is listed as unresolved, a graph that hit its bound says how
  much it dropped, and the privilege of a CPI is unobserved. It is not whole-program analysis and says nothing about
  calls that did not happen. [invocation-graph.md](specifications/invocation-graph.md)
* **Economic checks.** Share issuance, redemption accounting, rounding, deposits and withdrawals, transfer fees,
  multi-asset accounting, insolvency and unauthorized balance change are checked against controlled corrected and faulty
  synthetic implementations. The sets are tiny, so there is no accuracy claim, and no customer model has been assured.
  [invariants.md](invariants.md#s03-economic-assurance-on-synthetic-models)
* **Runtime identity.** Expected outcomes are recorded per runtime. A runtime with no record is reported as not
  recorded, never as agreeing. Only the pinned runtime graph has records. [runtime-identity.md](specifications/runtime-identity.md)

## Runtime comparison, research building blocks and workers

* **Runtime comparison.** Runtimes that differ in name, version or lock are incomparable, and no outcome comparison is
  reported for them. A difference limited to named features is reported as a controlled difference on that case. Only the
  pinned runtime is built, so no historical runtime has been compared. [runtime-comparison.md](specifications/runtime-comparison.md)
* **Research building blocks.** Multi-target campaigns, saved-environment digests, a cross-program conservation function,
  corpus bundles and a two-ledger exploration selection exist as tested library functions. No campaign produces
  observed coverage yet, and the selection is not shown to find defects faster. [research-platform.md](specifications/research-platform.md)
* **Workers.** Partitioning, panic recovery that keeps completed evidence, grouping of repeated findings, corpus
  synchronization and compute budgets exist. They do not survive a process abort, and no speedup is claimed. Process-level
  isolation (E19) is a research specification only. [workers.md](specifications/workers.md),
  [e19-isolated-worker-recovery.md](research/e19-isolated-worker-recovery.md)

## Capability surfaces

The invocation graph, economic checks and runtime comparison have versioned JSON and text views. They add no
capability and change no existing report. [capability-surfaces.md](specifications/capability-surfaces.md)

## What is not claimed anywhere

No certification, no safety score, no behavior of a program on a runtime or host that was not run,
no discovery guarantee for unknown vulnerabilities, no accuracy on programs other than the owned
synthetic fixtures, and no customer economic model has been assured: the economic-model
declarations are synthetic controls, a customer-attributed declaration reports blocked assurance
until it cites a supplied model, and even then fidelity to that model is not asserted.
[evaluation.md](guides/evaluation.md), [invariants.md](invariants.md#economic-model-declarations)
