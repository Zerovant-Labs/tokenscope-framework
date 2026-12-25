# Invariants

The campaign engine evaluates registered invariants against an `ExecutionTrace`.
The observation model determines which checks apply to the trace, and each
step receives a **held**, **violated**, or **not applicable** verdict for each
registered invariant. Setup errors stop before evaluation.

The default registry has the six core checks below. The extended registry
adds seven, for 13 total. A run can have a legacy `pass` outcome without an
applicable verdict. `has_applicable_verdicts` is `true` when at least one
check held or was violated, `false` when none applied, and can be absent in
older saved traces. Reports record expected rejections separately. Finding
severity is advisory and carries a rationale. [Persisted formats](https://github.com/Zerovant-Labs/tokenscope/blob/main/FORMAT.md#report-reportjson-schema_version-1)

These registries are for campaigns on escrow or registered generic targets.
Standalone `sbf-run` batches evaluate their declared checks. AutoScan reports
fee comparisons for the layouts and paths it supports. [Execution modes](architecture.md#execution-modes)

The per-check descriptions below use the escrow observation model unless
otherwise indicated. [Generic observation requirements](#generic-campaign-observations)

## Required-property evidence

A campaign can declare versioned requirements for specific steps. The exact
identity includes the producer namespace, the case-sensitive property ID and
the immutable definition version. The declaration supplies the required
denominator. The trace records any applicable verdict independently.

Q23 counts the declared positions for each property in each run. An observed
position has a source step, which may still lack a verdict. The catalog reports
held, violated, inapplicable, missing and unknown outcomes separately. Every
position with evidenced inapplicability stays visible. It accounts for a
requirement only when the declaration allows the exclusion and the producer
records a reason. A complete ledger can contain a violation.

A legacy pass or a true any-applicable flag provides no per-property
denominator on its own. Read saved history as unknown when the declaration was
never recorded. Use VIEW-1 to distinguish missing observations, deliberately
redacted detail and unavailable evidence. Compatibility dispositions apply to
the exact binary, runtime, issuer policy and scope of a current PROFILE-1
declaration. [Property evidence catalog](specifications/property-evidence.md#campaign-property-catalog) · [Scoped compatibility profiles](specifications/compatibility-profile.md)

### Reading a position's result

`CatalogPropertyPosition::diagnostic()` explains each declared position with a stable code and
an action. It is derived from the saved evidence and adds nothing to the persisted formats.
Only `held` and a justified `excluded` count as evidence.

| Code | Meaning | Evidence |
| --- | --- | --- |
| `held` | An applicable check ran and held | yes |
| `violated` | An applicable check failed; the producer diagnostic is quoted | no |
| `excluded` | Inapplicable with a reason, and the declaration allows exclusions | yes |
| `inapplicable_not_allowed` | Inapplicable with a reason, but exclusions are not allowed | no |
| `inapplicable_without_reason` | Inapplicable and no reason recorded | no |
| `observation_missing` | The trace has no step at the position | no |
| `evaluation_missing` | The step exists but no verdict was recorded | no |
| `unknown_definition_unresolved`, `unknown_definition_version_unknown`, `unknown_definition_ambiguous`, `unknown` | The verdict cannot be established | no |

`Engine::replay_finding` sets `invariant_registered`. When it is `false`, a non-reproduced
finding was never evaluated, which differs from a fixed one. Replay extended-catalog findings
with `Engine::with_extended_invariants()`.

## Economic-model declarations

`tokenscope_model::economic::EconomicModelDeclaration` states accounting, supply
conservation, rounding and fee assumptions independently of any customer, with checks that
compare observed values against them. A check is `Held`, `Violated` or `Unavailable`; an
undeclared rule or a missing observation is `Unavailable`, never `Held`. The `examples`
module holds synthetic controls that match `ReserveLedger` and `ShareVault`. They certify no
production program. A customer-attributed declaration reports blocked assurance until it
cites a supplied model, and even then fidelity to that model is not asserted.

### S03 economic assurance on synthetic models

`crates/tokenscope-adapter/tests/s03_economic_assurance.rs` runs each declared economic rule against a controlled
corrected implementation and a controlled faulty one, all owned and synthetic (small Rust implementations, and the
owned `demo-share-ledger` program in both flavors, specs in `examples/generic-sbf`):

| Topic | Check | Faulty control the check reports |
|---|---|---|
| Share issuance and rounding | `check_ratio` | issuance rounded up |
| Redemption accounting and insolvency | `check_accounting` | payout above the liability, vault drained |
| Deposits and withdrawals, transfer fees | `check_accounting`, `check_fee` | nominal amount credited instead of the amount received, fee rounded down |
| Multi-asset accounting | `check_accounting` per asset | a deposit booked on the wrong asset |
| Unauthorized balance change | `check_supply` | shares removed or created with no issuance or redemption |
| Share ledger program | `check_supply` | the faulty flavor reports a larger delta than it issued |

An exact division cannot expose a rounding fault, and the test reports those cases as agreeing, not as detections. The
sets are a handful of values each. They show the checks separate these controls. They are not an accuracy measurement,
and they say nothing about any program or model that is not in the tests. A customer-attributed declaration stays blocked.

## INV-ACCT-001: deposit credit equals amount received

* **Precondition:** the step is a deposit, it succeeded, and the vault is a Token-2022 account read
  from real account data.
* **Expected:** `delta(escrow_recorded) == delta(vault_amount)`.
* The demo escrow charges no fee of its own.
* **Detects:** crediting the nominal amount when a transfer fee reduces what arrives.
* **Does not prove:** how the over-credit can be exploited.

## INV-SOLV-001: recorded liability does not exceed vault assets

* **Precondition:** the step succeeded.
* **Expected:** `escrow_recorded <= vault_amount` after the step.
* **Exceptions:** transient states inside one instruction are not observed.
* **Observation:** on the vulnerable escrow a later withdrawal of the over-credited balance fails
  (locked funds), shown by `fee-2pct-deposit-withdraw`.

## INV-ATOM-001: failed instructions leave no partial state

* **Precondition:** the step failed.
* **Expected:** every observed quantity equals its value before the step.
* **Exceptions:** lamport fees and compute use are not observed.
* Mollusk rollback preserves the observed state in the demo. Synthetic
  partial-state traces exercise violation detection. Multi-instruction execution can
  also produce a single step, whose observations span the transaction.

## INV-CONS-001: deposit conserves tokens under transfer-fee semantics

* **Precondition:** the step is a deposit and succeeded.
* **Expected:** `depositor_debit == amount && delta(vault_amount) + delta(vault_withheld) == amount`.
* **Exceptions:** a missing transfer-fee extension counts as `withheld = 0`.
* **Expected result:** holds for *both* escrow flavors, because the fee is accounted for; it
  guards the harness's own observations.

## INV-AUTH-001: adversarial operations are rejected and change nothing

* **Precondition:** the step's action is one the escrow must reject (`Action::expects_rejection`):
  `UnauthorizedWithdraw` (an attacker signs in the depositor's position), `MismatchedDeposit` /
  `MismatchedWithdraw` (substituted mint, vault, token program or vault authority) and `ReinitEscrow`.
* **Expected:** the step fails, every observed quantity is unchanged, and the attacker's balance does not increase.
* **Exceptions:** only the depositor-signature, account-identity and initialization checks are modeled; other
  authority paths (delegates, forged PDAs) are not exercised.
* **Classification note:** rejection is the desired outcome, so a failed must-reject step does not make a
  run an execution failure.
* **Result today:** holds on both flavors; detection of a *successful* attack is covered by unit tests on
  synthetic traces.

## INV-CUST-001: the vault only shrinks through an authorized withdrawal

* **Precondition:** the step succeeded and its action is not the depositor's `Withdraw`.
* **Expected:** `vault_amount_after >= vault_amount_before`.
* **Exceptions:** `Withdraw` is the authorized path; interest-bearing or scaled amounts are not modeled
  (raw token amounts only).
* **Detects:** custody-assumption breaks such as a `PermanentDelegate` drain. Severity rationale says
  this is an integration-assumption failure caused by the mint's configuration, not necessarily a program bug.
* **Result today:** fires on **both** flavors for `permanent-delegate-drains-vault`, together with
  `INV-SOLV-001` (recorded balance exceeds the vault afterwards).

## Extended invariants (`--extended`)

`inspect --extended` lists the extended catalog. Select the same catalog at
execution with `--extended` on `run`, `replay`, `minimize`, `tui`, `corpus add`,
or `corpus replay`, or use `Engine::with_extended_invariants()` in Rust.
Use the original catalog when replaying a scenario or minimizing a finding.

### INV-ZERO-001: non-zero operation does not truncate to zero value

* **Precondition:** the step succeeded (`StepStatus::Ok`) with a non-zero input (`Deposit { amount > 0 }` or `Withdraw` when `escrow_recorded > 0`).
* **Expected:** `delta(escrow_recorded) > 0 && delta(vault_amount) > 0` for deposits; `delta(destination_balance) > 0` for non-zero withdrawals.
* **Detects:** 100% transfer fees or ceiling rounding truncating small deposits to zero credit (fires even on `demo-escrow-corrected` for `fee-100pct-consumes-deposit`, `fee-rounds-up-tiny-deposit`, and `profile-micro-fee-dust-truncation`).

### INV-DILUT-001: asset-to-liability exchange rate does not decrease

* **Precondition:** the step succeeded and recorded liability before and after the step is non-zero.
* **Expected:** `vault_amount_after * recorded_before >= vault_amount_before * recorded_after`.
* **Detects:** share or liability dilution across deposits, redemptions, and fee accruals.

### INV-SYMM-001: symmetric state-reducing operations maintain equivalent clamps

* **Precondition:** the step succeeded and `escrow_recorded` decreased.
* **Expected:** vault reduction never exceeds liability reduction (`vault_before - vault_after <= recorded_before - recorded_after`).
* **Detects:** asymmetric withdrawal or drain paths draining more real tokens than recorded liabilities retired.

### INV-PAUSE-001: paused mint rejects token transfers without state mutation

* **Precondition:** `before.mint_paused == Some(true)` and the step attempts token movement (`Deposit { amount > 0 }`, `Withdraw` with balance/drain, `DelegateTransfer { amount > 0 }`, or `PermanentDelegateDrain { amount > 0 }`).
* **Expected:** the step fails atomically (`before == after`).
* **Exceptions:** `ApproveDelegate`, `FreezeAccount`, `Pause`, and `Resume` remain callable per Token-2022 `Pausable` semantics.

### INV-FREEZE-001: frozen account cannot transfer or receive tokens

* **Precondition:** a non-zero `Deposit` uses a frozen source or vault, a non-zero
  `DelegateTransfer` uses a frozen source, or a non-zero `PermanentDelegateDrain`
  uses a frozen vault. `Withdraw` qualifies when the vault is frozen and either
  the recorded balance is positive or the vault decreases.
* **Expected:** the step fails atomically (`before == after`).
* **Exceptions:** withdrawals to a separate thawed `withdraw_destination` succeed when only `depositor_source` is frozen and `vault` is thawed.

### INV-CPI-001: CPI Guard blocks owner-signed CPI transfers

* **Precondition:** `before.source_cpi_guard == true` and the step is a non-zero `Deposit` via the escrow's CPI.
* **Expected:** the step fails atomically (`before == after`).
* **Exceptions:** top-level instructions and approved delegate transfers remain allowed per Token-2022 `CpiGuard` semantics.

### INV-HOOK-001: TransferHook mint invokes hook on transfer and reverts on failure

* **Precondition:** `hook_invocations` is `Some(_)` on both `before` and `after` (a `TransferHook` mint).
* **Expected:** successful non-zero token transfers increment `hook_invocations`.
  Failed steps must leave it unchanged. A successful non-transfer with an
  unchanged counter is inapplicable. Changing the counter on that path is a violation.

## Generic campaign observations

Registered targets supply raw account snapshots and any configured value
flows. The registry uses the generic predicates below. A check remains
inapplicable on steps that lack its required observations or preconditions.

| Check | Evidence evaluated on a generic step |
| --- | --- |
| `INV-ACCT-001` | On success, compares positive liability changes with changes in a matching asset's `vault` balance. |
| `INV-SOLV-001` | On success, compares liability and `vault` balance pairs for the same asset. |
| `INV-ATOM-001` | On failure, compares raw snapshots. When a step observation exists, it also checks that value flows, state, and privileges show no changes or privilege violations. |
| `INV-AUTH-001` | Requires failure for an action marked `expects_rejection`. Checks equality of the recorded raw snapshots and any observed attacker credit. |
| `INV-ZERO-001` (extended) | On success with a positive input amount, requires a non-zero change in at least one observed `balance`, `liability`, or `shares` flow. |
| `INV-DILUT-001` (extended) | On success, compares a same-asset `vault` balance with a liability or shares flow that had a positive prior value. The current claim and both vault amounts must be nonnegative. |

The remaining seven checks in the extended catalog use escrow observations. Target-specific
properties can be registered separately, as the synthetic share-ledger
acceptance test does for `INV-SHARE-REPORT-001`.
[Generic target guide](guides/generic-targets.md) · [Fixture contract](https://github.com/Zerovant-Labs/tokenscope/blob/main/docs/roadmap.md#non-escrow-fixture-contract)

## Optional privilege invariant

Register `privilege_invariant()` on an `InvariantRegistry` to add
`INV-PRIV-001`. It is outside both default catalogs and applies to steps with
observations on generic traces. An observed `privilege_violations` entry
violates the check. Unless the action expects rejection, a successful step
also violates the check when it records an authority change by an actor with
role `attacker` on an account whose label differs from `attacker`.
`INV-AUTH-001` enforces the expected-rejection declaration.
This evidence comes from the local instruction and CPI model.
[Runtime trust boundaries](architecture.md#trust-boundaries)

## Invariant classification levels

Invariants are tiered by scope via `InvariantLevel`:

* **`GlobalSvm`:** Fundamental SVM invariants (e.g., failure atomicity `INV-ATOM-001`).
* **`Token2022`:** Extension-specific token rules (e.g., fee conservation `INV-CONS-001`, custody `INV-CUST-001`).
* **`TargetSpecific`:** Application-level accounting and state rules (e.g., escrow balance tracking `INV-ACCT-001`, solvency `INV-SOLV-001`).
* **`Custom`:** User-defined or protocol-specific rules.

## Adding an invariant

Define a stable ID, `InvariantLevel`, preconditions, expected behavior, and
exceptions in `InvariantDef`. Implement `Invariant` or wrap a step predicate
in `FnInvariant`. Register it with `InvariantRegistry::register`, then supply
the registry through `Engine::with_invariants`. Cover held, violated, and
inapplicable steps with synthetic traces. Keep custom checks outside the
default catalogs unless changing the shared contract is intentional.

## PROPERTY-1

A v1 generic check can be restated as a PROPERTY-1 property. A quantity that was not recorded is then
missing evidence, not zero. [Migration](r3/f08.md#migration-from-v1-checks)
