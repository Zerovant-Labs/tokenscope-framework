# Supported Token-2022 behavior

This reference covers behavior exercised by checked-in tests against the
Token-2022 ELF bundled by `mollusk-svm-programs-token-2022` 0.16.2
(SHA-256 `b2a7ce1e...612da4`). `tokenscope doctor` prints the full hash.
The tests assert behavior observed on that pinned runtime. Error codes are
Token-2022 `TokenError` values unless noted.

Executor tests exercise the token program directly or through local fixtures.
Adapter and core tests exercise specific escrow and campaign paths. Campaign
checks require applicable observations, while AutoScan only compares fees on
the layouts and reachable paths it supports. [Invariant catalog](invariants.md) · [Execution modes](architecture.md#execution-modes)

| Extension | Behavior exercised | Where it is tested |
|---|---|---|
| TransferFeeConfig | Fee arithmetic, authority, withholding and epoch delay | [Executor](../crates/tokenscope-executor/tests/transfer_fee.rs), [escrow](../crates/tokenscope-adapter/tests/escrow.rs), [campaign](../crates/tokenscope-core/tests/acceptance.rs) |
| Freeze and thaw | Account state and transfer rejection | [Executor](../crates/tokenscope-executor/tests/transfer_fee.rs), [escrow](../crates/tokenscope-adapter/tests/escrow.rs) |
| DefaultAccountState | Frozen defaults, update, thaw and escrow vault setup | [Executor](../crates/tokenscope-executor/tests/ext_default_state.rs), [adapter](../crates/tokenscope-adapter/tests/extensions.rs) |
| Pausable | Transfer, mint and burn policy | [Executor](../crates/tokenscope-executor/tests/ext_pausable.rs), [adapter](../crates/tokenscope-adapter/tests/extensions.rs) |
| TransferHook | Fixture invocation, rollback and validation-account resolution | [Executor](../crates/tokenscope-executor/tests/ext_transfer_hook.rs), [adapter](../crates/tokenscope-adapter/tests/extensions.rs) |
| CPI Guard | Direct, escrow CPI and fixture forwarder paths | [Executor](../crates/tokenscope-executor/tests/ext_cpi_guard.rs), [forwarder](../crates/tokenscope-executor/tests/ext_cpi_forwarder.rs), [adapter](../crates/tokenscope-adapter/tests/extensions.rs) |
| Delegates | Approval, allowance, spending and revocation | [Executor](../crates/tokenscope-executor/tests/ext_delegates.rs), [adapter](../crates/tokenscope-adapter/tests/extensions.rs) |
| PermanentDelegate | Transfers, burns and escrow custody assumptions | [Executor](../crates/tokenscope-executor/tests/ext_delegates.rs), [adapter](../crates/tokenscope-adapter/tests/extensions.rs), [campaign](../crates/tokenscope-core/tests/extension_suite.rs) |
| Multisig authorities | Thresholds, initialization and transfer-fee governance | [Executor](../crates/tokenscope-executor/tests/ext_multisig.rs) |
| MemoTransfer | Ordering, rejection, rollback and memo program versions | [Executor](../crates/tokenscope-executor/tests/ext_memo_transfer.rs), [composition](../crates/tokenscope-executor/tests/ext_compat.rs) |
| Metadata, Group and Member pointers | Initialization, updates, authority rotation and coexistence | [Executor](../crates/tokenscope-executor/tests/ext_pointers.rs) |
| Extension compatibility | Selected combinations, account sizing and initialization order | [Executor](../crates/tokenscope-executor/tests/ext_compat.rs) |

See the individual sections for tested interactions and [coverage limits](#not-supported-no-claim-is-made).

## TransferFeeConfig

Fee formula (from `spl-token-2022-interface` 3.1.2 source): `min(ceil(amount * bps / 10_000), maximum_fee)`,
used only as an independent cross-check in tests; invariants use decoded account state.

* 2% fee: a 1,000 transfer credits 980 and withholds 20 on the destination.
* Rounds up: 1 unit at 1 bp delivers 0 and withholds 1. `maximum_fee` caps the fee. A zero amount has
  a zero fee. 100% fee (10,000 bp) consumes the transfer. A mint without the extension delivers
  everything. u64-boundary amounts do not overflow (`u64::MAX` at 1%).
* Insufficient funds is an instruction failure, not a setup error.
* Combines with Pausable (a paused transfer leaves withheld fees untouched), TransferHook (the hook
  sees the *nominal* amount) and PermanentDelegate (its transfers still pay the fee).
* **Fee changes across epochs:** `SetTransferFee` delay is strictly 2 epochs. At epoch E and E+1 the
  previous fee schedule applies; at epoch E+2 the new fee schedule becomes active (tested for both fee
  increases and decreases with `warp_to_epoch`).
* **TransferCheckedWithFee:** validates expected fee against calculated fee; mismatches return custom
  error 0x20 (32 decimal, `FeeMismatch`).
* **Harvest and withdrawal:** `HarvestWithheldTokensToMint` aggregates withheld fees from accounts to the
  mint (permissionless, including after authority renunciation); `WithdrawWithheldTokensFromMint` and
  `WithdrawWithheldTokensFromAccounts` extract fees to a destination account with fee-authority
  validation. Other signers fail with `OwnerMismatch` (4).
* **Fee authority & bounds:** unauthorized `SetTransferFee` fails with `OwnerMismatch` (4) and
  `transfer_fee_basis_points > 10_000` fails on-chain with `TransferFeeExceedsMaximum` (30), leaving active
  and scheduled epochs unchanged. `SetAuthority` rotation (including to a multisig) and renunciation to
  `None` are verified for `TransferFeeConfig` and `WithheldWithdraw`; renounced authorities fail with
  `NoAuthorityExists` (29).

## Freeze and thaw

Every mint is created with the harness payer as **freeze authority**. `FreezeDepositor` /
`ThawDepositor` run real `FreezeAccount` / `ThawAccount`; the frozen flag is decoded from account data.
A transfer from or to a frozen account fails with `AccountFrozen` (17), logged as "frozen", and persists
nothing; it succeeds after the thaw.

## DefaultAccountState

* A mint initialized with `Frozen` creates frozen token accounts; `MintTo` into one fails (17) and
  changes neither balance nor supply.
* Only the freeze authority can thaw; the account owner gets `OwnerMismatch` (4).
* A transfer needs **both** accounts thawed; the failed attempt leaves state untouched.
* `UpdateDefaultAccountState` changes the default for accounts created afterwards only.
* `Frozen` without a freeze authority fails `InitializeMint2` with `MintCannotFreeze` (16).
* In the escrow, the **vault** starts frozen (setup thaws every other account), so deposits fail (17)
  until `ThawVault`.
* Not covered: freezing the vault or destination by other means, freeze-authority changes.

## Pausable

* `Pause` blocks transfer, mint and burn with `MintPaused` (67) ("paused" log); no partial state change.
  `Resume` restores them. The flag is decoded from the mint.
* Only the pause authority may pause or resume: others get `OwnerMismatch` (4) and the flag is unchanged.
* Observed: pausing twice succeeds; `Approve` and `FreezeAccount` are **not** gated by the pause.
* Not covered: pause-authority changes.

## TransferHook

Tested with a fixture hook (`programs/demo-hook`) that implements the `spl-transfer-hook-interface`
`Execute` layout with a counter, a reject flag and a `transferring`-flag check. Its validation
account (`ExtraAccountMetaList`) is initialized in the documented TLV layout with one writable counter.
The fixture tests cover successful account resolution and atomic rejection
when required accounts are missing.

* A transfer carrying the hook program, the validation PDA and the extra account invokes the hook
  (counter and last amount updated); repeated transfers accumulate.
* A plain transfer without those accounts fails (`NotEnoughAccountKeys`); nothing moves.
* Missing counter, or a same-shaped decoy counter, fails with the account-resolution error `0xa261c2c0`
  (the runtime logs "Error: Unknown"); a missing validation account or hook program fails with
  `NotEnoughAccountKeys`. All leave balances and the counter unchanged.
* Hook rejection (`Custom(100)`) fails the transfer atomically; it works again once the hook accepts.
* A direct `Execute` call outside a transfer is rejected by the hook (`Custom(101)`) because the token
  program sets `TransferHookAccount.transferring` only during its own CPI.
* A hook mint whose hook program is not loaded fails the transfer.
* Pause is enforced **before** the hook runs; minting does not invoke the hook.
* The demo escrow does not forward extra accounts, so deposits into a hook mint fail
  (`NotEnoughAccountKeys`, hook never ran): an integration incompatibility, shown as an execution failure.
* The fixture supports `UpdateExtraAccountMetaList` for one writable static counter or a
  hook-program PDA derived from one literal seed. The current mint authority must sign.
  The harness resolves the current validation TLV before building a transfer. An unauthorized or
  malformed update leaves the validation account unchanged, and a transfer using the previous
  counter fails atomically.
* Other-program PDAs, instruction-data and account-data seeds, list resizing, and changing the
  mint's hook program or hook authority are outside the fixture scope. The fixture's
  `SetReject` instruction is unauthenticated and intended for tests.

## CPI Guard

* Enabling needs the `CpiGuard` account extension (the harness reallocates); only the owner can
  enable or disable (others get `OwnerMismatch`). The flag is decoded from the account.
* Direct (top-level) transfers and approvals are unaffected, except changing `AccountOwner` via
  `SetAuthority`, which is blocked even at top level while CPI Guard is enabled
  (`CpiGuardOwnerChangeBlocked`, 47) and restored once disabled.
* **CPI path:** exercised both through the escrow and through the dedicated CPI forwarder program
  (`programs/demo-forwarder` using Pinocchio `invoke_with_slice`):
  * Owner-signed transfer via CPI fails with `CpiGuardTransferBlocked` (42), logged "CPI Guard is enabled,
    and a program attempted to transfer user funds via CPI without using a delegate".
  * Burn via CPI fails with `CpiGuardBurnBlocked` (43), leaving balances and mint supply unchanged.
  * `Approve` and `ApproveChecked` via CPI fail with `CpiGuardApproveBlocked` (45).
  * `CloseAccount` via CPI directing lamports to a third party fails with `CpiGuardCloseAccountBlocked`
    (44), while closing via CPI with lamports returned to the account owner succeeds.
  * `SetAuthority` via CPI fails when adding or replacing authorities (`CpiGuardSetAuthorityBlocked`,
    46), while clearing an existing `CloseAccount` authority to `None` succeeds.
  * Both enabling and disabling CPI Guard from within CPI fail with `CpiGuardSettingsLocked` (41), logged
    "CPI Guard status cannot be changed in CPI".
  * **Delegate transfers and burns via CPI are allowed:** when an owner approves a delegate at top level,
    that delegate can execute both `transfer_checked` and `burn_checked` via CPI under CPI Guard,
    decrementing `delegated_amount`; attempts exceeding the remaining allowance fail (`InsufficientFunds`,
    1) with no state mutation.
  * **Forwarder privilege and rollback bounds:** `demo-forwarder` rejects 0 accounts
    (`NotEnoughAccountKeys`) and >32 forwarded accounts (`InvalidArgument`), forwards exact `is_signer` /
    `is_writable` privileges without `invoke_signed`, and multi-instruction transactions roll back earlier
    delegate CPI transfers atomically when a subsequent CPI call is blocked by CPI Guard.
  * Disabling CPI Guard at top level restores ordinary CPI transfer operations for the owner.

## Multisig authorities

* Multisig accounts created via `initialize_multisig2` with $m$-of-$n$ signers ($1 \le m \le n \le 11$).
  State is unpacked from real account data using the `Pack` trait.
* **Threshold signing:** transfers with the exact threshold $m$ distinct signer keys succeed. Duplicate
  signers in the signer list and unrecognized signer keys fail with `MissingRequiredSignature` / `OwnerMismatch`.
* Re-initialization of an already initialized multisig account fails with `AlreadyInUse` (6).
* **Client builder vs on-chain runtime divergence:**
  * Client instruction builder (`initialize_multisig2`) rejects $m=0$ and $m > n$ client-side.
  * Direct on-chain instructions: the runtime rejects $m=0$ (`InvalidNumberOfRequiredSigners`, 8) and
    $n=0$ or $n=12$ (`InvalidNumberOfProvidedSigners`, 7).
  * The pinned runtime accepted an initialization with $m > n$ in the test.
    The resulting threshold cannot be met by the configured members.
* **Extension governance:** a $2$-of-$3$ multisig rotated via `SetAuthority` governs both
  `TransferFeeConfig` (`SetTransferFee`) and `WithheldWithdraw` (`WithdrawWithheldTokensFromMint`);
  insufficient ($1$-of-$3$) and duplicate signers fail while $2$ distinct signers succeed.

## Required transfer memos (MemoTransfer)

* Accounts with `MemoTransfer` enabled reject incoming transfers that lack a preceding memo instruction
  with custom error `0x24` (36 decimal), logged "No memo in previous instruction required for recipient to receive a transfer".
* Real multi-instruction atomic transactions executed via `Harness::execute_transaction_logged`:
  `[memo_ix, transfer_ix]` succeeds.
* An empty memo satisfies the requirement on the tested top-level transfer.
* A memo after the transfer or separated by another instruction fails with
  `NoMemo` (36). In the composition test, a preceding top-level memo satisfies
  a direct transfer. The same arrangement with a forwarded CPI transfer
  returns `NoMemo` and rolls back. A memo CPI at the transfer's stack height
  remains outside this test's coverage.
* **Atomic transaction rollback:** when a multi-instruction transaction fails on a later instruction,
  earlier state changes (such as the successful transfer or account reallocation) roll back completely.
* Disabling `MemoTransfer` restores plain transfers without memos; SPL Memo v1 and v2 are both verified
  via `Harness::load_memo_programs`.

## Pointer extensions (MetadataPointer, GroupPointer, GroupMemberPointer)

* Mint pointer extensions store an update authority and a target account address on the mint.
  Scope boundary: pointer extensions store pointers and update authorities; they do not require or
  manipulate TokenMetadata or TokenGroup account data.
* **Initialization & absent-extension boundaries:** pointers initialize with an authority and target
  address, point at the mint, or start with `address = None` (populated later via `Update`). Initializing
  with both `(authority = None, address = None)` is rejected on-chain leaving the mint uninitialized, and
  re-initializing a pointer after `InitializeMint2` fails without mutating mint state. Plain mints decode
  to `None` and reject pointer updates.
* **Updates & authority rotation:** authorized authorities can update the pointer address to a new
  account or clear it to `None`. State is decoded from real mint account data into `PointerView`.
  `SetAuthority` (`MetadataPointer`, `GroupPointer`, `GroupMemberPointer`) rejects unauthorized signers
  (`OwnerMismatch`, 4), rotates authority (including to a $2$-of-$3$ multisig), and renounces authority
  to `None` (making subsequent updates fail with `NoAuthorityExists`, 29).
* **Authorization:** unauthorized update attempts fail with `OwnerMismatch` (4) and leave the pointer unchanged.
* **Immutable pointers:** initializing with `authority = None` creates an immutable pointer. All update
  attempts fail with `NoAuthorityExists` (29).
* **Coexistence:** all three pointer extensions (`MetadataPointer`, `GroupPointer`, `GroupMemberPointer`)
  coexist on a single mint account, each maintaining independent authority and address state.

## Delegates and the permanent delegate

* Approve sets delegate and allowance; a delegate spends it down (`delegated_amount` and balance both
  fall); exceeding it fails (`InsufficientFunds`, 1); strangers and delegates cannot approve or spend
  (`OwnerMismatch`); revoke clears both. Owner transfers do not consume the allowance.
* **PermanentDelegate:** the delegate can transfer and burn from *any* account of the mint with no approval, and
  nothing is visible on the account (`delegate` stays empty). Without the extension the same actor fails
  (`OwnerMismatch`). Its transfers pay transfer fees.
* Implication for escrows: a permanent delegate can drain the vault without the escrow's PDA. The
  `permanent-delegate-drains-vault` scenario flags this (`INV-CUST-001`, `INV-SOLV-001`) on **both**
  escrow flavors, because neither inspects the mint's extensions. It is an integration-assumption
  failure caused by the mint's configuration, not necessarily a program bug.

## Extension compatibility and configuration failures

* Valid combinations create and report exactly their extensions, for example fee+pausable,
  fee+default-state, hook+permanent-delegate, pausable+close-authority+interest-bearing,
  scaled-UI+fee, a five-extension mint, and a Round 3 composition combining all three pointer extensions
  with `TransferFeeConfig`, `Pausable`, `MemoTransfer`, and `CpiGuard` delegate CPI forwarding
  (`demo-forwarder`).
* `ScaledUiAmount` + `InterestBearingConfig` is rejected by the runtime (`InvalidExtensionCombination`, 51);
  the failed `InitializeMint2` leaves the mint uninitialized. Each alone is accepted.
* The pinned runtime accepts mint creation with `NonTransferable` and
  `TransferFeeConfig`. Transfers on that mint fail with `NonTransferable` (37).
* Initialization order: initializing the mint before an extension whose space was reserved fails
  (`InvalidAccountData`); the correct order succeeds. Re-running an extension initializer before
  `InitializeMint` is accepted (observed). An undersized mint account cannot hold an extension
  (`InvalidAccountData`).
* Required account extensions: a token account without the space the mint requires fails
  `InitializeAccount3` (`InvalidAccountData`); the harness derives the needed extensions from the mint
  (fee, hook, pausable, non-transferable). **Observed:** `NonTransferable` mints also force `ImmutableOwner`.
* `MintCloseAuthority`: an empty mint closes; a mint with supply does not.

## Escrow correctness and authorization (adapter tests, both flavors)

Substituting the mint (7), vault (4), token program (6) or vault authority (4), re-initializing the
escrow (1) and withdrawing as a non-depositor (5) are rejected with `EscrowError` codes and no state
change; repeated withdrawals are zero-amount no-ops; deposits and withdrawals at `u64::MAX` do not overflow.

## Not supported (no claim is made)

Confidential transfers and their fees, interest accrual and scaled-UI-amount behavior beyond mint
creation, full TokenMetadata and TokenGroup account structures (pointers are supported), token-account
close semantics beyond what is listed, and any extension interaction not named above.

## Version caveat

These results apply to the bundled ELF under the pinned harness. Re-run the
relevant tests against another build before using these observations for it.
[Toolchain and runtime verification](toolchain.md)
