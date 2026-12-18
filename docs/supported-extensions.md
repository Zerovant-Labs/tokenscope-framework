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
| Freeze and thaw | Account state, transfer rejection, freeze-authority rotation and renunciation | [Executor](../crates/tokenscope-executor/tests/transfer_fee.rs), [lifecycle](../crates/tokenscope-executor/tests/ext_default_state.rs), [escrow](../crates/tokenscope-adapter/tests/escrow.rs) |
| DefaultAccountState | Frozen defaults, update authority, renunciation, thaw, fee and pause compositions and escrow vault setup | [Executor](../crates/tokenscope-executor/tests/ext_default_state.rs), [adapter](../crates/tokenscope-adapter/tests/extensions.rs) |
| Pausable | Transfer, mint and burn policy, pause-authority rotation and renunciation | [Executor](../crates/tokenscope-executor/tests/ext_pausable.rs), [adapter](../crates/tokenscope-adapter/tests/extensions.rs) |
| TransferHook | Fixture invocation, rollback and classified validation-account layouts (two supported, seven unsupported) | [Executor](../crates/tokenscope-executor/tests/ext_transfer_hook.rs), [adapter](../crates/tokenscope-adapter/tests/extensions.rs) |
| CPI Guard | Direct, escrow CPI and fixture forwarder paths | [Executor](../crates/tokenscope-executor/tests/ext_cpi_guard.rs), [forwarder](../crates/tokenscope-executor/tests/ext_cpi_forwarder.rs), [adapter](../crates/tokenscope-adapter/tests/extensions.rs) |
| Delegates | Approval, allowance, spending and revocation | [Executor](../crates/tokenscope-executor/tests/ext_delegates.rs), [adapter](../crates/tokenscope-adapter/tests/extensions.rs) |
| PermanentDelegate | Transfers, burns and escrow custody assumptions | [Executor](../crates/tokenscope-executor/tests/ext_delegates.rs), [adapter](../crates/tokenscope-adapter/tests/extensions.rs), [campaign](../crates/tokenscope-core/tests/extension_suite.rs) |
| Multisig authorities | Thresholds, initialization and transfer-fee governance | [Executor](../crates/tokenscope-executor/tests/ext_multisig.rs) |
| MemoTransfer | Ordering, rejection, rollback and memo program versions | [Executor](../crates/tokenscope-executor/tests/ext_memo_transfer.rs), [composition](../crates/tokenscope-executor/tests/ext_compat.rs) |
| Metadata, Group and Member pointers | Initialization, updates, authority rotation and coexistence | [Executor](../crates/tokenscope-executor/tests/ext_pointers.rs) |
| TokenMetadata, TokenGroup and TokenGroupMember | Record contents, update authority, size limits and membership, checked apart from the pointers | [Executor](../crates/tokenscope-executor/tests/ext_pointers.rs) |
| NonTransferable, ImmutableOwner, MintCloseAuthority | Transfer rejection, owner-change denial, close authority and supply precondition | [Executor](../crates/tokenscope-executor/tests/ext_compat.rs) |
| Account closure and reallocation | Lamport reconciliation, close-authority, withheld-fee block, reallocation and rollback | [Executor](../crates/tokenscope-executor/tests/ext_compat.rs) |
| InterestBearingConfig, ScaledUiAmount | Raw-to-display amounts at stated clocks, rate and multiplier updates | [Executor](../crates/tokenscope-executor/tests/ext_compat.rs) |
| Extension compatibility | Selected combinations, account sizing and initialization order | [Executor](../crates/tokenscope-executor/tests/ext_compat.rs) |

See the individual sections for tested interactions and [coverage limits](#not-supported-no-claim-is-made).

## Extension inventory (X25)

Inventory date: 2026-12-15, updated 2026-12-16 for V15. Every row is keyed to this pinned identity. Another ELF,
`spl-token-2022-interface` version or harness revision needs a new inventory.

| Pinned item | Value |
|---|---|
| Program ID | `TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`, loaded as a loader-v3 program |
| ELF | `mollusk-svm-programs-token-2022` 0.16.2, `src/elf/token_2022.so`, SHA-256 `b2a7ce1ea6dfbcbc5ccb0e7f48f7c61dced1a86582d1c7d2e059ac54ed612da4`. The crate header records mainnet-beta slot 347196212 |
| Type numbering and combination rules | `spl-token-2022-interface` 3.1.2 `src/extension/mod.rs` (`ExtensionType`, `check_for_invalid_mint_extension_combinations`) |
| Harness | `MintExt` builders in [`extensions.rs`](../crates/tokenscope-executor/src/extensions.rs) and the Framework tests named below |

Dispositions are separate and do not combine into a score:

| Disposition | Meaning here |
|---|---|
| Supported | A checked-in test exercises the stated behavior on the pinned ELF. Only the stated scope is supported. |
| Unsupported | Framework has no builder or test and makes no claim. The pinned ELF may still process the extension. |
| Prohibited | The interface source or an observed runtime rejection forbids the configuration. The source column says which. |
| Untested | The type exists in the pinned interface and Framework has recorded no observation. |
| Inconclusive | Observations exist but do not establish behavior, or sources disagree. |

These dispositions are inventory labels. A scoped PROFILE-1 declaration, not this table,
decides whether an issuer's assessment is verified, restricted, unsupported, untested,
inconclusive or failed. [Profile specification](specifications/compatibility-profile.md)

| ID | Extension | Side | Disposition | Scope and limits | Evidence |
|---|---|---|---|---|---|
| 1 | TransferFeeConfig | Mint | Supported | Fee arithmetic, authority, epoch delay, harvest, withdrawal | [transfer_fee.rs](../crates/tokenscope-executor/tests/transfer_fee.rs) |
| 2 | TransferFeeAmount | Account | Supported | Withheld amount as derived account state | [transfer_fee.rs](../crates/tokenscope-executor/tests/transfer_fee.rs) |
| 3 | MintCloseAuthority | Mint | Supported | Supply above zero denies closure (`MintHasSupply`, 28), a wrong or unsigned authority is denied, an empty mint closes with its lamports moving to the destination, and rotation and clearing are verified. A mint without the extension cannot close | [ext_compat.rs](../crates/tokenscope-executor/tests/ext_compat.rs) |
| 4 | ConfidentialTransferMint | Mint | Unsupported | Configuration only. A builder initializes the mint with the payer as authority and no auditor key, and a decoder reads authority, auto-approve and whether an auditor key is set ([ext_confidential.rs](../crates/tokenscope-executor/tests/ext_confidential.rs), X23). No confidential transfer, proof or amount is observed | [Not supported](#not-supported-no-claim-is-made) |
| 5 | ConfidentialTransferAccount | Account | Unsupported | The pinned runtime lists the extension only after `ConfigureAccount`, which needs a proof this framework does not generate. A decoder reads public configuration of a synthetic account. Any account carrying it has an unobservable total amount ([S12](specifications/unobservable-amounts.md)) | Same |
| 6 | DefaultAccountState | Mint | Supported | Frozen and initialized defaults, update, thaw, authority rotation and renunciation, and fee and pause compositions | [ext_default_state.rs](../crates/tokenscope-executor/tests/ext_default_state.rs) |
| 7 | ImmutableOwner | Account | Supported | `SetAuthority(AccountOwner)` is denied (`ImmutableOwner`, 34) with a mutable control that succeeds. Also forced on accounts of `NonTransferable` mints. Cannot be added after `InitializeAccount3` | [ext_compat.rs](../crates/tokenscope-executor/tests/ext_compat.rs) |
| 8 | MemoTransfer | Account | Supported | Direct top-level ordering and rollback. A memo CPI at the transfer's stack height is untested | [ext_memo_transfer.rs](../crates/tokenscope-executor/tests/ext_memo_transfer.rs) |
| 9 | NonTransferable | Mint | Supported | Minting and burning are permitted and `TransferChecked` is denied (`NonTransferable`, 37) for any amount. Cannot be added after `InitializeMint2`. Combination with transfer fees is accepted by the runtime | [ext_compat.rs](../crates/tokenscope-executor/tests/ext_compat.rs) |
| 10 | InterestBearingConfig | Mint | Supported | Display amounts at stated clocks and rates, rate update with averaging, rate-authority denial and the prohibited combination. Display is f64: raw integers above 2^53 are not shown exactly | [ext_compat.rs](../crates/tokenscope-executor/tests/ext_compat.rs) |
| 11 | CpiGuard | Account | Supported | Direct, escrow and forwarder CPI paths | [ext_cpi_guard.rs](../crates/tokenscope-executor/tests/ext_cpi_guard.rs) |
| 12 | PermanentDelegate | Mint | Supported | Transfers, burns and escrow custody assumption | [ext_delegates.rs](../crates/tokenscope-executor/tests/ext_delegates.rs) |
| 13 | NonTransferableAccount | Account | Supported | Derived from the mint by the harness | [ext_compat.rs](../crates/tokenscope-executor/tests/ext_compat.rs) |
| 14 | TransferHook | Mint | Supported | Fixture hook only. Two validation-list layouts supported (static counter, literal-seed PDA counter) and seven classified unsupported. Third-party hook programs are not exercised | [ext_transfer_hook.rs](../crates/tokenscope-executor/tests/ext_transfer_hook.rs) |
| 15 | TransferHookAccount | Account | Supported | The `transferring` flag, observed through the fixture hook | [ext_transfer_hook.rs](../crates/tokenscope-executor/tests/ext_transfer_hook.rs) |
| 16 | ConfidentialTransferFeeConfig | Mint | Unsupported | Initializer probed with a placeholder all-zero ElGamal key ([ext_confidential.rs](../crates/tokenscope-executor/tests/ext_confidential.rs), X24). Initialization is observed. No fee behavior is | [Not supported](#not-supported-no-claim-is-made) |
| 17 | ConfidentialTransferFeeAmount | Account | Unsupported | No builder, no test | Same |
| 18 | MetadataPointer | Mint | Supported | Pointer state and authority only | [ext_pointers.rs](../crates/tokenscope-executor/tests/ext_pointers.rs) |
| 19 | TokenMetadata | Mint | Supported | Record contents, update authority, additional keys and immutability on the mint, independent of the pointer. `Emit` is untested | [ext_pointers.rs](../crates/tokenscope-executor/tests/ext_pointers.rs) |
| 20 | GroupPointer | Mint | Supported | Pointer state and authority only | [ext_pointers.rs](../crates/tokenscope-executor/tests/ext_pointers.rs) |
| 21 | TokenGroup | Mint | Supported | Size and maximum size, update authority and immutability. Observed: a group initializes when its pointer names another address | [ext_pointers.rs](../crates/tokenscope-executor/tests/ext_pointers.rs) |
| 22 | GroupMemberPointer | Mint | Supported | Pointer state and authority only | [ext_pointers.rs](../crates/tokenscope-executor/tests/ext_pointers.rs) |
| 23 | TokenGroupMember | Mint | Supported | Member numbering, double-join denial, full and immutable group denials. Member removal has no instruction and is untested | [ext_pointers.rs](../crates/tokenscope-executor/tests/ext_pointers.rs) |
| 24 | ConfidentialMintBurn | Mint | Unsupported | Initializer probed with placeholder values ([ext_confidential.rs](../crates/tokenscope-executor/tests/ext_confidential.rs), X24). Initialization is observed. No mint or burn behavior is | [Not supported](#not-supported-no-claim-is-made) |
| 25 | ScaledUiAmount | Mint | Supported | Raw-to-display truncation toward zero, scheduled multiplier at its effective timestamp (inclusive), non-inverse reverse conversion, authority denial and the prohibited combination | [ext_compat.rs](../crates/tokenscope-executor/tests/ext_compat.rs) |
| 26 | Pausable | Mint | Supported | Transfer, mint and burn policy, pause-authority rotation and renunciation (renouncing while paused leaves the mint permanently paused) | [ext_pausable.rs](../crates/tokenscope-executor/tests/ext_pausable.rs) |
| 27 | PausableAccount | Account | Supported | Derived from the mint by the harness | [ext_compat.rs](../crates/tokenscope-executor/tests/ext_compat.rs) |
| 28 | PermissionedBurn | Mint | Unsupported | Defined by interface 3.1.2, but the pinned ELF rejects its initializer with `InvalidInstruction` (12). The ELF predates the interface | [probe](../crates/tokenscope-executor/tests/ext_compat.rs) |

IDs follow `ExtensionType` order in the pinned interface. `Uninitialized`, `AccountPaddingTest`
and `MintPaddingTest` are padding and test values, not issuer extensions, and are outside this inventory.

### Prohibited configurations

| Configuration | Basis |
|---|---|
| `ScaledUiAmount` with `InterestBearingConfig` | Observed: the pinned runtime rejects `InitializeMint2` with `InvalidExtensionCombination` (51), and the interface rule agrees. [ext_compat.rs](../crates/tokenscope-executor/tests/ext_compat.rs) |
| `ConfidentialTransferFeeConfig` without both `TransferFeeConfig` and `ConfidentialTransferMint` | Observed: the pinned runtime rejects `InitializeMint2` with `InvalidExtensionCombination` (51) alone, with only the fee, and with only the confidential mint, and the interface rule agrees. [ext_confidential.rs](../crates/tokenscope-executor/tests/ext_confidential.rs) |
| `TransferFeeConfig` with `ConfidentialTransferMint` and no `ConfidentialTransferFeeConfig` | Observed: the pinned runtime rejects `InitializeMint2` with `InvalidExtensionCombination` (51), and the interface rule agrees. [probe](../crates/tokenscope-executor/tests/ext_compat.rs) |
| `ConfidentialMintBurn` without `ConfidentialTransferMint` | Observed: the pinned runtime rejects `InitializeMint2` with `InvalidExtensionCombination` (51), and the interface rule agrees. [ext_confidential.rs](../crates/tokenscope-executor/tests/ext_confidential.rs) |

Inconclusive: `NonTransferable` with `ConfidentialTransferMint` and no `ConfidentialMintBurn`. Interface 3.1.2
forbids it, yet the pinned ELF accepts the mint. The sources disagree, so the pair is neither prohibited nor
supported. Treat the interface as newer than the ELF and use the ELF's behavior only for this pinned identity.

The docs example that `NonTransferable` with `TransferFeeConfig` is invalid does not match the interface rule or the
pinned runtime. The runtime accepts the mint. Do not list that pair as prohibited.

## Composition matrix (X26)

Date: 2026-12-15. Pinned identity: the ELF and interface in the [inventory](#extension-inventory-x25).
Control: `ScaledUiAmount` with `InterestBearingConfig`, the one pair expected to fail. The control
also failed in the existing [single-case test](../crates/tokenscope-executor/tests/ext_compat.rs).
Run `cargo test -p tokenscope-executor --test ext_compat x26`.

| Combination set | Disposition | Evidence |
|---|---|---|
| All 66 pairs of the 12 builder-backed mint extensions (TransferFeeConfig, TransferHook, DefaultAccountState, Pausable, PermanentDelegate, NonTransferable, MintCloseAuthority, InterestBearingConfig, ScaledUiAmount, MetadataPointer, GroupPointer, GroupMemberPointer) | 65 accepted, each reporting exactly its two extensions. 1 rejected: `InterestBearingConfig` + `ScaledUiAmount` (`InvalidExtensionCombination`, 51). The runtime result equals the interface rule for every pair | `x26_pairwise_matrix_matches_the_interface_rule_on_the_pinned_runtime` |
| `TransferFeeConfig` + `ConfidentialTransferMint` | Rejected at `InitializeMint2` (51). Prohibited | `x26_probes_without_builders_on_the_pinned_runtime` |
| `NonTransferable` + `ConfidentialTransferMint` | Accepted by the ELF, forbidden by the interface. Inconclusive | Same |
| `ConfidentialTransferMint` alone | Initializer accepted. Configuration decodes (X23). No transfer behavior observed | Same, and `x23_*` |
| `TransferFeeConfig` + `ConfidentialTransferMint` + `ConfidentialTransferFeeConfig` | Initialized with placeholder keys. Initialization only | `x24_interface_only_confidential_rules_match_the_pinned_runtime_on_this_identity` |
| `ConfidentialTransferMint` + `ConfidentialMintBurn`, with and without `NonTransferable` | Initialized with placeholder values. Initialization only. This also shows the pinned ELF accepts `NonTransferable` + `ConfidentialTransferMint` when `ConfidentialMintBurn` is present, as the interface requires | Same |
| `PermissionedBurn` alone | Initializer rejected, `InvalidInstruction` (12) | Same |
| Named combinations in [Extension compatibility](#extension-compatibility-and-configuration-failures) and the 5-extension, fee+hook+default-state+pausable+permanent-delegate mint | Accepted, extension set reported exactly | `valid_combinations_initialize_and_report_exactly_their_extensions` |

Accepted means the mint initialized with the requested set. Acceptance does not show that transfers, fees, hooks or
authorities behave correctly together. Behavior across a pair is supported only where a section above or the
[composition tests](../crates/tokenscope-executor/tests/ext_compat.rs) say so (for example fee with pausable and
hook, memo with CPI, and delegate CPI under CPI Guard).

Untested: every combination of three or more extensions other than the named sets above, mint extensions with different authorities or non-default parameters,
and all confidential extension combinations other than those named above. The `round3` composition test needs the
forwarder fixture. It requires `scripts/build-programs.sh` and was not run for this recording.

### Not yet classified

Any extension added to a newer interface or ELF has no row here. Treat it as untested until an inventory
is recorded for that pinned identity. Combinations beyond the rows above and the [composition
tests](../crates/tokenscope-executor/tests/ext_compat.rs) are untested.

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
nothing; it succeeds after the thaw. A stranger gets `OwnerMismatch` (4) and the account state is unchanged.
Rotation moves the freeze power and strangers cannot rotate it. A mint without a freeze authority, or one
renounced, cannot freeze (`MintCannotFreeze`, 16, not `NoAuthorityExists`), and an account frozen at that point
can never be thawed.

## DefaultAccountState

* A mint initialized with `Frozen` creates frozen token accounts; `MintTo` into one fails (17) and
  changes neither balance nor supply.
* Only the freeze authority can thaw; the account owner gets `OwnerMismatch` (4).
* A transfer needs **both** accounts thawed; the failed attempt leaves state untouched.
* `UpdateDefaultAccountState` changes the default for accounts created afterwards only.
* `Frozen` without a freeze authority fails `InitializeMint2` with `MintCannotFreeze` (16).
* In the escrow, the **vault** starts frozen (setup thaws every other account), so deposits fail (17)
  until `ThawVault`.
* The default can only change while the freeze authority exists. Rotating the authority moves the power
  (the old authority is denied) and renouncing it fixes the default: new accounts are still created
  frozen and can no longer be thawed. An uninitialized default is rejected.
* With `TransferFeeConfig`, a frozen destination blocks the transfer and withholds no fee. With `Pausable`,
  the pause rejects a thawed transfer while freeze and thaw still work.
* Not covered: multisig freeze authorities and freezing the vault or destination by other means.

## Pausable

* `Pause` blocks transfer, mint and burn with `MintPaused` (67) ("paused" log); no partial state change.
  `Resume` restores them. The flag is decoded from the mint.
* Only the pause authority may pause or resume: others get `OwnerMismatch` (4) and the flag is unchanged.
* Observed: pausing twice succeeds; `Approve` and `FreezeAccount` are **not** gated by the pause.
* Pause-authority rotation moves the power in both directions and a stranger cannot rotate it. Renouncing
  while running makes the mint unpausable. Renouncing while paused leaves it permanently paused.
  Closing an empty account is not gated by the pause (observed).
* Not covered: multisig pause authorities.

## TransferHook

Tested with a fixture hook (`programs/demo-hook`) that implements the `spl-transfer-hook-interface`
`Execute` layout with a counter, a reject flag and a `transferring`-flag check. Its validation
account (`ExtraAccountMetaList`) is initialized in the documented TLV layout with one writable counter.
The fixture tests cover successful account resolution, atomic rejection
when required accounts are missing, and the classified validation-list layouts below.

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
* **Validation-list layouts (X06).** `Harness::hook_account_layout` classifies the list as a static
  address, a literal-seed PDA or unsupported. For both supported layouts a transfer invokes the hook, two
  transfers accumulate (2 invocations, last amount 25), and a hook rejection fails with the hook's error and
  leaves balances and the counter unchanged. Seven well-formed variants are unsupported: instruction-data
  seed, account-key seed, account-data seed, external-program PDA, unknown discriminator, read-only
  counter and signer counter. A transfer against each fails and changes no state. A wrong-length list is an
  error. "Unsupported" means the fixture does not resolve the layout. It does not mean Token-2022 rejects
  it, and those tests assert the rollback but no specific error code.
* List resizing and changing the mint's hook program or hook authority are outside the fixture scope. The fixture's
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

## NonTransferable, ImmutableOwner and MintCloseAuthority

Verified on the pinned ELF with owned synthetic mints in `ext_compat.rs` (X15 to X17).

* **NonTransferable:** minting and burning succeed. `TransferChecked` fails with `NonTransferable` (37) for
  amounts 0, 1 and the whole balance, and the account bytes are unchanged. A mint without the extension
  transfers normally. `InitializeNonTransferableMint` after `InitializeMint2` fails.
* **ImmutableOwner:** `SetAuthority(AccountOwner)` fails with `ImmutableOwner` (34) and leaves the account
  bytes unchanged. The same call on a mutable account succeeds, after which the previous owner gets
  `OwnerMismatch` (4). Setting the close authority is still allowed. The extension cannot be added after
  `InitializeAccount3`. Accounts of a `NonTransferable` mint carry it and reject owner changes.
* **MintCloseAuthority:** with supply above zero closure fails with `MintHasSupply` (28). After burning the
  exact supply, a different key gets `OwnerMismatch` (4) and an unsigned correct authority gets
  `MissingRequiredSignature`. The correct authority closes the mint and its full lamport balance moves to the
  destination. Rotation makes the previous authority fail and clearing the authority leaves the mint
  unclosable. A mint without the extension cannot be closed even when empty.

## Account closure and reallocation

Verified in `ext_compat.rs` (X18). Each case compares lamports and token quantities before and after.

* Closing a funded token account fails with `NonNativeHasBalance` (11) and nothing changes. A key other than
  the owner gets `OwnerMismatch` (4). Closing an empty account moves exactly its lamports to the
  destination and the total is conserved. Token balance and supply are untouched.
* After a close authority is set, only that authority can close the account. The owner is denied.
* Withheld transfer fees block closure (`AccountHasWithheldTransferFees`, 35) until harvested. In the test, a
  100 transfer at 10% delivers 90 and withholds 10 and closure succeeds after a harvest.
* `Reallocate` grows the account by the exact requested extension size and moves exactly the rent difference
  from the payer. It allocates space only: the extension is uninitialized until enabled. A non-owner is denied
  (`OwnerMismatch`, 4). A reallocation in a transaction whose later instruction fails rolls back completely.
* Not covered: closing a native-SOL account, reallocation of a mint, and a mint-only extension type on an
  account beyond "rejected" (no error code asserted).

## Display amounts (InterestBearingConfig, ScaledUiAmount)

Verified in `ext_compat.rs` (X19 and X20). Raw integers are the evidence and display strings are the
runtime's `AmountToUiAmount` result at a stated clock. The interface crate returns the same strings.
`Harness::advance_clock` resets the clock when it warps the slot, so the tests set absolute timestamps.

* **InterestBearingConfig:** for 500 bps and raw 1,000,000 at 6 decimals the display is 1, 1.025315,
  1.051271 and 1.105171 at 0, 0.5, 1 and 2 years (31,556,736 seconds per year). After an authorized
  update to 1000 bps at year 1, year 2 displays 1.161834 (the first year is stored as an average of 500).
  At -500 bps year 1 displays 0.951229. Raw balance and supply never change with time. A non-authority
  update is denied (`OwnerMismatch`, 4). The display is computed in f64, so a raw amount above 2^53 cannot
  be shown exactly while the raw integer stays exact.
* **ScaledUiAmount:** display is `trunc(raw * multiplier) / 10^decimals`, truncating toward zero. At 1.5 and
  6 decimals raw 1 shows 0.000001, raw 3 shows 0.000004 (4.5 truncates to 4) and raw 333,333 shows 0.499999.
  The reverse conversion is not an inverse: 0.000004 converts back to raw 2. A scheduled multiplier applies
  inclusively at its effective timestamp. Instructions take raw amounts, so raw 1,000,000 moves exactly
  1,000,000. A zero multiplier and a non-authority update are rejected.
* Not covered: multiplier effective timestamps in the past, interest rates at the `i16` bounds, and
  multi-year accrual beyond two years.

## TokenMetadata, TokenGroup and TokenGroupMember

Verified in `ext_pointers.rs` (X21 and X22) with the metadata and group instructions encoded from the
interface wire format. The pinned program accepts or rejects each one. Records are allocated by the
program on initialization and the mint must already hold the lamports for its new size. An under-funded
growth is a rent-state panic in the harness, so it is untested as a denial.

* **TokenMetadata:** name, symbol, URI, mint and update authority are decoded exactly. The metadata update
  authority is independent of the pointer and mint authorities: the payer, which holds both, is denied
  (`IncorrectUpdateAuthority`, 901952960). Moving or clearing the pointer leaves the record unchanged.
  Additional keys are added, replaced in place and removed. Removing a missing key fails
  (`KeyNotFound`, 901952962) unless idempotent. Initialization denials: wrong mint authority (901952959),
  second initialization (`ExtensionAlreadyInitialized`, 22) and a mint without a `MetadataPointer`
  (`InvalidExtensionCombination`, 51). A cleared update authority makes the record immutable (901952961).
* **TokenGroup and TokenGroupMember:** size and maximum size are exact integers, including a maximum of
  `u64::MAX`. Members are numbered 1, 2, 3 and the group size follows. A full group denies a join
  (`SizeExceedsMaxSize`, 3406457177) and lowering the maximum below the size is denied
  (`SizeExceedsNewMaxSize`, 3406457176). Wrong update or mint authorities, a second join, an immutable
  group (3406457178), a mint without the matching pointer (51), a non-group target and a mint as its own
  member (3406457181) are all denied with unchanged records.
* **Pointer resolution is separate.** Observed: the pinned program initializes a group or member whose
  pointer names another address, and a group may join another group. These are recorded observations, not
  endorsements. The records stay unchanged when the pointer moves.
* Not covered: `Emit`, member removal (no instruction), and any metadata or group use through a program
  other than Token-2022.

## Pointer extensions (MetadataPointer, GroupPointer, GroupMemberPointer)

* Mint pointer extensions store an update authority and a target account address on the mint.
  Scope boundary: these tests cover pointers and update authorities only. The metadata and group records
  are verified separately in the [section above](#tokenmetadata-tokengroup-and-tokengroupmember).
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
* `MintCloseAuthority`: see [the lifecycle section](#nontransferable-immutableowner-and-mintcloseauthority).

## Escrow correctness and authorization (adapter tests, both flavors)

Substituting the mint (7), vault (4), token program (6) or vault authority (4), re-initializing the
escrow (1) and withdrawing as a non-depositor (5) are rejected with `EscrowError` codes and no state
change; repeated withdrawals are zero-amount no-ops; deposits and withdrawals at `u64::MAX` do not overflow.

## Not supported (no claim is made)

Confidential transfers and their fees, `PermissionedBurn`, native-SOL account closure, `Emit` and member
removal for metadata and groups, third-party transfer-hook programs, and any extension interaction not named
above. Each is Unsupported or Untested in the [inventory](#extension-inventory-x25).

## Version, platform and feature scope (D10)

Evidence date: 2026-12-15. Support statements in this page are valid only for the identity below. Another entry
needs its own inventory, composition matrix and dated evidence, so these results do not carry over to it.

| Scope item | Recorded value | Evidence state |
|---|---|---|
| Token-2022 ELF | `mollusk-svm-programs-token-2022` 0.16.2, SHA-256 `b2a7ce1e...612da4` | Pinned by `Cargo.lock` and `=0.16.2` requirements |
| Interface rules | `spl-token-2022-interface` 3.1.2, which is newer than the ELF (see PermissionedBurn and the NonTransferable + ConfidentialTransferMint pair) | Pinned by `Cargo.lock` |
| Execution engine | `mollusk-svm` 0.16.2, debug test profile, `mollusk-svm-programs-token-2022` feature `extensions` | Pinned |
| Compiler | Rust 1.99.0 (`b940084d7`), [toolchain file](../rust-toolchain.toml) | Pinned |
| macOS arm64 (Darwin) | Extension tests without SBF fixtures, local run 2026-12-16: `ext_compat` 31 of 32, `ext_cpi_guard` 4, `ext_default_state` 15, `ext_delegates` 7, `ext_memo_transfer` 8, `ext_multisig` 8, `ext_pausable` 9, `ext_pointers` 19, `transfer_fee` 18. The one `ext_compat` failure is the fixture-dependent round 3 test | Observed locally |
| macOS arm64, SBF-fixture tests | `ext_cpi_forwarder` (13), `ext_transfer_hook` (13) and `round3_extensions_compose_pointers_fees_memo_and_cpi_guard` need the built fixtures. They were not run in the 2026-12-16 session because Anza platform-tools v1.58 is absent and the fixtures were not built. The X06 results above come from the framework-19 session that built them | Not measured in this session |
| Linux x86-64 (Ubuntu 24.04) | [Run 49909578526](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49909578526) at `517d5d4`, 2026-12-16 UTC, with built fixtures: `ext_compat` 33, `ext_cpi_forwarder` 13, `ext_cpi_guard` 4, `ext_default_state` 15, `ext_delegates` 7, `ext_memo_transfer` 8, `ext_multisig` 8, `ext_pausable` 9, `ext_pointers` 19, `ext_transfer_hook` 13, `transfer_fee` 18, all passed | Measured on hosted CI |
| Other OS or architecture | None | Unmeasured |
| `sbf-coverage` feature | Opt-in, exercised only by `ext_memo_transfer` in CI. Not part of the support statements | Out of scope |
| Local Agave validator or mainnet | Not used for the extension rows | Out of scope |

Rules:

* A row in the [inventory](#extension-inventory-x25) is supported only with its listed scope on the identity above.
* Statements about transfer hooks and CPI forwarding apply to the checked-in fixture programs, built by the pinned
  [fixture workflow](toolchain.md#fixture-output-contract), and to no other program.
* The inventory is not an issuer assessment. Declaring an issuer policy and scoped dispositions belongs to
  [PROFILE-1](specifications/compatibility-profile.md).

## Versioned support matrix (V15)

Matrix date: 2026-12-16. It restates the inventory, the composition matrix and the section evidence above
for one exact identity and adds nothing the tests do not show. A different ELF, interface, engine, compiler
or host is a different row and starts as untested.

| Identity item | Value | Evidence |
|---|---|---|
| Token-2022 ELF | `mollusk-svm-programs-token-2022` 0.16.2, SHA-256 `b2a7ce1e...612da4` | Cargo pin and `tokenscope doctor` |
| Interface rules | `spl-token-2022-interface` 3.1.2 (newer than the ELF) | Cargo pin |
| Engine | `mollusk-svm` 0.16.2, debug profile | Cargo pin |
| Compiler | Rust 1.99.0 | [toolchain file](../rust-toolchain.toml) |
| Host measured | macOS (Darwin) arm64 | Local run 2026-12-16 |
| Host measured | Linux x86-64 (Ubuntu 24.04) | [Hosted run 49909578526](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49909578526) at `517d5d4`, including the SBF-fixture tests |
| Host not measured | Every other operating system and architecture | None |

Evidence state: **Measured** means the tests are merged to `main` and passed on the hosts above. **Unsupported**
means no support is claimed. **Not measured** means no test exists for the row. None of these states is an owner
acceptance of the implementing task; acceptance is recorded separately, and this page does not record it.

| Extension or combination | Expected result on this identity | Expected rejection | Evidence state |
|---|---|---|---|
| TransferFeeConfig, withheld fees, harvest and withdrawal | Fee arithmetic, 2-epoch delay, authority control | `OwnerMismatch` 4, `TransferFeeExceedsMaximum` 30, `FeeMismatch` 32, `NoAuthorityExists` 29 | Measured |
| Freeze and thaw, DefaultAccountState | Lifecycle, rotation, renunciation, fee and pause compositions | `AccountFrozen` 17, `MintCannotFreeze` 16, `OwnerMismatch` 4 | Measured |
| Pausable | Transfer, mint and burn gated, authority rotation and renunciation | `MintPaused` 67, `OwnerMismatch` 4 | Measured |
| TransferHook (fixture hook) | Two layouts resolve, seven classified unsupported | Hook `Custom(100)`, `NotEnoughAccountKeys`, unchanged state | Measured. Fixture tests passed on hosted Linux; not re-run on macOS on 2026-12-16 |
| CPI Guard, Memo, Delegates, PermanentDelegate, Multisig | As in the sections above | `CpiGuard*` 41 to 47, `NoMemo` 36, `OwnerMismatch` 4 | Measured. Fixture tests passed on hosted Linux; not re-run on macOS on 2026-12-16 |
| Pointers (metadata, group, member) | Initialization, update, rotation, coexistence | `OwnerMismatch` 4, `NoAuthorityExists` 29 | Measured |
| NonTransferable | Mint and burn permitted, transfer denied | `NonTransferable` 37 | Measured (X15) |
| ImmutableOwner | Owner change denied, mutable control succeeds | `ImmutableOwner` 34 | Measured (X16) |
| MintCloseAuthority | Closes at zero supply with the authority | `MintHasSupply` 28, `OwnerMismatch` 4 | Measured (X17) |
| Account closure and reallocation | Lamport-conserving closure, exact reallocation, rollback | `NonNativeHasBalance` 11, `AccountHasWithheldTransferFees` 35 | Measured (X18) |
| InterestBearingConfig | Display amounts at stated clocks and rates | `OwnerMismatch` 4 | Measured (X19) |
| ScaledUiAmount | Truncating display conversion, scheduled multiplier | `OwnerMismatch` 4, zero multiplier rejected | Measured (X20) |
| TokenMetadata | Record contents and update authority apart from the pointer | 901952959 to 901952962, 22, 51 | Measured (X21) |
| TokenGroup, TokenGroupMember | Size limits, numbering, immutability | 3406457176 to 3406457181, 22, 51 | Measured (X22) |
| All 66 pairs of the 12 builder-backed mint extensions | 65 accepted, 1 rejected | `InvalidExtensionCombination` 51 | Measured |
| Combinations of three or more extensions beyond the named sets | Untested | Not applicable | Not measured |
| Confidential transfer extensions, `PermissionedBurn` | Unsupported for behavior. Mint configuration decodes (X23). Initialization and combination rules observed (X24) | `InvalidExtensionCombination` 51 for the three interface-only rules, `InvalidInstruction` 12 for `PermissionedBurn` | Measured for configuration and initialization only. Unsupported for transfers, fees, mint and burn |

Official constraints tracked. These come from `check_for_invalid_mint_extension_combinations` in interface
3.1.2 and are compared with the runtime in the composition matrix:

| Constraint (interface 3.1.2) | Runtime on the pinned ELF |
|---|---|
| `ScaledUiAmount` with `InterestBearingConfig` is invalid | Rejected, 51. Interface and runtime agree |
| `TransferFeeConfig` with `ConfidentialTransferMint` needs `ConfidentialTransferFeeConfig` | Rejected, 51. Agree |
| `ConfidentialTransferFeeConfig` needs both `TransferFeeConfig` and `ConfidentialTransferMint` | Rejected, 51. Agree (X24) |
| `ConfidentialMintBurn` needs `ConfidentialTransferMint` | Rejected, 51. Agree (X24) |
| `NonTransferable` with `ConfidentialTransferMint` needs `ConfidentialMintBurn` | ELF accepts. Inconclusive |
| `NonTransferable` with `TransferFeeConfig` is not forbidden | ELF accepts. The Solana docs example calling it invalid does not match |

Stale statements corrected in this revision: the freeze-authority and pause-authority "not covered" lines
(framework-18), the TransferHook scope that predates the classified layouts (framework-19), and the
"untested" and "unsupported" labels for NonTransferable, ImmutableOwner, MintCloseAuthority, interest
accrual, UI-amount behavior, TokenMetadata and TokenGroup, which the framework-20 and framework-21 tests now cover.

Corrected on 2026-12-17: rows X15 to X22 no longer read as pending, because their pull requests are merged, and
Linux x86-64 is recorded as measured. The 2026-12-16 macOS observations above are unchanged.

## Version caveat

These results apply to the bundled ELF under the pinned harness. Re-run the
relevant tests against another build before using these observations for it.
[Toolchain and runtime verification](toolchain.md)
