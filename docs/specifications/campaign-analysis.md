# Campaign analysis: observed coverage, stateful chains and differential comparison

Additive. No existing schema or API changed. Views follow [capability surfaces](capability-surfaces.md): one JSON object
with `schema` and `schema_version` 1, plus a text view that is not a stable format.

| Schema | Rust | Produced by |
|---|---|---|
| `tokenscope.campaign-coverage` | `tokenscope_model::campaign_analysis::CampaignCoverage::{from_campaign, to_json, render}` | a campaign whose runs carry `trace.instruction_coverage` |
| `tokenscope.differential-comparison` | `DifferentialComparison::{compare, to_json, render}` | two saved campaigns |
| `tokenscope.stateful-chain` | `StatefulChain::{to_json, render}`, executed by `tokenscope_core::chain::run_chain` | a chain plan (balance carried) |
| `tokenscope.session-chain` | `SessionChain::{to_json, render}`, executed by `chain::run_session_chain` | links in one persistent generic-SBF session (full account state carried) |

Examples from real runs of the owned programs are in `fixtures/campaign-analysis/`.

## Observed coverage

`EscrowAdapter::with_observed_coverage(limit)` (feature `sbf-coverage` on `tokenscope-adapter` and `tokenscope-core`)
attaches the executed SBF instruction locations to each trace as the existing `InstructionCoverageObservation`. A run
without collection has no record, and the view calls it `unavailable`, never zero. A run that hit its limit is
`truncated` and is not counted. `status` is `observed` (every run), `partial` or `unavailable`. **No denominator is
established**: the view never reports a percentage.

`Engine::with_observed_coverage(limit)` makes every built-in escrow run collect coverage, including through
`run_campaign_checked`. `observed::observing_engine(target, dir, limit)` builds a registered-adapter engine for one target.
An `EscrowAdapter` registers under both escrow target IDs, so one registered engine holds one observing flavor.

`GenericSbfAdapter::with_observed_coverage(limit)`, `GenericSbfSession::deploy_observed(config, limit)` and
`observed_coverage()` collect locations for every program in a generic session (the share ledger included), and
`GenericBatchOutput.instruction_coverage` carries them (absent = unavailable).

### What each adapter collects

| Adapter | Collected when | What | Absent means |
|---|---|---|---|
| Built-in escrow (`EscrowAdapter`, both flavors) | `with_observed_coverage(limit)`, or `Engine::with_observed_coverage` | Executed SBF instruction locations of every program the run loaded: the escrow, Token-2022 and, when used, the demo hook. Per program ID and ELF digest. A session (`EscrowSession::into_trace`) reports the whole session. | unavailable |
| Generic SBF (`GenericSbfAdapter`, `GenericSbfSession`) | `with_observed_coverage(limit)` or `deploy_observed` | The same, for every program the session deployed, `extra_programs` included. In `GenericBatchOutput.instruction_coverage` and on the trace. | unavailable |
| Share ledger | Through the generic adapter (it is a generic SBF target) | The ledger program's locations, plus any program deployed beside it. | unavailable |

Locations are instruction indices that executed. Native programs without an SBF ELF are not observed. A run that
reached its limit is `truncated`. No adapter reports a denominator.

## Chains

`run_chain(engine, &[ChainStep { target, scenario }])` runs the links in order. Link *n+1* starts with the depositor
balance observed at the end of link *n*, whatever target it ran on. A link that cannot be set up, has no trace or ends
with a zero balance stops the chain, and `stopped` says why. Every link starts a fresh harness, and the JSON says so. The
record is deterministic: the same plan gives an equal record and ID.

`run_session_chain(&mut GenericSbfSession, &[SessionStep])` runs the links in **one persistent harness**, so every tracked
account's full raw state, not only a balance, is the next link's starting state. Each link records the SHA-256 of the
state when it started and when it ended, and `state_carried` says the start equals the previous end. Programs of several
targets share the session through the config's `extra_programs`. This is for generic SBF targets.

**Built-in escrows, full state:** `EscrowAdapter::open_session(&scenario)` builds the mint, extensions, accounts and
initialized escrow once. `EscrowSession::run_actions` runs batches against them, and `state_digest()` is a SHA-256 over
every account the escrow involves (mint, state, vault, depositor, destination, attacker, issuer, delegate and other-mint
accounts, payer, hook accounts: address, lamports, owner, executable flag, data digest). `run_escrow_session_chain`
records the digest at the start and end of every link, as the generic session chain does, and the same
`tokenscope.session-chain` view applies. State stays bound to one program ID, so a chain does not move state between the
vulnerable and the corrected escrow. The balance-only `run_chain` remains for chains across targets.

**Superseded limit (now solved for one escrow target):** state is not carried between escrow links beyond the balance. The escrow adapter builds its
mint, token accounts and PDA vault inside one `run_loaded` call and cannot continue an existing harness, and the escrow
state and vault are bound to one program ID, so no state transfers between the vulnerable and the corrected escrow.
Carrying full state there needs a session API in the escrow adapter that does not exist.

## Differential comparison

Runs are paired by **content identity** (`content_identity(&Scenario)`, `cx_` + 16 hex of seed, mint, initial balance,
extensions and actions, excluding name and target), and the name stays a label (`case`, with `right_name` when the other
side used another name). A scenario present on one side only is `only_left` or `only_right`: nothing is guessed from
names. Runs that share one content identity on a side pair in order (the *n*-th with the *n*-th), every such entry says
`duplicate_content: true`, and a surplus run is `only_left` or `only_right`. Each entry also says which invariants were
violated on each side, which final-state fields differ (`null` when either state is unavailable) and a location
comparison: `unavailable`, `incomparable` (no shared binary) or `compared` (only within binaries with the same program ID
and ELF digest, with the unmatched count stated). The comparison executes nothing and its ID `dc_…` is a hash of its
inputs, so equal inputs give equal bytes.

## Measured on the owned escrows (before and after)

Vulnerable escrow, 38 candidates (the 14 built-in scenarios plus 24 generated with seed 7), picks scored on the union of
locations their runs actually executed. Before: choose by input dimensions alone (`select` with every observation
unavailable). After: choose by real observed locations. Locations are instruction indices, not a share of the program.

| Picks | All binaries, before → after | Escrow program only, before → after |
|---|---|---|
| 3 | 5099 → 5123 | 832 → 846 |
| 5 | 5140 → 5154 | 839 → 853 |
| 8 | 5140 → 5154 | 839 → 853 |

The 38 candidates reach 5154 locations together, so observed selection reaches everything the pool can reach with 5
picks, and dimension selection misses 14. The improvement is small in absolute terms because the Token-2022 program
dominates the counts. One fixture pair, one seed and three budgets: it is not a claim about other programs or seeds.
Reproduce with `cargo test -p tokenscope-core --features sbf-coverage --test campaign_analysis -- --nocapture`.
