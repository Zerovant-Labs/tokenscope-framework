# Framework dependency review

Review dated 2026-12-15. This review concerns Framework's committed lockfiles and pinned Rust 1.99.0 stable host graph. Master R09's accepted composed audit policy is the upstream disposition. [Master stable-host rationale](https://github.com/Zerovant-Labs/tokenscope/blob/99339396d79cbbe2601b8a92f0a85b234a34a6ac/docs/dependency-review.md#dependency-audit)

## R10 · Dalek and crypto-bigint

| Locked crate and path | Upstream remediation and graph compatibility | Residual risk and review trigger |
| --- | --- | --- |
| `curve25519-dalek` 4.1.3 through `solana-address` 2.9.0 and `solana-curve25519` 4.0.1 | RustSec fixes the affected AVX-512 backend in Dalek 5.1.0. Both locked Solana manifests require the 4.1 series. A patched Dalek release needs those upstream constraints to change. | RustSec lists stable compilation as a workaround for this locked version. Framework retains the existing scoped CI exception for an unmodified Rust 1.99.0 stable build. Nightly x86-64 builds can have different backend eligibility. Reassess on a compiler, backend, Dalek or Solana dependency change. |
| `crypto-bigint` 0.5.5 through `elliptic-curve` 0.13.8, `k256` 0.13.4 and `solana-secp256k1-recover` 3.3.0 | RustSec records the first fix in 0.7.6 and recommends 0.7.9 or later following yanks. The locked elliptic-curve manifest requires the 0.5 series. A patched release requires a compatible upstream elliptic-curve/k256 stack. | Secret-dependent use of the affected operations carries a timing risk. Framework retains the existing project audit disposition for its scoped pinned graph. Reassess for new secret-handling paths, runtime changes or a compatible fixed upstream release. |

Verified the reverse edges with `cargo tree --locked --offline` and checked
the locked crates' manifests. With cargo-audit 0.23.0 and RustSec advisory
database revision `94bf588e60c2b4779286058de56a44d65725d6ec`, the plain host
audit under the repository configuration reports the Dalek advisory and four
unmaintained warnings. The host lock SHA-256 is
`c61b81beb96f0809336b50bf4fd9b6c3238ea6c5bf13df22ed85c47d7e652e69`.
The stable-host exception remains owned by the existing workflow. [Dalek advisory](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) · [crypto-bigint advisory](https://rustsec.org/advisories/RUSTSEC-2026-0387.html) · [Audit configuration](../.cargo/audit.toml) · [Stable host check](../.github/workflows/ci.yml)

Re-evaluation 2026-12-19 against crates.io, with the locked graph unchanged (Dalek 4.1.3, crypto-bigint 0.5.5, Mollusk
0.16.2). Candidate versions: `curve25519-dalek` 5.1.0 (released 2026-11-29, Rust 1.85, within the 1.99.0 toolchain),
`crypto-bigint` 0.7.12, `elliptic-curve` 0.14.3, `k256` 0.14.0, `solana-address` 2.10.0, `mollusk-svm` 0.18.1. None is
adoptable by a Framework-only change:

- Dalek: the latest stable `solana-curve25519` is still 4.0.1 and requires `curve25519-dalek` `^4.1.3`, so Dalek 5.1.0
  cannot enter the graph while the Solana runtime crates stay on the 4.x line. `solana-address` 2.10.0 lists no Dalek
  dependency, but the locked path through `solana-curve25519` remains, so moving `solana-address` alone does not remove it.
  Mollusk 0.18.1 would move the whole runtime to Agave 4.4.x, a runtime change that is a separate decision (the pinned
  product runtime is 0.16.2 and the comparison runtime 0.13.4).
- crypto-bigint: `solana-secp256k1-recover` 3.3.0 still requires `k256` `^0.13.0`, which pins `crypto-bigint` 0.5. The fixed
  0.7.x line is reachable only through `k256` 0.14 and `elliptic-curve` 0.14, which the locked Solana crates do not accept.

Applicability is unchanged from the table above. This re-evaluation read upstream manifests and versions; `cargo-audit` was
not re-run on this host (not installed), so the audit finding set is the one recorded above. **Residual-risk disposition
dated 2026-12-19:** accepted for the scoped, pinned graph. Review again when `solana-curve25519` or
`solana-secp256k1-recover` releases a version that accepts Dalek 5 or `k256` 0.14, or at the next Solana runtime upgrade.

## R12 · Detached dependency scopes

Framework owns the following detached locks. Counts include workspace and
external package entries. The stable host audit remains a separate gate.

| Lock | Entries | Reviewed disposition |
| --- | ---: | --- |
| [Fuzz](../fuzz/Cargo.lock) | 357 | Detached harness and engine-enabled targets. Dalek 4.1.3 remains reported. The four unmaintained warnings match the host. Stable replay and the existing fuzz smoke have their own coverage. |
| [Anchor demo](../demo/escrow-anchor/Cargo.lock) | 429 | Detached Anchor fixture and test inputs. Dalek 4.1.3 remains reported and `ecdsa` 0.17.0 is reported as yanked. Its earlier advisory is withdrawn (see below). The four shared unmaintained warnings and the Anchor-only `ansi_term` warning remain visible. |
| [Escrow fixture](../programs/demo-escrow/Cargo.lock) | 25 | Native fixture lock, audited by the on-chain step. |
| [Forwarder fixture](../programs/demo-forwarder/Cargo.lock) | 21 | Native fixture lock, audited by the on-chain step. |
| [Hook fixture](../programs/demo-hook/Cargo.lock) | 21 | Native fixture lock, audited by the on-chain step. |
| [Share-ledger fixture](../programs/demo-share-ledger/Cargo.lock) | 21 | Native fixture lock, audited by the on-chain step. R11 records a passing hosted check. |

The detached step uses cargo-audit 0.23.0 with advisory and registry index
fetching enabled for each lock. It prints the audit reports, including
available yank results, and accepts a clean audit or only the specifically
reviewed findings for that lock digest. Changed locks with a residual
finding, additional vulnerabilities and audit failures require review. The
existing repository crypto-bigint setting remains in effect and the R10
risk remains recorded. The stable-host Dalek override is local to the
existing host step. [Framework audit workflow](../.github/workflows/ci.yml) · [Accepted R11 check](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49263376311) · [Anchor-only warning](https://rustsec.org/advisories/RUSTSEC-2021-0139.html)

The first hosted detached audit reported `RUSTSEC-2026-0675` in the Anchor
lock. The advisory affects P-521 and other ECDSA curves with non-byte-aligned
orders. An all-target locked reverse tree found one consumer of `ecdsa`
0.17.0, `k256` 0.14.0, reached through the secp256k1 recovery syscall in
the demo's LiteSVM development dependency. The locked graph contains no
`p521` package. The reviewed disposition applies to this exact detached
lock. RustCrypto fixed the issue in `ecdsa` 0.17.1. The dependency owner
should evaluate a locked upgrade and rerun the Anchor fixture checks in a
dependency change. Reassess immediately if the locked graph or curve usage
changes.

Update 2026-12-17: the paragraph above records the first hosted report. RustSec marks `RUSTSEC-2026-0675`
withdrawn as of 2026-12-15, and the hosted audit at Framework `517d5d4`
([run 49909578526](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49909578526)) no longer
reports it. That run still reports `ecdsa` 0.17.0 as yanked, and the lock is unchanged. The withdrawal is not
evidence that 0.17.0 behaves correctly: the upstream fix is still in 0.17.1. The workflow's reviewed set still
lists the withdrawn ID; it has no effect while the audit does not report it. [First hosted report](https://github.com/Zerovant-Labs/tokenscope-framework/actions/runs/49479422082) · [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0675.html) · [RustCrypto changelog](https://github.com/RustCrypto/signatures/blob/master/ecdsa/CHANGELOG.md#0171-2026-12-09)

## R13 · Stable host warnings and tool installation

The current host report contains four permitted unmaintained warnings. The
audit still reports each warning. Framework dependency maintainers own
review of the affected edges.

| Locked dependency | RustSec source | Scope and upstream owner | Review trigger |
| --- | --- | --- | --- |
| `bincode` 1.3.3 | [RUSTSEC-2025-0141](https://rustsec.org/advisories/RUSTSEC-2025-0141.html) | Runtime serialization through Mollusk and Solana crates. Mollusk and Agave own the serialization migration. | A runtime upgrade changes the required serialization version or a maintained upstream path becomes available. |
| `derivative` 2.2.0 | [RUSTSEC-2024-0388](https://rustsec.org/advisories/RUSTSEC-2024-0388.html) | Build-time proc macro through Arkworks 0.4 and Poseidon. Arkworks and Agave own the consuming paths. | The pinned Poseidon or Arkworks version changes, or an advisory changes classification. |
| `libsecp256k1` 0.7.2 | [RUSTSEC-2025-0161](https://rustsec.org/advisories/RUSTSEC-2025-0161.html) | Agave's `solana-syscalls` 4.3.2 path. Agave owns the syscall migration. | A syscall/runtime update replaces the dependency or an advisory changes classification. |
| `paste` 1.0.15 | [RUSTSEC-2024-0436](https://rustsec.org/advisories/RUSTSEC-2024-0436.html) | Build-time proc macro through Arkworks 0.4 and 0.5, including Poseidon and BN254. Arkworks and the consuming Solana crates own the migration. | All pinned Arkworks paths can move to a maintained macro dependency, or an advisory changes classification. |

The checked-in host, fuzz and Anchor locks select Serde 1.0.230. The
historical source-install log separately reports yanked Serde-family 1.0.229
versions. Tool installers resolve their own lockfiles. Keep installer
warnings with the tool version and install event, and keep shipped dependency
claims with the composed product lock under Master ownership. The Framework
review used the current locked graph and did not rerun the historical
installation. [Historical installer receipt](https://github.com/Zerovant-Labs/tokenscope/blob/99339396d79cbbe2601b8a92f0a85b234a34a6ac/docs/release-candidate.md) · [Toolchain prerequisites](toolchain.md)
