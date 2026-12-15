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
