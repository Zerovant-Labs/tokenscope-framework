//! A real two-runtime comparison on one checked-in fixture (SM-F03).
//!
//! The fixture is the owned share-ledger program (`demo_share_ledger_{corrected,faulty}.so`, verified
//! against `fixtures/SHA256SUMS`). The same five cases run on the pinned product runtime (Mollusk
//! 0.16.2) in this process and on Mollusk 0.13.4 in the isolated workspace `runtimes/mollusk-0.13`
//! (its own lockfile, nothing shared with the product graph). Each case is related with
//! `tokenscope_model::runtime_comparison`. The two runtimes differ in version and lock, so every
//! comparison is `incomparable`: equal outcomes are recorded as observations, never as parity.
//!
//! Ignored by default because it builds the second workspace. Run with
//! `cargo test -p tokenscope-adapter --test runtime_comparison_real -- --ignored --nocapture`.
//! Set `TOKENSCOPE_COMPARISON_EVIDENCE` to a path to keep the evidence document.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};
use solana_pubkey::Pubkey;
use tokenscope_executor::Harness;
use tokenscope_model::runtime_comparison::{CrossRuntimeComparison, compare_outcomes};
use tokenscope_model::runtime_identity::RuntimeIdentity;
use tokenscope_model::trace::evidence_sha256;

const CASES: &[(&str, u8, u8)] = &[
    ("mint-mode0-amount5", 0, 5),
    ("mint-mode1-amount5", 1, 5),
    ("mint-mode1-amount16", 1, 16),
    ("amount-zero-rejected", 0, 0),
    ("amount-over-limit-rejected", 1, 17),
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn digest_of(path: &Path) -> String {
    evidence_sha256(&std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
}

/// The digest `fixtures/SHA256SUMS` records for `name`.
fn recorded_digest(name: &str) -> String {
    let sums = std::fs::read_to_string(root().join("fixtures/SHA256SUMS")).unwrap();
    sums.lines()
        .find_map(|l| {
            let (digest, file) = l.split_once(char::is_whitespace)?;
            (file.trim() == name).then(|| digest.to_string())
        })
        .unwrap_or_else(|| panic!("{name} not in fixtures/SHA256SUMS"))
}

/// Run the cases on the pinned product runtime: `(outcome, issued, reported, compute_units)`.
fn run_pinned(elf: &[u8]) -> Vec<(String, u64, u64, u64)> {
    let program = Pubkey::new_from_array([7; 32]);
    let (issued, reported) = (
        Pubkey::new_from_array([1; 32]),
        Pubkey::new_from_array([2; 32]),
    );
    let mut results = Vec::new();
    for &(_, mode, amount) in CASES {
        let mut harness = Harness::new();
        harness.load_program(&program, elf);
        harness.set_account(&issued, &program, &[0; 8], Some(1_000_000), false);
        harness.set_account(&reported, &program, &[0; 8], Some(1_000_000), false);
        let ix = solana_instruction::Instruction::new_with_bytes(
            program,
            &[mode, amount],
            vec![
                solana_instruction::AccountMeta::new(issued, false),
                solana_instruction::AccountMeta::new(reported, false),
            ],
        );
        let report = harness.execute_logged(&ix);
        let balance = |key: &Pubkey| {
            let store = harness.context().account_store.borrow();
            u64::from_le_bytes(store[key].data[..8].try_into().unwrap())
        };
        match report.error {
            None => results.push((
                "success".to_string(),
                balance(&issued),
                balance(&reported),
                report.compute_units,
            )),
            Some(error) => results.push((error, 0, 0, report.compute_units)),
        }
    }
    results
}

fn pinned_identity(harness: &Harness) -> RuntimeIdentity {
    let mut features = harness.svm_feature_identity();
    features.extend([
        "solana-program-runtime@4.3.2".to_string(),
        "solana-sbpf@0.23.0".to_string(),
    ]);
    let features: Vec<&str> = features.iter().map(String::as_str).collect();
    let lock = digest_of(&root().join("Cargo.lock"));
    RuntimeIdentity::new("mollusk-svm", "0.16.2", &features, Some(&lock)).unwrap()
}

#[test]
#[ignore = "builds the isolated Mollusk 0.13.4 workspace"]
fn the_share_ledger_fixture_is_compared_across_two_real_runtimes() {
    let second = root().join("runtimes/mollusk-0.13");
    let second_lock = digest_of(&second.join("Cargo.lock"));
    let output = Command::new("cargo")
        .args(["build", "--locked", "--release", "--quiet"])
        .current_dir(&second)
        .status()
        .expect("cargo");
    assert!(
        output.success(),
        "the isolated workspace did not build with --locked"
    );
    let runner = second.join("target/release/tokenscope-runtime-mollusk-013");

    let mut evidence_fixtures = Vec::new();
    let mut incomparable = 0;
    for flavor in ["corrected", "faulty"] {
        let name = format!("demo_share_ledger_{flavor}.so");
        let elf_path = std::env::var_os("TOKENSCOPE_PROGRAM_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| root().join("target/sbf-programs"))
            .join(&name);
        let elf = std::fs::read(&elf_path).unwrap_or_else(|e| {
            panic!(
                "{}: {e} (run scripts/build-programs.sh)",
                elf_path.display()
            )
        });
        let elf_digest = evidence_sha256(&elf);
        assert_eq!(
            elf_digest,
            recorded_digest(&name),
            "{name} differs from SHA256SUMS"
        );

        let run = Command::new(&runner)
            .arg(&elf_path)
            .output()
            .expect("runner");
        assert!(
            run.status.success(),
            "runner failed: {}",
            String::from_utf8_lossy(&run.stderr)
        );
        let second_out: Value = serde_json::from_slice(&run.stdout).expect("runner JSON");
        let features: Vec<&str> = second_out["runtime"]["features"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_str().unwrap())
            .collect();
        let second_id = RuntimeIdentity::new(
            second_out["runtime"]["name"].as_str().unwrap(),
            second_out["runtime"]["version"].as_str().unwrap(),
            &features,
            Some(&second_lock),
        )
        .unwrap();
        assert_eq!(second_id.version, "0.13.4");

        let pinned = Harness::new();
        let first_id = pinned_identity(&pinned);
        assert_eq!(first_id.version, "0.16.2");
        let first = run_pinned(&elf);

        let mut cases = Vec::new();
        for (i, &(label, ..)) in CASES.iter().enumerate() {
            let theirs = &second_out["cases"][i];
            assert_eq!(theirs["case"], label);
            let observed = |outcome: &str, issued: u64, reported: u64| {
                format!("{outcome}|issued={issued}|reported={reported}")
            };
            let (a, b) = (
                observed(&first[i].0, first[i].1, first[i].2),
                observed(
                    theirs["outcome"].as_str().unwrap(),
                    theirs["issued"].as_u64().unwrap(),
                    theirs["reported"].as_u64().unwrap(),
                ),
            );
            let comparison = compare_outcomes((&first_id, &a), (&second_id, &b));
            match &comparison {
                CrossRuntimeComparison::Incomparable { differences } => {
                    incomparable += 1;
                    assert!(differences.contains(&"version".to_string()));
                    assert!(differences.contains(&"lock".to_string()));
                }
                other => panic!("two different runtimes must be incomparable: {other:?}"),
            }
            cases.push(json!({
                "case": label,
                "pinned_0_16_2": {"observed": a, "compute_units": first[i].3},
                "mollusk_0_13_4": {"observed": b, "compute_units": theirs["compute_units"]},
                "observed_equal": a == b,
                "comparison": serde_json::to_value(&comparison).unwrap(),
            }));
        }
        evidence_fixtures.push(json!({
            "fixture": name,
            "fixture_sha256": elf_digest,
            "cases": cases,
        }));
    }

    let pinned = Harness::new();
    let first_id = pinned_identity(&pinned);
    let evidence = json!({
        "schema_version": 1,
        "runtimes": {
            "pinned": serde_json::to_value(&first_id).unwrap(),
            "second": {
                "name": "mollusk-svm",
                "version": "0.13.4",
                "lock_sha256": second_lock,
                "runner_binary_sha256": digest_of(&runner),
            },
        },
        "fixtures": evidence_fixtures,
        "note": "Every comparison is incomparable (version and lock differ). Observed equality is an observation on these cases, not parity.",
    });
    assert_eq!(incomparable, 2 * CASES.len());
    let text = serde_json::to_string_pretty(&evidence).unwrap();
    println!("{text}");
    if let Some(path) = std::env::var_os("TOKENSCOPE_COMPARISON_EVIDENCE") {
        std::fs::write(path, text).unwrap();
    }
}

/// The saved surface inputs (`tokenscope capabilities runtimes FILE`) parse and are incomparable.
#[test]
fn the_saved_surface_inputs_are_incomparable() {
    for flavor in ["corrected", "faulty"] {
        let path = root().join(format!("fixtures/runtime-comparison/surface-{flavor}.json"));
        let doc: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let side = |s: &str| {
            let id: RuntimeIdentity = serde_json::from_value(doc[s]["runtime"].clone()).unwrap();
            (id, doc[s]["outcome"].as_str().unwrap().to_string())
        };
        let (left, right) = (side("left"), side("right"));
        assert!(matches!(
            compare_outcomes((&left.0, &left.1), (&right.0, &right.1)),
            CrossRuntimeComparison::Incomparable { .. }
        ));
    }
}
