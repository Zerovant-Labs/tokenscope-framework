//! Runs the owned share-ledger fixture on Mollusk 0.13.4 and prints one JSON document.
//!
//! The same cases run on the pinned product runtime in
//! `crates/tokenscope-executor/tests/runtime_comparison_real.rs`. This binary only observes: it
//! decides nothing about parity. Usage: `mollusk-013 <path-to-demo_share_ledger_*.so>`.

use mollusk_svm::{Mollusk, program::loader_keys::LOADER_V3, result::ProgramResult};
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;

const LOCK: &str = include_str!("../Cargo.lock");

/// `(label, mode, amount, data override)`. A `None` override is the encoded `[mode, amount]`.
const CASES: &[(&str, u8, u8)] = &[
    ("mint-mode0-amount5", 0, 5),
    ("mint-mode1-amount5", 1, 5),
    ("mint-mode1-amount16", 1, 16),
    ("amount-zero-rejected", 0, 0),
    ("amount-over-limit-rejected", 1, 17),
];

fn locked_version(package: &str) -> String {
    let needle = format!("name = \"{package}\"\nversion = \"");
    let start = LOCK.find(&needle).expect("package in lock") + needle.len();
    LOCK[start..].split('"').next().unwrap().to_string()
}

fn main() {
    let path = std::env::args().nth(1).expect("path to the fixture ELF");
    let elf = std::fs::read(&path).expect("read the fixture ELF");
    let program = Pubkey::new_from_array([7; 32]);
    let (issued, reported) = (
        Pubkey::new_from_array([1; 32]),
        Pubkey::new_from_array([2; 32]),
    );

    let mut mollusk = Mollusk::default();
    mollusk.add_program_with_loader_and_elf(&program, &LOADER_V3, &elf);
    let balance = |account: &Account| u64::from_le_bytes(account.data[..8].try_into().unwrap());
    let ledger = || Account {
        lamports: 1_000_000,
        data: vec![0; 8],
        owner: program,
        executable: false,
        rent_epoch: 0,
    };

    let mut cases = Vec::new();
    for &(label, mode, amount) in CASES {
        let ix = Instruction::new_with_bytes(
            program,
            &[mode, amount],
            vec![
                AccountMeta::new(issued, false),
                AccountMeta::new(reported, false),
            ],
        );
        let result = mollusk.process_instruction(&ix, &[(issued, ledger()), (reported, ledger())]);
        let (outcome, issued_after, reported_after) = match &result.program_result {
            ProgramResult::Success => {
                let after = |key: &Pubkey| {
                    balance(
                        &result
                            .resulting_accounts
                            .iter()
                            .find(|(k, _)| k == key)
                            .unwrap()
                            .1,
                    )
                };
                ("success".to_string(), after(&issued), after(&reported))
            }
            other => (format!("{other:?}"), 0, 0),
        };
        cases.push(serde_like(
            label,
            &outcome,
            issued_after,
            reported_after,
            result.compute_units_consumed,
        ));
    }

    println!(
        "{{\"runtime\":{{\"name\":\"mollusk-svm\",\"version\":\"{}\",\"features\":[\"solana-program-runtime@{}\",\"solana-sbpf@{}\",\"solana-svm-feature-set@{}\"]}},\"cases\":[{}]}}",
        locked_version("mollusk-svm"),
        locked_version("solana-program-runtime"),
        locked_version("solana-sbpf"),
        locked_version("solana-svm-feature-set"),
        cases.join(",")
    );
}

/// One case as JSON. Outcomes are plain ASCII from `Debug`, so quoting needs no escaping beyond `"`.
fn serde_like(label: &str, outcome: &str, issued: u64, reported: u64, cu: u64) -> String {
    format!(
        "{{\"case\":\"{label}\",\"outcome\":\"{}\",\"issued\":{issued},\"reported\":{reported},\"compute_units\":{cu}}}",
        outcome.replace('"', "'")
    )
}
