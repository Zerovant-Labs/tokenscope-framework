//! Integration tests: Token-2022 Required Transfer Memos on the real Mollusk SVM.
//!
//! Verified behaviors:
//! 1. A token account with `MemoTransfer` enabled rejects transfers that are not preceded
//!    by an SPL Memo program instruction (custom error 36 / 0x24, `NoMemo`).
//! 2. Multi-instruction transaction execution: `[memo, transfer]` succeeds via both SPL Memo v2
//!    and SPL Memo v1 (`Harness::load_memo_programs` + `Harness::execute_transaction`).
//! 3. Finding: an **empty memo** (`""` / `&[]`) satisfies the requirement.
//! 4. Instruction ordering is strict: a memo after the transfer or separated by another
//!    instruction fails with `NoMemo` (`Custom(36)`).
//! 5. Atomic rollback: a failure in any instruction in a transaction rolls back all state
//!    changes (balances, lamports, account reallocation, and extension state) made by earlier
//!    instructions in that transaction.
//! 6. Disabling `MemoTransfer` allows transfers without memos once again; only the owner can
//!    enable or disable it.

#[cfg(feature = "sbf-coverage")]
mod common;

use solana_instruction::{AccountMeta, Instruction};
use spl_token_2022_interface::{
    error::TokenError,
    extension::{ExtensionType, memo_transfer::instruction as memo_transfer_ix},
    instruction as token_ix,
};
use tokenscope_executor::Harness;
use tokenscope_model::MintSpec;

fn plain_spec() -> MintSpec {
    MintSpec {
        decimals: 6,
        transfer_fee: None,
    }
}

fn memo_ix(memo: &str) -> Instruction {
    Instruction {
        program_id: mollusk_svm_programs_memo::memo::ID,
        accounts: vec![],
        data: memo.as_bytes().to_vec(),
    }
}

#[test]
fn transfer_without_memo_to_memo_required_account_fails() {
    let mut h = Harness::new();
    mollusk_svm_programs_memo::memo::add_program(h.mollusk_mut());

    let alice = tokenscope_executor::derive_address("alice");
    let bob = tokenscope_executor::derive_address("bob");
    let mint = h.create_mint("m", &plain_spec()).unwrap();
    let src = h.create_token_account("src", &mint, &alice).unwrap();
    let dst = h.create_token_account("dst", &mint, &bob).unwrap();
    h.mint_to(&mint, &src, 10_000).unwrap();

    // Enable MemoTransfer on destination
    let enable_ixs = h.memo_transfer_instructions(&dst, &bob, true).unwrap();
    for ix in &enable_ixs {
        h.execute(ix).unwrap();
    }
    assert_eq!(h.token_memo_transfer(&dst).unwrap(), Some(true));

    // Plain transfer without memo must fail
    let transfer_ix = h
        .transfer_checked_ix(&src, &mint, &dst, &alice, 1_000, 6)
        .unwrap();
    let rep = h.execute_logged(&transfer_ix);
    let no_memo_code = format!("Custom({})", TokenError::NoMemo as u32);
    assert!(
        rep.error.as_deref().unwrap_or("").contains(&no_memo_code),
        "transfer without memo must fail with {no_memo_code} (NoMemo): {:?}",
        rep.error
    );
    assert!(
        rep.logs
            .iter()
            .any(|l| l.contains("No memo in previous instruction") || l.contains("0x24")),
        "log must indicate NoMemo (0x24): {:?}",
        rep.logs
    );
    assert_eq!(h.token_account(&src).unwrap().amount, 10_000);
    assert_eq!(h.token_account(&dst).unwrap().amount, 0);
    assert_eq!(h.mint_supply(&mint).unwrap(), 10_000);
    assert_eq!(h.token_memo_transfer(&dst).unwrap(), Some(true));
}

#[test]
fn transaction_with_preceding_memo_succeeds() {
    let mut h = Harness::new();
    mollusk_svm_programs_memo::memo::add_program(h.mollusk_mut());

    let alice = tokenscope_executor::derive_address("alice");
    let bob = tokenscope_executor::derive_address("bob");
    let mint = h.create_mint("m", &plain_spec()).unwrap();
    let src = h.create_token_account("src", &mint, &alice).unwrap();
    let dst = h.create_token_account("dst", &mint, &bob).unwrap();
    h.mint_to(&mint, &src, 10_000).unwrap();

    let enable_ixs = h.memo_transfer_instructions(&dst, &bob, true).unwrap();
    for ix in &enable_ixs {
        h.execute(ix).unwrap();
    }

    let transfer_ix = h
        .transfer_checked_ix(&src, &mint, &dst, &alice, 1_000, 6)
        .unwrap();
    let txn = [memo_ix("payment for invoice 42"), transfer_ix];

    let rep = h.execute_transaction_logged(&txn);
    assert!(
        rep.error.is_none(),
        "transaction with memo must succeed: {:?}",
        rep.error
    );
    assert_eq!(h.token_account(&src).unwrap().amount, 9_000);
    assert_eq!(h.token_account(&dst).unwrap().amount, 1_000);
}

#[test]
fn empty_memo_satisfies_requirement() {
    let mut h = Harness::new();
    mollusk_svm_programs_memo::memo::add_program(h.mollusk_mut());

    let alice = tokenscope_executor::derive_address("alice");
    let bob = tokenscope_executor::derive_address("bob");
    let mint = h.create_mint("m", &plain_spec()).unwrap();
    let src = h.create_token_account("src", &mint, &alice).unwrap();
    let dst = h.create_token_account("dst", &mint, &bob).unwrap();
    h.mint_to(&mint, &src, 10_000).unwrap();

    let enable_ixs = h.memo_transfer_instructions(&dst, &bob, true).unwrap();
    for ix in &enable_ixs {
        h.execute(ix).unwrap();
    }

    // An empty memo (zero bytes of data) is accepted by the on-chain runtime
    let transfer_ix = h
        .transfer_checked_ix(&src, &mint, &dst, &alice, 500, 6)
        .unwrap();
    let txn = [memo_ix(""), transfer_ix];

    let rep = h.execute_transaction_logged(&txn);
    assert!(
        rep.error.is_none(),
        "empty memo must satisfy MemoTransfer requirement: {:?}",
        rep.error
    );
    assert_eq!(h.token_account(&src).unwrap().amount, 9_500);
    assert_eq!(h.token_account(&dst).unwrap().amount, 500);
}

#[test]
fn instruction_ordering_matters() {
    let mut h = Harness::new();
    mollusk_svm_programs_memo::memo::add_program(h.mollusk_mut());

    let alice = tokenscope_executor::derive_address("alice");
    let bob = tokenscope_executor::derive_address("bob");
    let mint = h.create_mint("m", &plain_spec()).unwrap();
    let src = h.create_token_account("src", &mint, &alice).unwrap();
    let dst = h.create_token_account("dst", &mint, &bob).unwrap();
    h.mint_to(&mint, &src, 10_000).unwrap();

    let enable_ixs = h.memo_transfer_instructions(&dst, &bob, true).unwrap();
    for ix in &enable_ixs {
        h.execute(ix).unwrap();
    }

    // Putting the memo AFTER the transfer: the transfer executes first, finds no preceding memo,
    // and fails.
    let transfer_ix = h
        .transfer_checked_ix(&src, &mint, &dst, &alice, 1_000, 6)
        .unwrap();
    let txn = [transfer_ix, memo_ix("too late")];

    let rep = h.execute_transaction_logged(&txn);
    let no_memo_code = format!("Custom({})", TokenError::NoMemo as u32);
    assert!(
        rep.error.as_deref().unwrap_or("").contains(&no_memo_code),
        "transfer placed before memo must fail with {no_memo_code} (NoMemo): {:?}",
        rep.error
    );
    assert_eq!(
        h.token_account(&src).unwrap().amount,
        10_000,
        "failed transaction must leave source balance intact"
    );
    assert_eq!(
        h.token_account(&dst).unwrap().amount,
        0,
        "failed transaction must leave destination balance intact"
    );

    let plain_dst = h.create_token_account("plain_dst", &mint, &bob).unwrap();
    let tracked = [
        ("src", src),
        ("plain_dst", plain_dst),
        ("dst", dst),
        ("mint", mint),
    ];
    let snap_before = h.raw_snapshot(&tracked);

    let plain_transfer = h
        .transfer_checked_ix(&src, &mint, &plain_dst, &alice, 250, 6)
        .unwrap();
    let memo_required_transfer = h
        .transfer_checked_ix(&src, &mint, &dst, &alice, 1_000, 6)
        .unwrap();
    let non_adjacent = [
        memo_ix("earlier memo"),
        plain_transfer,
        memo_required_transfer,
    ];
    let rep_non_adjacent = h.execute_transaction_logged(&non_adjacent);
    assert!(
        rep_non_adjacent
            .error
            .as_deref()
            .unwrap_or("")
            .contains(&no_memo_code),
        "non-adjacent earlier memo must fail with {no_memo_code} (NoMemo): {:?}",
        rep_non_adjacent.error
    );
    assert_eq!(
        h.raw_snapshot(&tracked),
        snap_before,
        "failed non-adjacent memo transaction must roll back earlier plain transfer byte-for-byte"
    );

    let first_transfer = h
        .transfer_checked_ix(&src, &mint, &dst, &alice, 500, 6)
        .unwrap();
    let second_transfer = h
        .transfer_checked_ix(&src, &mint, &dst, &alice, 700, 6)
        .unwrap();
    let paired = [
        memo_ix("first"),
        first_transfer,
        memo_ix("second"),
        second_transfer,
    ];
    h.execute_transaction(&paired).unwrap();
    assert_eq!(h.token_account(&src).unwrap().amount, 8_800);
    assert_eq!(h.token_account(&dst).unwrap().amount, 1_200);
}

#[test]
fn transaction_failure_rolls_back_entire_state_atomically() {
    let mut h = Harness::new();
    mollusk_svm_programs_memo::memo::add_program(h.mollusk_mut());

    let alice = tokenscope_executor::derive_address("alice");
    let bob = tokenscope_executor::derive_address("bob");
    let mint = h.create_mint("m", &plain_spec()).unwrap();
    let src = h.create_token_account("src", &mint, &alice).unwrap();
    let dst = h.create_token_account("dst", &mint, &bob).unwrap();
    h.mint_to(&mint, &src, 10_000).unwrap();

    let enable_ixs = h.memo_transfer_instructions(&dst, &bob, true).unwrap();
    for ix in &enable_ixs {
        h.execute(ix).unwrap();
    }

    // Step 1: Valid memo.
    // Step 2: Valid transfer (1,000 tokens).
    // Step 3: Failing transfer (1,000,000 tokens, exceeds Alice's balance).
    let valid_transfer = h
        .transfer_checked_ix(&src, &mint, &dst, &alice, 1_000, 6)
        .unwrap();
    let failing_transfer = h
        .transfer_checked_ix(&src, &mint, &dst, &alice, 1_000_000, 6)
        .unwrap();

    let tracked = [
        ("payer", h.payer()),
        ("src", src),
        ("dst", dst),
        ("mint", mint),
    ];
    let snap_before = h.raw_snapshot(&tracked);

    let txn = [memo_ix("valid memo"), valid_transfer, failing_transfer];

    let rep = h.execute_transaction_logged(&txn);
    assert!(
        rep.error.is_some(),
        "transaction containing failing instruction must fail"
    );

    // Atomic rollback verification: despite Step 2 being valid in isolation,
    // the failure of Step 3 rolls back the ENTIRE transaction.
    assert_eq!(
        h.token_account(&src).unwrap().amount,
        10_000,
        "source balance must remain untouched due to atomic rollback"
    );
    assert_eq!(
        h.token_account(&dst).unwrap().amount,
        0,
        "destination balance must remain 0 due to atomic rollback"
    );
    assert_eq!(
        h.raw_snapshot(&tracked),
        snap_before,
        "failed transaction must preserve all tracked account bytes and lamports"
    );
}

#[test]
fn disabling_memo_transfers_allows_plain_transfers() {
    let mut h = Harness::new();
    mollusk_svm_programs_memo::memo::add_program(h.mollusk_mut());

    let alice = tokenscope_executor::derive_address("alice");
    let bob = tokenscope_executor::derive_address("bob");
    let mint = h.create_mint("m", &plain_spec()).unwrap();
    let src = h.create_token_account("src", &mint, &alice).unwrap();
    let dst = h.create_token_account("dst", &mint, &bob).unwrap();
    h.mint_to(&mint, &src, 10_000).unwrap();

    // 1. Enable MemoTransfer
    for ix in &h.memo_transfer_instructions(&dst, &bob, true).unwrap() {
        h.execute(ix).unwrap();
    }
    assert_eq!(h.token_memo_transfer(&dst).unwrap(), Some(true));

    // Plain transfer rejected
    let transfer_ix = h
        .transfer_checked_ix(&src, &mint, &dst, &alice, 1_000, 6)
        .unwrap();
    assert!(h.execute(&transfer_ix).is_err());

    // 2. Disable MemoTransfer
    for ix in &h.memo_transfer_instructions(&dst, &bob, false).unwrap() {
        h.execute(ix).unwrap();
    }
    assert_eq!(h.token_memo_transfer(&dst).unwrap(), Some(false));

    // Plain transfer now succeeds
    h.execute(&transfer_ix).unwrap();
    assert_eq!(h.token_account(&src).unwrap().amount, 9_000);
    assert_eq!(h.token_account(&dst).unwrap().amount, 1_000);
}

#[test]
fn load_memo_programs_supports_v1_v2_signed_memos_and_rejects_invalid_memo_ix() {
    let mut h = Harness::new();
    h.load_memo_programs();

    let alice = tokenscope_executor::derive_address("alice");
    let bob = tokenscope_executor::derive_address("bob");
    let mint = h.create_mint("m", &plain_spec()).unwrap();
    let src = h.create_token_account("src", &mint, &alice).unwrap();
    let dst = h.create_token_account("dst", &mint, &bob).unwrap();
    h.mint_to(&mint, &src, 10_000).unwrap();

    let enable_ixs = h.memo_transfer_instructions(&dst, &bob, true).unwrap();
    h.execute_transaction(&enable_ixs).unwrap();
    assert_eq!(h.token_memo_transfer(&dst).unwrap(), Some(true));

    let memo_v1_ix = Instruction {
        program_id: mollusk_svm_programs_memo::memo_v1::ID,
        accounts: vec![],
        data: b"v1 memo".to_vec(),
    };
    let transfer_v1 = h
        .transfer_checked_ix(&src, &mint, &dst, &alice, 1_000, 6)
        .unwrap();
    h.execute_transaction(&[memo_v1_ix, transfer_v1]).unwrap();
    assert_eq!(h.token_account(&src).unwrap().amount, 9_000);
    assert_eq!(h.token_account(&dst).unwrap().amount, 1_000);

    let signed_memo_v2 = Instruction {
        program_id: mollusk_svm_programs_memo::memo::ID,
        accounts: vec![AccountMeta::new_readonly(alice, true)],
        data: b"signed v2 memo".to_vec(),
    };
    let transfer_v2 = h
        .transfer_checked_ix(&src, &mint, &dst, &alice, 1_500, 6)
        .unwrap();
    h.execute_transaction(&[signed_memo_v2, transfer_v2])
        .unwrap();
    assert_eq!(h.token_account(&src).unwrap().amount, 7_500);
    assert_eq!(h.token_account(&dst).unwrap().amount, 2_500);

    let tracked = [("src", src), ("dst", dst), ("mint", mint)];
    let snap_before = h.raw_snapshot(&tracked);

    let unsigned_memo_v2 = Instruction {
        program_id: mollusk_svm_programs_memo::memo::ID,
        accounts: vec![AccountMeta::new_readonly(bob, false)],
        data: b"unsigned v2 memo".to_vec(),
    };
    let transfer_unsigned = h
        .transfer_checked_ix(&src, &mint, &dst, &alice, 500, 6)
        .unwrap();
    assert!(
        h.execute_transaction(&[unsigned_memo_v2, transfer_unsigned])
            .is_err(),
        "memo v2 with unsigned account must fail transaction"
    );
    assert_eq!(h.raw_snapshot(&tracked), snap_before);

    let invalid_utf8_memo_v2 = Instruction {
        program_id: mollusk_svm_programs_memo::memo::ID,
        accounts: vec![],
        data: vec![0xff, 0xfe],
    };
    let transfer_bad_utf8 = h
        .transfer_checked_ix(&src, &mint, &dst, &alice, 500, 6)
        .unwrap();
    assert!(
        h.execute_transaction(&[invalid_utf8_memo_v2, transfer_bad_utf8])
            .is_err(),
        "memo v2 with invalid UTF-8 must fail transaction"
    );
    assert_eq!(h.raw_snapshot(&tracked), snap_before);
}

#[test]
fn failed_transaction_rolls_back_reallocate_lamports_and_unauthorized_memo_toggle() {
    let h = Harness::new();
    let token = spl_token_2022_interface::id();
    let bob = tokenscope_executor::derive_address("bob");
    let attacker = tokenscope_executor::derive_address("attacker");
    let mint = h.create_mint("m", &plain_spec()).unwrap();
    let dst = h.create_token_account("dst", &mint, &bob).unwrap();

    assert_eq!(h.token_memo_transfer(&dst).unwrap(), None);
    assert_eq!(h.inspect_account(&dst).unwrap().data.len(), 165);

    let tracked = [("payer", h.payer()), ("dst", dst), ("mint", mint)];
    let snap_before = h.raw_snapshot(&tracked);

    let realloc_ix = token_ix::reallocate(
        &token,
        &dst,
        &h.payer(),
        &bob,
        &[],
        &[ExtensionType::MemoTransfer],
    )
    .unwrap();
    let bad_enable_ix =
        memo_transfer_ix::enable_required_transfer_memos(&token, &dst, &attacker, &[]).unwrap();

    let owner_mismatch_code = format!("Custom({})", TokenError::OwnerMismatch as u32);
    let rep = h.execute_transaction_logged(&[realloc_ix, bad_enable_ix]);
    assert!(
        rep.error
            .as_deref()
            .unwrap_or("")
            .contains(&owner_mismatch_code),
        "unauthorized Enable must fail with {owner_mismatch_code} (OwnerMismatch): {:?}",
        rep.error
    );
    assert_eq!(h.token_memo_transfer(&dst).unwrap(), None);
    assert_eq!(h.inspect_account(&dst).unwrap().data.len(), 165);
    assert_eq!(
        h.raw_snapshot(&tracked),
        snap_before,
        "failed transaction must roll back reallocate rent lamports and account data length"
    );

    let enable_ixs = h.memo_transfer_instructions(&dst, &bob, true).unwrap();
    h.execute_transaction(&enable_ixs).unwrap();
    assert_eq!(h.token_memo_transfer(&dst).unwrap(), Some(true));

    let bad_disable_ix =
        memo_transfer_ix::disable_required_transfer_memos(&token, &dst, &attacker, &[]).unwrap();
    let rep_disable = h.execute_logged(&bad_disable_ix);
    assert!(
        rep_disable
            .error
            .as_deref()
            .unwrap_or("")
            .contains(&owner_mismatch_code),
        "unauthorized Disable must fail with {owner_mismatch_code} (OwnerMismatch): {:?}",
        rep_disable.error
    );
    assert_eq!(h.token_memo_transfer(&dst).unwrap(), Some(true));
}

#[cfg(feature = "sbf-coverage")]
#[test]
fn sbf_instruction_locations_are_opt_in_deterministic_and_bounded() {
    use sha2::{Digest, Sha256};
    use std::num::NonZeroUsize;
    use tokenscope_executor::demo_hook_program_id;

    let hook = common::fixture_path("demo_hook.so")
        .canonicalize()
        .expect("demo_hook.so must be built via scripts/build-programs.sh")
        .with_extension("");
    let new_traced = |limit| {
        let mut harness = Harness::new_with_sbf_coverage(
            &demo_hook_program_id(),
            hook.to_str().unwrap(),
            NonZeroUsize::new(limit).unwrap(),
        );
        harness.load_memo_programs();
        harness
    };

    let mut disabled = Harness::new();
    disabled.load_memo_programs();
    let first = disabled.execute_logged(&memo_ix("a"));
    assert!(first.error.is_none());
    assert!(disabled.sbf_coverage().is_none());

    let traced = new_traced(8_192);
    assert!(traced.sbf_coverage().unwrap().locations.is_empty());
    assert_eq!(traced.execute_logged(&memo_ix("a")), first);
    let coverage = traced.sbf_coverage().unwrap();
    assert!(!coverage.truncated);
    assert!(!coverage.locations.is_empty());
    let memo = mollusk_svm_programs_memo::memo::ID;
    let elf_hash: [u8; 32] = Sha256::digest(mollusk_svm_programs_memo::memo::ELF).into();
    assert!(
        coverage
            .locations
            .iter()
            .all(|location| { location.program_id == memo && location.elf_sha256 == elf_hash })
    );

    let repeated = new_traced(8_192);
    repeated.execute(&memo_ix("a")).unwrap();
    assert_eq!(repeated.sbf_coverage().unwrap(), coverage);
    traced.execute(&memo_ix("é")).unwrap();
    assert!(traced.sbf_coverage().unwrap().locations.len() > coverage.locations.len());

    let multi = new_traced(8_192);
    let v1 = Instruction {
        program_id: mollusk_svm_programs_memo::memo_v1::ID,
        ..memo_ix("a")
    };
    multi
        .execute_transaction(&[memo_ix("a"), v1.clone()])
        .unwrap();
    let separate = new_traced(8_192);
    separate.execute(&memo_ix("a")).unwrap();
    separate.execute(&v1).unwrap();
    let multi_coverage = multi.sbf_coverage().unwrap();
    assert_eq!(multi_coverage, separate.sbf_coverage().unwrap());
    let v1_hash: [u8; 32] = Sha256::digest(mollusk_svm_programs_memo::memo_v1::ELF).into();
    assert!(multi_coverage.locations.iter().any(|location| {
        location.program_id == v1.program_id && location.elf_sha256 == v1_hash
    }));

    let rejected = new_traced(8_192);
    let invalid = Instruction {
        data: vec![0xff],
        ..memo_ix("a")
    };
    assert!(rejected.execute(&invalid).is_err());
    assert!(!rejected.sbf_coverage().unwrap().locations.is_empty());

    let capped = new_traced(1);
    capped.execute(&memo_ix("a")).unwrap();
    let capped = capped.sbf_coverage().unwrap();
    assert_eq!(capped.locations.len(), 1);
    assert!(capped.truncated);
}

/// Q14: owned controls carry locations, truncation and binary identity into the trace record.
#[cfg(feature = "sbf-coverage")]
#[test]
fn sbf_instruction_locations_convert_to_the_trace_observation() {
    use sha2::{Digest, Sha256};
    use std::num::NonZeroUsize;
    use tokenscope_executor::demo_hook_program_id;
    use tokenscope_model::evidence_view::Evidence;

    let hook = common::fixture_path("demo_hook.so")
        .canonicalize()
        .expect("demo_hook.so must be built via scripts/build-programs.sh")
        .with_extension("");
    let run = |limit: usize| {
        let mut harness = Harness::new_with_sbf_coverage(
            &demo_hook_program_id(),
            hook.to_str().unwrap(),
            NonZeroUsize::new(limit).unwrap(),
        );
        harness.load_memo_programs();
        harness.execute(&memo_ix("a")).unwrap();
        harness.sbf_coverage().unwrap()
    };
    let runtime = || Evidence::observed("mollusk-svm 0.16.2; sbpf 0.23.0".to_string());

    let full = run(8_192);
    let observation = full.to_observation(runtime());
    observation.validate().unwrap();
    assert!(!observation.truncated);
    assert_eq!(observation.location_limit, 8_192);
    assert_eq!(observation.location_count(), full.locations.len() as u64);
    let memo_hash = format!("{:x}", Sha256::digest(mollusk_svm_programs_memo::memo::ELF));
    assert_eq!(observation.binaries.len(), 1);
    assert_eq!(
        observation.binaries[0].program_id,
        mollusk_svm_programs_memo::memo::ID.to_string()
    );
    assert_eq!(observation.binaries[0].elf_sha256, memo_hash);
    assert_eq!(run(8_192).to_observation(runtime()), observation);

    let capped = run(1).to_observation(runtime());
    capped.validate().unwrap();
    assert!(capped.truncated);
    assert_eq!(capped.location_count(), 1);

    // A harness without collection has no coverage to convert: the record stays absent.
    assert!(Harness::new().sbf_coverage().is_none());
}

// ---- Q16: bounded offline coverage-informed selection ------------------------------------------
//
// Replacement proposal adopted by the owner's delegate (confidence low to medium). Per the Q15
// decision, coverage is a harness-level observation and the engine does not carry it, so this
// experiment drives a coverage-collecting harness directly. Scope: the bundled SPL Memo program
// ELF and the fixed candidate memos below. It says nothing about any escrow, hook or other program,
// and it changes no default behavior.

#[cfg(feature = "sbf-coverage")]
mod q16 {
    use super::*;
    use std::collections::BTreeSet;
    use std::num::NonZeroUsize;
    use tokenscope_executor::demo_hook_program_id;

    /// What was observed for one candidate.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Observation {
        /// Executed instruction indices of the Memo program.
        Locations(BTreeSet<u64>),
        /// The collector hit its limit, so the set is incomplete and is not used for ranking.
        Truncated,
        /// The harness collects no coverage.
        Unavailable,
    }

    /// How a selection was made.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Basis {
        /// Every candidate had usable coverage and gain decided the order.
        Coverage,
        /// At least one candidate had none, so generation order was kept. Nothing is inferred.
        GenerationOrder { unusable: usize },
    }

    fn candidates() -> Vec<Vec<u8>> {
        let mut all: Vec<Vec<u8>> = [
            "a",
            "hello",
            "",
            "é",
            "€",
            "😀",
            "hello hello hello",
            "ünïcödé mémo",
        ]
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();
        all.push("x".repeat(100).into_bytes());
        all.push("x".repeat(500).into_bytes());
        all.push(vec![0xff]); // invalid UTF-8
        all.push(vec![0xc3]); // truncated two-byte sequence
        all.push("a€😀".as_bytes().to_vec());
        all.push("a".repeat(3).into_bytes());
        all.push("日本語".as_bytes().to_vec());
        all
    }

    fn observe(traced: bool, limit: usize, memo: &[u8]) -> Observation {
        let hook = common::fixture_path("demo_hook.so")
            .canonicalize()
            .expect("demo_hook.so must be built via scripts/build-programs.sh")
            .with_extension("");
        let mut harness = if traced {
            Harness::new_with_sbf_coverage(
                &demo_hook_program_id(),
                hook.to_str().unwrap(),
                NonZeroUsize::new(limit).unwrap(),
            )
        } else {
            Harness::new()
        };
        harness.load_memo_programs();
        let _ = harness.execute_logged(&Instruction {
            program_id: mollusk_svm_programs_memo::memo::ID,
            accounts: vec![],
            data: memo.to_vec(),
        });
        match harness.sbf_coverage() {
            None => Observation::Unavailable,
            Some(c) if c.truncated => Observation::Truncated,
            Some(c) => Observation::Locations(c.locations.iter().map(|l| l.pc).collect()),
        }
    }

    /// Greedy selection of up to `k` candidates by new locations, ties to the earliest. Falls back
    /// to generation order, and says so, when any candidate lacks usable coverage.
    pub fn select(observations: &[Observation], k: usize) -> (Vec<usize>, Basis) {
        let unusable = observations
            .iter()
            .filter(|o| !matches!(o, Observation::Locations(_)))
            .count();
        if unusable > 0 {
            return (
                (0..k.min(observations.len())).collect(),
                Basis::GenerationOrder { unusable },
            );
        }
        let sets: Vec<&BTreeSet<u64>> = observations
            .iter()
            .map(|o| match o {
                Observation::Locations(s) => s,
                _ => unreachable!(),
            })
            .collect();
        let mut covered = BTreeSet::new();
        let mut chosen = Vec::new();
        while chosen.len() < k {
            let best = sets
                .iter()
                .enumerate()
                .filter(|(i, _)| !chosen.contains(i))
                .map(|(i, s)| (s.difference(&covered).count(), i))
                .max_by_key(|(gain, i)| (*gain, std::cmp::Reverse(*i)));
            match best {
                Some((gain, i)) if gain > 0 => {
                    covered.extend(sets[i].iter().copied());
                    chosen.push(i);
                }
                _ => break,
            }
        }
        (chosen, Basis::Coverage)
    }

    fn union(observations: &[Observation], chosen: &[usize]) -> usize {
        let mut covered = BTreeSet::new();
        for &i in chosen {
            if let Observation::Locations(s) = &observations[i] {
                covered.extend(s.iter().copied());
            }
        }
        covered.len()
    }

    const K: usize = 4;

    #[test]
    fn q16_coverage_ranked_selection_is_reproducible_and_scoped_to_the_memo_program() {
        let memos = candidates();
        let observe_all = |traced, limit| {
            memos
                .iter()
                .map(|memo| observe(traced, limit, memo))
                .collect::<Vec<_>>()
        };
        let observed = observe_all(true, 8_192);
        assert_eq!(
            observed,
            observe_all(true, 8_192),
            "observations are deterministic"
        );
        assert!(
            observed
                .iter()
                .all(|o| matches!(o, Observation::Locations(_)))
        );

        let (greedy, basis) = select(&observed, K);
        assert_eq!(basis, Basis::Coverage);
        assert_eq!(select(&observed, K).0, greedy, "selection is deterministic");
        let sequential: Vec<usize> = (0..K).collect();
        let (greedy_total, sequential_total) =
            (union(&observed, &greedy), union(&observed, &sequential));
        let all: Vec<usize> = (0..memos.len()).collect();
        let ceiling = union(&observed, &all);
        eprintln!(
            "Q16 selected {greedy:?}: {greedy_total} locations; first {K} in order: {sequential_total}; all {}: {ceiling}",
            memos.len()
        );
        // Recorded measurement (docs/guides/evaluation.md). A change here is a new result.
        assert!(greedy_total >= sequential_total);
        assert!(greedy_total <= ceiling);
        assert_eq!(
            (greedy.clone(), greedy_total, sequential_total, ceiling),
            (vec![12, 8, 11, 7], 1_670, 1_261, 1_674)
        );
    }

    #[test]
    fn q16_missing_or_partial_coverage_keeps_generation_order_and_says_so() {
        let memos = candidates();
        let unavailable: Vec<Observation> =
            memos.iter().map(|m| observe(false, 8_192, m)).collect();
        assert!(unavailable.iter().all(|o| *o == Observation::Unavailable));
        let (order, basis) = select(&unavailable, K);
        assert_eq!(order, (0..K).collect::<Vec<_>>());
        assert_eq!(
            basis,
            Basis::GenerationOrder {
                unusable: memos.len()
            }
        );

        // A one-location limit truncates every run that executes more than one instruction.
        let truncated: Vec<Observation> = memos.iter().map(|m| observe(true, 1, m)).collect();
        assert!(truncated.iter().all(|o| *o == Observation::Truncated));
        assert_eq!(
            select(&truncated, K).1,
            Basis::GenerationOrder {
                unusable: memos.len()
            }
        );

        // One unusable candidate is enough: ranking never mixes partial and complete evidence.
        let mut mixed: Vec<Observation> = memos.iter().map(|m| observe(true, 8_192, m)).collect();
        mixed[3] = Observation::Truncated;
        assert_eq!(select(&mixed, K).1, Basis::GenerationOrder { unusable: 1 });
    }
}
