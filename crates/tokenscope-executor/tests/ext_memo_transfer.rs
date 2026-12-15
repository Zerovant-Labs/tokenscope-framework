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
