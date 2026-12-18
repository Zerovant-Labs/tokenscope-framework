//! S12: a token account with a confidential balance has an amount no check can observe.
//!
//! Replacement proposal adopted by the owner's delegate. The fixtures below involve no proof, no
//! key and no encrypted amount. The confidential account is SYNTHETIC: bytes assembled with the
//! interface's own types, because the pinned runtime lists the extension only after
//! `ConfigureAccount`, which needs a zero-knowledge proof.

use spl_token_2022_interface::{
    extension::{
        AccountType, BaseStateWithExtensionsMut, ExtensionType, StateWithExtensionsMut,
        confidential_transfer::ConfidentialTransferAccount,
    },
    state::Account,
};
use tokenscope_adapter::{
    CheckSpec, QuantitySpec, SbfCallObservation, SbfCallSpec, evaluate_checks,
    generic_sbf::balance_flow_kind,
};
use tokenscope_executor::{Harness, MintPlan, derive_address};
use tokenscope_model::{ObservedValueFlow, RawSnapshot, UNOBSERVABLE_BALANCE_KIND};

fn plain_and_confidential() -> (Vec<u8>, Vec<u8>) {
    let h = Harness::new();
    let mint = h.create_mint_ext("m", &MintPlan::new(6, vec![])).unwrap();
    let owner = derive_address("alice");
    let account = h.create_token_account("a", &mint, &owner).unwrap();
    h.mint_to(&mint, &account, 12).unwrap();
    let plain = h.raw_account(&account).unwrap().data;
    let len = ExtensionType::try_calculate_account_len::<Account>(&[
        ExtensionType::ConfidentialTransferAccount,
    ])
    .unwrap();
    let mut data = vec![0u8; len];
    data[..plain.len()].copy_from_slice(&plain);
    data[165] = AccountType::Account as u8;
    let mut state = StateWithExtensionsMut::<Account>::unpack(&mut data).unwrap();
    state
        .init_extension::<ConfidentialTransferAccount>(true)
        .unwrap();
    (plain, data)
}

#[test]
fn only_a_decoded_account_without_the_extension_is_an_ordinary_balance() {
    let (plain, confidential) = plain_and_confidential();
    assert_eq!(balance_flow_kind(&plain, &plain), "balance");
    for (before, after) in [
        (&confidential, &confidential),
        (&plain, &confidential),
        (&confidential, &plain),
    ] {
        assert_eq!(balance_flow_kind(before, after), UNOBSERVABLE_BALANCE_KIND);
    }
    // Data that cannot be decoded is never read as an ordinary balance.
    assert_eq!(
        balance_flow_kind(&plain[..100], &plain),
        UNOBSERVABLE_BALANCE_KIND
    );
    assert_eq!(balance_flow_kind(&[], &[]), UNOBSERVABLE_BALANCE_KIND);
}

fn flow(account: &str, kind: &str, before: i128, after: i128) -> ObservedValueFlow {
    ObservedValueFlow {
        asset: "USD".into(),
        account: account.into(),
        role: "user".into(),
        owner: String::new(),
        before,
        after,
        delta: after - before,
        kind: kind.into(),
    }
}

fn observation(flows: Vec<ObservedValueFlow>) -> SbfCallObservation {
    SbfCallObservation {
        status: "ok".into(),
        revert_reason: String::new(),
        compute_units: 1,
        logs: vec![],
        value_flows: flows,
        state_deltas: vec![],
        privilege_changes: vec![],
        raw_before: RawSnapshot::default(),
        raw_after: RawSnapshot::default(),
        instruction_count: 1,
        invocations: vec![],
        privilege_violations: vec![],
    }
}

fn received_equals_paid() -> CheckSpec {
    let quantity = |account: &str, negate: bool| QuantitySpec {
        account: account.into(),
        kind: "balance".into(),
        measure: "delta".into(),
        negate,
    };
    CheckSpec {
        id: "S12-RECEIVED".into(),
        title: "what the vault received equals what the user paid".into(),
        severity: "error".into(),
        step: None,
        must_succeed: false,
        left: Some(quantity("vault", false)),
        right: Some(quantity("user", true)),
        op: "eq".into(),
        location: None,
    }
}

#[test]
fn a_check_on_an_unobservable_balance_cannot_hold_by_reading_a_missing_flow_as_zero() {
    let call = SbfCallSpec {
        program_label: None,
        data_hex: String::new(),
        accounts: vec![],
        caller_label: None,
        caller_role: None,
        fn_name: None,
    };
    // Control: both balances observed and equal. The check holds (no finding).
    let observed = observation(vec![
        flow("vault", "balance", 0, 5),
        flow("user", "balance", 10, 5),
    ]);
    assert!(
        evaluate_checks(
            &[received_equals_paid()],
            std::slice::from_ref(&call),
            &[observed]
        )
        .is_empty()
    );

    // The vault is confidential. Its `balance` flow is absent, which used to read as "nothing
    // changed". The check must now report that it cannot evaluate, not hold or fail on a zero.
    let hidden = observation(vec![
        flow("vault", UNOBSERVABLE_BALANCE_KIND, 0, 0),
        flow("user", "balance", 10, 5),
    ]);
    let findings = evaluate_checks(
        &[received_equals_paid()],
        std::slice::from_ref(&call),
        &[hidden],
    );
    assert_eq!(findings.len(), 1);
    assert!(
        findings[0].message.contains("not observable"),
        "{}",
        findings[0].message
    );
}
