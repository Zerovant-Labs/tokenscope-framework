//! A saved environment has a digest that identifies it, survives restoring, and changes with state.

use tokenscope_executor::{Harness, MintPlan, derive_address};

fn setup() -> (Harness, solana_pubkey::Pubkey, solana_pubkey::Pubkey) {
    let h = Harness::new();
    let mint = h.create_mint_ext("m", &MintPlan::new(6, vec![])).unwrap();
    let account = h
        .create_token_account("a", &mint, &derive_address("alice"))
        .unwrap();
    h.mint_to(&mint, &account, 100).unwrap();
    (h, mint, account)
}

#[test]
fn a_saved_environment_is_identified_restored_and_repeatable() {
    let (mut h, mint, account) = setup();
    let saved = h.snapshot_state();
    let digest = saved.digest();
    assert_eq!(digest.len(), 64);
    assert_eq!(
        digest,
        h.snapshot_state().digest(),
        "taking a snapshot does not change it"
    );

    // Building the same environment again gives the same digest.
    let (other, _, _) = setup();
    assert_eq!(other.snapshot_state().digest(), digest);

    // Changing state changes the digest, and restoring brings it back.
    h.mint_to(&mint, &account, 1).unwrap();
    assert_ne!(h.snapshot_state().digest(), digest);
    h.restore_state(&saved);
    assert_eq!(h.snapshot_state().digest(), digest);
    assert_eq!(h.token_account(&account).unwrap().amount, 100);

    // The clock is part of the identity.
    h.advance_clock(1, 1);
    assert_ne!(h.snapshot_state().digest(), digest);
    assert!(saved.account_count() >= 3);
}
