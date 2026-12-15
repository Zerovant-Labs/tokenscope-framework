//! Pointer extensions against the real Token-2022 program in Mollusk SVM:
//! * `MetadataPointer`
//! * `GroupPointer`
//! * `GroupMemberPointer`
//!
//! Scope boundary: the pointer tests store an address pointer and update authority and do not
//! manipulate TokenMetadata or TokenGroup account data. The X21 and X22 sections at the end of
//! the file cover the metadata and group records themselves, separately from pointer resolution.
//!
//! Verified semantics:
//! * Pointer initialization with authority and target address (or None).
//! * Pointer updates by authorized authority (including clearing to None).
//! * Unauthorized updates fail with `OwnerMismatch` (error code 4).
//! * Immutable pointers (authority = None) reject all updates with `NoAuthorityExists` (error code 29).
//! * Multiple pointer extensions coexist on a single mint without interference.

mod common;

use common::*;
use solana_pubkey::Pubkey;
use spl_token_2022_interface::error::TokenError;
use tokenscope_executor::{MintExt, MintPlan, PointerView, derive_address};

const NO_AUTHORITY: u32 = TokenError::NoAuthorityExists as u32;

fn pv(authority: Option<Pubkey>, address: Option<Pubkey>) -> Option<PointerView> {
    Some(PointerView { authority, address })
}

#[test]
fn metadata_pointer_lifecycle_and_updates() {
    let h = tokenscope_executor::Harness::new();
    let payer = h.payer();
    let mint_addr = derive_address("mint/meta-lifecycle");
    let plan = MintPlan::new(
        6,
        vec![MintExt::MetadataPointer {
            authority: Some(payer),
            metadata_address: Some(mint_addr),
        }],
    );
    let mint = h.create_mint_ext("meta-lifecycle", &plan).unwrap();
    assert_eq!(
        h.mint_metadata_pointer(&mint).unwrap(),
        pv(Some(payer), Some(mint))
    );

    // Update metadata address to a separate metadata account.
    let meta_1 = derive_address("metadata-account-1");
    let update_ix = h
        .update_metadata_pointer_ix(&mint, &payer, Some(meta_1))
        .unwrap();
    let rep = h.execute_logged(&update_ix);
    assert!(
        rep.error.is_none(),
        "update metadata pointer: {:?}",
        rep.error
    );
    assert_eq!(
        h.mint_metadata_pointer(&mint).unwrap(),
        pv(Some(payer), Some(meta_1))
    );

    // Clear metadata address by updating to None.
    let clear_ix = h.update_metadata_pointer_ix(&mint, &payer, None).unwrap();
    let rep = h.execute_logged(&clear_ix);
    assert!(
        rep.error.is_none(),
        "clear metadata pointer: {:?}",
        rep.error
    );
    assert_eq!(
        h.mint_metadata_pointer(&mint).unwrap(),
        pv(Some(payer), None)
    );
}

#[test]
fn metadata_pointer_unauthorized_update_is_rejected() {
    let h = tokenscope_executor::Harness::new();
    let alice = derive_address("alice");
    let mallory = derive_address("mallory");
    let mint_addr = derive_address("mint/meta-unauth");
    let plan = MintPlan::new(
        6,
        vec![MintExt::MetadataPointer {
            authority: Some(alice),
            metadata_address: Some(mint_addr),
        }],
    );
    let mint = h.create_mint_ext("meta-unauth", &plan).unwrap();

    // Mallory attempts to update the pointer.
    let evil_target = derive_address("evil-metadata");
    let update_ix = h
        .update_metadata_pointer_ix(&mint, &mallory, Some(evil_target))
        .unwrap();
    let rep = h.execute_logged(&update_ix);

    assert_eq!(
        code(&rep),
        Some(OWNER_MISMATCH),
        "unauthorized update must fail with OwnerMismatch: {rep:?}"
    );
    assert_eq!(
        h.mint_metadata_pointer(&mint).unwrap(),
        pv(Some(alice), Some(mint)),
        "pointer must remain unchanged"
    );
}

#[test]
fn metadata_pointer_immutable_rejects_updates_with_no_authority() {
    let h = tokenscope_executor::Harness::new();
    let payer = h.payer();
    let mint_addr = derive_address("mint/meta-immutable");
    let plan = MintPlan::new(
        6,
        vec![MintExt::MetadataPointer {
            authority: None,
            metadata_address: Some(mint_addr),
        }],
    );
    let mint = h.create_mint_ext("meta-immutable", &plan).unwrap();
    assert_eq!(
        h.mint_metadata_pointer(&mint).unwrap(),
        pv(None, Some(mint)),
        "pointer is immutable (no authority)"
    );

    // Any update attempt must fail with NoAuthorityExists (error 29).
    let new_target = derive_address("new-meta");
    let update_ix = h
        .update_metadata_pointer_ix(&mint, &payer, Some(new_target))
        .unwrap();
    let rep = h.execute_logged(&update_ix);

    assert_eq!(
        code(&rep),
        Some(NO_AUTHORITY),
        "immutable pointer update must fail with NoAuthorityExists: {rep:?}"
    );
    assert_eq!(
        h.mint_metadata_pointer(&mint).unwrap(),
        pv(None, Some(mint)),
        "pointer must remain immutable"
    );
}

#[test]
fn group_pointer_lifecycle_and_updates() {
    let h = tokenscope_executor::Harness::new();
    let payer = h.payer();
    let mint_addr = derive_address("mint/group-lifecycle");
    let plan = MintPlan::new(
        6,
        vec![MintExt::GroupPointer {
            authority: Some(payer),
            group_address: Some(mint_addr),
        }],
    );
    let mint = h.create_mint_ext("group-lifecycle", &plan).unwrap();
    assert_eq!(
        h.mint_group_pointer(&mint).unwrap(),
        pv(Some(payer), Some(mint))
    );

    let group_1 = derive_address("group-account-1");
    let update_ix = h
        .update_group_pointer_ix(&mint, &payer, Some(group_1))
        .unwrap();
    let rep = h.execute_logged(&update_ix);
    assert!(rep.error.is_none(), "update group pointer: {:?}", rep.error);
    assert_eq!(
        h.mint_group_pointer(&mint).unwrap(),
        pv(Some(payer), Some(group_1))
    );

    let clear_ix = h.update_group_pointer_ix(&mint, &payer, None).unwrap();
    let rep = h.execute_logged(&clear_ix);
    assert!(rep.error.is_none(), "clear group pointer: {:?}", rep.error);
    assert_eq!(h.mint_group_pointer(&mint).unwrap(), pv(Some(payer), None));
}

#[test]
fn group_pointer_unauthorized_update_is_rejected() {
    let h = tokenscope_executor::Harness::new();
    let alice = derive_address("alice");
    let mallory = derive_address("mallory");
    let mint_addr = derive_address("mint/group-unauth");
    let plan = MintPlan::new(
        6,
        vec![MintExt::GroupPointer {
            authority: Some(alice),
            group_address: Some(mint_addr),
        }],
    );
    let mint = h.create_mint_ext("group-unauth", &plan).unwrap();

    let evil_target = derive_address("evil-group");
    let update_ix = h
        .update_group_pointer_ix(&mint, &mallory, Some(evil_target))
        .unwrap();
    let rep = h.execute_logged(&update_ix);

    assert_eq!(
        code(&rep),
        Some(OWNER_MISMATCH),
        "unauthorized group update must fail: {rep:?}"
    );
    assert_eq!(
        h.mint_group_pointer(&mint).unwrap(),
        pv(Some(alice), Some(mint))
    );
}

#[test]
fn group_pointer_immutable_rejects_updates_with_no_authority() {
    let h = tokenscope_executor::Harness::new();
    let payer = h.payer();
    let mint_addr = derive_address("mint/group-immutable");
    let plan = MintPlan::new(
        6,
        vec![MintExt::GroupPointer {
            authority: None,
            group_address: Some(mint_addr),
        }],
    );
    let mint = h.create_mint_ext("group-immutable", &plan).unwrap();
    assert_eq!(h.mint_group_pointer(&mint).unwrap(), pv(None, Some(mint)));

    let new_target = derive_address("new-group");
    let update_ix = h
        .update_group_pointer_ix(&mint, &payer, Some(new_target))
        .unwrap();
    let rep = h.execute_logged(&update_ix);

    assert_eq!(
        code(&rep),
        Some(NO_AUTHORITY),
        "immutable group pointer must fail with NoAuthorityExists: {rep:?}"
    );
    assert_eq!(h.mint_group_pointer(&mint).unwrap(), pv(None, Some(mint)));
}

#[test]
fn group_member_pointer_lifecycle_and_updates() {
    let h = tokenscope_executor::Harness::new();
    let payer = h.payer();
    let mint_addr = derive_address("mint/member-lifecycle");
    let plan = MintPlan::new(
        6,
        vec![MintExt::GroupMemberPointer {
            authority: Some(payer),
            member_address: Some(mint_addr),
        }],
    );
    let mint = h.create_mint_ext("member-lifecycle", &plan).unwrap();
    assert_eq!(
        h.mint_group_member_pointer(&mint).unwrap(),
        pv(Some(payer), Some(mint))
    );

    let member_1 = derive_address("member-account-1");
    let update_ix = h
        .update_group_member_pointer_ix(&mint, &payer, Some(member_1))
        .unwrap();
    let rep = h.execute_logged(&update_ix);
    assert!(
        rep.error.is_none(),
        "update member pointer: {:?}",
        rep.error
    );
    assert_eq!(
        h.mint_group_member_pointer(&mint).unwrap(),
        pv(Some(payer), Some(member_1))
    );

    let clear_ix = h
        .update_group_member_pointer_ix(&mint, &payer, None)
        .unwrap();
    let rep = h.execute_logged(&clear_ix);
    assert!(rep.error.is_none(), "clear member pointer: {:?}", rep.error);
    assert_eq!(
        h.mint_group_member_pointer(&mint).unwrap(),
        pv(Some(payer), None)
    );
}

#[test]
fn group_member_pointer_unauthorized_update_is_rejected() {
    let h = tokenscope_executor::Harness::new();
    let alice = derive_address("alice");
    let mallory = derive_address("mallory");
    let mint_addr = derive_address("mint/member-unauth");
    let plan = MintPlan::new(
        6,
        vec![MintExt::GroupMemberPointer {
            authority: Some(alice),
            member_address: Some(mint_addr),
        }],
    );
    let mint = h.create_mint_ext("member-unauth", &plan).unwrap();

    let evil_target = derive_address("evil-member");
    let update_ix = h
        .update_group_member_pointer_ix(&mint, &mallory, Some(evil_target))
        .unwrap();
    let rep = h.execute_logged(&update_ix);

    assert_eq!(
        code(&rep),
        Some(OWNER_MISMATCH),
        "unauthorized member update must fail: {rep:?}"
    );
    assert_eq!(
        h.mint_group_member_pointer(&mint).unwrap(),
        pv(Some(alice), Some(mint))
    );
}

#[test]
fn group_member_pointer_immutable_rejects_updates_with_no_authority() {
    let h = tokenscope_executor::Harness::new();
    let payer = h.payer();
    let mint_addr = derive_address("mint/member-immutable");
    let plan = MintPlan::new(
        6,
        vec![MintExt::GroupMemberPointer {
            authority: None,
            member_address: Some(mint_addr),
        }],
    );
    let mint = h.create_mint_ext("member-immutable", &plan).unwrap();
    assert_eq!(
        h.mint_group_member_pointer(&mint).unwrap(),
        pv(None, Some(mint))
    );

    let new_target = derive_address("new-member");
    let update_ix = h
        .update_group_member_pointer_ix(&mint, &payer, Some(new_target))
        .unwrap();
    let rep = h.execute_logged(&update_ix);

    assert_eq!(
        code(&rep),
        Some(NO_AUTHORITY),
        "immutable member pointer must fail with NoAuthorityExists: {rep:?}"
    );
    assert_eq!(
        h.mint_group_member_pointer(&mint).unwrap(),
        pv(None, Some(mint))
    );
}

#[test]
fn multiple_pointers_coexist_on_same_mint() {
    use spl_token_2022_interface::extension::ExtensionType;

    let h = tokenscope_executor::Harness::new();
    let payer = h.payer();
    let mint_addr = derive_address("mint/all-pointers");
    let group_addr = derive_address("shared-group");
    let member_addr = derive_address("shared-member");

    let plan = MintPlan::new(
        6,
        vec![
            MintExt::MetadataPointer {
                authority: Some(payer),
                metadata_address: Some(mint_addr),
            },
            MintExt::GroupPointer {
                authority: Some(payer),
                group_address: Some(group_addr),
            },
            MintExt::GroupMemberPointer {
                authority: Some(payer),
                member_address: Some(member_addr),
            },
        ],
    );
    let mint = h.create_mint_ext("all-pointers", &plan).unwrap();

    // Verify all three extension types are present.
    let ext_types = h.mint_extension_types(&mint).unwrap();
    assert!(ext_types.contains(&ExtensionType::MetadataPointer));
    assert!(ext_types.contains(&ExtensionType::GroupPointer));
    assert!(ext_types.contains(&ExtensionType::GroupMemberPointer));

    // Verify each pointer decodes its own independent state.
    assert_eq!(
        h.mint_metadata_pointer(&mint).unwrap(),
        pv(Some(payer), Some(mint))
    );
    assert_eq!(
        h.mint_group_pointer(&mint).unwrap(),
        pv(Some(payer), Some(group_addr))
    );
    assert_eq!(
        h.mint_group_member_pointer(&mint).unwrap(),
        pv(Some(payer), Some(member_addr))
    );

    // Updating one pointer does not affect the others.
    let updated_meta = derive_address("meta-standalone");
    let update_ix = h
        .update_metadata_pointer_ix(&mint, &payer, Some(updated_meta))
        .unwrap();
    let rep = h.execute_logged(&update_ix);
    assert!(rep.error.is_none());

    assert_eq!(
        h.mint_metadata_pointer(&mint).unwrap(),
        pv(Some(payer), Some(updated_meta))
    );
    assert_eq!(
        h.mint_group_pointer(&mint).unwrap(),
        pv(Some(payer), Some(group_addr)),
        "group pointer must remain unchanged"
    );
    assert_eq!(
        h.mint_group_member_pointer(&mint).unwrap(),
        pv(Some(payer), Some(member_addr)),
        "member pointer must remain unchanged"
    );
}

#[test]
fn pointer_absent_mint_and_null_init_boundaries() {
    let h = tokenscope_executor::Harness::new();
    let payer = h.payer();
    let target = derive_address("pointer-target");

    let plain = h
        .create_mint_ext("plain-no-ptrs", &MintPlan::new(6, vec![]))
        .unwrap();
    assert_eq!(h.mint_metadata_pointer(&plain).unwrap(), None);
    assert_eq!(h.mint_group_pointer(&plain).unwrap(), None);
    assert_eq!(h.mint_group_member_pointer(&plain).unwrap(), None);

    assert!(
        h.execute_logged(
            &h.update_metadata_pointer_ix(&plain, &payer, Some(target))
                .unwrap()
        )
        .error
        .is_some()
    );
    assert!(
        h.execute_logged(
            &h.update_group_pointer_ix(&plain, &payer, Some(target))
                .unwrap()
        )
        .error
        .is_some()
    );
    assert!(
        h.execute_logged(
            &h.update_group_member_pointer_ix(&plain, &payer, Some(target))
                .unwrap()
        )
        .error
        .is_some()
    );
    assert_eq!(h.mint_metadata_pointer(&plain).unwrap(), None);
    assert_eq!(h.mint_group_pointer(&plain).unwrap(), None);
    assert_eq!(h.mint_group_member_pointer(&plain).unwrap(), None);

    for (label, ext) in [
        (
            "null-meta-ptr",
            MintExt::MetadataPointer {
                authority: None,
                metadata_address: None,
            },
        ),
        (
            "null-group-ptr",
            MintExt::GroupPointer {
                authority: None,
                group_address: None,
            },
        ),
        (
            "null-member-ptr",
            MintExt::GroupMemberPointer {
                authority: None,
                member_address: None,
            },
        ),
    ] {
        let plan = MintPlan::new(6, vec![ext]);
        assert!(
            h.create_mint_ext(label, &plan).is_err(),
            "{label} with (None, None) must be rejected"
        );
        assert!(
            h.mint_supply(&derive_address(&format!("mint/{label}")))
                .is_err(),
            "{label} mint must remain uninitialized"
        );
    }

    let plan = MintPlan::new(
        6,
        vec![
            MintExt::MetadataPointer {
                authority: Some(payer),
                metadata_address: None,
            },
            MintExt::GroupPointer {
                authority: Some(payer),
                group_address: None,
            },
            MintExt::GroupMemberPointer {
                authority: Some(payer),
                member_address: None,
            },
        ],
    );
    let mint = h.create_mint_ext("all-ptrs-none-addr", &plan).unwrap();
    assert_eq!(
        h.mint_metadata_pointer(&mint).unwrap(),
        pv(Some(payer), None)
    );
    assert_eq!(h.mint_group_pointer(&mint).unwrap(), pv(Some(payer), None));
    assert_eq!(
        h.mint_group_member_pointer(&mint).unwrap(),
        pv(Some(payer), None)
    );

    let rep = h.execute_logged(
        &h.update_metadata_pointer_ix(&mint, &payer, Some(target))
            .unwrap(),
    );
    assert!(
        rep.error.is_none(),
        "populate metadata pointer: {:?}",
        rep.error
    );
    let rep = h.execute_logged(
        &h.update_group_pointer_ix(&mint, &payer, Some(target))
            .unwrap(),
    );
    assert!(
        rep.error.is_none(),
        "populate group pointer: {:?}",
        rep.error
    );
    let rep = h.execute_logged(
        &h.update_group_member_pointer_ix(&mint, &payer, Some(target))
            .unwrap(),
    );
    assert!(
        rep.error.is_none(),
        "populate group member pointer: {:?}",
        rep.error
    );

    assert_eq!(
        h.mint_metadata_pointer(&mint).unwrap(),
        pv(Some(payer), Some(target))
    );
    assert_eq!(
        h.mint_group_pointer(&mint).unwrap(),
        pv(Some(payer), Some(target))
    );
    assert_eq!(
        h.mint_group_member_pointer(&mint).unwrap(),
        pv(Some(payer), Some(target))
    );
}

#[test]
fn pointer_reinitialize_after_mint_init_is_rejected() {
    use spl_token_2022_interface::extension::{
        group_member_pointer, group_pointer, metadata_pointer,
    };

    let h = tokenscope_executor::Harness::new();
    let payer = h.payer();
    let mallory = derive_address("mallory");
    let mint_addr = derive_address("mint/reinit-ptrs");
    let plan = MintPlan::new(
        6,
        vec![
            MintExt::MetadataPointer {
                authority: Some(payer),
                metadata_address: Some(mint_addr),
            },
            MintExt::GroupPointer {
                authority: Some(payer),
                group_address: Some(mint_addr),
            },
            MintExt::GroupMemberPointer {
                authority: Some(payer),
                member_address: Some(mint_addr),
            },
        ],
    );
    let mint = h.create_mint_ext("reinit-ptrs", &plan).unwrap();
    let snap_before = h.raw_snapshot(&[("mint", mint)]);

    for ix in [
        metadata_pointer::instruction::initialize(&tok(), &mint, Some(mallory), Some(mallory))
            .unwrap(),
        group_pointer::instruction::initialize(&tok(), &mint, Some(mallory), Some(mallory))
            .unwrap(),
        group_member_pointer::instruction::initialize(&tok(), &mint, Some(mallory), Some(mallory))
            .unwrap(),
    ] {
        let rep = h.execute_logged(&ix);
        assert!(
            rep.error.is_some(),
            "reinitializing pointer after mint init must fail"
        );
    }

    assert_eq!(h.raw_snapshot(&[("mint", mint)]), snap_before);
}

#[test]
fn pointer_authorities_rotate_renounce_and_support_multisig() {
    use spl_token_2022_interface::{
        extension::{group_member_pointer, group_pointer, metadata_pointer},
        instruction::{AuthorityType, set_authority},
    };

    let h = tokenscope_executor::Harness::new();
    let payer = h.payer();
    let mallory = derive_address("mallory");
    let s1 = derive_address("ptr-signer-1");
    let s2 = derive_address("ptr-signer-2");
    let s3 = derive_address("ptr-signer-3");
    let ms = h.create_multisig("2of3_ptr", &[&s1, &s2, &s3], 2).unwrap();

    let mint_addr = derive_address("mint/rotate-ptrs");
    let plan = MintPlan::new(
        6,
        vec![
            MintExt::MetadataPointer {
                authority: Some(payer),
                metadata_address: Some(mint_addr),
            },
            MintExt::GroupPointer {
                authority: Some(payer),
                group_address: Some(mint_addr),
            },
            MintExt::GroupMemberPointer {
                authority: Some(payer),
                member_address: Some(mint_addr),
            },
        ],
    );
    let mint = h.create_mint_ext("rotate-ptrs", &plan).unwrap();

    let auth_types = [
        AuthorityType::MetadataPointer,
        AuthorityType::GroupPointer,
        AuthorityType::GroupMemberPointer,
    ];

    for auth_type in &auth_types {
        let ix = set_authority(
            &tok(),
            &mint,
            Some(&mallory),
            auth_type.clone(),
            &mallory,
            &[],
        )
        .unwrap();
        let rep = h.execute_logged(&ix);
        assert_eq!(
            code(&rep),
            Some(OWNER_MISMATCH),
            "unauthorized set_authority({auth_type:?}) must fail with OwnerMismatch: {rep:?}"
        );
    }

    for auth_type in &auth_types {
        let ix = set_authority(&tok(), &mint, Some(&ms), auth_type.clone(), &payer, &[]).unwrap();
        let rep = h.execute_logged(&ix);
        assert!(
            rep.error.is_none(),
            "rotate authority({auth_type:?}) to multisig: {:?}",
            rep.error
        );
    }

    let stale_target = derive_address("stale-payer-target");
    for ix in [
        h.update_metadata_pointer_ix(&mint, &payer, Some(stale_target))
            .unwrap(),
        h.update_group_pointer_ix(&mint, &payer, Some(stale_target))
            .unwrap(),
        h.update_group_member_pointer_ix(&mint, &payer, Some(stale_target))
            .unwrap(),
    ] {
        let rep = h.execute_logged(&ix);
        assert_eq!(
            code(&rep),
            Some(OWNER_MISMATCH),
            "former authority update must fail with OwnerMismatch: {rep:?}"
        );
    }

    let new_addr = derive_address("ms-updated-target");
    let bad_signers: [&[&Pubkey]; 2] = [&[&s1], &[&s1, &s1]];
    for signers in bad_signers {
        for ix in [
            metadata_pointer::instruction::update(&tok(), &mint, &ms, signers, Some(new_addr))
                .unwrap(),
            group_pointer::instruction::update(&tok(), &mint, &ms, signers, Some(new_addr))
                .unwrap(),
            group_member_pointer::instruction::update(&tok(), &mint, &ms, signers, Some(new_addr))
                .unwrap(),
        ] {
            let rep = h.execute_logged(&ix);
            assert!(
                rep.error.is_some(),
                "multisig pointer update with insufficient/duplicate signers must fail"
            );
        }
    }

    let good_signers: &[&Pubkey] = &[&s1, &s2];
    for ix in [
        metadata_pointer::instruction::update(&tok(), &mint, &ms, good_signers, Some(new_addr))
            .unwrap(),
        group_pointer::instruction::update(&tok(), &mint, &ms, good_signers, Some(new_addr))
            .unwrap(),
        group_member_pointer::instruction::update(&tok(), &mint, &ms, good_signers, Some(new_addr))
            .unwrap(),
    ] {
        let rep = h.execute_logged(&ix);
        assert!(
            rep.error.is_none(),
            "2-of-3 multisig pointer update must succeed: {:?}",
            rep.error
        );
    }

    assert_eq!(
        h.mint_metadata_pointer(&mint).unwrap(),
        pv(Some(ms), Some(new_addr))
    );
    assert_eq!(
        h.mint_group_pointer(&mint).unwrap(),
        pv(Some(ms), Some(new_addr))
    );
    assert_eq!(
        h.mint_group_member_pointer(&mint).unwrap(),
        pv(Some(ms), Some(new_addr))
    );

    let renounce_signers: &[&Pubkey] = &[&s2, &s3];
    for auth_type in &auth_types {
        let ix = set_authority(
            &tok(),
            &mint,
            None,
            auth_type.clone(),
            &ms,
            renounce_signers,
        )
        .unwrap();
        let rep = h.execute_logged(&ix);
        assert!(
            rep.error.is_none(),
            "renounce authority({auth_type:?}) via multisig: {:?}",
            rep.error
        );
    }

    assert_eq!(
        h.mint_metadata_pointer(&mint).unwrap(),
        pv(None, Some(new_addr))
    );
    assert_eq!(
        h.mint_group_pointer(&mint).unwrap(),
        pv(None, Some(new_addr))
    );
    assert_eq!(
        h.mint_group_member_pointer(&mint).unwrap(),
        pv(None, Some(new_addr))
    );

    let after_renounce = derive_address("after-renounce-target");
    for ix in [
        metadata_pointer::instruction::update(
            &tok(),
            &mint,
            &ms,
            good_signers,
            Some(after_renounce),
        )
        .unwrap(),
        group_pointer::instruction::update(&tok(), &mint, &ms, good_signers, Some(after_renounce))
            .unwrap(),
        group_member_pointer::instruction::update(
            &tok(),
            &mint,
            &ms,
            good_signers,
            Some(after_renounce),
        )
        .unwrap(),
    ] {
        let rep = h.execute_logged(&ix);
        assert_eq!(
            code(&rep),
            Some(NO_AUTHORITY),
            "post-renounce pointer update must fail with NoAuthorityExists: {rep:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// X21 TokenMetadata. The pinned Token-2022 program stores the record in the mint's TLV data and
// reallocates the mint. The mint must already hold the lamports for its new size: the harness
// treats an under-funded realloc as a rent-state panic, so these tests fund growth first and the
// unfunded case is not exercised as a denial.
// ---------------------------------------------------------------------------------------------

use tokenscope_executor::Harness;

const META_INCORRECT_MINT_AUTHORITY: u32 = 901_952_959;
const META_INCORRECT_UPDATE_AUTHORITY: u32 = 901_952_960;
const META_IMMUTABLE: u32 = 901_952_961;
const META_KEY_NOT_FOUND: u32 = 901_952_962;
const ALREADY_INITIALIZED: u32 = TokenError::ExtensionAlreadyInitialized as u32;
const NAME: u8 = 0;
const SYMBOL: u8 = 1;
const URI: u8 = 2;

/// A mint whose `MetadataPointer` is controlled by the payer and points at the mint itself.
fn metadata_mint(h: &Harness, label: &str) -> Pubkey {
    let me = derive_address(&format!("mint/{label}"));
    h.create_mint_ext(
        label,
        &MintPlan::new(
            6,
            vec![MintExt::MetadataPointer {
                authority: Some(h.payer()),
                metadata_address: Some(me),
            }],
        ),
    )
    .unwrap()
}

/// Fund `mint` for `extra` more bytes than it holds now.
fn fund_growth(h: &Harness, mint: &Pubkey, extra: usize) {
    let len = h.raw_account(mint).unwrap().data.len();
    let ix = h.top_up_rent_ix(mint, len + extra);
    assert_eq!(h.execute_logged(&ix).error, None);
}

fn initialized(h: &Harness, label: &str, update_authority: &Pubkey) -> Pubkey {
    let mint = metadata_mint(h, label);
    fund_growth(h, &mint, 400);
    let ix = h.token_metadata_initialize_ix(
        &mint,
        update_authority,
        &h.payer(),
        "Alpha",
        "ALP",
        "https://example.invalid/alpha.json",
    );
    assert_eq!(h.execute_logged(&ix).error, None);
    mint
}

#[test]
fn x21_metadata_contents_and_update_authority_are_independent_of_the_pointer() {
    let h = Harness::new();
    let (alice, bob) = (derive_address("alice"), derive_address("bob"));
    let mint = initialized(&h, "meta", &alice);

    let view = h.mint_token_metadata(&mint).unwrap().unwrap();
    assert_eq!(view.update_authority, Some(alice));
    assert_eq!(view.mint, mint);
    assert_eq!(
        (view.name.as_str(), view.symbol.as_str(), view.uri.as_str()),
        ("Alpha", "ALP", "https://example.invalid/alpha.json")
    );
    assert!(view.additional.is_empty());
    assert_eq!(
        h.mint_metadata_pointer(&mint).unwrap(),
        pv(Some(h.payer()), Some(mint))
    );

    // Expected denial: the pointer authority and mint authority (the payer) cannot edit metadata.
    let before = h.raw_account(&mint).unwrap();
    let rep =
        h.execute_logged(&h.token_metadata_update_builtin_ix(&mint, &h.payer(), NAME, "Evil"));
    assert_eq!(code(&rep), Some(META_INCORRECT_UPDATE_AUTHORITY), "{rep:?}");
    assert_eq!(h.raw_account(&mint).unwrap(), before);

    // Supported update by the metadata update authority; the record grows by exactly 4 bytes.
    let len = before.data.len();
    let rep =
        h.execute_logged(&h.token_metadata_update_builtin_ix(&mint, &alice, NAME, "Alpha One"));
    assert_eq!(rep.error, None, "{rep:?}");
    assert_eq!(
        h.mint_token_metadata(&mint).unwrap().unwrap().name,
        "Alpha One"
    );
    assert_eq!(h.raw_account(&mint).unwrap().data.len(), len + 4);
    let rep = h.execute_logged(&h.token_metadata_update_builtin_ix(&mint, &alice, SYMBOL, "A1"));
    assert_eq!(rep.error, None, "{rep:?}");
    let rep = h.execute_logged(&h.token_metadata_update_builtin_ix(&mint, &alice, URI, "u"));
    assert_eq!(rep.error, None, "{rep:?}");
    let view = h.mint_token_metadata(&mint).unwrap().unwrap();
    assert_eq!((view.symbol.as_str(), view.uri.as_str()), ("A1", "u"));

    // Moving the pointer does not move or disturb the stored record or its authority.
    let elsewhere = derive_address("elsewhere");
    let rep = h.execute_logged(
        &h.update_metadata_pointer_ix(&mint, &h.payer(), Some(elsewhere))
            .unwrap(),
    );
    assert_eq!(rep.error, None, "{rep:?}");
    let after_move = h.mint_token_metadata(&mint).unwrap().unwrap();
    assert_eq!(after_move, view);
    // Rotating the metadata authority does not touch the pointer authority.
    let rotate = h.token_metadata_update_authority_ix(&mint, &alice, Some(&bob));
    assert_eq!(h.execute_logged(&rotate).error, None);
    assert_eq!(
        h.mint_token_metadata(&mint)
            .unwrap()
            .unwrap()
            .update_authority,
        Some(bob)
    );
    assert_eq!(
        h.mint_metadata_pointer(&mint).unwrap(),
        pv(Some(h.payer()), Some(elsewhere))
    );
    // The former authority is now denied and the new one accepted.
    let rep = h.execute_logged(&h.token_metadata_update_builtin_ix(&mint, &alice, NAME, "X"));
    assert_eq!(code(&rep), Some(META_INCORRECT_UPDATE_AUTHORITY), "{rep:?}");
    let rep = h.execute_logged(&h.token_metadata_update_builtin_ix(&mint, &bob, NAME, "Bob"));
    assert_eq!(rep.error, None, "{rep:?}");
    // Rotating by the wrong key is denied.
    let rep = h.execute_logged(&h.token_metadata_update_authority_ix(&mint, &alice, Some(&alice)));
    assert_eq!(code(&rep), Some(META_INCORRECT_UPDATE_AUTHORITY), "{rep:?}");
}

#[test]
fn x21_additional_metadata_keys_are_added_replaced_and_removed_in_order() {
    let h = Harness::new();
    let alice = derive_address("alice");
    let mint = initialized(&h, "meta", &alice);
    let kv = |h: &Harness| h.mint_token_metadata(&mint).unwrap().unwrap().additional;
    for (k, v) in [("rank", "1"), ("tier", "gold")] {
        let rep = h.execute_logged(&h.token_metadata_update_key_ix(&mint, &alice, k, v));
        assert_eq!(rep.error, None, "{k}: {rep:?}");
    }
    let pair = |k: &str, v: &str| (k.to_string(), v.to_string());
    assert_eq!(kv(&h), vec![pair("rank", "1"), pair("tier", "gold")]);
    // Replace keeps position.
    let rep = h.execute_logged(&h.token_metadata_update_key_ix(&mint, &alice, "rank", "2"));
    assert_eq!(rep.error, None, "{rep:?}");
    assert_eq!(kv(&h), vec![pair("rank", "2"), pair("tier", "gold")]);
    // Removing a missing key is denied unless idempotent; the idempotent call changes nothing.
    let before = h.raw_account(&mint).unwrap();
    let rep = h.execute_logged(&h.token_metadata_remove_key_ix(&mint, &alice, "absent", false));
    assert_eq!(code(&rep), Some(META_KEY_NOT_FOUND), "{rep:?}");
    assert_eq!(h.raw_account(&mint).unwrap(), before);
    let rep = h.execute_logged(&h.token_metadata_remove_key_ix(&mint, &alice, "absent", true));
    assert_eq!(rep.error, None, "{rep:?}");
    assert_eq!(h.raw_account(&mint).unwrap(), before);
    // Removal needs the update authority and then drops exactly that pair.
    let rep = h.execute_logged(&h.token_metadata_remove_key_ix(&mint, &h.payer(), "rank", false));
    assert_eq!(code(&rep), Some(META_INCORRECT_UPDATE_AUTHORITY), "{rep:?}");
    let rep = h.execute_logged(&h.token_metadata_remove_key_ix(&mint, &alice, "rank", false));
    assert_eq!(rep.error, None, "{rep:?}");
    assert_eq!(kv(&h), vec![pair("tier", "gold")]);
    // An unsigned update authority is denied.
    let mut unsigned = h.token_metadata_update_builtin_ix(&mint, &alice, NAME, "Nope");
    unsigned.accounts[1].is_signer = false;
    let rep = h.execute_logged(&unsigned);
    assert_eq!(
        rep.error.as_deref(),
        Some("Failure(MissingRequiredSignature)"),
        "{rep:?}"
    );
    assert_eq!(h.mint_token_metadata(&mint).unwrap().unwrap().name, "Alpha");
}

#[test]
fn x21_initialization_denials_and_immutable_metadata() {
    let h = Harness::new();
    let (alice, mallory) = (derive_address("alice"), derive_address("mallory"));

    // A mint authority other than the signer is denied and leaves no record.
    let mint = metadata_mint(&h, "wrong-auth");
    fund_growth(&h, &mint, 400);
    let before = h.raw_account(&mint).unwrap();
    let rep =
        h.execute_logged(&h.token_metadata_initialize_ix(&mint, &alice, &mallory, "N", "S", "U"));
    assert_eq!(code(&rep), Some(META_INCORRECT_MINT_AUTHORITY), "{rep:?}");
    assert_eq!(h.raw_account(&mint).unwrap(), before);
    assert_eq!(h.mint_token_metadata(&mint).unwrap(), None);

    // A mint without a MetadataPointer cannot hold metadata.
    let bare = h
        .create_mint_ext("bare", &MintPlan::new(6, vec![]))
        .unwrap();
    fund_growth(&h, &bare, 400);
    let before = h.raw_account(&bare).unwrap();
    let rep =
        h.execute_logged(&h.token_metadata_initialize_ix(&bare, &alice, &h.payer(), "N", "S", "U"));
    assert_eq!(
        code(&rep),
        Some(TokenError::InvalidExtensionCombination as u32),
        "{rep:?}"
    );
    assert_eq!(h.raw_account(&bare).unwrap(), before);

    // A second Initialize is denied and the first record stands.
    let mint = initialized(&h, "twice", &alice);
    let rep = h.execute_logged(&h.token_metadata_initialize_ix(
        &mint,
        &mallory,
        &h.payer(),
        "B",
        "B",
        "B",
    ));
    assert_eq!(code(&rep), Some(ALREADY_INITIALIZED), "{rep:?}");
    assert_eq!(h.mint_token_metadata(&mint).unwrap().unwrap().name, "Alpha");

    // Clearing the update authority freezes the record and every later edit is denied.
    let rep = h.execute_logged(&h.token_metadata_update_authority_ix(&mint, &alice, None));
    assert_eq!(rep.error, None, "{rep:?}");
    assert_eq!(
        h.mint_token_metadata(&mint)
            .unwrap()
            .unwrap()
            .update_authority,
        None
    );
    let frozen = h.raw_account(&mint).unwrap();
    for ix in [
        h.token_metadata_update_builtin_ix(&mint, &alice, NAME, "X"),
        h.token_metadata_update_key_ix(&mint, &alice, "k", "v"),
        h.token_metadata_update_authority_ix(&mint, &alice, Some(&alice)),
    ] {
        let rep = h.execute_logged(&ix);
        assert_eq!(code(&rep), Some(META_IMMUTABLE), "{rep:?}");
    }
    assert_eq!(h.raw_account(&mint).unwrap(), frozen);
}
