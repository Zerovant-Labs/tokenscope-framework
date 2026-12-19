//! Account-state propagation: links run in one persistent session, so the whole tracked state (not
//! only a balance) is carried, and the digests in the record show it. Uses the owned share ledger.

use std::path::PathBuf;

use tokenscope_adapter::{GenericSbfSession, parse_strict_config};
use tokenscope_core::chain::{SessionStep, run_session_chain};

fn programs() -> PathBuf {
    std::env::var_os("TOKENSCOPE_PROGRAM_DIR")
        .map(Into::into)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/sbf-programs")
        })
}

#[test]
fn every_link_starts_from_the_previous_links_full_account_state() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = std::fs::read(root.join("examples/generic-sbf/share-ledger-faulty.json")).unwrap();
    let mut spec = parse_strict_config(&text).unwrap();
    spec.config.elf_path = programs().join("demo_share_ledger_faulty.so");
    let steps: Vec<SessionStep> = spec
        .calls
        .iter()
        .cycle()
        .take(5)
        .enumerate()
        .map(|(i, call)| SessionStep {
            label: format!("link-{i}"),
            calls: vec![call.clone()],
        })
        .collect();
    let mut session = GenericSbfSession::deploy(spec.config.clone()).unwrap();
    let chain = run_session_chain(&mut session, &steps);
    assert_eq!(chain.links.len(), 5, "{:?}", chain.stopped);
    assert!(chain.fully_carried());
    // State really changed along the way, so "carried" is not "nothing happened".
    assert_ne!(
        chain.links[0].state_before_sha256,
        chain.links[4].state_after_sha256
    );
    // Reproducible from a fresh session.
    let mut again = GenericSbfSession::deploy(spec.config).unwrap();
    assert_eq!(run_session_chain(&mut again, &steps), chain);
    // A session that cannot run a link stops the chain with a reason.
    let mut empty = vec![SessionStep {
        label: "empty".into(),
        calls: vec![],
    }];
    empty.extend(steps);
    let stopped = run_session_chain(&mut session, &empty);
    assert!(stopped.links.is_empty());
    assert!(stopped.stopped.unwrap().contains("link 0 could not run"));
    println!("{}", chain.render());
    if let Some(dir) = std::env::var_os("TOKENSCOPE_WRITE_EXAMPLES") {
        let dir = PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("session-chain.json"),
            format!("{}\n", chain.to_json()),
        )
        .unwrap();
    }
}

#[test]
fn an_escrow_session_keeps_every_account_across_links() {
    use tokenscope_adapter::{EscrowAdapter, EscrowFlavor};
    use tokenscope_core::chain::{EscrowSessionStep, run_escrow_session_chain};
    use tokenscope_model::Action;
    let scenario = tokenscope_scenarios::builtin_suite("demo-escrow-vulnerable")
        .into_iter()
        .find(|s| s.initial_balance >= 1_000)
        .unwrap();
    let adapter = EscrowAdapter::with_program_dir(EscrowFlavor::Vulnerable, programs());
    let steps = vec![
        EscrowSessionStep {
            label: "deposit".into(),
            actions: vec![Action::Deposit { amount: 300 }],
        },
        EscrowSessionStep {
            label: "deposit-again".into(),
            actions: vec![Action::Deposit { amount: 200 }],
        },
        EscrowSessionStep {
            label: "withdraw".into(),
            actions: vec![Action::Withdraw],
        },
    ];
    let mut session = adapter.open_session(&scenario).unwrap();
    let initial = session.state_digest();
    let chain = run_escrow_session_chain(&mut session, &steps);
    assert_eq!(chain.links.len(), 3, "{:?}", chain.stopped);
    assert!(chain.fully_carried());
    assert_eq!(chain.links[0].state_before_sha256, initial);
    assert!(
        chain
            .links
            .iter()
            .all(|l| l.state_before_sha256 != l.state_after_sha256)
    );
    // The second deposit saw the first one's vault, not a fresh escrow: the vault holds both.
    let trace = session.trace();
    assert_eq!(trace.steps.len(), 3);
    assert!(
        trace.steps[1].before.vault_amount > 0,
        "the vault kept the first deposit"
    );
    assert_eq!(
        trace.steps[1].before.vault_amount,
        trace.steps[0].after.vault_amount
    );
    // A fresh session starts over, and the whole chain reproduces.
    let mut again = adapter.open_session(&scenario).unwrap();
    assert_eq!(run_escrow_session_chain(&mut again, &steps), chain);
    if let Some(dir) = std::env::var_os("TOKENSCOPE_WRITE_EXAMPLES") {
        let dir = PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("escrow-session-chain.json"),
            format!("{}\n", chain.to_json()),
        )
        .unwrap();
    }
    println!("{}", chain.render());
}
