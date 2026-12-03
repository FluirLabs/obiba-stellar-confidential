extern crate std;

use soroban_sdk::{
    auth::{Context, ContractContext},
    testutils::{Address as _, Ledger},
    vec, Address, BytesN, IntoVal, Symbol, Val, Vec,
};

use super::{check, leaf_of, lines, plan, public, setup, sign, transfer, tree, Setup};
use crate::contract::{BusinessAccountError, LineProof, RunApproval, RunAuth, RunPurpose};

const DAY: u32 = 17_280;

fn run_for(s: &Setup, contexts: &[Context], purpose: RunPurpose, line_count: u32) -> (RunApproval, std::vec::Vec<Vec<BytesN<32>>>) {
    let leaves: std::vec::Vec<BytesN<32>> = contexts
        .iter()
        .enumerate()
        .map(|(i, c)| leaf_of(s, i as u32, c))
        .collect();
    let (root, paths) = tree(&s.e, &leaves);
    (
        RunApproval {
            run_id: BytesN::from_array(&s.e, &[9u8; 32]),
            root,
            line_count,
            issued_ledger: s.e.ledger().sequence(),
            expiry_ledger: s.e.ledger().sequence() + 100,
            nonce: 0,
            policy_version: s.account.policy_version(),
            purpose,
        },
        paths,
    )
}

fn submit(s: &Setup, run: &RunApproval, paths: &[Vec<BytesN<32>>], contexts: &[Context], picks: &[usize]) -> Result<(), BusinessAccountError> {
    let mut proofs = Vec::new(&s.e);
    let mut calls = Vec::new(&s.e);
    for &i in picks {
        proofs.push_back(LineProof { index: i as u32, path: paths[i].clone() });
        calls.push_back(contexts[i].clone());
    }
    let auth = RunAuth { run: run.clone(), approvals: sign(s, run, &[0]), lines: proofs };
    check(s, &auth, &calls)
}

fn self_call(s: &Setup, name: &str, args: Vec<Val>) -> Context {
    Context::Contract(ContractContext {
        contract: s.account.address.clone(),
        fn_name: Symbol::new(&s.e, name),
        args,
    })
}

fn token_call(s: &Setup, name: &str) -> Context {
    Context::Contract(ContractContext {
        contract: s.token.clone(),
        fn_name: Symbol::new(&s.e, name),
        args: (s.account.address.clone(), Address::generate(&s.e), 5i128).into_val(&s.e),
    })
}

#[test]
fn line_thirty_one_of_a_thirty_line_run_is_refused_across_submissions() {
    let s = setup(1, 1);
    let contexts: std::vec::Vec<Context> = lines(&s, 31).iter().map(|(to, d)| transfer(&s, to, d)).collect();
    let (run, paths) = run_for(&s, &contexts, RunPurpose::Payroll, 30);
    for batch in [0..10usize, 10..20, 20..30] {
        let picks: std::vec::Vec<usize> = batch.collect();
        assert_eq!(submit(&s, &run, &paths, &contexts, &picks), Ok(()));
    }
    assert_eq!(submit(&s, &run, &paths, &contexts, &[30]), Err(BusinessAccountError::LineOutOfRange));
    assert_eq!(submit(&s, &run, &paths, &contexts, &[29]), Err(BusinessAccountError::LineAlreadyExecuted));
    assert_eq!(submit(&s, &run, &paths, &contexts, &[30]), Err(BusinessAccountError::LineOutOfRange));
}

#[test]
fn an_approval_for_an_old_or_future_policy_version_is_refused() {
    let s = setup(2, 1);
    let contexts: std::vec::Vec<Context> = lines(&s, 2).iter().map(|(to, d)| transfer(&s, to, d)).collect();
    let (run, paths) = run_for(&s, &contexts, RunPurpose::Payroll, 2);
    let mut future = run.clone();
    future.policy_version += 1;
    assert_eq!(submit(&s, &future, &paths, &contexts, &[0]), Err(BusinessAccountError::StalePolicy));
    assert_eq!(s.account.policy_version(), 1);
    s.e.mock_all_auths();
    s.account.set_policy(&vec![&s.e, public(&s.e, &s.keys[0]), public(&s.e, &s.keys[1])], &1);
    s.e.set_auths(&[]);
    assert_eq!(s.account.policy_version(), 2);
    assert_eq!(submit(&s, &run, &paths, &contexts, &[0]), Err(BusinessAccountError::StalePolicy));
    assert_eq!(submit(&s, &future, &paths, &contexts, &[1]), Ok(()));
}

#[test]
fn an_approval_lives_at_most_seven_days_from_issue_and_not_before_it() {
    let s = setup(1, 1);
    s.e.ledger().with_mut(|l| l.sequence_number = 10 * DAY);
    let contexts: std::vec::Vec<Context> = lines(&s, 4).iter().map(|(to, d)| transfer(&s, to, d)).collect();
    let (base, paths) = run_for(&s, &contexts, RunPurpose::Payroll, 4);
    let now = s.e.ledger().sequence();
    let mut too_long = base.clone();
    too_long.expiry_ledger = now + 7 * DAY + 1;
    assert_eq!(submit(&s, &too_long, &paths, &contexts, &[0]), Err(BusinessAccountError::ApprovalTooLong));
    let mut not_yet = base.clone();
    not_yet.issued_ledger = now + 1;
    assert_eq!(submit(&s, &not_yet, &paths, &contexts, &[0]), Err(BusinessAccountError::ApprovalNotYetValid));
    let mut backdated = base.clone();
    backdated.issued_ledger = now - 6 * DAY;
    backdated.expiry_ledger = now + 2 * DAY;
    assert_eq!(submit(&s, &backdated, &paths, &contexts, &[0]), Err(BusinessAccountError::ApprovalTooLong));
    let mut edge = base.clone();
    edge.expiry_ledger = now + 7 * DAY;
    assert_eq!(submit(&s, &edge, &paths, &contexts, &[1]), Ok(()));
    s.e.ledger().with_mut(|l| l.sequence_number = now + 7 * DAY + 1);
    assert_eq!(submit(&s, &edge, &paths, &contexts, &[2]), Err(BusinessAccountError::ApprovalExpired));
}

#[test]
fn administration_needs_its_own_run_and_payroll_runs_only_pay() {
    let s = setup(1, 1);
    let signers: Vec<BytesN<32>> = vec![&s.e, public(&s.e, &s.keys[0])];
    let admin_calls = [
        self_call(&s, "set_policy", (signers.clone(), 1u32).into_val(&s.e)),
        self_call(&s, "revoke_approvals", (5u64,).into_val(&s.e)),
        token_call(&s, "withdraw"),
        token_call(&s, "register"),
        token_call(&s, "set_spender"),
    ];
    for call in &admin_calls {
        let contexts = [call.clone()];
        let (payroll, paths) = run_for(&s, &contexts, RunPurpose::Payroll, 1);
        assert_eq!(submit(&s, &payroll, &paths, &contexts, &[0]), Err(BusinessAccountError::PurposeNotAllowed));
        let (admin, paths) = run_for(&s, &contexts, RunPurpose::Administration, 1);
        assert_eq!(submit(&s, &admin, &paths, &contexts, &[0]), Ok(()));
    }
    for name in ["confidential_transfer", "merge", "deposit", "deposit_with_receipt"] {
        let contexts = [token_call(&s, name)];
        let (admin, paths) = run_for(&s, &contexts, RunPurpose::Administration, 1);
        assert_eq!(submit(&s, &admin, &paths, &contexts, &[0]), Err(BusinessAccountError::PurposeNotAllowed), "{name}");
        let (payroll, paths) = run_for(&s, &contexts, RunPurpose::Payroll, 1);
        assert_eq!(submit(&s, &payroll, &paths, &contexts, &[0]), Ok(()), "{name}");
    }
    let mixed = [transfer(&s, &Address::generate(&s.e), &lines(&s, 1)[0].1), admin_calls[0].clone()];
    let (payroll, paths) = run_for(&s, &mixed, RunPurpose::Payroll, 2);
    assert_eq!(submit(&s, &payroll, &paths, &mixed, &[0, 1]), Err(BusinessAccountError::PurposeNotAllowed));
}

#[test]
fn every_signed_field_changes_the_digest_and_empty_or_oversized_runs_are_refused() {
    let s = setup(1, 1);
    let contexts: std::vec::Vec<Context> = lines(&s, 2).iter().map(|(to, d)| transfer(&s, to, d)).collect();
    let (run, paths) = run_for(&s, &contexts, RunPurpose::Payroll, 2);
    let base = s.account.run_digest(&run);
    let mut variants = std::vec::Vec::new();
    let mut v = run.clone(); v.line_count += 1; variants.push(v);
    let mut v = run.clone(); v.issued_ledger -= 1; variants.push(v);
    let mut v = run.clone(); v.expiry_ledger += 1; variants.push(v);
    let mut v = run.clone(); v.nonce += 1; variants.push(v);
    let mut v = run.clone(); v.policy_version += 1; variants.push(v);
    let mut v = run.clone(); v.purpose = RunPurpose::Administration; variants.push(v);
    let mut v = run.clone(); v.run_id = BytesN::from_array(&s.e, &[1u8; 32]); variants.push(v);
    for variant in &variants {
        assert_ne!(s.account.run_digest(variant), base);
        let auth = RunAuth {
            run: variant.clone(),
            approvals: sign(&s, &run, &[0]),
            lines: vec![&s.e, LineProof { index: 0, path: paths[0].clone() }],
        };
        assert!(check(&s, &auth, &vec![&s.e, contexts[0].clone()]).is_err());
    }
    for count in [0u32, (1 << 16) + 1] {
        let mut bad = run.clone();
        bad.line_count = count;
        assert_eq!(submit(&s, &bad, &paths, &contexts, &[0]), Err(BusinessAccountError::InvalidRun));
    }
    let _ = plan(&s, &lines(&s, 1), 0, 1_100);
}
