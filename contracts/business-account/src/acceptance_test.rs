use soroban_sdk::{testutils::Ledger, vec, BytesN};

use super::{auth, check, lines, plan, public, setup, sign};
use crate::contract::{BusinessAccountError, RunAuth};

fn signature_refused(s: &super::Setup, a: &RunAuth, c: &soroban_sdk::Vec<soroban_sdk::auth::Context>) -> bool {
    let payload = BytesN::from_array(&s.e, &[0u8; 32]);
    matches!(
        s.e.try_invoke_contract_check_auth::<BusinessAccountError>(
            &s.account.address,
            &payload,
            soroban_sdk::IntoVal::into_val(a, &s.e),
            c,
        ),
        Err(Err(_))
    )
}

#[test]
fn acceptance_one_approval_fails() {
    let s = setup(3, 2);
    let r = plan(&s, &lines(&s, 1), 0, 1_100);
    for signer in 0..3 {
        let (a, c) = auth(&s, &r, sign(&s, &r.run, &[signer]), &[0]);
        assert_eq!(check(&s, &a, &c), Err(BusinessAccountError::NotEnoughApprovals));
    }
    let (a, c) = auth(&s, &r, sign(&s, &r.run, &[1, 2]), &[0]);
    assert_eq!(check(&s, &a, &c), Ok(()));
}

#[test]
fn acceptance_same_approver_twice_fails() {
    let s = setup(3, 2);
    let r = plan(&s, &lines(&s, 1), 0, 1_100);
    for signer in 0..3 {
        let (a, c) = auth(&s, &r, sign(&s, &r.run, &[signer, signer]), &[0]);
        assert_eq!(check(&s, &a, &c), Err(BusinessAccountError::DuplicateSigner));
    }
    let (a, c) = auth(&s, &r, sign(&s, &r.run, &[0, 1, 0]), &[0]);
    assert_eq!(check(&s, &a, &c), Err(BusinessAccountError::DuplicateSigner));
    let (a, c) = auth(&s, &r, sign(&s, &r.run, &[0, 1]), &[0]);
    assert_eq!(check(&s, &a, &c), Ok(()));
}

#[test]
fn acceptance_removed_approver_fails() {
    let s = setup(3, 2);
    let r = plan(&s, &lines(&s, 2), 0, 1_100);
    let (pre_signed, c0) = auth(&s, &r, sign(&s, &r.run, &[0, 1]), &[0]);
    s.e.mock_all_auths();
    s.account
        .set_policy(&vec![&s.e, public(&s.e, &s.keys[0]), public(&s.e, &s.keys[2])], &2);
    s.e.set_auths(&[]);
    assert_eq!(check(&s, &pre_signed, &c0), Err(BusinessAccountError::StalePolicy));
    let r = plan(&s, &lines(&s, 2), 0, 1_100);
    let (fresh, c1) = auth(&s, &r, sign(&s, &r.run, &[1, 2]), &[1]);
    assert_eq!(check(&s, &fresh, &c1), Err(BusinessAccountError::UnknownSigner));
    let (ok, c0) = auth(&s, &r, sign(&s, &r.run, &[0, 2]), &[0]);
    assert_eq!(check(&s, &ok, &c0), Ok(()));
}

#[test]
fn acceptance_approval_replayed_for_another_run_fails() {
    let s = setup(3, 2);
    let first = plan(&s, &lines(&s, 2), 0, 1_100);
    let mut second = plan(&s, &lines(&s, 2), 0, 1_100);
    second.run.run_id = BytesN::from_array(&s.e, &[8u8; 32]);
    let approvals = sign(&s, &first.run, &[0, 1]);

    let (replayed, c) = auth(&s, &second, approvals.clone(), &[0]);
    assert!(signature_refused(&s, &replayed, &c));

    let mut twin = plan(&s, &[], 0, 1_100);
    twin.run = first.run.clone();
    twin.run.run_id = BytesN::from_array(&s.e, &[9u8; 32]);
    twin.contexts = first.contexts.clone();
    twin.paths = first.paths.clone();
    let (same_lines, c) = auth(&s, &twin, approvals.clone(), &[0]);
    assert!(signature_refused(&s, &same_lines, &c));

    let mut same_id = plan(&s, &lines(&s, 2), 0, 1_100);
    assert_eq!(same_id.run.run_id, first.run.run_id);
    assert_ne!(same_id.run.root, first.run.root);
    let (swapped, c) = auth(&s, &same_id, approvals.clone(), &[0]);
    assert!(signature_refused(&s, &swapped, &c));

    same_id.run.root = first.run.root.clone();
    let (foreign_line, c) = auth(&s, &same_id, approvals.clone(), &[0]);
    assert_eq!(check(&s, &foreign_line, &c), Err(BusinessAccountError::LineNotApproved));

    let (original, c) = auth(&s, &first, approvals.clone(), &[0]);
    assert_eq!(check(&s, &original, &c), Ok(()));
    assert_eq!(check(&s, &original, &c), Err(BusinessAccountError::LineAlreadyExecuted));
    let (own, c) = auth(&s, &second, sign(&s, &second.run, &[0, 1]), &[0]);
    assert_eq!(check(&s, &own, &c), Ok(()));
}

#[test]
fn acceptance_expired_approval_fails() {
    let s = setup(3, 2);
    let r = plan(&s, &lines(&s, 1), 0, 1_100);
    let (a, c) = auth(&s, &r, sign(&s, &r.run, &[0, 1]), &[0]);
    s.e.ledger().with_mut(|l| l.sequence_number = 1_100);
    let (at_expiry, c_at) = (a.clone(), c.clone());
    s.e.ledger().with_mut(|l| l.sequence_number = 1_101);
    assert_eq!(check(&s, &a, &c), Err(BusinessAccountError::ApprovalExpired));
    s.e.ledger().with_mut(|l| l.sequence_number = 1_000 + 30 * 17_280);
    assert_eq!(check(&s, &a, &c), Err(BusinessAccountError::ApprovalExpired));
    s.e.ledger().with_mut(|l| l.sequence_number = 1_100);
    assert_eq!(check(&s, &at_expiry, &c_at), Ok(()));
}
