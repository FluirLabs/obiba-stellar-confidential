extern crate std;

use super::support::{set_spender_data, sim, Sim};
use crate::{TokenError, CLAWBACK_WINDOW};
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    xdr::{Limits, ToXdr, WriteXdr},
    Address, Bytes, BytesN, Error, InvokeError,
};
use stellar_confidential::compliance::{ClawbackData, ComplianceError};

fn code<T, C>(r: Result<Result<T, C>, Result<Error, InvokeError>>) -> Option<u32> {
    match r {
        Ok(_) => None,
        Err(Ok(error)) => Some(error.get_code()),
        Err(Err(_)) => Some(u32::MAX),
    }
}

fn ledger(s: &Sim) -> std::collections::BTreeMap<std::vec::Vec<u8>, std::vec::Vec<u8>> {
    s.e.to_ledger_snapshot()
        .ledger_entries
        .iter()
        .map(|(k, (v, _))| (k.to_xdr(Limits::none()).unwrap(), v.to_xdr(Limits::none()).unwrap()))
        .collect()
}

fn frozen_holder(s: &Sim) -> Address {
    let user = s.bound_user_in(1);
    s.mint.mint(&user, &100);
    s.token.deposit(&user, &user, &100);
    s.token.freeze(&user, &s.timelock);
    user
}

fn hash(s: &Sim) -> BytesN<32> {
    s.e.crypto().sha256(&Bytes::new(&s.e)).to_bytes()
}

#[test]
fn authorization_needs_the_timelock_a_frozen_account_valid_terms_and_a_bound_compliance_key() {
    let s = sim(3, true);
    let user = frozen_holder(&s);
    let dest = Address::generate(&s.e);
    let outsider = Address::generate(&s.e);
    let h = hash(&s);
    let before = ledger(&s);
    let cases = [
        ("outsider operator", code(s.token.try_authorize_clawback(&user, &10, &dest, &0, &h, &s.timelock, &outsider)), TokenError::NotUpgrader as u32),
        ("zero amount", code(s.token.try_authorize_clawback(&user, &0, &dest, &0, &h, &s.timelock, &s.timelock)), ComplianceError::InvalidClawbackAmount as u32),
        ("negative amount", code(s.token.try_authorize_clawback(&user, &-1, &dest, &0, &h, &s.timelock, &s.timelock)), ComplianceError::InvalidClawbackAmount as u32),
        ("destination is the token", code(s.token.try_authorize_clawback(&user, &10, &s.token.address, &0, &h, &s.timelock, &s.timelock)), ComplianceError::InvalidClawbackDestination as u32),
        ("stale nonce", code(s.token.try_authorize_clawback(&user, &10, &dest, &1, &h, &s.timelock, &s.timelock)), TokenError::InvalidClawbackAuthorization as u32),
        ("no compliance key", code(s.token.try_authorize_clawback(&user, &10, &dest, &0, &h, &s.timelock, &s.timelock)), TokenError::ComplianceKeyNotBound as u32),
    ];
    for (label, got, want) in cases {
        assert_eq!(got, Some(want), "{label}");
    }
    let unfrozen = s.bound_user_in(1);
    s.comply(&unfrozen);
    assert_eq!(
        code(s.token.try_authorize_clawback(&unfrozen, &10, &dest, &0, &h, &s.timelock, &s.timelock)),
        Some(ComplianceError::AccountNotFrozen as u32)
    );
    assert_eq!(s.token.clawback_authorization(&user), None);
    let _ = before;
    s.comply(&user);
    s.authorize_claw(&user, 10, &dest);
    assert_eq!(
        code(s.token.try_authorize_clawback(&user, &10, &dest, &0, &h, &s.timelock, &s.timelock)),
        Some(TokenError::ClawbackAuthorizationExists as u32)
    );
    let held = s.token.clawback_authorization(&user).unwrap();
    assert_eq!((held.amount, held.nonce, held.destination.clone()), (10, 0, dest));
    assert_eq!(held.expiry_ledger, s.now() + CLAWBACK_WINDOW);
}

#[test]
fn a_live_delegation_blocks_authorization() {
    let s = sim(3, true);
    let user = s.bound_user_in(1);
    let spender = s.user_in(1, 1);
    s.mint.mint(&user, &100);
    s.token.deposit(&user, &user, &100);
    s.token.merge(&user);
    s.token.set_spender(&user, &spender, &(s.now() + 10_000), &set_spender_data(&s.e));
    s.token.freeze(&user, &s.timelock);
    s.comply(&user);
    let dest = Address::generate(&s.e);
    assert_eq!(
        code(s.token.try_authorize_clawback(&user, &10, &dest, &0, &hash(&s), &s.timelock, &s.timelock)),
        Some(TokenError::DelegationLive as u32)
    );
    s.token.force_revoke_spender(&user, &spender, &s.timelock);
    s.authorize_claw(&user, 10, &dest);
}

#[test]
fn execution_needs_the_authorization_the_committed_proof_and_the_named_submitter() {
    let s = sim(3, true);
    let user = frozen_holder(&s);
    s.comply(&user);
    let dest = Address::generate(&s.e);
    let data = s.claw_data();
    let before = ledger(&s);
    assert_eq!(code(s.token.try_clawback(&user, &data)), Some(TokenError::ClawbackNotAuthorized as u32));
    assert_eq!(ledger(&s), before);
    s.authorize_claw(&user, 10, &dest);
    let authorized = ledger(&s);
    let other = ClawbackData { proof: Bytes::from_array(&s.e, &[1u8; 4]) }.to_xdr(&s.e);
    assert_eq!(code(s.token.try_clawback(&user, &other)), Some(TokenError::ClawbackProofMismatch as u32));
    assert_eq!(ledger(&s), authorized);
    s.e.set_auths(&[]);
    assert!(s.token.try_clawback(&user, &data).is_err());
    s.e.mock_all_auths();
    assert_eq!(ledger(&s), authorized);
    s.token.clawback(&user, &data);
    assert_eq!(s.sac.balance(&dest), 10);
    assert_eq!(s.token.clawback_nonce(&user), 1);
    assert_eq!(s.token.clawback_authorization(&user), None);
    assert_eq!(code(s.token.try_clawback(&user, &data)), Some(TokenError::ClawbackNotAuthorized as u32));
}

#[test]
fn an_authorization_expires_and_can_be_cancelled_by_the_timelock_or_a_guardian_only() {
    let s = sim(3, true);
    let user = frozen_holder(&s);
    s.comply(&user);
    let dest = Address::generate(&s.e);
    s.authorize_claw(&user, 10, &dest);
    s.advance(CLAWBACK_WINDOW + 1);
    assert_eq!(code(s.token.try_clawback(&user, &s.claw_data())), Some(TokenError::ClawbackAuthorizationExpired as u32));
    s.authorize_claw(&user, 10, &dest);
    let outsider = Address::generate(&s.e);
    assert_eq!(code(s.token.try_cancel_clawback(&user, &outsider)), Some(TokenError::InvalidGuardians as u32));
    s.token.cancel_clawback(&user, &s.guardian(1));
    assert_eq!(code(s.token.try_clawback(&user, &s.claw_data())), Some(TokenError::ClawbackNotAuthorized as u32));
    s.authorize_claw(&user, 10, &dest);
    s.token.cancel_clawback(&user, &s.timelock);
    assert_eq!(s.token.clawback_authorization(&user), None);
    assert_eq!(s.sac.balance(&dest), 0);
}

#[test]
fn unfreezing_or_revoking_the_compliance_key_stops_an_authorized_clawback() {
    let s = sim(3, true);
    let user = frozen_holder(&s);
    s.comply(&user);
    let dest = Address::generate(&s.e);
    s.authorize_claw(&user, 10, &dest);
    s.token.unfreeze(&user, &s.timelock);
    assert_eq!(code(s.token.try_clawback(&user, &s.claw_data())), Some(ComplianceError::AccountNotFrozen as u32));
    s.token.freeze(&user, &s.timelock);
    let id = s.token.confidential_balance(&user).auditor_id;
    s.registry().revoke_compliance_key(&id, &s.compliance_registrar);
    assert_eq!(code(s.token.try_clawback(&user, &s.claw_data())), Some(TokenError::ComplianceKeyNotBound as u32));
    assert_eq!(s.sac.balance(&dest), 0);
}

#[test]
fn a_frozen_account_cannot_merge_so_its_commitments_stay_fixed_during_the_delay() {
    let s = sim(3, true);
    let user = frozen_holder(&s);
    assert_eq!(code(s.token.try_merge(&user)), Some(TokenError::PilotFrozen as u32));
    s.token.unfreeze(&user, &s.timelock);
    s.token.merge(&user);
    s.e.ledger().with_mut(|l| l.sequence_number += 1);
}
