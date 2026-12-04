extern crate std;

use super::support::{set_spender_data, sim, zero_field, Sim};
use super::multiple_of_g;
use crate::{AssetStatus, RekeyData, RekeyPayload, TokenError};
use soroban_sdk::{testutils::Events as _, xdr::ToXdr, Address, Bytes, Env, Error, InvokeError};
use stellar_confidential::{ConfidentialAccount, ConfidentialTokenError, ConfidentialTokenStorageKey};

fn verifier(s: &Sim) -> Address {
    s.e.register(super::wasm("obiba_batch_verifier").as_slice(), (super::vk(&s.e, "rekey"),))
}

fn code<T, C>(r: Result<Result<T, C>, Result<Error, InvokeError>>) -> Option<u32> {
    match r {
        Ok(_) => None,
        Err(Ok(error)) => Some(error.get_code()),
        Err(Err(_)) => Some(u32::MAX),
    }
}

fn stored(s: &Sim, account: &Address) -> ConfidentialAccount {
    s.e.as_contract(&s.token.address, || {
        s.e.storage()
            .persistent()
            .get(&ConfidentialTokenStorageKey::Account(account.clone()))
            .unwrap()
    })
}

fn data(e: &Env) -> Bytes {
    RekeyData {
        payload: RekeyPayload {
            y_new: multiple_of_g(e, 5),
            pvk_new: multiple_of_g(e, 6),
            c_spend_new: multiple_of_g(e, 7),
            r_e_point: multiple_of_g(e, 8),
            sigma: zero_field(e),
            b_tilde: zero_field(e),
            b_tilde_aud_s: zero_field(e),
            r_tilde_aud_s: zero_field(e),
        },
        proof: Bytes::new(e),
    }
    .to_xdr(e)
}

#[allow(dead_code)]
fn names(s: &Sim) -> std::vec::Vec<std::string::String> {
    use soroban_sdk::xdr::{ContractEventBody, ScSymbol, ScVal};
    s.e.events()
        .all()
        .filter_by_contract(&s.token.address)
        .events()
        .iter()
        .filter_map(|event| {
            let ContractEventBody::V0(body) = &event.body;
            match body.topics.first() {
                Some(ScVal::Symbol(ScSymbol(name))) => Some(name.to_utf8_string_lossy()),
                _ => None,
            }
        })
        .collect()
}

#[test]
fn rekey_needs_a_timelock_installed_verifier() {
    let s = sim(3, true);
    let user = s.user(1);
    assert_eq!(code(s.token.try_rekey(&user, &data(&s.e))), Some(TokenError::RekeyVerifierUnset as u32));
    let verifier = verifier(&s);
    assert_eq!(
        code(s.token.try_set_rekey_verifier(&verifier, &s.registrar)),
        Some(TokenError::NotUpgrader as u32)
    );
    let proof_verifier = s.token.verifier();
    s.token.set_rekey_verifier(&verifier, &s.timelock);
    assert_eq!(s.token.rekey_verifier(), Some(verifier.clone()));
    assert_eq!(s.token.verifier(), proof_verifier);
    assert_ne!(s.token.verifier(), verifier);
}

#[test]
fn a_rejected_rekey_proof_changes_nothing() {
    let s = sim(3, true);
    let user = s.user(1);
    s.token.set_rekey_verifier(&verifier(&s), &s.timelock);
    let before = stored(&s, &user);
    assert_eq!(
        code(s.token.try_rekey(&user, &data(&s.e))),
        Some(ConfidentialTokenError::InvalidProof as u32)
    );
    assert_eq!(stored(&s, &user), before);
    assert_eq!(s.token.key_epoch(&user), 0);
}

#[test]
fn rekey_fails_closed_while_any_delegation_exists_and_works_after_revoke() {
    let s = sim(3, true);
    let user = s.user(1);
    let spender = s.user(1);
    s.mint.mint(&user, &100);
    s.token.deposit(&user, &user, &100);
    s.token.merge(&user);
    s.token.set_rekey_verifier(&verifier(&s), &s.timelock);
    s.token.set_spender(&user, &spender, &(s.now() + 10_000), &set_spender_data(&s.e));
    let before = stored(&s, &user);
    assert_eq!(code(s.token.try_rekey(&user, &data(&s.e))), Some(TokenError::DelegationLive as u32));
    assert_eq!(stored(&s, &user), before);
    s.token.revoke_spender(&user, &spender);
    assert_eq!(
        code(s.token.try_rekey(&user, &data(&s.e))),
        Some(ConfidentialTokenError::InvalidProof as u32)
    );
    assert_eq!(s.token.key_epoch(&user), 0);
}

#[test]
fn rekey_is_blocked_by_halt_restriction_freeze_and_missing_auth() {
    let s = sim(3, true);
    let user = s.user(1);
    s.token.set_rekey_verifier(&verifier(&s), &s.timelock);
    s.token.freeze(&user, &s.timelock);
    assert_eq!(code(s.token.try_rekey(&user, &data(&s.e))), Some(TokenError::PilotFrozen as u32));
    s.token.unfreeze(&user, &s.timelock);
    s.token.set_asset_status(&AssetStatus::Restricted, &s.timelock);
    assert_eq!(code(s.token.try_rekey(&user, &data(&s.e))), Some(TokenError::AssetRestricted as u32));
    s.token.set_asset_status(&AssetStatus::Active, &s.timelock);
    s.token.emergency_halt(&s.guardian(0));
    assert_eq!(code(s.token.try_rekey(&user, &data(&s.e))), Some(TokenError::Halted as u32));
    s.token.lift_halt(&s.timelock);
    s.e.set_auths(&[]);
    assert!(s.token.try_rekey(&user, &data(&s.e)).is_err());
    assert_eq!(s.token.key_epoch(&user), 0);
}
