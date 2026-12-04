extern crate std;

use ed25519_dalek::{Signer, SigningKey};
use soroban_sdk::{
    auth::{Context, ContractContext},
    testutils::{Address as _, BytesN as _, Ledger},
    vec, Address, BytesN, Env, IntoVal, Symbol, Vec,
};

use crate::contract::{
    AccountState, Approval, PersonalAccount, PersonalAccountClient, PersonalAccountError, MIN_RECOVERY_DELAY,
};

struct Rig {
    e: Env,
    account: PersonalAccountClient<'static>,
    device: SigningKey,
    factors: [SigningKey; 3],
    token: Address,
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(e: &Env, k: &SigningKey) -> BytesN<32> {
    BytesN::from_array(e, &k.verifying_key().to_bytes())
}

fn rig() -> Rig {
    let e = Env::default();
    e.ledger().set_sequence_number(1_000);
    let device = key(1);
    let factors = [key(11), key(12), key(13)];
    let recovery = vec![&e, public(&e, &factors[0]), public(&e, &factors[1]), public(&e, &factors[2])];
    let id = e.register(
        PersonalAccount,
        (vec![&e, public(&e, &device)], recovery, 2u32, MIN_RECOVERY_DELAY),
    );
    Rig {
        account: PersonalAccountClient::new(&e, &id),
        token: Address::generate(&e),
        e,
        device,
        factors,
    }
}

fn call(r: &Rig, contract: &Address, name: &str) -> Context {
    Context::Contract(ContractContext {
        contract: contract.clone(),
        fn_name: Symbol::new(&r.e, name),
        args: Vec::new(&r.e),
    })
}

fn check(r: &Rig, signers: &[&SigningKey], contexts: &[Context]) -> Result<(), PersonalAccountError> {
    let payload = BytesN::<32>::random(&r.e);
    let mut approvals = Vec::new(&r.e);
    for k in signers {
        approvals.push_back(Approval {
            public_key: public(&r.e, k),
            signature: BytesN::from_array(&r.e, &k.sign(&payload.to_array()).to_bytes()),
        });
    }
    let mut list = Vec::new(&r.e);
    for c in contexts {
        list.push_back(c.clone());
    }
    r.e.try_invoke_contract_check_auth::<PersonalAccountError>(
        &r.account.address,
        &payload,
        approvals.into_val(&r.e),
        &list,
    )
    .map_err(|e| e.unwrap())
}

#[test]
fn a_device_spends_and_recovery_factors_cannot() {
    let r = rig();
    let transfer = call(&r, &r.token, "confidential_transfer");
    assert_eq!(check(&r, &[&r.device], &[transfer.clone()]), Ok(()));
    assert_eq!(
        check(&r, &[&r.factors[0], &r.factors[1], &r.factors[2]], &[transfer.clone()]),
        Err(PersonalAccountError::NotEnoughApprovals)
    );
    assert_eq!(check(&r, &[&key(99)], &[transfer.clone()]), Err(PersonalAccountError::UnknownSigner));
    assert_eq!(
        check(&r, &[&r.device, &r.device], &[transfer.clone()]),
        Err(PersonalAccountError::DuplicateSigner)
    );
    assert_eq!(check(&r, &[], &[transfer]), Err(PersonalAccountError::NotEnoughApprovals));
}

#[test]
fn a_wrong_signature_fails_auth() {
    let r = rig();
    let payload = BytesN::<32>::random(&r.e);
    let other = BytesN::<32>::random(&r.e);
    let approvals = vec![
        &r.e,
        Approval {
            public_key: public(&r.e, &r.device),
            signature: BytesN::from_array(&r.e, &r.device.sign(&other.to_array()).to_bytes()),
        },
    ];
    let contexts = vec![&r.e, call(&r, &r.token, "withdraw")];
    assert!(r
        .e
        .try_invoke_contract_check_auth::<PersonalAccountError>(&r.account.address, &payload, approvals.into_val(&r.e), &contexts)
        .is_err());
}

#[test]
fn any_single_factor_or_device_locks_and_a_lock_blocks_every_outgoing_call_but_merge() {
    let r = rig();
    let me = r.account.address.clone();
    assert_eq!(check(&r, &[&r.factors[2]], &[call(&r, &me, "self_lock")]), Ok(()));
    assert_eq!(check(&r, &[&r.device], &[call(&r, &me, "self_lock")]), Ok(()));
    r.e.mock_all_auths();
    r.account.self_lock();
    assert_eq!(r.account.state(), AccountState::Locked);
    for name in ["confidential_transfer", "withdraw", "set_spender", "rekey", "confidential_transfer_batch"] {
        assert_eq!(
            check(&r, &[&r.device], &[call(&r, &r.token, name)]),
            Err(PersonalAccountError::NotEnoughApprovals),
            "{name}"
        );
    }
    assert_eq!(check(&r, &[&r.device], &[call(&r, &r.token, "merge")]), Ok(()));
    assert_eq!(check(&r, &[&r.device], &[call(&r, &me, "set_signers")]), Err(PersonalAccountError::NotEnoughApprovals));
}

#[test]
fn recovery_needs_the_quorum_and_the_delay_then_allows_only_rekey_until_unlocked() {
    let r = rig();
    let me = r.account.address.clone();
    let fresh = key(2);
    assert_eq!(
        check(&r, &[&r.factors[0]], &[call(&r, &me, "begin_recovery")]),
        Err(PersonalAccountError::NotEnoughApprovals)
    );
    assert_eq!(check(&r, &[&r.factors[0], &r.factors[1]], &[call(&r, &me, "begin_recovery")]), Ok(()));
    assert_eq!(
        check(&r, &[&r.device], &[call(&r, &me, "begin_recovery")]),
        Err(PersonalAccountError::NotEnoughApprovals)
    );
    r.e.mock_all_auths();
    assert_eq!(
        r.account.try_begin_recovery(&vec![&r.e, public(&r.e, &fresh)]).err().unwrap().unwrap(),
        soroban_sdk::Error::from(PersonalAccountError::WrongState)
    );
    r.account.self_lock();
    assert_eq!(
        r.account.try_begin_recovery(&vec![&r.e, public(&r.e, &r.factors[0])]).err().unwrap().unwrap(),
        soroban_sdk::Error::from(PersonalAccountError::InvalidPolicy)
    );
    r.account.begin_recovery(&vec![&r.e, public(&r.e, &fresh)]);
    r.e.ledger().with_mut(|l| l.sequence_number += MIN_RECOVERY_DELAY - 1);
    assert_eq!(
        r.account.try_finish_recovery().err().unwrap().unwrap(),
        soroban_sdk::Error::from(PersonalAccountError::RecoveryNotReady)
    );
    r.e.ledger().with_mut(|l| l.sequence_number += 1);
    r.account.finish_recovery();
    assert_eq!(r.account.state(), AccountState::SignersRotated);
    assert_eq!(r.account.policy().signers, vec![&r.e, public(&r.e, &fresh)]);

    assert_eq!(check(&r, &[&r.device], &[call(&r, &r.token, "rekey")]), Err(PersonalAccountError::UnknownSigner));
    assert_eq!(check(&r, &[&fresh], &[call(&r, &r.token, "rekey")]), Ok(()));
    assert_eq!(check(&r, &[&fresh], &[call(&r, &r.token, "merge")]), Ok(()));
    assert_eq!(
        check(&r, &[&fresh], &[call(&r, &r.token, "confidential_transfer")]),
        Err(PersonalAccountError::NotEnoughApprovals)
    );
    assert_eq!(check(&r, &[&fresh], &[call(&r, &me, "unlock")]), Err(PersonalAccountError::NotEnoughApprovals));
    assert_eq!(check(&r, &[&r.factors[1], &r.factors[2]], &[call(&r, &me, "unlock")]), Ok(()));
    r.account.unlock();
    assert_eq!(r.account.state(), AccountState::Active);
    assert_eq!(check(&r, &[&fresh], &[call(&r, &r.token, "confidential_transfer")]), Ok(()));
}

#[test]
fn a_single_factor_vetoes_a_pending_recovery() {
    let r = rig();
    let me = r.account.address.clone();
    assert_eq!(check(&r, &[&r.factors[2]], &[call(&r, &me, "cancel_recovery")]), Ok(()));
    r.e.mock_all_auths();
    r.account.self_lock();
    r.account.begin_recovery(&vec![&r.e, public(&r.e, &key(3))]);
    r.account.cancel_recovery();
    assert_eq!(r.account.pending_recovery(), None);
    r.e.ledger().with_mut(|l| l.sequence_number += MIN_RECOVERY_DELAY);
    assert_eq!(r.account.try_finish_recovery().err().unwrap().unwrap(), soroban_sdk::Error::from(PersonalAccountError::NoRecovery));
    assert_eq!(r.account.state(), AccountState::Locked);
}

#[test]
fn unknown_self_calls_and_device_rotation_while_locked_are_refused() {
    let r = rig();
    let me = r.account.address.clone();
    assert_eq!(check(&r, &[&r.device], &[call(&r, &me, "finish_recovery")]), Err(PersonalAccountError::ContextNotAllowed));
    assert_eq!(check(&r, &[&r.device], &[call(&r, &me, "upgrade")]), Err(PersonalAccountError::ContextNotAllowed));
    assert_eq!(check(&r, &[&r.device], &[call(&r, &me, "set_signers")]), Ok(()));
    r.e.mock_all_auths();
    r.account.self_lock();
    assert_eq!(
        r.account.try_set_signers(&vec![&r.e, public(&r.e, &key(4))]).err().unwrap().unwrap(),
        soroban_sdk::Error::from(PersonalAccountError::WrongState)
    );
}

#[test]
fn the_constructor_rejects_weak_or_overlapping_policies() {
    let cases: [(std::vec::Vec<u8>, std::vec::Vec<u8>, u32, u32); 6] = [
        (std::vec![], std::vec![11], 1, MIN_RECOVERY_DELAY),
        (std::vec![1], std::vec![11], 0, MIN_RECOVERY_DELAY),
        (std::vec![1], std::vec![11], 2, MIN_RECOVERY_DELAY),
        (std::vec![1], std::vec![11, 12], 1, MIN_RECOVERY_DELAY - 1),
        (std::vec![1], std::vec![1, 12], 1, MIN_RECOVERY_DELAY),
        (std::vec![1, 1], std::vec![11], 1, MIN_RECOVERY_DELAY),
    ];
    let build = |signers: &[u8], recovery: &[u8], threshold: u32, delay: u32| {
        let e = Env::default();
        let mut s = Vec::new(&e);
        for k in signers {
            s.push_back(public(&e, &key(*k)));
        }
        let mut f = Vec::new(&e);
        for k in recovery {
            f.push_back(public(&e, &key(*k)));
        }
        e.register(PersonalAccount, (s, f, threshold, delay));
    };
    for (signers, recovery, threshold, delay) in cases {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| build(&signers, &recovery, threshold, delay)));
        assert!(result.is_err(), "{signers:?} {recovery:?} {threshold} {delay}");
    }
    build(&[1], &[11, 12], 2, MIN_RECOVERY_DELAY);
}
