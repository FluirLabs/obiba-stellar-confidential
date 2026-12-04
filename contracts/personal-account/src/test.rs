extern crate std;

use ed25519_dalek::{Signer, SigningKey};
use soroban_sdk::{
    auth::{Context, ContractContext},
    testutils::{Address as _, BytesN as _, Ledger},
    vec, Address, BytesN, Env, IntoVal, Symbol, Vec,
};

use crate::contract::{
    AccountState, Approval, Device, PasskeyAssertion, PersonalAccount, PersonalAccountClient, PersonalAccountError,
    MIN_RECOVERY_DELAY,
};

const RP: [u8; 32] = [42u8; 32];

fn dev(e: &Env, k: &SigningKey) -> Device {
    Device::Ed25519(public(e, k))
}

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
        (vec![&e, dev(&e, &device)], recovery, 2u32, MIN_RECOVERY_DELAY, BytesN::from_array(&e, &RP)),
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
        approvals.push_back(Approval::Ed25519(
            public(&r.e, k),
            BytesN::from_array(&r.e, &k.sign(&payload.to_array()).to_bytes()),
        ));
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
        Approval::Ed25519(
            public(&r.e, &r.device),
            BytesN::from_array(&r.e, &r.device.sign(&other.to_array()).to_bytes()),
        ),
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
        r.account.try_begin_recovery(&vec![&r.e, dev(&r.e, &fresh)]).err().unwrap().unwrap(),
        soroban_sdk::Error::from(PersonalAccountError::WrongState)
    );
    r.account.self_lock();
    assert_eq!(
        r.account.try_begin_recovery(&vec![&r.e, dev(&r.e, &r.factors[0])]).err().unwrap().unwrap(),
        soroban_sdk::Error::from(PersonalAccountError::InvalidPolicy)
    );
    r.account.begin_recovery(&vec![&r.e, dev(&r.e, &fresh)]);
    r.e.ledger().with_mut(|l| l.sequence_number += MIN_RECOVERY_DELAY - 1);
    assert_eq!(
        r.account.try_finish_recovery().err().unwrap().unwrap(),
        soroban_sdk::Error::from(PersonalAccountError::RecoveryNotReady)
    );
    r.e.ledger().with_mut(|l| l.sequence_number += 1);
    r.account.finish_recovery();
    assert_eq!(r.account.state(), AccountState::SignersRotated);
    assert_eq!(r.account.policy().signers, vec![&r.e, dev(&r.e, &fresh)]);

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
    r.account.begin_recovery(&vec![&r.e, dev(&r.e, &key(3))]);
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
        r.account.try_set_signers(&vec![&r.e, dev(&r.e, &key(4))]).err().unwrap().unwrap(),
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
            s.push_back(dev(&e, &key(*k)));
        }
        let mut f = Vec::new(&e);
        for k in recovery {
            f.push_back(public(&e, &key(*k)));
        }
        e.register(PersonalAccount, (s, f, threshold, delay, BytesN::from_array(&e, &RP)));
    };
    for (signers, recovery, threshold, delay) in cases {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| build(&signers, &recovery, threshold, delay)));
        assert!(result.is_err(), "{signers:?} {recovery:?} {threshold} {delay}");
    }
    build(&[1], &[11, 12], 2, MIN_RECOVERY_DELAY);
}

fn b64url(bytes: &[u8]) -> std::string::String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = std::string::String::new();
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        for (i, shift) in [18, 12, 6, 0].iter().enumerate() {
            if i <= chunk.len() {
                out.push(T[((n >> shift) & 63) as usize] as char);
            }
        }
    }
    out
}

struct Passkey {
    key: p256::ecdsa::SigningKey,
}

impl Passkey {
    fn new(seed: u8) -> Self {
        Passkey { key: p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap() }
    }

    fn public(&self, e: &Env) -> BytesN<65> {
        let point = self.key.verifying_key().to_encoded_point(false);
        BytesN::from_array(e, point.as_bytes().try_into().unwrap())
    }

    fn assert(&self, e: &Env, payload: &[u8; 32], rp: [u8; 32], flags: u8, kind: &str, challenge: Option<std::string::String>) -> Approval {
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        use sha2::{Digest, Sha256};
        let mut ad = rp.to_vec();
        ad.push(flags);
        ad.extend_from_slice(&[0, 0, 0, 1]);
        let json = std::format!(
            "{{\"type\":\"{kind}\",\"challenge\":\"{}\",\"origin\":\"https://app.obibajk.com\",\"crossOrigin\":false}}",
            challenge.unwrap_or_else(|| b64url(payload))
        );
        let mut message = ad.clone();
        message.extend_from_slice(&Sha256::digest(json.as_bytes()));
        let sig: p256::ecdsa::Signature = self.key.sign_prehash(&Sha256::digest(&message)).unwrap();
        let sig = sig.normalize_s().unwrap_or(sig);
        Approval::Passkey(PasskeyAssertion {
            public_key: self.public(e),
            authenticator_data: soroban_sdk::Bytes::from_slice(e, &ad),
            client_data_json: soroban_sdk::Bytes::from_slice(e, json.as_bytes()),
            signature: BytesN::from_array(e, &sig.to_bytes().into()),
        })
    }
}

fn passkey_rig() -> (Rig, Passkey) {
    let e = Env::default();
    e.ledger().set_sequence_number(1_000);
    let pk = Passkey::new(7);
    let factors = [key(11), key(12), key(13)];
    let recovery = vec![&e, public(&e, &factors[0]), public(&e, &factors[1]), public(&e, &factors[2])];
    let id = e.register(
        PersonalAccount,
        (vec![&e, Device::Passkey(pk.public(&e))], recovery, 2u32, MIN_RECOVERY_DELAY, BytesN::from_array(&e, &RP)),
    );
    (
        Rig { account: PersonalAccountClient::new(&e, &id), token: Address::generate(&e), e, device: key(1), factors },
        pk,
    )
}

fn check_with(r: &Rig, approvals: std::vec::Vec<Approval>, payload: &BytesN<32>, contexts: &[Context]) -> Result<(), PersonalAccountError> {
    let mut list = Vec::new(&r.e);
    for c in contexts {
        list.push_back(c.clone());
    }
    let mut a = Vec::new(&r.e);
    for x in approvals {
        a.push_back(x);
    }
    r.e.try_invoke_contract_check_auth::<PersonalAccountError>(&r.account.address, payload, a.into_val(&r.e), &list)
        .map_err(|e| e.unwrap_or(PersonalAccountError::InvalidPasskeyAssertion))
}

#[test]
fn a_passkey_device_signs_a_payment_with_a_real_webauthn_assertion() {
    let (r, pk) = passkey_rig();
    let payload = BytesN::<32>::random(&r.e);
    let p = payload.to_array();
    let transfer = call(&r, &r.token, "confidential_transfer");
    assert_eq!(check_with(&r, std::vec![pk.assert(&r.e, &p, RP, 0x05, "webauthn.get", None)], &payload, &[transfer.clone()]), Ok(()));
    assert_eq!(
        check_with(&r, std::vec![pk.assert(&r.e, &p, RP, 0x05, "webauthn.get", None), pk.assert(&r.e, &p, RP, 0x05, "webauthn.get", None)], &payload, &[transfer.clone()]),
        Err(PersonalAccountError::DuplicateSigner)
    );
    assert_eq!(
        check_with(&r, std::vec![Passkey::new(8).assert(&r.e, &p, RP, 0x05, "webauthn.get", None)], &payload, &[transfer]),
        Err(PersonalAccountError::UnknownSigner)
    );
}

#[test]
fn a_passkey_assertion_must_bind_the_challenge_the_relying_party_the_type_and_user_verification() {
    let (r, pk) = passkey_rig();
    let payload = BytesN::<32>::random(&r.e);
    let p = payload.to_array();
    let other = BytesN::<32>::random(&r.e).to_array();
    let transfer = call(&r, &r.token, "withdraw");
    let cases = [
        ("challenge for another payload", pk.assert(&r.e, &other, RP, 0x05, "webauthn.get", None)),
        ("challenge with padding", pk.assert(&r.e, &p, RP, 0x05, "webauthn.get", Some(std::format!("{}=", b64url(&p))))),
        ("another relying party", pk.assert(&r.e, &p, [9u8; 32], 0x05, "webauthn.get", None)),
        ("user not verified", pk.assert(&r.e, &p, RP, 0x01, "webauthn.get", None)),
        ("user not present", pk.assert(&r.e, &p, RP, 0x04, "webauthn.get", None)),
        ("registration ceremony type", pk.assert(&r.e, &p, RP, 0x05, "webauthn.create", None)),
    ];
    for (label, approval) in cases {
        assert!(check_with(&r, std::vec![approval], &payload, &[transfer.clone()]).is_err(), "{label}");
    }
    let Approval::Passkey(mut forged) = pk.assert(&r.e, &p, RP, 0x05, "webauthn.get", None) else { unreachable!() };
    let mut sig = forged.signature.to_array();
    sig[10] ^= 1;
    forged.signature = BytesN::from_array(&r.e, &sig);
    assert!(check_with(&r, std::vec![Approval::Passkey(forged)], &payload, &[transfer.clone()]).is_err(), "tampered signature");
    let Approval::Passkey(mut swapped) = pk.assert(&r.e, &p, RP, 0x05, "webauthn.get", None) else { unreachable!() };
    swapped.public_key = Passkey::new(8).public(&r.e);
    assert!(check_with(&r, std::vec![Approval::Passkey(swapped)], &payload, &[transfer]).is_err(), "another key's assertion");
}

#[test]
fn a_passkey_device_is_held_to_the_same_lock_rotation_and_recovery_rules() {
    let (r, pk) = passkey_rig();
    let me = r.account.address.clone();
    let payload = BytesN::<32>::random(&r.e);
    let p = payload.to_array();
    let assertion = || pk.assert(&r.e, &p, RP, 0x05, "webauthn.get", None);
    assert_eq!(check_with(&r, std::vec![assertion()], &payload, &[call(&r, &me, "self_lock")]), Ok(()));
    assert_eq!(
        check_with(&r, std::vec![assertion()], &payload, &[call(&r, &me, "begin_recovery")]),
        Err(PersonalAccountError::NotEnoughApprovals)
    );
    r.e.mock_all_auths();
    r.account.self_lock();
    assert_eq!(
        check_with(&r, std::vec![assertion()], &payload, &[call(&r, &r.token, "confidential_transfer")]),
        Err(PersonalAccountError::NotEnoughApprovals)
    );
    assert_eq!(check_with(&r, std::vec![assertion()], &payload, &[call(&r, &r.token, "merge")]), Ok(()));
    let replacement = Passkey::new(9);
    r.account.begin_recovery(&vec![&r.e, Device::Passkey(replacement.public(&r.e))]);
    r.e.ledger().with_mut(|l| l.sequence_number += MIN_RECOVERY_DELAY);
    r.account.finish_recovery();
    assert_eq!(
        check_with(&r, std::vec![assertion()], &payload, &[call(&r, &r.token, "rekey")]),
        Err(PersonalAccountError::UnknownSigner)
    );
    let fresh = replacement.assert(&r.e, &p, RP, 0x05, "webauthn.get", None);
    assert_eq!(check_with(&r, std::vec![fresh], &payload, &[call(&r, &r.token, "rekey")]), Ok(()));
    let mut bad = [0u8; 65];
    bad[0] = 2;
    r.account.unlock();
    assert!(r.account.try_set_signers(&vec![&r.e, Device::Passkey(BytesN::from_array(&r.e, &bad))]).is_err());
}
