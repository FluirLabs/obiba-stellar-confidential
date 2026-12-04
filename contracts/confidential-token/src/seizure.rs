use soroban_sdk::{contractevent, contracttype, panic_with_error, token, Address, Bytes, BytesN, Env};
use stellar_confidential::{
    auditor::ConfidentialAuditorClient,
    compliance::{emit_clawback, storage as compliance, ComplianceError, ComplianceStorageKey},
    storage as confidential,
    verifier::{CircuitType, ConfidentialVerifierClient},
    ConfidentialTokenError, ConfidentialTokenStorageKey, ACCOUNT_EXTEND_AMOUNT, ACCOUNT_TTL_THRESHOLD,
};
use stellar_contract_utils::crypto::grumpkin::Grumpkin;

use crate::contract::{AuditorRegistryClient, TokenError};
use crate::rekey::account_field;

pub const CLAWBACK_WINDOW: u32 = 3 * 17_280;

#[contracttype]
enum SeizureKey {
    ClawbackAuthorization(Address),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClawbackAuthorization {
    pub amount: i128,
    pub destination: Address,
    pub nonce: u32,
    pub proof_hash: BytesN<32>,
    pub submitter: Address,
    pub expiry_ledger: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClawbackAuthorized {
    #[topic]
    pub account: Address,
    pub amount: i128,
    pub destination: Address,
    pub nonce: u32,
    pub proof_hash: BytesN<32>,
    pub submitter: Address,
    pub expiry_ledger: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClawbackCancelled {
    #[topic]
    pub account: Address,
}

fn key(account: &Address) -> SeizureKey {
    SeizureKey::ClawbackAuthorization(account.clone())
}

pub fn authorization(e: &Env, account: &Address) -> Option<ClawbackAuthorization> {
    e.storage().persistent().get(&key(account))
}

fn compliance_key(e: &Env, account: &Address, auditor_id: u32) -> BytesN<64> {
    let registry = AuditorRegistryClient::new(e, &confidential::get_auditor(e));
    if registry.account_of(&auditor_id) != Some(account.clone()) {
        panic_with_error!(e, TokenError::ComplianceKeyNotBound);
    }
    let Some(k_comp) = registry.compliance_key(&auditor_id) else {
        panic_with_error!(e, TokenError::ComplianceKeyNotBound);
    };
    if k_comp == ConfidentialAuditorClient::new(e, &confidential::get_auditor(e)).get_key(&auditor_id) {
        panic_with_error!(e, TokenError::ComplianceKeyIsViewingKey);
    }
    k_comp
}

fn check_terms(e: &Env, account: &Address, amount: i128, destination: &Address) {
    if !compliance::is_frozen(e, account) {
        panic_with_error!(e, ComplianceError::AccountNotFrozen);
    }
    if amount <= 0 {
        panic_with_error!(e, ComplianceError::InvalidClawbackAmount);
    }
    if *destination == e.current_contract_address() {
        panic_with_error!(e, ComplianceError::InvalidClawbackDestination);
    }
}

pub fn authorize(e: &Env, account: &Address, terms: ClawbackAuthorization) {
    check_terms(e, account, terms.amount, &terms.destination);
    if terms.nonce != compliance::clawback_nonce(e, account) {
        panic_with_error!(e, TokenError::InvalidClawbackAuthorization);
    }
    if let Some(held) = authorization(e, account) {
        if held.expiry_ledger >= e.ledger().sequence() {
            panic_with_error!(e, TokenError::ClawbackAuthorizationExists);
        }
    }
    if crate::rekey::has_live_delegation(e, account) {
        panic_with_error!(e, TokenError::DelegationLive);
    }
    compliance_key(e, account, confidential::get_account(e, account).auditor_id);
    let held = ClawbackAuthorization {
        expiry_ledger: e.ledger().sequence() + CLAWBACK_WINDOW,
        ..terms
    };
    let k = key(account);
    e.storage().persistent().set(&k, &held);
    e.storage()
        .persistent()
        .extend_ttl(&k, ACCOUNT_TTL_THRESHOLD, ACCOUNT_EXTEND_AMOUNT);
    ClawbackAuthorized {
        account: account.clone(),
        amount: held.amount,
        destination: held.destination,
        nonce: held.nonce,
        proof_hash: held.proof_hash,
        submitter: held.submitter,
        expiry_ledger: held.expiry_ledger,
    }
    .publish(e);
}

pub fn cancel(e: &Env, account: &Address) {
    if authorization(e, account).is_none() {
        panic_with_error!(e, TokenError::ClawbackNotAuthorized);
    }
    e.storage().persistent().remove(&key(account));
    ClawbackCancelled {
        account: account.clone(),
    }
    .publish(e);
}

pub fn take(e: &Env, account: &Address, proof: &Bytes) -> ClawbackAuthorization {
    let Some(held) = authorization(e, account) else {
        panic_with_error!(e, TokenError::ClawbackNotAuthorized);
    };
    if held.expiry_ledger < e.ledger().sequence() {
        panic_with_error!(e, TokenError::ClawbackAuthorizationExpired);
    }
    held.submitter.require_auth();
    if e.crypto().sha256(proof).to_bytes() != held.proof_hash {
        panic_with_error!(e, TokenError::ClawbackProofMismatch);
    }
    if held.nonce != compliance::clawback_nonce(e, account) {
        panic_with_error!(e, TokenError::InvalidClawbackAuthorization);
    }
    e.storage().persistent().remove(&key(account));
    held
}

fn amount_word(e: &Env, amount: i128) -> Bytes {
    let mut buf = [0u8; 32];
    buf[16..].copy_from_slice(&amount.to_be_bytes());
    Bytes::from_array(e, &buf)
}

fn point(e: &Env, pi: &mut Bytes, p: &BytesN<64>) {
    if !Grumpkin::is_canonical_point(p) {
        panic_with_error!(e, ConfidentialTokenError::NonCanonicalEncoding);
    }
    pi.append(&Bytes::from(p));
}

pub fn clawback(e: &Env, account: &Address, held: &ClawbackAuthorization, proof: &Bytes) {
    check_terms(e, account, held.amount, &held.destination);
    let mut data = confidential::get_account(e, account);
    let k_comp = compliance_key(e, account, data.auditor_id);
    let nonce = compliance::clawback_nonce(e, account);

    let mut pi = Bytes::new(e);
    point(e, &mut pi, &data.spendable_commitment);
    point(e, &mut pi, &data.receiving_commitment);
    point(e, &mut pi, &k_comp);
    pi.append(&amount_word(e, held.amount));
    pi.append(&Bytes::from(confidential::get_address_as_field_element(e)));
    pi.append(&Bytes::from(account_field(e, account)));
    pi.append(&Bytes::from(account_field(e, &held.destination)));
    pi.append(&amount_word(e, i128::from(nonce)));
    if !ConfidentialVerifierClient::new(e, &confidential::get_verifier(e)).verify_proof(&CircuitType::Clawback, &pi, proof) {
        panic_with_error!(e, ConfidentialTokenError::InvalidProof);
    }

    let seized = Grumpkin::mul(e, &Grumpkin::generator(e), held.amount as u128);
    data.spendable_commitment = Grumpkin::sub(
        e,
        &Grumpkin::add(e, &data.spendable_commitment, &data.receiving_commitment),
        &seized,
    );
    data.receiving_commitment = Grumpkin::identity(e);
    let k = ConfidentialTokenStorageKey::Account(account.clone());
    e.storage().persistent().set(&k, &data);
    e.storage()
        .persistent()
        .extend_ttl(&k, ACCOUNT_TTL_THRESHOLD, ACCOUNT_EXTEND_AMOUNT);
    e.storage()
        .persistent()
        .set(&ComplianceStorageKey::ClawbackNonce(account.clone()), &(nonce + 1));
    token::TokenClient::new(e, &confidential::get_underlying_asset(e)).transfer(
        &e.current_contract_address(),
        &held.destination,
        &held.amount,
    );
    emit_clawback(e, account, held.amount, &Some(held.destination.clone()));
}
