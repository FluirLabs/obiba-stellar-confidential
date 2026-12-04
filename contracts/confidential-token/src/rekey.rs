use soroban_poseidon::poseidon2_hash;
use soroban_sdk::{
    contractevent, contracttype, crypto::bn254::Bn254Fr, panic_with_error, Address, Bytes, BytesN, Env, Vec, U256,
};
use stellar_confidential::{
    auditor::ConfidentialAuditorClient, storage as confidential, ConfidentialTokenError, ConfidentialTokenStorageKey,
    ACCOUNT_EXTEND_AMOUNT, ACCOUNT_TTL_THRESHOLD,
};
use stellar_contract_utils::crypto::grumpkin::Grumpkin;

use crate::batch::BatchVerifierClient;
use crate::contract::{AuditorRegistryClient, TokenError};

const DELTA_ADDR: u32 = 1;
const MAX_DELEGATES: u32 = 16;

#[contracttype]
enum RekeyKey {
    RekeyVerifier,
    KeyEpoch(Address),
    RekeyDelegates(Address),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RekeyPayload {
    pub y_new: BytesN<64>,
    pub pvk_new: BytesN<64>,
    pub c_spend_new: BytesN<64>,
    pub r_e_point: BytesN<64>,
    pub sigma: BytesN<32>,
    pub b_tilde: BytesN<32>,
    pub b_tilde_aud_s: BytesN<32>,
    pub r_tilde_aud_s: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RekeyData {
    pub payload: RekeyPayload,
    pub proof: Bytes,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rekeyed {
    #[topic]
    pub account: Address,
    pub epoch: u32,
    pub r_e_point: BytesN<64>,
    pub sigma: BytesN<32>,
    pub b_tilde: BytesN<32>,
    pub b_tilde_aud_s: BytesN<32>,
    pub r_tilde_aud_s: BytesN<32>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RekeyVerifierSet {
    pub verifier: Address,
}

pub fn verifier(e: &Env) -> Option<Address> {
    e.storage().instance().get(&RekeyKey::RekeyVerifier)
}

pub fn set_verifier(e: &Env, verifier: &Address) {
    e.storage().instance().set(&RekeyKey::RekeyVerifier, verifier);
    RekeyVerifierSet {
        verifier: verifier.clone(),
    }
    .publish(e);
}

pub fn epoch(e: &Env, account: &Address) -> u32 {
    e.storage()
        .persistent()
        .get(&RekeyKey::KeyEpoch(account.clone()))
        .unwrap_or(0)
}

fn keep(e: &Env, key: &RekeyKey) {
    e.storage()
        .persistent()
        .extend_ttl(key, ACCOUNT_TTL_THRESHOLD, ACCOUNT_EXTEND_AMOUNT);
}

pub fn note_delegate(e: &Env, account: &Address, spender: &Address) {
    let key = RekeyKey::RekeyDelegates(account.clone());
    let mut delegates: Vec<Address> = e.storage().persistent().get(&key).unwrap_or_else(|| Vec::new(e));
    if !delegates.contains(spender) {
        if delegates.len() >= MAX_DELEGATES {
            panic_with_error!(e, TokenError::TooManyDelegations);
        }
        delegates.push_back(spender.clone());
        e.storage().persistent().set(&key, &delegates);
        keep(e, &key);
    }
}

pub fn has_live_delegation(e: &Env, account: &Address) -> bool {
    let key = RekeyKey::RekeyDelegates(account.clone());
    let delegates: Vec<Address> = e.storage().persistent().get(&key).unwrap_or_else(|| Vec::new(e));
    delegates
        .iter()
        .any(|spender| confidential::delegation_exists(e, account, &spender))
}

fn require_no_delegation(e: &Env, account: &Address) {
    let key = RekeyKey::RekeyDelegates(account.clone());
    let delegates: Vec<Address> = e.storage().persistent().get(&key).unwrap_or_else(|| Vec::new(e));
    for spender in delegates.iter() {
        if confidential::delegation_exists(e, account, &spender) {
            panic_with_error!(e, TokenError::DelegationLive);
        }
    }
    e.storage().persistent().remove(&key);
}

fn word(value: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[28..].copy_from_slice(&value.to_be_bytes());
    out
}

pub(crate) fn account_field(e: &Env, account: &Address) -> BytesN<32> {
    let mut strkey = [0u8; 56];
    account.to_string().copy_into_slice(&mut strkey);
    let limb = |le: &[u8]| {
        let mut be = [0u8; 32];
        for (i, b) in le.iter().enumerate() {
            be[31 - i] = *b;
        }
        U256::from_be_bytes(e, &Bytes::from_array(e, &be))
    };
    let inputs = soroban_sdk::vec![e, U256::from_u32(e, DELTA_ADDR), limb(&strkey[..28]), limb(&strkey[28..])];
    let hash: U256 = poseidon2_hash::<4, Bn254Fr>(e, &inputs);
    let mut out = [0u8; 32];
    hash.to_be_bytes().copy_into_slice(&mut out);
    BytesN::from_array(e, &out)
}

fn field(e: &Env, pi: &mut Bytes, f: &BytesN<32>) {
    if !Grumpkin::is_canonical_field(f) {
        panic_with_error!(e, ConfidentialTokenError::NonCanonicalEncoding);
    }
    pi.append(&Bytes::from(f));
}

fn point(e: &Env, pi: &mut Bytes, p: &BytesN<64>) {
    if !Grumpkin::is_canonical_point(p) {
        panic_with_error!(e, ConfidentialTokenError::NonCanonicalEncoding);
    }
    pi.append(&Bytes::from(p));
}

pub fn apply(e: &Env, account: &Address, data: &Bytes) {
    let Some(verifier) = verifier(e) else {
        panic_with_error!(e, TokenError::RekeyVerifierUnset);
    };
    let RekeyData { payload, proof } = confidential::decode_data(e, data);
    require_no_delegation(e, account);
    let mut record = confidential::get_account(e, account);
    let current = epoch(e, account);
    let auditor = ConfidentialAuditorClient::new(e, &confidential::get_auditor(e));
    let mut pi = Bytes::new(e);
    point(e, &mut pi, &record.spendable_commitment);
    point(e, &mut pi, &record.spending_public_key);
    field(e, &mut pi, &confidential::get_address_as_field_element(e));
    field(e, &mut pi, &account_field(e, account));
    pi.append(&Bytes::from_array(e, &word(current)));
    point(e, &mut pi, &auditor.get_key(&record.auditor_id));
    point(e, &mut pi, &payload.y_new);
    point(e, &mut pi, &payload.pvk_new);
    point(e, &mut pi, &payload.c_spend_new);
    field(e, &mut pi, &payload.sigma);
    field(e, &mut pi, &payload.b_tilde);
    point(e, &mut pi, &payload.r_e_point);
    field(e, &mut pi, &payload.b_tilde_aud_s);
    field(e, &mut pi, &payload.r_tilde_aud_s);
    if !BatchVerifierClient::new(e, &verifier).verify_proof(&pi, &proof) {
        panic_with_error!(e, ConfidentialTokenError::InvalidProof);
    }
    AuditorRegistryClient::new(e, &confidential::get_auditor(e)).claim_account_keys(&payload.y_new, &payload.pvk_new);

    record.spending_public_key = payload.y_new;
    record.viewing_public_key = payload.pvk_new;
    record.spendable_commitment = payload.c_spend_new;
    let key = ConfidentialTokenStorageKey::Account(account.clone());
    e.storage().persistent().set(&key, &record);
    e.storage()
        .persistent()
        .extend_ttl(&key, ACCOUNT_TTL_THRESHOLD, ACCOUNT_EXTEND_AMOUNT);
    let next = current + 1;
    let epoch_key = RekeyKey::KeyEpoch(account.clone());
    e.storage().persistent().set(&epoch_key, &next);
    keep(e, &epoch_key);
    Rekeyed {
        account: account.clone(),
        epoch: next,
        r_e_point: payload.r_e_point,
        sigma: payload.sigma,
        b_tilde: payload.b_tilde,
        b_tilde_aud_s: payload.b_tilde_aud_s,
        r_tilde_aud_s: payload.r_tilde_aud_s,
    }
    .publish(e);
}
