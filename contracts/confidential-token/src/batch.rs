use soroban_sdk::{contractclient, contractevent, contracttype, panic_with_error, Address, Bytes, BytesN, Env, Vec};
use stellar_confidential::{
    auditor::ConfidentialAuditorClient, storage as confidential, ConfidentialAccount, ConfidentialTokenError,
    ConfidentialTokenStorageKey, ACCOUNT_EXTEND_AMOUNT, ACCOUNT_TTL_THRESHOLD,
};
use stellar_contract_utils::crypto::grumpkin::Grumpkin;

use crate::contract::TokenError;

#[contractclient(name = "BatchVerifierClient")]
pub trait BatchVerifier {
    fn verify_proof(e: Env, public_inputs: Bytes, proof: Bytes) -> bool;
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchLine {
    pub c_transfer: BytesN<64>,
    pub v_tilde: BytesN<32>,
    pub sigma: BytesN<32>,
    pub v_tilde_aud_r: BytesN<32>,
    pub r_tilde_aud_r: BytesN<32>,
    pub v_tilde_aud_s: BytesN<32>,
    pub line_tag: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchPayload {
    pub c_spend_new: BytesN<64>,
    pub r_e_point: BytesN<64>,
    pub b_tilde: BytesN<32>,
    pub sigma: BytesN<32>,
    pub b_tilde_aud_s: BytesN<32>,
    pub r_tilde_aud_s: BytesN<32>,
    pub statement: BytesN<32>,
    pub lines: Vec<BatchLine>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchData {
    pub payload: BatchPayload,
    pub proof: Bytes,
}

#[contracttype]
enum BatchKey {
    Verifier(u32),
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchTransfer {
    #[topic]
    pub from: Address,
    pub to: Vec<Address>,
    pub statement: BytesN<32>,
    pub r_e_point: BytesN<64>,
    pub sigma: BytesN<32>,
    pub b_tilde: BytesN<32>,
    pub b_tilde_aud_s: BytesN<32>,
    pub r_tilde_aud_s: BytesN<32>,
    pub lines: Vec<BatchLine>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchVerifierSet {
    pub size: u32,
    pub verifier: Address,
}

pub fn verifier(e: &Env, size: u32) -> Option<Address> {
    e.storage().instance().get(&BatchKey::Verifier(size))
}

pub fn set_verifier(e: &Env, size: u32, verifier: &Address) {
    if size == 0 {
        panic_with_error!(e, TokenError::BatchSizeUnsupported);
    }
    e.storage().instance().set(&BatchKey::Verifier(size), verifier);
    BatchVerifierSet {
        size,
        verifier: verifier.clone(),
    }
    .publish(e);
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

fn coordinate(e: &Env, p: &BytesN<64>, y: bool) -> BytesN<32> {
    let bytes = Bytes::from(p);
    let start = if y { 32 } else { 0 };
    let mut out = [0u8; 32];
    bytes.slice(start..start + 32).copy_into_slice(&mut out);
    BytesN::from_array(e, &out)
}

fn coordinates(e: &Env, pi: &mut Bytes, points: &Vec<BytesN<64>>) {
    for p in points.iter() {
        if !Grumpkin::is_canonical_point(&p) {
            panic_with_error!(e, ConfidentialTokenError::NonCanonicalEncoding);
        }
    }
    for y in [false, true] {
        for p in points.iter() {
            pi.append(&Bytes::from(coordinate(e, &p, y)));
        }
    }
}

fn store(e: &Env, account: &Address, data: &ConfidentialAccount) {
    let key = ConfidentialTokenStorageKey::Account(account.clone());
    e.storage().persistent().set(&key, data);
    e.storage()
        .persistent()
        .extend_ttl(&key, ACCOUNT_TTL_THRESHOLD, ACCOUNT_EXTEND_AMOUNT);
}

pub fn transfer(e: &Env, from: &Address, to: &Vec<Address>, data: &Bytes) {
    let size = to.len();
    let Some(verifier) = verifier(e, size) else {
        panic_with_error!(e, TokenError::BatchSizeUnsupported);
    };
    let BatchData { payload, proof } = confidential::decode_data(e, data);
    if payload.lines.len() != size {
        panic_with_error!(e, TokenError::InvalidBatch);
    }
    let mut salts: Vec<BytesN<32>> = Vec::new(e);
    salts.push_back(payload.sigma.clone());
    for line in payload.lines.iter() {
        if salts.contains(&line.sigma) {
            panic_with_error!(e, TokenError::DuplicateSalt);
        }
        salts.push_back(line.sigma);
    }

    let sender = confidential::get_account(e, from);
    let auditor = ConfidentialAuditorClient::new(e, &confidential::get_auditor(e));
    let mut pi = Bytes::new(e);
    point(e, &mut pi, &sender.spendable_commitment);
    point(e, &mut pi, &sender.spending_public_key);
    field(e, &mut pi, &confidential::get_address_as_field_element(e));
    point(e, &mut pi, &auditor.get_key(&sender.auditor_id));
    point(e, &mut pi, &payload.c_spend_new);
    point(e, &mut pi, &payload.r_e_point);
    field(e, &mut pi, &payload.b_tilde);
    field(e, &mut pi, &payload.sigma);
    field(e, &mut pi, &payload.b_tilde_aud_s);
    field(e, &mut pi, &payload.r_tilde_aud_s);
    field(e, &mut pi, &payload.statement);

    let mut pvks = Vec::new(e);
    let mut auditor_keys = Vec::new(e);
    let mut transfers = Vec::new(e);
    for (recipient, line) in to.iter().zip(payload.lines.iter()) {
        let account = confidential::get_account(e, &recipient);
        pvks.push_back(account.viewing_public_key);
        auditor_keys.push_back(auditor.get_key(&account.auditor_id));
        transfers.push_back(line.c_transfer);
    }
    coordinates(e, &mut pi, &pvks);
    coordinates(e, &mut pi, &auditor_keys);
    coordinates(e, &mut pi, &transfers);
    for line in payload.lines.iter() {
        field(e, &mut pi, &line.v_tilde);
    }
    for line in payload.lines.iter() {
        field(e, &mut pi, &line.sigma);
    }
    for line in payload.lines.iter() {
        field(e, &mut pi, &line.v_tilde_aud_r);
    }
    for line in payload.lines.iter() {
        field(e, &mut pi, &line.r_tilde_aud_r);
    }
    for line in payload.lines.iter() {
        field(e, &mut pi, &line.v_tilde_aud_s);
    }
    for line in payload.lines.iter() {
        field(e, &mut pi, &line.line_tag);
    }

    if !BatchVerifierClient::new(e, &verifier).verify_proof(&pi, &proof) {
        panic_with_error!(e, ConfidentialTokenError::InvalidProof);
    }

    let mut sender = confidential::get_account(e, from);
    sender.spendable_commitment = payload.c_spend_new.clone();
    store(e, from, &sender);
    for (recipient, line) in to.iter().zip(payload.lines.iter()) {
        let mut account = confidential::get_account(e, &recipient);
        account.receiving_commitment = Grumpkin::add(e, &account.receiving_commitment, &line.c_transfer);
        store(e, &recipient, &account);
    }

    BatchTransfer {
        from: from.clone(),
        to: to.clone(),
        statement: payload.statement,
        r_e_point: payload.r_e_point,
        sigma: payload.sigma,
        b_tilde: payload.b_tilde,
        b_tilde_aud_s: payload.b_tilde_aud_s,
        r_tilde_aud_s: payload.r_tilde_aud_s,
        lines: payload.lines,
    }
    .publish(e);
}
