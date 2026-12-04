mod common;

use std::collections::BTreeMap;

use common::*;
use obiba_auditor::contract::{AuditorContractError, ConfidentialAuditorContractClient};
use obiba_confidential_token::TokenError;
use soroban_sdk::{
    testutils::Address as _,
    token::TokenClient,
    xdr::{Limits, ToXdr, WriteXdr},
    Address, Bytes, BytesN, Env,
};
use stellar_confidential::{compliance::ClawbackData, ConfidentialTokenError};

const INVALID_PROOF: u32 = ConfidentialTokenError::InvalidProof as u32;
const POINT_IN_USE: u32 = AuditorContractError::PointInUse as u32;

struct Holder {
    address: Address,
    sk: String,
    k_comp: Option<String>,
}

struct Rig {
    w: World,
    a: Holder,
    b: Holder,
    dest: Address,
}

fn point_of(e: &Env, k: &str) -> BytesN<64> {
    key_point(e, &keys(k, "0x1", "0x1"), "y_x", "y_y")
}

fn vk_of(w: &World, sk: &str) -> String {
    keys(sk, &w.addr_f, "0x1")["vk"].as_str().unwrap().to_string()
}

fn registry(w: &World) -> ConfidentialAuditorContractClient<'static> {
    ConfidentialAuditorContractClient::new(&w.e, &w.auditor)
}

fn code<T, C>(r: Result<Result<T, C>, Result<soroban_sdk::Error, soroban_sdk::InvokeError>>) -> Option<u32> {
    match r {
        Ok(_) => None,
        Err(Ok(error)) => Some(error.get_code()),
        Err(Err(_)) => Some(u32::MAX),
    }
}

fn ledger(e: &Env) -> BTreeMap<std::vec::Vec<u8>, std::vec::Vec<u8>> {
    e.to_ledger_snapshot()
        .ledger_entries
        .iter()
        .map(|(k, (v, _))| (k.to_xdr(Limits::none()).unwrap(), v.to_xdr(Limits::none()).unwrap()))
        .collect()
}

fn holder(w: &World, with_compliance: bool) -> Holder {
    let sk = random_field();
    let address = register(w, &sk);
    let k_comp = with_compliance.then(random_field);
    if let Some(k) = &k_comp {
        registry(w).add_compliance_key(&auditor_id_of(w, &address), &point_of(&w.e, k), &address, &w.compliance);
    }
    fund(w, &address, 1_000);
    let funder = Address::generate(&w.e);
    w.token.set_admitted(&funder, &true, &w.admin);
    w.sac.mint(&funder, &50);
    w.token.deposit(&funder, &address, &50);
    w.token.freeze(&address, &w.admin);
    Holder { address, sk, k_comp }
}

fn rig() -> Rig {
    let w = world();
    let a = holder(&w, true);
    let b = holder(&w, true);
    Rig { dest: Address::generate(&w.e), w, a, b }
}

#[allow(clippy::too_many_arguments)]
fn proof(w: &World, k: &str, account: &Address, destination: &Address, v_s: u128, v_r: u128, alpha: u128, nonce: u32) -> Bytes {
    let p = prove(
        "clawback",
        &[
            k.into(),
            format!("{v_s:#x}"),
            "0x0".into(),
            format!("{v_r:#x}"),
            "0x0".into(),
            format!("{alpha:#x}"),
            w.addr_f.clone(),
            address_to_field(&w.e, account),
            address_to_field(&w.e, destination),
            format!("{nonce:#x}"),
        ],
    );
    proof_bytes(&w.e, &p)
}

fn data(w: &World, proof: &Bytes) -> Bytes {
    ClawbackData { proof: proof.clone() }.to_xdr(&w.e)
}

fn hash(w: &World, proof: &Bytes) -> BytesN<32> {
    w.e.crypto().sha256(proof).to_bytes()
}

fn authorize(w: &World, account: &Address, amount: i128, destination: &Address, nonce: u32, proof: &Bytes) {
    w.token.authorize_clawback(account, &amount, destination, &nonce, &hash(w, proof), &w.admin, &w.admin);
}

fn attempt(w: &World, label: &str, account: &Address, proof: &Bytes, want: u32) {
    let before = ledger(&w.e);
    let got = code(w.token.try_clawback(account, &data(w, proof)));
    assert_eq!(got, Some(want), "{label}");
    assert_eq!(ledger(&w.e), before, "{label}: state changed");
    w.token.cancel_clawback(account, &w.admin);
    println!("ATTACK {label}: rejected ({want}); ledger byte-identical; no funds moved");
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn no_key_but_the_accounts_own_compliance_key_can_prove_a_clawback() {
    let r = rig();
    let w = &r.w;
    let a = &r.a.address;
    let reserve = TokenClient::new(&w.e, &w.sac.address);
    let attackers = [
        ("A's auditor key", k_aud(w, a)),
        ("A's own viewing key", vk_of(w, &r.a.sk)),
        ("the system auditor key", w.k_system.clone()),
        ("B's auditor key", k_aud(w, &r.b.address)),
        ("B's compliance key", r.b.k_comp.clone().unwrap()),
    ];
    for (label, k) in attackers {
        let p = proof(w, &k, a, &r.dest, 1_000, 50, 100, 0);
        authorize(w, a, 100, &r.dest, 0, &p);
        attempt(w, label, a, &p, INVALID_PROOF);
    }
    assert_eq!(reserve.balance(&r.dest), 0);

    let good = proof(w, r.a.k_comp.as_ref().unwrap(), a, &r.dest, 1_000, 50, 100, 0);
    authorize(w, a, 100, &r.dest, 0, &good);
    w.token.clawback(a, &data(w, &good));
    assert_eq!(reserve.balance(&r.dest), 100);
    assert_eq!(w.token.clawback_nonce(a), 1);
    println!("LEGIT A's compliance key: clawback of 100 succeeded");
    assert_eq!(code(w.token.try_clawback(a, &data(w, &good))), Some(TokenError::ClawbackNotAuthorized as u32));
    authorize(w, a, 100, &r.dest, 1, &good);
    attempt(w, "replay of the executed proof under a fresh authorization", a, &good, INVALID_PROOF);
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn changed_terms_or_a_substituted_proof_are_rejected_and_move_nothing() {
    let r = rig();
    let w = &r.w;
    let a = &r.a.address;
    let k = r.a.k_comp.clone().unwrap();
    let p100 = proof(w, &k, a, &r.dest, 1_000, 50, 100, 0);

    authorize(w, a, 90, &r.dest, 0, &p100);
    attempt(w, "authorized amount 90, proof for 100", a, &p100, INVALID_PROOF);
    let elsewhere = Address::generate(&w.e);
    authorize(w, a, 100, &elsewhere, 0, &p100);
    attempt(w, "authorized destination D2, proof for D1", a, &p100, INVALID_PROOF);
    let p_b = proof(w, &k, &r.b.address, &r.dest, 1_000, 50, 100, 0);
    authorize(w, a, 100, &r.dest, 0, &p_b);
    attempt(w, "proof bound to account B used for A", a, &p_b, INVALID_PROOF);
    let p_nonce = proof(w, &k, a, &r.dest, 1_000, 50, 100, 1);
    authorize(w, a, 100, &r.dest, 0, &p_nonce);
    attempt(w, "proof for nonce 1 under nonce 0", a, &p_nonce, INVALID_PROOF);

    authorize(w, a, 100, &r.dest, 0, &p100);
    let other = proof(w, &k, a, &r.dest, 1_000, 50, 100, 0);
    attempt(w, "a different valid proof than the committed one", a, &other, TokenError::ClawbackProofMismatch as u32);

    assert_eq!(
        code(w.token.try_authorize_clawback(a, &100, &r.dest, &1, &hash(w, &p100), &w.admin, &w.admin)),
        Some(TokenError::InvalidClawbackAuthorization as u32)
    );
    let before = ledger(&w.e);
    assert_eq!(code(w.token.try_clawback(&r.b.address, &data(w, &p100))), Some(TokenError::ClawbackNotAuthorized as u32));
    assert_eq!(ledger(&w.e), before);
    println!("ATTACK a nonce other than the current one at authorization: InvalidClawbackAuthorization; execution for an account without authorization: ClawbackNotAuthorized");

    authorize(w, a, 100, &r.dest, 0, &p100);
    w.token.clawback(a, &data(w, &p100));
    assert_eq!(TokenClient::new(&w.e, &w.sac.address).balance(&r.dest), 100);
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn the_original_cross_registry_attack_now_fails_at_registration_and_at_rotation() {
    let w = world();
    let reg = registry(&w);
    let b = holder(&w, false);
    let a = holder(&w, false);
    let id_a = auditor_id_of(&w, &a.address);
    let b_viewing = point_of(&w.e, &vk_of(&w, &b.sk));
    let a_viewing = point_of(&w.e, &vk_of(&w, &a.sk));
    let a_spending = point_of(&w.e, &a.sk);
    assert!(reg.point_in_use(&b_viewing) && reg.point_in_use(&a_viewing) && reg.point_in_use(&a_spending));
    let collisions = [
        ("B's auditor key", point_of(&w.e, &k_aud(&w, &b.address))),
        ("A's auditor key", point_of(&w.e, &k_aud(&w, &a.address))),
        ("the system auditor key", point_of(&w.e, &w.k_system)),
        ("B's viewing key", b_viewing),
        ("A's own viewing key", a_viewing),
        ("A's own spending key", a_spending),
    ];
    for (label, taken) in collisions.iter() {
        let before = ledger(&w.e);
        assert_eq!(code(reg.try_add_compliance_key(&id_a, taken, &a.address, &w.compliance)), Some(POINT_IN_USE), "{label}");
        assert_eq!(ledger(&w.e), before, "{label}");
        println!("REGISTRATION compliance key = {label}: PointInUse; registry and ledger unchanged");
    }
    let attack_dest = Address::generate(&w.e);
    let attack = proof(&w, &k_aud(&w, &b.address), &a.address, &attack_dest, 1_000, 50, 100, 0);
    assert_eq!(
        code(w.token.try_authorize_clawback(&a.address, &100, &attack_dest, &0, &hash(&w, &attack), &w.admin, &w.admin)),
        Some(TokenError::ComplianceKeyNotBound as u32)
    );
    assert_eq!(TokenClient::new(&w.e, &w.sac.address).balance(&attack_dest), 0);
    println!("ATTACK original V6 (B's auditor key as A's compliance key): registration refused, authorization fails ComplianceKeyNotBound, nothing moves");

    let k_a = random_field();
    reg.add_compliance_key(&id_a, &point_of(&w.e, &k_a), &a.address, &w.compliance);
    for (label, taken) in collisions.iter() {
        let before = ledger(&w.e);
        assert_eq!(code(reg.try_rotate_compliance_key(&id_a, taken, &w.admin)), Some(POINT_IN_USE), "{label}");
        assert_eq!(ledger(&w.e), before, "{label}");
    }
    let id_b = auditor_id_of(&w, &b.address);
    assert_eq!(code(reg.try_rotate_key(&id_b, &point_of(&w.e, &k_a), &w.admin)), Some(POINT_IN_USE));
    assert_eq!(code(reg.try_add_account_key(&(id_a ^ 0x5a5a), &point_of(&w.e, &k_a), &b.address, &w.admin)), Some(POINT_IN_USE));
    println!("ROTATION every collision above refused for compliance-key rotation; A's compliance key refused as B's rotated auditor key and as a new auditor key");

    let dest = Address::generate(&w.e);
    let old = proof(&w, &k_a, &a.address, &dest, 1_000, 50, 100, 0);
    reg.revoke_compliance_key(&id_a, &w.compliance);
    assert_eq!(
        code(w.token.try_authorize_clawback(&a.address, &100, &dest, &0, &hash(&w, &old), &w.admin, &w.admin)),
        Some(TokenError::ComplianceKeyNotBound as u32)
    );
    assert_eq!(
        code(reg.try_add_compliance_key(&id_a, &point_of(&w.e, &random_field()), &a.address, &w.compliance)),
        Some(AuditorContractError::ComplianceKeyExists as u32)
    );
    assert_eq!(code(reg.try_rotate_compliance_key(&id_a, &point_of(&w.e, &k_a), &w.admin)), Some(POINT_IN_USE));
    let k_new = random_field();
    reg.rotate_compliance_key(&id_a, &point_of(&w.e, &k_new), &w.admin);
    authorize(&w, &a.address, 100, &dest, 0, &old);
    attempt(&w, "revoked compliance key after governor replacement", &a.address, &old, INVALID_PROOF);
    let fresh = proof(&w, &k_new, &a.address, &dest, 1_000, 50, 100, 0);
    authorize(&w, &a.address, 100, &dest, 0, &fresh);
    w.token.clawback(&a.address, &data(&w, &fresh));
    assert_eq!(TokenClient::new(&w.e, &w.sac.address).balance(&dest), 100);
    println!("REVOCATION revoked key: authorization refused; registrar cannot re-add; the old key cannot return; governor replacement works and the old key's proof is rejected");
}
