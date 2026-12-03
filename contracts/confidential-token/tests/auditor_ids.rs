mod common;

use common::*;
use obiba_auditor::contract::ConfidentialAuditorContractClient;
use obiba_confidential_token::TokenError;
use serde_json::Value;
use soroban_sdk::{testutils::Address as _, xdr::ToXdr, Address, Bytes};
use stellar_confidential::{
    ConfidentialTokenError, RegisterData, RegisterPayload, TransferData, TransferPayload,
};

const BUSINESS_B: u32 = 2;
const BALANCE: u128 = 1_000_000;
const AMOUNT: u128 = 40_000;

fn auditor_key(w: &World) -> (String, soroban_sdk::BytesN<64>) {
    let k = random_field();
    let point = key_point(&w.e, &keys(&k, "0x1", "0x1"), "y_x", "y_y");
    (k, point)
}

fn add_auditor(w: &World, auditor_id: u32) -> String {
    let (k, point) = auditor_key(w);
    ConfidentialAuditorContractClient::new(&w.e, &w.auditor).register_key(
        &auditor_id,
        &point,
        &w.admin,
    );
    k
}

fn transfer_proof(w: &World, sk: &str, vk_b: &str, k_aud_r: &str, k_aud_s: &str) -> Value {
    prove(
        "transfer",
        &[
            sk.into(),
            format!("{BALANCE:#x}"),
            "0x0".into(),
            format!("{AMOUNT:#x}"),
            "fresh".into(),
            vk_b.into(),
            k_aud_r.into(),
            k_aud_s.into(),
            w.addr_f.clone(),
            "fresh".into(),
        ],
    )
}

fn transfer_data(w: &World, p: &Value) -> Bytes {
    TransferData {
        payload: TransferPayload {
            c_spend_new: pt(&w.e, p, "c_spend_new_x", "c_spend_new_y"),
            c_transfer: pt(&w.e, p, "c_transfer_x", "c_transfer_y"),
            r_e_point: pt(&w.e, p, "r_e_x", "r_e_y"),
            v_tilde: fe(&w.e, p, "v_tilde"),
            b_tilde: fe(&w.e, p, "b_tilde"),
            sigma: fe(&w.e, p, "sigma"),
            v_tilde_aud_r: fe(&w.e, p, "v_tilde_aud_r"),
            r_tilde_aud_r: fe(&w.e, p, "r_tilde_aud_r"),
            v_tilde_aud_s: fe(&w.e, p, "v_tilde_aud_s"),
            b_tilde_aud_s: fe(&w.e, p, "b_tilde_aud_s"),
            r_tilde_aud_s: fe(&w.e, p, "r_tilde_aud_s"),
        },
        proof: proof_bytes(&w.e, p),
    }
    .to_xdr(&w.e)
}

fn vk(w: &World, sk: &str) -> String {
    keys(sk, &w.addr_f, "0x1")["vk"]
        .as_str()
        .unwrap()
        .to_string()
}

fn opened(k_aud: &str, p: &Value) -> (u128, u128) {
    let out = python(&[
        "audit_open".into(),
        k_aud.into(),
        param(p, "r_e_x").into(),
        param(p, "r_e_y").into(),
        param(p, "sigma").into(),
        param(p, "v_tilde_aud_r").into(),
        param(p, "v_tilde_aud_s").into(),
    ]);
    let value = |name: &str| {
        let hex = out[name].as_str().unwrap().trim_start_matches("0x");
        if hex.len() > 32 {
            u128::MAX
        } else {
            u128::from_str_radix(hex, 16).unwrap()
        }
    };
    (value("recipient_amount"), value("sender_amount"))
}

fn register_data(w: &World, account: &Address) -> Bytes {
    let p = prove(
        "register",
        &[
            random_field(),
            w.addr_f.clone(),
            address_to_field(&w.e, account),
        ],
    );
    RegisterData {
        payload: RegisterPayload {
            y: pt(&w.e, &p, "y_x", "y_y"),
            pvk: pt(&w.e, &p, "pvk_x", "pvk_y"),
        },
        proof: proof_bytes(&w.e, &p),
    }
    .to_xdr(&w.e)
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn accounts_under_different_auditors_transfer_with_each_sides_key() {
    let w = world();
    let k_aud_2 = add_auditor(&w, BUSINESS_B);
    let sk_a = random_field();
    let a = register_with(&w, &sk_a, AUDITOR_ID);
    let sk_b = random_field();
    let b = register_with(&w, &sk_b, BUSINESS_B);
    assert_eq!(w.token.confidential_balance(&a).auditor_id, AUDITOR_ID);
    assert_eq!(w.token.confidential_balance(&b).auditor_id, BUSINESS_B);
    fund(&w, &a, BALANCE as i128);

    let wrong = transfer_proof(&w, &sk_a, &vk(&w, &sk_b), &w.k_aud, &w.k_aud);
    assert_eq!(
        w.token
            .try_confidential_transfer(&a, &b, &transfer_data(&w, &wrong))
            .err()
            .unwrap()
            .unwrap(),
        ConfidentialTokenError::InvalidProof.into()
    );
    let right = transfer_proof(&w, &sk_a, &vk(&w, &sk_b), &k_aud_2, &w.k_aud);
    w.token
        .confidential_transfer(&a, &b, &transfer_data(&w, &right));
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn a_valid_proof_cannot_register_without_an_allowance() {
    let w = world();
    let account = Address::generate(&w.e);
    let data = register_data(&w, &account);
    assert_eq!(
        w.token
            .try_register(&account, &AUDITOR_ID, &data)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::RegistrationNotAllowed.into()
    );
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn a_user_cannot_choose_another_business_id() {
    let w = world();
    add_auditor(&w, BUSINESS_B);
    let account = Address::generate(&w.e);
    let data = register_data(&w, &account);
    allow(&w, &account, BUSINESS_B);
    assert_eq!(
        w.token
            .try_register(&account, &AUDITOR_ID, &data)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::WrongAuditorId.into()
    );
    w.token.register(&account, &BUSINESS_B, &data);
    assert_eq!(
        w.token.confidential_balance(&account).auditor_id,
        BUSINESS_B
    );
    assert_eq!(w.token.registration_allowance(&account), None);
    assert_eq!(
        w.token
            .try_register(&account, &BUSINESS_B, &data)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::RegistrationNotAllowed.into()
    );
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn business_a_auditor_cannot_read_business_b_payments() {
    let w = world();
    let k_aud_b = add_auditor(&w, BUSINESS_B);
    let sk_payer = random_field();
    let payer = register_with(&w, &sk_payer, BUSINESS_B);
    let sk_payee = random_field();
    let payee = register_with(&w, &sk_payee, BUSINESS_B);
    fund(&w, &payer, BALANCE as i128);
    let p = transfer_proof(&w, &sk_payer, &vk(&w, &sk_payee), &k_aud_b, &k_aud_b);
    w.token
        .confidential_transfer(&payer, &payee, &transfer_data(&w, &p));

    assert_eq!(opened(&k_aud_b, &p), (AMOUNT, AMOUNT));
    let (r, s) = opened(&w.k_aud, &p);
    assert_ne!(r, AMOUNT);
    assert_ne!(s, AMOUNT);
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn rotation_changes_only_later_payments_and_keeps_past_access() {
    let w = world();
    let k_old = add_auditor(&w, BUSINESS_B);
    let sk_payee = random_field();
    let payee = register_with(&w, &sk_payee, BUSINESS_B);
    let payer_before = {
        let sk = random_field();
        let a = register_with(&w, &sk, BUSINESS_B);
        fund(&w, &a, BALANCE as i128);
        (a, sk)
    };
    let payer_after = {
        let sk = random_field();
        let a = register_with(&w, &sk, BUSINESS_B);
        fund(&w, &a, BALANCE as i128);
        (a, sk)
    };
    let before = transfer_proof(&w, &payer_before.1, &vk(&w, &sk_payee), &k_old, &k_old);
    w.token
        .confidential_transfer(&payer_before.0, &payee, &transfer_data(&w, &before));

    let (k_new, new_point) = auditor_key(&w);
    ConfidentialAuditorContractClient::new(&w.e, &w.auditor).rotate_key(
        &BUSINESS_B,
        &new_point,
        &w.admin,
    );

    let stale = transfer_proof(&w, &payer_after.1, &vk(&w, &sk_payee), &k_old, &k_old);
    assert_eq!(
        w.token
            .try_confidential_transfer(&payer_after.0, &payee, &transfer_data(&w, &stale))
            .err()
            .unwrap()
            .unwrap(),
        ConfidentialTokenError::InvalidProof.into()
    );
    let after = transfer_proof(&w, &payer_after.1, &vk(&w, &sk_payee), &k_new, &k_new);
    w.token
        .confidential_transfer(&payer_after.0, &payee, &transfer_data(&w, &after));

    assert_eq!(opened(&k_old, &before), (AMOUNT, AMOUNT));
    assert_eq!(opened(&k_new, &after), (AMOUNT, AMOUNT));
    assert_ne!(opened(&k_old, &after).0, AMOUNT);
    assert_ne!(opened(&k_new, &before).0, AMOUNT);
}
