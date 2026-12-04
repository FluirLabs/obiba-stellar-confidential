mod common;

use common::*;
use obiba_auditor::contract::ConfidentialAuditorContractClient;
use obiba_confidential_token::TokenError;
use serde_json::Value;
use soroban_sdk::{testutils::Address as _, xdr::ToXdr, Address, Bytes};
use stellar_confidential::{
    ConfidentialTokenError, RegisterData, RegisterPayload, TransferData, TransferPayload,
};

const BALANCE: u128 = 1_000_000;
const AMOUNT: u128 = 40_000;

fn auditor_key(w: &World) -> (String, soroban_sdk::BytesN<64>) {
    let k = random_field();
    let point = key_point(&w.e, &keys(&k, "0x1", "0x1"), "y_x", "y_y");
    (k, point)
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

fn account(w: &World) -> (Address, String) {
    let sk = random_field();
    let a = register(w, &sk);
    (a, sk)
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn accounts_with_their_own_auditor_ids_transfer_with_each_sides_key() {
    let w = world();
    let (a, sk_a) = account(&w);
    let (b, sk_b) = account(&w);
    assert_eq!(w.token.confidential_balance(&a).auditor_id, auditor_id_of(&w, &a));
    assert_eq!(w.token.confidential_balance(&b).auditor_id, auditor_id_of(&w, &b));
    assert_ne!(auditor_id_of(&w, &a), auditor_id_of(&w, &b));
    fund(&w, &a, BALANCE as i128);

    let wrong = transfer_proof(&w, &sk_a, &vk(&w, &sk_b), &k_aud(&w, &a), &k_aud(&w, &a));
    assert_eq!(
        w.token
            .try_confidential_transfer(&a, &b, &transfer_data(&w, &wrong))
            .err()
            .unwrap()
            .unwrap(),
        ConfidentialTokenError::InvalidProof.into()
    );
    let right = transfer_proof(&w, &sk_a, &vk(&w, &sk_b), &k_aud(&w, &b), &k_aud(&w, &a));
    w.token
        .confidential_transfer(&a, &b, &transfer_data(&w, &right));
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn a_valid_proof_cannot_register_without_an_allowance() {
    let w = world();
    let account = Address::generate(&w.e);
    let id = bind_auditor(&w, &account);
    let data = register_data(&w, &account);
    assert_eq!(
        w.token
            .try_register(&account, &id, &data)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::RegistrationNotAllowed.into()
    );
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn an_account_cannot_register_under_or_be_granted_another_accounts_id() {
    let w = world();
    let account = Address::generate(&w.e);
    let other = Address::generate(&w.e);
    let own = bind_auditor(&w, &account);
    let theirs = bind_auditor(&w, &other);
    let data = register_data(&w, &account);
    for id in [theirs, AUDITOR_ID] {
        assert_eq!(
            w.token
                .try_allow_registration(&account, &id, &GROUP, &(w.e.ledger().sequence() + 1_000), &grant(&w.e), &w.admin, &w.owner)
                .err()
                .unwrap()
                .unwrap(),
            TokenError::AuditorIdNotBound.into()
        );
    }
    allow(&w, &account, own);
    assert_eq!(
        w.token
            .try_register(&account, &theirs, &data)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::WrongAuditorId.into()
    );
    w.token.register(&account, &own, &data);
    assert_eq!(w.token.confidential_balance(&account).auditor_id, own);
    assert_eq!(w.token.registration_allowance(&account), None);
    assert_eq!(
        w.token
            .try_register(&account, &own, &data)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::RegistrationNotAllowed.into()
    );
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn each_auditor_key_reads_only_its_own_accounts_side_of_a_payment() {
    let w = world();
    let (payer, sk_payer) = account(&w);
    let (payee, sk_payee) = account(&w);
    let (bystander, _) = account(&w);
    fund(&w, &payer, BALANCE as i128);
    let p = transfer_proof(&w, &sk_payer, &vk(&w, &sk_payee), &k_aud(&w, &payee), &k_aud(&w, &payer));
    w.token
        .confidential_transfer(&payer, &payee, &transfer_data(&w, &p));

    assert_eq!(opened(&k_aud(&w, &payee), &p).0, AMOUNT);
    assert_eq!(opened(&k_aud(&w, &payer), &p).1, AMOUNT);
    assert_ne!(opened(&k_aud(&w, &payer), &p).0, AMOUNT);
    assert_ne!(opened(&k_aud(&w, &payee), &p).1, AMOUNT);
    for k in [k_aud(&w, &bystander), w.k_system.clone()] {
        let (r, s) = opened(&k, &p);
        assert_ne!(r, AMOUNT);
        assert_ne!(s, AMOUNT);
    }
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn rotation_changes_only_later_payments_and_keeps_past_access() {
    let w = world();
    let (payee, sk_payee) = account(&w);
    let k_old = k_aud(&w, &payee);
    let payer_before = account(&w);
    fund(&w, &payer_before.0, BALANCE as i128);
    let payer_after = account(&w);
    fund(&w, &payer_after.0, BALANCE as i128);
    let before = transfer_proof(&w, &payer_before.1, &vk(&w, &sk_payee), &k_old, &k_aud(&w, &payer_before.0));
    w.token
        .confidential_transfer(&payer_before.0, &payee, &transfer_data(&w, &before));

    let (k_new, new_point) = auditor_key(&w);
    ConfidentialAuditorContractClient::new(&w.e, &w.auditor).rotate_key(
        &auditor_id_of(&w, &payee),
        &new_point,
        &w.admin,
    );

    let stale = transfer_proof(&w, &payer_after.1, &vk(&w, &sk_payee), &k_old, &k_aud(&w, &payer_after.0));
    assert_eq!(
        w.token
            .try_confidential_transfer(&payer_after.0, &payee, &transfer_data(&w, &stale))
            .err()
            .unwrap()
            .unwrap(),
        ConfidentialTokenError::InvalidProof.into()
    );
    let after = transfer_proof(&w, &payer_after.1, &vk(&w, &sk_payee), &k_new, &k_aud(&w, &payer_after.0));
    w.token
        .confidential_transfer(&payer_after.0, &payee, &transfer_data(&w, &after));

    assert_eq!(opened(&k_old, &before).0, AMOUNT);
    assert_eq!(opened(&k_new, &after).0, AMOUNT);
    assert_ne!(opened(&k_old, &after).0, AMOUNT);
    assert_ne!(opened(&k_new, &before).0, AMOUNT);
    assert_eq!(w.token.confidential_balance(&payee).auditor_id, auditor_id_of(&w, &payee));
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn account_records_and_registration_events_do_not_reveal_a_shared_employer() {
    let w = world();
    let registry = ConfidentialAuditorContractClient::new(&w.e, &w.auditor);
    let mut records = std::vec::Vec::new();
    for employer in 0..2 {
        for _ in 0..3 {
            let (a, _) = account(&w);
            let id = w.token.confidential_balance(&a).auditor_id;
            records.push((employer, a.clone(), id, registry.get_key(&id), registry.account_of(&id), w.token.group_of(&a)));
        }
    }
    let ids: std::collections::BTreeSet<u32> = records.iter().map(|r| r.2).collect();
    let points: std::collections::BTreeSet<std::vec::Vec<u8>> = records.iter().map(|r| r.3.to_array().to_vec()).collect();
    assert_eq!(ids.len(), records.len());
    assert_eq!(points.len(), records.len());
    assert!(!ids.contains(&AUDITOR_ID));
    for r in &records {
        assert_eq!(r.4, Some(r.1.clone()));
        assert_eq!(r.5, Some(GROUP));
    }
    let shared = |x: &(usize, Address, u32, soroban_sdk::BytesN<64>, Option<Address>, Option<u32>),
                  y: &(usize, Address, u32, soroban_sdk::BytesN<64>, Option<Address>, Option<u32>)| {
        (x.2 == y.2, x.3 == y.3, x.4 == y.4, x.5 == y.5)
    };
    let same_employer = shared(&records[0], &records[1]);
    let other_employer = shared(&records[0], &records[3]);
    assert_eq!(same_employer, other_employer);
    assert_eq!(same_employer, (false, false, false, true));
    let sorted: std::vec::Vec<u32> = ids.iter().copied().collect();
    assert!(sorted.windows(2).any(|w| w[1] - w[0] > 1));
    println!("P3 OBSERVER: 6 accounts, 2 employers; shared public fields within an employer == across employers == group only; ids {:?}", records.iter().map(|r| r.2).collect::<std::vec::Vec<_>>());
}
