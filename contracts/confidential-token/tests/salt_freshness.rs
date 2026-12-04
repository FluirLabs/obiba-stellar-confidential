mod common;

use common::*;
use serde_json::Value;
use soroban_sdk::{xdr::ToXdr, Address};
use stellar_confidential::{TransferData, TransferPayload};

const BALANCE: u128 = 1_000_000;
const AMOUNT: u128 = 125_000;
const CIPHERTEXT: [&str; 7] = [
    "v_tilde",
    "b_tilde",
    "v_tilde_aud_r",
    "r_tilde_aud_r",
    "v_tilde_aud_s",
    "b_tilde_aud_s",
    "r_tilde_aud_s",
];

struct Sender {
    account: Address,
    sk: String,
    vk: String,
    v: u128,
    r: String,
}

fn transfer_proof(w: &World, s: &Sender, to: &Address, vk_b: &str, r_e: &str, sigma: &str) -> Value {
    prove(
        "transfer",
        &[
            s.sk.clone(),
            format!("{:#x}", s.v),
            s.r.clone(),
            format!("{AMOUNT:#x}"),
            r_e.into(),
            vk_b.into(),
            k_aud(w, to),
            k_aud(w, &s.account),
            w.addr_f.clone(),
            sigma.into(),
        ],
    )
}

fn submit(w: &World, s: &mut Sender, to: &Address, p: &Value) {
    let payload = TransferPayload {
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
    };
    let data = TransferData {
        payload,
        proof: proof_bytes(&w.e, p),
    }
    .to_xdr(&w.e);
    w.token.confidential_transfer(&s.account, to, &data);
    s.v -= AMOUNT;
    s.r = python(&["spend_r".into(), s.vk.clone(), param(p, "sigma").into()])["r"]
        .as_str()
        .unwrap()
        .to_string();
}

fn setup() -> (World, Sender, Address, String) {
    let w = world();
    let sk = random_field();
    let account = register(&w, &sk);
    fund(&w, &account, BALANCE as i128);
    let vk = keys(&sk, &w.addr_f, "0x1")["vk"]
        .as_str()
        .unwrap()
        .to_string();
    let sk_b = random_field();
    let recipient = register(&w, &sk_b);
    let vk_b = keys(&sk_b, &w.addr_f, "0x1")["vk"]
        .as_str()
        .unwrap()
        .to_string();
    let sender = Sender {
        account,
        sk,
        vk,
        v: BALANCE,
        r: "0x0".into(),
    };
    (w, sender, recipient, vk_b)
}

fn point(p: &Value, name: &str) -> (String, String) {
    (
        param(p, &format!("{name}_x")).to_string(),
        param(p, &format!("{name}_y")).to_string(),
    )
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn two_equal_payments_to_the_same_recipient_share_no_public_value() {
    let (w, mut sender, recipient, vk_b) = setup();
    let first = transfer_proof(&w, &sender, &recipient, &vk_b, "fresh", "fresh");
    submit(&w, &mut sender, &recipient, &first);
    let second = transfer_proof(&w, &sender, &recipient, &vk_b, "fresh", "fresh");
    submit(&w, &mut sender, &recipient, &second);

    assert_ne!(point(&first, "c_transfer"), point(&second, "c_transfer"));
    assert_ne!(point(&first, "r_e"), point(&second, "r_e"));
    assert_ne!(param(&first, "sigma"), param(&second, "sigma"));
    for name in CIPHERTEXT {
        assert_ne!(param(&first, name), param(&second, name), "{name}");
    }
    assert_ne!(first["proof"], second["proof"]);
    assert_eq!(sender.v, BALANCE - 2 * AMOUNT);
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn reused_r_e_and_sigma_make_equal_payments_linkable() {
    let (w, mut sender, recipient, vk_b) = setup();
    let first = transfer_proof(&w, &sender, &recipient, &vk_b, "fresh", "fresh");
    submit(&w, &mut sender, &recipient, &first);
    let r_e = param(&first, "r_e").to_string();
    let sigma = param(&first, "sigma").to_string();
    let reused = transfer_proof(&w, &sender, &recipient, &vk_b, &r_e, &sigma);

    assert_eq!(point(&first, "c_transfer"), point(&reused, "c_transfer"));
    assert_eq!(point(&first, "r_e"), point(&reused, "r_e"));
    assert_eq!(param(&first, "v_tilde"), param(&reused, "v_tilde"));
    assert_eq!(
        param(&first, "v_tilde_aud_r"),
        param(&reused, "v_tilde_aud_r")
    );
    assert_eq!(
        param(&first, "r_tilde_aud_r"),
        param(&reused, "r_tilde_aud_r")
    );
    submit(&w, &mut sender, &recipient, &reused);
}
