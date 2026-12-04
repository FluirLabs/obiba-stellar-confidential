mod common;

use common::*;
use soroban_sdk::{
    testutils::{Address as _, MockAuth, MockAuthInvoke},
    token::TokenClient,
    xdr::ToXdr,
    Address, Bytes, BytesN, IntoVal,
};
use stellar_confidential::{
    ConfidentialTokenError, SetSpenderData, SetSpenderPayload, SpenderTransferData,
    SpenderTransferPayload, WithdrawData, WithdrawPayload,
};

const BALANCE: i128 = 1_000_000;
const AMOUNT: i128 = 250_000;

fn withdraw_data(w: &World, sk: &str, account: &Address) -> Bytes {
    let p = prove(
        "withdraw",
        &[
            sk.into(),
            format!("{BALANCE:#x}"),
            "0x0".into(),
            format!("{AMOUNT:#x}"),
            "fresh".into(),
            k_aud(w, account),
            w.addr_f.clone(),
            "fresh".into(),
        ],
    );
    WithdrawData {
        payload: WithdrawPayload {
            c_spend_new: pt(&w.e, &p, "c_spend_new_x", "c_spend_new_y"),
            b_tilde: fe(&w.e, &p, "b_tilde"),
            r_e_point: pt(&w.e, &p, "r_e_x", "r_e_y"),
            sigma: fe(&w.e, &p, "sigma"),
            b_tilde_aud_s: fe(&w.e, &p, "b_tilde_aud_s"),
            r_tilde_aud_s: fe(&w.e, &p, "r_tilde_aud_s"),
        },
        proof: proof_bytes(&w.e, &p),
    }
    .to_xdr(&w.e)
}

fn signed_withdraw<'a>(
    w: &'a World,
    from: &'a Address,
    to: &'a Address,
    data: &'a Bytes,
) -> soroban_sdk::Vec<soroban_sdk::Val> {
    (from, to, &AMOUNT, data).into_val(&w.e)
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn withdraw_signed_for_one_recipient_fails_when_relayed_to_another() {
    let w = world();
    let sk = random_field();
    let sender = register(&w, &sk);
    fund(&w, &sender, BALANCE);
    let data = withdraw_data(&w, &sk, &sender);
    let signed_to = Address::generate(&w.e);
    let relayed_to = Address::generate(&w.e);
    let underlying = TokenClient::new(&w.e, &w.sac.address);
    let before = w.token.confidential_balance(&sender);

    let args = signed_withdraw(&w, &sender, &signed_to, &data);
    let auth = [MockAuth {
        address: &sender,
        invoke: &MockAuthInvoke {
            contract: &w.token.address,
            fn_name: "withdraw",
            args: args.clone(),
            sub_invokes: &[],
        },
    }];
    let relayed = w
        .token
        .mock_auths(&auth)
        .try_withdraw(&sender, &relayed_to, &AMOUNT, &data);
    assert!(relayed.is_err());
    assert_eq!(underlying.balance(&relayed_to), 0);
    assert_eq!(w.token.confidential_balance(&sender), before);

    w.token
        .mock_auths(&auth)
        .withdraw(&sender, &signed_to, &AMOUNT, &data);
    assert_eq!(underlying.balance(&signed_to), AMOUNT);
    assert_eq!(underlying.balance(&relayed_to), 0);
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn withdraw_recipient_is_bound_by_the_signature_not_by_the_proof() {
    let w = world();
    let sk = random_field();
    let sender = register(&w, &sk);
    fund(&w, &sender, BALANCE);
    let data = withdraw_data(&w, &sk, &sender);
    let other = Address::generate(&w.e);
    let args = signed_withdraw(&w, &sender, &other, &data);
    w.token
        .mock_auths(&[MockAuth {
            address: &sender,
            invoke: &MockAuthInvoke {
                contract: &w.token.address,
                fn_name: "withdraw",
                args,
                sub_invokes: &[],
            },
        }])
        .withdraw(&sender, &other, &AMOUNT, &data);
    assert_eq!(
        TokenClient::new(&w.e, &w.sac.address).balance(&other),
        AMOUNT
    );
}

struct Delegation {
    owner: Address,
    spender: Address,
    sk_s: String,
    dvk: String,
    v_a: u128,
    sigma_a: String,
}

fn delegate(w: &World) -> Delegation {
    let sk_o = random_field();
    let owner = register(w, &sk_o);
    fund(w, &owner, BALANCE);
    let sk_s = random_field();
    let spender = register(w, &sk_s);
    let op_i = address_to_field(&w.e, &spender);
    let v_a = AMOUNT as u128;
    let s = prove(
        "set_spender",
        &[
            sk_o.clone(),
            format!("{BALANCE:#x}"),
            "0x0".into(),
            format!("{v_a:#x}"),
            "fresh".into(),
            sk_s.clone(),
            op_i.clone(),
            k_aud(w, &owner),
            w.addr_f.clone(),
            "fresh".into(),
            "fresh".into(),
        ],
    );
    let payload = SetSpenderPayload {
        c_spend_new: pt(&w.e, &s, "c_spend_new_x", "c_spend_new_y"),
        c_a: pt(&w.e, &s, "c_a_x", "c_a_y"),
        escrowed_dvk: {
            let mut out = [0u8; 64];
            out[..32].copy_from_slice(&word(param(&s, "escrowed_dvk_r_x")));
            out[32..].copy_from_slice(&word(param(&s, "escrowed_dvk_cipher")));
            BytesN::from_array(&w.e, &out)
        },
        b_tilde: fe(&w.e, &s, "b_tilde"),
        a_tilde: fe(&w.e, &s, "a_tilde"),
        r_e_point: pt(&w.e, &s, "r_e_x", "r_e_y"),
        sigma: fe(&w.e, &s, "sigma"),
        sigma_a: fe(&w.e, &s, "sigma_a"),
        v_tilde_aud_s: fe(&w.e, &s, "v_tilde_aud_s"),
        b_tilde_aud_s: fe(&w.e, &s, "b_tilde_aud_s"),
        r_tilde_aud_s: fe(&w.e, &s, "r_tilde_aud_s"),
        r_a_tilde_aud_s: fe(&w.e, &s, "r_a_tilde_aud_s"),
    };
    let live_until = w.e.ledger().sequence() + 10_000;
    w.token.set_spender(
        &owner,
        &spender,
        &live_until,
        &SetSpenderData {
            payload,
            proof: proof_bytes(&w.e, &s),
        }
        .to_xdr(&w.e),
    );
    let dvk = keys(&sk_o, &w.addr_f, &op_i)["dvk"]
        .as_str()
        .unwrap()
        .to_string();
    Delegation {
        owner,
        spender,
        sk_s,
        dvk,
        v_a,
        sigma_a: param(&s, "sigma_a").to_string(),
    }
}

fn recipient(w: &World) -> (Address, String) {
    let sk = random_field();
    let account = register(w, &sk);
    let vk = keys(&sk, &w.addr_f, "0x1")["vk"]
        .as_str()
        .unwrap()
        .to_string();
    (account, vk)
}

fn spender_transfer_data(w: &World, d: &Delegation, to: &Address, vk_recipient: &str) -> Bytes {
    let t = prove(
        "spender_transfer",
        &[
            d.sk_s.clone(),
            d.dvk.clone(),
            format!("{:#x}", d.v_a),
            format!("{:#x}", d.v_a / 2),
            "fresh".into(),
            d.sigma_a.clone(),
            "fresh".into(),
            vk_recipient.into(),
            k_aud(w, to),
            k_aud(w, &d.owner),
        ],
    );
    SpenderTransferData {
        payload: SpenderTransferPayload {
            c_a_new: pt(&w.e, &t, "c_a_new_x", "c_a_new_y"),
            c_transfer: pt(&w.e, &t, "c_transfer_x", "c_transfer_y"),
            r_e_point: pt(&w.e, &t, "r_e_x", "r_e_y"),
            v_tilde: fe(&w.e, &t, "v_tilde"),
            a_tilde_new: fe(&w.e, &t, "a_tilde_new"),
            sigma_a_new: fe(&w.e, &t, "sigma_a_new"),
            v_tilde_aud_r: fe(&w.e, &t, "v_tilde_aud_r"),
            r_tilde_aud_r: fe(&w.e, &t, "r_tilde_aud_r"),
            v_tilde_aud_s: fe(&w.e, &t, "v_tilde_aud_s"),
            a_tilde_aud_s: fe(&w.e, &t, "a_tilde_aud_s"),
            r_tilde_aud_s: fe(&w.e, &t, "r_tilde_aud_s"),
        },
        proof: proof_bytes(&w.e, &t),
    }
    .to_xdr(&w.e)
}

fn spender_auth<'a>(
    w: &'a World,
    d: &'a Delegation,
    to: &'a Address,
    data: &'a Bytes,
) -> soroban_sdk::Vec<soroban_sdk::Val> {
    (&d.spender, &d.owner, to, data).into_val(&w.e)
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn spender_transfer_signed_for_one_recipient_fails_when_relayed_to_another() {
    let w = world();
    let d = delegate(&w);
    let (signed_to, vk_signed) = recipient(&w);
    let (relayed_to, _) = recipient(&w);
    let data = spender_transfer_data(&w, &d, &signed_to, &vk_signed);
    let delegation_before = w.token.get_spender_delegation(&d.owner, &d.spender);
    let relayed_before = w.token.confidential_balance(&relayed_to);

    let args = spender_auth(&w, &d, &signed_to, &data);
    let auth = [MockAuth {
        address: &d.spender,
        invoke: &MockAuthInvoke {
            contract: &w.token.address,
            fn_name: "confidential_transfer_from",
            args,
            sub_invokes: &[],
        },
    }];
    let relayed = w.token.mock_auths(&auth).try_confidential_transfer_from(
        &d.spender,
        &d.owner,
        &relayed_to,
        &data,
    );
    assert!(relayed.is_err());
    assert_eq!(
        w.token.get_spender_delegation(&d.owner, &d.spender),
        delegation_before
    );
    assert_eq!(w.token.confidential_balance(&relayed_to), relayed_before);

    w.token
        .mock_auths(&auth)
        .confidential_transfer_from(&d.spender, &d.owner, &signed_to, &data);
    assert_ne!(
        w.token.get_spender_delegation(&d.owner, &d.spender),
        delegation_before
    );
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn spender_transfer_proof_binds_the_recipient_even_with_a_matching_signature() {
    let w = world();
    let d = delegate(&w);
    let (intended, vk_intended) = recipient(&w);
    let (other, _) = recipient(&w);
    let data = spender_transfer_data(&w, &d, &intended, &vk_intended);
    let args = spender_auth(&w, &d, &other, &data);
    let result = w
        .token
        .mock_auths(&[MockAuth {
            address: &d.spender,
            invoke: &MockAuthInvoke {
                contract: &w.token.address,
                fn_name: "confidential_transfer_from",
                args,
                sub_invokes: &[],
            },
        }])
        .try_confidential_transfer_from(&d.spender, &d.owner, &other, &data);
    assert_eq!(
        result.err().unwrap().unwrap(),
        ConfidentialTokenError::InvalidProof.into()
    );
}
