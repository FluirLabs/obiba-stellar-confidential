mod common;

use common::*;
use ed25519_dalek::{Signer, SigningKey};
use obiba_business_account::contract::{
    Approval, BusinessAccount, BusinessAccountClient, LineProof, RunApproval, RunAuth, RunPurpose,
};
use serde_json::Value;
use soroban_sdk::{
    testutils::Address as _,
    xdr::{
        InvokeContractArgs, ScAddress, ScSymbol, ScVal, SorobanAddressCredentials,
        SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
        SorobanCredentials, ToXdr, VecM,
    },
    Address, Bytes, BytesN, IntoVal, Symbol, TryFromVal, Val, Vec,
};
use stellar_confidential::{RegisterData, RegisterPayload, TransferData, TransferPayload};

const BALANCE: u128 = 5_000_000;
const PAY: [u128; 2] = [1_250_000, 830_000];

struct Business {
    account: BusinessAccountClient<'static>,
    keys: std::vec::Vec<SigningKey>,
    nonce: i64,
    run: u8,
}

fn business(w: &World) -> Business {
    let keys: std::vec::Vec<SigningKey> = (1..=3u8)
        .map(|i| SigningKey::from_bytes(&[i; 32]))
        .collect();
    let mut pks = Vec::new(&w.e);
    for k in &keys {
        pks.push_back(BytesN::from_array(&w.e, &k.verifying_key().to_bytes()));
    }
    let address =
        w.e.register(BusinessAccount, (pks, 2u32, w.token.address.clone()));
    Business {
        account: BusinessAccountClient::new(&w.e, &address),
        keys,
        nonce: 0,
        run: 0,
    }
}

type Call = (Symbol, Vec<Val>);

fn node(w: &World, l: &BytesN<32>, r: &BytesN<32>) -> BytesN<32> {
    let mut b = Bytes::from_array(&w.e, &[1u8]);
    b.append(&Bytes::from_array(&w.e, &l.to_array()));
    b.append(&Bytes::from_array(&w.e, &r.to_array()));
    w.e.crypto().sha256(&b).to_bytes()
}

fn approve(
    w: &World,
    b: &mut Business,
    calls: &[Call],
    signers: &[usize],
) -> std::vec::Vec<RunAuth> {
    b.run += 1;
    let leaves: std::vec::Vec<BytesN<32>> = calls
        .iter()
        .enumerate()
        .map(|(i, (f, a))| b.account.line_leaf(&(i as u32), &w.token.address, f, a))
        .collect();
    let mut size = 1;
    while size < leaves.len() {
        size *= 2;
    }
    let mut level = leaves.clone();
    level.resize(size, BytesN::from_array(&w.e, &[0u8; 32]));
    let mut paths: std::vec::Vec<Vec<BytesN<32>>> =
        (0..leaves.len()).map(|_| Vec::new(&w.e)).collect();
    let mut pos: std::vec::Vec<usize> = (0..leaves.len()).collect();
    while level.len() > 1 {
        for (i, p) in pos.iter_mut().enumerate() {
            paths[i].push_back(level[*p ^ 1].clone());
            *p /= 2;
        }
        level = level.chunks(2).map(|c| node(w, &c[0], &c[1])).collect();
    }
    let payroll = ["confidential_transfer", "merge", "deposit", "deposit_with_receipt"];
    let purpose = if calls.iter().all(|(f, _)| payroll.iter().any(|n| Symbol::new(&w.e, n) == *f)) {
        RunPurpose::Payroll
    } else {
        RunPurpose::Administration
    };
    let run = RunApproval {
        run_id: BytesN::from_array(&w.e, &[b.run; 32]),
        root: level[0].clone(),
        line_count: calls.len() as u32,
        issued_ledger: w.e.ledger().sequence(),
        expiry_ledger: w.e.ledger().sequence() + 1_000,
        nonce: b.run as u64,
        policy_version: b.account.policy_version(),
        purpose,
    };
    let digest = b.account.run_digest(&run).to_array();
    let mut approvals = Vec::new(&w.e);
    for &s in signers {
        approvals.push_back(Approval {
            public_key: BytesN::from_array(&w.e, &b.keys[s].verifying_key().to_bytes()),
            signature: BytesN::from_array(&w.e, &b.keys[s].sign(&digest).to_bytes()),
        });
    }
    (0..calls.len())
        .map(|i| RunAuth {
            run: run.clone(),
            approvals: approvals.clone(),
            lines: soroban_sdk::vec![
                &w.e,
                LineProof {
                    index: i as u32,
                    path: paths[i].clone(),
                }
            ],
        })
        .collect()
}

fn authorize(w: &World, b: &mut Business, call: &Call, auth: &RunAuth) {
    b.nonce += 1;
    let args: std::vec::Vec<ScVal> = call
        .1
        .iter()
        .map(|v| ScVal::try_from_val(&w.e, &v).unwrap())
        .collect();
    let signature: Val = auth.clone().into_val(&w.e);
    w.e.set_auths(&[SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: ScAddress::from(&b.account.address),
            nonce: b.nonce,
            signature_expiration_ledger: w.e.ledger().sequence() + 100,
            signature: ScVal::try_from_val(&w.e, &signature).unwrap(),
        }),
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::from(&w.token.address),
                function_name: ScSymbol(call.0.to_string().as_str().try_into().unwrap()),
                args: args.try_into().unwrap(),
            }),
            sub_invocations: VecM::default(),
        },
    }]);
}

fn transfer_payload(w: &World, p: &Value) -> Bytes {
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

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn maker_checker_business_pays_an_approved_run_on_the_real_token() {
    let w = world();
    let mut b = business(&w);
    let me = b.account.address.clone();
    let sk = random_field();

    let reg = prove(
        "register",
        &[sk.clone(), w.addr_f.clone(), address_to_field(&w.e, &me)],
    );
    let reg_data = RegisterData {
        payload: RegisterPayload {
            y: pt(&w.e, &reg, "y_x", "y_y"),
            pvk: pt(&w.e, &reg, "pvk_x", "pvk_y"),
        },
        proof: proof_bytes(&w.e, &reg),
    }
    .to_xdr(&w.e);
    let me_id = bind_auditor(&w, &me);
    allow(&w, &me, me_id);
    let register_call: Call = (
        Symbol::new(&w.e, "register"),
        (me.clone(), me_id, reg_data.clone()).into_val(&w.e),
    );
    let single = approve(&w, &mut b, std::slice::from_ref(&register_call), &[0]);
    authorize(&w, &mut b, &register_call, &single[0]);
    assert!(w.token.try_register(&me, &me_id, &reg_data).is_err());
    let approved = approve(&w, &mut b, std::slice::from_ref(&register_call), &[0, 1]);
    authorize(&w, &mut b, &register_call, &approved[0]);
    w.token.register(&me, &me_id, &reg_data);

    w.e.mock_all_auths();
    let funder = Address::generate(&w.e);
    w.token.set_admitted(&funder, &true, &w.admin);
    w.sac.mint(&funder, &(BALANCE as i128));
    w.token.deposit(&funder, &me, &(BALANCE as i128));
    let merge_call: Call = (Symbol::new(&w.e, "merge"), (me.clone(),).into_val(&w.e));
    let merge = approve(&w, &mut b, std::slice::from_ref(&merge_call), &[1, 2]);
    authorize(&w, &mut b, &merge_call, &merge[0]);
    w.token.merge(&me);

    w.e.mock_all_auths();
    let vk = keys(&sk, &w.addr_f, "0x1")["vk"]
        .as_str()
        .unwrap()
        .to_string();
    let mut recipients = std::vec::Vec::new();
    for _ in 0..2 {
        let sk_r = random_field();
        let r = register(&w, &sk_r);
        recipients.push((
            r,
            keys(&sk_r, &w.addr_f, "0x1")["vk"]
                .as_str()
                .unwrap()
                .to_string(),
        ));
    }
    let (mut v, mut r) = (BALANCE, "0x0".to_string());
    let mut payloads = std::vec::Vec::new();
    for (i, (to, vk_r)) in recipients.iter().enumerate() {
        let p = prove(
            "transfer",
            &[
                sk.clone(),
                format!("{v:#x}"),
                r.clone(),
                format!("{:#x}", PAY[i]),
                "fresh".into(),
                vk_r.clone(),
                k_aud(&w, to),
                k_aud(&w, &me),
                w.addr_f.clone(),
                "fresh".into(),
            ],
        );
        v -= PAY[i];
        r = python(&["spend_r".into(), vk.clone(), param(&p, "sigma").into()])["r"]
            .as_str()
            .unwrap()
            .to_string();
        payloads.push(transfer_payload(&w, &p));
    }
    let calls: std::vec::Vec<Call> = recipients
        .iter()
        .zip(&payloads)
        .map(|((to, _), data)| {
            (
                Symbol::new(&w.e, "confidential_transfer"),
                (me.clone(), to.clone(), data.clone()).into_val(&w.e),
            )
        })
        .collect();
    let run = approve(&w, &mut b, &calls, &[0, 2]);

    let other = Address::generate(&w.e);
    let swapped: Call = (
        Symbol::new(&w.e, "confidential_transfer"),
        (me.clone(), other.clone(), payloads[0].clone()).into_val(&w.e),
    );
    authorize(&w, &mut b, &swapped, &run[0]);
    assert!(w
        .token
        .try_confidential_transfer(&me, &other, &payloads[0])
        .is_err());

    authorize(&w, &mut b, &calls[0], &run[0]);
    w.token
        .confidential_transfer(&me, &recipients[0].0, &payloads[0]);
    authorize(&w, &mut b, &calls[0], &run[0]);
    assert!(w
        .token
        .try_confidential_transfer(&me, &recipients[0].0, &payloads[0])
        .is_err());
    authorize(&w, &mut b, &calls[1], &run[1]);
    w.token
        .confidential_transfer(&me, &recipients[1].0, &payloads[1]);
}
