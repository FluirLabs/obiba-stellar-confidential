mod common;

use std::cell::Cell;
use std::process::Command;

use common::*;
use ed25519_dalek::{Signer, SigningKey};
use obiba_personal_account::contract::{AccountState, Approval, Device, PersonalAccountClient, MIN_RECOVERY_DELAY};
use obiba_confidential_token::{RekeyData, RekeyPayload};
use serde_json::Value;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    vec,
    xdr::{
        Hash, HashIdPreimage, HashIdPreimageSorobanAuthorization, InvokeContractArgs, Limits, ScAddress, ScSymbol,
        ScVal, SorobanAddressCredentials, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
        SorobanAuthorizedInvocation, SorobanCredentials, ToXdr, VecM, WriteXdr,
    },
    Address, Bytes, BytesN, IntoVal, TryFromVal, Val, Vec as SorobanVec,
};
use stellar_confidential::{ConfidentialTokenError, TransferData, TransferPayload};

const GRUMPKIN_ORDER: &str = "21888242871839275222246405745257275088696311157297823662689037894645226208583";

struct Party {
    address: Address,
    sk: String,
    vk: String,
}

#[derive(Clone, Debug, PartialEq)]
struct Opening {
    v: u128,
    r: String,
}

struct Personal {
    client: PersonalAccountClient<'static>,
    nonce: Cell<i64>,
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(w: &World, k: &SigningKey) -> BytesN<32> {
    BytesN::from_array(&w.e, &k.verifying_key().to_bytes())
}

fn tool(script: &str, args: &[String]) -> Result<Value, String> {
    let out = Command::new("python3")
        .arg("-I")
        .arg(root().join(script))
        .args(args)
        .output()
        .unwrap();
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    Ok(serde_json::from_slice(&out.stdout).unwrap())
}

fn number(s: &str) -> u128 {
    u128::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

fn same_field(a: &str, b: &str) -> bool {
    let n = |s: &str| s.trim_start_matches("0x").trim_start_matches('0').to_lowercase();
    n(a) == n(b)
}

fn add_scalars(values: &[&str]) -> String {
    let out = Command::new("python3")
        .arg("-I")
        .arg("-c")
        .arg(format!("import sys; print(hex(sum(int(x, 16) for x in sys.argv[1:]) % {GRUMPKIN_ORDER}))"))
        .args(values)
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn vk_of(w: &World, sk: &str) -> String {
    keys(sk, &w.addr_f, "0x1")["vk"].as_str().unwrap().to_string()
}

fn coordinates(p: &BytesN<64>) -> (String, String) {
    let b = p.to_array();
    (format!("0x{}", hex(&b[..32])), format!("0x{}", hex(&b[32..])))
}

fn authorize(w: &World, p: &Personal, signers: &[&SigningKey], contract: &Address, name: &str, args: SorobanVec<Val>) {
    let nonce = p.nonce.get() + 1;
    p.nonce.set(nonce);
    let sc_args: std::vec::Vec<ScVal> = args.iter().map(|v| ScVal::try_from_val(&w.e, &v).unwrap()).collect();
    let invocation = SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::from(contract),
            function_name: ScSymbol(name.try_into().unwrap()),
            args: sc_args.try_into().unwrap(),
        }),
        sub_invocations: VecM::default(),
    };
    let expiration = w.e.ledger().sequence() + 100;
    let preimage = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
        network_id: Hash(w.e.ledger().network_id().to_array()),
        nonce,
        signature_expiration_ledger: expiration,
        invocation: invocation.clone(),
    });
    let payload = w
        .e
        .crypto()
        .sha256(&Bytes::from_slice(&w.e, &preimage.to_xdr(Limits::none()).unwrap()))
        .to_array();
    let mut approvals = SorobanVec::new(&w.e);
    for k in signers {
        approvals.push_back(Approval::Ed25519(public(w, k), BytesN::from_array(&w.e, &k.sign(&payload).to_bytes())));
    }
    let signature: Val = approvals.into_val(&w.e);
    w.e.set_auths(&[SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: ScAddress::from(&p.client.address),
            nonce,
            signature_expiration_ledger: expiration,
            signature: ScVal::try_from_val(&w.e, &signature).unwrap(),
        }),
        root_invocation: invocation,
    }]);
}

fn party(w: &World) -> Party {
    let sk = random_field();
    let address = register(w, &sk);
    Party { vk: vk_of(w, &sk), address, sk }
}

fn transfer_proof(w: &World, sk: &str, from_addr: &Address, from: &Opening, to: &Address, to_vk: &str, amount: u128) -> (Value, Bytes) {
    let p = prove(
        "transfer",
        &[
            sk.into(),
            format!("{:#x}", from.v),
            from.r.clone(),
            format!("{amount:#x}"),
            "fresh".into(),
            to_vk.into(),
            k_aud(w, to),
            k_aud(w, from_addr),
            w.addr_f.clone(),
            "fresh".into(),
        ],
    );
    let data = TransferData {
        payload: TransferPayload {
            c_spend_new: pt(&w.e, &p, "c_spend_new_x", "c_spend_new_y"),
            c_transfer: pt(&w.e, &p, "c_transfer_x", "c_transfer_y"),
            r_e_point: pt(&w.e, &p, "r_e_x", "r_e_y"),
            v_tilde: fe(&w.e, &p, "v_tilde"),
            b_tilde: fe(&w.e, &p, "b_tilde"),
            sigma: fe(&w.e, &p, "sigma"),
            v_tilde_aud_r: fe(&w.e, &p, "v_tilde_aud_r"),
            r_tilde_aud_r: fe(&w.e, &p, "r_tilde_aud_r"),
            v_tilde_aud_s: fe(&w.e, &p, "v_tilde_aud_s"),
            b_tilde_aud_s: fe(&w.e, &p, "b_tilde_aud_s"),
            r_tilde_aud_s: fe(&w.e, &p, "r_tilde_aud_s"),
        },
        proof: proof_bytes(&w.e, &p),
    }
    .to_xdr(&w.e);
    (p, data)
}

fn spent(vk: &str, from: &Opening, amount: u128, p: &Value) -> Opening {
    let r = python(&["spend_r".into(), vk.into(), param(p, "sigma").into()])["r"]
        .as_str()
        .unwrap()
        .to_string();
    Opening { v: from.v - amount, r }
}

fn received(vk: &str, p: &Value) -> Opening {
    let out = tool(
        "tools/batch_prove.py",
        &[
            "open".into(),
            vk.into(),
            param(p, "r_e_x").into(),
            param(p, "r_e_y").into(),
            param(p, "sigma").into(),
            param(p, "v_tilde").into(),
        ],
    )
    .unwrap();
    Opening {
        v: number(out["amount"].as_str().unwrap()),
        r: out["r_transfer"].as_str().unwrap().to_string(),
    }
}

fn checkpoint(k: &str, p: &Value, vk: &str) -> (u128, String, u128) {
    let out = python(&[
        "checkpoint_open".into(),
        k.into(),
        param(p, "r_e_x").into(),
        param(p, "r_e_y").into(),
        param(p, "sigma").into(),
        param(p, "b_tilde_aud_s").into(),
        param(p, "b_tilde").into(),
        param(p, "r_tilde_aud_s").into(),
        vk.into(),
    ]);
    (
        number(out["auditor_balance"].as_str().unwrap()),
        out["auditor_blinding"].as_str().unwrap().to_string(),
        number(out["wallet_balance"].as_str().unwrap()),
    )
}

fn rekey_proof(w: &World, account: &Address, sk_new: &str, opening: &Opening) -> (Value, Bytes) {
    let record = w.token.confidential_balance(account);
    let (y_x, y_y) = coordinates(&record.spending_public_key);
    let p = tool(
        "tools/rekey_prove.py",
        &[
            "prove".into(),
            sk_new.into(),
            format!("{:#x}", opening.v),
            opening.r.clone(),
            "fresh".into(),
            k_aud(w, account),
            w.addr_f.clone(),
            address_to_field(&w.e, account),
            format!("{:#x}", w.token.key_epoch(account)),
            "fresh".into(),
            y_x,
            y_y,
        ],
    )
    .unwrap();
    let data = RekeyData {
        payload: RekeyPayload {
            y_new: pt(&w.e, &p, "y_new_x", "y_new_y"),
            pvk_new: pt(&w.e, &p, "pvk_new_x", "pvk_new_y"),
            c_spend_new: pt(&w.e, &p, "c_spend_new_x", "c_spend_new_y"),
            r_e_point: pt(&w.e, &p, "r_e_x", "r_e_y"),
            sigma: fe(&w.e, &p, "sigma"),
            b_tilde: fe(&w.e, &p, "b_tilde"),
            b_tilde_aud_s: fe(&w.e, &p, "b_tilde_aud_s"),
            r_tilde_aud_s: fe(&w.e, &p, "r_tilde_aud_s"),
        },
        proof: proof_bytes(&w.e, &p),
    }
    .to_xdr(&w.e);
    (p, data)
}

fn deposit(w: &World, to: &Address, amount: i128) {
    w.e.mock_all_auths();
    let funder = Address::generate(&w.e);
    w.token.set_admitted(&funder, &true, &w.admin);
    w.sac.mint(&funder, &amount);
    w.token.deposit(&funder, to, &amount);
}

fn send(w: &World, p: &Personal, signers: &[&SigningKey], to: &Address, data: &Bytes) -> Result<(), Option<u32>> {
    let me = p.client.address.clone();
    authorize(w, p, signers, &w.token.address, "confidential_transfer", vec![&w.e, me.into_val(&w.e), to.into_val(&w.e), data.into_val(&w.e)]);
    let result = w.token.try_confidential_transfer(&me, to, data);
    w.e.mock_all_auths();
    match result {
        Ok(_) => Ok(()),
        Err(Ok(error)) if error.is_type(soroban_sdk::xdr::ScErrorType::Contract) => Err(Some(error.get_code())),
        Err(Ok(_)) => Err(None),
        Err(Err(_)) => Err(None),
    }
}

fn merge(w: &World, p: &Personal, signers: &[&SigningKey]) {
    let me = p.client.address.clone();
    authorize(w, p, signers, &w.token.address, "merge", vec![&w.e, me.into_val(&w.e)]);
    w.token.merge(&me);
    w.e.mock_all_auths();
}

fn rekey(w: &World, p: &Personal, signers: &[&SigningKey], data: &Bytes) -> bool {
    let me = p.client.address.clone();
    authorize(w, p, signers, &w.token.address, "rekey", vec![&w.e, me.into_val(&w.e), data.into_val(&w.e)]);
    w.e.cost_estimate().budget().reset_tracker();
    let ok = w.token.try_rekey(&me, data).is_ok();
    if ok {
        let r = w.e.cost_estimate().resources();
        println!("RK COST instructions={} memory={} events_bytes={} call_data={}", r.instructions, r.mem_bytes, r.contract_events_size_bytes, data.len());
    }
    w.e.mock_all_auths();
    ok
}

fn own(w: &World, p: &Personal, signers: &[&SigningKey], name: &str, args: SorobanVec<Val>) {
    let me = p.client.address.clone();
    authorize(w, p, signers, &me, name, args.clone());
    w.e.invoke_contract::<()>(&me, &soroban_sdk::Symbol::new(&w.e, name), args);
    w.e.mock_all_auths();
}

fn recover(w: &World, p: &Personal, lock_factor: &SigningKey, quorum: &[&SigningKey], device: &SigningKey) {
    own(w, p, &[lock_factor], "self_lock", vec![&w.e]);
    assert_eq!(p.client.state(), AccountState::Locked);
    let signers: SorobanVec<Device> = vec![&w.e, Device::Ed25519(public(w, device))];
    own(w, p, quorum, "begin_recovery", vec![&w.e, signers.into_val(&w.e)]);
    w.e.ledger().with_mut(|l| l.sequence_number += MIN_RECOVERY_DELAY);
    p.client.finish_recovery();
    assert_eq!(p.client.state(), AccountState::SignersRotated);
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn same_address_rekey_and_recovery_with_real_proofs_and_real_auth() {
    let w = world();
    w.e.ledger().with_mut(|l| {
        l.min_persistent_entry_ttl = 5_000_000;
        l.min_temp_entry_ttl = 5_000_000;
        l.max_entry_ttl = 6_312_000;
    });
    w.e.mock_all_auths();
    let verifier = w.e.register(
        wasm("obiba_batch_verifier").as_slice(),
        (Bytes::from_slice(&w.e, &std::fs::read(root().join("testdata/vks/rekey.vk.bin")).unwrap()),),
    );
    w.token.set_rekey_verifier(&verifier, &w.admin);

    let (d1, d2, d3) = (key(1), key(2), key(3));
    let (f1, f2, f3) = (key(11), key(12), key(13));
    let account = w.e.register(
        wasm("obiba_personal_account").as_slice(),
        (
            vec![&w.e, Device::Ed25519(public(&w, &d1))],
            vec![&w.e, public(&w, &f1), public(&w, &f2), public(&w, &f3)],
            2u32,
            MIN_RECOVERY_DELAY,
            BytesN::from_array(&w.e, &[42u8; 32]),
        ),
    );
    let p = Personal { client: PersonalAccountClient::new(&w.e, &account), nonce: Cell::new(0) };
    let sk0 = random_field();
    let vk0 = vk_of(&w, &sk0);
    let auditor_id = bind_auditor(&w, &account);
    register_as(&w, &sk0, &account, auditor_id);
    let recipient = party(&w);
    let late_sender = party(&w);
    fund(&w, &late_sender.address, 500);
    let duster = party(&w);
    fund(&w, &duster.address, 10);
    let new_sender = party(&w);
    fund(&w, &new_sender.address, 500);

    deposit(&w, &account, 1_000);
    merge(&w, &p, &[&d1]);
    let o0 = Opening { v: 1_000, r: "0x0".into() };
    let (t1, data1) = transfer_proof(&w, &sk0, &account, &o0, &recipient.address, &recipient.vk, 100);
    assert_eq!(send(&w, &p, &[&d1], &recipient.address, &data1), Ok(()));
    let o1 = spent(&vk0, &o0, 100, &t1);
    assert_ne!(o1.r, "0x0");
    println!("RK1 registered, deposited 1000, merged, sent 100: opening v={} with non-zero blinding", o1.v);

    let (_, stale) = transfer_proof(&w, &sk0, &account, &o1, &recipient.address, &recipient.vk, 50);
    let (_, to_old_pvk) = transfer_proof(&w, &late_sender.sk, &late_sender.address, &Opening { v: 500, r: "0x0".into() }, &account, &vk0, 20);
    let (dust_p, dust) = transfer_proof(&w, &duster.sk, &duster.address, &Opening { v: 10, r: "0x0".into() }, &account, &vk0, 1);

    recover(&w, &p, &f3, &[&f1, &f2], &d2);
    assert_eq!(send(&w, &p, &[&d1], &recipient.address, &stale), Err(None));
    assert_eq!(send(&w, &p, &[&d2], &recipient.address, &stale), Err(None));
    println!("RK2 locked by one factor, rotated by 2-of-3 after {MIN_RECOVERY_DELAY} ledgers; old and new device cannot transfer while rotated");

    let sk1 = random_field();
    let vk1 = vk_of(&w, &sk1);
    let (rk1, rk1_data) = rekey_proof(&w, &account, &sk1, &o1);
    w.token.confidential_transfer(&duster.address, &account, &dust);
    assert!(!rekey(&w, &p, &[&d1], &rk1_data));
    let receiving_before = w.token.confidential_balance(&account).receiving_commitment;
    assert!(rekey(&w, &p, &[&d2], &rk1_data));
    let after = w.token.confidential_balance(&account);
    assert_eq!(after.receiving_commitment, receiving_before);
    assert_eq!(after.auditor_id, auditor_id);
    assert_eq!(w.token.key_epoch(&account), 1);
    assert!(!rekey(&w, &p, &[&d2], &rk1_data));
    println!("RK8 an incoming dust transfer landed between proving and submitting; rekey still succeeded and left C_receive untouched");
    own(&w, &p, &[&f1, &f2], "unlock", vec![&w.e]);
    assert_eq!(p.client.state(), AccountState::Active);

    assert_eq!(send(&w, &p, &[&d2], &recipient.address, &stale), Err(Some(ConfidentialTokenError::InvalidProof as u32)));
    println!("RK3 a transfer proved with the old key and old C_spend is rejected with InvalidProof");

    let (aud_v, aud_r, wallet_v) = checkpoint(&k_aud(&w, &account), &rk1, &vk1);
    let o2 = Opening { v: o1.v, r: python(&["spend_r".into(), vk1.clone(), param(&rk1, "sigma").into()])["r"].as_str().unwrap().to_string() };
    assert_eq!((aud_v, wallet_v), (900, 900));
    assert!(same_field(&aud_r, &o2.r));
    println!("RK5 value conserved: wallet opening 900, auditor checkpoint 900, auditor blinding equals the new wallet blinding");

    let (t3, data3) = transfer_proof(&w, &sk1, &account, &o2, &recipient.address, &recipient.vk, 100);
    assert_eq!(send(&w, &p, &[&d2], &recipient.address, &data3), Ok(()));
    let o3 = spent(&vk1, &o2, 100, &t3);
    assert_eq!(w.token.confidential_balance(&account).auditor_id, auditor_id);
    println!("RK4 a new transfer with the new key succeeds; address and auditor id unchanged");

    let late = w.token.try_confidential_transfer(&late_sender.address, &account, &to_old_pvk);
    assert_eq!(late.err().unwrap().unwrap().get_code(), ConfidentialTokenError::InvalidProof as u32);
    println!("RK7 a sender proof built against the old viewing key before rekey is rejected after it");

    deposit(&w, &account, 50);
    let (in_p, in_data) = transfer_proof(&w, &new_sender.sk, &new_sender.address, &Opening { v: 500, r: "0x0".into() }, &account, &vk1, 30);
    w.token.confidential_transfer(&new_sender.address, &account, &in_data);
    merge(&w, &p, &[&d2]);
    let dust_in = received(&vk0, &dust_p);
    let fresh_in = received(&vk1, &in_p);
    assert_eq!((dust_in.v, fresh_in.v), (1, 30));
    let o4 = Opening { v: o3.v + 1 + 50 + 30, r: add_scalars(&[&o3.r, &dust_in.r, &fresh_in.r]) };
    let (t5, data5) = transfer_proof(&w, &sk1, &account, &o4, &recipient.address, &recipient.vk, 81);
    assert_eq!(send(&w, &p, &[&d2], &recipient.address, &data5), Ok(()));
    let o5 = spent(&vk1, &o4, 81, &t5);
    println!("RK6 a deposit and a transfer to the new key plus the pre-rekey dust merged and were spent: balance {}", o5.v);

    recover(&w, &p, &f1, &[&f2, &f3], &d3);
    let (aud_v, aud_r, _) = checkpoint(&k_aud(&w, &account), &t5, &vk1);
    let supplied = Opening { v: aud_v, r: aud_r };
    assert_eq!(supplied.v, o5.v);
    assert!(same_field(&supplied.r, &o5.r));
    let sk2 = random_field();
    let vk2 = vk_of(&w, &sk2);
    let (rk2, rk2_data) = rekey_proof(&w, &account, &sk2, &supplied);
    assert!(rekey(&w, &p, &[&d3], &rk2_data));
    assert_eq!(w.token.key_epoch(&account), 2);
    own(&w, &p, &[&f2, &f3], "unlock", vec![&w.e]);
    let o6 = Opening { v: supplied.v, r: python(&["spend_r".into(), vk2.clone(), param(&rk2, "sigma").into()])["r"].as_str().unwrap().to_string() };
    let (_, data6) = transfer_proof(&w, &sk2, &account, &o6, &recipient.address, &recipient.vk, 100);
    assert_eq!(send(&w, &p, &[&d3], &recipient.address, &data6), Ok(()));
    println!("RK10 total loss: auditor-supplied opening ({}) rekeyed to a third key after a second recovery; the account spends again", supplied.v);

    let (_, bad) = rekey_proof(&w, &account, &random_field(), &Opening { v: o6.v + 1, r: o6.r.clone() });
    assert!(!rekey(&w, &p, &[&d3], &bad));
    assert_eq!(w.token.key_epoch(&account), 2);
}
