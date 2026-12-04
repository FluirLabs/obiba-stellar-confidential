mod common;

use std::collections::BTreeMap;
use std::process::Command;

use common::*;
use obiba_confidential_token::OutflowScope;
use serde_json::Value;
use soroban_sdk::{
    testutils::{Address as _, Events as _},
    xdr::{ContractEventBody, Int128Parts, Limits, ScAddress, ScSymbol, ScVal, ToXdr, WriteXdr},
    Address, Bytes,
};
use stellar_confidential::{TransferData, TransferPayload, WithdrawData, WithdrawPayload};

const CAP: i128 = 1_000_000_000_000;

struct Party {
    address: Address,
    sk: String,
    vk: String,
}

#[derive(Clone)]
struct Opening {
    v: u128,
    r: String,
}

#[derive(Default)]
struct Observer {
    net: BTreeMap<Vec<u8>, i128>,
    blobs: Vec<Vec<u8>>,
}

fn sc(address: &Address) -> Vec<u8> {
    ScAddress::try_from(address).unwrap().to_xdr(Limits::none()).unwrap()
}

impl Observer {
    fn watch(&mut self, w: &World) {
        for event in w.e.events().all().filter_by_contract(&w.token.address).events().iter() {
            self.blobs.push(event.to_xdr(Limits::none()).unwrap());
            let ContractEventBody::V0(body) = &event.body;
            let name = match body.topics.first() {
                Some(ScVal::Symbol(ScSymbol(name))) => name.to_utf8_string_lossy(),
                _ => continue,
            };
            let sign = match name.as_str() {
                "deposit" => 1,
                "withdraw" => -1,
                _ => continue,
            };
            let party = match (sign, body.topics.get(1), body.topics.get(2)) {
                (1, _, Some(ScVal::Address(to))) => to.to_xdr(Limits::none()).unwrap(),
                (-1, Some(ScVal::Address(from)), _) => from.to_xdr(Limits::none()).unwrap(),
                _ => continue,
            };
            let ScVal::Map(Some(fields)) = &body.data else { continue };
            for entry in fields.iter() {
                if let (ScVal::Symbol(ScSymbol(key)), ScVal::I128(Int128Parts { hi, lo })) = (&entry.key, &entry.val) {
                    if key.to_utf8_string_lossy() == "amount" {
                        let amount = ((*hi as i128) << 64) | (*lo as i128);
                        *self.net.entry(party.clone()).or_default() += sign * amount;
                    }
                }
            }
        }
    }

    fn public_net(&self, accounts: &[&Party]) -> i128 {
        accounts.iter().map(|p| self.net.get(&sc(&p.address)).copied().unwrap_or(0)).sum()
    }

    fn snapshot(&mut self, w: &World) {
        for (_, (entry, _)) in w.e.to_ledger_snapshot().ledger_entries.iter() {
            self.blobs.push(entry.to_xdr(Limits::none()).unwrap());
        }
    }

    fn finds(&self, value: u128) -> bool {
        let be = value.to_be_bytes();
        let mut wide = [0u8; 32];
        wide[16..].copy_from_slice(&be);
        [be[8..].to_vec(), be.to_vec(), wide.to_vec()]
            .iter()
            .any(|needle| self.blobs.iter().any(|b| b.windows(needle.len()).any(|x| x == needle.as_slice())))
    }
}

fn batch_tool(args: &[String]) -> Value {
    let out = Command::new("python3")
        .arg("-I")
        .arg(root().join("tools/batch_prove.py"))
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).unwrap()
}

fn number(s: &str) -> u128 {
    u128::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

fn party(w: &World) -> Party {
    let sk = random_field();
    let address = register(w, &sk);
    let vk = keys(&sk, &w.addr_f, "0x1")["vk"].as_str().unwrap().to_string();
    Party { address, sk, vk }
}

fn transfer(w: &World, sender: &Party, from: &Opening, to: &Party, amount: u128) -> (Opening, Opening) {
    let p = prove(
        "transfer",
        &[
            sender.sk.clone(),
            format!("{:#x}", from.v),
            from.r.clone(),
            format!("{amount:#x}"),
            "fresh".into(),
            to.vk.clone(),
            k_aud(w, &to.address),
            k_aud(w, &sender.address),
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
    w.token.confidential_transfer(&sender.address, &to.address, &data);
    let r = python(&["spend_r".into(), sender.vk.clone(), param(&p, "sigma").into()])["r"]
        .as_str()
        .unwrap()
        .to_string();
    let opened = batch_tool(&[
        "open".into(),
        to.vk.clone(),
        param(&p, "r_e_x").into(),
        param(&p, "r_e_y").into(),
        param(&p, "sigma").into(),
        param(&p, "v_tilde").into(),
    ]);
    (
        Opening { v: from.v - amount, r },
        Opening {
            v: number(opened["amount"].as_str().unwrap()),
            r: opened["r_transfer"].as_str().unwrap().to_string(),
        },
    )
}

fn withdraw(w: &World, owner: &Party, from: &Opening, amount: u128, to: &Address) {
    let p = prove(
        "withdraw",
        &[
            owner.sk.clone(),
            format!("{:#x}", from.v),
            from.r.clone(),
            format!("{amount:#x}"),
            "fresh".into(),
            k_aud(w, &owner.address),
            w.addr_f.clone(),
            "fresh".into(),
        ],
    );
    let data: Bytes = WithdrawData {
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
    .to_xdr(&w.e);
    w.token.withdraw(&owner.address, to, &(amount as i128), &data);
}

fn deposit(w: &World, o: &mut Observer, to: &Party, amount: i128) {
    let funder = Address::generate(&w.e);
    w.token.set_admitted(&funder, &true, &w.admin);
    w.sac.mint(&funder, &amount);
    w.token.deposit(&funder, &to.address, &amount);
    o.watch(w);
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn what_an_observer_can_compute_before_and_after_internal_transfers() {
    let w = world();
    w.token.raise_pool_cap(&CAP, &w.admin);
    w.token.raise_outflow_limit(&OutflowScope::Pool, &CAP, &w.admin);
    w.token.raise_outflow_limit(&OutflowScope::Group, &CAP, &w.admin);
    let mut o = Observer::default();
    let treasury = party(&w);
    let lane = party(&w);
    let employee = party(&w);

    let (x1, x2) = (7_000_000_000_i128, 3_000_000_000_i128);
    deposit(&w, &mut o, &treasury, x1);
    assert_eq!(o.public_net(&[&treasury]), x1);
    deposit(&w, &mut o, &treasury, x2);
    w.token.merge(&treasury.address);
    let t0 = Opening { v: (x1 + x2) as u128, r: "0x0".into() };
    assert_eq!(o.public_net(&[&treasury]), t0.v as i128);
    println!("STAGE 1 external deposits only: observer computes treasury = {} exactly (truth {})", o.public_net(&[&treasury]), t0.v);

    let lane_funding = 4_123_456_789_u128;
    let (t1, l0) = transfer(&w, &treasury, &t0, &lane, lane_funding);
    o.watch(&w);
    w.token.merge(&lane.address);
    assert_eq!(l0.v, lane_funding);
    o.snapshot(&w);
    for (label, hidden) in [("lane funding", lane_funding), ("treasury after funding", t1.v)] {
        assert!(!o.finds(hidden), "{label} is readable from public data");
    }
    assert_eq!(o.public_net(&[&treasury]), (t1.v + l0.v) as i128);
    assert_eq!(o.public_net(&[&lane]), 0);
    println!(
        "STAGE 2 after one internal transfer: treasury {} and lane {} not found in {} public blobs; observer still computes treasury + lane = {} and 0 <= treasury <= {}",
        t1.v,
        l0.v,
        o.blobs.len(),
        o.public_net(&[&treasury, &lane]),
        o.public_net(&[&treasury])
    );

    let salary = 1_234_567_891_u128;
    let (l1, e0) = transfer(&w, &lane, &l0, &employee, salary);
    o.watch(&w);
    w.token.merge(&employee.address);
    assert_eq!(e0.v, salary);
    o.snapshot(&w);
    for (label, hidden) in [("salary", salary), ("lane after payroll", l1.v)] {
        assert!(!o.finds(hidden), "{label} is readable from public data");
    }
    assert_eq!(o.public_net(&[&treasury, &lane, &employee]), (t1.v + l1.v + e0.v) as i128);
    println!(
        "STAGE 3 after salary: salary {} not found; observer computes only treasury + lane + employee = {}",
        salary,
        o.public_net(&[&treasury, &lane, &employee])
    );

    let exit = Address::generate(&w.e);
    withdraw(&w, &employee, &e0, salary, &exit);
    o.watch(&w);
    assert!(o.finds(salary));
    assert_eq!(o.public_net(&[&employee]), -(salary as i128));
    assert_eq!(o.public_net(&[&treasury, &lane, &employee]), (t1.v + l1.v) as i128);
    println!(
        "STAGE 4 employee withdraws everything: the withdrawal shows {} publicly; with no other inflow the observer learns the salary and treasury + lane = {}",
        salary,
        o.public_net(&[&treasury, &lane, &employee])
    );
}
