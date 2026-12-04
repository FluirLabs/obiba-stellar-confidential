mod common;

use std::collections::BTreeMap;
use std::process::Command;

use common::*;
use obiba_confidential_token::{AssetStatus, BatchData, BatchLine, BatchPayload, OutflowScope, TokenError};
use serde_json::Value;
use soroban_sdk::{
    testutils::{Address as _, Events as _},
    token::TokenClient,
    xdr::{Limits, ToXdr, WriteXdr},
    Address, Bytes, BytesN, Error, InvokeError, Vec as SorobanVec,
};
use stellar_confidential::{
    ConfidentialTokenError, TransferData, TransferPayload, WithdrawData, WithdrawPayload,
};
use stellar_contract_utils::crypto::grumpkin::Grumpkin;

const K: usize = 8;
const CAP: i128 = 1_000_000_000_000;
const INVALID_PROOF: u32 = ConfidentialTokenError::InvalidProof as u32;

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

fn code<T, C>(r: Result<Result<T, C>, Result<Error, InvokeError>>) -> Option<u32> {
    match r {
        Ok(_) => None,
        Err(Ok(error)) => Some(error.get_code()),
        Err(Err(_)) => Some(u32::MAX),
    }
}

fn batch_tool(args: &[String]) -> Result<Value, String> {
    let out = Command::new("python3")
        .arg("-I")
        .arg(root().join("tools/batch_prove.py"))
        .args(args)
        .output()
        .unwrap();
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    Ok(serde_json::from_slice(&out.stdout).unwrap())
}

fn number(s: &str) -> u128 {
    let hex = s.trim_start_matches("0x");
    if hex.len() > 32 {
        return u128::MAX;
    }
    u128::from_str_radix(hex, 16).unwrap()
}

fn field(w: &World, s: &str) -> BytesN<32> {
    BytesN::from_array(&w.e, &word(s))
}

fn point(w: &World, x: &str, y: &str) -> BytesN<64> {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&word(x));
    out[32..].copy_from_slice(&word(y));
    BytesN::from_array(&w.e, &out)
}

fn line(p: &Value, name: &str, i: usize) -> String {
    p["params"][name][i].as_str().unwrap().to_string()
}

fn install(w: &World) {
    let vk = Bytes::from_slice(
        &w.e,
        &std::fs::read(root().join("testdata/vks/batch_transfer_8.vk.bin")).unwrap(),
    );
    let verifier = w.e.register(wasm("obiba_batch_verifier").as_slice(), (vk,));
    w.token.set_batch_verifier(&(K as u32), &verifier, &w.admin);
    w.token.raise_pool_cap(&CAP, &w.admin);
    w.token.raise_outflow_limit(&OutflowScope::Pool, &CAP, &w.admin);
    w.token.raise_outflow_limit(&OutflowScope::Group, &CAP, &w.admin);
}

fn party(w: &World) -> Party {
    let sk = random_field();
    let address = register(w, &sk);
    let vk = keys(&sk, &w.addr_f, "0x1")["vk"].as_str().unwrap().to_string();
    Party { address, sk, vk }
}

fn prove_batch(w: &World, sender: &Party, from: &Opening, lines: &[(&Party, u128)]) -> Result<Value, String> {
    assert_eq!(lines.len(), K);
    let mut args: Vec<String> = vec![
        "prove".into(),
        K.to_string(),
        sender.sk.clone(),
        format!("{:#x}", from.v),
        from.r.clone(),
        "fresh".into(),
        w.addr_f.clone(),
        "fresh".into(),
        k_aud(w, &sender.address),
        "fresh".into(),
    ];
    for (recipient, amount) in lines {
        args.extend([
            format!("{amount:#x}"),
            recipient.vk.clone(),
            k_aud(w, &recipient.address),
            "fresh".into(),
            "fresh".into(),
            "fresh".into(),
        ]);
    }
    batch_tool(&args)
}

fn batch_data(w: &World, p: &Value) -> BatchData {
    let mut lines = SorobanVec::new(&w.e);
    for i in 0..K {
        lines.push_back(BatchLine {
            c_transfer: point(w, &line(p, "c_transfer_x", i), &line(p, "c_transfer_y", i)),
            v_tilde: field(w, &line(p, "v_tilde", i)),
            sigma: field(w, &line(p, "sigmas", i)),
            v_tilde_aud_r: field(w, &line(p, "v_tilde_aud_r", i)),
            r_tilde_aud_r: field(w, &line(p, "r_tilde_aud_r", i)),
            v_tilde_aud_s: field(w, &line(p, "v_tilde_aud_s", i)),
            line_tag: field(w, &line(p, "line_tags", i)),
        });
    }
    BatchData {
        payload: BatchPayload {
            c_spend_new: pt(&w.e, p, "c_spend_new_x", "c_spend_new_y"),
            r_e_point: pt(&w.e, p, "r_e_x", "r_e_y"),
            b_tilde: fe(&w.e, p, "b_tilde"),
            sigma: fe(&w.e, p, "sigma"),
            b_tilde_aud_s: fe(&w.e, p, "b_tilde_aud_s"),
            r_tilde_aud_s: fe(&w.e, p, "r_tilde_aud_s"),
            statement: fe(&w.e, p, "statement"),
            lines,
        },
        proof: proof_bytes(&w.e, p),
    }
}

fn recipients(w: &World, lines: &[(&Party, u128)]) -> SorobanVec<Address> {
    let mut to = SorobanVec::new(&w.e);
    for (p, _) in lines {
        to.push_back(p.address.clone());
    }
    to
}

fn next_opening(sender: &Party, from: &Opening, spent: u128, p: &Value) -> Opening {
    let r = python(&["spend_r".into(), sender.vk.clone(), param(p, "sigma").into()])["r"]
        .as_str()
        .unwrap()
        .to_string();
    Opening { v: from.v - spent, r }
}

fn recipient_open(recipient: &Party, r_e_x: &str, r_e_y: &str, sigma: &str, v_tilde: &str) -> Opening {
    let out = batch_tool(&[
        "open".into(),
        recipient.vk.clone(),
        r_e_x.into(),
        r_e_y.into(),
        sigma.into(),
        v_tilde.into(),
    ])
    .unwrap();
    Opening {
        v: number(out["amount"].as_str().unwrap()),
        r: out["r_transfer"].as_str().unwrap().to_string(),
    }
}

fn auditor_open(w: &World, p: &Value, i: usize, recipient: &Address, sender: &Address) -> (u128, u128) {
    let open = |k: String| {
        python(&[
            "audit_open".into(),
            k,
            param(p, "r_e_x").into(),
            param(p, "r_e_y").into(),
            line(p, "sigmas", i),
            line(p, "v_tilde_aud_r", i),
            line(p, "v_tilde_aud_s", i),
        ])
    };
    let r = open(k_aud(w, recipient));
    let s = open(k_aud(w, sender));
    (
        number(r["recipient_amount"].as_str().unwrap()),
        number(s["sender_amount"].as_str().unwrap()),
    )
}

fn transfer(w: &World, sender: &Party, from: &Opening, to: &Party, amount: u128) -> (Value, Bytes) {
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
    (p, data)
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
    let data = WithdrawData {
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

fn funded(w: &World, amount: u128) -> (Party, Opening) {
    let p = party(w);
    fund(w, &p.address, amount as i128);
    (p, Opening { v: amount, r: "0x0".into() })
}

fn token_events(w: &World) -> Vec<Vec<u8>> {
    w.e.events()
        .all()
        .filter_by_contract(&w.token.address)
        .events()
        .iter()
        .map(|event| event.to_xdr(Limits::none()).unwrap())
        .collect()
}

fn ledger(w: &World) -> BTreeMap<Vec<u8>, Vec<u8>> {
    w.e.to_ledger_snapshot()
        .ledger_entries
        .iter()
        .map(|(key, (entry, _))| {
            (
                key.to_xdr(Limits::none()).unwrap(),
                entry.to_xdr(Limits::none()).unwrap(),
            )
        })
        .collect()
}

fn changed(before: &BTreeMap<Vec<u8>, Vec<u8>>, after: &BTreeMap<Vec<u8>, Vec<u8>>) -> Vec<Vec<u8>> {
    after
        .iter()
        .filter(|(key, entry)| before.get(*key) != Some(*entry))
        .map(|(_, entry)| entry.clone())
        .collect()
}

fn encodings(v: u128) -> [Vec<u8>; 3] {
    let be = v.to_be_bytes();
    let mut wide = [0u8; 32];
    wide[16..].copy_from_slice(&be);
    [be[8..].to_vec(), be.to_vec(), wide.to_vec()]
}

fn leaks(blobs: &[Vec<u8>], targets: &[(String, u128)]) -> Vec<String> {
    let mut found = Vec::new();
    for (label, value) in targets {
        for needle in encodings(*value) {
            if blobs.iter().any(|blob| blob.windows(needle.len()).any(|w| w == needle.as_slice())) {
                found.push(format!("{label}={value}"));
                break;
            }
        }
    }
    found
}

fn subset_sums(label: &str, values: &[u128]) -> Vec<(String, u128)> {
    let nonzero: Vec<u128> = values.iter().copied().filter(|v| *v > 0).collect();
    let mut out = Vec::new();
    for mask in 1u32..(1 << nonzero.len()) {
        if mask.count_ones() < 2 {
            continue;
        }
        let sum = (0..nonzero.len()).filter(|i| mask & (1 << i) != 0).map(|i| nonzero[i]).sum();
        out.push((format!("{label} subset {mask:#x}"), sum));
    }
    out
}

fn salary(seed: u128) -> u128 {
    (1u128 << 33) + random_below(1u128 << 33) + seed
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn payroll_of_thirty_employees_end_to_end() {
    let w = world();
    install(&w);
    let external_funding: u128 = 900_000_000_000;
    let (treasury, treasury_opening) = funded(&w, external_funding);
    let lane = party(&w);
    let decoy = party(&w);
    let employees: Vec<Party> = (0..30).map(|_| party(&w)).collect();
    let salaries: Vec<u128> = (0..30).map(|i| salary(i as u128)).collect();
    let payroll_total: u128 = salaries.iter().sum();
    let lane_funding = payroll_total + random_below(1u128 << 30) + 1;
    let reserve_before = TokenClient::new(&w.e, &w.sac.address).balance(&w.token.address);

    let before = ledger(&w);
    let mut blobs: Vec<Vec<u8>> = Vec::new();

    let (funding_proof, funding_data) = transfer(&w, &treasury, &treasury_opening, &lane, lane_funding);
    w.token.confidential_transfer(&treasury.address, &lane.address, &funding_data);
    blobs.extend(token_events(&w));
    let treasury_after = Opening {
        v: external_funding - lane_funding,
        r: python(&["spend_r".into(), treasury.vk.clone(), param(&funding_proof, "sigma").into()])["r"]
            .as_str()
            .unwrap()
            .to_string(),
    };
    w.token.merge(&lane.address);
    blobs.extend(token_events(&w));
    let mut lane_opening = recipient_open(
        &lane,
        param(&funding_proof, "r_e_x"),
        param(&funding_proof, "r_e_y"),
        param(&funding_proof, "sigma"),
        param(&funding_proof, "v_tilde"),
    );
    assert_eq!(lane_opening.v, lane_funding);

    let mut paid: Vec<Option<Opening>> = vec![None; 30];
    let mut batches: Vec<(Value, Vec<(usize, u128)>, Bytes, SorobanVec<Address>)> = Vec::new();
    let mut targets: Vec<(String, u128)> = Vec::new();
    let mut lane_balances = Vec::new();
    for chunk in (0..30).collect::<Vec<usize>>().chunks(K) {
        let mut plan: Vec<(usize, u128)> = chunk.iter().map(|i| (*i, salaries[*i])).collect();
        let mut lines: Vec<(&Party, u128)> = chunk.iter().map(|i| (&employees[*i], salaries[*i])).collect();
        while lines.len() < K {
            lines.push((&decoy, 0));
            plan.push((usize::MAX, 0));
        }
        let batch_total: u128 = lines.iter().map(|(_, v)| v).sum();
        let p = prove_batch(&w, &lane, &lane_opening, &lines).unwrap();
        let data = batch_data(&w, &p).to_xdr(&w.e);
        let to = recipients(&w, &lines);
        w.e.cost_estimate().budget().reset_tracker();
        w.token.confidential_transfer_batch(&lane.address, &to, &data);
        let cpu = w.e.cost_estimate().budget().cpu_instruction_cost();
        let mem = w.e.cost_estimate().budget().memory_bytes_cost();
        let events = token_events(&w);
        let event_bytes: usize = events.iter().map(|e| e.len()).sum();
        println!("BATCH lines={} cpu={cpu} mem={mem} event_xdr_bytes={event_bytes} data_bytes={}", K, data.len());
        blobs.extend(events);
        targets.push((format!("batch total {}", batches.len()), batch_total));
        targets.extend(subset_sums(&format!("batch {}", batches.len()), &lines.iter().map(|(_, v)| *v).collect::<Vec<_>>()));
        lane_opening = next_opening(&lane, &lane_opening, batch_total, &p);
        lane_balances.push(lane_opening.v);
        batches.push((p, plan, data, to));
    }
    let after = ledger(&w);
    blobs.extend(changed(&before, &after));

    for (i, s) in salaries.iter().enumerate() {
        targets.push((format!("salary {i}"), *s));
    }
    for i in 0..30 {
        for j in (i + 1)..30 {
            targets.push((format!("salary {i}+{j}"), salaries[i] + salaries[j]));
        }
    }
    targets.push(("payroll total".into(), payroll_total));
    targets.push(("lane funding".into(), lane_funding));
    targets.push(("treasury after funding".into(), treasury_after.v));
    for (i, v) in lane_balances.iter().enumerate() {
        targets.push((format!("lane balance after batch {i}"), *v));
    }
    let found = leaks(&blobs, &targets);
    assert!(found.is_empty(), "public data reveals: {found:?}");
    println!("OBSERVER targets={} blobs={} bytes={}", targets.len(), blobs.len(), blobs.iter().map(|b| b.len()).sum::<usize>());

    for (p, plan, _, to) in &batches {
        for (slot, (employee, amount)) in plan.iter().enumerate() {
            let (recipient_side, sender_side) = auditor_open(&w, p, slot, &to.get(slot as u32).unwrap(), &lane.address);
            assert_eq!((recipient_side, sender_side), (*amount, *amount));
            if *employee == usize::MAX {
                continue;
            }
            let opening = recipient_open(
                &employees[*employee],
                param(p, "r_e_x"),
                param(p, "r_e_y"),
                &line(p, "sigmas", slot),
                &line(p, "v_tilde", slot),
            );
            assert_eq!(opening.v, *amount, "employee {employee} decrypted a different amount");
            assert!(paid[*employee].is_none(), "employee {employee} paid twice");
            paid[*employee] = Some(opening);
        }
    }
    assert!(paid.iter().all(Option::is_some));

    let (_, _, data, to) = &batches[0];
    assert_eq!(code(w.token.try_confidential_transfer_batch(&lane.address, to, data)), Some(INVALID_PROOF));

    let sac = TokenClient::new(&w.e, &w.sac.address);
    for (i, employee) in employees.iter().enumerate() {
        w.token.merge(&employee.address);
        let bank = Address::generate(&w.e);
        withdraw(&w, employee, paid[i].as_ref().unwrap(), salaries[i], &bank);
        assert_eq!(sac.balance(&bank) as u128, salaries[i], "employee {i} withdrew a different amount");
    }
    let lane_out = Address::generate(&w.e);
    withdraw(&w, &lane, &lane_opening, lane_opening.v, &lane_out);
    assert_eq!(sac.balance(&lane_out) as u128, lane_funding - payroll_total);
    let treasury_out = Address::generate(&w.e);
    withdraw(&w, &treasury, &treasury_after, treasury_after.v, &treasury_out);
    assert_eq!(sac.balance(&treasury_out) as u128, external_funding - lane_funding);
    assert_eq!(sac.balance(&w.token.address), reserve_before - external_funding as i128);
    assert_eq!(w.token.pool_accounting().credited, 0);
    println!("PAYROLL employees=30 batches={} total={payroll_total}", batches.len());
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn a_tampered_line_rejects_the_whole_batch_and_changes_nothing() {
    let w = world();
    install(&w);
    let (sender, opening) = funded(&w, 10_000_000_000);
    let a = party(&w);
    let b = party(&w);
    let lines: Vec<(&Party, u128)> = (0..K).map(|i| (if i % 2 == 0 { &a } else { &b }, 1_000 + i as u128)).collect();
    let p = prove_batch(&w, &sender, &opening, &lines).unwrap();
    let to = recipients(&w, &lines);
    let before = ledger(&w);
    let mut tampered = batch_data(&w, &p);
    let mut l = tampered.payload.lines.get(3).unwrap();
    l.v_tilde = tampered.payload.lines.get(4).unwrap().v_tilde;
    tampered.payload.lines.set(3, l);
    assert_eq!(
        code(w.token.try_confidential_transfer_batch(&sender.address, &to, &tampered.to_xdr(&w.e))),
        Some(INVALID_PROOF)
    );
    let mut swapped = batch_data(&w, &p);
    let first = swapped.payload.lines.get(0).unwrap();
    swapped.payload.lines.set(0, swapped.payload.lines.get(2).unwrap());
    swapped.payload.lines.set(2, first);
    assert_eq!(
        code(w.token.try_confidential_transfer_batch(&sender.address, &to, &swapped.to_xdr(&w.e))),
        Some(INVALID_PROOF)
    );
    let mut redirected = to.clone();
    redirected.set(1, a.address.clone());
    assert_eq!(
        code(w.token.try_confidential_transfer_batch(&sender.address, &redirected, &batch_data(&w, &p).to_xdr(&w.e))),
        Some(INVALID_PROOF)
    );
    assert_eq!(ledger(&w), before);
    w.token.confidential_transfer_batch(&sender.address, &to, &batch_data(&w, &p).to_xdr(&w.e));
    assert_eq!(
        code(w.token.try_confidential_transfer_batch(&sender.address, &to, &batch_data(&w, &p).to_xdr(&w.e))),
        Some(INVALID_PROOF)
    );
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn controls_apply_before_any_proof_work() {
    let w = world();
    install(&w);
    let (sender, opening) = funded(&w, 10_000_000_000);
    let a = party(&w);
    let lines: Vec<(&Party, u128)> = (0..K).map(|i| (&a, 10 + i as u128)).collect();
    let p = prove_batch(&w, &sender, &opening, &lines).unwrap();
    let to = recipients(&w, &lines);
    let data = batch_data(&w, &p);

    let mut seven = to.clone();
    seven.pop_back();
    assert_eq!(
        code(w.token.try_confidential_transfer_batch(&sender.address, &seven, &data.clone().to_xdr(&w.e))),
        Some(TokenError::BatchSizeUnsupported as u32)
    );

    let mut repeated = data.clone();
    let mut l = repeated.payload.lines.get(5).unwrap();
    l.sigma = repeated.payload.lines.get(1).unwrap().sigma;
    repeated.payload.lines.set(5, l);
    assert_eq!(
        code(w.token.try_confidential_transfer_batch(&sender.address, &to, &repeated.to_xdr(&w.e))),
        Some(TokenError::DuplicateSalt as u32)
    );

    let mut short = data.clone();
    short.payload.lines.pop_back();
    assert_eq!(
        code(w.token.try_confidential_transfer_batch(&sender.address, &to, &short.to_xdr(&w.e))),
        Some(TokenError::InvalidBatch as u32)
    );

    w.token.set_asset_status(&AssetStatus::Restricted, &w.admin);
    assert_eq!(
        code(w.token.try_confidential_transfer_batch(&sender.address, &to, &data.clone().to_xdr(&w.e))),
        Some(TokenError::AssetRestricted as u32)
    );
    w.token.set_asset_status(&AssetStatus::Active, &w.admin);

    w.e.set_auths(&[]);
    assert!(w.token.try_confidential_transfer_batch(&sender.address, &to, &data.clone().to_xdr(&w.e)).is_err());
    w.e.mock_all_auths();
    w.token.confidential_transfer_batch(&sender.address, &to, &data.to_xdr(&w.e));
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn an_overspending_batch_has_no_proof() {
    let w = world();
    install(&w);
    let (sender, opening) = funded(&w, 1_000);
    let a = party(&w);
    let lines: Vec<(&Party, u128)> = (0..K).map(|_| (&a, 200)).collect();
    assert!(prove_batch(&w, &sender, &opening, &lines).is_err());
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn two_batches_proved_against_the_same_state_both_land() {
    let w = world();
    install(&w);
    let (s1, o1) = funded(&w, 10_000_000_000);
    let (s2, o2) = funded(&w, 10_000_000_000);
    let a = party(&w);
    let b = party(&w);
    let lines1: Vec<(&Party, u128)> = (0..K).map(|i| (if i == 0 { &a } else { &b }, 111 + i as u128)).collect();
    let lines2: Vec<(&Party, u128)> = (0..K).map(|i| (if i == 0 { &a } else { &b }, 222 + i as u128)).collect();
    let p1 = prove_batch(&w, &s1, &o1, &lines1).unwrap();
    let p2 = prove_batch(&w, &s2, &o2, &lines2).unwrap();
    w.token.confidential_transfer_batch(&s1.address, &recipients(&w, &lines1), &batch_data(&w, &p1).to_xdr(&w.e));
    w.token.confidential_transfer_batch(&s2.address, &recipients(&w, &lines2), &batch_data(&w, &p2).to_xdr(&w.e));
    let expected = Grumpkin::add(
        &w.e,
        &point(&w, &line(&p1, "c_transfer_x", 0), &line(&p1, "c_transfer_y", 0)),
        &point(&w, &line(&p2, "c_transfer_x", 0), &line(&p2, "c_transfer_y", 0)),
    );
    assert_eq!(w.token.confidential_balance(&a.address).receiving_commitment, expected);
    w.token.merge(&a.address);
    let r1 = recipient_open(&a, param(&p1, "r_e_x"), param(&p1, "r_e_y"), &line(&p1, "sigmas", 0), &line(&p1, "v_tilde", 0));
    let r2 = recipient_open(&a, param(&p2, "r_e_x"), param(&p2, "r_e_y"), &line(&p2, "sigmas", 0), &line(&p2, "v_tilde", 0));
    assert_eq!((r1.v, r2.v), (111, 222));
}
