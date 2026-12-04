mod common;

use common::*;
use serde_json::Value;
use soroban_sdk::{xdr::ToXdr, Address, Bytes, BytesN, Env};
use std::fs;
use stellar_confidential::storage::{
    SetSpenderData, SetSpenderPayload, SpenderTransferData, SpenderTransferPayload, TransferData,
    TransferPayload,
};

const MAX_TX_INSTRUCTIONS: f64 = 400_000_000.0;
const MAX_TX_MEMORY: f64 = 41_943_040.0;
const MAX_TX_SIZE: f64 = 132_096.0;
const MAX_TX_WRITE_BYTES: f64 = 132_096.0;
const MAX_TX_READ_BYTES: f64 = 200_000.0;
const MAX_TX_EVENTS: f64 = 16_384.0;

#[derive(Clone, Copy, Default, Debug)]
struct Cost {
    instructions: f64,
    memory: f64,
    read_bytes: f64,
    write_bytes: f64,
    events: f64,
    read_entries: f64,
    write_entries: f64,
    tx_size: f64,
}

fn measure(e: &Env, args_xdr_len: usize) -> Cost {
    let r = e.cost_estimate().resources();
    let footprint_entries =
        (r.disk_read_entries + r.memory_read_entries + r.write_entries) as usize;
    Cost {
        instructions: r.instructions as f64,
        memory: r.mem_bytes as f64,
        read_bytes: r.disk_read_bytes as f64,
        write_bytes: r.write_bytes as f64,
        events: r.contract_events_size_bytes as f64,
        read_entries: (r.disk_read_entries + r.memory_read_entries) as f64,
        write_entries: r.write_entries as f64,
        tx_size: (args_xdr_len + footprint_entries * 120 + 1024) as f64,
    }
}

type Metric = (&'static str, fn(&Cost) -> f64, f64);

fn percentile(values: &mut [f64], p: f64) -> f64 {
    values.sort_by(|a, b| a.partial_cmp(b).unwrap());
    values[((p * values.len() as f64).ceil() as usize)
        .saturating_sub(1)
        .min(values.len() - 1)]
}

fn report(name: &str, costs: &[Cost]) {
    let rows: [Metric; 6] = [
        ("instructions", |c| c.instructions, MAX_TX_INSTRUCTIONS),
        ("memory_bytes", |c| c.memory, MAX_TX_MEMORY),
        ("tx_size_bytes_estimate", |c| c.tx_size, MAX_TX_SIZE),
        ("read_bytes", |c| c.read_bytes, MAX_TX_READ_BYTES),
        ("write_bytes", |c| c.write_bytes, MAX_TX_WRITE_BYTES),
        ("event_bytes", |c| c.events, MAX_TX_EVENTS),
    ];
    let mut lines_per_tx = f64::INFINITY;
    for (label, get, limit) in rows {
        let mut values: Vec<f64> = costs.iter().map(get).collect();
        let max = values.iter().cloned().fold(0.0, f64::max);
        let p95 = percentile(&mut values, 0.95);
        let budget = limit * 0.8;
        if max > 0.0 {
            lines_per_tx = lines_per_tx.min((budget / max).floor());
        }
        println!(
            "{name} {label:<24} max {max:>14.0} p95 {p95:>14.0} limit {limit:>12.0} max/limit {:>6.2}% max/(0.8*limit) {:>6.2}%",
            100.0 * max / limit,
            100.0 * max / budget
        );
    }
    let entries = costs
        .iter()
        .map(|c| c.read_entries + c.write_entries)
        .fold(0.0, f64::max);
    println!("{name} footprint_entries max {entries:.0}");
    println!("{name} lines_per_transaction_with_20pct_margin {lines_per_tx:.0}");
}

#[test]
#[ignore]
fn full_confidential_transfer_costs() {
    let samples: usize = std::env::var("E2E_SAMPLES").map_or(40, |v| v.parse().unwrap());
    let per_deposit = obiba_confidential_token::INITIAL_POOL_CAP as u128 / (2 * samples as u128);
    let w = world();
    let sk_b = random_field();
    let recipient = register(&w, &sk_b);
    let vk_b = keys(&sk_b, &w.addr_f, "0x1")["vk"]
        .as_str()
        .unwrap()
        .to_string();
    let mut costs = Vec::new();
    for _ in 0..samples {
        let sk = random_field();
        let sender = register(&w, &sk);
        let balance = random_below(per_deposit).max(1) as i128;
        fund(&w, &sender, balance);
        let v_transfer = random_below(balance as u128);
        let p = prove(
            "transfer",
            &[
                sk.clone(),
                format!("{balance:#x}"),
                "0x0".into(),
                format!("{v_transfer:#x}"),
                random_field(),
                vk_b.clone(),
                k_aud(&w, &recipient),
                k_aud(&w, &sender),
                w.addr_f.clone(),
                random_field(),
            ],
        );
        let payload = TransferPayload {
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
        };
        let data = TransferData {
            payload,
            proof: proof_bytes(&w.e, &p),
        }
        .to_xdr(&w.e);
        let args_len = data.len() as usize + 2 * 44;
        w.token.confidential_transfer(&sender, &recipient, &data);
        costs.push(measure(&w.e, args_len));
    }
    report("confidential_transfer", &costs);

    let sk_s = random_field();
    let spender = register(&w, &sk_s);
    let op_i = address_to_field(&w.e, &spender);
    let mut costs = Vec::new();
    for _ in 0..samples {
        let sk_o = random_field();
        let owner = register(&w, &sk_o);
        let balance = random_below(per_deposit).max(1) as i128;
        fund(&w, &owner, balance);
        let v_a = random_below(balance as u128);
        let sigma_a = random_field();
        let s = prove(
            "set_spender",
            &[
                sk_o.clone(),
                format!("{balance:#x}"),
                "0x0".into(),
                format!("{v_a:#x}"),
                random_field(),
                sk_s.clone(),
                op_i.clone(),
                k_aud(&w, &owner),
                w.addr_f.clone(),
                random_field(),
                sigma_a.clone(),
            ],
        );
        let set = SetSpenderPayload {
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
                payload: set,
                proof: proof_bytes(&w.e, &s),
            }
            .to_xdr(&w.e),
        );
        let dvk = keys(&sk_o, &w.addr_f, &op_i)["dvk"]
            .as_str()
            .unwrap()
            .to_string();
        let mut sigma_a_new = random_field();
        while sigma_a_new == sigma_a {
            sigma_a_new = random_field();
        }
        let v_transfer = random_below(v_a);
        let t = prove(
            "spender_transfer",
            &[
                sk_s.clone(),
                dvk,
                format!("{v_a:#x}"),
                format!("{v_transfer:#x}"),
                random_field(),
                sigma_a.clone(),
                sigma_a_new,
                vk_b.clone(),
                k_aud(&w, &recipient),
                k_aud(&w, &owner),
            ],
        );
        let payload = SpenderTransferPayload {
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
        };
        let data = SpenderTransferData {
            payload,
            proof: proof_bytes(&w.e, &t),
        }
        .to_xdr(&w.e);
        let args_len = data.len() as usize + 3 * 44;
        w.token
            .confidential_transfer_from(&spender, &owner, &recipient, &data);
        costs.push(measure(&w.e, args_len));
    }
    report("confidential_transfer_from", &costs);
}

#[test]
fn address_to_field_matches_openzeppelin_vectors() {
    let e = Env::default();
    let vectors: Value = serde_json::from_str(
        &fs::read_to_string(root().join("circuits/oz/lib/testdata/address_to_field.json")).unwrap(),
    )
    .unwrap();
    for vector in vectors["vectors"].as_array().unwrap() {
        let strkey = vector["inputs"]["strkey"].as_str().unwrap();
        let address = Address::from_str(&e, strkey);
        assert_eq!(
            address_to_field(&e, &address),
            vector["output"].as_str().unwrap()
        );
    }
}

#[test]
#[ignore]
fn verifier_only_cost_for_calibration() {
    let e = Env::default();
    e.cost_estimate().budget().reset_unlimited();
    let vks: Vec<Bytes> = [
        "register",
        "withdraw",
        "transfer",
        "spender_transfer",
        "set_spender",
        "clawback",
    ]
    .iter()
    .map(|c| {
        Bytes::from_slice(
            &e,
            &fs::read(root().join(format!("testdata/vks/{c}.vk.bin"))).unwrap(),
        )
    })
    .collect();
    let verifier = e.register(
        wasm("obiba_zk_verifier").as_slice(),
        (
            vks[0].clone(),
            vks[1].clone(),
            vks[2].clone(),
            vks[3].clone(),
            vks[4].clone(),
            vks[5].clone(),
        ),
    );
    let client = obiba_zk_verifier::ObibaZkVerifierClient::new(&e, &verifier);
    for (circuit, ty) in [
        (
            "register",
            stellar_confidential::verifier::CircuitType::Register,
        ),
        (
            "transfer",
            stellar_confidential::verifier::CircuitType::Transfer,
        ),
        (
            "spender_transfer",
            stellar_confidential::verifier::CircuitType::SpenderTransfer,
        ),
    ] {
        let proof = Bytes::from_slice(
            &e,
            &fs::read(root().join(format!("testdata/zk/{circuit}/proof"))).unwrap(),
        );
        let pi = Bytes::from_slice(
            &e,
            &fs::read(root().join(format!("testdata/zk/{circuit}/public_inputs"))).unwrap(),
        );
        assert!(client.verify_proof(&ty, &pi, &proof));
        println!(
            "verify_only {circuit} instructions {}",
            e.cost_estimate().resources().instructions
        );
    }
}
