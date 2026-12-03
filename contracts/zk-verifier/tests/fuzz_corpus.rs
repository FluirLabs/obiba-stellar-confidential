use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Write},
    path::PathBuf,
};

use obiba_zk_verifier::{ObibaZkVerifier, ObibaZkVerifierClient};
use soroban_sdk::{Address, Bytes, Env};
use stellar_confidential::verifier::CircuitType;

const VKS: [(&str, &[u8]); 6] = [
    (
        "register",
        include_bytes!("../../../testdata/vks/register.vk.bin"),
    ),
    (
        "withdraw",
        include_bytes!("../../../testdata/vks/withdraw.vk.bin"),
    ),
    (
        "transfer",
        include_bytes!("../../../testdata/vks/transfer.vk.bin"),
    ),
    (
        "spender_transfer",
        include_bytes!("../../../testdata/vks/spender_transfer.vk.bin"),
    ),
    (
        "set_spender",
        include_bytes!("../../../testdata/vks/set_spender.vk.bin"),
    ),
    (
        "clawback",
        include_bytes!("../../../testdata/vks/clawback.vk.bin"),
    ),
];

fn circuit_type(name: &str) -> CircuitType {
    match name {
        "register" => CircuitType::Register,
        "withdraw" => CircuitType::Withdraw,
        "transfer" => CircuitType::Transfer,
        "spender_transfer" => CircuitType::SpenderTransfer,
        "set_spender" => CircuitType::SetSpender,
        "clawback" => CircuitType::Clawback,
        other => panic!("unknown circuit {other}"),
    }
}

fn deploy(e: &Env, wasm: Option<&[u8]>) -> Address {
    let args = (
        Bytes::from_slice(e, VKS[0].1),
        Bytes::from_slice(e, VKS[1].1),
        Bytes::from_slice(e, VKS[2].1),
        Bytes::from_slice(e, VKS[3].1),
        Bytes::from_slice(e, VKS[4].1),
        Bytes::from_slice(e, VKS[5].1),
    );
    match wasm {
        Some(code) => e.register(code, args),
        None => e.register(ObibaZkVerifier, args),
    }
}

fn field(line: &str, key: &str) -> String {
    let marker = format!("\"{key}\": ");
    let rest = &line[line.find(&marker).unwrap() + marker.len()..];
    if let Some(stripped) = rest.strip_prefix('"') {
        stripped[..stripped.find('"').unwrap()].to_string()
    } else {
        rest[..rest.find([',', '}']).unwrap()].trim().to_string()
    }
}

#[test]
#[ignore]
fn replay_fuzz_corpus() {
    let dir = PathBuf::from(std::env::var("FUZZ_DIR").expect("FUZZ_DIR"));
    let wasm = std::env::var("FUZZ_WASM")
        .ok()
        .map(|p| fs::read(p).unwrap());
    let every = std::env::var("FUZZ_EVERY")
        .ok()
        .map_or(1, |v| v.parse::<usize>().unwrap());
    let mode = if wasm.is_some() { "wasm" } else { "native" };
    let mut report = fs::File::create(dir.join(format!("contract_{mode}.jsonl"))).unwrap();
    let mut totals: BTreeMap<(String, String, bool, bool), usize> = BTreeMap::new();
    let mut disagreements = 0usize;

    for (circuit, _) in VKS {
        let manifest = dir.join(circuit).join("manifest.jsonl");
        if !manifest.exists() {
            continue;
        }
        let e = Env::default();
        e.cost_estimate().budget().reset_unlimited();
        let address = deploy(&e, wasm.as_deref());
        let client = ObibaZkVerifierClient::new(&e, &address);
        for (index, line) in BufReader::new(fs::File::open(&manifest).unwrap())
            .lines()
            .enumerate()
        {
            if index % every != 0 {
                continue;
            }
            let line = line.unwrap();
            let kind = field(&line, "kind");
            let native = field(&line, "native") == "true";
            let proof = fs::read(dir.join(circuit).join(field(&line, "proof"))).unwrap();
            let public_inputs =
                fs::read(dir.join(circuit).join(field(&line, "public_inputs"))).unwrap();
            e.cost_estimate().budget().reset_unlimited();
            let contract = client.verify_proof(
                &circuit_type(circuit),
                &Bytes::from_slice(&e, &public_inputs),
                &Bytes::from_slice(&e, &proof),
            );
            if contract != native {
                disagreements += 1;
                writeln!(
                    report,
                    "{{\"circuit\": \"{circuit}\", \"id\": \"{}\", \"kind\": \"{kind}\", \"native\": {native}, \"contract\": {contract}}}",
                    field(&line, "id")
                )
                .unwrap();
            }
            *totals
                .entry((circuit.to_string(), kind, native, contract))
                .or_default() += 1;
        }
    }

    for ((circuit, kind, native, contract), count) in &totals {
        println!(
            "{mode} {circuit:<17} {kind:<26} native={native:<5} contract={contract:<5} {count}"
        );
    }
    println!("{mode} disagreements: {disagreements}");
    let invalid_accepted: usize = totals
        .iter()
        .filter(|((_, kind, _, contract), _)| !kind.starts_with("valid") && *contract)
        .map(|(_, count)| count)
        .sum();
    let valid_rejected: usize = totals
        .iter()
        .filter(|((_, kind, _, contract), _)| kind.starts_with("valid") && !*contract)
        .map(|(_, count)| count)
        .sum();
    println!("{mode} contract accepted a mutation: {invalid_accepted}; contract rejected a valid proof: {valid_rejected}");
}
