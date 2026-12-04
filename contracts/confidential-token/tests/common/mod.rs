#![allow(dead_code)]

use std::{cell::RefCell, collections::BTreeMap, fs, io::Read, path::PathBuf, process::Command};

use obiba_auditor::contract::ConfidentialAuditorContractClient;
use obiba_confidential_token::ObibaConfidentialTokenClient;
use serde_json::Value;
use soroban_poseidon::poseidon2_hash;
use soroban_sdk::{
    crypto::bn254::Bn254Fr, testutils::Address as _, token::StellarAssetClient, xdr::ToXdr,
    Address, Bytes, BytesN, Env, Vec as SorobanVec, U256,
};
use stellar_confidential::storage::{RegisterData, RegisterPayload};

pub const AUDITOR_ID: u32 = 1;
pub const GROUP: u32 = 1;

pub fn fixture_guardians(e: &Env) -> SorobanVec<Address> {
    soroban_sdk::vec![
        e,
        Address::from_str(
            e,
            "GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR",
        ),
        Address::from_str(
            e,
            "GCATS5YOVB6ROX2WUNKGNQ2MP3GMXDMKSG2O4N5CLX3A6W4PZGZZI55U",
        ),
        Address::from_str(
            e,
            "GDWUSKGGFDI4FRXK5EBTRECZSVQSSWJHHJOGH6JWG3AUMFFMQ435DIAG",
        ),
    ]
}

pub fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

pub fn wasm(name: &str) -> Vec<u8> {
    fs::read(
        root()
            .join("target/wasm32v1-none/release")
            .join(format!("{name}.wasm")),
    )
    .unwrap()
}

pub fn random_field() -> String {
    let mut bytes = [0u8; 31];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut bytes)
        .unwrap();
    format!("0x{}", hex(&bytes))
}

pub fn random_below(bound: u128) -> u128 {
    let mut bytes = [0u8; 16];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut bytes)
        .unwrap();
    u128::from_le_bytes(bytes) % (bound + 1)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim_start_matches("0x");
    let s = if s.len() % 2 == 1 {
        format!("0{s}")
    } else {
        s.to_string()
    };
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

pub fn word(s: &str) -> [u8; 32] {
    let bytes = unhex(s);
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(&bytes);
    out
}

pub fn python(args: &[String]) -> Value {
    let output = Command::new("python3")
        .arg("-I")
        .arg(root().join("tools/prove_op.py"))
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

pub fn prove(circuit: &str, inputs: &[String]) -> Value {
    let mut args = vec![circuit.to_string()];
    args.extend_from_slice(inputs);
    python(&args)
}

pub fn keys(sk: &str, addr_f: &str, op_i: &str) -> Value {
    python(&["keys".into(), sk.into(), addr_f.into(), op_i.into()])
}

pub fn param<'a>(v: &'a Value, name: &str) -> &'a str {
    v["params"][name]
        .as_str()
        .unwrap_or_else(|| panic!("missing {name}"))
}

pub fn fe(e: &Env, v: &Value, name: &str) -> BytesN<32> {
    BytesN::from_array(e, &word(param(v, name)))
}

pub fn pt(e: &Env, v: &Value, x: &str, y: &str) -> BytesN<64> {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&word(param(v, x)));
    out[32..].copy_from_slice(&word(param(v, y)));
    BytesN::from_array(e, &out)
}

pub fn key_point(e: &Env, k: &Value, x: &str, y: &str) -> BytesN<64> {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&word(k[x].as_str().unwrap()));
    out[32..].copy_from_slice(&word(k[y].as_str().unwrap()));
    BytesN::from_array(e, &out)
}

pub fn proof_bytes(e: &Env, v: &Value) -> Bytes {
    Bytes::from_slice(e, &unhex(v["proof"].as_str().unwrap()))
}

pub fn address_to_field(e: &Env, address: &Address) -> String {
    let strkey = address.to_string();
    let mut buf = [0u8; 56];
    strkey.copy_into_slice(&mut buf);
    let limb = |le: &[u8]| {
        let mut be = [0u8; 32];
        for (i, b) in le.iter().enumerate() {
            be[31 - i] = *b;
        }
        U256::from_be_bytes(e, &Bytes::from_array(e, &be))
    };
    let inputs = soroban_sdk::vec![e, U256::from_u32(e, 1), limb(&buf[..28]), limb(&buf[28..])];
    let hash: U256 = poseidon2_hash::<4, Bn254Fr>(e, &inputs);
    let mut out = [0u8; 32];
    hash.to_be_bytes().copy_into_slice(&mut out);
    format!("0x{}", hex(&out))
}

pub struct World {
    pub e: Env,
    pub token: ObibaConfidentialTokenClient<'static>,
    pub sac: StellarAssetClient<'static>,
    pub addr_f: String,
    pub k_system: String,
    pub admin: Address,
    pub owner: Address,
    pub auditor: Address,
    pub auditor_keys: RefCell<BTreeMap<std::string::String, (u32, String)>>,
    pub compliance: Address,
}

pub fn world() -> World {
    let e = Env::default();
    e.mock_all_auths();
    e.cost_estimate().budget().reset_unlimited();
    let admin = Address::generate(&e);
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
    let k_aud = random_field();
    let auditor_point = key_point(&e, &keys(&k_aud, "0x1", "0x1"), "y_x", "y_y");
    let auditor = e.register(
        wasm("obiba_auditor").as_slice(),
        (admin.clone(), AUDITOR_ID, auditor_point),
    );
    let underlying = e
        .register_stellar_asset_contract_v2(admin.clone())
        .address();
    let token = e.register(
        wasm("obiba_confidential_token").as_slice(),
        (
            admin.clone(),
            underlying.clone(),
            verifier.clone(),
            auditor.clone(),
            admin.clone(),
        ),
    );
    ConfidentialAuditorContractClient::new(&e, &auditor).set_registrar(&admin, &admin);
    ConfidentialAuditorContractClient::new(&e, &auditor).set_ledger(&token, &admin);
    let compliance = Address::generate(&e);
    ConfidentialAuditorContractClient::new(&e, &auditor).set_compliance_registrar(&compliance, &admin);
    ObibaConfidentialTokenClient::new(&e, &token).set_guardians(&fixture_guardians(&e), &admin);
    let owner = Address::generate(&e);
    ObibaConfidentialTokenClient::new(&e, &token).create_group(&GROUP, &owner, &admin);
    let addr_f = address_to_field(&e, &token);
    World {
        token: ObibaConfidentialTokenClient::new(&e, &token),
        sac: StellarAssetClient::new(&e, &underlying),
        e,
        addr_f,
        k_system: k_aud,
        admin,
        owner,
        auditor,
        auditor_keys: RefCell::new(BTreeMap::new()),
        compliance,
    }
}

pub fn bind_auditor(w: &World, account: &Address) -> u32 {
    let k = random_field();
    let point = key_point(&w.e, &keys(&k, "0x1", "0x1"), "y_x", "y_y");
    let registry = ConfidentialAuditorContractClient::new(&w.e, &w.auditor);
    let id = loop {
        let candidate = 2 + random_below(u32::MAX as u128 - 2) as u32;
        if registry.try_get_key(&candidate).is_err() {
            break candidate;
        }
    };
    registry.add_account_key(&id, &point, account, &w.admin);
    w.auditor_keys
        .borrow_mut()
        .insert(account.to_string().to_string(), (id, k));
    id
}

pub fn auditor_id_of(w: &World, account: &Address) -> u32 {
    w.auditor_keys.borrow()[&account.to_string().to_string()].0
}

pub fn k_aud(w: &World, account: &Address) -> String {
    w.auditor_keys.borrow()[&account.to_string().to_string()].1.clone()
}

pub fn register(w: &World, sk: &str) -> Address {
    let account = Address::generate(&w.e);
    let auditor_id = bind_auditor(w, &account);
    register_as(w, sk, &account, auditor_id);
    account
}

pub fn register_as(w: &World, sk: &str, account: &Address, auditor_id: u32) {
    let account = account.clone();
    let acct_f = address_to_field(&w.e, &account);
    let p = prove("register", &[sk.into(), w.addr_f.clone(), acct_f]);
    let data = RegisterData {
        payload: RegisterPayload {
            y: pt(&w.e, &p, "y_x", "y_y"),
            pvk: pt(&w.e, &p, "pvk_x", "pvk_y"),
        },
        proof: proof_bytes(&w.e, &p),
    };
    allow(w, &account, auditor_id);
    w.token.register(&account, &auditor_id, &data.to_xdr(&w.e));
}

pub fn grant(e: &Env) -> BytesN<32> {
    BytesN::from_array(e, &word(&random_field()))
}

pub fn allow(w: &World, account: &Address, auditor_id: u32) {
    w.token.allow_registration(
        account,
        &auditor_id,
        &GROUP,
        &(w.e.ledger().sequence() + 1_000),
        &grant(&w.e),
        &w.admin,
        &w.owner,
    );
}

pub fn fund(w: &World, account: &Address, amount: i128) {
    w.sac.mint(account, &amount);
    w.token.deposit(account, account, &amount);
    w.token.merge(account);
}
