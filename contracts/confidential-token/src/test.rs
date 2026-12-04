extern crate std;

use std::{collections::BTreeSet, fs, path::PathBuf, vec::Vec as StdVec};

use obiba_timelock::{TimelockController, TimelockControllerClient, TimelockControllerError};
use obiba_zk_verifier::ObibaZkVerifier;
use soroban_sdk::{
    auth::{Context, ContractContext},
    testutils::{Address as _, Ledger, MockAuth, MockAuthInvoke},
    vec, Address, Bytes, BytesN, Env, IntoVal, Symbol, Val, Vec,
};

use crate::{ObibaConfidentialTokenClient, TokenError};

fn fixture_guardians(e: &Env) -> Vec<Address> {
    vec![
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

const MIN_DELAY: u32 = 120_960;
const GRUMPKIN_G: [u8; 64] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    0, 0, 0, 0, 0, 0, 0, 2, 0xcf, 0x13, 0x5e, 0x75, 0x06, 0xa4, 0x5d, 0x63, 0x2d, 0x27, 0x0d, 0x45,
    0xf1, 0x18, 0x12, 0x94, 0x83, 0x3f, 0xc4, 0x8d, 0x82, 0x3f, 0x27, 0x2c,
];
const ALLOWED_TOKEN_FUNCTIONS: [&str; 73] = [
    "asset_group",
    "authorize_clawback",
    "cancel_clawback",
    "clawback_authorization",
    "rekey",
    "rekey_verifier",
    "set_rekey_verifier",
    "key_epoch",
    "__constructor",
    "allow_registration",
    "auditor",
    "confidential_balance",
    "confidential_transfer",
    "confidential_transfer_from",
    "deposit",
    "deposit_with_receipt",
    "get_spender_delegation",
    "is_spender",
    "merge",
    "register",
    "registrar",
    "registration_allowance",
    "revoke_registration_allowance",
    "revoke_spender",
    "set_registrar",
    "set_spender",
    "underlying_asset",
    "upgrade",
    "upgrader",
    "verifier",
    "withdraw",
    "pilot_policy",
    "retire_legacy_pilot_state",
    "set_admitted",
    "set_guardians",
    "raise_pool_cap",
    "lower_pool_cap",
    "pause",
    "unpause",
    "freeze",
    "unfreeze",
    "clawback",
    "clawback_nonce",
    "force_revoke_spender",
    "emergency_halt",
    "timelock_halt",
    "extend_halt",
    "lift_halt",
    "settle_halt",
    "halt_status",
    "set_halt_config",
    "membership_allowance",
    "create_group",
    "group_of",
    "group_record",
    "pool_accounting",
    "outflow_limits",
    "outflow_used",
    "lower_outflow_limit",
    "raise_outflow_limit",
    "reserve_exit",
    "cancel_exit",
    "expire_exit",
    "exit_reservation",
    "migrate_member",
    "set_opening_net",
    "open_groups",
    "write_down_group",
    "asset_status",
    "set_asset_status",
    "batch_verifier",
    "set_batch_verifier",
    "confidential_transfer_batch",
];
const ALLOWED_VERIFIER_FUNCTIONS: [&str; 5] = [
    "__constructor",
    "get_verification_key",
    "register_verification_key",
    "update_verification_key",
    "verify_proof",
];

const ALLOWED_AUDITOR_FUNCTIONS: [&str; 21] = [
    "ledger",
    "set_ledger",
    "claim_account_keys",
    "point_in_use",
    "compliance_registrar",
    "set_compliance_registrar",
    "add_compliance_key",
    "rotate_compliance_key",
    "revoke_compliance_key",
    "compliance_key",
    "compliance_record",
    "__constructor",
    "account_of",
    "add_account_key",
    "get_key",
    "governor",
    "key_history",
    "register_key",
    "registrar",
    "rotate_key",
    "set_registrar",
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn wasm(name: &str) -> StdVec<u8> {
    fs::read(
        root()
            .join("target/wasm32v1-none/release")
            .join(std::format!("{name}.wasm")),
    )
    .unwrap()
}

fn vk(e: &Env, circuit: &str) -> Bytes {
    Bytes::from_slice(
        e,
        &fs::read(root().join(std::format!("testdata/vks/{circuit}.vk.bin"))).unwrap(),
    )
}

fn leb128(bytes: &[u8], at: &mut usize) -> usize {
    let (mut value, mut shift) = (0usize, 0);
    loop {
        let byte = bytes[*at];
        *at += 1;
        value |= ((byte & 0x7f) as usize) << shift;
        if byte & 0x80 == 0 {
            return value;
        }
        shift += 7;
    }
}

fn exported_functions(code: &[u8]) -> BTreeSet<std::string::String> {
    use soroban_sdk::xdr::{Limited, Limits, ReadXdr, ScSpecEntry};
    let mut at = 8;
    let mut names = BTreeSet::new();
    while at < code.len() {
        let id = code[at];
        at += 1;
        let size = leb128(code, &mut at);
        let end = at + size;
        if id == 0 {
            let mut cursor = at;
            let name_len = leb128(code, &mut cursor);
            let name = &code[cursor..cursor + name_len];
            if name == b"contractspecv0" {
                let mut reader = Limited::new(&code[cursor + name_len..end], Limits::none());
                while let Ok(entry) = ScSpecEntry::read_xdr(&mut reader) {
                    if let ScSpecEntry::FunctionV0(f) = entry {
                        names.insert(f.name.to_utf8_string_lossy());
                    }
                }
            }
        }
        at = end;
    }
    names
}

struct Deployment {
    e: Env,
    token: ObibaConfidentialTokenClient<'static>,
    timelock: TimelockControllerClient<'static>,
    verifier: Address,
    proposer: Address,
    executor: Address,
    canceller: Address,
    registrar: Address,
    owner: Address,
}

fn deploy(timelock_admin: Option<Address>) -> Deployment {
    let e = Env::default();
    e.cost_estimate().budget().reset_unlimited();
    let proposer = Address::generate(&e);
    let executor = Address::generate(&e);
    let canceller = Address::generate(&e);
    let timelock = e.register(
        TimelockController,
        (
            MIN_DELAY,
            vec![&e, proposer.clone()],
            vec![&e, executor.clone()],
            vec![&e, canceller.clone()],
            timelock_admin,
        ),
    );
    let verifier = e.register(
        ObibaZkVerifier,
        (
            vk(&e, "register"),
            vk(&e, "withdraw"),
            vk(&e, "transfer"),
            vk(&e, "spender_transfer"),
            vk(&e, "set_spender"),
            vk(&e, "clawback"),
        ),
    );
    let underlying = e
        .register_stellar_asset_contract_v2(Address::generate(&e))
        .address();
    let auditor = e.register(
        obiba_auditor::contract::ConfidentialAuditorContract,
        (
            timelock.clone(),
            1u32,
            BytesN::<64>::from_array(&e, &GRUMPKIN_G),
        ),
    );
    let registrar = Address::generate(&e);
    let owner = Address::generate(&e);
    let token = e.register(
        wasm("obiba_confidential_token").as_slice(),
        (
            timelock.clone(),
            underlying,
            verifier.clone(),
            auditor.clone(),
            registrar.clone(),
        ),
    );
    e.mock_all_auths();
    obiba_auditor::contract::ConfidentialAuditorContractClient::new(&e, &auditor).set_registrar(&registrar, &timelock);
    obiba_auditor::contract::ConfidentialAuditorContractClient::new(&e, &auditor).set_ledger(&token, &timelock);
    ObibaConfidentialTokenClient::new(&e, &token).set_guardians(&fixture_guardians(&e), &timelock);
    ObibaConfidentialTokenClient::new(&e, &token).create_group(&FIXTURE_GROUP, &owner, &registrar);
    e.set_auths(&[]);
    Deployment {
        token: ObibaConfidentialTokenClient::new(&e, &token),
        timelock: TimelockControllerClient::new(&e, &timelock),
        e,
        verifier,
        proposer,
        executor,
        canceller,
        registrar,
        owner,
    }
}

pub(crate) fn holds_per_auditor_counter(e: &Env, token: &Address) -> bool {
    use soroban_sdk::xdr::{Limits, ScAddress, WriteXdr};
    let contract = ScAddress::try_from(token).unwrap().to_xdr(Limits::none()).unwrap();
    e.to_ledger_snapshot().ledger_entries.iter().any(|(key, (entry, _))| {
        let key = key.to_xdr(Limits::none()).unwrap();
        let entry = entry.to_xdr(Limits::none()).unwrap();
        key.windows(contract.len()).any(|w| w == contract.as_slice())
            && [b"BusinessDeposits".as_slice(), b"business_caps".as_slice()]
                .iter()
                .any(|needle| entry.windows(needle.len()).any(|w| w == *needle))
    })
}

static DUMMY_KEYS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(3_000_000);
static AUDITOR_IDS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1_000);

pub(crate) fn multiple_of_g(e: &Env, n: u32) -> BytesN<64> {
    use stellar_contract_utils::crypto::grumpkin::Grumpkin;
    let mut result: Option<BytesN<64>> = None;
    let mut base = BytesN::<64>::from_array(e, &GRUMPKIN_G);
    let mut k = n;
    while k > 0 {
        if k & 1 == 1 {
            result = Some(match result {
                Some(acc) => Grumpkin::add(e, &acc, &base),
                None => base.clone(),
            });
        }
        base = Grumpkin::add(e, &base, &base);
        k >>= 1;
    }
    result.unwrap()
}

pub(crate) fn next_auditor_id() -> u32 {
    AUDITOR_IDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

pub(crate) fn bind_auditor(e: &Env, token: &ObibaConfidentialTokenClient, account: &Address) -> u32 {
    let id = next_auditor_id();
    let registry = obiba_auditor::contract::ConfidentialAuditorContractClient::new(e, &token.auditor());
    registry.add_account_key(&id, &multiple_of_g(e, id), account, &registry.registrar().unwrap());
    id
}

const FIXTURE_GROUP: u32 = 1;
static GRANTS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

fn next_grant(e: &Env) -> BytesN<32> {
    let n = GRANTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut bytes = [7u8; 32];
    bytes[..4].copy_from_slice(&n.to_be_bytes());
    BytesN::from_array(e, &bytes)
}

fn try_allow(
    d: &Deployment,
    account: &Address,
    auditor_id: u32,
    registrar: &Address,
) -> Result<Result<(), soroban_sdk::ConversionError>, Result<soroban_sdk::Error, soroban_sdk::InvokeError>> {
    d.token.try_allow_registration(
        account,
        &auditor_id,
        &FIXTURE_GROUP,
        &(d.e.ledger().sequence() + 1_000),
        &next_grant(&d.e),
        registrar,
        &d.owner,
    )
}

fn allow(d: &Deployment, account: &Address) -> u32 {
    let id = bind_auditor(&d.e, &d.token, account);
    try_allow(d, account, id, &d.registrar).unwrap().unwrap();
    id
}

fn enroll(e: &Env, token: &Address, account: &Address, group_id: u32) {
    e.as_contract(token, || {
        if crate::groups::record(e, group_id).is_none() {
            crate::groups::create_group(e, group_id, &Address::generate(e));
        }
        crate::groups::assign(e, account, group_id);
    });
}

fn upgrade_args(d: &Deployment, hash: &BytesN<32>) -> Vec<Val> {
    vec![&d.e, hash.into_val(&d.e), d.timelock.address.into_val(&d.e)]
}

fn schedule(d: &Deployment, hash: &BytesN<32>, salt: &BytesN<32>) {
    let args = upgrade_args(d, hash);
    let predecessor = BytesN::from_array(&d.e, &[0u8; 32]);
    let function = Symbol::new(&d.e, "upgrade");
    d.timelock
        .mock_auths(&[MockAuth {
            address: &d.proposer,
            invoke: &MockAuthInvoke {
                contract: &d.timelock.address,
                fn_name: "schedule",
                args: (
                    &d.token.address,
                    &function,
                    &args,
                    &predecessor,
                    salt,
                    &MIN_DELAY,
                    &d.proposer,
                )
                    .into_val(&d.e),
                sub_invokes: &[],
            },
        }])
        .schedule(
            &d.token.address,
            &function,
            &args,
            &predecessor,
            salt,
            &MIN_DELAY,
            &d.proposer,
        );
}

fn execute(d: &Deployment, hash: &BytesN<32>, salt: &BytesN<32>) -> bool {
    let args = upgrade_args(d, hash);
    let predecessor = BytesN::from_array(&d.e, &[0u8; 32]);
    let function = Symbol::new(&d.e, "upgrade");
    let executor = Some(d.executor.clone());
    d.timelock
        .mock_auths(&[MockAuth {
            address: &d.executor,
            invoke: &MockAuthInvoke {
                contract: &d.timelock.address,
                fn_name: "execute",
                args: (
                    &d.token.address,
                    &function,
                    &args,
                    &predecessor,
                    salt,
                    &executor,
                )
                    .into_val(&d.e),
                sub_invokes: &[],
            },
        }])
        .try_execute(
            &d.token.address,
            &function,
            &args,
            &predecessor,
            salt,
            &executor,
        )
        .is_ok()
}

#[test]
fn token_verifier_is_the_obiba_zk_verifier() {
    let d = deploy(None);
    assert_eq!(d.token.verifier(), d.verifier);
    assert_eq!(d.token.upgrader(), d.timelock.address);
}

#[test]
fn token_exports_no_setter_for_verifier_auditor_or_asset() {
    let exported = exported_functions(&wasm("obiba_confidential_token"));
    let allowed: BTreeSet<_> = ALLOWED_TOKEN_FUNCTIONS
        .iter()
        .map(|s| std::string::String::from(*s))
        .collect();
    assert_eq!(exported, allowed);
}

#[test]
fn verifier_exports_no_upgrade_or_admin_path() {
    let exported = exported_functions(&wasm("obiba_zk_verifier"));
    let allowed: BTreeSet<_> = ALLOWED_VERIFIER_FUNCTIONS
        .iter()
        .map(|s| std::string::String::from(*s))
        .collect();
    assert_eq!(exported, allowed);
}

#[test]
fn auditor_exports_no_role_or_admin_path() {
    let exported = exported_functions(&wasm("obiba_auditor"));
    let allowed: BTreeSet<_> = ALLOWED_AUDITOR_FUNCTIONS
        .iter()
        .map(|s| std::string::String::from(*s))
        .collect();
    assert_eq!(exported, allowed);
}

#[test]
fn upgrade_rejects_any_operator_but_the_timelock() {
    let d = deploy(None);
    d.e.mock_all_auths();
    let hash =
        d.e.deployer()
            .upload_contract_wasm(wasm("obiba_confidential_token").as_slice());
    let attacker = Address::generate(&d.e);
    let result = d.token.try_upgrade(&hash, &attacker);
    assert_eq!(
        result.err().unwrap().unwrap(),
        TokenError::NotUpgrader.into()
    );
}

#[test]
fn upgrade_naming_the_timelock_needs_the_timelock_itself() {
    let d = deploy(None);
    let hash =
        d.e.deployer()
            .upload_contract_wasm(wasm("obiba_confidential_token").as_slice());
    assert!(d.token.try_upgrade(&hash, &d.timelock.address).is_err());
}

#[test]
fn upgrade_through_the_timelock_waits_for_the_delay() {
    let d = deploy(None);
    let hash =
        d.e.deployer()
            .upload_contract_wasm(wasm("obiba_confidential_token").as_slice());
    let salt = BytesN::from_array(&d.e, &[7u8; 32]);
    schedule(&d, &hash, &salt);
    assert!(!execute(&d, &hash, &salt));
    d.e.ledger()
        .with_mut(|l| l.sequence_number += MIN_DELAY - 1);
    assert!(!execute(&d, &hash, &salt));
    d.e.ledger().with_mut(|l| l.sequence_number += 1);
    assert!(execute(&d, &hash, &salt));
    assert_eq!(d.token.verifier(), d.verifier);
}

#[test]
fn schedule_rejects_a_delay_below_the_minimum() {
    let d = deploy(None);
    let hash =
        d.e.deployer()
            .upload_contract_wasm(wasm("obiba_confidential_token").as_slice());
    d.e.mock_all_auths();
    let args = upgrade_args(&d, &hash);
    let zero = BytesN::from_array(&d.e, &[0u8; 32]);
    let result = d.timelock.try_schedule(
        &d.token.address,
        &Symbol::new(&d.e, "upgrade"),
        &args,
        &zero,
        &zero,
        &(MIN_DELAY - 1),
        &d.proposer,
    );
    assert!(result.is_err());
}

#[test]
fn self_administered_timelock_rejects_direct_delay_changes() {
    let d = deploy(None);
    let outsider = Address::generate(&d.e);
    assert!(d.timelock.try_update_delay(&0, &outsider).is_err());
    assert!(d
        .timelock
        .try_update_delay(&0, &d.timelock.address)
        .is_err());
    assert_eq!(d.timelock.get_min_delay(), MIN_DELAY);
}

#[test]
fn timelock_account_auth_needs_a_ready_scheduled_operation() {
    let d = deploy(None);
    let zero = BytesN::from_array(&d.e, &[0u8; 32]);
    let function = Symbol::new(&d.e, "update_delay");
    let args: Vec<Val> = vec![&d.e, 0u32.into_val(&d.e), d.timelock.address.into_val(&d.e)];
    let context = vec![
        &d.e,
        Context::Contract(ContractContext {
            contract: d.timelock.address.clone(),
            fn_name: function.clone(),
            args: args.clone(),
        }),
    ];
    let meta = vec![
        &d.e,
        obiba_timelock::OperationMeta {
            predecessor: zero.clone(),
            salt: zero.clone(),
            executor: Some(d.executor.clone()),
        },
    ];
    d.e.mock_all_auths_allowing_non_root_auth();
    let unscheduled = d.e.try_invoke_contract_check_auth::<soroban_sdk::Error>(
        &d.timelock.address,
        &zero,
        meta.clone().into_val(&d.e),
        &context,
    );
    assert!(unscheduled.is_err());

    let token_context = vec![
        &d.e,
        Context::Contract(ContractContext {
            contract: d.token.address.clone(),
            fn_name: Symbol::new(&d.e, "upgrade"),
            args: upgrade_args(&d, &zero),
        }),
    ];
    let foreign = d.e.try_invoke_contract_check_auth::<soroban_sdk::Error>(
        &d.timelock.address,
        &zero,
        meta.clone().into_val(&d.e),
        &token_context,
    );
    assert!(foreign.is_err());

    d.timelock.schedule(
        &d.timelock.address,
        &function,
        &args,
        &zero,
        &zero,
        &MIN_DELAY,
        &d.proposer,
    );
    let early = d.e.try_invoke_contract_check_auth::<soroban_sdk::Error>(
        &d.timelock.address,
        &zero,
        meta.clone().into_val(&d.e),
        &context,
    );
    assert!(early.is_err());
    d.e.ledger().with_mut(|l| l.sequence_number += MIN_DELAY);
    let ready = d.e.try_invoke_contract_check_auth::<soroban_sdk::Error>(
        &d.timelock.address,
        &zero,
        meta.into_val(&d.e),
        &context,
    );
    assert!(ready.is_ok());
}

#[test]
fn an_external_timelock_admin_cannot_shorten_the_delay_below_the_floor() {
    let e_admin_holder = Env::default();
    let admin = Address::generate(&e_admin_holder);
    let d = deploy(Some(admin.clone()));
    d.e.mock_all_auths();
    let stored_admin = d.timelock.get_admin().unwrap();
    assert_eq!(
        d.timelock.try_update_delay(&0, &stored_admin).err().unwrap().unwrap(),
        soroban_sdk::Error::from_contract_error(2)
    );
    d.timelock.update_delay(&(MIN_DELAY + 1), &stored_admin);
    assert_eq!(d.timelock.get_min_delay(), MIN_DELAY + 1);
    d.timelock.update_delay(&MIN_DELAY, &stored_admin);
    assert_eq!(d.timelock.get_min_delay(), MIN_DELAY);
}

fn operation_id(d: &Deployment, hash: &BytesN<32>, salt: &BytesN<32>) -> BytesN<32> {
    d.timelock.hash_operation(
        &d.token.address,
        &Symbol::new(&d.e, "upgrade"),
        &upgrade_args(d, hash),
        &BytesN::from_array(&d.e, &[0u8; 32]),
        salt,
    )
}

fn cancel_as(d: &Deployment, who: &Address, id: &BytesN<32>) -> bool {
    d.timelock
        .mock_auths(&[MockAuth {
            address: who,
            invoke: &MockAuthInvoke {
                contract: &d.timelock.address,
                fn_name: "cancel",
                args: (id, who).into_val(&d.e),
                sub_invokes: &[],
            },
        }])
        .try_cancel(id, who)
        .is_ok()
}

fn malicious_hash(d: &Deployment) -> BytesN<32> {
    d.e.deployer()
        .upload_contract_wasm(wasm("obiba_timelock").as_slice())
}

#[test]
fn proposer_cannot_cancel_a_queued_upgrade() {
    let d = deploy(None);
    let hash = malicious_hash(&d);
    let salt = BytesN::from_array(&d.e, &[8u8; 32]);
    schedule(&d, &hash, &salt);
    assert!(!cancel_as(&d, &d.proposer, &operation_id(&d, &hash, &salt)));
    assert_eq!(
        d.timelock
            .has_role(&d.proposer, &Symbol::new(&d.e, "canceller")),
        None
    );
}

#[test]
fn canceller_cannot_schedule() {
    let d = deploy(None);
    let hash = malicious_hash(&d);
    let args = upgrade_args(&d, &hash);
    let zero = BytesN::from_array(&d.e, &[0u8; 32]);
    let function = Symbol::new(&d.e, "upgrade");
    let result = d
        .timelock
        .mock_auths(&[MockAuth {
            address: &d.canceller,
            invoke: &MockAuthInvoke {
                contract: &d.timelock.address,
                fn_name: "schedule",
                args: (
                    &d.token.address,
                    &function,
                    &args,
                    &zero,
                    &zero,
                    &MIN_DELAY,
                    &d.canceller,
                )
                    .into_val(&d.e),
                sub_invokes: &[],
            },
        }])
        .try_schedule(
            &d.token.address,
            &function,
            &args,
            &zero,
            &zero,
            &MIN_DELAY,
            &d.canceller,
        );
    assert!(result.is_err());
    assert_eq!(
        d.timelock
            .has_role(&d.canceller, &Symbol::new(&d.e, "proposer")),
        None
    );
}

#[test]
fn canceller_alone_stops_a_malicious_queued_upgrade() {
    let d = deploy(None);
    let hash = malicious_hash(&d);
    let salt = BytesN::from_array(&d.e, &[9u8; 32]);
    schedule(&d, &hash, &salt);
    let id = operation_id(&d, &hash, &salt);
    assert!(cancel_as(&d, &d.canceller, &id));
    d.e.ledger().with_mut(|l| l.sequence_number += MIN_DELAY);
    assert!(!execute(&d, &hash, &salt));
    assert_eq!(d.token.verifier(), d.verifier);
    assert_eq!(d.token.upgrader(), d.timelock.address);
}

#[test]
fn timelock_rejects_an_account_that_is_both_proposer_and_canceller() {
    let e = Env::default();
    let both = Address::generate(&e);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        e.register(
            TimelockController,
            (
                MIN_DELAY,
                vec![&e, both.clone()],
                vec![&e, Address::generate(&e)],
                vec![&e, both.clone()],
                None::<Address>,
            ),
        )
    }));
    let payload = result.err().unwrap();
    let message = payload
        .downcast_ref::<std::string::String>()
        .cloned()
        .or_else(|| {
            payload
                .downcast_ref::<&str>()
                .map(|m| std::string::String::from(*m))
        })
        .unwrap_or_default();
    assert!(
        message.contains(&std::format!(
            "Error(Contract, #{})",
            TimelockControllerError::RoleOverlap as u32
        )),
        "{message}"
    );
}

fn dummy_register_data(e: &Env) -> Bytes {
    use soroban_sdk::xdr::ToXdr;
    stellar_confidential::RegisterData {
        payload: stellar_confidential::RegisterPayload {
            y: multiple_of_g(e, DUMMY_KEYS.fetch_add(2, std::sync::atomic::Ordering::Relaxed)),
            pvk: multiple_of_g(e, DUMMY_KEYS.fetch_add(2, std::sync::atomic::Ordering::Relaxed) + 1),
        },
        proof: Bytes::new(e),
    }
    .to_xdr(e)
}

#[test]
fn registration_without_an_allowance_fails_before_the_proof_is_checked() {
    let d = deploy(None);
    d.e.mock_all_auths();
    let account = Address::generate(&d.e);
    let result = d
        .token
        .try_register(&account, &1, &dummy_register_data(&d.e));
    assert_eq!(
        result.err().unwrap().unwrap(),
        TokenError::RegistrationNotAllowed.into()
    );
}

#[test]
fn registration_under_another_auditor_id_fails() {
    let d = deploy(None);
    d.e.mock_all_auths();
    let account = Address::generate(&d.e);
    let id = allow(&d, &account);
    let result = d
        .token
        .try_register(&account, &(id + 1), &dummy_register_data(&d.e));
    assert_eq!(
        result.err().unwrap().unwrap(),
        TokenError::WrongAuditorId.into()
    );
    assert_eq!(d.token.registration_allowance(&account), Some(id));
}

#[test]
fn allowed_registration_passes_the_hook_and_reaches_the_proof_check() {
    let d = deploy(None);
    d.e.mock_all_auths();
    let account = Address::generate(&d.e);
    let id = allow(&d, &account);
    let result = d
        .token
        .try_register(&account, &id, &dummy_register_data(&d.e));
    assert!(result.is_err());
    assert_ne!(
        result.err().unwrap().unwrap(),
        TokenError::RegistrationNotAllowed.into()
    );
    assert_eq!(d.token.registration_allowance(&account), Some(id));
}

#[test]
fn only_the_registrar_can_allow_or_revoke_registrations() {
    let d = deploy(None);
    d.e.mock_all_auths();
    let account = Address::generate(&d.e);
    let outsider = Address::generate(&d.e);
    assert_eq!(
        try_allow(&d, &account, 1, &outsider)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::NotRegistrar.into()
    );
    allow(&d, &account);
    assert_eq!(
        d.token
            .try_revoke_registration_allowance(&account, &outsider)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::NotRegistrar.into()
    );
    d.token
        .revoke_registration_allowance(&account, &d.registrar);
    assert_eq!(d.token.registration_allowance(&account), None);
}

#[test]
fn registrar_allowance_needs_the_registrars_signature() {
    let d = deploy(None);
    let account = Address::generate(&d.e);
    assert!(try_allow(&d, &account, 1, &d.registrar)
        .is_err());
}

#[test]
fn allowance_for_an_unknown_auditor_id_fails() {
    let d = deploy(None);
    d.e.mock_all_auths();
    let account = Address::generate(&d.e);
    assert_eq!(
        try_allow(&d, &account, 9, &d.registrar)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::AuditorIdNotBound.into()
    );
}

#[test]
fn an_auditor_id_serves_exactly_one_account_and_shared_ids_cannot_be_granted() {
    let d = deploy(None);
    d.e.mock_all_auths();
    let first = Address::generate(&d.e);
    let second = Address::generate(&d.e);
    let id = allow(&d, &first);
    assert_eq!(
        try_allow(&d, &second, id, &d.registrar).err().unwrap().unwrap(),
        TokenError::AuditorIdNotBound.into()
    );
    assert_eq!(
        try_allow(&d, &second, 1, &d.registrar).err().unwrap().unwrap(),
        TokenError::AuditorIdNotBound.into()
    );
    assert_eq!(d.token.registration_allowance(&second), None);
    let registry = obiba_auditor::contract::ConfidentialAuditorContractClient::new(&d.e, &d.token.auditor());
    assert!(registry
        .try_add_account_key(&id, &multiple_of_g(&d.e, 7), &second, &d.registrar)
        .is_err());
    assert_eq!(registry.account_of(&id), Some(first.clone()));
    try_allow(&d, &first, id, &d.registrar).unwrap().unwrap();
    let own = allow(&d, &second);
    assert_ne!(own, id);
    assert_ne!(registry.get_key(&own), registry.get_key(&id));
}

#[test]
fn only_the_timelock_can_replace_the_registrar() {
    let d = deploy(None);
    d.e.mock_all_auths();
    let new_registrar = Address::generate(&d.e);
    assert_eq!(
        d.token
            .try_set_registrar(&new_registrar, &d.registrar)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::NotUpgrader.into()
    );
    d.token.set_registrar(&new_registrar, &d.timelock.address);
    assert_eq!(d.token.registrar(), new_registrar);
}

#[test]
fn an_upgraded_token_without_a_registrar_fails_closed_until_the_timelock_sets_one() {
    let d = deploy(None);
    d.e.mock_all_auths();
    let account = Address::generate(&d.e);
    let stored: Option<Address> = d.e.as_contract(&d.token.address, || {
        let key: Vec<Val> = vec![&d.e, Symbol::new(&d.e, "Registrar").into_val(&d.e)];
        let key: Val = key.into_val(&d.e);
        let value: Option<Address> = d.e.storage().instance().get(&key);
        d.e.storage().instance().remove(&key);
        value
    });
    assert_eq!(stored, Some(d.registrar.clone()));
    assert!(try_allow(&d, &account, 1, &d.registrar)
        .is_err());
    assert!(d
        .token
        .try_register(&account, &1, &dummy_register_data(&d.e))
        .is_err());
    d.token.set_registrar(&d.registrar, &d.timelock.address);
    let id = allow(&d, &account);
    assert_eq!(d.token.registration_allowance(&account), Some(id));
}

#[path = "pilot_test.rs"]
mod pilot_tests;

#[path = "golden_test.rs"]
mod golden_tests;

#[path = "test_support.rs"]
mod support;

#[path = "halt_test.rs"]
mod halt_tests;

#[path = "cap_test.rs"]
mod cap_tests;

#[path = "survivor_test.rs"]
mod survivor_tests;

#[path = "events_test.rs"]
mod events_tests;

#[path = "groups_test.rs"]
mod groups_tests;

#[path = "timelock_guard_test.rs"]
mod timelock_guard_tests;

#[path = "asset_test.rs"]
mod asset_tests;

#[path = "rekey_test.rs"]
mod rekey_tests;

#[path = "seizure_test.rs"]
mod seizure_tests;
