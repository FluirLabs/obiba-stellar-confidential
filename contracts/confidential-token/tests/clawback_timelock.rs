mod common;

use std::collections::BTreeMap;

use common::*;
use obiba_auditor::contract::ConfidentialAuditorContractClient;
use obiba_confidential_token::{ObibaConfidentialTokenClient, TokenError};
use obiba_timelock::{TimelockController, TimelockControllerClient};
use soroban_sdk::{
    testutils::{Address as _, Ledger, MockAuth, MockAuthInvoke},
    token::{StellarAssetClient, TokenClient},
    vec,
    xdr::{LedgerKey, Limits, ReadXdr, ScAddress, ScVal, ToXdr, WriteXdr},
    Address, Bytes, BytesN, Env, IntoVal, Symbol, Val, Vec as SorobanVec,
};
use stellar_confidential::{compliance::ClawbackData, RegisterData, RegisterPayload};

const MIN_DELAY: u32 = 120_960;
const EVENT_LIMIT: u32 = 16_384;

struct Stack {
    e: Env,
    token: ObibaConfidentialTokenClient<'static>,
    timelock: TimelockControllerClient<'static>,
    proposer: Address,
    executor: Address,
    salt: u8,
}

fn ledger(e: &Env, contracts: &[&Address]) -> BTreeMap<std::vec::Vec<u8>, std::vec::Vec<u8>> {
    let ours: std::vec::Vec<ScAddress> = contracts.iter().map(|c| ScAddress::try_from(*c).unwrap()).collect();
    e.to_ledger_snapshot()
        .ledger_entries
        .iter()
        .filter(|(k, _)| match k.as_ref() {
            LedgerKey::ContractData(d) => ours.contains(&d.contract) && !matches!(d.key, ScVal::LedgerKeyNonce(_)),
            _ => false,
        })
        .map(|(k, (v, _))| (k.to_xdr(Limits::none()).unwrap(), v.data.to_xdr(Limits::none()).unwrap()))
        .collect()
}

fn same(before: &BTreeMap<std::vec::Vec<u8>, std::vec::Vec<u8>>, after: &BTreeMap<std::vec::Vec<u8>, std::vec::Vec<u8>>, label: &str) {
    let changed: std::vec::Vec<String> = before
        .keys()
        .chain(after.keys())
        .filter(|k| before.get(*k) != after.get(*k))
        .map(|k| format!("{:?}", LedgerKey::from_xdr(k, Limits::none()).unwrap()).chars().take(300).collect())
        .collect();
    assert!(changed.is_empty(), "{label}: {changed:?}");
}

fn op(s: &mut Stack, function: &str) -> (Symbol, BytesN<32>, BytesN<32>) {
    s.salt += 1;
    (Symbol::new(&s.e, function), BytesN::from_array(&s.e, &[0u8; 32]), BytesN::from_array(&s.e, &[s.salt; 32]))
}

fn schedule(s: &Stack, target: &Address, function: &Symbol, args: &SorobanVec<Val>, predecessor: &BytesN<32>, salt: &BytesN<32>, proposer: &Address) -> Result<(), ()> {
    let r = s
        .timelock
        .mock_auths(&[MockAuth {
            address: proposer,
            invoke: &MockAuthInvoke {
                contract: &s.timelock.address,
                fn_name: "schedule",
                args: (target, function, args, predecessor, salt, &MIN_DELAY, proposer).into_val(&s.e),
                sub_invokes: &[],
            },
        }])
        .try_schedule(target, function, args, predecessor, salt, &MIN_DELAY, proposer);
    s.e.mock_all_auths();
    match r {
        Ok(Ok(_)) => Ok(()),
        _ => Err(()),
    }
}

fn execute(s: &Stack, target: &Address, function: &Symbol, args: &SorobanVec<Val>, predecessor: &BytesN<32>, salt: &BytesN<32>, executor: &Address) -> Result<(), ()> {
    let who = Some(executor.clone());
    let r = s
        .timelock
        .mock_auths(&[MockAuth {
            address: executor,
            invoke: &MockAuthInvoke {
                contract: &s.timelock.address,
                fn_name: "execute",
                args: (target, function, args, predecessor, salt, &who).into_val(&s.e),
                sub_invokes: &[],
            },
        }])
        .try_execute(target, function, args, predecessor, salt, &who);
    s.e.mock_all_auths();
    match r {
        Ok(Ok(_)) => Ok(()),
        _ => Err(()),
    }
}

fn through(s: &mut Stack, target: &Address, function: &str, args: SorobanVec<Val>) {
    let (function, predecessor, salt) = op(s, function);
    let (proposer, executor) = (s.proposer.clone(), s.executor.clone());
    schedule(s, target, &function, &args, &predecessor, &salt, &proposer).unwrap();
    s.e.ledger().with_mut(|l| l.sequence_number += MIN_DELAY);
    execute(s, target, &function, &args, &predecessor, &salt, &executor).unwrap();
}

#[test]
#[ignore = "needs BB, SRS and NARGO"]
fn clawback_is_scheduled_within_network_limits_and_executes_only_after_the_full_delay() {
    let e = Env::default();
    e.cost_estimate().budget().reset_unlimited();
    e.ledger().with_mut(|l| {
        l.min_persistent_entry_ttl = 2_000_000;
        l.min_temp_entry_ttl = 2_000_000;
        l.max_entry_ttl = 6_312_000;
    });
    let (proposer, executor, canceller) = (Address::generate(&e), Address::generate(&e), Address::generate(&e));
    let timelock = e.register(
        TimelockController,
        (MIN_DELAY, vec![&e, proposer.clone()], vec![&e, executor.clone()], vec![&e, canceller], None::<Address>),
    );
    let vks: std::vec::Vec<Bytes> = ["register", "withdraw", "transfer", "spender_transfer", "set_spender", "clawback"]
        .iter()
        .map(|c| Bytes::from_slice(&e, &std::fs::read(root().join(format!("testdata/vks/{c}.vk.bin"))).unwrap()))
        .collect();
    let verifier = e.register(
        wasm("obiba_zk_verifier").as_slice(),
        (vks[0].clone(), vks[1].clone(), vks[2].clone(), vks[3].clone(), vks[4].clone(), vks[5].clone()),
    );
    let point = |k: &str| key_point(&e, &keys(k, "0x1", "0x1"), "y_x", "y_y");
    let auditor = e.register(wasm("obiba_auditor").as_slice(), (timelock.clone(), AUDITOR_ID, point(&random_field())));
    let underlying = e.register_stellar_asset_contract_v2(Address::generate(&e)).address();
    let (registrar, compliance, owner, submitter) =
        (Address::generate(&e), Address::generate(&e), Address::generate(&e), Address::generate(&e));
    let token_id = e.register(
        wasm("obiba_confidential_token").as_slice(),
        (timelock.clone(), underlying.clone(), verifier, auditor.clone(), registrar.clone()),
    );
    let mut s = Stack {
        token: ObibaConfidentialTokenClient::new(&e, &token_id),
        timelock: TimelockControllerClient::new(&e, &timelock),
        e: e.clone(),
        proposer: proposer.clone(),
        executor: executor.clone(),
        salt: 0,
    };
    let tl: Val = timelock.clone().into_val(&e);
    through(&mut s, &token_id, "set_guardians", vec![&e, fixture_guardians(&e).into_val(&e), tl]);
    through(&mut s, &auditor, "set_registrar", vec![&e, registrar.clone().into_val(&e), tl]);
    through(&mut s, &auditor, "set_compliance_registrar", vec![&e, compliance.clone().into_val(&e), tl]);
    through(&mut s, &auditor, "set_ledger", vec![&e, token_id.clone().into_val(&e), tl]);
    e.mock_all_auths();
    s.token.create_group(&GROUP, &owner, &registrar);

    let account = Address::generate(&e);
    let id = 77u32;
    let k_comp = random_field();
    let registry = ConfidentialAuditorContractClient::new(&e, &auditor);
    registry.add_account_key(&id, &point(&random_field()), &account, &registrar);
    s.token.allow_registration(&account, &id, &GROUP, &(e.ledger().sequence() + 1_000), &grant(&e), &registrar, &owner);
    let addr_f = address_to_field(&e, &token_id);
    let p = prove("register", &[random_field(), addr_f.clone(), address_to_field(&e, &account)]);
    let reg = RegisterData {
        payload: RegisterPayload { y: pt(&e, &p, "y_x", "y_y"), pvk: pt(&e, &p, "pvk_x", "pvk_y") },
        proof: proof_bytes(&e, &p),
    };
    s.token.register(&account, &id, &reg.to_xdr(&e));
    registry.add_compliance_key(&id, &point(&k_comp), &account, &compliance);
    let sac = StellarAssetClient::new(&e, &underlying);
    sac.mint(&account, &1_000);
    s.token.deposit(&account, &account, &1_000);
    s.token.merge(&account);
    let funder = Address::generate(&e);
    s.token.set_admitted(&funder, &true, &registrar);
    sac.mint(&funder, &50);
    s.token.deposit(&funder, &account, &50);
    through(&mut s, &token_id, "freeze", vec![&e, account.clone().into_val(&e), tl]);

    let dest = Address::generate(&e);
    let cp = prove(
        "clawback",
        &[
            k_comp.clone(),
            format!("{:#x}", 1_000u32),
            "0x0".into(),
            format!("{:#x}", 50u32),
            "0x0".into(),
            format!("{:#x}", 100u32),
            addr_f.clone(),
            address_to_field(&e, &account),
            address_to_field(&e, &dest),
            "0x0".into(),
        ],
    );
    let proof = proof_bytes(&e, &cp);
    let data = ClawbackData { proof: proof.clone() }.to_xdr(&e);
    let proof_hash = e.crypto().sha256(&proof).to_bytes();
    let args: SorobanVec<Val> = vec![
        &e,
        account.clone().into_val(&e),
        100i128.into_val(&e),
        dest.clone().into_val(&e),
        0u32.into_val(&e),
        proof_hash.into_val(&e),
        submitter.clone().into_val(&e),
        tl,
    ];
    let function = Symbol::new(&e, "authorize_clawback");
    let predecessor = BytesN::from_array(&e, &[0u8; 32]);
    let salt = BytesN::from_array(&e, &[200u8; 32]);

    let outsider = Address::generate(&e);
    let watched = [&token_id, &auditor, &timelock, &underlying];
    let before = ledger(&e, &watched);
    assert!(schedule(&s, &token_id, &function, &args, &predecessor, &salt, &outsider).is_err());
    same(&before, &ledger(&e, &watched), "step 1");
    println!("TL unauthorized proposer cannot schedule");

    e.cost_estimate().budget().reset_tracker();
    schedule(&s, &token_id, &function, &args, &predecessor, &salt, &proposer).unwrap();
    let scheduled = e.cost_estimate().resources();
    assert!(scheduled.contract_events_size_bytes <= EVENT_LIMIT);
    println!(
        "TL schedule authorize_clawback under enforced network limits: events {} bytes (limit {EVENT_LIMIT}), instructions {}",
        scheduled.contract_events_size_bytes, scheduled.instructions
    );

    e.ledger().with_mut(|l| l.sequence_number += MIN_DELAY - 1);
    let before = ledger(&e, &watched);
    assert!(execute(&s, &token_id, &function, &args, &predecessor, &salt, &executor).is_err());
    same(&before, &ledger(&e, &watched), "step 2");
    assert_eq!(s.token.clawback_authorization(&account), None);
    assert_eq!(s.token.try_clawback(&account, &data).err().unwrap().unwrap().get_code(), TokenError::ClawbackNotAuthorized as u32);
    println!("TL execute one ledger before the {MIN_DELAY}-ledger delay: rejected; clawback without authorization: ClawbackNotAuthorized");

    e.ledger().with_mut(|l| l.sequence_number += 1);
    assert!(execute(&s, &token_id, &function, &args, &predecessor, &salt, &outsider).is_err());
    println!("TL unauthorized executor cannot execute");
    e.cost_estimate().budget().reset_tracker();
    execute(&s, &token_id, &function, &args, &predecessor, &salt, &executor).unwrap();
    let executed = e.cost_estimate().resources();
    println!("TL execute after the delay: events {} bytes, instructions {}", executed.contract_events_size_bytes, executed.instructions);
    assert!(execute(&s, &token_id, &function, &args, &predecessor, &salt, &executor).is_err());
    println!("TL the same timelock operation cannot be executed twice");

    let before = ledger(&e, &watched);
    e.set_auths(&[]);
    assert!(s.token.try_clawback(&account, &data).is_err());
    e.mock_all_auths();
    same(&before, &ledger(&e, &watched), "step 3");
    let wrong = s
        .token
        .mock_auths(&[MockAuth {
            address: &outsider,
            invoke: &MockAuthInvoke { contract: &token_id, fn_name: "clawback", args: (&account, &data).into_val(&e), sub_invokes: &[] },
        }])
        .try_clawback(&account, &data);
    assert!(wrong.is_err());
    same(&before, &ledger(&e, &watched), "step 4");
    println!("TL clawback without the named submitter's signature: rejected; ledger unchanged");

    e.cost_estimate().budget().reset_tracker();
    s.token
        .mock_auths(&[MockAuth {
            address: &submitter,
            invoke: &MockAuthInvoke { contract: &token_id, fn_name: "clawback", args: (&account, &data).into_val(&e), sub_invokes: &[] },
        }])
        .clawback(&account, &data);
    let claw = e.cost_estimate().resources();
    assert!(claw.contract_events_size_bytes <= EVENT_LIMIT);
    let reserve = TokenClient::new(&e, &underlying);
    assert_eq!(reserve.balance(&dest), 100);
    assert_eq!(s.token.clawback_nonce(&account), 1);
    println!(
        "TL clawback by the submitter after the delay: moved 100; call data {} bytes (proof {}), events {} bytes, instructions {}, memory {}",
        data.len(),
        proof.len(),
        claw.contract_events_size_bytes,
        claw.instructions,
        claw.mem_bytes
    );
    e.mock_all_auths();
    assert_eq!(s.token.try_clawback(&account, &data).err().unwrap().unwrap().get_code(), TokenError::ClawbackNotAuthorized as u32);
    assert_eq!(reserve.balance(&dest), 100);
    println!("TL replay after execution: ClawbackNotAuthorized; nothing moved");
}
