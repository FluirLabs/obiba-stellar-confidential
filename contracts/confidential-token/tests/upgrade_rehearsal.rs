mod common;

use std::{fs, path::PathBuf};

use common::*;
use obiba_confidential_token::{
    ObibaConfidentialTokenClient, OutflowScope, TokenError, DEFAULT_GROUP_DAILY_OUTFLOW, DEFAULT_HALT_BUDGET,
    DEFAULT_HALT_MIN_HOLD, DEFAULT_HALT_WINDOW, DEFAULT_POOL_DAILY_OUTFLOW, INITIAL_POOL_CAP,
};
use obiba_timelock::{TimelockController, TimelockControllerClient};
use serde_json::Value;
use soroban_sdk::{
    testutils::{Address as _, Ledger, MockAuth, MockAuthInvoke},
    token::{StellarAssetClient, TokenClient},
    vec,
    contracttype,
    xdr::ToXdr,
    Address, Bytes, BytesN, Env, IntoVal, Map, Symbol, Val, Vec as SorobanVec,
};
use stellar_confidential::{
    ConfidentialAccount, ConfidentialTokenStorageKey, RegisterData, RegisterPayload, TransferData,
    TransferPayload, WithdrawData, WithdrawPayload,
};

const MIN_DELAY: u32 = 120_960;
const BALANCE: u128 = 1_000_000;
const AMOUNT: u128 = 40_000;

struct Stack {
    e: Env,
    token: ObibaConfidentialTokenClient<'static>,
    timelock: TimelockControllerClient<'static>,
    sac: StellarAssetClient<'static>,
    proposer: Address,
    executor: Address,
    addr_f: String,
    k_aud: String,
    salt: u8,
    registrar: Address,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
struct PilotPolicyV1 {
    cap: Option<i128>,
    paused: bool,
    guardians: soroban_sdk::Vec<Address>,
    admitted: soroban_sdk::Vec<Address>,
    frozen: soroban_sdk::Vec<Address>,
    business_caps: Map<u32, i128>,
}

fn legacy_business_counter(s: &Stack) -> Option<Map<u32, i128>> {
    s.e.as_contract(&s.token.address, || {
        s.e.storage()
            .instance()
            .get(&vec![&s.e, Symbol::new(&s.e, "BusinessDeposits")])
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Previous {
    V1,
    Pilot,
}

fn v1_wasm() -> Vec<u8> {
    let path = std::env::var("OBIBA_V1_TOKEN_WASM")
        .map(PathBuf::from)
        .expect("OBIBA_V1_TOKEN_WASM must point at the token built from 92dd79f");
    fs::read(path).unwrap()
}

fn pilot_wasm() -> Vec<u8> {
    let path = std::env::var("OBIBA_PILOT_TOKEN_WASM")
        .map(PathBuf::from)
        .expect("OBIBA_PILOT_TOKEN_WASM must point at the pilot token 71562b43");
    fs::read(path).unwrap()
}

fn stack() -> Stack {
    stack_from(Previous::V1)
}

fn stack_from(previous: Previous) -> Stack {
    let e = Env::default();
    e.cost_estimate().budget().reset_unlimited();
    e.ledger().with_mut(|l| {
        l.min_persistent_entry_ttl = 4 * MIN_DELAY;
        l.min_temp_entry_ttl = 4 * MIN_DELAY;
        l.max_entry_ttl = 8 * MIN_DELAY;
    });
    let proposer = Address::generate(&e);
    let executor = Address::generate(&e);
    let canceller = Address::generate(&e);
    let timelock = e.register(
        TimelockController,
        (
            MIN_DELAY,
            vec![&e, proposer.clone()],
            vec![&e, executor.clone()],
            vec![&e, canceller],
            None::<Address>,
        ),
    );
    let vks: Vec<Bytes> = [
        "register",
        "withdraw",
        "transfer",
        "spender_transfer",
        "set_spender",
        "clawback",
    ]
    .iter()
    .map(|c| Bytes::from_slice(&e, &fs::read(root().join(format!("testdata/vks/{c}.vk.bin"))).unwrap()))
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
    let point = key_point(&e, &keys(&k_aud, "0x1", "0x1"), "y_x", "y_y");
    let auditor = e.register(
        wasm("obiba_auditor").as_slice(),
        (timelock.clone(), AUDITOR_ID, point),
    );
    let issuer = Address::generate(&e);
    let underlying = e.register_stellar_asset_contract_v2(issuer).address();
    let registrar = Address::generate(&e);
    let token = match previous {
        Previous::V1 => e.register(
            v1_wasm().as_slice(),
            (timelock.clone(), underlying.clone(), verifier, auditor),
        ),
        Previous::Pilot => e.register(
            pilot_wasm().as_slice(),
            (timelock.clone(), underlying.clone(), verifier, auditor, registrar.clone()),
        ),
    };
    let addr_f = address_to_field(&e, &token);
    Stack {
        token: ObibaConfidentialTokenClient::new(&e, &token),
        timelock: TimelockControllerClient::new(&e, &timelock),
        sac: StellarAssetClient::new(&e, &underlying),
        e,
        proposer,
        executor,
        addr_f,
        k_aud,
        salt: 0,
        registrar,
    }
}

fn through_timelock(s: &mut Stack, function: &str, args: SorobanVec<Val>) {
    s.salt += 1;
    let salt = BytesN::from_array(&s.e, &[s.salt; 32]);
    let predecessor = BytesN::from_array(&s.e, &[0u8; 32]);
    let function = Symbol::new(&s.e, function);
    let target = s.token.address.clone();
    s.timelock
        .mock_auths(&[MockAuth {
            address: &s.proposer,
            invoke: &MockAuthInvoke {
                contract: &s.timelock.address,
                fn_name: "schedule",
                args: (&target, &function, &args, &predecessor, &salt, &MIN_DELAY, &s.proposer)
                    .into_val(&s.e),
                sub_invokes: &[],
            },
        }])
        .schedule(&target, &function, &args, &predecessor, &salt, &MIN_DELAY, &s.proposer);
    let executor = Some(s.executor.clone());
    let auth = [MockAuth {
        address: &s.executor,
        invoke: &MockAuthInvoke {
            contract: &s.timelock.address,
            fn_name: "execute",
            args: (&target, &function, &args, &predecessor, &salt, &executor).into_val(&s.e),
            sub_invokes: &[],
        },
    }];
    s.e.ledger().with_mut(|l| l.sequence_number += MIN_DELAY - 1);
    assert!(s
        .timelock
        .mock_auths(&auth)
        .try_execute(&target, &function, &args, &predecessor, &salt, &executor)
        .is_err());
    s.e.ledger().with_mut(|l| l.sequence_number += 1);
    s.timelock
        .mock_auths(&auth)
        .execute(&target, &function, &args, &predecessor, &salt, &executor);
    s.e.mock_all_auths();
}

fn register_v1(s: &Stack, sk: &str) -> Address {
    let account = Address::generate(&s.e);
    let p = prove(
        "register",
        &[sk.into(), s.addr_f.clone(), address_to_field(&s.e, &account)],
    );
    let data = RegisterData {
        payload: RegisterPayload {
            y: pt(&s.e, &p, "y_x", "y_y"),
            pvk: pt(&s.e, &p, "pvk_x", "pvk_y"),
        },
        proof: proof_bytes(&s.e, &p),
    };
    s.token.register(&account, &AUDITOR_ID, &data.to_xdr(&s.e));
    account
}

fn fund(s: &Stack, account: &Address) {
    s.sac.mint(account, &(BALANCE as i128));
    s.token.deposit(account, account, &(BALANCE as i128));
    s.token.merge(account);
}

fn vk(s: &Stack, sk: &str) -> String {
    keys(sk, &s.addr_f, "0x1")["vk"].as_str().unwrap().to_string()
}

fn transfer_data(s: &Stack, sk: &str, vk_b: &str) -> Bytes {
    let p: Value = prove(
        "transfer",
        &[
            sk.into(),
            format!("{BALANCE:#x}"),
            "0x0".into(),
            format!("{AMOUNT:#x}"),
            "fresh".into(),
            vk_b.into(),
            s.k_aud.clone(),
            s.k_aud.clone(),
            s.addr_f.clone(),
            "fresh".into(),
        ],
    );
    TransferData {
        payload: TransferPayload {
            c_spend_new: pt(&s.e, &p, "c_spend_new_x", "c_spend_new_y"),
            c_transfer: pt(&s.e, &p, "c_transfer_x", "c_transfer_y"),
            r_e_point: pt(&s.e, &p, "r_e_x", "r_e_y"),
            v_tilde: fe(&s.e, &p, "v_tilde"),
            b_tilde: fe(&s.e, &p, "b_tilde"),
            sigma: fe(&s.e, &p, "sigma"),
            v_tilde_aud_r: fe(&s.e, &p, "v_tilde_aud_r"),
            r_tilde_aud_r: fe(&s.e, &p, "r_tilde_aud_r"),
            v_tilde_aud_s: fe(&s.e, &p, "v_tilde_aud_s"),
            b_tilde_aud_s: fe(&s.e, &p, "b_tilde_aud_s"),
            r_tilde_aud_s: fe(&s.e, &p, "r_tilde_aud_s"),
        },
        proof: proof_bytes(&s.e, &p),
    }
    .to_xdr(&s.e)
}

fn withdraw_data(s: &Stack, sk: &str) -> Bytes {
    let p = prove(
        "withdraw",
        &[
            sk.into(),
            format!("{BALANCE:#x}"),
            "0x0".into(),
            format!("{AMOUNT:#x}"),
            "fresh".into(),
            s.k_aud.clone(),
            s.addr_f.clone(),
            "fresh".into(),
        ],
    );
    WithdrawData {
        payload: WithdrawPayload {
            c_spend_new: pt(&s.e, &p, "c_spend_new_x", "c_spend_new_y"),
            b_tilde: fe(&s.e, &p, "b_tilde"),
            r_e_point: pt(&s.e, &p, "r_e_x", "r_e_y"),
            sigma: fe(&s.e, &p, "sigma"),
            b_tilde_aud_s: fe(&s.e, &p, "b_tilde_aud_s"),
            r_tilde_aud_s: fe(&s.e, &p, "r_tilde_aud_s"),
        },
        proof: proof_bytes(&s.e, &p),
    }
    .to_xdr(&s.e)
}

fn stored(s: &Stack, account: &Address) -> ConfidentialAccount {
    s.e.as_contract(&s.token.address, || {
        s.e.storage()
            .persistent()
            .get(&ConfidentialTokenStorageKey::Account(account.clone()))
            .unwrap()
    })
}

fn migrate_into_one_group(s: &Stack, members: &[&Address], opening: i128) {
    let owner = Address::generate(&s.e);
    let registrar = s.token.registrar();
    let timelock = s.timelock.address.clone();
    assert!(!s.token.pool_accounting().ready);
    s.token.create_group(&GROUP, &owner, &registrar);
    for member in members {
        assert_eq!(s.token.group_of(member), None);
        s.token.migrate_member(member, &GROUP, &timelock);
    }
    let stranger = Address::generate(&s.e);
    assert!(s.token.try_migrate_member(&stranger, &GROUP, &timelock).is_err());
    s.token.set_opening_net(&GROUP, &(opening + 1), &timelock);
    assert_eq!(
        error(s.token.try_open_groups(&timelock).err()),
        TokenError::ReconciliationFailed.into()
    );
    s.token.set_opening_net(&GROUP, &opening, &timelock);
    s.token.raise_outflow_limit(&OutflowScope::Pool, &DEFAULT_POOL_DAILY_OUTFLOW, &timelock);
    s.token.raise_outflow_limit(&OutflowScope::Group, &DEFAULT_GROUP_DAILY_OUTFLOW, &timelock);
    s.token.open_groups(&timelock);
    let accounting = s.token.pool_accounting();
    assert!(accounting.ready);
    assert_eq!(accounting.credited, opening);
    assert!(accounting.surplus >= 0);
    assert_eq!(
        error(s.token.try_migrate_member(&stranger, &GROUP, &timelock).err()),
        TokenError::MigrationClosed.into()
    );
}

fn assert_same_policy(s: &Stack, old: &PilotPolicyV1) {
    let now = s.token.pilot_policy();
    assert_eq!(
        (now.cap, now.paused, now.guardians, now.admitted, now.frozen),
        (old.cap, old.paused, old.guardians.clone(), old.admitted.clone(), old.frozen.clone())
    );
}

fn error(result: Option<Result<soroban_sdk::Error, soroban_sdk::InvokeError>>) -> soroban_sdk::Error {
    result.unwrap().unwrap()
}

#[test]
#[ignore = "needs BB, SRS, NARGO and OBIBA_V1_TOKEN_WASM"]
fn timelocked_upgrade_of_a_token_holding_balances_keeps_funds_and_fails_closed_until_configured() {
    let mut s = stack();
    s.e.mock_all_auths();
    let reserve = TokenClient::new(&s.e, &s.sac.address);
    let (sk_a, sk_b, sk_c, sk_d) = (random_field(), random_field(), random_field(), random_field());
    let a = register_v1(&s, &sk_a);
    let b = register_v1(&s, &sk_b);
    let c = register_v1(&s, &sk_c);
    let d = register_v1(&s, &sk_d);
    for account in [&a, &b, &c, &d] {
        fund(&s, account);
    }
    s.token.confidential_transfer(&a, &b, &transfer_data(&s, &sk_a, &vk(&s, &sk_b)));
    let before: std::vec::Vec<ConfidentialAccount> = [&a, &b, &c, &d].iter().map(|x| stored(&s, x)).collect();
    assert_eq!(reserve.balance(&s.token.address), 4 * BALANCE as i128);

    let new_hash = s
        .e
        .deployer()
        .upload_contract_wasm(wasm("obiba_confidential_token").as_slice());
    let upgrade_args: SorobanVec<Val> = vec![&s.e, new_hash.into_val(&s.e), s.timelock.address.into_val(&s.e)];
    through_timelock(&mut s, "upgrade", upgrade_args);

    let after: std::vec::Vec<ConfidentialAccount> = [&a, &b, &c, &d].iter().map(|x| stored(&s, x)).collect();
    assert_eq!(before, after);
    assert_eq!(reserve.balance(&s.token.address), 4 * BALANCE as i128);
    assert_eq!(s.token.upgrader(), s.timelock.address);
    let policy = s.token.pilot_policy();
    assert_eq!(policy.cap, None);
    assert!(!policy.paused);
    assert_eq!(policy.guardians.len(), 0);
    assert_eq!(policy.admitted.len(), 0);
    let halt = s.token.halt_status();
    assert!(!halt.halted && !halt.recorded);
    assert_eq!(
        (halt.config.window, halt.config.min_hold, halt.config.budget),
        (DEFAULT_HALT_WINDOW, DEFAULT_HALT_MIN_HOLD, DEFAULT_HALT_BUDGET)
    );

    let exit = Address::generate(&s.e);
    let first_exit = withdraw_data(&s, &sk_c);
    assert_eq!(
        error(s.token.try_withdraw(&c, &exit, &(AMOUNT as i128), &first_exit).err()),
        TokenError::MigrationPending.into()
    );
    s.sac.mint(&a, &1);
    assert_eq!(error(s.token.try_deposit(&a, &a, &1).err()), TokenError::InvalidGuardians.into());
    assert_eq!(
        error(s.token.try_deposit_with_receipt(&a, &a, &1).err()),
        TokenError::InvalidGuardians.into()
    );
    let b_to_a = transfer_data(&s, &sk_b, &vk(&s, &sk_a));
    assert_eq!(
        error(s.token.try_confidential_transfer(&b, &a, &b_to_a).err()),
        TokenError::InvalidGuardians.into()
    );
    assert!(s.token.try_registrar().is_err());

    let guardians = fixture_guardians(&s.e);
    let registrar = Address::generate(&s.e);
    let timelock = s.timelock.address.clone();
    let args = vec![&s.e, guardians.into_val(&s.e), timelock.into_val(&s.e)];
    through_timelock(&mut s, "set_guardians", args);
    let args = vec![&s.e, registrar.into_val(&s.e), timelock.into_val(&s.e)];
    through_timelock(&mut s, "set_registrar", args);
    s.e.mock_all_auths();
    migrate_into_one_group(&s, &[&a, &b, &c, &d], 4 * BALANCE as i128);
    s.token.withdraw(&c, &exit, &(AMOUNT as i128), &first_exit);
    assert_eq!(reserve.balance(&exit), AMOUNT as i128);
    for account in [&a, &b] {
        s.token.set_admitted(account, &true, &registrar);
    }
    assert_eq!(error(s.token.try_deposit(&a, &a, &1).err()), TokenError::PoolCapUnset.into());
    assert_eq!(
        error(s.token.try_lower_pool_cap(&1, &guardians.get(0).unwrap(), &guardians.get(1).unwrap()).err()),
        TokenError::InvalidCap.into()
    );
    let args = vec![&s.e, INITIAL_POOL_CAP.into_val(&s.e), timelock.into_val(&s.e)];
    through_timelock(&mut s, "raise_pool_cap", args);
    s.token.deposit(&a, &a, &1);
    assert_eq!(s.token.pool_accounting().credited, 4 * BALANCE as i128 - AMOUNT as i128 + 1);
    s.token.confidential_transfer(&b, &a, &b_to_a);

    s.token.pause(&guardians.get(0).unwrap(), &guardians.get(2).unwrap());
    s.sac.mint(&a, &1);
    assert_eq!(error(s.token.try_deposit(&a, &a, &1).err()), TokenError::PilotPaused.into());
    s.token.withdraw(&d, &exit, &(AMOUNT as i128), &withdraw_data(&s, &sk_d));
    assert_eq!(reserve.balance(&exit), 2 * AMOUNT as i128);
    assert_eq!(
        reserve.balance(&s.token.address),
        4 * BALANCE as i128 + 1 - 2 * AMOUNT as i128
    );
    let args = vec![&s.e, timelock.into_val(&s.e)];
    through_timelock(&mut s, "unpause", args);
    s.token.deposit(&a, &a, &1);
}

#[test]
#[ignore = "needs BB, SRS, NARGO and OBIBA_PILOT_TOKEN_WASM"]
fn timelocked_upgrade_from_the_pilot_token_keeps_every_balance_and_starts_unhalted() {
    let mut s = stack_from(Previous::Pilot);
    s.e.mock_all_auths();
    let guardians = fixture_guardians(&s.e);
    s.token.set_guardians(&guardians, &s.timelock.address);
    let reserve = TokenClient::new(&s.e, &s.sac.address);
    let (sk_a, sk_b, sk_c) = (random_field(), random_field(), random_field());
    let mut accounts = std::vec::Vec::new();
    for sk in [&sk_a, &sk_b, &sk_c] {
        let account = Address::generate(&s.e);
        s.e.invoke_contract::<()>(
            &s.token.address,
            &Symbol::new(&s.e, "allow_registration"),
            vec![&s.e, account.into_val(&s.e), AUDITOR_ID.into_val(&s.e), s.registrar.into_val(&s.e)],
        );
        let p = prove("register", &[sk.to_string(), s.addr_f.clone(), address_to_field(&s.e, &account)]);
        let data = RegisterData {
            payload: RegisterPayload { y: pt(&s.e, &p, "y_x", "y_y"), pvk: pt(&s.e, &p, "pvk_x", "pvk_y") },
            proof: proof_bytes(&s.e, &p),
        };
        s.token.register(&account, &AUDITOR_ID, &data.to_xdr(&s.e));
        fund(&s, &account);
        accounts.push(account);
    }
    let (a, b, c) = (accounts[0].clone(), accounts[1].clone(), accounts[2].clone());
    s.token.confidential_transfer(&a, &b, &transfer_data(&s, &sk_a, &vk(&s, &sk_b)));
    let before: std::vec::Vec<ConfidentialAccount> = [&a, &b, &c].iter().map(|x| stored(&s, x)).collect();
    let policy_before: PilotPolicyV1 =
        s.e.invoke_contract(&s.token.address, &Symbol::new(&s.e, "pilot_policy"), vec![&s.e]);
    let business_before = legacy_business_counter(&s);
    assert!(business_before.is_some());
    let roles_before = (s.token.auditor(), s.token.upgrader(), s.token.verifier(), s.token.registrar(), s.token.underlying_asset());
    assert_eq!(reserve.balance(&s.token.address), 3 * BALANCE as i128);
    assert!(s.token.try_halt_status().is_err());

    let new_hash = s.e.deployer().upload_contract_wasm(wasm("obiba_confidential_token").as_slice());
    let upgrade_args: SorobanVec<Val> = vec![&s.e, new_hash.into_val(&s.e), s.timelock.address.into_val(&s.e)];
    through_timelock(&mut s, "upgrade", upgrade_args);

    let after: std::vec::Vec<ConfidentialAccount> = [&a, &b, &c].iter().map(|x| stored(&s, x)).collect();
    assert_eq!(before, after);
    assert_same_policy(&s, &policy_before);
    assert_eq!(
        (s.token.auditor(), s.token.upgrader(), s.token.verifier(), s.token.registrar(), s.token.underlying_asset()),
        roles_before
    );
    assert_eq!(s.token.upgrader(), s.timelock.address);
    assert_eq!(legacy_business_counter(&s), business_before);
    let args = vec![&s.e, s.timelock.address.into_val(&s.e)];
    through_timelock(&mut s, "retire_legacy_pilot_state", args);
    assert_eq!(legacy_business_counter(&s), None);
    assert_same_policy(&s, &policy_before);
    assert_eq!(reserve.balance(&s.token.address), 3 * BALANCE as i128);
    let halt = s.token.halt_status();
    assert!(!halt.halted && !halt.recorded && halt.used_in_period == 0);
    assert_eq!(
        (halt.config.window, halt.config.min_hold, halt.config.budget),
        (DEFAULT_HALT_WINDOW, DEFAULT_HALT_MIN_HOLD, DEFAULT_HALT_BUDGET)
    );

    let exit = Address::generate(&s.e);
    let withdraw = withdraw_data(&s, &sk_c);
    assert_eq!(
        error(s.token.try_withdraw(&c, &exit, &(AMOUNT as i128), &withdraw).err()),
        TokenError::MigrationPending.into()
    );
    migrate_into_one_group(&s, &[&a, &b, &c], 3 * BALANCE as i128);
    s.token.emergency_halt(&guardians.get(0).unwrap());
    assert_eq!(
        error(s.token.try_withdraw(&c, &exit, &(AMOUNT as i128), &withdraw).err()),
        TokenError::Halted.into()
    );
    s.e.ledger().with_mut(|l| l.sequence_number += DEFAULT_HALT_WINDOW);
    s.token.withdraw(&c, &exit, &(AMOUNT as i128), &withdraw);
    assert_eq!(reserve.balance(&exit), AMOUNT as i128);
    assert_eq!(reserve.balance(&s.token.address), 3 * BALANCE as i128 - AMOUNT as i128);
}
