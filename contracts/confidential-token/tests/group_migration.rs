use std::{fs, path::PathBuf};

use obiba_confidential_token::{
    ObibaConfidentialTokenClient, OutflowScope, TokenError, DEFAULT_GROUP_DAILY_OUTFLOW, DEFAULT_POOL_DAILY_OUTFLOW,
};
use obiba_timelock::{TimelockController, TimelockControllerClient};
use soroban_sdk::{
    contract, contractimpl,
    testutils::{Address as _, Ledger},
    token::{StellarAssetClient, TokenClient},
    vec,
    xdr::ToXdr,
    Address, Bytes, BytesN, Env, Error, IntoVal, InvokeError, Symbol, Val, Vec,
};
use stellar_confidential::{
    verifier::CircuitType, ConfidentialAccount, ConfidentialTokenStorageKey, RegisterData, RegisterPayload,
    SetSpenderData, SetSpenderPayload, SpenderTransferData, SpenderTransferPayload, WithdrawData, WithdrawPayload,
};

const MIN_DELAY: u32 = 120_960;
const GROUP_A: u32 = 10;
const GROUP_B: u32 = 20;
const GRUMPKIN_G: [u8; 64] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    0, 0, 0, 0, 0, 0, 0, 2, 0xcf, 0x13, 0x5e, 0x75, 0x06, 0xa4, 0x5d, 0x63, 0x2d, 0x27, 0x0d, 0x45,
    0xf1, 0x18, 0x12, 0x94, 0x83, 0x3f, 0xc4, 0x8d, 0x82, 0x3f, 0x27, 0x2c,
];

#[contract]
struct AcceptAll;

#[contractimpl]
impl AcceptAll {
    pub fn verify_proof(_e: Env, _c: CircuitType, _i: Bytes, _p: Bytes) -> bool {
        true
    }
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn code<T, C>(r: Result<Result<T, C>, Result<Error, InvokeError>>) -> Option<u32> {
    match r {
        Ok(_) => None,
        Err(Ok(error)) => Some(error.get_code()),
        Err(Err(_)) => Some(u32::MAX),
    }
}

fn zero64(e: &Env) -> BytesN<64> {
    BytesN::from_array(e, &[0; 64])
}

fn zero32(e: &Env) -> BytesN<32> {
    BytesN::from_array(e, &[0; 32])
}

fn register_data(e: &Env) -> Bytes {
    RegisterData { payload: RegisterPayload { y: zero64(e), pvk: zero64(e) }, proof: Bytes::new(e) }.to_xdr(e)
}

fn withdraw_data(e: &Env) -> Bytes {
    WithdrawData {
        payload: WithdrawPayload {
            c_spend_new: zero64(e),
            b_tilde: zero32(e),
            r_e_point: zero64(e),
            sigma: zero32(e),
            b_tilde_aud_s: zero32(e),
            r_tilde_aud_s: zero32(e),
        },
        proof: Bytes::new(e),
    }
    .to_xdr(e)
}

fn delegation_data(e: &Env) -> Bytes {
    SetSpenderData {
        payload: SetSpenderPayload {
            c_spend_new: zero64(e),
            c_a: zero64(e),
            escrowed_dvk: zero64(e),
            b_tilde: zero32(e),
            a_tilde: zero32(e),
            r_e_point: zero64(e),
            sigma: zero32(e),
            sigma_a: zero32(e),
            v_tilde_aud_s: zero32(e),
            b_tilde_aud_s: zero32(e),
            r_tilde_aud_s: zero32(e),
            r_a_tilde_aud_s: zero32(e),
        },
        proof: Bytes::new(e),
    }
    .to_xdr(e)
}

fn spend_data(e: &Env) -> Bytes {
    SpenderTransferData {
        payload: SpenderTransferPayload {
            c_a_new: zero64(e),
            c_transfer: zero64(e),
            r_e_point: zero64(e),
            v_tilde: zero32(e),
            a_tilde_new: zero32(e),
            sigma_a_new: zero32(e),
            v_tilde_aud_r: zero32(e),
            r_tilde_aud_r: zero32(e),
            v_tilde_aud_s: zero32(e),
            a_tilde_aud_s: zero32(e),
            r_tilde_aud_s: zero32(e),
        },
        proof: Bytes::new(e),
    }
    .to_xdr(e)
}

fn stored(e: &Env, token: &Address, account: &Address) -> ConfidentialAccount {
    e.as_contract(token, || {
        e.storage()
            .persistent()
            .get(&ConfidentialTokenStorageKey::Account(account.clone()))
            .unwrap()
    })
}

#[test]
#[ignore = "needs OBIBA_LEGACY_TOKEN_WASM (the pre-group token build)"]
fn a_funded_token_with_delegations_upgrades_and_reopens_only_after_reconciled_groups() {
    let legacy = fs::read(std::env::var("OBIBA_LEGACY_TOKEN_WASM").expect("OBIBA_LEGACY_TOKEN_WASM")).unwrap();
    let e = Env::default();
    e.cost_estimate().budget().reset_unlimited();
    e.ledger().with_mut(|l| {
        l.min_persistent_entry_ttl = 4 * MIN_DELAY;
        l.min_temp_entry_ttl = 4 * MIN_DELAY;
        l.max_entry_ttl = 8 * MIN_DELAY;
    });
    e.mock_all_auths();
    let proposer = Address::generate(&e);
    let executor = Address::generate(&e);
    let timelock = e.register(
        TimelockController,
        (MIN_DELAY, vec![&e, proposer.clone()], vec![&e, executor.clone()], vec![&e, Address::generate(&e)], None::<Address>),
    );
    let auditor = e.register(
        obiba_auditor::contract::ConfidentialAuditorContract,
        (timelock.clone(), 1u32, BytesN::<64>::from_array(&e, &GRUMPKIN_G)),
    );
    let auditors = obiba_auditor::contract::ConfidentialAuditorContractClient::new(&e, &auditor);
    let g = BytesN::<64>::from_array(&e, &GRUMPKIN_G);
    auditors.register_key(&2, &stellar_contract_utils::crypto::grumpkin::Grumpkin::add(&e, &g, &g), &timelock);
    let asset = e.register_stellar_asset_contract_v2(Address::generate(&e)).address();
    let registrar = Address::generate(&e);
    let verifier = e.register(AcceptAll, ());
    let token_id = e.register(legacy.as_slice(), (timelock.clone(), asset.clone(), verifier, auditor, registrar.clone()));
    let token = ObibaConfidentialTokenClient::new(&e, &token_id);
    let sac = TokenClient::new(&e, &asset);
    let mint = StellarAssetClient::new(&e, &asset);
    let guardians = vec![
        &e,
        Address::from_str(&e, "GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR"),
        Address::from_str(&e, "GCATS5YOVB6ROX2WUNKGNQ2MP3GMXDMKSG2O4N5CLX3A6W4PZGZZI55U"),
    ];
    token.set_guardians(&guardians, &timelock);
    let a1 = Address::generate(&e);
    let a2 = Address::generate(&e);
    let b1 = Address::generate(&e);
    for (account, auditor_id) in [(&a1, 1u32), (&a2, 1), (&b1, 2)] {
        e.invoke_contract::<()>(
            &token_id,
            &Symbol::new(&e, "allow_registration"),
            vec![&e, account.into_val(&e), auditor_id.into_val(&e), registrar.into_val(&e)],
        );
        token.register(account, &auditor_id, &register_data(&e));
        mint.mint(account, &1_000);
    }
    for (account, amount) in [(&a1, 100i128), (&a2, 50), (&b1, 70)] {
        token.deposit(account, account, &amount);
        token.merge(account);
    }
    let live = e.ledger().sequence() + 10 * MIN_DELAY;
    token.set_spender(&a1, &a2, &live, &delegation_data(&e));
    token.set_spender(&a1, &b1, &live, &delegation_data(&e));
    let before: std::vec::Vec<ConfidentialAccount> = [&a1, &a2, &b1].iter().map(|x| stored(&e, &token_id, x)).collect();
    assert_eq!(sac.balance(&token_id), 220);

    let hash = e.deployer().upload_contract_wasm(
        fs::read(root().join("target/wasm32v1-none/release/obiba_confidential_token.wasm")).unwrap().as_slice(),
    );
    let t = TimelockControllerClient::new(&e, &timelock);
    let f = Symbol::new(&e, "upgrade");
    let args: Vec<Val> = vec![&e, hash.into_val(&e), timelock.into_val(&e)];
    let zero = BytesN::from_array(&e, &[0; 32]);
    let salt = BytesN::from_array(&e, &[3; 32]);
    t.schedule(&token_id, &f, &args, &zero, &salt, &MIN_DELAY, &proposer);
    assert!(t.try_execute(&token_id, &f, &args, &zero, &salt, &Some(executor.clone())).is_err());
    e.ledger().with_mut(|l| l.sequence_number += MIN_DELAY);
    t.execute(&token_id, &f, &args, &zero, &salt, &Some(executor.clone()));

    let after: std::vec::Vec<ConfidentialAccount> = [&a1, &a2, &b1].iter().map(|x| stored(&e, &token_id, x)).collect();
    assert_eq!(before, after);
    assert!(!token.pool_accounting().ready);
    assert_eq!(code(token.try_deposit(&a1, &a1, &1)), Some(TokenError::MigrationPending as u32));
    assert_eq!(code(token.try_withdraw(&a1, &a1, &1, &withdraw_data(&e))), Some(TokenError::MigrationPending as u32));
    assert_eq!(code(token.try_confidential_transfer_from(&a2, &a1, &a2, &spend_data(&e))), Some(TokenError::MigrationPending as u32));
    assert_eq!(code(token.try_merge(&a1)), None);

    let owner_a = Address::generate(&e);
    let owner_b = Address::generate(&e);
    token.create_group(&GROUP_A, &owner_a, &registrar);
    assert_eq!(code(token.try_create_group(&GROUP_B, &owner_b, &registrar)), Some(TokenError::OneGroupPerAsset as u32));
    for account in [&a1, &a2, &b1] {
        token.migrate_member(account, &GROUP_A, &timelock);
    }
    assert_eq!(code(token.try_migrate_member(&a1, &GROUP_B, &timelock)), Some(TokenError::UnknownGroup as u32));
    assert_eq!(code(token.try_migrate_member(&a1, &GROUP_A, &timelock)), Some(TokenError::GroupAlreadyAssigned as u32));
    assert_eq!(code(token.try_migrate_member(&a1, &GROUP_A, &registrar)), Some(TokenError::NotUpgrader as u32));
    token.set_opening_net(&GROUP_A, &221, &timelock);
    assert_eq!(code(token.try_open_groups(&timelock)), Some(TokenError::ReconciliationFailed as u32));
    token.set_opening_net(&GROUP_A, &220, &timelock);
    assert_eq!(code(token.try_withdraw(&a1, &a1, &1, &withdraw_data(&e))), Some(TokenError::MigrationPending as u32));
    token.raise_outflow_limit(&OutflowScope::Pool, &DEFAULT_POOL_DAILY_OUTFLOW, &timelock);
    token.raise_outflow_limit(&OutflowScope::Group, &DEFAULT_GROUP_DAILY_OUTFLOW, &timelock);
    token.open_groups(&timelock);
    assert_eq!(code(token.try_open_groups(&timelock)), Some(TokenError::MigrationClosed as u32));
    let a = token.pool_accounting();
    assert_eq!((a.reserve, a.credited, a.surplus, a.ready), (220, 220, 0, true));

    assert_eq!(code(token.try_confidential_transfer_from(&b1, &a1, &b1, &spend_data(&e))), None);
    assert_eq!(code(token.try_confidential_transfer_from(&a2, &a1, &a2, &spend_data(&e))), None);
    assert_eq!(code(token.try_revoke_spender(&a1, &b1)), None);
    let exit = Address::generate(&e);
    token.withdraw(&a1, &exit, &100, &withdraw_data(&e));
    token.withdraw(&b1, &exit, &70, &withdraw_data(&e));
    assert_eq!(code(token.try_withdraw(&b1, &exit, &51, &withdraw_data(&e))), Some(TokenError::GroupBackingInsufficient as u32));
    assert_eq!(token.group_record(&GROUP_A).net, 50);
    assert_eq!(code(token.try_group_record(&GROUP_B)), Some(TokenError::UnknownGroup as u32));
    let a = token.pool_accounting();
    assert_eq!((a.reserve, a.credited, a.surplus), (50, 50, 0));
    assert_eq!(token.upgrader(), timelock);
    assert_eq!(token.registrar(), registrar);
}
