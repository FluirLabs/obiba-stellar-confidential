use soroban_sdk::{contractevent, contracttype, panic_with_error, token, Address, Env, Map, Vec};
use stellar_confidential::{storage as confidential, ConfidentialTokenError};

use crate::contract::TokenError;

pub const USDC_DECIMALS: u32 = 7;
pub const USDC_UNIT: i128 = 10_000_000;
pub const HARD_POOL_CAP: i128 = 100_000 * USDC_UNIT;
pub const INITIAL_POOL_CAP: i128 = 5_000 * USDC_UNIT;
pub const DEFAULT_BUSINESS_CAP: i128 = 25_000 * USDC_UNIT;
const MAX_PILOT_ACCOUNTS: u32 = 128;
const MAX_PILOT_BUSINESSES: u32 = 128;

#[contracttype]
enum PilotKey {
    Policy,
    BusinessDeposits,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PilotPolicy {
    pub cap: Option<i128>,
    pub paused: bool,
    pub guardians: Vec<Address>,
    pub admitted: Vec<Address>,
    pub frozen: Vec<Address>,
    pub business_caps: Map<u32, i128>,
}

#[contractevent]
pub struct CapChanged {
    pub cap: i128,
}

#[contractevent]
pub struct BusinessCapChanged {
    pub auditor_id: u32,
    pub cap: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DepositReceipt {
    Deposited,
    PoolCapUnset,
    PoolCapExceeded,
    BusinessCapExceeded,
}

#[contractevent]
pub struct DepositRejected {
    pub reason: DepositReceipt,
}

#[contractevent]
pub struct Paused {}

#[contractevent]
pub struct Unpaused {}

#[contractevent]
pub struct GuardiansChanged {}

#[contractevent]
pub struct AdmissionChanged {
    pub admitted: bool,
}

pub fn policy(e: &Env) -> PilotPolicy {
    e.storage()
        .instance()
        .get(&PilotKey::Policy)
        .unwrap_or_else(|| PilotPolicy {
            cap: None,
            paused: false,
            guardians: Vec::new(e),
            admitted: Vec::new(e),
            frozen: Vec::new(e),
            business_caps: Map::new(e),
        })
}

pub fn store(e: &Env, value: &PilotPolicy) {
    e.storage().instance().set(&PilotKey::Policy, value);
}

pub fn initialize(e: &Env) {
    let mut state = policy(e);
    state.cap = Some(INITIAL_POOL_CAP);
    store(e, &state);
    CapChanged { cap: INITIAL_POOL_CAP }.publish(e);
}

pub fn set_member(e: &Env, accounts: &mut Vec<Address>, account: &Address, enabled: bool) -> bool {
    match (accounts.first_index_of(account), enabled) {
        (Some(index), false) => {
            accounts.remove(index);
            true
        }
        (None, true) => {
            if accounts.len() >= MAX_PILOT_ACCOUNTS {
                panic_with_error!(e, TokenError::PilotCapacity);
            }
            accounts.push_back(account.clone());
            true
        }
        _ => false,
    }
}

pub fn admit(e: &Env, account: &Address, enabled: bool) {
    let mut state = policy(e);
    if set_member(e, &mut state.admitted, account, enabled) {
        store(e, &state);
        AdmissionChanged { admitted: enabled }.publish(e);
    }
}

pub fn require_active(e: &Env, accounts: &[&Address]) -> PilotPolicy {
    let state = policy(e);
    if state.paused {
        panic_with_error!(e, TokenError::PilotPaused);
    }
    if !(2..=3).contains(&state.guardians.len()) {
        panic_with_error!(e, TokenError::InvalidGuardians);
    }
    for account in accounts {
        if state.frozen.contains(*account) {
            panic_with_error!(e, TokenError::PilotFrozen);
        }
        if !state.admitted.contains(*account) {
            panic_with_error!(e, TokenError::PilotNotAdmitted);
        }
    }
    state
}

pub fn is_stellar_account(address: &Address) -> bool {
    let mut strkey = [0; 56];
    address.to_string().copy_into_slice(&mut strkey);
    strkey[0] == b'G'
}

pub fn require_unfrozen(e: &Env, from: &Address, to: &Address) {
    let state = policy(e);
    if state.frozen.contains(from) || state.frozen.contains(to) {
        panic_with_error!(e, TokenError::PilotFrozen);
    }
}

pub fn require_guardians(e: &Env, state: &PilotPolicy, first: &Address, second: &Address) {
    if first == second || !state.guardians.contains(first) || !state.guardians.contains(second) {
        panic_with_error!(e, TokenError::InvalidGuardians);
    }
    first.require_auth();
    second.require_auth();
}

pub fn check_cap(e: &Env, cap: i128) {
    if !(0..=HARD_POOL_CAP).contains(&cap) {
        panic_with_error!(e, TokenError::InvalidCap);
    }
}

pub fn set_business_cap(e: &Env, id: u32, cap: i128) {
    check_cap(e, cap);
    let mut state = policy(e);
    if !state.business_caps.contains_key(id) && state.business_caps.len() >= MAX_PILOT_BUSINESSES {
        panic_with_error!(e, TokenError::PilotCapacity);
    }
    state.business_caps.set(id, cap);
    store(e, &state);
    BusinessCapChanged {
        auditor_id: id,
        cap,
    }
    .publish(e);
}

pub fn business_deposits(e: &Env) -> Map<u32, i128> {
    e.storage()
        .instance()
        .get(&PilotKey::BusinessDeposits)
        .unwrap_or_else(|| Map::new(e))
}

pub fn reserve_deposit(e: &Env, state: &PilotPolicy, to: &Address, amount: i128) -> Result<(), DepositReceipt> {
    if amount < 0 {
        panic_with_error!(e, ConfidentialTokenError::NegativeAmount);
    }
    let Some(cap) = state.cap else {
        return Err(DepositReceipt::PoolCapUnset);
    };
    let asset = token::TokenClient::new(e, &confidential::get_underlying_asset(e));
    if asset.decimals() != USDC_DECIMALS {
        panic_with_error!(e, TokenError::WrongDecimals);
    }
    let reserve = asset.balance(&e.current_contract_address());
    if reserve < 0 || reserve > cap || amount > cap - reserve {
        return Err(DepositReceipt::PoolCapExceeded);
    }
    let auditor_id = confidential::get_account(e, to).auditor_id;
    let mut totals = business_deposits(e);
    let prior = totals.get(auditor_id).unwrap_or_default();
    let business_cap = state
        .business_caps
        .get(auditor_id)
        .unwrap_or(DEFAULT_BUSINESS_CAP);
    if prior > business_cap || amount > business_cap - prior {
        return Err(DepositReceipt::BusinessCapExceeded);
    }
    if amount != 0 {
        if !totals.contains_key(auditor_id) && totals.len() >= MAX_PILOT_BUSINESSES {
            panic_with_error!(e, TokenError::PilotCapacity);
        }
        totals.set(auditor_id, prior + amount);
        e.storage()
            .instance()
            .set(&PilotKey::BusinessDeposits, &totals);
    }
    Ok(())
}
