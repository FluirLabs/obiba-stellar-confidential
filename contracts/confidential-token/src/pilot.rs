use soroban_sdk::{contractevent, contracttype, panic_with_error, token, Address, Env, Map, Vec};
use stellar_confidential::{storage as confidential, ConfidentialTokenError};

use crate::contract::TokenError;

pub const USDC_DECIMALS: u32 = 7;
pub const USDC_UNIT: i128 = 10_000_000;
pub const HARD_POOL_CAP: i128 = 100_000 * USDC_UNIT;
pub const INITIAL_POOL_CAP: i128 = 5_000 * USDC_UNIT;
const MAX_PILOT_ACCOUNTS: u32 = 128;

#[contracttype]
enum PilotKey {
    Policy,
    BusinessDeposits,
    Settings,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
struct LegacyPilotPolicy {
    cap: Option<i128>,
    paused: bool,
    guardians: Vec<Address>,
    admitted: Vec<Address>,
    frozen: Vec<Address>,
    business_caps: Map<u32, i128>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PilotPolicy {
    pub cap: Option<i128>,
    pub paused: bool,
    pub guardians: Vec<Address>,
    pub admitted: Vec<Address>,
    pub frozen: Vec<Address>,
}

#[contractevent]
pub struct CapChanged {
    pub cap: i128,
}

#[contractevent]
pub struct LegacyPilotStateRetired {}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DepositReceipt {
    Deposited,
    PoolCapUnset,
    PoolCapExceeded,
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
    let instance = e.storage().instance();
    if let Some(current) = instance.get(&PilotKey::Settings) {
        return current;
    }
    match instance.get::<_, LegacyPilotPolicy>(&PilotKey::Policy) {
        Some(old) => PilotPolicy {
            cap: old.cap,
            paused: old.paused,
            guardians: old.guardians,
            admitted: old.admitted,
            frozen: old.frozen,
        },
        None => PilotPolicy {
            cap: None,
            paused: false,
            guardians: Vec::new(e),
            admitted: Vec::new(e),
            frozen: Vec::new(e),
        },
    }
}

pub fn store(e: &Env, value: &PilotPolicy) {
    e.storage().instance().set(&PilotKey::Settings, value);
    remove_legacy(e);
}

fn remove_legacy(e: &Env) -> bool {
    let instance = e.storage().instance();
    let present = instance.has(&PilotKey::Policy) || instance.has(&PilotKey::BusinessDeposits);
    instance.remove(&PilotKey::Policy);
    instance.remove(&PilotKey::BusinessDeposits);
    present
}

#[cfg(test)]
pub fn plant_legacy(e: &Env) {
    let current = policy(e);
    let mut caps = Map::new(e);
    caps.set(7u32, 123_456_789i128);
    let mut totals = Map::new(e);
    totals.set(7u32, 987_654_321i128);
    let instance = e.storage().instance();
    instance.remove(&PilotKey::Settings);
    instance.set(
        &PilotKey::Policy,
        &LegacyPilotPolicy {
            cap: current.cap,
            paused: current.paused,
            guardians: current.guardians,
            admitted: current.admitted,
            frozen: current.frozen,
            business_caps: caps,
        },
    );
    instance.set(&PilotKey::BusinessDeposits, &totals);
}

pub fn retire_legacy(e: &Env) {
    let current = policy(e);
    e.storage().instance().set(&PilotKey::Settings, &current);
    if remove_legacy(e) {
        LegacyPilotStateRetired {}.publish(e);
    }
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

pub fn reserve_deposit(e: &Env, state: &PilotPolicy, amount: i128) -> Result<(), DepositReceipt> {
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
    Ok(())
}
