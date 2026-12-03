use soroban_sdk::{contractevent, contracttype, panic_with_error, Address, Env, Vec};

use crate::contract::TokenError;
use crate::pilot::PilotPolicy;

pub const HALT_PERIOD: u32 = 120_960;
pub const DEFAULT_HALT_WINDOW: u32 = 17_280;
pub const DEFAULT_HALT_MIN_HOLD: u32 = 1_440;
pub const DEFAULT_HALT_BUDGET: u32 = 51_840;
pub const MIN_HALT_WINDOW: u32 = 720;
pub const MIN_HALT_HOLD: u32 = 360;
pub const MAX_HALT_HOLD: u32 = 4_320;
pub const MAX_HALT_BUDGET: u32 = HALT_PERIOD / 2;

#[contracttype]
enum HaltKey {
    HaltSettings,
    ActiveHalt,
    PastHalts,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HaltConfig {
    pub window: u32,
    pub min_hold: u32,
    pub budget: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveHalt {
    pub start: u32,
    pub expiry: u32,
    pub initiator: Option<Address>,
    pub initiator_index: Option<u32>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HaltStatus {
    pub halted: bool,
    pub recorded: bool,
    pub start: u32,
    pub expiry: u32,
    pub initiator_index: Option<u32>,
    pub timelock_owned: bool,
    pub config: HaltConfig,
    pub used_in_period: u32,
}

#[contractevent]
pub struct Halted {
    pub expiry_ledger: u32,
    pub initiator_index: Option<u32>,
}

#[contractevent]
pub struct HaltExpired {
    pub expiry_ledger: u32,
}

#[contractevent]
pub struct HaltLifted {
    pub lifter_index: Option<u32>,
}

#[contractevent]
pub struct HaltExtended {
    pub expiry_ledger: u32,
}

#[contractevent]
pub struct HaltConfigChanged {
    pub window: u32,
    pub min_hold: u32,
    pub budget: u32,
}

pub fn config(e: &Env) -> HaltConfig {
    e.storage()
        .instance()
        .get(&HaltKey::HaltSettings)
        .unwrap_or(HaltConfig {
            window: DEFAULT_HALT_WINDOW,
            min_hold: DEFAULT_HALT_MIN_HOLD,
            budget: DEFAULT_HALT_BUDGET,
        })
}

pub fn set_config(e: &Env, value: &HaltConfig) {
    if value.window < MIN_HALT_WINDOW
        || value.window > value.budget
        || value.budget > MAX_HALT_BUDGET
        || value.min_hold < MIN_HALT_HOLD
        || value.min_hold > MAX_HALT_HOLD
        || value.min_hold >= value.window
    {
        panic_with_error!(e, TokenError::InvalidHaltConfig);
    }
    e.storage().instance().set(&HaltKey::HaltSettings, value);
    HaltConfigChanged {
        window: value.window,
        min_hold: value.min_hold,
        budget: value.budget,
    }
    .publish(e);
}

fn active(e: &Env) -> Option<ActiveHalt> {
    e.storage().instance().get(&HaltKey::ActiveHalt)
}

fn history(e: &Env) -> Vec<(u32, u32)> {
    e.storage()
        .instance()
        .get(&HaltKey::PastHalts)
        .unwrap_or_else(|| Vec::new(e))
}

pub fn is_halted(e: &Env) -> bool {
    active(e).is_some_and(|halt| e.ledger().sequence() < halt.expiry)
}

pub fn require_not_halted(e: &Env) {
    if is_halted(e) {
        panic_with_error!(e, TokenError::Halted);
    }
}

fn used(intervals: &Vec<(u32, u32)>, from: u32, to: u32) -> u32 {
    let mut total = 0u32;
    for (start, end) in intervals.iter() {
        let lo = start.max(from);
        let hi = end.min(to);
        if hi > lo {
            total = total.saturating_add(hi - lo);
        }
    }
    total
}

fn close(e: &Env, halt: &ActiveHalt, end: u32) {
    let now = e.ledger().sequence();
    let floor = now.saturating_sub(HALT_PERIOD);
    let mut kept = Vec::new(e);
    for (start, stop) in history(e).iter() {
        if stop > floor {
            kept.push_back((start, stop));
        }
    }
    if end > halt.start {
        kept.push_back((halt.start, end));
    }
    e.storage().instance().set(&HaltKey::PastHalts, &kept);
    e.storage().instance().remove(&HaltKey::ActiveHalt);
}

pub fn settle(e: &Env) -> bool {
    match active(e) {
        Some(halt) if e.ledger().sequence() >= halt.expiry => {
            close(e, &halt, halt.expiry);
            HaltExpired {
                expiry_ledger: halt.expiry,
            }
            .publish(e);
            true
        }
        _ => false,
    }
}

pub fn status(e: &Env) -> HaltStatus {
    let now = e.ledger().sequence();
    let current = active(e);
    let mut intervals = history(e);
    if let Some(halt) = &current {
        intervals.push_back((halt.start, halt.expiry.min(now)));
    }
    HaltStatus {
        halted: current.as_ref().is_some_and(|halt| now < halt.expiry),
        recorded: current.is_some(),
        start: current.as_ref().map_or(0, |halt| halt.start),
        expiry: current.as_ref().map_or(0, |halt| halt.expiry),
        initiator_index: current.as_ref().and_then(|halt| halt.initiator_index),
        timelock_owned: current.as_ref().is_some_and(|halt| halt.initiator.is_none()),
        config: config(e),
        used_in_period: used(&intervals, now.saturating_sub(HALT_PERIOD), now),
    }
}

fn guardian_index(state: &PilotPolicy, who: &Address) -> Option<u32> {
    state.guardians.first_index_of(who)
}

pub fn halt_by_guardian(e: &Env, state: &PilotPolicy, guardian: &Address) {
    let Some(index) = guardian_index(state, guardian) else {
        panic_with_error!(e, TokenError::InvalidGuardians);
    };
    guardian.require_auth();
    settle(e);
    if active(e).is_some() {
        panic_with_error!(e, TokenError::HaltActive);
    }
    let cfg = config(e);
    let now = e.ledger().sequence();
    let from = now.saturating_add(cfg.window).saturating_sub(HALT_PERIOD);
    if used(&history(e), from, now).saturating_add(cfg.window) > cfg.budget {
        panic_with_error!(e, TokenError::HaltBudgetExceeded);
    }
    start(e, now, now + cfg.window, Some(guardian.clone()), Some(index));
}

pub fn halt_by_timelock(e: &Env, ledgers: u32) {
    if ledgers == 0 || ledgers > HALT_PERIOD {
        panic_with_error!(e, TokenError::InvalidHaltConfig);
    }
    settle(e);
    if active(e).is_some() {
        panic_with_error!(e, TokenError::HaltActive);
    }
    let now = e.ledger().sequence();
    start(e, now, now + ledgers, None, None);
}

fn start(e: &Env, now: u32, expiry: u32, initiator: Option<Address>, initiator_index: Option<u32>) {
    e.storage().instance().set(
        &HaltKey::ActiveHalt,
        &ActiveHalt {
            start: now,
            expiry,
            initiator,
            initiator_index,
        },
    );
    Halted {
        expiry_ledger: expiry,
        initiator_index,
    }
    .publish(e);
}

fn require_active_halt(e: &Env) -> ActiveHalt {
    settle(e);
    match active(e) {
        Some(halt) => halt,
        None => panic_with_error!(e, TokenError::NotHalted),
    }
}

pub fn extend_by_timelock(e: &Env, expiry: u32) {
    let mut halt = require_active_halt(e);
    let now = e.ledger().sequence();
    if expiry <= halt.expiry || expiry - now > HALT_PERIOD {
        panic_with_error!(e, TokenError::InvalidHaltConfig);
    }
    halt.expiry = expiry;
    halt.initiator = None;
    halt.initiator_index = None;
    e.storage().instance().set(&HaltKey::ActiveHalt, &halt);
    HaltExtended {
        expiry_ledger: expiry,
    }
    .publish(e);
}

pub fn lift_by_timelock(e: &Env) {
    let halt = require_active_halt(e);
    close(e, &halt, e.ledger().sequence());
    HaltLifted { lifter_index: None }.publish(e);
}

pub fn lift_by_guardian(e: &Env, state: &PilotPolicy, guardian: &Address) {
    let Some(index) = guardian_index(state, guardian) else {
        panic_with_error!(e, TokenError::InvalidGuardians);
    };
    guardian.require_auth();
    let halt = require_active_halt(e);
    let Some(initiator) = &halt.initiator else {
        panic_with_error!(e, TokenError::HaltOwnedByTimelock);
    };
    if initiator == guardian {
        panic_with_error!(e, TokenError::InitiatorCannotLift);
    }
    let now = e.ledger().sequence();
    if now < halt.start.saturating_add(config(e).min_hold) {
        panic_with_error!(e, TokenError::HaltHoldNotMet);
    }
    close(e, &halt, now);
    HaltLifted {
        lifter_index: Some(index),
    }
    .publish(e);
}
