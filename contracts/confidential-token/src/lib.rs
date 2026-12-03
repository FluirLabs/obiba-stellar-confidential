#![no_std]

mod contract;
mod groups;
mod halt;
mod pilot;

#[cfg(test)]
mod test;

pub use groups::{
    ExitReservation, GroupRecord, Membership, OutflowLimits, OutflowScope, PoolAccounting, BUCKET_LEDGERS,
    DEFAULT_GROUP_DAILY_OUTFLOW, DEFAULT_POOL_DAILY_OUTFLOW, LEDGERS_PER_DAY, MAX_ALLOWANCE_LEDGERS, MAX_OUTFLOW_LIMIT,
    MAX_RESERVATION_LEDGERS, WINDOW_BUCKETS,
};
pub use halt::{
    ActiveHalt, HaltConfig, HaltStatus, DEFAULT_HALT_BUDGET, DEFAULT_HALT_MIN_HOLD, DEFAULT_HALT_WINDOW, HALT_PERIOD,
    MAX_HALT_BUDGET, MAX_HALT_HOLD, MIN_HALT_HOLD, MIN_HALT_WINDOW,
};
pub use pilot::{
    DepositReceipt, PilotPolicy, DEFAULT_BUSINESS_CAP, HARD_POOL_CAP, INITIAL_POOL_CAP, USDC_DECIMALS, USDC_UNIT,
};

pub use contract::{
    ObibaConfidentialToken, ObibaConfidentialTokenClient, RegistrationAllowed, TokenError,
};
