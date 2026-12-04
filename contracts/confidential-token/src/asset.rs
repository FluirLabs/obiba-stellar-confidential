use soroban_sdk::{contractevent, contracttype, panic_with_error, Address, Env};

use crate::contract::TokenError;

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum AssetStatus {
    Active = 0,
    DepositsPaused = 1,
    ExitOnly = 2,
    Restricted = 3,
}

#[derive(Copy, Clone)]
pub enum AssetOp {
    Register,
    Deposit,
    Internal,
    Exit,
}

#[contracttype]
enum AssetKey {
    Status,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssetStatusChanged {
    pub old: AssetStatus,
    pub new: AssetStatus,
    pub by: Address,
}

pub fn status(e: &Env) -> AssetStatus {
    e.storage()
        .instance()
        .get(&AssetKey::Status)
        .unwrap_or(AssetStatus::Active)
}

pub fn set(e: &Env, new: AssetStatus, by: &Address) {
    let old = status(e);
    if old == new {
        return;
    }
    e.storage().instance().set(&AssetKey::Status, &new);
    AssetStatusChanged {
        old,
        new,
        by: by.clone(),
    }
    .publish(e);
}

pub fn allows(status: AssetStatus, op: AssetOp) -> bool {
    match op {
        AssetOp::Deposit => status == AssetStatus::Active,
        AssetOp::Register | AssetOp::Internal => {
            matches!(status, AssetStatus::Active | AssetStatus::DepositsPaused)
        }
        AssetOp::Exit => status != AssetStatus::Restricted,
    }
}

pub fn require(e: &Env, op: AssetOp) {
    if !allows(status(e), op) {
        panic_with_error!(e, TokenError::AssetRestricted);
    }
}
