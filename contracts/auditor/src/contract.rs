use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, panic_with_error, Address,
    BytesN, Env, Vec,
};
use stellar_confidential::auditor::{
    storage as auditor, ConfidentialAuditor, AUDITOR_KEY_EXTEND_AMOUNT, AUDITOR_KEY_TTL_THRESHOLD,
};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum AuditorContractError {
    NotGovernor = 3430,
    NoKeyHistory = 3431,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyRecord {
    pub point: BytesN<64>,
    pub from_ledger: u32,
}

#[contracttype]
enum AuditorContractKey {
    Governor,
    History(u32),
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditorKeyChanged {
    #[topic]
    pub auditor_id: u32,
    pub version: u32,
    pub point: BytesN<64>,
    pub from_ledger: u32,
}

#[contract]
pub struct ConfidentialAuditorContract;

#[contractimpl]
impl ConfidentialAuditorContract {
    pub fn __constructor(e: &Env, governor: Address, auditor_id: u32, point: BytesN<64>) {
        e.storage()
            .instance()
            .set(&AuditorContractKey::Governor, &governor);
        auditor::register_key(e, auditor_id, &point);
        record(e, auditor_id, &point);
    }

    pub fn governor(e: &Env) -> Address {
        e.storage()
            .instance()
            .get(&AuditorContractKey::Governor)
            .unwrap()
    }

    pub fn key_history(e: &Env, auditor_id: u32) -> Vec<KeyRecord> {
        let key = AuditorContractKey::History(auditor_id);
        let history: Vec<KeyRecord> = e
            .storage()
            .persistent()
            .get(&key)
            .unwrap_or_else(|| panic_with_error!(e, AuditorContractError::NoKeyHistory));
        e.storage().persistent().extend_ttl(
            &key,
            AUDITOR_KEY_TTL_THRESHOLD,
            AUDITOR_KEY_EXTEND_AMOUNT,
        );
        history
    }
}

#[contractimpl(contracttrait)]
impl ConfidentialAuditor for ConfidentialAuditorContract {
    fn register_key(e: &Env, auditor_id: u32, point: BytesN<64>, operator: Address) {
        require_governor(e, &operator);
        auditor::register_key(e, auditor_id, &point);
        record(e, auditor_id, &point);
    }

    fn rotate_key(e: &Env, auditor_id: u32, new_point: BytesN<64>, operator: Address) {
        require_governor(e, &operator);
        auditor::rotate_key(e, auditor_id, &new_point);
        record(e, auditor_id, &new_point);
    }
}

fn require_governor(e: &Env, operator: &Address) {
    if *operator != ConfidentialAuditorContract::governor(e) {
        panic_with_error!(e, AuditorContractError::NotGovernor);
    }
    operator.require_auth();
}

fn record(e: &Env, auditor_id: u32, point: &BytesN<64>) {
    let key = AuditorContractKey::History(auditor_id);
    let mut history: Vec<KeyRecord> = e
        .storage()
        .persistent()
        .get(&key)
        .unwrap_or_else(|| Vec::new(e));
    let from_ledger = e.ledger().sequence();
    history.push_back(KeyRecord {
        point: point.clone(),
        from_ledger,
    });
    e.storage().persistent().set(&key, &history);
    e.storage()
        .persistent()
        .extend_ttl(&key, AUDITOR_KEY_TTL_THRESHOLD, AUDITOR_KEY_EXTEND_AMOUNT);
    AuditorKeyChanged {
        auditor_id,
        version: history.len() - 1,
        point: point.clone(),
        from_ledger,
    }
    .publish(e);
}
