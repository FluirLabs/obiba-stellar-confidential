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
    NotRegistrar = 3432,
    PointInUse = 3433,
    NotLedger = 3434,
    NotComplianceRegistrar = 3435,
    RoleConflict = 3436,
    ComplianceKeyExists = 3437,
    NoComplianceKey = 3438,
    AccountMismatch = 3439,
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
    Registrar,
    Owner(u32),
    Point(BytesN<64>),
    Ledger,
    ComplianceRegistrar,
    Compliance(u32),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ComplianceRecord {
    pub point: Option<BytesN<64>>,
    pub version: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ComplianceKeyChanged {
    #[topic]
    pub auditor_id: u32,
    pub version: u32,
    pub point: Option<BytesN<64>>,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerSet {
    pub ledger: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ComplianceRegistrarChanged {
    pub registrar: Address,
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

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditorRegistrarChanged {
    pub registrar: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountKeyAdded {
    #[topic]
    pub auditor_id: u32,
    pub account: Address,
}

#[contract]
pub struct ConfidentialAuditorContract;

#[contractimpl]
impl ConfidentialAuditorContract {
    pub fn __constructor(e: &Env, governor: Address, auditor_id: u32, point: BytesN<64>) {
        e.storage()
            .instance()
            .set(&AuditorContractKey::Governor, &governor);
        claim_point(e, &point);
        auditor::register_key(e, auditor_id, &point);
        record(e, auditor_id, &point);
    }

    pub fn registrar(e: &Env) -> Option<Address> {
        e.storage().instance().get(&AuditorContractKey::Registrar)
    }

    pub fn set_registrar(e: &Env, registrar: Address, operator: Address) {
        require_governor(e, &operator);
        if Self::compliance_registrar(e) == Some(registrar.clone()) {
            panic_with_error!(e, AuditorContractError::RoleConflict);
        }
        e.storage()
            .instance()
            .set(&AuditorContractKey::Registrar, &registrar);
        AuditorRegistrarChanged { registrar }.publish(e);
    }

    pub fn add_account_key(e: &Env, auditor_id: u32, point: BytesN<64>, account: Address, registrar: Address) {
        if Self::registrar(e) != Some(registrar.clone()) {
            panic_with_error!(e, AuditorContractError::NotRegistrar);
        }
        registrar.require_auth();
        claim_point(e, &point);
        auditor::register_key(e, auditor_id, &point);
        record(e, auditor_id, &point);
        let key = AuditorContractKey::Owner(auditor_id);
        e.storage().persistent().set(&key, &account);
        e.storage()
            .persistent()
            .extend_ttl(&key, AUDITOR_KEY_TTL_THRESHOLD, AUDITOR_KEY_EXTEND_AMOUNT);
        AccountKeyAdded { auditor_id, account }.publish(e);
    }

    pub fn account_of(e: &Env, auditor_id: u32) -> Option<Address> {
        let key = AuditorContractKey::Owner(auditor_id);
        let owner: Option<Address> = e.storage().persistent().get(&key);
        if owner.is_some() {
            e.storage()
                .persistent()
                .extend_ttl(&key, AUDITOR_KEY_TTL_THRESHOLD, AUDITOR_KEY_EXTEND_AMOUNT);
        }
        owner
    }

    pub fn ledger(e: &Env) -> Option<Address> {
        e.storage().instance().get(&AuditorContractKey::Ledger)
    }

    pub fn set_ledger(e: &Env, ledger: Address, operator: Address) {
        require_governor(e, &operator);
        e.storage().instance().set(&AuditorContractKey::Ledger, &ledger);
        LedgerSet { ledger }.publish(e);
    }

    pub fn claim_account_keys(e: &Env, spending: BytesN<64>, viewing: BytesN<64>) {
        let Some(ledger) = Self::ledger(e) else {
            panic_with_error!(e, AuditorContractError::NotLedger);
        };
        ledger.require_auth();
        claim_point(e, &spending);
        claim_point(e, &viewing);
    }

    pub fn point_in_use(e: &Env, point: BytesN<64>) -> bool {
        e.storage().persistent().has(&AuditorContractKey::Point(point))
    }

    pub fn compliance_registrar(e: &Env) -> Option<Address> {
        e.storage().instance().get(&AuditorContractKey::ComplianceRegistrar)
    }

    pub fn set_compliance_registrar(e: &Env, registrar: Address, operator: Address) {
        require_governor(e, &operator);
        if Self::registrar(e) == Some(registrar.clone()) {
            panic_with_error!(e, AuditorContractError::RoleConflict);
        }
        e.storage()
            .instance()
            .set(&AuditorContractKey::ComplianceRegistrar, &registrar);
        ComplianceRegistrarChanged { registrar }.publish(e);
    }

    pub fn add_compliance_key(e: &Env, auditor_id: u32, point: BytesN<64>, account: Address, registrar: Address) {
        if Self::compliance_registrar(e) != Some(registrar.clone()) {
            panic_with_error!(e, AuditorContractError::NotComplianceRegistrar);
        }
        registrar.require_auth();
        if Self::account_of(e, auditor_id) != Some(account) {
            panic_with_error!(e, AuditorContractError::AccountMismatch);
        }
        if compliance_record(e, auditor_id).is_some() {
            panic_with_error!(e, AuditorContractError::ComplianceKeyExists);
        }
        set_compliance(e, auditor_id, Some(point), 0);
    }

    pub fn rotate_compliance_key(e: &Env, auditor_id: u32, point: BytesN<64>, operator: Address) {
        require_governor(e, &operator);
        let Some(record) = compliance_record(e, auditor_id) else {
            panic_with_error!(e, AuditorContractError::NoComplianceKey);
        };
        set_compliance(e, auditor_id, Some(point), record.version + 1);
    }

    pub fn revoke_compliance_key(e: &Env, auditor_id: u32, caller: Address) {
        if caller != Self::governor(e) && Self::compliance_registrar(e) != Some(caller.clone()) {
            panic_with_error!(e, AuditorContractError::NotComplianceRegistrar);
        }
        caller.require_auth();
        let Some(record) = compliance_record(e, auditor_id) else {
            panic_with_error!(e, AuditorContractError::NoComplianceKey);
        };
        if record.point.is_none() {
            panic_with_error!(e, AuditorContractError::NoComplianceKey);
        }
        set_compliance(e, auditor_id, None, record.version + 1);
    }

    pub fn compliance_key(e: &Env, auditor_id: u32) -> Option<BytesN<64>> {
        compliance_record(e, auditor_id).and_then(|record| record.point)
    }

    pub fn compliance_record(e: &Env, auditor_id: u32) -> Option<ComplianceRecord> {
        compliance_record(e, auditor_id)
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
        claim_point(e, &point);
        auditor::register_key(e, auditor_id, &point);
        record(e, auditor_id, &point);
    }

    fn rotate_key(e: &Env, auditor_id: u32, new_point: BytesN<64>, operator: Address) {
        require_governor(e, &operator);
        claim_point(e, &new_point);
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

fn compliance_record(e: &Env, auditor_id: u32) -> Option<ComplianceRecord> {
    let key = AuditorContractKey::Compliance(auditor_id);
    let record: Option<ComplianceRecord> = e.storage().persistent().get(&key);
    if record.is_some() {
        e.storage()
            .persistent()
            .extend_ttl(&key, AUDITOR_KEY_TTL_THRESHOLD, AUDITOR_KEY_EXTEND_AMOUNT);
    }
    record
}

fn set_compliance(e: &Env, auditor_id: u32, point: Option<BytesN<64>>, version: u32) {
    if let Some(p) = &point {
        auditor::validate_point(e, p);
        claim_point(e, p);
    }
    let key = AuditorContractKey::Compliance(auditor_id);
    e.storage().persistent().set(
        &key,
        &ComplianceRecord {
            point: point.clone(),
            version,
        },
    );
    e.storage()
        .persistent()
        .extend_ttl(&key, AUDITOR_KEY_TTL_THRESHOLD, AUDITOR_KEY_EXTEND_AMOUNT);
    ComplianceKeyChanged {
        auditor_id,
        version,
        point,
    }
    .publish(e);
}

fn claim_point(e: &Env, point: &BytesN<64>) {
    let key = AuditorContractKey::Point(point.clone());
    if e.storage().persistent().has(&key) {
        panic_with_error!(e, AuditorContractError::PointInUse);
    }
    e.storage().persistent().set(&key, &());
    e.storage()
        .persistent()
        .extend_ttl(&key, AUDITOR_KEY_TTL_THRESHOLD, AUDITOR_KEY_EXTEND_AMOUNT);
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
