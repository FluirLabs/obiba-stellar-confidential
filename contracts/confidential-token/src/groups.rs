use soroban_sdk::{contractevent, contracttype, panic_with_error, token, Address, BytesN, Env, Vec};
use stellar_confidential::storage as confidential;

use crate::contract::TokenError;
use crate::pilot::{HARD_POOL_CAP, USDC_UNIT};

pub const LEDGERS_PER_DAY: u32 = 17_280;
pub const BUCKET_LEDGERS: u32 = 720;
pub const WINDOW_BUCKETS: u32 = 25;
pub const DEFAULT_POOL_DAILY_OUTFLOW: i128 = 70_000 * USDC_UNIT;
pub const DEFAULT_GROUP_DAILY_OUTFLOW: i128 = 35_000 * USDC_UNIT;
pub const MAX_OUTFLOW_LIMIT: i128 = HARD_POOL_CAP;
pub const MAX_ALLOWANCE_LEDGERS: u32 = 30 * LEDGERS_PER_DAY;
pub const MAX_RESERVATION_LEDGERS: u32 = LEDGERS_PER_DAY;
const KEEP: u32 = 30 * LEDGERS_PER_DAY;
const KEEP_THRESHOLD: u32 = KEEP - LEDGERS_PER_DAY;

#[contracttype]
enum GroupKey {
    GroupRecord(u32),
    GroupMember(Address),
    GroupFlows(u32),
    PoolFlows,
    CreditedTotal,
    OutflowLimits,
    GroupsReady,
    MembershipGrant(u32, BytesN<32>),
    MembershipAllowance(Address),
    ExitReservation(Address),
    AssetGroup,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupRecord {
    pub owner: Address,
    pub net: i128,
    pub gross_deposits: i128,
    pub gross_outflow: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Membership {
    pub auditor_id: u32,
    pub group_id: u32,
    pub expiry_ledger: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutflowLimits {
    pub pool_daily: Option<i128>,
    pub group_daily: Option<i128>,
}

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutflowScope {
    Pool,
    Group,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExitReservation {
    pub amount: i128,
    pub group_id: u32,
    pub bucket: u32,
    pub expiry_ledger: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolAccounting {
    pub reserve: i128,
    pub credited: i128,
    pub surplus: i128,
    pub ready: bool,
}

#[contractevent]
pub struct GroupCreated {
    #[topic]
    pub group_id: u32,
}

#[contractevent]
pub struct MemberAssigned {
    #[topic]
    pub group_id: u32,
}

#[contractevent]
pub struct OutflowLimitChanged {
    pub scope: OutflowScope,
    pub limit: i128,
}

#[contractevent]
pub struct ExitReserved {
    #[topic]
    pub group_id: u32,
    pub expiry_ledger: u32,
}

#[contractevent]
pub struct ExitReleased {
    #[topic]
    pub group_id: u32,
}

#[contractevent]
pub struct OpeningBalanceSet {
    #[topic]
    pub group_id: u32,
}

#[contractevent]
pub struct GroupWrittenDown {
    #[topic]
    pub group_id: u32,
}

#[contractevent]
pub struct GroupsOpened {}

fn keep(e: &Env, key: &GroupKey) {
    e.storage().persistent().extend_ttl(key, KEEP_THRESHOLD, KEEP);
}

fn now(e: &Env) -> u32 {
    e.ledger().sequence()
}

pub fn bucket_of(ledger: u32) -> u32 {
    ledger / BUCKET_LEDGERS
}

pub fn ready(e: &Env) -> bool {
    e.storage().instance().get(&GroupKey::GroupsReady).unwrap_or(false)
}

pub fn initialize(e: &Env) {
    e.storage().instance().set(&GroupKey::GroupsReady, &true);
    e.storage().instance().set(
        &GroupKey::OutflowLimits,
        &OutflowLimits {
            pool_daily: Some(DEFAULT_POOL_DAILY_OUTFLOW),
            group_daily: Some(DEFAULT_GROUP_DAILY_OUTFLOW),
        },
    );
}

pub fn require_ready(e: &Env) {
    if !ready(e) {
        panic_with_error!(e, TokenError::MigrationPending);
    }
}

pub fn record(e: &Env, group_id: u32) -> Option<GroupRecord> {
    let key = GroupKey::GroupRecord(group_id);
    let value: Option<GroupRecord> = e.storage().persistent().get(&key);
    if value.is_some() {
        keep(e, &key);
    }
    value
}

fn require_record(e: &Env, group_id: u32) -> GroupRecord {
    match record(e, group_id) {
        Some(value) => value,
        None => panic_with_error!(e, TokenError::UnknownGroup),
    }
}

fn store_record(e: &Env, group_id: u32, value: &GroupRecord) {
    let key = GroupKey::GroupRecord(group_id);
    e.storage().persistent().set(&key, value);
    keep(e, &key);
}

pub fn asset_group(e: &Env) -> Option<u32> {
    e.storage().instance().get(&GroupKey::AssetGroup)
}

pub fn create_group(e: &Env, group_id: u32, owner: &Address) {
    if record(e, group_id).is_some() {
        panic_with_error!(e, TokenError::GroupExists);
    }
    if asset_group(e).is_some() {
        panic_with_error!(e, TokenError::OneGroupPerAsset);
    }
    e.storage().instance().set(&GroupKey::AssetGroup, &group_id);
    store_record(
        e,
        group_id,
        &GroupRecord {
            owner: owner.clone(),
            net: 0,
            gross_deposits: 0,
            gross_outflow: 0,
        },
    );
    GroupCreated { group_id }.publish(e);
}

pub fn group_of(e: &Env, account: &Address) -> Option<u32> {
    let key = GroupKey::GroupMember(account.clone());
    let value: Option<u32> = e.storage().persistent().get(&key);
    if value.is_some() {
        keep(e, &key);
    }
    value
}

pub fn require_group(e: &Env, account: &Address) -> u32 {
    match group_of(e, account) {
        Some(group_id) => group_id,
        None => panic_with_error!(e, TokenError::GroupNotAssigned),
    }
}

pub fn assign(e: &Env, account: &Address, group_id: u32) {
    require_record(e, group_id);
    if group_of(e, account).is_some() {
        panic_with_error!(e, TokenError::GroupAlreadyAssigned);
    }
    let key = GroupKey::GroupMember(account.clone());
    e.storage().persistent().set(&key, &group_id);
    keep(e, &key);
    MemberAssigned { group_id }.publish(e);
}

pub fn require_same_group(e: &Env, accounts: &[&Address]) {
    let first = require_group(e, accounts[0]);
    for account in &accounts[1..] {
        if require_group(e, account) != first {
            panic_with_error!(e, TokenError::CrossGroup);
        }
    }
}

pub fn grant_membership(
    e: &Env,
    account: &Address,
    owner: &Address,
    grant_id: &BytesN<32>,
    membership: &Membership,
) {
    let group = require_record(e, membership.group_id);
    if group.owner != *owner {
        panic_with_error!(e, TokenError::NotGroupOwner);
    }
    owner.require_auth();
    let at = now(e);
    if membership.expiry_ledger <= at || membership.expiry_ledger - at > MAX_ALLOWANCE_LEDGERS {
        panic_with_error!(e, TokenError::AllowanceExpired);
    }
    let grant = GroupKey::MembershipGrant(membership.group_id, grant_id.clone());
    if e.storage().persistent().has(&grant) {
        panic_with_error!(e, TokenError::GrantUsed);
    }
    e.storage().persistent().set(&grant, &true);
    keep(e, &grant);
    let key = GroupKey::MembershipAllowance(account.clone());
    e.storage().persistent().set(&key, membership);
    keep(e, &key);
}

pub fn membership_allowance(e: &Env, account: &Address) -> Option<Membership> {
    e.storage()
        .persistent()
        .get(&GroupKey::MembershipAllowance(account.clone()))
}

pub fn remove_membership_allowance(e: &Env, account: &Address) {
    e.storage()
        .persistent()
        .remove(&GroupKey::MembershipAllowance(account.clone()));
}

pub fn consume_membership(e: &Env, account: &Address, auditor_id: u32) -> u32 {
    let Some(allowed) = membership_allowance(e, account) else {
        panic_with_error!(e, TokenError::RegistrationNotAllowed);
    };
    if allowed.auditor_id != auditor_id {
        panic_with_error!(e, TokenError::WrongAuditorId);
    }
    if allowed.expiry_ledger < now(e) {
        panic_with_error!(e, TokenError::AllowanceExpired);
    }
    remove_membership_allowance(e, account);
    allowed.group_id
}

pub fn credited(e: &Env) -> i128 {
    e.storage().instance().get(&GroupKey::CreditedTotal).unwrap_or(0)
}

fn set_credited(e: &Env, value: i128) {
    if value < 0 {
        panic_with_error!(e, TokenError::AccountingInvariant);
    }
    e.storage().instance().set(&GroupKey::CreditedTotal, &value);
}

fn reserve(e: &Env) -> i128 {
    token::TokenClient::new(e, &confidential::get_underlying_asset(e)).balance(&e.current_contract_address())
}

pub fn accounting(e: &Env) -> PoolAccounting {
    let reserve = reserve(e);
    let credited = credited(e);
    PoolAccounting {
        reserve,
        credited,
        surplus: reserve - credited,
        ready: ready(e),
    }
}

pub fn require_no_deficit(e: &Env) {
    if reserve(e) < credited(e) {
        panic_with_error!(e, TokenError::ReserveDeficit);
    }
}

fn checked(e: &Env, value: Option<i128>) -> i128 {
    match value {
        Some(v) => v,
        None => panic_with_error!(e, TokenError::AccountingInvariant),
    }
}

pub fn credit(e: &Env, account: &Address, amount: i128) {
    require_ready(e);
    require_no_deficit(e);
    let group_id = require_group(e, account);
    if amount == 0 {
        return;
    }
    let mut group = require_record(e, group_id);
    group.net = checked(e, group.net.checked_add(amount));
    group.gross_deposits = checked(e, group.gross_deposits.checked_add(amount));
    store_record(e, group_id, &group);
    set_credited(e, checked(e, credited(e).checked_add(amount)));
}

fn debit(e: &Env, group_id: u32, amount: i128) {
    let mut group = require_record(e, group_id);
    if group.net < amount {
        panic_with_error!(e, TokenError::GroupBackingInsufficient);
    }
    group.net -= amount;
    group.gross_outflow = checked(e, group.gross_outflow.checked_add(amount));
    store_record(e, group_id, &group);
    set_credited(e, checked(e, credited(e).checked_sub(amount)));
}

pub fn limits(e: &Env) -> OutflowLimits {
    e.storage()
        .instance()
        .get(&GroupKey::OutflowLimits)
        .unwrap_or(OutflowLimits {
            pool_daily: None,
            group_daily: None,
        })
}

pub fn set_limit(e: &Env, scope: OutflowScope, limit: i128, raise: bool) {
    if !(0..=MAX_OUTFLOW_LIMIT).contains(&limit) {
        panic_with_error!(e, TokenError::InvalidLimit);
    }
    let mut current = limits(e);
    let slot = match scope {
        OutflowScope::Pool => &mut current.pool_daily,
        OutflowScope::Group => &mut current.group_daily,
    };
    let allowed = match (*slot, raise) {
        (Some(old), true) => limit > old,
        (Some(old), false) => limit < old,
        (None, true) => true,
        (None, false) => false,
    };
    if !allowed {
        panic_with_error!(e, TokenError::InvalidLimit);
    }
    *slot = Some(limit);
    e.storage().instance().set(&GroupKey::OutflowLimits, &current);
    OutflowLimitChanged { scope, limit }.publish(e);
}

fn flows(e: &Env, key: &GroupKey) -> Vec<(u32, i128)> {
    e.storage().persistent().get(key).unwrap_or_else(|| Vec::new(e))
}

fn window(e: &Env, entries: &Vec<(u32, i128)>, current: u32) -> (Vec<(u32, i128)>, i128) {
    let oldest = current.saturating_sub(WINDOW_BUCKETS - 1);
    let mut kept = Vec::new(e);
    let mut total = 0i128;
    for (bucket, amount) in entries.iter() {
        if bucket >= oldest {
            kept.push_back((bucket, amount));
            total += amount;
        }
    }
    (kept, total)
}

pub fn used(e: &Env, scope: OutflowScope, group_id: u32) -> i128 {
    let key = match scope {
        OutflowScope::Pool => GroupKey::PoolFlows,
        OutflowScope::Group => GroupKey::GroupFlows(group_id),
    };
    window(e, &flows(e, &key), bucket_of(now(e))).1
}

fn charge_key(e: &Env, key: GroupKey, amount: i128, limit: Option<i128>, exceeded: TokenError) {
    let Some(limit) = limit else {
        panic_with_error!(e, TokenError::OutflowLimitUnset);
    };
    let current = bucket_of(now(e));
    let (mut kept, total) = window(e, &flows(e, &key), current);
    if amount > limit - total {
        panic_with_error!(e, exceeded);
    }
    let mut placed = false;
    for i in 0..kept.len() {
        let (bucket, value) = kept.get_unchecked(i);
        if bucket == current {
            kept.set(i, (bucket, value + amount));
            placed = true;
        }
    }
    if !placed {
        kept.push_back((current, amount));
    }
    e.storage().persistent().set(&key, &kept);
    keep(e, &key);
}

fn charge(e: &Env, group_id: u32, amount: i128) {
    let limits = limits(e);
    charge_key(e, GroupKey::PoolFlows, amount, limits.pool_daily, TokenError::PoolOutflowExceeded);
    charge_key(e, GroupKey::GroupFlows(group_id), amount, limits.group_daily, TokenError::GroupOutflowExceeded);
}

fn release_key(e: &Env, key: GroupKey, bucket: u32, amount: i128) {
    let entries = flows(e, &key);
    let mut out = Vec::new(e);
    for (b, value) in entries.iter() {
        if b == bucket {
            if value > amount {
                out.push_back((b, value - amount));
            }
        } else {
            out.push_back((b, value));
        }
    }
    e.storage().persistent().set(&key, &out);
    keep(e, &key);
}

fn release(e: &Env, held: &ExitReservation, amount: i128) {
    if amount <= 0 {
        return;
    }
    release_key(e, GroupKey::PoolFlows, held.bucket, amount);
    release_key(e, GroupKey::GroupFlows(held.group_id), held.bucket, amount);
}

pub fn reservation(e: &Env, account: &Address) -> Option<ExitReservation> {
    e.storage()
        .persistent()
        .get(&GroupKey::ExitReservation(account.clone()))
}

fn drop_reservation(e: &Env, account: &Address) {
    e.storage()
        .persistent()
        .remove(&GroupKey::ExitReservation(account.clone()));
}

pub fn expire_reservation(e: &Env, account: &Address) -> bool {
    match reservation(e, account) {
        Some(held) if held.expiry_ledger < now(e) => {
            release(e, &held, held.amount);
            drop_reservation(e, account);
            ExitReleased { group_id: held.group_id }.publish(e);
            true
        }
        _ => false,
    }
}

pub fn reserve_exit(e: &Env, account: &Address, amount: i128, expiry_ledger: u32) {
    require_ready(e);
    let group_id = require_group(e, account);
    expire_reservation(e, account);
    if reservation(e, account).is_some() {
        panic_with_error!(e, TokenError::ReservationExists);
    }
    let at = now(e);
    if amount <= 0 || expiry_ledger <= at || expiry_ledger - at > MAX_RESERVATION_LEDGERS {
        panic_with_error!(e, TokenError::InvalidReservation);
    }
    if require_record(e, group_id).net < amount {
        panic_with_error!(e, TokenError::GroupBackingInsufficient);
    }
    charge(e, group_id, amount);
    let key = GroupKey::ExitReservation(account.clone());
    e.storage().persistent().set(
        &key,
        &ExitReservation {
            amount,
            group_id,
            bucket: bucket_of(at),
            expiry_ledger,
        },
    );
    keep(e, &key);
    ExitReserved {
        group_id,
        expiry_ledger,
    }
    .publish(e);
}

pub fn cancel_exit(e: &Env, account: &Address) {
    let Some(held) = reservation(e, account) else {
        panic_with_error!(e, TokenError::ReservationNotFound);
    };
    release(e, &held, held.amount);
    drop_reservation(e, account);
    ExitReleased { group_id: held.group_id }.publish(e);
}

pub fn pay_out(e: &Env, account: &Address, amount: i128) {
    require_ready(e);
    require_no_deficit(e);
    let group_id = require_group(e, account);
    if amount == 0 {
        return;
    }
    if require_record(e, group_id).net < amount {
        panic_with_error!(e, TokenError::GroupBackingInsufficient);
    }
    expire_reservation(e, account);
    let mut due = amount;
    if let Some(held) = reservation(e, account) {
        let covered = if held.amount < amount { held.amount } else { amount };
        release(e, &held, held.amount - covered);
        drop_reservation(e, account);
        due -= covered;
    }
    if due > 0 {
        charge(e, group_id, due);
    }
    debit(e, group_id, amount);
}

pub fn migrate_member(e: &Env, account: &Address, group_id: u32) {
    if ready(e) {
        panic_with_error!(e, TokenError::MigrationClosed);
    }
    confidential::get_account(e, account);
    assign(e, account, group_id);
}

pub fn set_opening(e: &Env, group_id: u32, net: i128) {
    if ready(e) {
        panic_with_error!(e, TokenError::MigrationClosed);
    }
    if net < 0 {
        panic_with_error!(e, TokenError::AccountingInvariant);
    }
    let mut group = require_record(e, group_id);
    let total = checked(e, credited(e).checked_sub(group.net));
    group.net = net;
    store_record(e, group_id, &group);
    set_credited(e, checked(e, total.checked_add(net)));
    OpeningBalanceSet { group_id }.publish(e);
}

pub fn open(e: &Env) {
    if ready(e) {
        panic_with_error!(e, TokenError::MigrationClosed);
    }
    if reserve(e) < credited(e) {
        panic_with_error!(e, TokenError::ReconciliationFailed);
    }
    e.storage().instance().set(&GroupKey::GroupsReady, &true);
    GroupsOpened {}.publish(e);
}

pub fn write_down(e: &Env, group_id: u32, amount: i128) {
    if amount <= 0 {
        panic_with_error!(e, TokenError::AccountingInvariant);
    }
    let mut group = require_record(e, group_id);
    if group.net < amount {
        panic_with_error!(e, TokenError::GroupBackingInsufficient);
    }
    group.net -= amount;
    store_record(e, group_id, &group);
    set_credited(e, checked(e, credited(e).checked_sub(amount)));
    GroupWrittenDown { group_id }.publish(e);
}
