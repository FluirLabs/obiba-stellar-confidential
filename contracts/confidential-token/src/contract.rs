use soroban_sdk::{
    contract, contractclient, contracterror, contractevent, contractimpl, contracttype, panic_with_error, token,
    Address, Bytes, BytesN, Env, Vec,
};
use stellar_confidential::{
    compliance::{storage as compliance, ClawbackData, ComplianceConfig},
    storage as confidential, ConfidentialAccount, ConfidentialToken, Hooks, RegisterPayload,
    SetSpenderPayload, SpenderDelegation, SpenderTransferPayload, TransferPayload, WithdrawPayload,
};
use stellar_contract_utils::upgradeable::{self as upgradeable, Upgradeable};

use crate::asset::{self, AssetOp, AssetStatus};
use crate::batch;
use crate::rekey;
use crate::seizure;
use crate::groups::{self, ExitReservation, GroupRecord, Membership, OutflowLimits, OutflowScope, PoolAccounting};
use crate::halt::{self, HaltConfig, HaltStatus};
use crate::pilot::{self, CapChanged, DepositReceipt, DepositRejected, GuardiansChanged, Paused, PilotPolicy, Unpaused};


#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum TokenError {
    NotUpgrader = 3420,
    NotRegistrar = 3421,
    RegistrationNotAllowed = 3422,
    WrongAuditorId = 3423,
    PilotPaused = 3424,
    PilotFrozen = 3425,
    PilotNotAdmitted = 3426,
    PoolCapUnset = 3427,
    PoolCapExceeded = 3428,
    InvalidCap = 3430,
    InvalidGuardians = 3431,
    WrongDecimals = 3432,
    PilotCapacity = 3433,
    ClawbackNeedsDestination = 3434,
    Halted = 3435,
    HaltActive = 3436,
    NotHalted = 3437,
    HaltHoldNotMet = 3438,
    HaltBudgetExceeded = 3439,
    InitiatorCannotLift = 3440,
    InvalidHaltConfig = 3441,
    HaltOwnedByTimelock = 3442,
    GroupNotAssigned = 3443,
    CrossGroup = 3444,
    GroupBackingInsufficient = 3445,
    OutflowLimitUnset = 3446,
    PoolOutflowExceeded = 3447,
    GroupOutflowExceeded = 3448,
    InvalidLimit = 3449,
    UnknownGroup = 3450,
    GroupExists = 3451,
    GrantUsed = 3452,
    AllowanceExpired = 3453,
    MigrationPending = 3454,
    MigrationClosed = 3455,
    ReconciliationFailed = 3456,
    ReservationExists = 3457,
    ReservationNotFound = 3458,
    ReserveDeficit = 3459,
    AccountingInvariant = 3460,
    NotGroupOwner = 3461,
    GroupAlreadyAssigned = 3462,
    InvalidReservation = 3463,
    AssetRestricted = 3464,
    StatusNotStricter = 3465,
    BatchSizeUnsupported = 3466,
    InvalidBatch = 3467,
    DuplicateSalt = 3468,
    AuditorIdNotBound = 3469,
    RekeyVerifierUnset = 3470,
    DelegationLive = 3471,
    TooManyDelegations = 3472,
    ComplianceKeyNotBound = 3474,
    ComplianceKeyIsViewingKey = 3475,
    ClawbackNotAuthorized = 3476,
    ClawbackAuthorizationExpired = 3477,
    ClawbackProofMismatch = 3478,
    ClawbackAuthorizationExists = 3479,
    InvalidClawbackAuthorization = 3480,
    OneGroupPerAsset = 3481,
}

#[contractclient(name = "AuditorRegistryClient")]
pub trait AuditorRegistry {
    fn account_of(e: Env, auditor_id: u32) -> Option<Address>;
    fn compliance_key(e: Env, auditor_id: u32) -> Option<BytesN<64>>;
    fn claim_account_keys(e: Env, spending: BytesN<64>, viewing: BytesN<64>);
}

#[contracttype]
enum TokenKey {
    Upgrader,
    Registrar,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistrationAllowed {
    #[topic]
    pub account: Address,
    pub auditor_id: u32,
    pub group_id: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistrationAllowanceRevoked {
    #[topic]
    pub account: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistrarChanged {
    pub old: Option<Address>,
    pub new: Address,
}

#[contract]
pub struct ObibaConfidentialToken;

#[contractimpl]
impl ObibaConfidentialToken {
    pub fn __constructor(
        e: &Env,
        upgrader: Address,
        underlying_asset: Address,
        verifier: Address,
        auditor: Address,
        registrar: Address,
    ) {
        if token::TokenClient::new(e, &underlying_asset).decimals() != pilot::USDC_DECIMALS {
            panic_with_error!(e, TokenError::WrongDecimals);
        }
        confidential::set_underlying_asset(e, &underlying_asset);
        confidential::set_verifier(e, &verifier);
        confidential::set_auditor(e, &auditor);
        confidential::set_address_as_field_element(e);
        e.storage().instance().set(&TokenKey::Upgrader, &upgrader);
        e.storage().instance().set(&TokenKey::Registrar, &registrar);
        pilot::initialize(e);
        groups::initialize(e);
    }

    pub fn verifier(e: &Env) -> Address {
        confidential::get_verifier(e)
    }

    pub fn auditor(e: &Env) -> Address {
        confidential::get_auditor(e)
    }

    pub fn underlying_asset(e: &Env) -> Address {
        confidential::get_underlying_asset(e)
    }

    pub fn upgrader(e: &Env) -> Address {
        e.storage().instance().get(&TokenKey::Upgrader).unwrap()
    }

    pub fn registrar(e: &Env) -> Address {
        e.storage().instance().get(&TokenKey::Registrar).unwrap()
    }

    pub fn registration_allowance(e: &Env, account: Address) -> Option<u32> {
        groups::membership_allowance(e, &account).map(|m| m.auditor_id)
    }

    pub fn membership_allowance(e: &Env, account: Address) -> Membership {
        match groups::membership_allowance(e, &account) {
            Some(m) => m,
            None => panic_with_error!(e, TokenError::RegistrationNotAllowed),
        }
    }

    pub fn create_group(e: &Env, group_id: u32, owner: Address, registrar: Address) {
        require_registrar(e, &registrar);
        owner.require_auth();
        groups::create_group(e, group_id, &owner);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn allow_registration(
        e: &Env,
        account: Address,
        auditor_id: u32,
        group_id: u32,
        expiry_ledger: u32,
        grant_id: BytesN<32>,
        registrar: Address,
        owner: Address,
    ) {
        require_registrar(e, &registrar);
        if AuditorRegistryClient::new(e, &confidential::get_auditor(e)).account_of(&auditor_id) != Some(account.clone()) {
            panic_with_error!(e, TokenError::AuditorIdNotBound);
        }
        groups::grant_membership(
            e,
            &account,
            &owner,
            &grant_id,
            &Membership {
                auditor_id,
                group_id,
                expiry_ledger,
            },
        );
        pilot::admit(e, &account, true);
        RegistrationAllowed {
            account,
            auditor_id,
            group_id,
        }
        .publish(e);
    }

    pub fn revoke_registration_allowance(e: &Env, account: Address, registrar: Address) {
        require_registrar(e, &registrar);
        groups::remove_membership_allowance(e, &account);
        RegistrationAllowanceRevoked { account }.publish(e);
    }

    pub fn asset_group(e: &Env) -> Option<u32> {
        groups::asset_group(e)
    }

    pub fn group_of(e: &Env, account: Address) -> Option<u32> {
        groups::group_of(e, &account)
    }

    pub fn group_record(e: &Env, group_id: u32) -> GroupRecord {
        match groups::record(e, group_id) {
            Some(record) => record,
            None => panic_with_error!(e, TokenError::UnknownGroup),
        }
    }

    pub fn pool_accounting(e: &Env) -> PoolAccounting {
        groups::accounting(e)
    }

    pub fn outflow_limits(e: &Env) -> OutflowLimits {
        groups::limits(e)
    }

    pub fn outflow_used(e: &Env, scope: OutflowScope, group_id: u32) -> i128 {
        groups::used(e, scope, group_id)
    }

    pub fn lower_outflow_limit(e: &Env, scope: OutflowScope, limit: i128, guardian: Address) {
        if !pilot::policy(e).guardians.contains(&guardian) {
            panic_with_error!(e, TokenError::InvalidGuardians);
        }
        guardian.require_auth();
        groups::set_limit(e, scope, limit, false);
    }

    pub fn raise_outflow_limit(e: &Env, scope: OutflowScope, limit: i128, operator: Address) {
        require_upgrader(e, &operator);
        groups::set_limit(e, scope, limit, true);
    }

    pub fn reserve_exit(e: &Env, account: Address, amount: i128, expiry_ledger: u32) {
        account.require_auth();
        halt::require_not_halted(e);
        asset::require(e, AssetOp::Exit);
        groups::reserve_exit(e, &account, amount, expiry_ledger);
    }

    pub fn cancel_exit(e: &Env, account: Address) {
        account.require_auth();
        groups::cancel_exit(e, &account);
    }

    pub fn expire_exit(e: &Env, account: Address) -> bool {
        groups::expire_reservation(e, &account)
    }

    pub fn exit_reservation(e: &Env, account: Address) -> ExitReservation {
        match groups::reservation(e, &account) {
            Some(held) => held,
            None => panic_with_error!(e, TokenError::ReservationNotFound),
        }
    }

    pub fn migrate_member(e: &Env, account: Address, group_id: u32, operator: Address) {
        require_upgrader(e, &operator);
        groups::migrate_member(e, &account, group_id);
    }

    pub fn set_opening_net(e: &Env, group_id: u32, net: i128, operator: Address) {
        require_upgrader(e, &operator);
        groups::set_opening(e, group_id, net);
    }

    pub fn open_groups(e: &Env, operator: Address) {
        require_upgrader(e, &operator);
        groups::open(e);
    }

    pub fn write_down_group(e: &Env, group_id: u32, amount: i128, operator: Address) {
        require_upgrader(e, &operator);
        groups::write_down(e, group_id, amount);
    }

    pub fn set_registrar(e: &Env, new_registrar: Address, operator: Address) {
        require_upgrader(e, &operator);
        let old = e.storage().instance().get(&TokenKey::Registrar);
        e.storage()
            .instance()
            .set(&TokenKey::Registrar, &new_registrar);
        RegistrarChanged {
            old,
            new: new_registrar,
        }
        .publish(e);
    }
    pub fn batch_verifier(e: &Env, size: u32) -> Option<Address> {
        batch::verifier(e, size)
    }

    pub fn set_batch_verifier(e: &Env, size: u32, verifier: Address, operator: Address) {
        require_upgrader(e, &operator);
        batch::set_verifier(e, size, &verifier);
    }

    pub fn confidential_transfer_batch(e: &Env, from: Address, to: Vec<Address>, data: Bytes) {
        from.require_auth();
        halt::require_not_halted(e);
        asset::require(e, AssetOp::Internal);
        pilot::require_active(e, &[&from]);
        groups::require_ready(e);
        for recipient in to.iter() {
            pilot::require_active(e, &[&recipient]);
            groups::require_same_group(e, &[&from, &recipient]);
        }
        batch::transfer(e, &from, &to, &data);
    }

    pub fn rekey(e: &Env, account: Address, data: Bytes) {
        account.require_auth();
        halt::require_not_halted(e);
        asset::require(e, AssetOp::Internal);
        pilot::require_active(e, &[&account]);
        rekey::apply(e, &account, &data);
    }

    pub fn rekey_verifier(e: &Env) -> Option<Address> {
        rekey::verifier(e)
    }

    pub fn set_rekey_verifier(e: &Env, verifier: Address, operator: Address) {
        require_upgrader(e, &operator);
        rekey::set_verifier(e, &verifier);
    }

    pub fn key_epoch(e: &Env, account: Address) -> u32 {
        rekey::epoch(e, &account)
    }

    pub fn asset_status(e: &Env) -> AssetStatus {
        asset::status(e)
    }

    pub fn set_asset_status(e: &Env, status: AssetStatus, caller: Address) {
        if caller == Self::upgrader(e) {
            caller.require_auth();
        } else {
            if !pilot::policy(e).guardians.contains(&caller) {
                panic_with_error!(e, TokenError::InvalidGuardians);
            }
            caller.require_auth();
            if status <= asset::status(e) {
                panic_with_error!(e, TokenError::StatusNotStricter);
            }
        }
        asset::set(e, status, &caller);
    }

    pub fn pilot_policy(e: &Env) -> PilotPolicy {
        let state = pilot::policy(e);
        for account in &state.frozen {
            if !compliance::is_frozen(e, &account) {
                panic_with_error!(e, TokenError::PilotFrozen);
            }
        }
        state
    }

    pub fn retire_legacy_pilot_state(e: &Env, operator: Address) {
        require_upgrader(e, &operator);
        pilot::retire_legacy(e);
    }

    pub fn set_admitted(e: &Env, account: Address, admitted: bool, registrar: Address) {
        require_registrar(e, &registrar);
        pilot::admit(e, &account, admitted);
        if !admitted {
            groups::remove_membership_allowance(e, &account);
        }
    }

    pub fn set_guardians(e: &Env, guardians: Vec<Address>, operator: Address) {
        require_upgrader(e, &operator);
        let count = guardians.len();
        let repeated = (0..count).any(|i| ((i + 1)..count).any(|j| guardians.get(i) == guardians.get(j)));
        if !(2..=3).contains(&count)
            || repeated
            || guardians
                .iter()
                .any(|address| !pilot::is_stellar_account(&address))
        {
            panic_with_error!(e, TokenError::InvalidGuardians);
        }
        let mut state = pilot::policy(e);
        state.guardians = guardians;
        pilot::store(e, &state);
        GuardiansChanged {}.publish(e);
    }

    pub fn raise_pool_cap(e: &Env, cap: i128, operator: Address) {
        require_upgrader(e, &operator);
        pilot::check_cap(e, cap);
        let mut state = pilot::policy(e);
        if state.cap.is_some_and(|old| cap <= old) {
            panic_with_error!(e, TokenError::InvalidCap);
        }
        state.cap = Some(cap);
        pilot::store(e, &state);
        CapChanged { cap }.publish(e);
    }

    pub fn lower_pool_cap(e: &Env, cap: i128, first: Address, second: Address) {
        let mut state = pilot::policy(e);
        pilot::require_guardians(e, &state, &first, &second);
        pilot::check_cap(e, cap);
        if state.cap.is_none_or(|old| cap >= old) {
            panic_with_error!(e, TokenError::InvalidCap);
        }
        state.cap = Some(cap);
        pilot::store(e, &state);
        CapChanged { cap }.publish(e);
    }

    pub fn deposit_with_receipt(e: &Env, from: Address, to: Address, amount: i128) -> DepositReceipt {
        from.require_auth();
        halt::require_not_halted(e);
        asset::require(e, AssetOp::Deposit);
        let state = pilot::require_active(e, &[&from, &to]);
        if let Err(reason) = pilot::reserve_deposit(e, &state, amount) {
            DepositRejected { reason: reason.clone() }.publish(e);
            return reason;
        }
        groups::credit(e, &to, amount);
        confidential::deposit(e, &from, &to, amount);
        DepositReceipt::Deposited
    }

    pub fn pause(e: &Env, first: Address, second: Address) {
        let mut state = pilot::policy(e);
        pilot::require_guardians(e, &state, &first, &second);
        state.paused = true;
        pilot::store(e, &state);
        Paused {}.publish(e);
    }

    pub fn emergency_halt(e: &Env, guardian: Address) {
        halt::halt_by_guardian(e, &pilot::policy(e), &guardian);
    }

    pub fn timelock_halt(e: &Env, ledgers: u32, operator: Address) {
        require_upgrader(e, &operator);
        halt::halt_by_timelock(e, ledgers);
    }

    pub fn extend_halt(e: &Env, expiry_ledger: u32, operator: Address) {
        require_upgrader(e, &operator);
        halt::extend_by_timelock(e, expiry_ledger);
    }

    pub fn lift_halt(e: &Env, caller: Address) {
        if caller == Self::upgrader(e) {
            caller.require_auth();
            halt::lift_by_timelock(e);
        } else {
            halt::lift_by_guardian(e, &pilot::policy(e), &caller);
        }
    }

    pub fn settle_halt(e: &Env) -> bool {
        halt::settle(e)
    }

    pub fn halt_status(e: &Env) -> HaltStatus {
        halt::status(e)
    }

    pub fn set_halt_config(e: &Env, window: u32, min_hold: u32, budget: u32, operator: Address) {
        require_upgrader(e, &operator);
        halt::set_config(
            e,
            &HaltConfig {
                window,
                min_hold,
                budget,
            },
        );
    }

    pub fn unpause(e: &Env, operator: Address) {
        require_upgrader(e, &operator);
        let mut state = pilot::policy(e);
        state.paused = false;
        pilot::store(e, &state);
        Unpaused {}.publish(e);
    }

    pub fn freeze(e: &Env, account: Address, operator: Address) {
        require_upgrader(e, &operator);
        let mut state = pilot::policy(e);
        if pilot::set_member(e, &mut state.frozen, &account, true) {
            if compliance::compliance_config(e).is_none() {
                compliance::set_compliance_config(
                    e,
                    &ComplianceConfig {
                        policy: None,
                        sac_passthrough: false,
                    },
                );
            }
            compliance::freeze(e, &account);
            pilot::store(e, &state);
        }
    }

    pub fn unfreeze(e: &Env, account: Address, operator: Address) {
        require_upgrader(e, &operator);
        let mut state = pilot::policy(e);
        if pilot::set_member(e, &mut state.frozen, &account, false) {
            compliance::unfreeze(e, &account);
            pilot::store(e, &state);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn authorize_clawback(
        e: &Env,
        account: Address,
        amount: i128,
        destination: Address,
        nonce: u32,
        proof_hash: BytesN<32>,
        submitter: Address,
        operator: Address,
    ) {
        require_upgrader(e, &operator);
        require_pilot_frozen(e, &account);
        seizure::authorize(
            e,
            &account,
            seizure::ClawbackAuthorization {
                amount,
                destination,
                nonce,
                proof_hash,
                submitter,
                expiry_ledger: 0,
            },
        );
    }

    pub fn clawback(e: &Env, account: Address, data: Bytes) {
        let decoded: ClawbackData = confidential::decode_data(e, &data);
        let held = seizure::take(e, &account, &decoded.proof);
        require_pilot_frozen(e, &account);
        groups::pay_out(e, &account, held.amount);
        seizure::clawback(e, &account, &held, &decoded.proof);
    }

    pub fn cancel_clawback(e: &Env, account: Address, caller: Address) {
        if caller != Self::upgrader(e) && !pilot::policy(e).guardians.contains(&caller) {
            panic_with_error!(e, TokenError::InvalidGuardians);
        }
        caller.require_auth();
        seizure::cancel(e, &account);
    }

    pub fn clawback_authorization(e: &Env, account: Address) -> Option<seizure::ClawbackAuthorization> {
        seizure::authorization(e, &account)
    }

    pub fn force_revoke_spender(e: &Env, account: Address, spender: Address, operator: Address) {
        require_upgrader(e, &operator);
        require_pilot_frozen(e, &account);
        compliance::force_revoke_spender(e, &account, &spender);
    }

    pub fn clawback_nonce(e: &Env, account: Address) -> u32 {
        compliance::clawback_nonce(e, &account)
    }
}

fn require_upgrader(e: &Env, operator: &Address) {
    if *operator != ObibaConfidentialToken::upgrader(e) {
        panic_with_error!(e, TokenError::NotUpgrader);
    }
    operator.require_auth();
}

fn require_pilot_frozen(e: &Env, account: &Address) {
    if !pilot::policy(e).frozen.contains(account) {
        panic_with_error!(
            e,
            stellar_confidential::compliance::ComplianceError::AccountNotFrozen
        );
    }
}

fn require_registrar(e: &Env, registrar: &Address) {
    if *registrar != ObibaConfidentialToken::registrar(e) {
        panic_with_error!(e, TokenError::NotRegistrar);
    }
    registrar.require_auth();
}

pub struct ObibaHooks;

impl Hooks for ObibaHooks {
    fn on_register(e: &Env, account: &Address, auditor_id: u32, payload: &RegisterPayload) {
        halt::require_not_halted(e);
        asset::require(e, AssetOp::Register);
        let group_id = groups::consume_membership(e, account, auditor_id);
        pilot::require_active(e, &[account]);
        groups::require_ready(e);
        groups::assign(e, account, group_id);
        AuditorRegistryClient::new(e, &confidential::get_auditor(e)).claim_account_keys(&payload.y, &payload.pvk);
    }

    fn on_merge(e: &Env, account: &Address) {
        if pilot::policy(e).frozen.contains(account) {
            panic_with_error!(e, TokenError::PilotFrozen);
        }
    }

    fn on_deposit(e: &Env, from: &Address, to: &Address, amount: i128) {
        halt::require_not_halted(e);
        asset::require(e, AssetOp::Deposit);
        let state = pilot::require_active(e, &[from, to]);
        if let Err(reason) = pilot::reserve_deposit(e, &state, amount) {
            let error = match reason {
                DepositReceipt::PoolCapUnset => TokenError::PoolCapUnset,
                DepositReceipt::PoolCapExceeded => TokenError::PoolCapExceeded,
                DepositReceipt::Deposited => unreachable!(),
            };
            panic_with_error!(e, error);
        }
        groups::credit(e, to, amount);
    }

    fn on_withdraw(e: &Env, from: &Address, to: &Address, amount: i128, _: &WithdrawPayload) {
        halt::require_not_halted(e);
        asset::require(e, AssetOp::Exit);
        pilot::require_unfrozen(e, from, to);
        if amount < 0 {
            panic_with_error!(e, stellar_confidential::ConfidentialTokenError::NegativeAmount);
        }
        groups::pay_out(e, from, amount);
    }

    fn on_transfer(e: &Env, from: &Address, to: &Address, _: &TransferPayload) {
        halt::require_not_halted(e);
        asset::require(e, AssetOp::Internal);
        pilot::require_active(e, &[from, to]);
        groups::require_ready(e);
        groups::require_same_group(e, &[from, to]);
    }

    fn on_spender_transfer(
        e: &Env,
        spender: &Address,
        from: &Address,
        to: &Address,
        _: &SpenderTransferPayload,
    ) {
        halt::require_not_halted(e);
        asset::require(e, AssetOp::Internal);
        pilot::require_active(e, &[spender, from, to]);
        groups::require_ready(e);
        groups::require_same_group(e, &[from, to, spender]);
    }

    fn on_set_spender(
        e: &Env,
        account: &Address,
        spender: &Address,
        _: u32,
        _: &SetSpenderPayload,
    ) {
        halt::require_not_halted(e);
        asset::require(e, AssetOp::Internal);
        pilot::require_active(e, &[account, spender]);
        groups::require_ready(e);
        groups::require_same_group(e, &[account, spender]);
        rekey::note_delegate(e, account, spender);
    }
}

#[contractimpl(contracttrait)]
impl ConfidentialToken for ObibaConfidentialToken {
    type Hooks = ObibaHooks;
}

#[contractimpl]
impl Upgradeable for ObibaConfidentialToken {
    fn upgrade(e: &Env, new_wasm_hash: BytesN<32>, operator: Address) {
        require_upgrader(e, &operator);
        upgradeable::upgrade(e, &new_wasm_hash);
    }
}
