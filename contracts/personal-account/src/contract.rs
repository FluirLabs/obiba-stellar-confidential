use soroban_sdk::{
    auth::{Context, ContractContext, CustomAccountInterface},
    contract, contracterror, contractevent, contractimpl, contracttype,
    crypto::Hash,
    panic_with_error, symbol_short, Bytes, BytesN, Env, Symbol, Vec,
};

const MAX_CLIENT_DATA: u32 = 1_024;
const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_USER_VERIFIED: u8 = 0x04;
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub const MIN_RECOVERY_DELAY: u32 = 17_280;
pub const MAX_RECOVERY_DELAY: u32 = 7 * 17_280;
const MAX_KEYS: u32 = 8;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum PersonalAccountError {
    InvalidPolicy = 3800,
    UnknownSigner = 3801,
    DuplicateSigner = 3802,
    NotEnoughApprovals = 3803,
    ContextNotAllowed = 3804,
    WrongState = 3805,
    NoRecovery = 3806,
    RecoveryNotReady = 3807,
    InvalidPasskeyAssertion = 3808,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Device {
    Ed25519(BytesN<32>),
    Passkey(BytesN<65>),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PasskeyAssertion {
    pub public_key: BytesN<65>,
    pub authenticator_data: Bytes,
    pub client_data_json: Bytes,
    pub signature: BytesN<64>,
}

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum AccountState {
    Active = 0,
    Locked = 1,
    SignersRotated = 2,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Policy {
    pub signers: Vec<Device>,
    pub recovery: Vec<BytesN<32>>,
    pub recovery_threshold: u32,
    pub delay: u32,
    pub rp_id_hash: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Recovery {
    pub signers: Vec<Device>,
    pub ready_ledger: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Approval {
    Ed25519(BytesN<32>, BytesN<64>),
    Passkey(PasskeyAssertion),
}

#[contracttype]
enum Key {
    Policy,
    State,
    Pending,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountLocked {}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryStarted {
    pub ready_ledger: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryCancelled {}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignersRotated {
    pub signers: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountUnlocked {}

#[contract]
pub struct PersonalAccount;

fn distinct<T: Clone + PartialEq + soroban_sdk::IntoVal<Env, soroban_sdk::Val> + soroban_sdk::TryFromVal<Env, soroban_sdk::Val>>(keys: &Vec<T>) -> bool {
    let n = keys.len();
    (0..n).all(|i| ((i + 1)..n).all(|j| keys.get(i) != keys.get(j)))
}

fn check(e: &Env, signers: &Vec<Device>, policy: &Policy) {
    let r = policy.recovery.len();
    let valid = !signers.is_empty()
        && signers.len() <= MAX_KEYS
        && r <= MAX_KEYS
        && policy.recovery_threshold >= 1
        && policy.recovery_threshold <= r
        && (MIN_RECOVERY_DELAY..=MAX_RECOVERY_DELAY).contains(&policy.delay)
        && distinct(signers)
        && distinct(&policy.recovery)
        && signers.iter().all(|d| match d {
            Device::Ed25519(k) => !policy.recovery.contains(&k),
            Device::Passkey(k) => k.get(0) == Some(4),
        });
    if !valid {
        panic_with_error!(e, PersonalAccountError::InvalidPolicy);
    }
}

fn policy(e: &Env) -> Policy {
    e.storage().instance().get(&Key::Policy).unwrap()
}

fn set_state(e: &Env, state: AccountState) {
    e.storage().instance().set(&Key::State, &state);
}

fn require_state(e: &Env, allowed: &[AccountState]) -> AccountState {
    let state = PersonalAccount::state(e.clone());
    if !allowed.contains(&state) {
        panic_with_error!(e, PersonalAccountError::WrongState);
    }
    state
}

#[contractimpl]
impl PersonalAccount {
    pub fn __constructor(
        e: Env,
        signers: Vec<Device>,
        recovery: Vec<BytesN<32>>,
        recovery_threshold: u32,
        delay: u32,
        rp_id_hash: BytesN<32>,
    ) {
        let p = Policy {
            signers: signers.clone(),
            recovery,
            recovery_threshold,
            delay,
            rp_id_hash,
        };
        check(&e, &signers, &p);
        e.storage().instance().set(&Key::Policy, &p);
        set_state(&e, AccountState::Active);
    }

    pub fn policy(e: Env) -> Policy {
        policy(&e)
    }

    pub fn state(e: Env) -> AccountState {
        e.storage().instance().get(&Key::State).unwrap()
    }

    pub fn pending_recovery(e: Env) -> Option<Recovery> {
        e.storage().instance().get(&Key::Pending)
    }

    pub fn self_lock(e: Env) {
        e.current_contract_address().require_auth();
        if Self::state(e.clone()) != AccountState::Locked {
            set_state(&e, AccountState::Locked);
            AccountLocked {}.publish(&e);
        }
    }

    pub fn begin_recovery(e: Env, signers: Vec<Device>) {
        e.current_contract_address().require_auth();
        require_state(&e, &[AccountState::Locked]);
        let p = policy(&e);
        check(&e, &signers, &p);
        let ready_ledger = e.ledger().sequence() + p.delay;
        e.storage().instance().set(&Key::Pending, &Recovery { signers, ready_ledger });
        RecoveryStarted { ready_ledger }.publish(&e);
    }

    pub fn cancel_recovery(e: Env) {
        e.current_contract_address().require_auth();
        if !e.storage().instance().has(&Key::Pending) {
            panic_with_error!(&e, PersonalAccountError::NoRecovery);
        }
        e.storage().instance().remove(&Key::Pending);
        RecoveryCancelled {}.publish(&e);
    }

    pub fn finish_recovery(e: Env) {
        require_state(&e, &[AccountState::Locked]);
        let Some(pending) = Self::pending_recovery(e.clone()) else {
            panic_with_error!(&e, PersonalAccountError::NoRecovery);
        };
        if e.ledger().sequence() < pending.ready_ledger {
            panic_with_error!(&e, PersonalAccountError::RecoveryNotReady);
        }
        let mut p = policy(&e);
        p.signers = pending.signers;
        e.storage().instance().set(&Key::Policy, &p);
        e.storage().instance().remove(&Key::Pending);
        set_state(&e, AccountState::SignersRotated);
        SignersRotated { signers: p.signers.len() }.publish(&e);
    }

    pub fn unlock(e: Env) {
        e.current_contract_address().require_auth();
        require_state(&e, &[AccountState::Locked, AccountState::SignersRotated]);
        e.storage().instance().remove(&Key::Pending);
        set_state(&e, AccountState::Active);
        AccountUnlocked {}.publish(&e);
    }

    pub fn set_signers(e: Env, signers: Vec<Device>) {
        e.current_contract_address().require_auth();
        require_state(&e, &[AccountState::Active]);
        let mut p = policy(&e);
        check(&e, &signers, &p);
        p.signers = signers;
        e.storage().instance().set(&Key::Policy, &p);
        SignersRotated { signers: p.signers.len() }.publish(&e);
    }
}

fn challenge(payload: &[u8; 32]) -> [u8; 43] {
    let mut out = [0u8; 43];
    let mut o = 0;
    let mut i = 0;
    while i + 3 <= 30 {
        let n = (u32::from(payload[i]) << 16) | (u32::from(payload[i + 1]) << 8) | u32::from(payload[i + 2]);
        for shift in [18, 12, 6, 0] {
            out[o] = B64URL[((n >> shift) & 63) as usize];
            o += 1;
        }
        i += 3;
    }
    let n = (u32::from(payload[30]) << 16) | (u32::from(payload[31]) << 8);
    for shift in [18, 12, 6] {
        out[o] = B64URL[((n >> shift) & 63) as usize];
        o += 1;
    }
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn verify_passkey(e: &Env, payload: &[u8; 32], rp_id_hash: &BytesN<32>, a: &PasskeyAssertion) -> Result<(), PersonalAccountError> {
    let ad = &a.authenticator_data;
    if ad.len() < 37 || a.client_data_json.len() > MAX_CLIENT_DATA {
        return Err(PersonalAccountError::InvalidPasskeyAssertion);
    }
    let mut rp = [0u8; 32];
    ad.slice(0..32).copy_into_slice(&mut rp);
    let flags = ad.get(32).unwrap_or(0);
    if rp != rp_id_hash.to_array() || flags & FLAG_USER_PRESENT == 0 || flags & FLAG_USER_VERIFIED == 0 {
        return Err(PersonalAccountError::InvalidPasskeyAssertion);
    }
    let mut buf = [0u8; MAX_CLIENT_DATA as usize];
    let json = &mut buf[..a.client_data_json.len() as usize];
    a.client_data_json.copy_into_slice(json);
    let mut expected = [0u8; 13 + 43 + 1];
    expected[..13].copy_from_slice(b"\"challenge\":\"");
    expected[13..56].copy_from_slice(&challenge(payload));
    expected[56] = b'"';
    if !contains(json, b"\"type\":\"webauthn.get\"") || !contains(json, &expected) {
        return Err(PersonalAccountError::InvalidPasskeyAssertion);
    }
    let mut message = ad.clone();
    message.append(&Bytes::from(e.crypto().sha256(&a.client_data_json).to_bytes()));
    e.crypto()
        .secp256r1_verify(&a.public_key, &e.crypto().sha256(&message), &a.signature);
    Ok(())
}

fn allowed(e: &Env, name: &Symbol, names: &[&str]) -> bool {
    names.iter().any(|n| *name == Symbol::new(e, n))
}

#[contractimpl]
impl CustomAccountInterface for PersonalAccount {
    type Error = PersonalAccountError;
    type Signature = Vec<Approval>;

    fn __check_auth(
        e: Env,
        signature_payload: Hash<32>,
        approvals: Vec<Approval>,
        auth_contexts: Vec<Context>,
    ) -> Result<(), PersonalAccountError> {
        let p = policy(&e);
        let state = PersonalAccount::state(e.clone());
        let payload = signature_payload.to_array();
        let message = Bytes::from_array(&e, &payload);
        let mut seen: Vec<Bytes> = Vec::new(&e);
        let (mut devices, mut factors) = (0u32, 0u32);
        for approval in approvals.iter() {
            let id = match &approval {
                Approval::Ed25519(k, _) => Bytes::from(k),
                Approval::Passkey(a) => Bytes::from(&a.public_key),
            };
            if seen.contains(&id) {
                return Err(PersonalAccountError::DuplicateSigner);
            }
            match approval {
                Approval::Ed25519(key, signature) => {
                    if p.signers.contains(&Device::Ed25519(key.clone())) {
                        devices += 1;
                    } else if p.recovery.contains(&key) {
                        factors += 1;
                    } else {
                        return Err(PersonalAccountError::UnknownSigner);
                    }
                    e.crypto().ed25519_verify(&key, &message, &signature);
                }
                Approval::Passkey(a) => {
                    if !p.signers.contains(&Device::Passkey(a.public_key.clone())) {
                        return Err(PersonalAccountError::UnknownSigner);
                    }
                    verify_passkey(&e, &payload, &p.rp_id_hash, &a)?;
                    devices += 1;
                }
            }
            seen.push_back(id);
        }
        let me = e.current_contract_address();
        let merge = symbol_short!("merge");
        for context in auth_contexts.iter() {
            let Context::Contract(ContractContext { contract, fn_name, .. }) = context else {
                return Err(PersonalAccountError::ContextNotAllowed);
            };
            let ok = if contract == me {
                if allowed(&e, &fn_name, &["self_lock", "cancel_recovery"]) {
                    devices + factors >= 1
                } else if allowed(&e, &fn_name, &["begin_recovery", "unlock"]) {
                    factors >= p.recovery_threshold
                } else if allowed(&e, &fn_name, &["set_signers"]) {
                    devices >= 1 && state == AccountState::Active
                } else {
                    return Err(PersonalAccountError::ContextNotAllowed);
                }
            } else {
                match state {
                    AccountState::Active => devices >= 1,
                    AccountState::SignersRotated => {
                        devices >= 1 && (fn_name == merge || allowed(&e, &fn_name, &["rekey"]))
                    }
                    AccountState::Locked => fn_name == merge && devices + factors >= 1,
                }
            };
            if !ok {
                return Err(PersonalAccountError::NotEnoughApprovals);
            }
        }
        Ok(())
    }
}
