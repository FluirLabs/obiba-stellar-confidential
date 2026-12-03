use soroban_sdk::{
    auth::{Context, ContractContext, CustomAccountInterface},
    contract, contracterror, contractevent, contractimpl, contracttype,
    crypto::Hash,
    panic_with_error,
    xdr::ToXdr,
    Address, Bytes, BytesN, Env, Symbol, Val, Vec,
};

const DOMAIN: &[u8] = b"obiba-run-v2";
const MAX_LINES: u32 = 1 << MAX_DEPTH;
const PAYROLL_FUNCTIONS: [&str; 4] = ["confidential_transfer", "merge", "deposit", "deposit_with_receipt"];
const ADMIN_TOKEN_FUNCTIONS: [&str; 6] = ["register", "withdraw", "set_spender", "revoke_spender", "reserve_exit", "cancel_exit"];
const MAX_DEPTH: u32 = 16;
const DAY_IN_LEDGERS: u32 = 17_280;
const EXECUTED_EXTEND: u32 = 30 * DAY_IN_LEDGERS;
const MAX_APPROVAL_LEDGERS: u32 = 7 * DAY_IN_LEDGERS;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum BusinessAccountError {
    InvalidPolicy = 3700,
    LineCountMismatch = 3701,
    ApprovalExpired = 3702,
    ApprovalRevoked = 3703,
    UnknownSigner = 3704,
    DuplicateSigner = 3705,
    NotEnoughApprovals = 3706,
    ContextNotAllowed = 3707,
    LineNotApproved = 3708,
    LineAlreadyExecuted = 3709,
    NonceMustIncrease = 3710,
    ApprovalTooLong = 3711,
    ApprovalNotYetValid = 3712,
    StalePolicy = 3713,
    LineOutOfRange = 3714,
    PurposeNotAllowed = 3715,
    InvalidRun = 3716,
}

#[contracttype]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum RunPurpose {
    Payroll = 1,
    Administration = 2,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunApproval {
    pub run_id: BytesN<32>,
    pub root: BytesN<32>,
    pub line_count: u32,
    pub issued_ledger: u32,
    pub expiry_ledger: u32,
    pub nonce: u64,
    pub policy_version: u32,
    pub purpose: RunPurpose,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Approval {
    pub public_key: BytesN<32>,
    pub signature: BytesN<64>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LineProof {
    pub index: u32,
    pub path: Vec<BytesN<32>>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunAuth {
    pub run: RunApproval,
    pub approvals: Vec<Approval>,
    pub lines: Vec<LineProof>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Policy {
    pub signers: Vec<BytesN<32>>,
    pub threshold: u32,
    pub token: Address,
}

#[contracttype]
enum Key {
    Policy,
    MinNonce,
    PolicyVersion,
    Executed(BytesN<32>, u32),
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LineExecuted {
    #[topic]
    pub run_id: BytesN<32>,
    pub index: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyChanged {
    pub signers: u32,
    pub threshold: u32,
    pub version: u32,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovalsRevoked {
    pub min_nonce: u64,
}

#[contract]
pub struct BusinessAccount;

fn check_policy(e: &Env, policy: &Policy) {
    let n = policy.signers.len();
    if policy.threshold == 0 || policy.threshold > n {
        panic_with_error!(e, BusinessAccountError::InvalidPolicy);
    }
    for i in 0..n {
        for j in (i + 1)..n {
            if policy.signers.get_unchecked(i) == policy.signers.get_unchecked(j) {
                panic_with_error!(e, BusinessAccountError::InvalidPolicy);
            }
        }
    }
}

fn policy(e: &Env) -> Policy {
    e.storage().instance().get(&Key::Policy).unwrap()
}

fn min_nonce(e: &Env) -> u64 {
    e.storage().instance().get(&Key::MinNonce).unwrap_or(0)
}

fn policy_version(e: &Env) -> u32 {
    e.storage().instance().get(&Key::PolicyVersion).unwrap_or(1)
}

fn allowed(e: &Env, names: &[&str], fn_name: &Symbol) -> bool {
    names.iter().any(|n| Symbol::new(e, n) == *fn_name)
}

pub fn run_digest(e: &Env, business: &Address, run: &RunApproval) -> BytesN<32> {
    let mut b = Bytes::from_slice(e, DOMAIN);
    b.append(&business.clone().to_xdr(e));
    b.append(&Bytes::from_array(e, &e.ledger().network_id().to_array()));
    b.append(&Bytes::from_array(e, &run.run_id.to_array()));
    b.append(&Bytes::from_array(e, &run.root.to_array()));
    b.append(&Bytes::from_array(e, &run.line_count.to_be_bytes()));
    b.append(&Bytes::from_array(e, &run.issued_ledger.to_be_bytes()));
    b.append(&Bytes::from_array(e, &run.expiry_ledger.to_be_bytes()));
    b.append(&Bytes::from_array(e, &run.nonce.to_be_bytes()));
    b.append(&Bytes::from_array(e, &run.policy_version.to_be_bytes()));
    b.append(&Bytes::from_array(e, &(run.purpose as u32).to_be_bytes()));
    e.crypto().sha256(&b).to_bytes()
}

pub fn line_leaf(
    e: &Env,
    index: u32,
    contract: &Address,
    fn_name: &Symbol,
    args: &Vec<Val>,
) -> BytesN<32> {
    let mut b = Bytes::from_array(e, &[0u8]);
    b.append(&Bytes::from_array(e, &index.to_be_bytes()));
    b.append(&contract.clone().to_xdr(e));
    b.append(&fn_name.clone().to_xdr(e));
    b.append(&args.clone().to_xdr(e));
    e.crypto().sha256(&b).to_bytes()
}

pub fn merkle_root(e: &Env, leaf: &BytesN<32>, index: u32, path: &Vec<BytesN<32>>) -> BytesN<32> {
    if path.len() > MAX_DEPTH || (index >> path.len()) != 0 {
        panic_with_error!(e, BusinessAccountError::LineNotApproved);
    }
    let mut node = leaf.clone();
    for (level, sibling) in path.iter().enumerate() {
        let mut b = Bytes::from_array(e, &[1u8]);
        if (index >> level) & 1 == 0 {
            b.append(&Bytes::from_array(e, &node.to_array()));
            b.append(&Bytes::from_array(e, &sibling.to_array()));
        } else {
            b.append(&Bytes::from_array(e, &sibling.to_array()));
            b.append(&Bytes::from_array(e, &node.to_array()));
        }
        node = e.crypto().sha256(&b).to_bytes();
    }
    node
}

#[contractimpl]
impl BusinessAccount {
    pub fn __constructor(e: &Env, signers: Vec<BytesN<32>>, threshold: u32, token: Address) {
        let p = Policy {
            signers,
            threshold,
            token,
        };
        check_policy(e, &p);
        e.storage().instance().set(&Key::Policy, &p);
    }

    pub fn policy(e: &Env) -> Policy {
        policy(e)
    }

    pub fn min_nonce(e: &Env) -> u64 {
        min_nonce(e)
    }

    pub fn policy_version(e: &Env) -> u32 {
        policy_version(e)
    }

    pub fn run_digest(e: &Env, run: RunApproval) -> BytesN<32> {
        run_digest(e, &e.current_contract_address(), &run)
    }

    pub fn line_leaf(
        e: &Env,
        index: u32,
        contract: Address,
        fn_name: Symbol,
        args: Vec<Val>,
    ) -> BytesN<32> {
        line_leaf(e, index, &contract, &fn_name, &args)
    }

    pub fn is_executed(e: &Env, digest: BytesN<32>, index: u32) -> bool {
        e.storage().persistent().has(&Key::Executed(digest, index))
    }

    pub fn set_policy(e: &Env, signers: Vec<BytesN<32>>, threshold: u32) {
        e.current_contract_address().require_auth();
        let mut p = policy(e);
        p.signers = signers;
        p.threshold = threshold;
        check_policy(e, &p);
        e.storage().instance().set(&Key::Policy, &p);
        let version = policy_version(e) + 1;
        e.storage().instance().set(&Key::PolicyVersion, &version);
        PolicyChanged {
            signers: p.signers.len(),
            threshold,
            version,
        }
        .publish(e);
    }

    pub fn revoke_approvals(e: &Env, min_nonce: u64) {
        e.current_contract_address().require_auth();
        if min_nonce <= self::min_nonce(e) {
            panic_with_error!(e, BusinessAccountError::NonceMustIncrease);
        }
        e.storage().instance().set(&Key::MinNonce, &min_nonce);
        ApprovalsRevoked { min_nonce }.publish(e);
    }
}

#[contractimpl]
impl CustomAccountInterface for BusinessAccount {
    type Error = BusinessAccountError;
    type Signature = RunAuth;

    fn __check_auth(
        e: Env,
        _signature_payload: Hash<32>,
        auth: RunAuth,
        auth_contexts: Vec<Context>,
    ) -> Result<(), BusinessAccountError> {
        let p = policy(&e);
        let me = e.current_contract_address();
        if auth.lines.len() != auth_contexts.len() {
            return Err(BusinessAccountError::LineCountMismatch);
        }
        let now = e.ledger().sequence();
        let run = &auth.run;
        if run.line_count == 0 || run.line_count > MAX_LINES {
            return Err(BusinessAccountError::InvalidRun);
        }
        if run.issued_ledger > now {
            return Err(BusinessAccountError::ApprovalNotYetValid);
        }
        if run.expiry_ledger < now {
            return Err(BusinessAccountError::ApprovalExpired);
        }
        if run.expiry_ledger < run.issued_ledger || run.expiry_ledger - run.issued_ledger > MAX_APPROVAL_LEDGERS {
            return Err(BusinessAccountError::ApprovalTooLong);
        }
        if run.nonce < min_nonce(&e) {
            return Err(BusinessAccountError::ApprovalRevoked);
        }
        if run.policy_version != policy_version(&e) {
            return Err(BusinessAccountError::StalePolicy);
        }

        let digest = run_digest(&e, &me, &auth.run);
        let message = Bytes::from_array(&e, &digest.to_array());
        let mut seen: Vec<BytesN<32>> = Vec::new(&e);
        for approval in auth.approvals.iter() {
            if !p.signers.contains(&approval.public_key) {
                return Err(BusinessAccountError::UnknownSigner);
            }
            if seen.contains(&approval.public_key) {
                return Err(BusinessAccountError::DuplicateSigner);
            }
            e.crypto()
                .ed25519_verify(&approval.public_key, &message, &approval.signature);
            seen.push_back(approval.public_key);
        }
        if seen.len() < p.threshold {
            return Err(BusinessAccountError::NotEnoughApprovals);
        }

        for (context, line) in auth_contexts.iter().zip(auth.lines.iter()) {
            let Context::Contract(ContractContext {
                contract,
                fn_name,
                args,
            }) = context
            else {
                return Err(BusinessAccountError::ContextNotAllowed);
            };
            if contract != p.token && contract != me {
                return Err(BusinessAccountError::ContextNotAllowed);
            }
            let permitted = match run.purpose {
                RunPurpose::Payroll => contract == p.token && allowed(&e, &PAYROLL_FUNCTIONS, &fn_name),
                RunPurpose::Administration => contract == me || allowed(&e, &ADMIN_TOKEN_FUNCTIONS, &fn_name),
            };
            if !permitted {
                return Err(BusinessAccountError::PurposeNotAllowed);
            }
            if line.index >= run.line_count {
                return Err(BusinessAccountError::LineOutOfRange);
            }
            let leaf = line_leaf(&e, line.index, &contract, &fn_name, &args);
            if merkle_root(&e, &leaf, line.index, &line.path) != auth.run.root {
                return Err(BusinessAccountError::LineNotApproved);
            }
            let key = Key::Executed(digest.clone(), line.index);
            if e.storage().persistent().has(&key) {
                return Err(BusinessAccountError::LineAlreadyExecuted);
            }
            e.storage().persistent().set(&key, &true);
            e.storage()
                .persistent()
                .extend_ttl(&key, EXECUTED_EXTEND, EXECUTED_EXTEND);
            LineExecuted {
                run_id: auth.run.run_id.clone(),
                index: line.index,
            }
            .publish(&e);
        }
        Ok(())
    }
}
