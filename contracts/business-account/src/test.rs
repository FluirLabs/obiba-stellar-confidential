extern crate std;

use ed25519_dalek::{Signer, SigningKey};
use soroban_sdk::{
    auth::{Context, ContractContext},
    contract, contractimpl,
    testutils::{Address as _, Ledger},
    vec,
    xdr::{
        InvokeContractArgs, ScAddress, ScSymbol, ScVal, SorobanAddressCredentials,
        SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
        SorobanCredentials, VecM,
    },
    Address, Bytes, BytesN, Env, IntoVal, Symbol, TryFromVal, Val, Vec,
};
use std::vec::Vec as StdVec;

use crate::contract::{
    Approval, BusinessAccount, BusinessAccountClient, BusinessAccountError, LineProof, RunApproval,
    RunAuth, RunPurpose,
};

#[contract]
struct PayingToken;

#[contractimpl]
impl PayingToken {
    pub fn confidential_transfer(e: Env, from: Address, to: Address, _data: Bytes) -> u32 {
        from.require_auth();
        let paid: u32 = e.storage().instance().get(&to).unwrap_or(0) + 1;
        e.storage().instance().set(&to, &paid);
        paid
    }
}

struct Setup {
    e: Env,
    account: BusinessAccountClient<'static>,
    token: Address,
    keys: StdVec<SigningKey>,
}

fn key(i: u8) -> SigningKey {
    SigningKey::from_bytes(&[i; 32])
}

fn public(e: &Env, k: &SigningKey) -> BytesN<32> {
    BytesN::from_array(e, &k.verifying_key().to_bytes())
}

fn setup(signers: u8, threshold: u32) -> Setup {
    let e = Env::default();
    e.ledger().set_sequence_number(1_000);
    let token = e.register(PayingToken, ());
    let keys: StdVec<SigningKey> = (1..=signers).map(key).collect();
    let mut pks = Vec::new(&e);
    for k in &keys {
        pks.push_back(public(&e, k));
    }
    let account = e.register(BusinessAccount, (pks, threshold, token.clone()));
    Setup {
        account: BusinessAccountClient::new(&e, &account),
        e,
        token,
        keys,
    }
}

fn transfer(s: &Setup, to: &Address, data: &Bytes) -> Context {
    Context::Contract(ContractContext {
        contract: s.token.clone(),
        fn_name: Symbol::new(&s.e, "confidential_transfer"),
        args: (s.account.address.clone(), to.clone(), data.clone()).into_val(&s.e),
    })
}

fn leaf_of(s: &Setup, index: u32, context: &Context) -> BytesN<32> {
    let Context::Contract(c) = context else {
        panic!()
    };
    s.account
        .line_leaf(&index, &c.contract, &c.fn_name, &c.args)
}

fn node(e: &Env, left: &BytesN<32>, right: &BytesN<32>) -> BytesN<32> {
    let mut b = Bytes::from_array(e, &[1u8]);
    b.append(&Bytes::from_array(e, &left.to_array()));
    b.append(&Bytes::from_array(e, &right.to_array()));
    e.crypto().sha256(&b).to_bytes()
}

fn tree(e: &Env, leaves: &[BytesN<32>]) -> (BytesN<32>, StdVec<Vec<BytesN<32>>>) {
    let mut size = 1;
    while size < leaves.len() {
        size *= 2;
    }
    let mut level: StdVec<BytesN<32>> = leaves.to_vec();
    level.resize(size, BytesN::from_array(e, &[0u8; 32]));
    let mut paths: StdVec<Vec<BytesN<32>>> = (0..leaves.len()).map(|_| Vec::new(e)).collect();
    let mut positions: StdVec<usize> = (0..leaves.len()).collect();
    while level.len() > 1 {
        for (leaf, pos) in positions.iter_mut().enumerate() {
            paths[leaf].push_back(level[*pos ^ 1].clone());
            *pos /= 2;
        }
        level = level.chunks(2).map(|p| node(e, &p[0], &p[1])).collect();
    }
    (level[0].clone(), paths)
}

struct Run {
    run: RunApproval,
    contexts: StdVec<Context>,
    paths: StdVec<Vec<BytesN<32>>>,
}

fn plan(s: &Setup, lines: &[(Address, Bytes)], nonce: u64, expiry: u32) -> Run {
    let contexts: StdVec<Context> = lines.iter().map(|(to, d)| transfer(s, to, d)).collect();
    let leaves: StdVec<BytesN<32>> = contexts
        .iter()
        .enumerate()
        .map(|(i, c)| leaf_of(s, i as u32, c))
        .collect();
    let (root, paths) = tree(&s.e, &leaves);
    Run {
        run: RunApproval {
            run_id: BytesN::from_array(&s.e, &[7u8; 32]),
            root,
            line_count: lines.len() as u32,
            issued_ledger: s.e.ledger().sequence(),
            expiry_ledger: expiry,
            nonce,
            policy_version: s.account.policy_version(),
            purpose: RunPurpose::Payroll,
        },
        contexts,
        paths,
    }
}

fn sign(s: &Setup, run: &RunApproval, signers: &[usize]) -> Vec<Approval> {
    let digest = s.account.run_digest(run).to_array();
    let mut out = Vec::new(&s.e);
    for &i in signers {
        out.push_back(Approval {
            public_key: public(&s.e, &s.keys[i]),
            signature: BytesN::from_array(&s.e, &s.keys[i].sign(&digest).to_bytes()),
        });
    }
    out
}

fn auth(s: &Setup, r: &Run, approvals: Vec<Approval>, picks: &[usize]) -> (RunAuth, Vec<Context>) {
    let mut lines = Vec::new(&s.e);
    let mut contexts = Vec::new(&s.e);
    for &i in picks {
        lines.push_back(LineProof {
            index: i as u32,
            path: r.paths[i].clone(),
        });
        contexts.push_back(r.contexts[i].clone());
    }
    (
        RunAuth {
            run: r.run.clone(),
            approvals,
            lines,
        },
        contexts,
    )
}

fn check(s: &Setup, a: &RunAuth, contexts: &Vec<Context>) -> Result<(), BusinessAccountError> {
    let payload = BytesN::from_array(&s.e, &[0u8; 32]);
    match s.e.try_invoke_contract_check_auth::<BusinessAccountError>(
        &s.account.address,
        &payload,
        a.clone().into_val(&s.e),
        contexts,
    ) {
        Ok(()) => Ok(()),
        Err(Ok(e)) => Err(e),
        Err(Err(_)) => Err(BusinessAccountError::InvalidPolicy),
    }
}

fn lines(s: &Setup, n: usize) -> StdVec<(Address, Bytes)> {
    (0..n)
        .map(|i| {
            (
                Address::generate(&s.e),
                Bytes::from_array(&s.e, &[i as u8 + 1; 48]),
            )
        })
        .collect()
}

#[test]
fn single_admin_approves_a_run_with_one_signature() {
    let s = setup(1, 1);
    let r = plan(&s, &lines(&s, 3), 0, 1_100);
    let (a, c) = auth(&s, &r, sign(&s, &r.run, &[0]), &[0, 1, 2]);
    assert_eq!(check(&s, &a, &c), Ok(()));
    let digest = s.account.run_digest(&r.run);
    assert!(s.account.is_executed(&digest, &2));
}

#[test]
fn maker_checker_needs_two_distinct_registered_signers() {
    let s = setup(3, 2);
    let r = plan(&s, &lines(&s, 2), 0, 1_100);
    let (one, c) = auth(&s, &r, sign(&s, &r.run, &[0]), &[0]);
    assert_eq!(
        check(&s, &one, &c),
        Err(BusinessAccountError::NotEnoughApprovals)
    );
    let (twice, c) = auth(&s, &r, sign(&s, &r.run, &[0, 0]), &[0]);
    assert_eq!(
        check(&s, &twice, &c),
        Err(BusinessAccountError::DuplicateSigner)
    );

    let outsider = key(9);
    let digest = s.account.run_digest(&r.run).to_array();
    let mut stranger = sign(&s, &r.run, &[0]);
    stranger.push_back(Approval {
        public_key: public(&s.e, &outsider),
        signature: BytesN::from_array(&s.e, &outsider.sign(&digest).to_bytes()),
    });
    let (a, c) = auth(&s, &r, stranger, &[0]);
    assert_eq!(check(&s, &a, &c), Err(BusinessAccountError::UnknownSigner));

    let (ok, c) = auth(&s, &r, sign(&s, &r.run, &[0, 2]), &[0, 1]);
    assert_eq!(check(&s, &ok, &c), Ok(()));
}

#[test]
fn changing_any_line_after_approval_invalidates_it() {
    let s = setup(2, 2);
    let planned = lines(&s, 3);
    let r = plan(&s, &planned, 0, 1_100);
    let approvals = sign(&s, &r.run, &[0, 1]);

    let (a, mut c) = auth(&s, &r, approvals.clone(), &[1]);
    c.set(0, transfer(&s, &Address::generate(&s.e), &planned[1].1));
    assert_eq!(
        check(&s, &a, &c),
        Err(BusinessAccountError::LineNotApproved)
    );

    let (a, mut c) = auth(&s, &r, approvals.clone(), &[1]);
    let mut tampered = planned[1].1.clone();
    tampered.set(0, tampered.get(0).unwrap() ^ 1);
    c.set(0, transfer(&s, &planned[1].0, &tampered));
    assert_eq!(
        check(&s, &a, &c),
        Err(BusinessAccountError::LineNotApproved)
    );

    let (mut a, c) = auth(&s, &r, approvals.clone(), &[1]);
    a.lines.set(
        0,
        LineProof {
            index: 0,
            path: r.paths[1].clone(),
        },
    );
    assert_eq!(
        check(&s, &a, &c),
        Err(BusinessAccountError::LineNotApproved)
    );

    let (mut a, c) = auth(&s, &r, approvals, &[1]);
    a.run.root = BytesN::from_array(&s.e, &[3u8; 32]);
    assert!(check(&s, &a, &c).is_err());
}

#[test]
fn approval_binds_business_network_expiry_and_nonce() {
    let s = setup(1, 1);
    let r = plan(&s, &lines(&s, 1), 0, 1_100);

    let mut pks = Vec::new(&s.e);
    pks.push_back(public(&s.e, &s.keys[0]));
    let other = BusinessAccountClient::new(
        &s.e,
        &s.e.register(BusinessAccount, (pks, 1u32, s.token.clone())),
    );
    assert_ne!(other.address, s.account.address);
    let digest = other.run_digest(&r.run).to_array();
    assert_ne!(digest, s.account.run_digest(&r.run).to_array());
    let mut foreign = Vec::new(&s.e);
    foreign.push_back(Approval {
        public_key: public(&s.e, &s.keys[0]),
        signature: BytesN::from_array(&s.e, &s.keys[0].sign(&digest).to_bytes()),
    });
    let (a, c) = auth(&s, &r, foreign, &[0]);
    assert!(check(&s, &a, &c).is_err());

    let approvals = sign(&s, &r.run, &[0]);
    s.e.ledger().with_mut(|l| l.network_id = [5u8; 32]);
    let (a, c) = auth(&s, &r, approvals.clone(), &[0]);
    assert!(check(&s, &a, &c).is_err());
    s.e.ledger().with_mut(|l| l.network_id = [0u8; 32]);

    s.e.ledger().with_mut(|l| l.sequence_number = 1_101);
    assert_eq!(
        check(&s, &a, &c),
        Err(BusinessAccountError::ApprovalExpired)
    );
    s.e.ledger().with_mut(|l| l.sequence_number = 1_000);

    let far = plan(&s, &lines(&s, 1), 0, 1_000 + 7 * 17_280 + 1);
    let (a, c) = auth(&s, &far, sign(&s, &far.run, &[0]), &[0]);
    assert_eq!(
        check(&s, &a, &c),
        Err(BusinessAccountError::ApprovalTooLong)
    );
}

#[test]
fn raising_the_minimum_nonce_revokes_outstanding_approvals() {
    let s = setup(1, 1);
    let r = plan(&s, &lines(&s, 1), 4, 1_100);
    let (a, c) = auth(&s, &r, sign(&s, &r.run, &[0]), &[0]);
    s.e.mock_all_auths();
    s.account.revoke_approvals(&5);
    s.e.set_auths(&[]);
    assert_eq!(
        check(&s, &a, &c),
        Err(BusinessAccountError::ApprovalRevoked)
    );
}

#[test]
fn a_line_executes_only_once() {
    let s = setup(1, 1);
    let r = plan(&s, &lines(&s, 2), 0, 1_100);
    let (a, c) = auth(&s, &r, sign(&s, &r.run, &[0]), &[0]);
    assert_eq!(check(&s, &a, &c), Ok(()));
    assert_eq!(
        check(&s, &a, &c),
        Err(BusinessAccountError::LineAlreadyExecuted)
    );
    let (b, c) = auth(&s, &r, sign(&s, &r.run, &[0]), &[1]);
    assert_eq!(check(&s, &b, &c), Ok(()));
}

#[test]
fn calls_to_other_contracts_are_refused() {
    let s = setup(1, 1);
    let r = plan(&s, &lines(&s, 1), 0, 1_100);
    let (a, _) = auth(&s, &r, sign(&s, &r.run, &[0]), &[0]);
    let foreign = vec![
        &s.e,
        Context::Contract(ContractContext {
            contract: Address::generate(&s.e),
            fn_name: Symbol::new(&s.e, "transfer"),
            args: Vec::<Val>::new(&s.e),
        }),
    ];
    assert_eq!(
        check(&s, &a, &foreign),
        Err(BusinessAccountError::ContextNotAllowed)
    );
}

#[test]
fn line_count_must_match_the_calls() {
    let s = setup(1, 1);
    let r = plan(&s, &lines(&s, 2), 0, 1_100);
    let (a, _) = auth(&s, &r, sign(&s, &r.run, &[0]), &[0]);
    let both: Vec<Context> = vec![&s.e, r.contexts[0].clone(), r.contexts[1].clone()];
    assert_eq!(
        check(&s, &a, &both),
        Err(BusinessAccountError::LineCountMismatch)
    );
}

#[test]
fn invalid_policies_are_refused_at_construction() {
    let e = Env::default();
    let token = Address::generate(&e);
    let k = public(&e, &key(1));
    for (signers, threshold) in [
        (vec![&e, k.clone()], 0u32),
        (vec![&e, k.clone()], 2u32),
        (vec![&e, k.clone(), k.clone()], 1u32),
    ] {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            e.register(BusinessAccount, (signers.clone(), threshold, token.clone()))
        }));
        assert!(result.is_err());
    }
}

fn entry(
    s: &Setup,
    a: &RunAuth,
    to: &Address,
    data: &Bytes,
    nonce: i64,
) -> SorobanAuthorizationEntry {
    let args: StdVec<ScVal> = [
        s.account.address.clone().into_val(&s.e),
        to.clone().into_val(&s.e),
        data.clone().into_val(&s.e),
    ]
    .iter()
    .map(|v: &Val| ScVal::try_from_val(&s.e, v).unwrap())
    .collect();
    SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: ScAddress::from(&s.account.address),
            nonce,
            signature_expiration_ledger: s.e.ledger().sequence() + 50,
            signature: {
                let v: Val = a.clone().into_val(&s.e);
                ScVal::try_from_val(&s.e, &v).unwrap()
            },
        }),
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::from(&s.token),
                function_name: ScSymbol("confidential_transfer".try_into().unwrap()),
                args: args.try_into().unwrap(),
            }),
            sub_invocations: VecM::default(),
        },
    }
}

#[test]
fn the_token_call_itself_enforces_the_approval() {
    let s = setup(3, 2);
    let planned = lines(&s, 2);
    let r = plan(&s, &planned, 0, 1_100);
    let token = PayingTokenClient::new(&s.e, &s.token);

    let (one, _) = auth(&s, &r, sign(&s, &r.run, &[1]), &[0]);
    s.e.set_auths(&[entry(&s, &one, &planned[0].0, &planned[0].1, 1)]);
    assert!(token
        .try_confidential_transfer(&s.account.address, &planned[0].0, &planned[0].1)
        .is_err());

    let (two, _) = auth(&s, &r, sign(&s, &r.run, &[0, 1]), &[0]);
    let other = Address::generate(&s.e);
    s.e.set_auths(&[entry(&s, &two, &other, &planned[0].1, 2)]);
    assert!(token
        .try_confidential_transfer(&s.account.address, &other, &planned[0].1)
        .is_err());

    s.e.set_auths(&[entry(&s, &two, &planned[0].0, &planned[0].1, 3)]);
    assert_eq!(
        token.confidential_transfer(&s.account.address, &planned[0].0, &planned[0].1),
        1
    );

    s.e.set_auths(&[entry(&s, &two, &planned[0].0, &planned[0].1, 4)]);
    assert!(token
        .try_confidential_transfer(&s.account.address, &planned[0].0, &planned[0].1)
        .is_err());
}

#[path = "acceptance_test.rs"]
mod acceptance_tests;

#[path = "survivor_test.rs"]
mod survivor_tests;

#[path = "approvals_test.rs"]
mod approvals_tests;
