extern crate std;

use super::{deploy, fixture_guardians, Deployment};
use crate::{DepositReceipt, INITIAL_POOL_CAP};
use soroban_sdk::{
    testutils::{Address as _, Events as _},
    token::{StellarAssetClient, TokenClient},
    xdr::{ContractEventBody, ScSymbol, ScVal},
    Address, BytesN, Env, Error,
};
use stellar_confidential::{ConfidentialAccount, ConfidentialTokenStorageKey};

const AMOUNT: i128 = 10;

struct Rig {
    d: Deployment,
    payer: Address,
    recipient: Address,
    sac: TokenClient<'static>,
}

fn rig() -> Rig {
    let d = deploy(None);
    d.e.mock_all_auths();
    let payer = Address::generate(&d.e);
    let recipient = Address::generate(&d.e);
    d.e.as_contract(&d.token.address, || {
        let point = BytesN::from_array(&d.e, &[0; 64]);
        d.e.storage().persistent().set(
            &ConfidentialTokenStorageKey::Account(recipient.clone()),
            &ConfidentialAccount {
                spending_public_key: point.clone(),
                viewing_public_key: point.clone(),
                spendable_commitment: point.clone(),
                receiving_commitment: point,
                auditor_id: 1,
            },
        );
    });
    super::enroll(&d.e, &d.token.address, &recipient, 1);
    for address in [&payer, &recipient] {
        d.token.set_admitted(address, &true, &d.registrar);
    }
    let asset = d.token.underlying_asset();
    StellarAssetClient::new(&d.e, &asset).mint(&payer, &(INITIAL_POOL_CAP * 2));
    let sac = TokenClient::new(&d.e, &asset);
    Rig { d, payer, recipient, sac }
}

fn ledger(e: &Env) -> std::vec::Vec<std::string::String> {
    e.to_ledger_snapshot()
        .ledger_entries
        .iter()
        .map(|entry| std::format!("{entry:?}"))
        .collect()
}

fn values_without_auth_nonces(e: &Env) -> std::vec::Vec<std::string::String> {
    e.to_ledger_snapshot()
        .ledger_entries
        .iter()
        .map(|(key, (entry, _))| std::format!("{key:?} {entry:?}"))
        .filter(|entry| !entry.contains("LedgerKeyNonce"))
        .collect()
}

fn ttl_changes(e: &Env, before: &[std::string::String]) -> usize {
    let after = ledger(e);
    before
        .iter()
        .filter(|entry| !entry.contains("LedgerKeyNonce") && !after.contains(entry))
        .count()
}

fn topic_names(e: &Env, contract: &Address) -> std::vec::Vec<std::string::String> {
    e.events()
        .all()
        .filter_by_contract(contract)
        .events()
        .iter()
        .map(|event| {
            let ContractEventBody::V0(body) = &event.body;
            match body.topics.first() {
                Some(ScVal::Symbol(ScSymbol(name))) => name.to_utf8_string_lossy(),
                _ => std::string::String::new(),
            }
        })
        .collect()
}

fn failed_call_events(e: &Env) -> usize {
    e.host()
        .get_events()
        .unwrap()
        .0
        .iter()
        .filter(|event| event.failed_call)
        .count()
}

fn code(error: Error) -> u32 {
    error.get_code()
}

fn rejected_deposit(r: &Rig, amount: i128) -> u32 {
    let before = ledger(&r.d.e);
    let error = r
        .d
        .token
        .try_deposit(&r.payer, &r.recipient, &amount)
        .err()
        .unwrap()
        .unwrap();
    assert_eq!(ledger(&r.d.e), before, "a reverted deposit changed ledger state");
    assert!(topic_names(&r.d.e, &r.d.token.address).is_empty());
    assert!(topic_names(&r.d.e, &r.sac.address).is_empty());
    std::println!(
        "golden deposit amount={amount} -> Error(Contract, #{}) ledger_unchanged=true visible_events=0 failed_call_events={}",
        code(error),
        failed_call_events(&r.d.e)
    );
    code(error)
}

fn rejected_receipt(r: &Rig, amount: i128) -> DepositReceipt {
    let before = values_without_auth_nonces(&r.d.e);
    let full = ledger(&r.d.e);
    let nonces = full.len() - before.len();
    let receipt = r.d.token.deposit_with_receipt(&r.payer, &r.recipient, &amount);
    assert_eq!(values_without_auth_nonces(&r.d.e), before, "a rejected receipt changed a stored value");
    assert_eq!(ledger(&r.d.e).len() - before.len(), nonces + 1);
    let ttl = ttl_changes(&r.d.e, &full);
    let expected_ttl = usize::from(receipt == DepositReceipt::BusinessCapExceeded);
    assert_eq!(ttl, expected_ttl, "TTL extensions after a rejected receipt");
    assert_eq!(topic_names(&r.d.e, &r.d.token.address), ["deposit_rejected"]);
    assert!(topic_names(&r.d.e, &r.sac.address).is_empty());
    std::println!("golden deposit_with_receipt amount={amount} -> {receipt:?} values_unchanged=true new_auth_nonces=1 ttl_extended_entries={ttl} events=[deposit_rejected]");
    receipt
}

fn gate(r: &Rig, receipt: bool) -> u32 {
    let before = ledger(&r.d.e);
    let error = if receipt {
        r.d.token
            .try_deposit_with_receipt(&r.payer, &r.recipient, &1)
            .err()
            .unwrap()
            .unwrap()
    } else {
        r.d.token
            .try_deposit(&r.payer, &r.recipient, &1)
            .err()
            .unwrap()
            .unwrap()
    };
    assert_eq!(ledger(&r.d.e), before);
    assert!(topic_names(&r.d.e, &r.d.token.address).is_empty());
    std::println!(
        "golden {} gate -> Error(Contract, #{}) ledger_unchanged=true visible_events=0",
        if receipt { "deposit_with_receipt" } else { "deposit" },
        code(error)
    );
    code(error)
}

fn unset_cap(r: &Rig) {
    r.d.e.as_contract(&r.d.token.address, || {
        let mut state = crate::pilot::policy(&r.d.e);
        state.cap = None;
        crate::pilot::store(&r.d.e, &state);
    });
}

fn lower_business(r: &Rig, cap: i128) {
    let guards = fixture_guardians(&r.d.e);
    r.d.token
        .lower_business_cap(&1, &cap, &guards.get(0).unwrap(), &guards.get(1).unwrap());
}

#[test]
fn golden_deposit_success_moves_funds_counts_the_business_and_emits_deposit() {
    let r = rig();
    r.d.token.deposit(&r.payer, &r.recipient, &AMOUNT);
    assert_eq!(r.sac.balance(&r.d.token.address), AMOUNT);
    assert_eq!(r.sac.balance(&r.payer), INITIAL_POOL_CAP * 2 - AMOUNT);
    assert_eq!(r.d.token.business_deposits(&1), AMOUNT);
    r.d.token.deposit(&r.payer, &r.recipient, &AMOUNT);
    assert_eq!(topic_names(&r.d.e, &r.d.token.address), ["deposit"]);
    assert_eq!(topic_names(&r.d.e, &r.sac.address), ["transfer"]);
    std::println!("golden deposit success -> reserve={} business=1:{} events=[deposit] sac_events=[transfer]", 2 * AMOUNT, 2 * AMOUNT);
}

#[test]
fn golden_deposit_cap_errors_revert_with_their_codes_and_leave_nothing() {
    let r = rig();
    unset_cap(&r);
    assert_eq!(rejected_deposit(&r, 1), 3427);
    assert_eq!(rejected_deposit(&r, 0), 3427);

    let r = rig();
    assert_eq!(rejected_deposit(&r, INITIAL_POOL_CAP + 1), 3428);
    r.d.token.deposit(&r.payer, &r.recipient, &(INITIAL_POOL_CAP - 1));
    assert_eq!(rejected_deposit(&r, 2), 3428);

    let r = rig();
    lower_business(&r, 5);
    assert_eq!(rejected_deposit(&r, 6), 3429);
    r.d.token.deposit(&r.payer, &r.recipient, &5);
    assert_eq!(rejected_deposit(&r, 1), 3429);
}

#[test]
fn golden_deposit_with_receipt_success_and_each_rejection() {
    let r = rig();
    assert_eq!(
        r.d.token.deposit_with_receipt(&r.payer, &r.recipient, &AMOUNT),
        DepositReceipt::Deposited
    );
    assert_eq!(topic_names(&r.d.e, &r.d.token.address), ["deposit"]);
    assert_eq!(r.sac.balance(&r.d.token.address), AMOUNT);
    assert_eq!(r.d.token.business_deposits(&1), AMOUNT);
    std::println!("golden deposit_with_receipt success -> Deposited events=[deposit]");

    let r = rig();
    unset_cap(&r);
    assert_eq!(rejected_receipt(&r, 1), DepositReceipt::PoolCapUnset);

    let r = rig();
    assert_eq!(
        rejected_receipt(&r, INITIAL_POOL_CAP + 1),
        DepositReceipt::PoolCapExceeded
    );

    let r = rig();
    lower_business(&r, 5);
    assert_eq!(rejected_receipt(&r, 6), DepositReceipt::BusinessCapExceeded);
}

#[test]
fn golden_paused_frozen_and_unadmitted_deposits_revert_before_the_cap() {
    for receipt in [false, true] {
        let r = rig();
        let guards = fixture_guardians(&r.d.e);
        r.d.token
            .pause(&guards.get(0).unwrap(), &guards.get(1).unwrap());
        assert_eq!(gate(&r, receipt), 3424);

        let r = rig();
        r.d.token.freeze(&r.recipient, &r.d.timelock.address);
        assert_eq!(gate(&r, receipt), 3425);

        let r = rig();
        r.d.token.freeze(&r.payer, &r.d.timelock.address);
        assert_eq!(gate(&r, receipt), 3425);

        let r = rig();
        r.d.token.set_admitted(&r.payer, &false, &r.d.registrar);
        assert_eq!(gate(&r, receipt), 3426);

        let r = rig();
        r.d.token.set_admitted(&r.recipient, &false, &r.d.registrar);
        assert_eq!(gate(&r, receipt), 3426);
    }
}
