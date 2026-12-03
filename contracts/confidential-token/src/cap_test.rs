extern crate std;

use super::support::{sim, values_without_auth_nonces, withdraw_data, Rng, Sim};
use crate::{DepositReceipt, TokenError, DEFAULT_BUSINESS_CAP, HARD_POOL_CAP, INITIAL_POOL_CAP, USDC_UNIT};
use soroban_sdk::{
    testutils::{Address as _, Events as _},
    xdr::{ContractEventBody, Limits, ScSymbol, ScVal, WriteXdr},
    Address, Error, InvokeError,
};
use std::collections::BTreeMap;

fn code<T, C>(r: Result<Result<T, C>, Result<Error, InvokeError>>) -> Option<u32> {
    match r {
        Ok(_) => None,
        Err(Ok(error)) => Some(error.get_code()),
        Err(Err(_)) => Some(u32::MAX),
    }
}

fn receipt_code(receipt: &DepositReceipt) -> Option<u32> {
    match receipt {
        DepositReceipt::Deposited => None,
        DepositReceipt::PoolCapUnset => Some(TokenError::PoolCapUnset as u32),
        DepositReceipt::PoolCapExceeded => Some(TokenError::PoolCapExceeded as u32),
        DepositReceipt::BusinessCapExceeded => Some(TokenError::BusinessCapExceeded as u32),
    }
}

fn token_events(s: &Sim) -> std::vec::Vec<(std::string::String, usize)> {
    s.e.events()
        .all()
        .filter_by_contract(&s.token.address)
        .events()
        .iter()
        .map(|event| {
            let ContractEventBody::V0(body) = &event.body;
            let name = match body.topics.first() {
                Some(ScVal::Symbol(ScSymbol(name))) => name.to_utf8_string_lossy(),
                _ => std::string::String::new(),
            };
            (name, event.to_xdr(Limits::none()).unwrap().len())
        })
        .collect()
}

struct Case {
    cap: Option<i128>,
    business_cap: Option<i128>,
    prior: i128,
    donation: i128,
    amount: i128,
}

fn prepare(case: &Case) -> (Sim, Address, Address) {
    let s = sim(3, true);
    let payer = s.user(1);
    let recipient = s.user(1);
    s.mint.mint(&payer, &HARD_POOL_CAP);
    s.token.raise_pool_cap(&HARD_POOL_CAP, &s.timelock);
    if case.prior > 0 {
        s.token.deposit(&payer, &recipient, &case.prior);
    }
    if case.donation > 0 {
        s.sac.transfer(&payer, &s.token.address, &case.donation);
    }
    if let Some(b) = case.business_cap {
        s.token.lower_business_cap(&1, &b, &s.guardian(0), &s.guardian(1));
    }
    match case.cap {
        Some(cap) if cap < HARD_POOL_CAP => s.token.lower_pool_cap(&cap, &s.guardian(0), &s.guardian(1)),
        Some(_) => {}
        None => s.e.as_contract(&s.token.address, || {
            let mut state = crate::pilot::policy(&s.e);
            state.cap = None;
            crate::pilot::store(&s.e, &state);
        }),
    }
    (s, payer, recipient)
}

#[test]
fn receipt_and_deposit_reach_the_same_decision_from_the_same_cap_function() {
    let source = include_str!("contract.rs");
    let hook = source.split("fn on_deposit").nth(1).unwrap().split("fn on_withdraw").next().unwrap();
    let receipt = source.split("pub fn deposit_with_receipt").nth(1).unwrap().split("pub fn lower_business_cap").next().unwrap();
    for body in [hook, receipt] {
        assert_eq!(body.matches("pilot::reserve_deposit(").count(), 1);
        assert_eq!(body.matches("halt::require_not_halted(e)").count(), 1);
        assert_eq!(body.matches("pilot::require_active(e, &[").count(), 1);
    }
    assert_eq!(source.matches("pilot::reserve_deposit(").count(), 2);

    let mut rng = Rng::new(7);
    let mut tally: BTreeMap<std::string::String, u32> = BTreeMap::new();
    for _ in 0..150 {
        let scale = 10_000 * USDC_UNIT;
        let case = Case {
            cap: match rng.below(5) {
                0 => None,
                1 => Some(HARD_POOL_CAP),
                _ => Some(rng.below(scale as u64) as i128),
            },
            business_cap: (rng.below(2) == 0).then(|| rng.below(scale as u64) as i128),
            prior: if rng.below(2) == 0 { 0 } else { rng.below(scale as u64 / 4) as i128 },
            donation: if rng.below(3) == 0 { rng.below(scale as u64 / 4) as i128 } else { 0 },
            amount: match rng.below(6) {
                0 => 0,
                1 => 1,
                _ => rng.below(scale as u64) as i128,
            },
        };
        let (a, payer_a, to_a) = prepare(&case);
        let (b, payer_b, to_b) = prepare(&case);
        let direct = code(a.token.try_deposit(&payer_a, &to_a, &case.amount));
        let receipt = b.token.deposit_with_receipt(&payer_b, &to_b, &case.amount);
        assert_eq!(direct, receipt_code(&receipt));
        assert_eq!(a.reserve(), b.reserve());
        assert_eq!(a.token.business_deposits(&1), b.token.business_deposits(&1));
        *tally.entry(std::format!("{receipt:?}")).or_default() += 1;
    }
    std::println!("differential deposit vs receipt over 150 random states: {tally:?}");
    assert_eq!(tally.len(), 4);
}

#[test]
fn a_rejected_receipt_moves_no_funds_keeps_every_value_and_emits_one_bounded_event() {
    for (case, want) in [
        (Case { cap: None, business_cap: None, prior: 0, donation: 0, amount: 5 }, DepositReceipt::PoolCapUnset),
        (Case { cap: Some(100), business_cap: None, prior: 60, donation: 0, amount: 41 }, DepositReceipt::PoolCapExceeded),
        (Case { cap: Some(HARD_POOL_CAP), business_cap: Some(50), prior: 50, donation: 0, amount: 1 }, DepositReceipt::BusinessCapExceeded),
    ] {
        let (s, payer, recipient) = prepare(&case);
        let reserve = s.reserve();
        let business = s.token.business_deposits(&1);
        let payer_balance = s.sac.balance(&payer);
        let before = values_without_auth_nonces(&s.e);
        let receipt = s.token.deposit_with_receipt(&payer, &recipient, &case.amount);
        let events = token_events(&s);
        let sac_events = s.e.events().all().filter_by_contract(&s.sac.address).events().len();
        assert_eq!(receipt, want);
        assert_ne!(receipt, DepositReceipt::Deposited);
        assert_eq!(s.reserve(), reserve);
        assert_eq!(s.token.business_deposits(&1), business);
        assert_eq!(s.sac.balance(&payer), payer_balance);
        assert_eq!(values_without_auth_nonces(&s.e), before);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, "deposit_rejected");
        assert!(events[0].1 <= 160, "event size {}", events[0].1);
        assert_eq!(sac_events, 0);
        std::println!("rejected receipt {want:?}: reserve, business total, payer balance and stored values unchanged; one event of {} bytes", events[0].1);
    }
}

#[test]
fn a_thousand_rejected_receipts_add_no_entries_and_one_fixed_size_event_each() {
    let case = Case { cap: Some(10), business_cap: None, prior: 10, donation: 0, amount: 1 };
    let (s, payer, recipient) = prepare(&case);
    let entries = |s: &Sim| -> usize {
        s.e.to_ledger_snapshot()
            .ledger_entries
            .iter()
            .filter(|(key, _)| !std::format!("{key:?}").contains("LedgerKeyNonce"))
            .count()
    };
    let instance_size = |s: &Sim| -> usize {
        s.e.to_ledger_snapshot()
            .ledger_entries
            .iter()
            .filter(|(key, _)| std::format!("{key:?}").contains("LedgerKeyContractInstance"))
            .map(|(_, (entry, _))| entry.to_xdr(Limits::none()).unwrap().len())
            .sum()
    };
    let start_entries = entries(&s);
    let start_instance = instance_size(&s);
    let before = values_without_auth_nonces(&s.e);
    let mut sizes = std::collections::BTreeSet::new();
    for _ in 0..1_000 {
        assert_eq!(
            s.token.deposit_with_receipt(&payer, &recipient, &1),
            DepositReceipt::PoolCapExceeded
        );
        let events = token_events(&s);
        assert_eq!(events.len(), 1);
        sizes.insert(events[0].1);
    }
    assert_eq!(entries(&s), start_entries);
    assert_eq!(instance_size(&s), start_instance);
    assert_eq!(values_without_auth_nonces(&s.e), before);
    assert_eq!(sizes.len(), 1);
    std::println!(
        "1000 rejected receipts: non-nonce entries {} -> {}, contract instances {} bytes -> {}, event sizes {:?}",
        start_entries,
        entries(&s),
        start_instance,
        instance_size(&s),
        sizes
    );
}

#[test]
fn receipt_and_deposit_refuse_paused_frozen_unadmitted_and_halted_alike() {
    type Setup = fn(&Sim, &Address, &Address);
    let setups: [(&str, Setup); 6] = [
        ("paused", |s, _, _| s.token.pause(&s.guardian(0), &s.guardian(1))),
        ("payer frozen", |s, p, _| s.token.freeze(p, &s.timelock)),
        ("recipient frozen", |s, _, r| s.token.freeze(r, &s.timelock)),
        ("payer not admitted", |s, p, _| s.token.set_admitted(p, &false, &s.registrar)),
        ("recipient not admitted", |s, _, r| s.token.set_admitted(r, &false, &s.registrar)),
        ("halted", |s, _, _| s.token.emergency_halt(&s.guardian(2))),
    ];
    for (name, setup) in setups {
        let case = Case { cap: Some(HARD_POOL_CAP), business_cap: None, prior: 0, donation: 0, amount: 1 };
        let (a, pa, ra) = prepare(&case);
        let (b, pb, rb) = prepare(&case);
        setup(&a, &pa, &ra);
        setup(&b, &pb, &rb);
        let direct = code(a.token.try_deposit(&pa, &ra, &1));
        let receipt = code(b.token.try_deposit_with_receipt(&pb, &rb, &1));
        assert!(direct.is_some(), "{name}");
        assert_eq!(direct, receipt, "{name}");
    }
}

struct Model {
    reserve: i128,
    cap: i128,
    paused: bool,
    totals: [i128; 3],
    balances: [i128; 3],
}

#[test]
fn random_sequences_match_a_reference_model() {
    let mut counts: BTreeMap<&str, u32> = BTreeMap::new();
    for seed in 1..=25u64 {
        let mut rng = Rng::new(seed * 31);
        let s = sim(3, true);
        s.token.raise_outflow_limit(&crate::OutflowScope::Pool, &crate::MAX_OUTFLOW_LIMIT, &s.timelock);
        s.token.raise_outflow_limit(&crate::OutflowScope::Group, &crate::MAX_OUTFLOW_LIMIT, &s.timelock);
        let users: std::vec::Vec<Address> = (1..=3).map(|id| s.user(id)).collect();
        let donor = Address::generate(&s.e);
        for user in users.iter().chain([&donor]) {
            s.mint.mint(user, &HARD_POOL_CAP);
        }
        let mut m = Model { reserve: 0, cap: INITIAL_POOL_CAP, paused: false, totals: [0; 3], balances: [0; 3] };
        let unit = USDC_UNIT * 100;
        for _ in 0..120 {
            let i = rng.below(3) as usize;
            let user = &users[i];
            match rng.below(9) {
                0..=3 => {
                    let amount = match rng.below(4) {
                        0 => 0,
                        1 => m.cap - m.reserve,
                        2 => m.cap - m.reserve + 1,
                        _ => rng.below(30) as i128 * unit,
                    }
                    .max(0);
                    let want = if m.paused {
                        Some(TokenError::PilotPaused as u32)
                    } else if m.reserve > m.cap || amount > m.cap - m.reserve {
                        Some(TokenError::PoolCapExceeded as u32)
                    } else if amount > DEFAULT_BUSINESS_CAP - m.totals[i] {
                        Some(TokenError::BusinessCapExceeded as u32)
                    } else {
                        None
                    };
                    let before = values_without_auth_nonces(&s.e);
                    let got = code(s.token.try_deposit(user, user, &amount));
                    assert_eq!(got, want, "seed {seed}");
                    if got.is_none() {
                        m.reserve += amount;
                        m.totals[i] += amount;
                        m.balances[i] += amount;
                        assert!(s.reserve() <= m.cap, "seed {seed}: accepted deposit left the reserve above the cap");
                        *counts.entry("deposit accepted").or_default() += 1;
                    } else {
                        assert_eq!(values_without_auth_nonces(&s.e), before, "seed {seed}: a rejected deposit changed state");
                        *counts.entry("deposit rejected").or_default() += 1;
                    }
                }
                4 | 5 => {
                    let amount = if m.balances[i] == 0 { 0 } else { 1 + rng.below(m.balances[i] as u64) as i128 };
                    assert_eq!(
                        code(s.token.try_withdraw(user, user, &amount, &withdraw_data(&s.e))),
                        None,
                        "seed {seed}: exit blocked paused={} reserve={} cap={}",
                        m.paused,
                        m.reserve,
                        m.cap
                    );
                    m.reserve -= amount;
                    m.balances[i] -= amount;
                    *counts.entry("withdraw").or_default() += 1;
                }
                6 => {
                    let amount = rng.below(10) as i128 * unit;
                    s.sac.transfer(&donor, &s.token.address, &amount);
                    m.reserve += amount;
                    *counts.entry("donate").or_default() += 1;
                }
                7 => {
                    if m.paused {
                        s.token.unpause(&s.timelock);
                    } else {
                        s.token.pause(&s.guardian(0), &s.guardian(1));
                    }
                    m.paused = !m.paused;
                    *counts.entry("pause toggle").or_default() += 1;
                }
                _ => {
                    let target = rng.below((HARD_POOL_CAP / unit) as u64 / 10) as i128 * unit;
                    if target < m.cap {
                        s.token.lower_pool_cap(&target, &s.guardian(1), &s.guardian(2));
                        m.cap = target;
                        *counts.entry("cap lowered").or_default() += 1;
                    } else if target > m.cap {
                        s.token.raise_pool_cap(&target, &s.timelock);
                        m.cap = target;
                        *counts.entry("cap raised").or_default() += 1;
                    }
                }
            }
            assert_eq!(s.reserve(), m.reserve, "seed {seed}");
            for (id, total) in m.totals.iter().enumerate() {
                assert_eq!(s.token.business_deposits(&(id as u32 + 1)), *total, "seed {seed}");
            }
            assert_eq!(s.token.pilot_policy().cap, Some(m.cap));
        }
    }
    std::println!("model: 25 seeds x 120 steps: {counts:?}");
}

#[test]
fn cap_boundaries_decimals_extremes_and_signs() {
    let case = Case { cap: Some(INITIAL_POOL_CAP), business_cap: None, prior: 0, donation: 0, amount: 0 };
    let (s, payer, recipient) = prepare(&case);
    assert_eq!(INITIAL_POOL_CAP, 5_000 * 10_000_000);
    assert_eq!(USDC_UNIT, 10i128.pow(crate::USDC_DECIMALS));
    assert_eq!(code(s.token.try_deposit(&payer, &recipient, &(INITIAL_POOL_CAP + 1))), Some(TokenError::PoolCapExceeded as u32));
    s.token.deposit(&payer, &recipient, &(INITIAL_POOL_CAP - USDC_UNIT));
    assert_eq!(code(s.token.try_deposit(&payer, &recipient, &(USDC_UNIT + 1))), Some(TokenError::PoolCapExceeded as u32));
    s.token.deposit(&payer, &recipient, &USDC_UNIT);
    assert_eq!(s.reserve(), INITIAL_POOL_CAP);
    assert_eq!(code(s.token.try_deposit(&payer, &recipient, &1)), Some(TokenError::PoolCapExceeded as u32));
    assert_eq!(code(s.token.try_deposit(&payer, &recipient, &0)), None);
    assert_eq!(code(s.token.try_deposit(&payer, &recipient, &i128::MAX)), Some(TokenError::PoolCapExceeded as u32));
    let negative = stellar_confidential::ConfidentialTokenError::NegativeAmount as u32;
    assert_eq!(code(s.token.try_deposit(&payer, &recipient, &-1)), Some(negative));
    assert_eq!(code(s.token.try_deposit(&payer, &recipient, &i128::MIN)), Some(negative));
    assert_eq!(code(s.token.try_deposit_with_receipt(&payer, &recipient, &-1)), Some(negative));
    assert_eq!(s.token.deposit_with_receipt(&payer, &recipient, &i128::MAX), DepositReceipt::PoolCapExceeded);
    assert_eq!(code(s.token.try_raise_pool_cap(&(HARD_POOL_CAP + 1), &s.timelock)), Some(TokenError::InvalidCap as u32));
    s.token.raise_pool_cap(&HARD_POOL_CAP, &s.timelock);
    assert_eq!(code(s.token.try_deposit(&payer, &recipient, &(HARD_POOL_CAP - INITIAL_POOL_CAP + 1))), Some(TokenError::PoolCapExceeded as u32));
    assert_eq!(code(s.token.try_deposit(&payer, &recipient, &(DEFAULT_BUSINESS_CAP - INITIAL_POOL_CAP + 1))), Some(TokenError::BusinessCapExceeded as u32));
    s.token.deposit(&payer, &recipient, &(DEFAULT_BUSINESS_CAP - INITIAL_POOL_CAP));
    assert_eq!(s.token.business_deposits(&1), DEFAULT_BUSINESS_CAP);
    assert_eq!(code(s.token.try_deposit(&payer, &recipient, &1)), Some(TokenError::BusinessCapExceeded as u32));
}

#[test]
fn two_deposits_in_one_ledger_that_together_cross_the_cap_admit_exactly_one() {
    let case = Case { cap: Some(1_000), business_cap: None, prior: 0, donation: 0, amount: 0 };
    let (s, first, recipient) = prepare(&case);
    let second = s.user(2);
    s.mint.mint(&second, &1_000);
    let ledger = s.now();
    let a = code(s.token.try_deposit(&first, &recipient, &600));
    let b = code(s.token.try_deposit(&second, &second, &600));
    assert_eq!(s.now(), ledger);
    assert_eq!([a, b].iter().filter(|r| r.is_none()).count(), 1);
    assert_eq!(b, Some(TokenError::PoolCapExceeded as u32));
    assert_eq!(s.reserve(), 600);
}

#[test]
fn a_direct_donation_counts_against_the_cap_and_never_blocks_withdrawals() {
    let case = Case { cap: Some(1_000), business_cap: None, prior: 400, donation: 0, amount: 0 };
    let (s, payer, recipient) = prepare(&case);
    s.sac.transfer(&payer, &s.token.address, &600);
    assert_eq!(s.reserve(), 1_000);
    assert_eq!(s.token.business_deposits(&1), 400);
    assert_eq!(code(s.token.try_deposit(&payer, &recipient, &1)), Some(TokenError::PoolCapExceeded as u32));
    s.sac.transfer(&payer, &s.token.address, &1);
    assert!(s.reserve() > 1_000);
    s.token.withdraw(&recipient, &recipient, &400, &withdraw_data(&s.e));
    assert_eq!(s.reserve(), 601);
    s.token.deposit(&payer, &recipient, &399);
    assert_eq!(code(s.token.try_deposit(&payer, &recipient, &1)), Some(TokenError::PoolCapExceeded as u32));
}
