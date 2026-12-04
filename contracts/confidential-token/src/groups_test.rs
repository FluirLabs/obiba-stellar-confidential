extern crate std;

use super::support::{set_spender_data, sim, spender_transfer_data, transfer_data, withdraw_data, Rng, Sim};
use super::{bind_auditor, dummy_register_data, next_grant};
use crate::{
    OutflowScope, TokenError, BUCKET_LEDGERS, DEFAULT_GROUP_DAILY_OUTFLOW, DEFAULT_POOL_DAILY_OUTFLOW,
    HARD_POOL_CAP, MAX_ALLOWANCE_LEDGERS, MAX_OUTFLOW_LIMIT, MAX_RESERVATION_LEDGERS, USDC_UNIT, WINDOW_BUCKETS,
};
use soroban_sdk::{
    testutils::{Address as _, AuthorizedFunction},
    xdr::ToXdr,
    Address, Bytes, Error, IntoVal, InvokeError, Symbol,
};
use stellar_confidential::compliance::ClawbackData;

fn code<T, C>(r: Result<Result<T, C>, Result<Error, InvokeError>>) -> Option<u32> {
    match r {
        Ok(_) => None,
        Err(Ok(error)) => Some(error.get_code()),
        Err(Err(_)) => Some(u32::MAX),
    }
}

fn err(e: TokenError) -> Option<u32> {
    Some(e as u32)
}

fn nets(s: &Sim, groups: &[u32]) -> std::vec::Vec<i128> {
    groups.iter().map(|g| s.token.group_record(g).net).collect()
}

fn assert_invariant(s: &Sim, groups: &[u32]) {
    let a = s.token.pool_accounting();
    let total: i128 = nets(s, groups).iter().sum();
    assert_eq!(a.credited, total);
    assert_eq!(a.reserve, s.reserve());
    assert_eq!(a.reserve, a.surplus + total);
    assert!(a.surplus >= 0);
    for n in nets(s, groups) {
        assert!(n >= 0);
    }
}

fn roomy(s: &Sim) {
    s.token.raise_pool_cap(&HARD_POOL_CAP, &s.timelock);
}

fn wide_open(s: &Sim) {
    s.token.raise_outflow_limit(&OutflowScope::Pool, &MAX_OUTFLOW_LIMIT, &s.timelock);
    s.token.raise_outflow_limit(&OutflowScope::Group, &MAX_OUTFLOW_LIMIT, &s.timelock);
}

#[test]
fn registration_needs_the_registrar_the_group_owner_and_a_fresh_grant() {
    let s = sim(3, true);
    let account = Address::generate(&s.e);
    let outsider = Address::generate(&s.e);
    let expiry = s.now() + 100;
    let grant = next_grant(&s.e);
    let a_id = bind_auditor(&s.e, &s.token, &account);
    let o_id = bind_auditor(&s.e, &s.token, &outsider);
    assert_eq!(
        code(s.token.try_allow_registration(&account, &a_id, &1, &expiry, &grant, &s.registrar, &outsider)),
        err(TokenError::NotGroupOwner)
    );
    assert_eq!(
        code(s.token.try_allow_registration(&account, &a_id, &1, &expiry, &grant, &outsider, &s.owner)),
        err(TokenError::NotRegistrar)
    );
    assert_eq!(
        code(s.token.try_allow_registration(&account, &a_id, &99, &expiry, &grant, &s.registrar, &s.owner)),
        err(TokenError::UnknownGroup)
    );
    for bad in [s.now(), s.now() + MAX_ALLOWANCE_LEDGERS + 1] {
        assert_eq!(
            code(s.token.try_allow_registration(&account, &a_id, &1, &bad, &grant, &s.registrar, &s.owner)),
            err(TokenError::AllowanceExpired)
        );
    }
    assert_eq!(
        code(s.token.try_allow_registration(&outsider, &o_id, &1, &(s.now() + 518_401), &next_grant(&s.e), &s.registrar, &s.owner)),
        err(TokenError::AllowanceExpired)
    );
    s.token.allow_registration(&outsider, &o_id, &1, &(s.now() + 518_400), &next_grant(&s.e), &s.registrar, &s.owner);
    s.token.allow_registration(&account, &a_id, &2, &expiry, &grant, &s.registrar, &s.owner);
    let auths = s.e.auths();
    let signers: std::vec::Vec<Address> = auths.iter().map(|(a, _)| a.clone()).collect();
    assert!(signers.contains(&s.registrar) && signers.contains(&s.owner));
    for (_, invocation) in &auths {
        assert_eq!(
            invocation.function,
            AuthorizedFunction::Contract((
                s.token.address.clone(),
                Symbol::new(&s.e, "allow_registration"),
                (&account, a_id, 2u32, expiry, &grant, &s.registrar, &s.owner).into_val(&s.e),
            ))
        );
    }
    assert_eq!(
        code(s.token.try_allow_registration(&outsider, &o_id, &2, &expiry, &grant, &s.registrar, &s.owner)),
        err(TokenError::GrantUsed)
    );
    s.e.set_auths(&[]);
    assert!(s
        .token
        .try_allow_registration(&outsider, &o_id, &2, &expiry, &next_grant(&s.e), &s.registrar, &s.owner)
        .is_err());
    s.e.mock_all_auths();
    s.token.register(&account, &a_id, &dummy_register_data(&s.e));
    assert_eq!(s.token.group_of(&account), Some(2));
    assert_eq!(
        code(s.token.try_create_group(&2, &s.owner, &s.registrar)),
        err(TokenError::GroupExists)
    );
}

#[test]
fn an_expired_allowance_cannot_register() {
    let s = sim(3, true);
    let account = Address::generate(&s.e);
    let on_time = Address::generate(&s.e);
    let a_id = bind_auditor(&s.e, &s.token, &account);
    let t_id = bind_auditor(&s.e, &s.token, &on_time);
    s.token.allow_registration(&account, &a_id, &1, &(s.now() + 10), &next_grant(&s.e), &s.registrar, &s.owner);
    s.token.allow_registration(&on_time, &t_id, &1, &(s.now() + 10), &next_grant(&s.e), &s.registrar, &s.owner);
    s.advance(10);
    s.token.register(&on_time, &t_id, &dummy_register_data(&s.e));
    assert_eq!(s.token.group_of(&on_time), Some(1));
    s.advance(1);
    assert_eq!(
        code(s.token.try_register(&account, &a_id, &dummy_register_data(&s.e))),
        err(TokenError::AllowanceExpired)
    );
    assert_eq!(s.token.group_of(&account), None);
}

#[test]
fn transfers_and_delegations_stay_inside_one_group() {
    let s = sim(3, true);
    let a1 = s.user_in(1, 1);
    let a2 = s.user_in(1, 1);
    let shared_auditor_other_group = s.user_in(1, 2);
    let other_auditor_other_group = s.user_in(2, 3);
    let other_auditor_same_group = s.user_in(3, 1);
    let e = &s.e;
    let expiry = s.now() + 1_000;
    assert_eq!(code(s.token.try_confidential_transfer(&a1, &a2, &transfer_data(e))), None);
    assert_eq!(code(s.token.try_confidential_transfer(&a1, &other_auditor_same_group, &transfer_data(e))), None);
    for outsider in [&shared_auditor_other_group, &other_auditor_other_group] {
        assert_eq!(code(s.token.try_confidential_transfer(&a1, outsider, &transfer_data(e))), err(TokenError::CrossGroup));
        assert_eq!(code(s.token.try_confidential_transfer(outsider, &a1, &transfer_data(e))), err(TokenError::CrossGroup));
        assert_eq!(code(s.token.try_set_spender(&a1, outsider, &expiry, &set_spender_data(e))), err(TokenError::CrossGroup));
    }
    s.token.set_spender(&a1, &a2, &expiry, &set_spender_data(e));
    assert_eq!(
        code(s.token.try_confidential_transfer_from(&a2, &a1, &shared_auditor_other_group, &spender_transfer_data(e))),
        err(TokenError::CrossGroup)
    );
    assert_eq!(code(s.token.try_confidential_transfer_from(&a2, &a1, &a2, &spender_transfer_data(e))), None);
    let stranger = Address::generate(e);
    s.token.set_admitted(&stranger, &true, &s.registrar);
    assert_eq!(code(s.token.try_confidential_transfer(&a1, &stranger, &transfer_data(e))), err(TokenError::GroupNotAssigned));
}

#[test]
fn deposits_credit_the_recipient_group_and_withdrawals_debit_the_source_group() {
    let s = sim(3, true);
    let payer = s.user_in(1, 1);
    let worker = s.user_in(1, 2);
    s.mint.mint(&payer, &10_000);
    s.token.deposit(&payer, &worker, &700);
    assert_eq!(nets(&s, &[1, 2]), [0, 700]);
    assert_eq!(s.token.group_record(&2).gross_deposits, 700);
    s.token.withdraw(&worker, &payer, &200, &withdraw_data(&s.e));
    assert_eq!(nets(&s, &[1, 2]), [0, 500]);
    assert_eq!(s.token.group_record(&2).gross_outflow, 200);
    assert_eq!(code(s.token.try_withdraw(&payer, &payer, &1, &withdraw_data(&s.e))), err(TokenError::GroupBackingInsufficient));
    assert_eq!(code(s.token.try_withdraw(&worker, &payer, &501, &withdraw_data(&s.e))), err(TokenError::GroupBackingInsufficient));
    assert_eq!(code(s.token.try_withdraw(&worker, &payer, &-1, &withdraw_data(&s.e))), Some(stellar_confidential::ConfidentialTokenError::NegativeAmount as u32));
    assert_eq!(code(s.token.try_withdraw(&worker, &payer, &0, &withdraw_data(&s.e))), None);
    s.sac.transfer(&payer, &s.token.address, &33);
    let a = s.token.pool_accounting();
    assert_eq!((a.reserve, a.credited, a.surplus), (533, 500, 33));
    assert_invariant(&s, &[1, 2, 3]);
}

#[test]
fn a_failed_payout_rolls_back_every_counter() {
    let s = sim(3, true);
    let worker = s.user(1);
    let blocked = Address::generate(&s.e);
    s.mint.mint(&worker, &1_000);
    s.token.deposit(&worker, &worker, &1_000);
    s.mint.set_authorized(&blocked, &false);
    let before = (s.token.group_record(&1), s.token.pool_accounting(), s.token.outflow_used(&OutflowScope::Pool, &1));
    assert!(s.token.try_withdraw(&worker, &blocked, &100, &withdraw_data(&s.e)).is_err());
    let after = (s.token.group_record(&1), s.token.pool_accounting(), s.token.outflow_used(&OutflowScope::Pool, &1));
    assert_eq!(before, after);
}

#[test]
fn paid_clawbacks_debit_the_group_and_count_as_outflow() {
    let s = sim(3, true);
    let worker = s.user(2);
    let destination = Address::generate(&s.e);
    s.mint.mint(&worker, &300);
    s.token.deposit(&worker, &worker, &300);
    s.token.freeze(&worker, &s.timelock);
    let data = ClawbackData { proof: Bytes::new(&s.e) }.to_xdr(&s.e);
    s.token.clawback(&worker, &120, &Some(destination.clone()), &data, &s.timelock);
    assert_eq!(s.token.group_record(&2).net, 180);
    assert_eq!(s.token.outflow_used(&OutflowScope::Group, &2), 120);
    assert_eq!(
        code(s.token.try_clawback(&worker, &181, &Some(destination), &data, &s.timelock)),
        err(TokenError::GroupBackingInsufficient)
    );
    assert_invariant(&s, &[1, 2, 3]);
}

#[test]
fn a_forged_proof_in_one_group_cannot_touch_another_groups_backing() {
    let s = sim(3, true);
    wide_open(&s);
    let honest: std::vec::Vec<Address> = (0..3).map(|_| s.user_in(2, 2)).collect();
    let attacker = s.user_in(1, 1);
    let accomplice = s.user_in(1, 1);
    for (i, h) in honest.iter().enumerate() {
        s.mint.mint(h, &(1_000 * (i as i128 + 1)));
        s.token.deposit(h, h, &(1_000 * (i as i128 + 1)));
    }
    s.mint.mint(&attacker, &100);
    s.token.deposit(&attacker, &attacker, &100);
    let victim_net = s.token.group_record(&2).net;
    let exit = Address::generate(&s.e);
    for who in [&attacker, &accomplice] {
        assert_eq!(
            code(s.token.try_withdraw(who, &exit, &(victim_net + 100), &withdraw_data(&s.e))),
            err(TokenError::GroupBackingInsufficient)
        );
    }
    s.token.withdraw(&attacker, &exit, &60, &withdraw_data(&s.e));
    s.token.withdraw(&accomplice, &exit, &40, &withdraw_data(&s.e));
    assert_eq!(code(s.token.try_withdraw(&accomplice, &exit, &1, &withdraw_data(&s.e))), err(TokenError::GroupBackingInsufficient));
    assert_eq!(s.token.group_record(&2).net, victim_net);
    assert!(s.reserve() >= victim_net);
    assert_eq!(s.sac.balance(&exit), 100);
    assert_invariant(&s, &[1, 2, 3]);
}

#[test]
fn group_and_pool_daily_limits_bind_one_account_and_many_accounts() {
    let s = sim(3, true);
    assert_eq!(DEFAULT_POOL_DAILY_OUTFLOW, 70_000 * USDC_UNIT);
    assert_eq!(DEFAULT_GROUP_DAILY_OUTFLOW, 35_000 * USDC_UNIT);
    assert_eq!(s.token.outflow_limits().pool_daily, Some(700_000_000_000));
    assert_eq!(s.token.outflow_limits().group_daily, Some(350_000_000_000));
    roomy(&s);
    let g = DEFAULT_GROUP_DAILY_OUTFLOW;
    let members: std::vec::Vec<Address> = (0..2).map(|_| s.user_in(1, 1)).collect();
    let others: std::vec::Vec<Address> = (0..2).map(|_| s.user_in(2, 2)).collect();
    let third = s.user_in(3, 3);
    for m in members.iter().chain(others.iter()) {
        s.mint.mint(m, &g);
        s.token.deposit(m, m, &(5 * g / 8));
    }
    s.mint.mint(&third, &g);
    s.token.deposit(&third, &third, &(g / 8));
    let exit = Address::generate(&s.e);
    assert_eq!(s.token.group_record(&1).net, 5 * g / 4);
    assert_eq!(code(s.token.try_withdraw(&members[0], &exit, &(g + 1), &withdraw_data(&s.e))), err(TokenError::GroupOutflowExceeded));
    s.token.withdraw(&members[0], &exit, &(g / 2), &withdraw_data(&s.e));
    assert_eq!(code(s.token.try_withdraw(&members[1], &exit, &(g / 2 + 1), &withdraw_data(&s.e))), err(TokenError::GroupOutflowExceeded));
    s.token.withdraw(&members[1], &exit, &(g / 2), &withdraw_data(&s.e));
    assert_eq!(s.token.outflow_used(&OutflowScope::Group, &1), g);
    assert_eq!(code(s.token.try_withdraw(&members[1], &exit, &1, &withdraw_data(&s.e))), err(TokenError::GroupOutflowExceeded));
    for o in &others {
        s.token.withdraw(o, &exit, &(g / 2), &withdraw_data(&s.e));
    }
    assert_eq!(s.token.outflow_used(&OutflowScope::Pool, &0), DEFAULT_POOL_DAILY_OUTFLOW);
    assert_eq!(code(s.token.try_withdraw(&third, &exit, &1, &withdraw_data(&s.e))), err(TokenError::PoolOutflowExceeded));
}

#[test]
fn the_rolling_window_frees_capacity_only_after_a_full_day_of_buckets() {
    let s = sim(3, true);
    roomy(&s);
    let g = DEFAULT_GROUP_DAILY_OUTFLOW;
    let a = s.user(1);
    s.mint.mint(&a, &(2 * g + 1));
    s.token.deposit(&a, &a, &(2 * g + 1));
    let exit = Address::generate(&s.e);
    let start_bucket = s.now() / BUCKET_LEDGERS;
    s.token.withdraw(&a, &exit, &g, &withdraw_data(&s.e));
    let free_at = (start_bucket + WINDOW_BUCKETS) * BUCKET_LEDGERS;
    s.advance_to(free_at - 1);
    assert_eq!(code(s.token.try_withdraw(&a, &exit, &1, &withdraw_data(&s.e))), err(TokenError::GroupOutflowExceeded));
    assert!(free_at - (start_bucket * BUCKET_LEDGERS) > crate::LEDGERS_PER_DAY);
    s.advance_to(free_at);
    s.token.withdraw(&a, &exit, &g, &withdraw_data(&s.e));
    assert_eq!(code(s.token.try_withdraw(&a, &exit, &1, &withdraw_data(&s.e))), err(TokenError::GroupOutflowExceeded));
}

#[test]
fn two_requests_for_the_last_capacity_in_one_ledger_admit_exactly_one() {
    let s = sim(3, true);
    roomy(&s);
    let g = DEFAULT_GROUP_DAILY_OUTFLOW;
    let a = s.user(1);
    let b = s.user(1);
    for m in [&a, &b] {
        s.mint.mint(m, &g);
        s.token.deposit(m, m, &g);
    }
    let exit = Address::generate(&s.e);
    s.token.withdraw(&a, &exit, &(g - 10), &withdraw_data(&s.e));
    let ledger = s.now();
    let first = code(s.token.try_withdraw(&a, &exit, &10, &withdraw_data(&s.e)));
    let second = code(s.token.try_withdraw(&b, &exit, &10, &withdraw_data(&s.e)));
    assert_eq!(s.now(), ledger);
    assert_eq!((first, second), (None, err(TokenError::GroupOutflowExceeded)));
}

#[test]
fn limits_lower_by_any_one_guardian_raise_only_by_the_timelock_and_unset_rejects() {
    let s = sim(3, true);
    let outsider = Address::generate(&s.e);
    assert_eq!(code(s.token.try_lower_outflow_limit(&OutflowScope::Pool, &1, &outsider)), err(TokenError::InvalidGuardians));
    assert_eq!(code(s.token.try_raise_outflow_limit(&OutflowScope::Pool, &(DEFAULT_POOL_DAILY_OUTFLOW + 1), &s.guardian(0))), err(TokenError::NotUpgrader));
    s.token.lower_outflow_limit(&OutflowScope::Group, &7, &s.guardian(2));
    assert_eq!(s.token.outflow_limits().group_daily, Some(7));
    for (bad, raise) in [(7, false), (8, false), (7, true), (-1, true), (MAX_OUTFLOW_LIMIT + 1, true)] {
        let r = if raise {
            code(s.token.try_raise_outflow_limit(&OutflowScope::Group, &bad, &s.timelock))
        } else {
            code(s.token.try_lower_outflow_limit(&OutflowScope::Group, &bad, &s.guardian(1)))
        };
        assert_eq!(r, err(TokenError::InvalidLimit), "{bad} {raise}");
    }
    s.token.raise_outflow_limit(&OutflowScope::Group, &8, &s.timelock);
    let a = s.user(1);
    s.mint.mint(&a, &100);
    s.token.deposit(&a, &a, &100);
    let exit = Address::generate(&s.e);
    s.token.withdraw(&a, &exit, &8, &withdraw_data(&s.e));
    s.e.as_contract(&s.token.address, || {
        let key: soroban_sdk::Vec<soroban_sdk::Val> = soroban_sdk::vec![&s.e, Symbol::new(&s.e, "OutflowLimits").into_val(&s.e)];
        let key: soroban_sdk::Val = key.into_val(&s.e);
        s.e.storage().instance().set(&key, &crate::OutflowLimits { pool_daily: None, group_daily: Some(100) });
    });
    s.advance(WINDOW_BUCKETS * BUCKET_LEDGERS);
    assert_eq!(code(s.token.try_withdraw(&a, &exit, &1, &withdraw_data(&s.e))), err(TokenError::OutflowLimitUnset));
    assert_eq!(code(s.token.try_lower_outflow_limit(&OutflowScope::Pool, &1, &s.guardian(0))), err(TokenError::InvalidLimit));
    s.token.raise_outflow_limit(&OutflowScope::Pool, &50, &s.timelock);
    s.token.withdraw(&a, &exit, &1, &withdraw_data(&s.e));
}

#[test]
fn an_exit_reservation_holds_capacity_and_releases_exactly_once() {
    let s = sim(3, true);
    roomy(&s);
    let g = DEFAULT_GROUP_DAILY_OUTFLOW;
    let a = s.user(1);
    let b = s.user(1);
    for m in [&a, &b] {
        s.mint.mint(m, &g);
        s.token.deposit(m, m, &g);
    }
    let exit = Address::generate(&s.e);
    assert_eq!(code(s.token.try_reserve_exit(&a, &0, &(s.now() + 10))), err(TokenError::InvalidReservation));
    assert_eq!(code(s.token.try_reserve_exit(&a, &10, &(s.now() + MAX_RESERVATION_LEDGERS + 1))), err(TokenError::InvalidReservation));
    s.token.reserve_exit(&a, &(g - 100), &(s.now() + 100));
    assert_eq!(code(s.token.try_reserve_exit(&a, &1, &(s.now() + 100))), err(TokenError::ReservationExists));
    assert_eq!(s.token.outflow_used(&OutflowScope::Group, &1), g - 100);
    assert_eq!(code(s.token.try_withdraw(&b, &exit, &101, &withdraw_data(&s.e))), err(TokenError::GroupOutflowExceeded));
    s.token.withdraw(&a, &exit, &(g - 300), &withdraw_data(&s.e));
    assert_eq!(s.token.outflow_used(&OutflowScope::Group, &1), g - 300);
    assert_eq!(code(s.token.try_cancel_exit(&a)), err(TokenError::ReservationNotFound));
    s.token.reserve_exit(&b, &200, &(s.now() + 50));
    s.token.cancel_exit(&b);
    assert_eq!(code(s.token.try_cancel_exit(&b)), err(TokenError::ReservationNotFound));
    assert_eq!(s.token.outflow_used(&OutflowScope::Group, &1), g - 300);
    s.token.reserve_exit(&b, &300, &(s.now() + 5));
    assert!(!s.token.expire_exit(&b));
    s.advance(5);
    assert!(!s.token.expire_exit(&b));
    s.advance(1);
    assert!(s.token.expire_exit(&b));
    assert!(!s.token.expire_exit(&b));
    assert_eq!(s.token.outflow_used(&OutflowScope::Group, &1), g - 300);
    s.token.reserve_exit(&b, &100, &(s.now() + 50));
    s.token.withdraw(&b, &exit, &250, &withdraw_data(&s.e));
    assert_eq!(s.token.outflow_used(&OutflowScope::Group, &1), g - 50);
    assert_eq!(code(s.token.try_reserve_exit(&a, &(g * 10), &(s.now() + 50))), err(TokenError::GroupBackingInsufficient));
}

#[test]
fn a_reserve_deficit_stops_settlement_until_the_timelock_writes_it_down() {
    let s = sim(3, true);
    let a = s.user(1);
    let b = s.user(2);
    for m in [&a, &b] {
        s.mint.mint(m, &500);
        s.token.deposit(m, m, &400);
    }
    let seized = Address::generate(&s.e);
    s.e.as_contract(&s.token.address, || s.sac.transfer(&s.token.address, &seized, &150));
    let exit = Address::generate(&s.e);
    assert_eq!(code(s.token.try_withdraw(&a, &exit, &1, &withdraw_data(&s.e))), err(TokenError::ReserveDeficit));
    assert_eq!(code(s.token.try_deposit(&a, &a, &1)), err(TokenError::ReserveDeficit));
    assert_eq!(code(s.token.try_merge(&a)), None);
    assert_eq!(s.token.pool_accounting().surplus, -150);
    assert_eq!(code(s.token.try_write_down_group(&1, &150, &s.guardian(0))), err(TokenError::NotUpgrader));
    assert_eq!(code(s.token.try_write_down_group(&1, &401, &s.timelock)), err(TokenError::GroupBackingInsufficient));
    assert_eq!(code(s.token.try_write_down_group(&1, &0, &s.timelock)), err(TokenError::AccountingInvariant));
    s.token.write_down_group(&1, &150, &s.timelock);
    assert_eq!(nets(&s, &[1, 2]), [250, 400]);
    s.token.withdraw(&a, &exit, &250, &withdraw_data(&s.e));
    assert_eq!(code(s.token.try_withdraw(&a, &exit, &1, &withdraw_data(&s.e))), err(TokenError::GroupBackingInsufficient));
    s.token.write_down_group(&2, &400, &s.timelock);
    assert_eq!(nets(&s, &[1, 2]), [0, 0]);
    assert_invariant(&s, &[1, 2, 3]);
}

#[test]
fn a_reservation_may_last_exactly_one_day_and_cover_exactly_the_group_backing() {
    let s = sim(3, true);
    let a = s.user(1);
    s.mint.mint(&a, &500);
    s.token.deposit(&a, &a, &400);
    assert_eq!(code(s.token.try_reserve_exit(&a, &400, &(s.now() + 17_281))), err(TokenError::InvalidReservation));
    assert_eq!(code(s.token.try_reserve_exit(&a, &401, &(s.now() + 17_280))), err(TokenError::GroupBackingInsufficient));
    s.token.reserve_exit(&a, &400, &(s.now() + 17_280));
    assert_eq!(s.token.exit_reservation(&a).amount, 400);
    assert_eq!(s.token.outflow_used(&OutflowScope::Group, &1), 400);
}

#[derive(Clone)]
struct ModelGroup {
    net: i128,
    flows: std::vec::Vec<(u32, i128)>,
}

fn window(flows: &[(u32, i128)], bucket: u32) -> i128 {
    let oldest = bucket.saturating_sub(WINDOW_BUCKETS - 1);
    flows.iter().filter(|(b, _)| *b >= oldest).map(|(_, a)| a).sum()
}

#[test]
fn random_settlements_match_an_independent_reference_model() {
    let mut failures = std::vec::Vec::new();
    let mut steps_run = 0;
    for seed in 1..=12u64 {
        let mut rng = Rng::new(seed * 7_919);
        let s = sim(3, true);
        let pool_limit = 3_000i128;
        let group_limit = 1_500i128;
        s.token.lower_outflow_limit(&OutflowScope::Pool, &pool_limit, &s.guardian(0));
        s.token.lower_outflow_limit(&OutflowScope::Group, &group_limit, &s.guardian(1));
        let layout = [(1u32, 1u32), (1, 1), (1, 2), (2, 3), (3, 3)];
        let accounts: std::vec::Vec<Address> = layout.iter().map(|(auditor, group)| s.user_in(*auditor, *group)).collect();
        let groups_of: std::vec::Vec<usize> = layout.iter().map(|(_, g)| *g as usize - 1).collect();
        let payer = Address::generate(&s.e);
        let blocked = Address::generate(&s.e);
        s.token.set_admitted(&payer, &true, &s.registrar);
        s.mint.mint(&payer, &1_000_000);
        s.mint.set_authorized(&blocked, &false);
        let exit = Address::generate(&s.e);
        let mut model = std::vec![ModelGroup { net: 0, flows: std::vec::Vec::new() }; 3];
        let mut pool_flows: std::vec::Vec<(u32, i128)> = std::vec::Vec::new();
        let mut reserve = 0i128;
        let mut last: Option<(usize, i128)> = None;
        for step in 0..150 {
            steps_run += 1;
            let i = rng.below(accounts.len() as u64) as usize;
            let g = groups_of[i];
            let bucket = s.now() / BUCKET_LEDGERS;
            let op = rng.below(10);
            let (label, outcome, expected) = match op {
                0..=2 => {
                    let amount = rng.below(400) as i128;
                    let r = code(s.token.try_deposit(&payer, &accounts[i], &amount));
                    let want = None;
                    if r.is_none() {
                        model[g].net += amount;
                        reserve += amount;
                    }
                    ("deposit", r, want)
                }
                3..=5 => {
                    let amount = if rng.below(4) == 0 { model[g].net + 1 + rng.below(50) as i128 } else { rng.below(model[g].net as u64 + 1) as i128 };
                    let (i, amount) = if op == 5 { last.unwrap_or((i, amount)) } else { (i, amount) };
                    let g = groups_of[i];
                    let want = if amount > model[g].net {
                        err(TokenError::GroupBackingInsufficient)
                    } else if amount > 0 && window(&pool_flows, bucket) + amount > pool_limit {
                        err(TokenError::PoolOutflowExceeded)
                    } else if amount > 0 && window(&model[g].flows, bucket) + amount > group_limit {
                        err(TokenError::GroupOutflowExceeded)
                    } else {
                        None
                    };
                    let r = code(s.token.try_withdraw(&accounts[i], &exit, &amount, &withdraw_data(&s.e)));
                    if r.is_none() && amount > 0 {
                        model[g].net -= amount;
                        reserve -= amount;
                        model[g].flows.push((bucket, amount));
                        pool_flows.push((bucket, amount));
                    }
                    last = Some((i, amount));
                    (if op == 5 { "retry" } else { "withdraw" }, r, want)
                }
                6 => {
                    let amount = 1 + rng.below(30) as i128;
                    let r = code(s.token.try_withdraw(&accounts[i], &blocked, &amount, &withdraw_data(&s.e)));
                    ("failed asset transfer", if r.is_some() { None } else { Some(0) }, None)
                }
                7 => {
                    let amount = rng.below(100) as i128;
                    s.sac.transfer(&payer, &s.token.address, &amount);
                    reserve += amount;
                    ("donation", None, None)
                }
                _ => {
                    let ledgers = match rng.below(3) {
                        0 => 0,
                        1 => 1 + rng.below(BUCKET_LEDGERS as u64 * 3) as u32,
                        _ => rng.below(crate::LEDGERS_PER_DAY as u64 * 2) as u32,
                    };
                    s.advance(ledgers);
                    ("advance", None, None)
                }
            };
            if outcome != expected {
                failures.push(std::format!("seed {seed} step {step} invariant outcome:{label}"));
                break;
            }
            let a = s.token.pool_accounting();
            let credited: i128 = model.iter().map(|m| m.net).sum();
            let bucket = s.now() / BUCKET_LEDGERS;
            let checks = [
                ("reserve", a.reserve == reserve),
                ("credited", a.credited == credited),
                ("surplus", a.surplus == reserve - credited && a.surplus >= 0),
                ("group nets", (1..=3).all(|id| s.token.group_record(&id).net == model[id as usize - 1].net)),
                ("pool window", s.token.outflow_used(&OutflowScope::Pool, &0) == window(&pool_flows, bucket)),
                ("group windows", (1..=3).all(|id| s.token.outflow_used(&OutflowScope::Group, &id) == window(&model[id as usize - 1].flows, bucket))),
            ];
            if let Some((name, _)) = checks.iter().find(|(_, ok)| !ok) {
                failures.push(std::format!("seed {seed} step {step} invariant {name}"));
                break;
            }
        }
    }
    std::println!("reference model: 12 seeds, {steps_run} steps, failures {failures:?}");
    assert!(failures.is_empty(), "{failures:?}");
}

#[test]
fn migration_assigns_members_reconciles_and_opens_exactly_once() {
    let s = sim(3, true);
    let member = s.user(1);
    let legacy = Address::generate(&s.e);
    s.e.as_contract(&s.token.address, || {
        let point = soroban_sdk::BytesN::from_array(&s.e, &[0; 64]);
        s.e.storage().persistent().set(
            &stellar_confidential::ConfidentialTokenStorageKey::Account(legacy.clone()),
            &stellar_confidential::ConfidentialAccount {
                spending_public_key: point.clone(),
                viewing_public_key: point.clone(),
                spendable_commitment: point.clone(),
                receiving_commitment: point,
                auditor_id: 2,
            },
        );
    });
    s.token.set_admitted(&legacy, &true, &s.registrar);
    s.mint.mint(&member, &500);
    s.token.deposit(&member, &member, &300);
    s.mint.mint(&legacy, &500);
    s.sac.transfer(&legacy, &s.token.address, &200);
    assert_eq!(code(s.token.try_migrate_member(&legacy, &2, &s.timelock)), err(TokenError::MigrationClosed));
    assert_eq!(code(s.token.try_set_opening_net(&2, &200, &s.timelock)), err(TokenError::MigrationClosed));
    assert_eq!(code(s.token.try_open_groups(&s.timelock)), err(TokenError::MigrationClosed));
    s.e.as_contract(&s.token.address, || {
        let key: soroban_sdk::Vec<soroban_sdk::Val> = soroban_sdk::vec![&s.e, Symbol::new(&s.e, "GroupsReady").into_val(&s.e)];
        let key: soroban_sdk::Val = key.into_val(&s.e);
        s.e.storage().instance().set(&key, &false);
    });
    assert!(!s.token.pool_accounting().ready);
    let exit = Address::generate(&s.e);
    assert_eq!(code(s.token.try_withdraw(&member, &exit, &1, &withdraw_data(&s.e))), err(TokenError::MigrationPending));
    assert_eq!(code(s.token.try_deposit(&member, &member, &1)), err(TokenError::MigrationPending));
    assert_eq!(code(s.token.try_reserve_exit(&member, &1, &(s.now() + 10))), err(TokenError::MigrationPending));
    assert_eq!(code(s.token.try_migrate_member(&legacy, &2, &s.guardian(0))), err(TokenError::NotUpgrader));
    assert_eq!(code(s.token.try_migrate_member(&legacy, &99, &s.timelock)), err(TokenError::UnknownGroup));
    assert_eq!(code(s.token.try_migrate_member(&member, &2, &s.timelock)), err(TokenError::GroupAlreadyAssigned));
    let stranger = Address::generate(&s.e);
    assert!(s.token.try_migrate_member(&stranger, &2, &s.timelock).is_err());
    s.token.migrate_member(&legacy, &2, &s.timelock);
    assert_eq!(s.token.group_of(&legacy), Some(2));
    assert_eq!(code(s.token.try_set_opening_net(&2, &-1, &s.timelock)), err(TokenError::AccountingInvariant));
    s.token.set_opening_net(&2, &0, &s.timelock);
    assert_eq!(s.token.group_record(&2).net, 0);
    s.token.set_opening_net(&2, &201, &s.timelock);
    assert_eq!(s.token.pool_accounting().credited, 501);
    assert_eq!(code(s.token.try_open_groups(&s.timelock)), err(TokenError::ReconciliationFailed));
    s.token.set_opening_net(&2, &200, &s.timelock);
    assert_eq!(s.token.pool_accounting().credited, 500);
    assert_eq!(code(s.token.try_open_groups(&s.guardian(0))), err(TokenError::NotUpgrader));
    s.token.open_groups(&s.timelock);
    assert!(s.token.pool_accounting().ready);
    assert_eq!(code(s.token.try_open_groups(&s.timelock)), err(TokenError::MigrationClosed));
    s.token.withdraw(&legacy, &exit, &200, &withdraw_data(&s.e));
    assert_eq!(code(s.token.try_withdraw(&legacy, &exit, &1, &withdraw_data(&s.e))), err(TokenError::GroupBackingInsufficient));
    assert_invariant(&s, &[1, 2, 3]);
}
