extern crate std;

use super::support::{
    set_spender_data, sim, spender_transfer_data, transfer_data, values_without_auth_nonces, withdraw_data, Rng, Sim,
};
use super::{dummy_register_data, MIN_DELAY};
use crate::{
    TokenError, DEFAULT_HALT_BUDGET, DEFAULT_HALT_MIN_HOLD, DEFAULT_HALT_WINDOW, HALT_PERIOD,
    MAX_HALT_BUDGET, MAX_HALT_HOLD, MIN_HALT_HOLD, MIN_HALT_WINDOW,
};
use obiba_timelock::TimelockControllerClient;
use soroban_sdk::{testutils::Address as _, vec, Address, BytesN, Error, IntoVal, Symbol, Val, Vec};

fn code<T, C>(r: Result<Result<T, C>, Result<Error, soroban_sdk::InvokeError>>) -> Option<u32> {
    match r {
        Ok(_) => None,
        Err(Ok(error)) => Some(error.get_code()),
        Err(Err(_)) => Some(u32::MAX),
    }
}

const HALTED: u32 = TokenError::Halted as u32;
const PAUSED: u32 = TokenError::PilotPaused as u32;
const FROZEN: u32 = TokenError::PilotFrozen as u32;

#[test]
fn every_function_under_normal_paused_halted_and_both_with_and_without_freeze() {
    let mut rows = 0;
    for paused in [false, true] {
        for halted in [false, true] {
            for frozen in [false, true] {
                let s = sim(3, true);
                let first = s.user(1);
                let second = s.user(1);
                let spender = s.user(1);
                let pending = Address::generate(&s.e);
                let pending_id = s.allow(&pending, 1, &s.registrar);
                s.mint.mint(&first, &1_000);
                s.token.deposit(&first, &first, &500);
                if frozen {
                    s.token.freeze(&first, &s.timelock);
                    s.token.freeze(&pending, &s.timelock);
                }
                if paused {
                    s.token.pause(&s.guardian(0), &s.guardian(1));
                }
                if halted {
                    s.token.emergency_halt(&s.guardian(2));
                }
                let gated = |pause_applies: bool| -> Option<u32> {
                    if halted {
                        Some(HALTED)
                    } else if paused && pause_applies {
                        Some(PAUSED)
                    } else if frozen {
                        Some(FROZEN)
                    } else {
                        None
                    }
                };
                let e = &s.e;
                let checks: std::vec::Vec<(&str, Option<u32>, Option<u32>)> = std::vec![
                    ("register", code(s.token.try_register(&pending, &pending_id, &dummy_register_data(e))), gated(true)),
                    ("deposit", code(s.token.try_deposit(&first, &second, &1)), gated(true)),
                    ("deposit_to_frozen", code(s.token.try_deposit(&second, &first, &0)), gated(true)),
                    (
                        "deposit_with_receipt",
                        code(s.token.try_deposit_with_receipt(&first, &second, &1)),
                        gated(true),
                    ),
                    ("confidential_transfer", code(s.token.try_confidential_transfer(&first, &second, &transfer_data(e))), gated(true)),
                    ("set_spender", code(s.token.try_set_spender(&first, &spender, &(s.now() + 10_000), &set_spender_data(e))), gated(true)),
                    (
                        "confidential_transfer_from",
                        code(s.token.try_confidential_transfer_from(&spender, &first, &second, &spender_transfer_data(e))),
                        gated(true),
                    ),
                    ("withdraw", code(s.token.try_withdraw(&first, &second, &1, &withdraw_data(e))), gated(false)),
                    ("withdraw_to_frozen", code(s.token.try_withdraw(&second, &first, &0, &withdraw_data(e))), gated(false)),
                    ("merge", code(s.token.try_merge(&first)), frozen.then_some(FROZEN)),
                ];
                for (name, got, want) in checks {
                    assert_eq!(got, want, "{name} paused={paused} halted={halted} frozen={frozen}");
                    rows += 1;
                }
                let revoke = code(s.token.try_revoke_spender(&first, &spender));
                assert!(
                    !matches!(revoke, Some(HALTED) | Some(PAUSED) | Some(FROZEN)),
                    "revoke_spender gated: {revoke:?}"
                );
                for view in [
                    code(s.token.try_pilot_policy()),
                    code(s.token.try_halt_status()),
                    code(s.token.try_pool_accounting()),
                    code(s.token.try_registration_allowance(&pending)),
                    code(s.token.try_upgrader()),
                    code(s.token.try_registrar()),
                    code(s.token.try_verifier()),
                    code(s.token.try_auditor()),
                    code(s.token.try_underlying_asset()),
                    code(s.token.try_clawback_nonce(&first)),
                ] {
                    assert_eq!(view, None);
                }
                assert_eq!(s.token.halt_status().halted, halted);
                rows += 12;
            }
        }
    }
    std::println!("matrix rows checked: {rows}");
}

#[test]
fn governance_and_guardian_controls_stay_available_during_a_halt() {
    let s = sim(3, true);
    let user = s.user(1);
    s.token.set_halt_config(&DEFAULT_HALT_WINDOW, &DEFAULT_HALT_MIN_HOLD, &DEFAULT_HALT_BUDGET, &s.timelock);
    s.token.freeze(&user, &s.timelock);
    s.token.unfreeze(&user, &s.timelock);
    assert_eq!(s.token.halt_status().config.window, DEFAULT_HALT_WINDOW);
    s.token.emergency_halt(&s.guardian(0));
    s.token.pause(&s.guardian(1), &s.guardian(2));
    s.token.lower_pool_cap(&1, &s.guardian(1), &s.guardian(2));
    s.token.raise_pool_cap(&2, &s.timelock);
    s.token.freeze(&user, &s.timelock);
    s.token.unfreeze(&user, &s.timelock);
    s.token.unpause(&s.timelock);
    s.token.retire_legacy_pilot_state(&s.timelock);
    assert!(s.token.halt_status().halted);
}

#[test]
fn any_one_guardian_halts_and_outsiders_cannot() {
    let s = sim(3, true);
    let outsider = Address::generate(&s.e);
    assert_eq!(
        code(s.token.try_emergency_halt(&outsider)),
        Some(TokenError::InvalidGuardians as u32)
    );
    assert_eq!(
        code(s.token.try_emergency_halt(&s.timelock)),
        Some(TokenError::InvalidGuardians as u32)
    );
    s.token.emergency_halt(&s.guardian(1));
    let status = s.token.halt_status();
    assert!(status.halted);
    assert_eq!(status.initiator_index, Some(1));
    assert_eq!(status.expiry, s.now() + DEFAULT_HALT_WINDOW);
    assert_eq!(
        code(s.token.try_emergency_halt(&s.guardian(1))),
        Some(TokenError::HaltActive as u32)
    );
    assert_eq!(
        code(s.token.try_emergency_halt(&s.guardian(0))),
        Some(TokenError::HaltActive as u32)
    );
}

#[test]
fn a_guardian_halt_needs_that_guardians_signature() {
    let s = sim(3, true);
    s.e.set_auths(&[]);
    assert!(s.token.try_emergency_halt(&s.guardian(0)).is_err());
    assert!(!s.token.halt_status().halted);
    s.e.mock_all_auths();
    let g = s.guardian(1);
    s.token.emergency_halt(&g);
    let auths = s.e.auths();
    assert_eq!(auths.len(), 1);
    assert_eq!(auths[0].0, g);
    assert_eq!(
        auths[0].1.function,
        soroban_sdk::testutils::AuthorizedFunction::Contract((
            s.token.address.clone(),
            Symbol::new(&s.e, "emergency_halt"),
            (&g,).into_val(&s.e),
        ))
    );
    assert!(s.token.halt_status().halted);
}

#[test]
fn the_initiator_never_lifts_others_lift_only_after_the_hold_and_the_timelock_always_can() {
    let s = sim(3, true);
    let outsider = Address::generate(&s.e);
    let start = s.now();
    s.token.emergency_halt(&s.guardian(0));
    for at in [start, start + DEFAULT_HALT_MIN_HOLD - 1, start + DEFAULT_HALT_MIN_HOLD, start + DEFAULT_HALT_WINDOW - 1] {
        s.advance_to(at);
        assert_eq!(
            code(s.token.try_lift_halt(&s.guardian(0))),
            Some(TokenError::InitiatorCannotLift as u32),
            "initiator lift at +{}",
            at - start
        );
        assert_eq!(
            code(s.token.try_lift_halt(&outsider)),
            Some(TokenError::InvalidGuardians as u32)
        );
    }
    s.advance_to(start);
    for g in [1, 2] {
        assert_eq!(
            code(s.token.try_lift_halt(&s.guardian(g))),
            Some(TokenError::HaltHoldNotMet as u32)
        );
    }
    s.advance_to(start + DEFAULT_HALT_MIN_HOLD - 1);
    assert_eq!(
        code(s.token.try_lift_halt(&s.guardian(2))),
        Some(TokenError::HaltHoldNotMet as u32)
    );
    assert!(s.token.halt_status().halted);
    s.advance_to(start + DEFAULT_HALT_MIN_HOLD);
    s.token.lift_halt(&s.guardian(2));
    let status = s.token.halt_status();
    assert!(!status.halted && !status.recorded);
    assert_eq!(status.used_in_period, DEFAULT_HALT_MIN_HOLD);

    let s = sim(3, true);
    s.token.emergency_halt(&s.guardian(2));
    s.advance(DEFAULT_HALT_MIN_HOLD);
    s.token.lift_halt(&s.guardian(1));
    assert!(!s.token.halt_status().halted);

    let s = sim(3, true);
    s.token.emergency_halt(&s.guardian(1));
    s.token.lift_halt(&s.timelock);
    assert!(!s.token.halt_status().halted);
}

#[test]
fn two_guardians_work_and_the_other_one_lifts() {
    let s = sim(2, true);
    let user = s.user(1);
    s.mint.mint(&user, &10);
    s.token.deposit(&user, &user, &10);
    s.token.emergency_halt(&s.guardian(1));
    assert_eq!(
        code(s.token.try_lift_halt(&s.guardian(1))),
        Some(TokenError::InitiatorCannotLift as u32)
    );
    s.advance(DEFAULT_HALT_MIN_HOLD);
    s.token.lift_halt(&s.guardian(0));
    s.token.withdraw(&user, &user, &10, &withdraw_data(&s.e));
    assert_eq!(s.reserve(), 0);
    let g = super::fixture_guardians(&s.e);
    for bad in [vec![&s.e, g.get(0).unwrap()], vec![&s.e, g.get(0).unwrap(), g.get(0).unwrap()]] {
        assert_eq!(
            code(s.token.try_set_guardians(&bad, &s.timelock)),
            Some(TokenError::InvalidGuardians as u32)
        );
    }
}

#[test]
fn a_halt_expires_on_its_own_exactly_at_the_window_boundary() {
    let s = sim(3, true);
    let user = s.user(1);
    s.mint.mint(&user, &10);
    s.token.deposit(&user, &user, &10);
    let start = s.now();
    s.token.emergency_halt(&s.guardian(0));
    s.advance_to(start + DEFAULT_HALT_WINDOW - 1);
    assert!(s.token.halt_status().halted);
    assert_eq!(
        code(s.token.try_withdraw(&user, &user, &1, &withdraw_data(&s.e))),
        Some(HALTED)
    );
    s.advance_to(start + DEFAULT_HALT_WINDOW);
    let status = s.token.halt_status();
    assert!(!status.halted && status.recorded);
    s.token.withdraw(&user, &user, &10, &withdraw_data(&s.e));
    assert!(s.token.settle_halt());
    assert!(!s.token.halt_status().recorded);
    assert!(!s.token.settle_halt());
}

fn timelock_call(s: &Sim, function: &str, args: Vec<Val>, salt: u8) -> (TimelockControllerClient<'static>, Symbol, Vec<Val>, BytesN<32>, BytesN<32>) {
    let t = TimelockControllerClient::new(&s.e, &s.timelock);
    let f = Symbol::new(&s.e, function);
    let zero = BytesN::from_array(&s.e, &[0; 32]);
    let salt = BytesN::from_array(&s.e, &[salt; 32]);
    t.schedule(&s.token.address, &f, &args, &zero, &salt, &MIN_DELAY, &s.proposer);
    (t, f, args, zero, salt)
}

#[test]
fn guardians_cannot_extend_and_the_timelock_extends_only_after_its_delay() {
    let s = sim(3, true);
    for g in 0..3 {
        assert_eq!(
            code(s.token.try_extend_halt(&(s.now() + 10), &s.guardian(g))),
            Some(TokenError::NotUpgrader as u32)
        );
        assert_eq!(
            code(s.token.try_timelock_halt(&10, &s.guardian(g))),
            Some(TokenError::NotUpgrader as u32)
        );
        assert_eq!(
            code(s.token.try_set_halt_config(&DEFAULT_HALT_WINDOW, &DEFAULT_HALT_MIN_HOLD, &DEFAULT_HALT_BUDGET, &s.guardian(g))),
            Some(TokenError::NotUpgrader as u32)
        );
    }
    let start = s.now() + MIN_DELAY - 100;
    let new_expiry = start + DEFAULT_HALT_WINDOW + 5_000;
    let args: Vec<Val> = vec![&s.e, new_expiry.into_val(&s.e), s.timelock.into_val(&s.e)];
    let (t, f, args, zero, salt) = timelock_call(&s, "extend_halt", args, 7);
    s.advance_to(start);
    s.token.emergency_halt(&s.guardian(0));
    assert!(t
        .try_execute(&s.token.address, &f, &args, &zero, &salt, &Some(s.executor.clone()))
        .is_err());
    assert_eq!(s.token.halt_status().expiry, start + DEFAULT_HALT_WINDOW);
    s.advance(100);
    t.execute(&s.token.address, &f, &args, &zero, &salt, &Some(s.executor.clone()));
    let status = s.token.halt_status();
    assert_eq!(status.expiry, new_expiry);
    assert!(status.timelock_owned);
    s.advance(DEFAULT_HALT_MIN_HOLD);
    assert_eq!(
        code(s.token.try_lift_halt(&s.guardian(1))),
        Some(TokenError::HaltOwnedByTimelock as u32)
    );
    assert_eq!(
        code(s.token.try_extend_halt(&(new_expiry - 1), &s.timelock)),
        Some(TokenError::InvalidHaltConfig as u32)
    );
    assert_eq!(
        code(s.token.try_extend_halt(&(s.now() + HALT_PERIOD + 1), &s.timelock)),
        Some(TokenError::InvalidHaltConfig as u32)
    );
    s.token.lift_halt(&s.timelock);
    assert!(!s.token.halt_status().halted);
}

#[test]
fn a_lift_returns_unused_time_and_the_initiator_can_halt_again() {
    let s = sim(3, true);
    s.token.emergency_halt(&s.guardian(0));
    s.advance(DEFAULT_HALT_MIN_HOLD + 7);
    s.token.lift_halt(&s.guardian(1));
    assert_eq!(s.token.halt_status().used_in_period, DEFAULT_HALT_MIN_HOLD + 7);
    s.token.emergency_halt(&s.guardian(0));
    s.advance(100);
    assert_eq!(s.token.halt_status().used_in_period, DEFAULT_HALT_MIN_HOLD + 107);
    s.advance(DEFAULT_HALT_WINDOW);
    assert!(s.token.settle_halt());
    assert_eq!(
        s.token.halt_status().used_in_period,
        DEFAULT_HALT_MIN_HOLD + 7 + DEFAULT_HALT_WINDOW
    );
}

#[test]
fn the_budget_admits_exactly_its_halted_time_per_rolling_period() {
    let s = sim(3, true);
    let windows = DEFAULT_HALT_BUDGET / DEFAULT_HALT_WINDOW;
    assert_eq!(windows, 3);
    let first = s.now();
    for _ in 0..windows {
        s.token.emergency_halt(&s.guardian(0));
        s.advance(DEFAULT_HALT_WINDOW);
    }
    assert_eq!(s.token.halt_status().used_in_period, DEFAULT_HALT_BUDGET);
    assert_eq!(
        code(s.token.try_emergency_halt(&s.guardian(1))),
        Some(TokenError::HaltBudgetExceeded as u32)
    );
    let opens = first + HALT_PERIOD - DEFAULT_HALT_WINDOW + DEFAULT_HALT_WINDOW;
    s.advance_to(opens - 1);
    assert_eq!(
        code(s.token.try_emergency_halt(&s.guardian(2))),
        Some(TokenError::HaltBudgetExceeded as u32)
    );
    s.advance_to(opens);
    s.token.emergency_halt(&s.guardian(2));
}

#[test]
fn the_timelock_halts_without_spending_the_guardian_budget_check() {
    let s = sim(3, true);
    for _ in 0..3 {
        s.token.emergency_halt(&s.guardian(0));
        s.advance(DEFAULT_HALT_WINDOW);
    }
    assert_eq!(
        code(s.token.try_emergency_halt(&s.guardian(0))),
        Some(TokenError::HaltBudgetExceeded as u32)
    );
    s.token.timelock_halt(&1_000, &s.timelock);
    let status = s.token.halt_status();
    assert!(status.halted && status.timelock_owned);
    assert_eq!(status.initiator_index, None);
    assert_eq!(
        code(s.token.try_timelock_halt(&10, &s.timelock)),
        Some(TokenError::HaltActive as u32)
    );
    assert_eq!(
        code(s.token.try_timelock_halt(&0, &s.timelock)),
        Some(TokenError::InvalidHaltConfig as u32)
    );
}

#[test]
fn halt_settings_change_without_redeploy_only_through_the_timelock_within_bounds() {
    let s = sim(3, true);
    s.token.set_halt_config(&MIN_HALT_WINDOW, &MIN_HALT_HOLD, &MIN_HALT_WINDOW, &s.timelock);
    assert_eq!(s.token.halt_status().config.window, MIN_HALT_WINDOW);
    s.token.set_halt_config(&MAX_HALT_BUDGET, &MAX_HALT_HOLD, &MAX_HALT_BUDGET, &s.timelock);
    for (window, hold, budget) in [
        (MIN_HALT_WINDOW - 1, MIN_HALT_HOLD, MIN_HALT_WINDOW),
        (MIN_HALT_WINDOW, MIN_HALT_HOLD - 1, MIN_HALT_WINDOW),
        (DEFAULT_HALT_WINDOW, MAX_HALT_HOLD + 1, DEFAULT_HALT_BUDGET),
        (DEFAULT_HALT_WINDOW, DEFAULT_HALT_MIN_HOLD, DEFAULT_HALT_WINDOW - 1),
        (DEFAULT_HALT_WINDOW, DEFAULT_HALT_MIN_HOLD, MAX_HALT_BUDGET + 1),
        (MIN_HALT_WINDOW, MIN_HALT_WINDOW, MIN_HALT_WINDOW),
    ] {
        assert_eq!(
            code(s.token.try_set_halt_config(&window, &hold, &budget, &s.timelock)),
            Some(TokenError::InvalidHaltConfig as u32),
            "{window} {hold} {budget}"
        );
    }
    s.token.set_halt_config(&MIN_HALT_WINDOW, &MIN_HALT_HOLD, &(MIN_HALT_WINDOW * 2), &s.timelock);
    let start = s.now();
    s.token.emergency_halt(&s.guardian(0));
    assert_eq!(s.token.halt_status().expiry, start + MIN_HALT_WINDOW);
    s.advance(MIN_HALT_HOLD);
    s.token.lift_halt(&s.guardian(1));
}

#[test]
fn replacing_guardians_during_a_halt_neither_extends_nor_cancels_it() {
    let s = sim(3, true);
    let start = s.now();
    s.token.emergency_halt(&s.guardian(0));
    let all = super::fixture_guardians(&s.e);
    let replacement = vec![&s.e, all.get(1).unwrap(), all.get(2).unwrap()];
    s.token.set_guardians(&replacement, &s.timelock);
    let status = s.token.halt_status();
    assert!(status.halted);
    assert_eq!(status.expiry, start + DEFAULT_HALT_WINDOW);
    assert_eq!(
        code(s.token.try_lift_halt(&all.get(0).unwrap())),
        Some(TokenError::InvalidGuardians as u32)
    );
    s.advance(DEFAULT_HALT_MIN_HOLD);
    s.token.lift_halt(&all.get(1).unwrap());
    assert!(!s.token.halt_status().halted);
}

#[test]
fn while_halted_blocked_calls_change_nothing_and_after_expiry_everyone_withdraws_in_full() {
    let s = sim(3, true);
    let users: std::vec::Vec<Address> = (1..=3).map(|id| s.user(id)).collect();
    let amounts = [1_000i128, 2_500, 7_777];
    for (user, amount) in users.iter().zip(amounts) {
        s.mint.mint(user, &amount);
        s.token.deposit(user, user, &amount);
    }
    let reserve = s.reserve();
    s.token.emergency_halt(&s.guardian(0));
    let before = values_without_auth_nonces(&s.e);
    let e = &s.e;
    for (i, user) in users.iter().enumerate() {
        let other = &users[(i + 1) % 3];
        assert_eq!(code(s.token.try_withdraw(user, user, &amounts[i], &withdraw_data(e))), Some(HALTED));
        assert_eq!(code(s.token.try_deposit(user, user, &1)), Some(HALTED));
        assert_eq!(code(s.token.try_deposit_with_receipt(user, user, &1)), Some(HALTED));
        assert_eq!(code(s.token.try_confidential_transfer(user, other, &transfer_data(e))), Some(HALTED));
        assert_eq!(code(s.token.try_set_spender(user, other, &1, &set_spender_data(e))), Some(HALTED));
        assert_eq!(
            code(s.token.try_confidential_transfer_from(other, user, other, &spender_transfer_data(e))),
            Some(HALTED)
        );
    }
    assert_eq!(values_without_auth_nonces(&s.e), before);
    assert_eq!(s.reserve(), reserve);
    s.advance(DEFAULT_HALT_WINDOW);
    for (user, amount) in users.iter().zip(amounts) {
        s.token.withdraw(user, user, &amount, &withdraw_data(&s.e));
        assert_eq!(s.sac.balance(user), amount);
    }
    assert_eq!(s.reserve(), 0);
}

struct Timeline {
    intervals: std::vec::Vec<(u32, u32)>,
}

impl Timeline {
    fn worst_window(&self, period: u32) -> u32 {
        let mut worst = 0;
        for &(_, end) in &self.intervals {
            let from = end.saturating_sub(period);
            let total: u32 = self
                .intervals
                .iter()
                .map(|&(a, b)| b.min(end).saturating_sub(a.max(from)))
                .sum();
            worst = worst.max(total);
        }
        worst
    }
}

fn record(s: &Sim, timeline: &mut Timeline, open: &mut Option<(u32, u32)>) {
    let status = s.token.halt_status();
    let now = s.now();
    match (*open, status.recorded && status.halted) {
        (None, true) => *open = Some((status.start, status.expiry)),
        (Some((start, expiry)), false) => {
            timeline.intervals.push((start, expiry.min(now)));
            *open = None;
        }
        _ => {}
    }
}

#[test]
fn no_single_guardian_sequence_exceeds_the_budget_or_lets_an_initiator_lift() {
    let mut worst_seen = 0;
    let mut actions = 0;
    let mut initiator_attempts = 0;
    for seed in 1..=40u64 {
        let mut rng = Rng::new(seed);
        let s = sim(3, true);
        let configs = [
            (DEFAULT_HALT_WINDOW, DEFAULT_HALT_MIN_HOLD, DEFAULT_HALT_BUDGET),
            (MIN_HALT_WINDOW, MIN_HALT_HOLD, MIN_HALT_WINDOW * 3),
            (8_000, 400, 20_000),
        ];
        let (window, hold, budget) = configs[(seed % 3) as usize];
        s.token.set_halt_config(&window, &hold, &budget, &s.timelock);
        let mut timeline = Timeline { intervals: std::vec::Vec::new() };
        let mut open: Option<(u32, u32)> = None;
        for _ in 0..120 {
            let g = rng.below(3) as u32;
            match rng.below(4) {
                0 | 1 => {
                    let _ = s.token.try_emergency_halt(&s.guardian(g));
                }
                2 => {
                    let status = s.token.halt_status();
                    let initiator = status.initiator_index;
                    let result = s.token.try_lift_halt(&s.guardian(g));
                    if status.halted && initiator == Some(g) {
                        initiator_attempts += 1;
                        assert_eq!(code(result), Some(TokenError::InitiatorCannotLift as u32));
                    }
                }
                _ => {
                    let step = match rng.below(3) {
                        0 => 1 + rng.below(hold as u64 * 2) as u32,
                        1 => 1 + rng.below(window as u64) as u32,
                        _ => 1 + rng.below(HALT_PERIOD as u64) as u32,
                    };
                    let before = s.now();
                    if let Some((_, expiry)) = open {
                        if expiry > before && expiry <= before + step {
                            s.advance_to(expiry);
                            record(&s, &mut timeline, &mut open);
                        }
                    }
                    s.advance_to(before + step);
                }
            }
            actions += 1;
            record(&s, &mut timeline, &mut open);
        }
        if let Some((start, expiry)) = open {
            timeline.intervals.push((start, expiry));
        }
        let worst = timeline.worst_window(HALT_PERIOD);
        assert!(worst <= budget, "seed {seed}: {worst} halted ledgers in a rolling period, budget {budget}");
        worst_seen = worst_seen.max(worst * 1_000 / budget);
    }
    std::println!(
        "property: 40 seeds, {actions} actions, {initiator_attempts} initiator lift attempts refused, worst rolling-period use {}.{}% of budget",
        worst_seen / 10,
        worst_seen % 10
    );
}
