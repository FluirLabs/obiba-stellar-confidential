extern crate std;

use super::deploy;
use super::support::sim;
use crate::{TokenError, HALT_PERIOD, MAX_HALT_BUDGET, MIN_HALT_HOLD, MIN_HALT_WINDOW};
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    xdr::ToXdr,
    Address, Bytes, Env,
};
use stellar_confidential::compliance::ClawbackData;

const DAY: u32 = 17_280;

fn allowance_ttl(e: &Env) -> u32 {
    let entries: std::vec::Vec<u32> = e
        .to_ledger_snapshot()
        .ledger_entries
        .iter()
        .filter(|(key, _)| std::format!("{key:?}").contains("StringM(MembershipAllowance)"))
        .map(|(_, (_, live_until))| live_until.unwrap())
        .collect();
    assert_eq!(entries.len(), 1);
    entries[0] - e.ledger().sequence()
}

#[test]
fn admitting_keeps_a_pending_allowance_and_removing_admission_clears_it() {
    let d = deploy(None);
    d.e.mock_all_auths();
    let account = Address::generate(&d.e);
    let id = super::allow(&d, &account);
    d.token.set_admitted(&account, &true, &d.registrar);
    assert_eq!(d.token.registration_allowance(&account), Some(id));
    assert!(d.token.pilot_policy().admitted.contains(&account));
    d.token.set_admitted(&account, &false, &d.registrar);
    assert_eq!(d.token.registration_allowance(&account), None);
    assert!(!d.token.pilot_policy().admitted.contains(&account));
}

#[test]
fn a_registration_allowance_lives_thirty_days_and_is_refreshed_only_after_one_day() {
    let d = deploy(None);
    d.e.mock_all_auths();
    d.e.ledger().with_mut(|l| {
        l.min_persistent_entry_ttl = 1;
        l.max_entry_ttl = 6_312_000;
    });
    let account = Address::generate(&d.e);
    let id = super::allow(&d, &account);
    assert_eq!(allowance_ttl(&d.e), 30 * DAY);
    d.e.ledger().with_mut(|l| l.sequence_number += DAY - 1);
    super::try_allow(&d, &account, id, &d.registrar).unwrap().unwrap();
    assert_eq!(allowance_ttl(&d.e), 29 * DAY + 1);
    d.e.ledger().with_mut(|l| l.sequence_number += 2);
    super::try_allow(&d, &account, id, &d.registrar).unwrap().unwrap();
    assert_eq!(allowance_ttl(&d.e), 30 * DAY);
}

#[test]
fn the_clawback_nonce_advances_with_each_clawback() {
    let s = sim(3, true);
    let user = s.user(1);
    let destination = Address::generate(&s.e);
    s.mint.mint(&user, &100);
    s.token.deposit(&user, &user, &100);
    s.token.freeze(&user, &s.timelock);
    let data = ClawbackData { proof: Bytes::new(&s.e) }.to_xdr(&s.e);
    assert_eq!(s.token.clawback_nonce(&user), 0);
    s.token.clawback(&user, &10, &Some(destination.clone()), &data, &s.timelock);
    assert_eq!(s.token.clawback_nonce(&user), 1);
    s.token.clawback(&user, &10, &Some(destination), &data, &s.timelock);
    assert_eq!(s.token.clawback_nonce(&user), 2);
}

#[test]
fn the_halt_budget_ceiling_is_half_the_period() {
    assert_eq!(HALT_PERIOD, 120_960);
    assert_eq!(MAX_HALT_BUDGET, 60_480);
    let s = sim(3, true);
    s.token.set_halt_config(&MIN_HALT_WINDOW, &MIN_HALT_HOLD, &60_480, &s.timelock);
    assert_eq!(
        s.token
            .try_set_halt_config(&MIN_HALT_WINDOW, &MIN_HALT_HOLD, &60_481, &s.timelock)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::InvalidHaltConfig.into()
    );
}
