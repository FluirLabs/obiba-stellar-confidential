extern crate std;

use super::support::{sim, Sim};
use crate::{DepositReceipt, DEFAULT_BUSINESS_CAP, DEFAULT_HALT_BUDGET, DEFAULT_HALT_MIN_HOLD, DEFAULT_HALT_WINDOW, HARD_POOL_CAP};
use soroban_sdk::{
    testutils::{Address as _, Events as _},
    vec,
    xdr::{ContractEventBody, ScSymbol, ScVal, ToXdr},
    Address, Bytes,
};
use stellar_confidential::compliance::ClawbackData;

fn names(s: &Sim) -> std::vec::Vec<std::string::String> {
    s.e.events()
        .all()
        .filter_by_contract(&s.token.address)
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

fn emits(s: &Sim, label: &str, wanted: &str) {
    let seen = names(s);
    assert!(seen.iter().any(|n| n == wanted), "{label}: expected {wanted}, saw {seen:?}");
    std::println!("{label} -> {wanted}");
}

#[test]
fn every_governed_action_and_refused_receipt_emits_its_event() {
    let s = sim(3, true);
    let user = s.user(1);
    let other = Address::generate(&s.e);
    let destination = Address::generate(&s.e);
    s.mint.mint(&user, &1_000);
    s.token.deposit(&user, &user, &500);

    s.token.raise_pool_cap(&HARD_POOL_CAP, &s.timelock);
    emits(&s, "raise_pool_cap", "cap_changed");
    s.token.lower_pool_cap(&(HARD_POOL_CAP - 1), &s.guardian(0), &s.guardian(1));
    emits(&s, "lower_pool_cap", "cap_changed");
    s.token.set_business_cap(&1, &(DEFAULT_BUSINESS_CAP + 1), &s.timelock);
    emits(&s, "set_business_cap", "business_cap_changed");
    s.token.lower_business_cap(&1, &10, &s.guardian(1), &s.guardian(2));
    emits(&s, "lower_business_cap", "business_cap_changed");
    assert_eq!(s.token.deposit_with_receipt(&user, &user, &600), DepositReceipt::BusinessCapExceeded);
    emits(&s, "deposit_with_receipt refused", "deposit_rejected");
    s.token.pause(&s.guardian(0), &s.guardian(2));
    emits(&s, "pause", "paused");
    s.token.unpause(&s.timelock);
    emits(&s, "unpause", "unpaused");
    s.token.freeze(&user, &s.timelock);
    emits(&s, "freeze", "frozen");
    let data = ClawbackData { proof: Bytes::new(&s.e) }.to_xdr(&s.e);
    s.token.clawback(&user, &100, &Some(destination.clone()), &data, &s.timelock);
    emits(&s, "clawback", "clawback");
    assert_eq!(s.sac.balance(&destination), 100);
    s.token.unfreeze(&user, &s.timelock);
    emits(&s, "unfreeze", "unfrozen");
    s.token.set_guardians(&vec![&s.e, s.guardian(0), s.guardian(1)], &s.timelock);
    emits(&s, "set_guardians", "guardians_changed");
    s.token.set_registrar(&other, &s.timelock);
    emits(&s, "set_registrar", "registrar_changed");
    s.allow(&destination, 1, 1, &other);
    emits(&s, "allow_registration", "registration_allowed");
    s.token.revoke_registration_allowance(&destination, &other);
    emits(&s, "revoke_registration_allowance", "registration_allowance_revoked");
    s.token.set_admitted(&destination, &false, &other);
    emits(&s, "set_admitted", "admission_changed");
    s.token.set_halt_config(&DEFAULT_HALT_WINDOW, &DEFAULT_HALT_MIN_HOLD, &DEFAULT_HALT_BUDGET, &s.timelock);
    emits(&s, "set_halt_config", "halt_config_changed");
    s.token.emergency_halt(&s.guardian(0));
    emits(&s, "emergency_halt", "halted");
    s.token.extend_halt(&(s.now() + DEFAULT_HALT_WINDOW + 10), &s.timelock);
    emits(&s, "extend_halt", "halt_extended");
    s.token.lift_halt(&s.timelock);
    emits(&s, "lift_halt", "halt_lifted");
    s.token.timelock_halt(&5, &s.timelock);
    emits(&s, "timelock_halt", "halted");
    s.advance(5);
    assert!(s.token.settle_halt());
    emits(&s, "settle_halt", "halt_expired");
}
