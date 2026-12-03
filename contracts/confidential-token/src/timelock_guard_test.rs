extern crate std;

use super::{deploy, MIN_DELAY};
use soroban_sdk::{testutils::Address as _, Address, Env, Error, Symbol};

fn role(e: &Env, name: &str) -> Symbol {
    Symbol::new(e, name)
}

#[test]
fn the_last_proposer_executor_and_canceller_cannot_be_removed() {
    let holder = Env::default();
    let d = deploy(Some(Address::generate(&holder)));
    d.e.mock_all_auths();
    let admin = d.timelock.get_admin().unwrap();
    for (name, member) in [("proposer", &d.proposer), ("executor", &d.executor), ("canceller", &d.canceller)] {
        assert_eq!(
            d.timelock.try_revoke_role(member, &role(&d.e, name), &admin).err().unwrap().unwrap(),
            Error::from_contract_error(3),
            "{name}"
        );
        assert_eq!(
            d.timelock.try_renounce_role(&role(&d.e, name), member).err().unwrap().unwrap(),
            Error::from_contract_error(3),
            "{name}"
        );
    }
    let second = Address::generate(&d.e);
    d.timelock.grant_role(&second, &role(&d.e, "executor"), &admin);
    d.timelock.revoke_role(&d.executor, &role(&d.e, "executor"), &admin);
    assert_eq!(d.timelock.get_role_member_count(&role(&d.e, "executor")), 1);
    assert_eq!(
        d.timelock.try_renounce_role(&role(&d.e, "executor"), &second).err().unwrap().unwrap(),
        Error::from_contract_error(3)
    );
}

#[test]
fn self_administration_cannot_shorten_the_delay_below_the_floor_or_merge_roles() {
    let d = deploy(None);
    d.e.mock_all_auths();
    let me = d.timelock.address.clone();
    assert_eq!(d.timelock.get_admin(), Some(me.clone()));
    for short in [0, MIN_DELAY - 1] {
        assert_eq!(
            d.timelock.try_update_delay(&short, &me).err().unwrap().unwrap(),
            Error::from_contract_error(2)
        );
    }
    d.timelock.update_delay(&(MIN_DELAY * 2), &me);
    assert_eq!(d.timelock.get_min_delay(), MIN_DELAY * 2);
    d.timelock.update_delay(&MIN_DELAY, &me);
    assert_eq!(d.timelock.get_min_delay(), MIN_DELAY);
    assert_eq!(
        d.timelock.try_grant_role(&d.proposer, &role(&d.e, "canceller"), &me).err().unwrap().unwrap(),
        Error::from_contract_error(1)
    );
    assert!(d.timelock.has_role(&d.proposer, &role(&d.e, "canceller")).is_none());
    let extra = Address::generate(&d.e);
    d.timelock.grant_role(&extra, &role(&d.e, "proposer"), &me);
    d.timelock.revoke_role(&d.proposer, &role(&d.e, "proposer"), &me);
    assert_eq!(
        d.timelock.try_revoke_role(&extra, &role(&d.e, "proposer"), &me).err().unwrap().unwrap(),
        Error::from_contract_error(3)
    );
}
