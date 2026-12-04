extern crate std;

use super::dummy_register_data;
use super::support::{set_spender_data, sim, spender_transfer_data, transfer_data, withdraw_data, Sim};
use crate::{AssetStatus, TokenError};
use soroban_sdk::{testutils::Address as _, testutils::Events as _, Address, Error, InvokeError};

const ASSET: u32 = TokenError::AssetRestricted as u32;
const STATUSES: [AssetStatus; 4] = [
    AssetStatus::Active,
    AssetStatus::DepositsPaused,
    AssetStatus::ExitOnly,
    AssetStatus::Restricted,
];

fn code<T, C>(r: Result<Result<T, C>, Result<Error, InvokeError>>) -> Option<u32> {
    match r {
        Ok(_) => None,
        Err(Ok(error)) => Some(error.get_code()),
        Err(Err(_)) => Some(u32::MAX),
    }
}

fn token_events(s: &Sim) -> usize {
    s.e.events().all().filter_by_contract(&s.token.address).events().len()
}

fn funded() -> (Sim, Address, Address, Address, Address) {
    let s = sim(3, true);
    let first = s.user(1);
    let second = s.user(1);
    let spender = s.user(1);
    let pending = Address::generate(&s.e);
    s.allow(&pending, 1, &s.registrar);
    s.mint.mint(&first, &1_000);
    s.token.deposit(&first, &first, &500);
    s.token.merge(&first);
    (s, first, second, spender, pending)
}

#[test]
fn each_status_blocks_exactly_its_operations() {
    for status in STATUSES {
        let (s, first, second, spender, pending) = funded();
        s.token.set_asset_status(&status, &s.timelock);
        assert_eq!(s.token.asset_status(), status);
        let e = &s.e;
        let deposit_ok = status == AssetStatus::Active;
        let internal_ok = matches!(status, AssetStatus::Active | AssetStatus::DepositsPaused);
        let exit_ok = status != AssetStatus::Restricted;
        let rows: std::vec::Vec<(&str, Option<u32>, bool)> = std::vec![
            ("deposit", code(s.token.try_deposit(&first, &second, &1)), deposit_ok),
            ("deposit_with_receipt", code(s.token.try_deposit_with_receipt(&first, &second, &1)), deposit_ok),
            ("register", code(s.token.try_register(&pending, &1, &dummy_register_data(e))), internal_ok),
            ("confidential_transfer", code(s.token.try_confidential_transfer(&first, &second, &transfer_data(e))), internal_ok),
            (
                "set_spender",
                code(s.token.try_set_spender(&first, &spender, &(s.now() + 10_000), &set_spender_data(e))),
                internal_ok,
            ),
            (
                "confidential_transfer_from",
                code(s.token.try_confidential_transfer_from(&spender, &first, &second, &spender_transfer_data(e))),
                internal_ok,
            ),
            ("withdraw", code(s.token.try_withdraw(&first, &second, &1, &withdraw_data(e))), exit_ok),
            ("reserve_exit", code(s.token.try_reserve_exit(&first, &1, &(s.now() + 10))), exit_ok),
        ];
        for (name, got, allowed) in rows {
            if allowed {
                assert_ne!(got, Some(ASSET), "{name} wrongly blocked under {status:?}");
            } else {
                assert_eq!(got, Some(ASSET), "{name} not blocked under {status:?}");
            }
        }
        assert_eq!(code(s.token.try_merge(&first)), None, "merge under {status:?}");
    }
}

#[test]
fn restricted_moves_no_value_and_keeps_every_balance() {
    let (s, first, second, _, _) = funded();
    let reserve = s.reserve();
    let before = (s.token.confidential_balance(&first), s.token.confidential_balance(&second));
    s.token.set_asset_status(&AssetStatus::Restricted, &s.guardian(0));
    let e = &s.e;
    assert_eq!(code(s.token.try_deposit(&first, &first, &1)), Some(ASSET));
    assert_eq!(code(s.token.try_confidential_transfer(&first, &second, &transfer_data(e))), Some(ASSET));
    assert_eq!(code(s.token.try_withdraw(&first, &second, &1, &withdraw_data(e))), Some(ASSET));
    assert_eq!(s.reserve(), reserve);
    assert_eq!((s.token.confidential_balance(&first), s.token.confidential_balance(&second)), before);
}

#[test]
fn guardians_can_only_tighten_and_the_timelock_can_restore() {
    let s = sim(3, true);
    let outsider = Address::generate(&s.e);
    assert_eq!(
        code(s.token.try_set_asset_status(&AssetStatus::Restricted, &outsider)),
        Some(TokenError::InvalidGuardians as u32)
    );
    s.token.set_asset_status(&AssetStatus::DepositsPaused, &s.guardian(0));
    s.token.set_asset_status(&AssetStatus::Restricted, &s.guardian(1));
    for weaker in [AssetStatus::Active, AssetStatus::DepositsPaused, AssetStatus::ExitOnly, AssetStatus::Restricted] {
        assert_eq!(
            code(s.token.try_set_asset_status(&weaker, &s.guardian(2))),
            Some(TokenError::StatusNotStricter as u32),
            "guardian moved to {weaker:?}"
        );
    }
    assert_eq!(s.token.asset_status(), AssetStatus::Restricted);
    s.token.set_asset_status(&AssetStatus::Active, &s.timelock);
    assert_eq!(s.token.asset_status(), AssetStatus::Active);
}

#[test]
fn a_status_change_emits_one_event_and_a_repeat_emits_none() {
    let s = sim(3, true);
    s.token.set_asset_status(&AssetStatus::ExitOnly, &s.timelock);
    assert_eq!(token_events(&s), 1);
    s.token.set_asset_status(&AssetStatus::ExitOnly, &s.timelock);
    assert_eq!(token_events(&s), 0);
}

#[test]
fn restricting_one_asset_leaves_another_asset_working() {
    let (usdc, first, second, _, _) = funded();
    let (other, other_first, other_second, _, _) = funded();
    usdc.token.set_asset_status(&AssetStatus::Restricted, &usdc.guardian(0));
    assert_eq!(code(usdc.token.try_confidential_transfer(&first, &second, &transfer_data(&usdc.e))), Some(ASSET));
    assert_eq!(other.token.asset_status(), AssetStatus::Active);
    assert_eq!(
        code(other.token.try_confidential_transfer(&other_first, &other_second, &transfer_data(&other.e))),
        None
    );
}
