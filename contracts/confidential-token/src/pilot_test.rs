extern crate std;

use super::{deploy, dummy_register_data, fixture_guardians, wasm};
use crate::{DepositReceipt, TokenError, HARD_POOL_CAP, INITIAL_POOL_CAP, USDC_DECIMALS};
use soroban_sdk::{
    testutils::{Address as _, AuthorizedFunction},
    token::{StellarAssetClient, TokenClient},
    vec,
    xdr::ToXdr,
    contract, contractimpl, Address, Bytes, BytesN, Env, Error, IntoVal, Symbol,
};
use stellar_confidential::{
    ConfidentialAccount, ConfidentialTokenStorageKey, SetSpenderData, SetSpenderPayload,
    SpenderTransferData, SpenderTransferPayload, TransferData, TransferPayload, WithdrawData,
    WithdrawPayload,
};

fn account(e: &Env, token: &Address, address: &Address, auditor_id: u32) {
    e.as_contract(token, || {
        let point = BytesN::from_array(e, &[0; 64]);
        e.storage().persistent().set(
            &ConfidentialTokenStorageKey::Account(address.clone()),
            &ConfidentialAccount {
                spending_public_key: point.clone(),
                viewing_public_key: point.clone(),
                spendable_commitment: point.clone(),
                receiving_commitment: point,
                auditor_id,
            },
        );
    });
    super::enroll(e, token, address, auditor_id);
}

fn assert_gate(error: Option<Error>, want: Option<TokenError>) {
    if let Some(expected) = want {
        assert_eq!(error, Some(expected.into()));
    } else {
        for gate in [
            TokenError::PilotFrozen,
            TokenError::PilotPaused,
            TokenError::PilotNotAdmitted,
            TokenError::InvalidGuardians,
        ] {
            assert_ne!(error, Some(gate.into()));
        }
    }
}

#[test]
fn paused_by_frozen_matrix_exercises_every_token_hook() {
    for (paused, frozen) in [(false, false), (false, true), (true, false), (true, true)] {
        let d = deploy(None);
        d.e.mock_all_auths();
        let first = Address::generate(&d.e);
        let second = Address::generate(&d.e);
        let spender = Address::generate(&d.e);
        let pending = Address::generate(&d.e);
        let admin = &d.timelock.address;
        for address in [&first, &second, &spender] {
            account(&d.e, &d.token.address, address, 1);
            d.token.set_admitted(address, &true, &d.registrar);
        }
        let pending_id = super::allow(&d, &pending);
        if frozen {
            for address in [&first, &pending] {
                d.token.freeze(address, admin);
            }
        }
        if paused {
            let guards = fixture_guardians(&d.e);
            d.token
                .pause(&guards.get(0).unwrap(), &guards.get(1).unwrap());
        }
        let blocked = if paused {
            Some(TokenError::PilotPaused)
        } else if frozen {
            Some(TokenError::PilotFrozen)
        } else {
            None
        };
        let z = BytesN::from_array(&d.e, &[0; 64]);
        let s = BytesN::from_array(&d.e, &[0; 32]);
        let proof = Bytes::new(&d.e);
        let withdraw = WithdrawData {
            payload: WithdrawPayload {
                c_spend_new: z.clone(),
                b_tilde: s.clone(),
                r_e_point: z.clone(),
                sigma: s.clone(),
                b_tilde_aud_s: s.clone(),
                r_tilde_aud_s: s.clone(),
            },
            proof: proof.clone(),
        }
        .to_xdr(&d.e);
        let transfer = TransferData {
            payload: TransferPayload {
                c_spend_new: z.clone(),
                c_transfer: z.clone(),
                r_e_point: z.clone(),
                v_tilde: s.clone(),
                b_tilde: s.clone(),
                sigma: s.clone(),
                v_tilde_aud_r: s.clone(),
                r_tilde_aud_r: s.clone(),
                v_tilde_aud_s: s.clone(),
                b_tilde_aud_s: s.clone(),
                r_tilde_aud_s: s.clone(),
            },
            proof: proof.clone(),
        }
        .to_xdr(&d.e);
        let delegated = SpenderTransferData {
            payload: SpenderTransferPayload {
                c_a_new: z.clone(),
                c_transfer: z.clone(),
                r_e_point: z.clone(),
                v_tilde: s.clone(),
                a_tilde_new: s.clone(),
                sigma_a_new: s.clone(),
                v_tilde_aud_r: s.clone(),
                r_tilde_aud_r: s.clone(),
                v_tilde_aud_s: s.clone(),
                a_tilde_aud_s: s.clone(),
                r_tilde_aud_s: s.clone(),
            },
            proof: proof.clone(),
        }
        .to_xdr(&d.e);
        let delegation = SetSpenderData {
            payload: SetSpenderPayload {
                c_spend_new: z.clone(),
                c_a: z.clone(),
                escrowed_dvk: z.clone(),
                b_tilde: s.clone(),
                a_tilde: s.clone(),
                r_e_point: z,
                sigma: s.clone(),
                sigma_a: s.clone(),
                v_tilde_aud_s: s.clone(),
                b_tilde_aud_s: s.clone(),
                r_tilde_aud_s: s.clone(),
                r_a_tilde_aud_s: s,
            },
            proof,
        }
        .to_xdr(&d.e);

        assert_gate(
            d.token
                .try_register(&pending, &pending_id, &dummy_register_data(&d.e))
                .err()
                .and_then(Result::ok),
            blocked,
        );
        assert_gate(
            d.token
                .try_deposit(&first, &second, &0)
                .err()
                .and_then(Result::ok),
            blocked,
        );
        assert_gate(
            d.token
                .try_confidential_transfer(&first, &second, &transfer)
                .err()
                .and_then(Result::ok),
            blocked,
        );
        assert_gate(
            d.token
                .try_confidential_transfer(&second, &first, &transfer)
                .err()
                .and_then(Result::ok),
            blocked,
        );
        assert_gate(
            d.token
                .try_confidential_transfer_from(&spender, &first, &second, &delegated)
                .err()
                .and_then(Result::ok),
            blocked,
        );
        assert_gate(
            d.token
                .try_confidential_transfer_from(&first, &second, &spender, &delegated)
                .err()
                .and_then(Result::ok),
            blocked,
        );
        assert_gate(
            d.token
                .try_set_spender(&first, &spender, &100, &delegation)
                .err()
                .and_then(Result::ok),
            blocked,
        );
        assert_gate(
            d.token
                .try_set_spender(&spender, &first, &100, &delegation)
                .err()
                .and_then(Result::ok),
            blocked,
        );
        assert_gate(
            d.token
                .try_withdraw(&first, &second, &1, &withdraw)
                .err()
                .and_then(Result::ok),
            frozen.then_some(TokenError::PilotFrozen),
        );
        assert_gate(
            d.token
                .try_withdraw(&second, &first, &1, &withdraw)
                .err()
                .and_then(Result::ok),
            frozen.then_some(TokenError::PilotFrozen),
        );
        assert_gate(
            d.token.try_merge(&first).err().and_then(Result::ok),
            frozen.then_some(TokenError::PilotFrozen),
        );
        assert_gate(
            d.token
                .try_revoke_spender(&first, &spender)
                .err()
                .and_then(Result::ok),
            None,
        );
        assert_eq!(d.token.registration_allowance(&pending), Some(pending_id));
    }
}

#[test]
fn seven_decimal_cap_counts_donations_and_rejects_two_deposits_that_cross_it() {
    let d = deploy(None);
    d.e.mock_all_auths();
    let asset = d.token.underlying_asset();
    let sac = TokenClient::new(&d.e, &asset);
    let payer = Address::generate(&d.e);
    let recipient = Address::generate(&d.e);
    account(&d.e, &d.token.address, &recipient, 1);
    for address in [&payer, &recipient] {
        d.token.set_admitted(address, &true, &d.registrar);
    }
    assert_eq!(sac.decimals(), USDC_DECIMALS);
    assert_eq!(USDC_DECIMALS, 7);
    assert_eq!(d.token.pilot_policy().cap, Some(50_000_000_000));
    assert_eq!(HARD_POOL_CAP, 1_000_000_000_000);
    StellarAssetClient::new(&d.e, &asset).mint(&payer, &(INITIAL_POOL_CAP * 2));
    d.token.deposit(&payer, &recipient, &(INITIAL_POOL_CAP - 3));
    assert_eq!(
        d.token
            .try_deposit(&payer, &recipient, &4)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::PoolCapExceeded.into()
    );
    sac.transfer(&payer, &d.token.address, &2);
    assert_eq!(
        d.token
            .try_deposit(&payer, &recipient, &2)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::PoolCapExceeded.into()
    );
    d.token.deposit(&payer, &recipient, &1);
    assert_eq!(sac.balance(&d.token.address), INITIAL_POOL_CAP);
    sac.transfer(&payer, &d.token.address, &1);
    assert_eq!(
        d.token
            .try_deposit(&payer, &recipient, &1)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::PoolCapExceeded.into()
    );
    let guards = fixture_guardians(&d.e);
    d.token
        .lower_pool_cap(&1, &guards.get(0).unwrap(), &guards.get(1).unwrap());
    assert!(matches!(d.token.try_merge(&recipient), Ok(Ok(()))));
    assert_eq!(sac.balance(&d.token.address), INITIAL_POOL_CAP + 1);
}

#[test]
fn deposits_to_accounts_sharing_an_auditor_id_are_bounded_only_by_the_pool_cap() {
    let d = deploy(None);
    d.e.mock_all_auths();
    let asset = d.token.underlying_asset();
    let sac = TokenClient::new(&d.e, &asset);
    let payer = Address::generate(&d.e);
    let first = Address::generate(&d.e);
    let second = Address::generate(&d.e);
    for address in [&payer, &first, &second] {
        d.token.set_admitted(address, &true, &d.registrar);
    }
    account(&d.e, &d.token.address, &first, 1);
    account(&d.e, &d.token.address, &second, 1);
    d.token.raise_pool_cap(&HARD_POOL_CAP, &d.timelock.address);
    StellarAssetClient::new(&d.e, &asset).mint(&payer, &(HARD_POOL_CAP + 1));
    d.token.deposit(&payer, &first, &(HARD_POOL_CAP / 2));
    d.token.set_admitted(&first, &false, &d.registrar);
    assert_eq!(
        d.token
            .try_deposit(&payer, &first, &1)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::PilotNotAdmitted.into()
    );
    d.token.deposit(&payer, &second, &(HARD_POOL_CAP / 2));
    assert_eq!(
        d.token
            .try_deposit(&payer, &second, &1)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::PoolCapExceeded.into()
    );
    assert_eq!(sac.balance(&d.token.address), HARD_POOL_CAP);
    assert!(!crate::test::holds_per_auditor_counter(&d.e, &d.token.address));
}

#[test]
fn setters_enforce_authority_direction_hard_cap_and_two_distinct_guardian_signatures() {
    let d = deploy(None);
    let guards = fixture_guardians(&d.e);
    let one = guards.get(0).unwrap();
    let two = guards.get(1).unwrap();
    let outsider = Address::generate(&d.e);
    for err in [
        d.token.try_raise_pool_cap(&HARD_POOL_CAP, &outsider).err(),
        d.token.try_retire_legacy_pilot_state(&outsider).err(),
        d.token.try_set_guardians(&guards, &outsider).err(),
        d.token.try_freeze(&outsider, &outsider).err(),
        d.token.try_unfreeze(&outsider, &outsider).err(),
        d.token.try_unpause(&outsider).err(),
    ] {
        assert_eq!(err.unwrap().unwrap(), TokenError::NotUpgrader.into());
    }
    assert_eq!(
        d.token
            .try_set_admitted(&outsider, &true, &outsider)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::NotRegistrar.into()
    );
    assert!(d.token.try_pause(&one, &two).is_err());
    assert!(d.token.try_lower_pool_cap(&1, &one, &two).is_err());
    assert_eq!(
        d.token.try_pause(&one, &one).err().unwrap().unwrap(),
        TokenError::InvalidGuardians.into()
    );
    assert!(!d.token.pilot_policy().paused);
    d.e.mock_all_auths();
    assert_eq!(
        d.token
            .try_raise_pool_cap(&(HARD_POOL_CAP + 1), &d.timelock.address)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::InvalidCap.into()
    );
    assert_eq!(
        d.token
            .try_raise_pool_cap(&1, &d.timelock.address)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::InvalidCap.into()
    );
    assert_eq!(
        d.token
            .try_lower_pool_cap(&HARD_POOL_CAP, &one, &two)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::InvalidCap.into()
    );
    assert_eq!(
        d.token
            .try_set_guardians(
                &vec![&d.e, one.clone(), two.clone(), outsider],
                &d.timelock.address
            )
            .err()
            .unwrap()
            .unwrap(),
        TokenError::InvalidGuardians.into()
    );
    d.token.pause(&one, &two);
    let signers: std::vec::Vec<Address> = d.e.auths().into_iter().map(|(a, _)| a).collect();
    assert_eq!(signers, std::vec![one.clone(), two.clone()]);
    for (_, invocation) in d.e.auths() {
        assert_eq!(
            invocation.function,
            AuthorizedFunction::Contract((
                d.token.address.clone(),
                Symbol::new(&d.e, "pause"),
                (&one, &two).into_val(&d.e),
            ))
        );
    }
    assert!(d.token.pilot_policy().paused);
    d.token.unpause(&d.timelock.address);
    assert!(!d.token.pilot_policy().paused);
}

#[contract]
struct SixDecimalAsset;

#[contractimpl]
impl SixDecimalAsset {
    pub fn decimals(_e: Env) -> u32 {
        6
    }
}

fn panic_message(payload: std::boxed::Box<dyn core::any::Any + Send>) -> std::string::String {
    payload
        .downcast_ref::<std::string::String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|m| std::string::String::from(*m)))
        .unwrap_or_default()
}

#[test]
fn a_token_over_an_asset_without_seven_decimals_cannot_be_deployed() {
    let d = deploy(None);
    let six = d.e.register(SixDecimalAsset, ());
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        d.e.register(
            wasm("obiba_confidential_token").as_slice(),
            (
                d.timelock.address.clone(),
                six,
                d.token.verifier(),
                d.token.auditor(),
                d.registrar.clone(),
            ),
        )
    }));
    let message = panic_message(result.err().unwrap());
    assert!(
        message.contains(&std::format!("Error(Contract, #{})", TokenError::WrongDecimals as u32)),
        "{message}"
    );
}

#[test]
fn an_unset_cap_rejects_every_deposit_until_the_timelock_sets_one() {
    let d = deploy(None);
    d.e.mock_all_auths();
    let asset = d.token.underlying_asset();
    let sac = TokenClient::new(&d.e, &asset);
    let payer = Address::generate(&d.e);
    let recipient = Address::generate(&d.e);
    account(&d.e, &d.token.address, &recipient, 1);
    for address in [&payer, &recipient] {
        d.token.set_admitted(address, &true, &d.registrar);
    }
    StellarAssetClient::new(&d.e, &asset).mint(&payer, &10);
    d.e.as_contract(&d.token.address, || {
        let mut state = crate::pilot::policy(&d.e);
        state.cap = None;
        crate::pilot::store(&d.e, &state);
    });
    assert_eq!(d.token.pilot_policy().cap, None);
    assert_eq!(
        d.token.try_deposit(&payer, &recipient, &1).err().unwrap().unwrap(),
        TokenError::PoolCapUnset.into()
    );
    assert_eq!(
        d.token.try_deposit(&payer, &recipient, &0).err().unwrap().unwrap(),
        TokenError::PoolCapUnset.into()
    );
    assert_eq!(
        d.token.deposit_with_receipt(&payer, &recipient, &1),
        DepositReceipt::PoolCapUnset
    );
    assert_eq!(sac.balance(&d.token.address), 0);
    assert_eq!(sac.balance(&payer), 10);
    assert!(!crate::test::holds_per_auditor_counter(&d.e, &d.token.address));
    let guards = fixture_guardians(&d.e);
    assert_eq!(
        d.token
            .try_lower_pool_cap(&1, &guards.get(0).unwrap(), &guards.get(1).unwrap())
            .err()
            .unwrap()
            .unwrap(),
        TokenError::InvalidCap.into()
    );
    d.token.raise_pool_cap(&1, &d.timelock.address);
    assert_eq!(
        d.token.deposit_with_receipt(&payer, &recipient, &1),
        DepositReceipt::Deposited
    );
    assert_eq!(sac.balance(&d.token.address), 1);
    assert_eq!(
        d.token.deposit_with_receipt(&payer, &recipient, &1),
        DepositReceipt::PoolCapExceeded
    );
    assert_eq!(sac.balance(&d.token.address), 1);
}

#[test]
fn rejected_receipts_move_nothing_and_a_lowered_cap_never_traps_withdrawals() {
    let d = deploy(None);
    d.e.mock_all_auths();
    let asset = d.token.underlying_asset();
    let sac = TokenClient::new(&d.e, &asset);
    let payer = Address::generate(&d.e);
    let recipient = Address::generate(&d.e);
    account(&d.e, &d.token.address, &recipient, 1);
    for address in [&payer, &recipient] {
        d.token.set_admitted(address, &true, &d.registrar);
    }
    StellarAssetClient::new(&d.e, &asset).mint(&payer, &(INITIAL_POOL_CAP * 2));
    assert_eq!(
        d.token.deposit_with_receipt(&payer, &recipient, &INITIAL_POOL_CAP),
        DepositReceipt::Deposited
    );
    assert_eq!(
        d.token.deposit_with_receipt(&payer, &recipient, &1),
        DepositReceipt::PoolCapExceeded
    );
    let guards = fixture_guardians(&d.e);
    d.token
        .lower_pool_cap(&1, &guards.get(0).unwrap(), &guards.get(2).unwrap());
    assert_eq!(d.token.pilot_policy().cap, Some(1));
    assert_eq!(sac.balance(&d.token.address), INITIAL_POOL_CAP);
    assert!(matches!(d.token.try_merge(&recipient), Ok(Ok(()))));
    let withdraw = d.token.try_withdraw(&recipient, &payer, &1, &Bytes::new(&d.e)).err();
    for gate in [
        TokenError::PilotPaused,
        TokenError::PilotFrozen,
        TokenError::PilotNotAdmitted,
        TokenError::PoolCapExceeded,
        TokenError::PoolCapUnset,
    ] {
        assert_ne!(withdraw.and_then(Result::ok), Some(gate.into()));
    }
    d.token.raise_pool_cap(&HARD_POOL_CAP, &d.timelock.address);
    assert_eq!(
        d.token.deposit_with_receipt(&payer, &recipient, &1),
        DepositReceipt::Deposited
    );
    assert!(!crate::test::holds_per_auditor_counter(&d.e, &d.token.address));
}

#[test]
fn clawback_needs_the_timelock_a_frozen_account_and_an_export_destination() {
    let d = deploy(None);
    d.e.mock_all_auths();
    let holder = Address::generate(&d.e);
    let spender = Address::generate(&d.e);
    let outsider = Address::generate(&d.e);
    let destination = Address::generate(&d.e);
    account(&d.e, &d.token.address, &holder, 1);
    let admin = d.timelock.address.clone();
    let hash = BytesN::from_array(&d.e, &[9u8; 32]);
    assert_eq!(
        d.token
            .try_authorize_clawback(&holder, &1, &destination, &0, &hash, &admin, &outsider)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::NotUpgrader.into()
    );
    assert_eq!(
        d.token
            .try_force_revoke_spender(&holder, &spender, &outsider)
            .err()
            .unwrap()
            .unwrap(),
        TokenError::NotUpgrader.into()
    );
    let not_frozen: Error = stellar_confidential::compliance::ComplianceError::AccountNotFrozen.into();
    assert_eq!(
        d.token
            .try_authorize_clawback(&holder, &1, &destination, &0, &hash, &admin, &admin)
            .err()
            .unwrap()
            .unwrap(),
        not_frozen
    );
    assert_eq!(
        d.token
            .try_force_revoke_spender(&holder, &spender, &admin)
            .err()
            .unwrap()
            .unwrap(),
        not_frozen
    );
    d.token.freeze(&holder, &admin);
    assert_eq!(d.token.pilot_policy().frozen, vec![&d.e, holder.clone()]);
    assert_eq!(
        d.token
            .try_authorize_clawback(&holder, &1, &d.token.address, &0, &hash, &admin, &admin)
            .err()
            .unwrap()
            .unwrap(),
        stellar_confidential::compliance::ComplianceError::InvalidClawbackDestination.into()
    );
    let reached_proof = d
        .token
        .try_authorize_clawback(&holder, &1, &destination, &0, &hash, &admin, &admin)
        .err();
    assert_ne!(reached_proof.and_then(Result::ok), Some(not_frozen));
    assert_eq!(
        reached_proof.and_then(Result::ok),
        Some(TokenError::ComplianceKeyNotBound.into())
    );
    d.token.unfreeze(&holder, &admin);
    assert_eq!(d.token.pilot_policy().frozen.len(), 0);
    assert_eq!(
        d.token
            .try_force_revoke_spender(&holder, &spender, &admin)
            .err()
            .unwrap()
            .unwrap(),
        not_frozen
    );
}

#[test]
fn an_upgraded_pilot_ledger_drops_its_per_auditor_counters_and_keeps_its_policy() {
    let d = deploy(None);
    d.e.mock_all_auths();
    let guards = fixture_guardians(&d.e);
    let before = d.token.pilot_policy();
    d.e.as_contract(&d.token.address, || crate::pilot::plant_legacy(&d.e));
    assert!(crate::test::holds_per_auditor_counter(&d.e, &d.token.address));
    assert_eq!(d.token.pilot_policy(), before);
    let outsider = Address::generate(&d.e);
    assert_eq!(
        d.token.try_retire_legacy_pilot_state(&outsider).err().unwrap().unwrap(),
        TokenError::NotUpgrader.into()
    );
    assert!(crate::test::holds_per_auditor_counter(&d.e, &d.token.address));
    d.token.retire_legacy_pilot_state(&d.timelock.address);
    assert!(!crate::test::holds_per_auditor_counter(&d.e, &d.token.address));
    assert_eq!(d.token.pilot_policy(), before);
    d.token.retire_legacy_pilot_state(&d.timelock.address);
    assert_eq!(d.token.pilot_policy(), before);

    d.e.as_contract(&d.token.address, || crate::pilot::plant_legacy(&d.e));
    d.token.pause(&guards.get(0).unwrap(), &guards.get(1).unwrap());
    assert!(!crate::test::holds_per_auditor_counter(&d.e, &d.token.address));
    assert!(d.token.pilot_policy().paused);
}
