use obiba_confidential_token::{
    DepositReceipt, ObibaConfidentialToken, ObibaConfidentialTokenClient,
};
use soroban_sdk::{
    contract, contractimpl,
    testutils::{Address as _, EnvTestConfig, Ledger},
    token::StellarAssetClient,
    vec,
    xdr::{AccountId, PublicKey, ScAddress, Uint256},
    Address, Bytes, BytesN, Env, IntoVal, TryFromVal,
};
use stellar_confidential::{
    verifier::CircuitType, ConfidentialAccount, ConfidentialTokenStorageKey,
};

// These operations depend only on public state. Requiring any proof is a regression.
#[contract]
struct NoProofExpected;

#[contractimpl]
impl NoProofExpected {
    pub fn verify_proof(e: Env, kind: CircuitType, inputs: Bytes, proof: Bytes) -> bool {
        drop((e, kind, inputs, proof));
        panic!("unexpected verifier call")
    }
}

fn guardian(e: &Env, seed: u8) -> Address {
    let public = PublicKey::PublicKeyTypeEd25519(Uint256([seed; 32]));
    Address::try_from_val(e, &ScAddress::Account(AccountId(public))).unwrap()
}

struct Fixture {
    e: Env,
    token: ObibaConfidentialTokenClient<'static>,
    asset: Address,
    registrar: Address,
    first: Address,
    second: Address,
}

fn setup() -> Fixture {
    let e = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    let operator = Address::generate(&e);
    let registrar = Address::generate(&e);
    let asset = e
        .register_stellar_asset_contract_v2(operator.clone())
        .address();
    let verifier = e.register(NoProofExpected, ());
    let auditor = Address::generate(&e);
    let id = e.register(
        ObibaConfidentialToken,
        (
            operator.clone(),
            asset.clone(),
            verifier,
            auditor,
            registrar.clone(),
        ),
    );
    let token = ObibaConfidentialTokenClient::new(&e, &id);
    let first = guardian(&e, 1);
    let second = guardian(&e, 2);
    e.mock_all_auths();
    token.set_guardians(&vec![&e, first.clone(), second.clone()], &operator);
    Fixture {
        e,
        token,
        asset,
        registrar,
        first,
        second,
    }
}

// Supply only the pre-existing registration. Deposits go through the public contract
// entry points, including the underlying asset transfer and the recipient lookup.
fn existing_member(f: &Fixture, auditor_id: u32) -> Address {
    let e = &f.e;
    let address = Address::generate(e);
    let identity = BytesN::from_array(e, &[0; 64]);
    let record = ConfidentialAccount {
        spending_public_key: identity.clone(),
        viewing_public_key: identity.clone(),
        spendable_commitment: identity.clone(),
        receiving_commitment: identity,
        auditor_id,
    };
    let owner = Address::generate(e);
    let _ = f.token.try_create_group(&1, &owner, &f.registrar);
    e.as_contract(&f.token.address, || {
        e.storage().persistent().set(
            &ConfidentialTokenStorageKey::Account(address.clone()),
            &record,
        );
        let member: soroban_sdk::Vec<soroban_sdk::Val> = vec![
            e,
            soroban_sdk::Symbol::new(e, "GroupMember").into_val(e),
            address.clone().into_val(e),
        ];
        e.storage().persistent().set(&member, &1u32);
    });
    f.token.set_admitted(&address, &true, &f.registrar);
    address
}

#[test]
fn both_deposit_interfaces_credit_the_single_asset_group() {
    let f = setup();
    let payer = existing_member(&f, 1);
    let left = existing_member(&f, 2);
    let right = existing_member(&f, 3);
    StellarAssetClient::new(&f.e, &f.asset).mint(&payer, &100);
    let mut expected = [0_i128; 2];
    for (i, units) in [1, 3, 0, 7, 2, 5, 9, 4].into_iter().enumerate() {
        let bucket = (i / 2) % 2;
        let recipient = [&left, &right][bucket];
        if i % 2 == 0 {
            f.token.deposit(&payer, recipient, &units);
        } else {
            assert!(
                f.token.deposit_with_receipt(&payer, recipient, &units)
                    == DepositReceipt::Deposited
            );
        }
        expected[bucket] += units;
        assert!(f.token.group_record(&1).net == expected[0] + expected[1]);
        assert!(f.token.pool_accounting().credited == expected[0] + expected[1]);
        assert!(f.token.try_group_record(&2).is_err() && f.token.try_group_record(&3).is_err());
    }
}

#[test]
fn observers_and_late_settlement_do_not_extend_a_completed_halt() {
    let f = setup();
    let start = f.e.ledger().sequence();
    f.token.emergency_halt(&f.first);
    let window = f.token.halt_status().config.window;
    for offset in [0, 1, window - 1, window, window + 1] {
        f.e.ledger()
            .with_mut(|l| l.sequence_number = start + offset);
        let status = f.token.halt_status();
        assert!(status.halted == (offset < window));
        assert!(status.used_in_period == offset.min(window));
        assert!(f.token.halt_status() == status);
    }
    assert!(f.token.settle_halt());
    assert!(!f.token.settle_halt());
    assert!(f.token.halt_status().used_in_period == window);
    f.token.emergency_halt(&f.second);
    assert!(f.token.halt_status().halted);
}

#[test]
fn guardian_can_use_the_last_full_window_and_then_must_wait() {
    let f = setup();
    let config = f.token.halt_status().config;
    assert!(config.budget.is_multiple_of(config.window));
    for _ in 0..config.budget / config.window {
        f.token.emergency_halt(&f.first);
        let expiry = f.token.halt_status().expiry;
        f.e.ledger().with_mut(|l| l.sequence_number = expiry);
    }
    f.token.settle_halt();
    let before = f.token.halt_status();
    assert!(before.used_in_period == config.budget);
    assert!(f.token.try_emergency_halt(&f.second).is_err());
    assert!(f.token.halt_status() == before);
}
