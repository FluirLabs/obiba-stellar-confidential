extern crate std;

use obiba_timelock::{TimelockController, TimelockControllerClient};
use soroban_sdk::{
    testutils::{Address as _, Events as _, Ledger, MockAuth, MockAuthInvoke},
    vec, Address, BytesN, Env, Event, IntoVal, Symbol, Val, Vec,
};
use stellar_confidential::auditor::AuditorRotated;
use stellar_governance::timelock::{OperationExecuted, OperationScheduled};

use crate::contract::{
    AuditorContractError, AuditorKeyChanged, ConfidentialAuditorContract,
    ConfidentialAuditorContractClient, KeyRecord,
};

const MIN_DELAY: u32 = 120_960;
const AUDITOR_ID: u32 = 1;
const G1: [u8; 64] = hex64(
    "00000000000000000000000000000000000000000000000000000000000000010000000000000002cf135e7506a45d632d270d45f1181294833fc48d823f272c",
);
const G2: [u8; 64] = hex64(
    "06ce1b0827aafa85ddeb49cdaa36306d19a74caa311e13d46d8bc688cdbffffe1c122f81a3a14964909ede0ba2a6855fc93faf6fa1a788bf467be7e7a43f80ac",
);
const G3: [u8; 64] = hex64(
    "2941b0928df1b9480273773b36397da3e495430a2a7a3857661bc7a446c94f4d13ae7e938c892308bef0f45ee7386daa2d3b447349a7d0a11b5aa4cfbe69072c",
);

const fn hex64(s: &str) -> [u8; 64] {
    let b = s.as_bytes();
    let mut out = [0u8; 64];
    let mut i = 0;
    while i < 64 {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("bad hex"),
    }
}

struct Setup {
    e: Env,
    auditor: ConfidentialAuditorContractClient<'static>,
    timelock: TimelockControllerClient<'static>,
    manager: Address,
    executor: Address,
    guardian: Address,
}

fn setup() -> Setup {
    let e = Env::default();
    e.ledger().set_sequence_number(1_000);
    let manager = Address::generate(&e);
    let executor = Address::generate(&e);
    let guardian = Address::generate(&e);
    let timelock = e.register(
        TimelockController,
        (
            MIN_DELAY,
            vec![&e, manager.clone()],
            vec![&e, executor.clone()],
            vec![&e, guardian.clone()],
            None::<Address>,
        ),
    );
    let auditor = e.register(
        ConfidentialAuditorContract,
        (
            timelock.clone(),
            AUDITOR_ID,
            BytesN::<64>::from_array(&e, &G1),
        ),
    );
    Setup {
        auditor: ConfidentialAuditorContractClient::new(&e, &auditor),
        timelock: TimelockControllerClient::new(&e, &timelock),
        e,
        manager,
        executor,
        guardian,
    }
}

fn point(s: &Setup, bytes: &[u8; 64]) -> BytesN<64> {
    BytesN::from_array(&s.e, bytes)
}

fn rotate_args(s: &Setup, new_point: &BytesN<64>) -> Vec<Val> {
    vec![
        &s.e,
        AUDITOR_ID.into_val(&s.e),
        new_point.into_val(&s.e),
        s.timelock.address.into_val(&s.e),
    ]
}

fn zero(s: &Setup) -> BytesN<32> {
    BytesN::from_array(&s.e, &[0u8; 32])
}

fn schedule_as(s: &Setup, proposer: &Address, args: &Vec<Val>, salt: &BytesN<32>) -> bool {
    let function = Symbol::new(&s.e, "rotate_key");
    let predecessor = zero(s);
    s.timelock
        .mock_auths(&[MockAuth {
            address: proposer,
            invoke: &MockAuthInvoke {
                contract: &s.timelock.address,
                fn_name: "schedule",
                args: (
                    &s.auditor.address,
                    &function,
                    args,
                    &predecessor,
                    salt,
                    &MIN_DELAY,
                    proposer,
                )
                    .into_val(&s.e),
                sub_invokes: &[],
            },
        }])
        .try_schedule(
            &s.auditor.address,
            &function,
            args,
            &predecessor,
            salt,
            &MIN_DELAY,
            proposer,
        )
        .is_ok()
}

fn execute(s: &Setup, args: &Vec<Val>, salt: &BytesN<32>) -> bool {
    let function = Symbol::new(&s.e, "rotate_key");
    let predecessor = zero(s);
    let executor = Some(s.executor.clone());
    s.timelock
        .mock_auths(&[MockAuth {
            address: &s.executor,
            invoke: &MockAuthInvoke {
                contract: &s.timelock.address,
                fn_name: "execute",
                args: (
                    &s.auditor.address,
                    &function,
                    args,
                    &predecessor,
                    salt,
                    &executor,
                )
                    .into_val(&s.e),
                sub_invokes: &[],
            },
        }])
        .try_execute(
            &s.auditor.address,
            &function,
            args,
            &predecessor,
            salt,
            &executor,
        )
        .is_ok()
}

#[test]
fn constructor_registers_the_first_key_and_its_history() {
    let s = setup();
    assert_eq!(s.auditor.governor(), s.timelock.address);
    assert_eq!(s.auditor.get_key(&AUDITOR_ID), point(&s, &G1));
    assert_eq!(
        s.auditor.key_history(&AUDITOR_ID),
        vec![
            &s.e,
            KeyRecord {
                point: point(&s, &G1),
                from_ledger: 1_000
            }
        ]
    );
}

#[test]
fn direct_rotation_by_the_manager_fails() {
    let s = setup();
    s.e.mock_all_auths();
    let result = s
        .auditor
        .try_rotate_key(&AUDITOR_ID, &point(&s, &G2), &s.manager);
    assert_eq!(
        result.err().unwrap().unwrap(),
        AuditorContractError::NotGovernor.into()
    );
    assert_eq!(s.auditor.get_key(&AUDITOR_ID), point(&s, &G1));
}

#[test]
fn direct_rotation_naming_the_timelock_fails_without_the_timelock() {
    let s = setup();
    let result = s
        .auditor
        .try_rotate_key(&AUDITOR_ID, &point(&s, &G2), &s.timelock.address);
    assert!(result.is_err());
    assert_eq!(s.auditor.get_key(&AUDITOR_ID), point(&s, &G1));
}

#[test]
fn direct_registration_of_a_new_auditor_fails() {
    let s = setup();
    s.e.mock_all_auths();
    let result = s.auditor.try_register_key(&2, &point(&s, &G2), &s.manager);
    assert_eq!(
        result.err().unwrap().unwrap(),
        AuditorContractError::NotGovernor.into()
    );
}

#[test]
fn only_the_manager_can_queue_a_rotation() {
    let s = setup();
    let outsider = Address::generate(&s.e);
    let args = rotate_args(&s, &point(&s, &G2));
    let salt = BytesN::from_array(&s.e, &[1u8; 32]);
    assert!(!schedule_as(&s, &outsider, &args, &salt));
    assert!(schedule_as(&s, &s.manager, &args, &salt));
}

#[test]
fn queued_rotation_fails_before_the_delay_and_succeeds_after() {
    let s = setup();
    let new_point = point(&s, &G2);
    let args = rotate_args(&s, &new_point);
    let salt = BytesN::from_array(&s.e, &[2u8; 32]);
    assert!(schedule_as(&s, &s.manager, &args, &salt));

    assert!(!execute(&s, &args, &salt));
    s.e.ledger()
        .with_mut(|l| l.sequence_number += MIN_DELAY - 1);
    assert!(!execute(&s, &args, &salt));
    assert_eq!(s.auditor.get_key(&AUDITOR_ID), point(&s, &G1));

    s.e.ledger().with_mut(|l| l.sequence_number += 1);
    assert!(execute(&s, &args, &salt));
    assert_eq!(s.auditor.get_key(&AUDITOR_ID), new_point);
}

#[test]
fn queueing_a_rotation_emits_an_event_the_monitor_can_alert_on() {
    let s = setup();
    let new_point = point(&s, &G2);
    let args = rotate_args(&s, &new_point);
    let salt = BytesN::from_array(&s.e, &[3u8; 32]);
    assert!(schedule_as(&s, &s.manager, &args, &salt));
    let events = s.e.events().all();
    let id = s.timelock.hash_operation(
        &s.auditor.address,
        &Symbol::new(&s.e, "rotate_key"),
        &args,
        &zero(&s),
        &salt,
    );
    let expected = OperationScheduled {
        id,
        target: s.auditor.address.clone(),
        function: Symbol::new(&s.e, "rotate_key"),
        args: args.clone(),
        predecessor: zero(&s),
        salt: salt.clone(),
        delay: MIN_DELAY,
    }
    .to_xdr(&s.e, &s.timelock.address);
    assert_eq!(events.filter_by_contract(&s.timelock.address), [expected]);
}

#[test]
fn executed_rotation_emits_events_the_monitor_can_alert_on() {
    let s = setup();
    let new_point = point(&s, &G2);
    let args = rotate_args(&s, &new_point);
    let salt = BytesN::from_array(&s.e, &[4u8; 32]);
    assert!(schedule_as(&s, &s.manager, &args, &salt));
    s.e.ledger().with_mut(|l| l.sequence_number += MIN_DELAY);
    let executed_at = s.e.ledger().sequence();
    assert!(execute(&s, &args, &salt));

    let events = s.e.events().all();
    let rotated = AuditorRotated {
        auditor_id: AUDITOR_ID,
        old_point: point(&s, &G1),
        new_point: new_point.clone(),
    }
    .to_xdr(&s.e, &s.auditor.address);
    let changed = AuditorKeyChanged {
        auditor_id: AUDITOR_ID,
        version: 1,
        point: new_point.clone(),
        from_ledger: executed_at,
    }
    .to_xdr(&s.e, &s.auditor.address);
    assert_eq!(
        events.filter_by_contract(&s.auditor.address),
        [rotated, changed]
    );
    let id = s.timelock.hash_operation(
        &s.auditor.address,
        &Symbol::new(&s.e, "rotate_key"),
        &args,
        &zero(&s),
        &salt,
    );
    let executed = OperationExecuted {
        id,
        target: s.auditor.address.clone(),
        function: Symbol::new(&s.e, "rotate_key"),
        args,
        predecessor: zero(&s),
        salt,
    }
    .to_xdr(&s.e, &s.timelock.address);
    assert_eq!(events.filter_by_contract(&s.timelock.address), [executed]);
}

#[test]
fn guardian_can_stop_a_queued_rotation() {
    let s = setup();
    let args = rotate_args(&s, &point(&s, &G2));
    let salt = BytesN::from_array(&s.e, &[5u8; 32]);
    assert!(schedule_as(&s, &s.manager, &args, &salt));
    let id = s.timelock.hash_operation(
        &s.auditor.address,
        &Symbol::new(&s.e, "rotate_key"),
        &args,
        &zero(&s),
        &salt,
    );
    s.timelock
        .mock_auths(&[MockAuth {
            address: &s.guardian,
            invoke: &MockAuthInvoke {
                contract: &s.timelock.address,
                fn_name: "cancel",
                args: (&id, &s.guardian).into_val(&s.e),
                sub_invokes: &[],
            },
        }])
        .cancel(&id, &s.guardian);
    s.e.ledger().with_mut(|l| l.sequence_number += MIN_DELAY);
    assert!(!execute(&s, &args, &salt));
    assert_eq!(s.auditor.get_key(&AUDITOR_ID), point(&s, &G1));
}

#[test]
fn historical_keys_stay_retrievable_after_rotations() {
    let s = setup();
    let mut expected = vec![
        &s.e,
        KeyRecord {
            point: point(&s, &G1),
            from_ledger: 1_000,
        },
    ];
    for (i, next) in [G2, G3].iter().enumerate() {
        let next = point(&s, next);
        let args = rotate_args(&s, &next);
        let salt = BytesN::from_array(&s.e, &[10 + i as u8; 32]);
        assert!(schedule_as(&s, &s.manager, &args, &salt));
        s.e.ledger().with_mut(|l| l.sequence_number += MIN_DELAY);
        let at = s.e.ledger().sequence();
        assert!(execute(&s, &args, &salt));
        expected.push_back(KeyRecord {
            point: next,
            from_ledger: at,
        });
    }
    assert_eq!(s.auditor.key_history(&AUDITOR_ID), expected);
    assert_eq!(s.auditor.get_key(&AUDITOR_ID), point(&s, &G3));
    s.e.ledger().with_mut(|l| l.sequence_number += 20 * 17_280);
    assert_eq!(s.auditor.key_history(&AUDITOR_ID), expected);
}

#[test]
fn key_history_of_an_unknown_auditor_fails() {
    let s = setup();
    assert_eq!(
        s.auditor.try_key_history(&9).err().unwrap().unwrap(),
        AuditorContractError::NoKeyHistory.into()
    );
}

#[test]
fn manager_cannot_cancel_its_own_queued_rotation() {
    let s = setup();
    let args = rotate_args(&s, &point(&s, &G2));
    let salt = BytesN::from_array(&s.e, &[6u8; 32]);
    assert!(schedule_as(&s, &s.manager, &args, &salt));
    let id = s.timelock.hash_operation(
        &s.auditor.address,
        &Symbol::new(&s.e, "rotate_key"),
        &args,
        &zero(&s),
        &salt,
    );
    let result = s
        .timelock
        .mock_auths(&[MockAuth {
            address: &s.manager,
            invoke: &MockAuthInvoke {
                contract: &s.timelock.address,
                fn_name: "cancel",
                args: (&id, &s.manager).into_val(&s.e),
                sub_invokes: &[],
            },
        }])
        .try_cancel(&id, &s.manager);
    assert!(result.is_err());
}

#[test]
fn per_account_keys_are_added_only_by_the_registrar_once_per_id_and_once_per_point() {
    let s = setup();
    s.e.mock_all_auths();
    let registrar = Address::generate(&s.e);
    let first = Address::generate(&s.e);
    let second = Address::generate(&s.e);
    assert_eq!(
        s.auditor.try_add_account_key(&2, &point(&s, &G2), &first, &registrar).err().unwrap().unwrap(),
        AuditorContractError::NotRegistrar.into()
    );
    assert_eq!(
        s.auditor.try_set_registrar(&registrar, &s.manager).err().unwrap().unwrap(),
        AuditorContractError::NotGovernor.into()
    );
    s.auditor.set_registrar(&registrar, &s.timelock.address);
    assert_eq!(s.auditor.registrar(), Some(registrar.clone()));
    assert_eq!(
        s.auditor.try_add_account_key(&2, &point(&s, &G2), &first, &s.manager).err().unwrap().unwrap(),
        AuditorContractError::NotRegistrar.into()
    );
    s.auditor.add_account_key(&2, &point(&s, &G2), &first, &registrar);
    assert_eq!(s.auditor.account_of(&2), Some(first.clone()));
    assert_eq!(s.auditor.get_key(&2), point(&s, &G2));
    assert!(s.auditor.try_add_account_key(&2, &point(&s, &G3), &second, &registrar).is_err());
    assert_eq!(
        s.auditor.try_add_account_key(&3, &point(&s, &G2), &second, &registrar).err().unwrap().unwrap(),
        AuditorContractError::PointInUse.into()
    );
    assert_eq!(
        s.auditor.try_add_account_key(&3, &point(&s, &G1), &second, &registrar).err().unwrap().unwrap(),
        AuditorContractError::PointInUse.into()
    );
    assert_eq!(s.auditor.account_of(&3), None);
    assert_eq!(s.auditor.account_of(&AUDITOR_ID), None);
    s.auditor.add_account_key(&3, &point(&s, &G3), &second, &registrar);
    assert_eq!(s.auditor.account_of(&2), Some(first));
    assert_eq!(s.auditor.account_of(&3), Some(second));
}

#[test]
fn the_registrar_cannot_rotate_and_rotation_cannot_reuse_any_registered_point() {
    let s = setup();
    s.e.mock_all_auths();
    let registrar = Address::generate(&s.e);
    let owner = Address::generate(&s.e);
    s.auditor.set_registrar(&registrar, &s.timelock.address);
    s.auditor.add_account_key(&2, &point(&s, &G2), &owner, &registrar);
    assert_eq!(
        s.auditor.try_rotate_key(&2, &point(&s, &G3), &registrar).err().unwrap().unwrap(),
        AuditorContractError::NotGovernor.into()
    );
    assert_eq!(
        s.auditor.try_rotate_key(&AUDITOR_ID, &point(&s, &G2), &s.timelock.address).err().unwrap().unwrap(),
        AuditorContractError::PointInUse.into()
    );
    s.auditor.rotate_key(&2, &point(&s, &G3), &s.timelock.address);
    assert_eq!(
        s.auditor.try_rotate_key(&AUDITOR_ID, &point(&s, &G2), &s.timelock.address).err().unwrap().unwrap(),
        AuditorContractError::PointInUse.into()
    );
    assert_eq!(s.auditor.account_of(&2), Some(owner));
}

#[test]
fn account_keys_are_claimed_only_by_the_ledger_and_share_one_namespace_with_auditor_keys() {
    let s = setup();
    s.e.mock_all_auths();
    let ledger = Address::generate(&s.e);
    let registrar = Address::generate(&s.e);
    let owner = Address::generate(&s.e);
    assert_eq!(
        s.auditor.try_claim_account_keys(&point(&s, &G2), &point(&s, &G3)).err().unwrap().unwrap(),
        AuditorContractError::NotLedger.into()
    );
    s.auditor.set_ledger(&ledger, &s.timelock.address);
    s.auditor.set_registrar(&registrar, &s.timelock.address);
    assert_eq!(
        s.auditor.try_claim_account_keys(&point(&s, &G1), &point(&s, &G2)).err().unwrap().unwrap(),
        AuditorContractError::PointInUse.into()
    );
    assert!(!s.auditor.point_in_use(&point(&s, &G2)));
    s.auditor.claim_account_keys(&point(&s, &G2), &point(&s, &G3));
    assert!(s.auditor.point_in_use(&point(&s, &G2)) && s.auditor.point_in_use(&point(&s, &G3)));
    assert_eq!(
        s.auditor.try_add_account_key(&2, &point(&s, &G3), &owner, &registrar).err().unwrap().unwrap(),
        AuditorContractError::PointInUse.into()
    );
    assert_eq!(s.auditor.account_of(&2), None);
}

#[test]
fn compliance_keys_are_unique_against_every_claimed_point_on_add_and_rotate() {
    let s = setup();
    s.e.mock_all_auths();
    let registrar = Address::generate(&s.e);
    let compliance = Address::generate(&s.e);
    let ledger = Address::generate(&s.e);
    let (a, b) = (Address::generate(&s.e), Address::generate(&s.e));
    s.auditor.set_registrar(&registrar, &s.timelock.address);
    assert_eq!(
        s.auditor.try_set_compliance_registrar(&registrar, &s.timelock.address).err().unwrap().unwrap(),
        AuditorContractError::RoleConflict.into()
    );
    assert_eq!(
        s.auditor.try_set_compliance_registrar(&compliance, &s.manager).err().unwrap().unwrap(),
        AuditorContractError::NotGovernor.into()
    );
    s.auditor.set_compliance_registrar(&compliance, &s.timelock.address);
    assert_eq!(
        s.auditor.try_set_registrar(&compliance, &s.timelock.address).err().unwrap().unwrap(),
        AuditorContractError::RoleConflict.into()
    );
    s.auditor.set_ledger(&ledger, &s.timelock.address);
    s.auditor.add_account_key(&2, &point(&s, &G2), &a, &registrar);

    assert_eq!(
        s.auditor.try_add_compliance_key(&2, &point(&s, &G3), &a, &registrar).err().unwrap().unwrap(),
        AuditorContractError::NotComplianceRegistrar.into()
    );
    assert_eq!(
        s.auditor.try_add_compliance_key(&2, &point(&s, &G3), &b, &compliance).err().unwrap().unwrap(),
        AuditorContractError::AccountMismatch.into()
    );
    for (label, taken) in [("system auditor key", G1), ("account auditor key", G2)] {
        assert_eq!(
            s.auditor.try_add_compliance_key(&2, &point(&s, &taken), &a, &compliance).err().unwrap().unwrap(),
            AuditorContractError::PointInUse.into(),
            "{label}"
        );
    }
    assert_eq!(s.auditor.compliance_record(&2), None);
    s.auditor.add_compliance_key(&2, &point(&s, &G3), &a, &compliance);
    assert_eq!(s.auditor.compliance_key(&2), Some(point(&s, &G3)));
    assert_eq!(
        s.auditor.try_add_compliance_key(&2, &point(&s, &G3), &a, &compliance).err().unwrap().unwrap(),
        AuditorContractError::ComplianceKeyExists.into()
    );
    assert_eq!(
        s.auditor.try_rotate_key(&2, &point(&s, &G3), &s.timelock.address).err().unwrap().unwrap(),
        AuditorContractError::PointInUse.into()
    );
    assert_eq!(
        s.auditor.try_claim_account_keys(&point(&s, &G3), &point(&s, &G2)).err().unwrap().unwrap(),
        AuditorContractError::PointInUse.into()
    );
    assert_eq!(
        s.auditor.try_rotate_compliance_key(&2, &point(&s, &G1), &s.timelock.address).err().unwrap().unwrap(),
        AuditorContractError::PointInUse.into()
    );
    assert_eq!(s.auditor.compliance_key(&2), Some(point(&s, &G3)));
}

#[test]
fn a_revoked_compliance_key_can_be_replaced_only_by_the_governor_and_is_never_reusable() {
    let s = setup();
    s.e.mock_all_auths();
    let registrar = Address::generate(&s.e);
    let compliance = Address::generate(&s.e);
    let a = Address::generate(&s.e);
    let outsider = Address::generate(&s.e);
    s.auditor.set_registrar(&registrar, &s.timelock.address);
    s.auditor.set_compliance_registrar(&compliance, &s.timelock.address);
    s.auditor.add_account_key(&2, &point(&s, &G2), &a, &registrar);
    s.auditor.add_compliance_key(&2, &point(&s, &G3), &a, &compliance);
    assert_eq!(
        s.auditor.try_revoke_compliance_key(&2, &outsider).err().unwrap().unwrap(),
        AuditorContractError::NotComplianceRegistrar.into()
    );
    s.auditor.revoke_compliance_key(&2, &compliance);
    assert_eq!(s.auditor.compliance_key(&2), None);
    assert_eq!(s.auditor.compliance_record(&2).unwrap().version, 1);
    assert_eq!(
        s.auditor.try_revoke_compliance_key(&2, &compliance).err().unwrap().unwrap(),
        AuditorContractError::NoComplianceKey.into()
    );
    assert_eq!(
        s.auditor.try_add_compliance_key(&2, &point(&s, &G1), &a, &compliance).err().unwrap().unwrap(),
        AuditorContractError::ComplianceKeyExists.into()
    );
    assert_eq!(
        s.auditor.try_rotate_compliance_key(&2, &point(&s, &G3), &s.timelock.address).err().unwrap().unwrap(),
        AuditorContractError::PointInUse.into()
    );
    assert_eq!(
        s.auditor.try_rotate_compliance_key(&2, &point(&s, &G3), &compliance).err().unwrap().unwrap(),
        AuditorContractError::NotGovernor.into()
    );
    assert_eq!(s.auditor.account_of(&2), Some(a));
}
