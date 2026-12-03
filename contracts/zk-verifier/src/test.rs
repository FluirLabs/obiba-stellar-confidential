extern crate std;

use soroban_sdk::{testutils::Address as _, Address, Bytes, Env};
use stellar_confidential::verifier::CircuitType;

use crate::{ObibaVerifierError, ObibaZkVerifier, ObibaZkVerifierClient};

const MAX_TX_CPU_INSTRUCTIONS: u64 = 400_000_000;

const REGISTER_VK: &[u8] = include_bytes!("../../../testdata/vks/register.vk.bin");
const WITHDRAW_VK: &[u8] = include_bytes!("../../../testdata/vks/withdraw.vk.bin");
const TRANSFER_VK: &[u8] = include_bytes!("../../../testdata/vks/transfer.vk.bin");
const SPENDER_TRANSFER_VK: &[u8] = include_bytes!("../../../testdata/vks/spender_transfer.vk.bin");
const SET_SPENDER_VK: &[u8] = include_bytes!("../../../testdata/vks/set_spender.vk.bin");
const CLAWBACK_VK: &[u8] = include_bytes!("../../../testdata/vks/clawback.vk.bin");

macro_rules! fixture {
    ($kind:literal, $circuit:literal) => {
        (
            include_bytes!(concat!(
                "../../../testdata/",
                $kind,
                "/",
                $circuit,
                "/proof"
            ))
            .as_slice(),
            include_bytes!(concat!(
                "../../../testdata/",
                $kind,
                "/",
                $circuit,
                "/public_inputs"
            ))
            .as_slice(),
        )
    };
}

struct Fixture {
    circuit_type: CircuitType,
    proof: &'static [u8],
    public_inputs: &'static [u8],
}

fn zk_fixtures() -> [Fixture; 6] {
    let entries = [
        (CircuitType::Register, fixture!("zk", "register")),
        (CircuitType::Withdraw, fixture!("zk", "withdraw")),
        (CircuitType::Transfer, fixture!("zk", "transfer")),
        (
            CircuitType::SpenderTransfer,
            fixture!("zk", "spender_transfer"),
        ),
        (CircuitType::SetSpender, fixture!("zk", "set_spender")),
        (CircuitType::Clawback, fixture!("zk", "clawback")),
    ];
    entries.map(|(circuit_type, (proof, public_inputs))| Fixture {
        circuit_type,
        proof,
        public_inputs,
    })
}

fn setup() -> (Env, ObibaZkVerifierClient<'static>) {
    let e = Env::default();
    e.cost_estimate().budget().reset_unlimited();
    let address = e.register(
        ObibaZkVerifier,
        (
            Bytes::from_slice(&e, REGISTER_VK),
            Bytes::from_slice(&e, WITHDRAW_VK),
            Bytes::from_slice(&e, TRANSFER_VK),
            Bytes::from_slice(&e, SPENDER_TRANSFER_VK),
            Bytes::from_slice(&e, SET_SPENDER_VK),
            Bytes::from_slice(&e, CLAWBACK_VK),
        ),
    );
    let client = ObibaZkVerifierClient::new(&e, &address);
    (e, client)
}

fn verify(
    e: &Env,
    client: &ObibaZkVerifierClient,
    circuit_type: CircuitType,
    proof: &[u8],
    public_inputs: &[u8],
) -> bool {
    client.verify_proof(
        &circuit_type,
        &Bytes::from_slice(e, public_inputs),
        &Bytes::from_slice(e, proof),
    )
}

#[test]
fn every_circuit_accepts_its_zk_proof_within_the_cpu_limit() {
    let (e, client) = setup();
    for fixture in zk_fixtures() {
        e.cost_estimate().budget().reset_unlimited();
        assert!(verify(
            &e,
            &client,
            fixture.circuit_type,
            fixture.proof,
            fixture.public_inputs
        ));
        let cpu = e.cost_estimate().budget().cpu_instruction_cost();
        std::println!("{:?}: {} cpu instructions", fixture.circuit_type, cpu);
        assert!(cpu < MAX_TX_CPU_INSTRUCTIONS);
    }
}

#[test]
fn a_proof_is_rejected_under_another_circuit() {
    let (e, client) = setup();
    let fixtures = zk_fixtures();
    let transfer = &fixtures[2];
    assert!(!verify(
        &e,
        &client,
        CircuitType::SpenderTransfer,
        transfer.proof,
        transfer.public_inputs
    ));
}

#[test]
fn a_tampered_public_input_is_rejected() {
    let (e, client) = setup();
    for fixture in zk_fixtures() {
        let mut public_inputs = std::vec::Vec::from(fixture.public_inputs);
        public_inputs[31] ^= 1;
        assert!(!verify(
            &e,
            &client,
            fixture.circuit_type,
            fixture.proof,
            &public_inputs
        ));
    }
}

#[test]
fn a_tampered_proof_is_rejected_at_every_section() {
    let (e, client) = setup();
    let fixtures = zk_fixtures();
    let transfer = &fixtures[2];
    for offset in (31..transfer.proof.len()).step_by(512) {
        let mut proof = std::vec::Vec::from(transfer.proof);
        proof[offset] ^= 1;
        assert!(
            !verify(
                &e,
                &client,
                CircuitType::Transfer,
                &proof,
                transfer.public_inputs
            ),
            "accepted a proof mutated at byte {offset}"
        );
    }
}

#[test]
fn non_zk_proofs_are_rejected() {
    let (e, client) = setup();
    for (circuit_type, (proof, public_inputs)) in [
        (CircuitType::Register, fixture!("non_zk", "register")),
        (CircuitType::Transfer, fixture!("non_zk", "transfer")),
    ] {
        assert!(!verify(&e, &client, circuit_type, proof, public_inputs));
    }
}

#[test]
fn stock_barretenberg_zk_proofs_are_rejected() {
    let (e, client) = setup();
    for (circuit_type, (proof, public_inputs)) in [
        (CircuitType::Register, fixture!("stock_zk", "register")),
        (CircuitType::Transfer, fixture!("stock_zk", "transfer")),
    ] {
        assert!(!verify(&e, &client, circuit_type, proof, public_inputs));
    }
}

#[test]
fn empty_and_truncated_proofs_are_rejected() {
    let (e, client) = setup();
    let fixtures = zk_fixtures();
    let register = &fixtures[0];
    assert!(!verify(
        &e,
        &client,
        CircuitType::Register,
        &[],
        register.public_inputs
    ));
    assert!(!verify(
        &e,
        &client,
        CircuitType::Register,
        &register.proof[..register.proof.len() - 32],
        register.public_inputs
    ));
}

#[test]
fn registered_keys_are_the_pinned_keys() {
    let (e, client) = setup();
    for (circuit_type, expected) in [
        (CircuitType::Register, REGISTER_VK),
        (CircuitType::Withdraw, WITHDRAW_VK),
        (CircuitType::Transfer, TRANSFER_VK),
        (CircuitType::SpenderTransfer, SPENDER_TRANSFER_VK),
        (CircuitType::SetSpender, SET_SPENDER_VK),
        (CircuitType::Clawback, CLAWBACK_VK),
    ] {
        assert_eq!(
            client.get_verification_key(&circuit_type),
            Bytes::from_slice(&e, expected)
        );
    }
}

#[test]
fn keys_cannot_be_registered_after_deployment() {
    let (e, client) = setup();
    let operator = Address::generate(&e);
    let result = client.try_register_verification_key(
        &CircuitType::Register,
        &Bytes::from_slice(&e, REGISTER_VK),
        &operator,
    );
    assert_eq!(
        result.err().unwrap().unwrap(),
        ObibaVerifierError::KeysAreImmutable.into()
    );
}

#[test]
fn keys_cannot_be_updated_after_deployment() {
    let (e, client) = setup();
    let operator = Address::generate(&e);
    let result = client.try_update_verification_key(
        &CircuitType::Transfer,
        &Bytes::from_slice(&e, REGISTER_VK),
        &operator,
    );
    assert_eq!(
        result.err().unwrap().unwrap(),
        ObibaVerifierError::KeysAreImmutable.into()
    );
}

#[test]
#[should_panic]
fn deployment_rejects_a_malformed_key() {
    let e = Env::default();
    e.cost_estimate().budget().reset_unlimited();
    let mut broken = std::vec::Vec::from(TRANSFER_VK);
    broken[100] ^= 1;
    e.register(
        ObibaZkVerifier,
        (
            Bytes::from_slice(&e, REGISTER_VK),
            Bytes::from_slice(&e, WITHDRAW_VK),
            Bytes::from_slice(&e, &broken),
            Bytes::from_slice(&e, SPENDER_TRANSFER_VK),
            Bytes::from_slice(&e, SET_SPENDER_VK),
            Bytes::from_slice(&e, CLAWBACK_VK),
        ),
    );
}

#[test]
fn the_default_openzeppelin_path_would_accept_the_non_zk_proof() {
    let (e, client) = setup();
    let (proof, public_inputs) = fixture!("non_zk", "transfer");
    let accepted_by_default = e.as_contract(&client.address, || {
        stellar_confidential::verifier::storage::verify_proof(
            &e,
            CircuitType::Transfer,
            &Bytes::from_slice(&e, public_inputs),
            &Bytes::from_slice(&e, proof),
        )
    });
    assert!(accepted_by_default);
    assert!(!verify(
        &e,
        &client,
        CircuitType::Transfer,
        proof,
        public_inputs
    ));
}
