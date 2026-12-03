use soroban_sdk::{contract, contracterror, contractimpl, panic_with_error, Address, Bytes, Env};
use stellar_confidential::verifier::{
    storage as verifier, CircuitType, ConfidentialVerifier, VerifierError,
};
use ultrahonk_soroban_verifier::{ProofFlavor, UltraHonkVerifier};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum ObibaVerifierError {
    KeysAreImmutable = 3410,
}

#[contract]
pub struct ObibaZkVerifier;

fn checked_verifier(e: &Env, verification_key: &Bytes) -> UltraHonkVerifier {
    UltraHonkVerifier::new(e, verification_key)
        .unwrap_or_else(|_| panic_with_error!(e, VerifierError::InvalidVerificationKey))
}

#[contractimpl]
impl ObibaZkVerifier {
    pub fn __constructor(
        e: &Env,
        register: Bytes,
        withdraw: Bytes,
        transfer: Bytes,
        spender_transfer: Bytes,
        set_spender: Bytes,
        clawback: Bytes,
    ) {
        for (circuit_type, verification_key) in [
            (CircuitType::Register, register),
            (CircuitType::Withdraw, withdraw),
            (CircuitType::Transfer, transfer),
            (CircuitType::SpenderTransfer, spender_transfer),
            (CircuitType::SetSpender, set_spender),
            (CircuitType::Clawback, clawback),
        ] {
            checked_verifier(e, &verification_key);
            verifier::register_verification_key(e, circuit_type, &verification_key);
        }
    }
}

#[contractimpl(contracttrait)]
impl ConfidentialVerifier for ObibaZkVerifier {
    fn register_verification_key(
        e: &Env,
        _circuit_type: CircuitType,
        _verification_key: Bytes,
        _operator: Address,
    ) {
        panic_with_error!(e, ObibaVerifierError::KeysAreImmutable)
    }

    fn update_verification_key(
        e: &Env,
        _circuit_type: CircuitType,
        _new_verification_key: Bytes,
        _operator: Address,
    ) {
        panic_with_error!(e, ObibaVerifierError::KeysAreImmutable)
    }

    fn verify_proof(
        e: &Env,
        circuit_type: CircuitType,
        public_inputs: Bytes,
        proof: Bytes,
    ) -> bool {
        let verification_key = verifier::get_verification_key(e, circuit_type);
        checked_verifier(e, &verification_key)
            .verify_with_flavor(&proof, &public_inputs, ProofFlavor::UltraKeccakZk)
            .is_ok()
    }
}
