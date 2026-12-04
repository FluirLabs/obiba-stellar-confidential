#![no_std]

use soroban_sdk::{contract, contractimpl, contracttype, panic_with_error, Bytes, Env};
use stellar_confidential::verifier::VerifierError;
use ultrahonk_soroban_verifier::{ProofFlavor, UltraHonkVerifier};

#[contracttype]
enum Key {
    VerificationKey,
}

#[contract]
pub struct ObibaBatchVerifier;

fn checked(e: &Env, verification_key: &Bytes) -> UltraHonkVerifier {
    UltraHonkVerifier::new(e, verification_key)
        .unwrap_or_else(|_| panic_with_error!(e, VerifierError::InvalidVerificationKey))
}

#[contractimpl]
impl ObibaBatchVerifier {
    pub fn __constructor(e: &Env, verification_key: Bytes) {
        checked(e, &verification_key);
        e.storage().instance().set(&Key::VerificationKey, &verification_key);
    }

    pub fn verification_key(e: &Env) -> Bytes {
        e.storage()
            .instance()
            .get(&Key::VerificationKey)
            .unwrap_or_else(|| panic_with_error!(e, VerifierError::InvalidVerificationKey))
    }

    pub fn verify_proof(e: &Env, public_inputs: Bytes, proof: Bytes) -> bool {
        checked(e, &Self::verification_key(e))
            .verify_with_flavor(&proof, &public_inputs, ProofFlavor::UltraKeccakZk)
            .is_ok()
    }
}
