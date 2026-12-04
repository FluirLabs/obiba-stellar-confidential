extern crate std;

use super::{fixture_guardians, vk, wasm, GRUMPKIN_G, MIN_DELAY};
use crate::ObibaConfidentialTokenClient;
use obiba_timelock::TimelockController;
use obiba_zk_verifier::ObibaZkVerifier;
use soroban_sdk::{
    contract, contractimpl,
    testutils::{Address as _, Ledger},
    token::{StellarAssetClient, TokenClient},
    vec,
    xdr::ToXdr,
    Address, Bytes, BytesN, Env, Vec,
};
use stellar_confidential::{
    verifier::CircuitType, ConfidentialAccount, ConfidentialTokenStorageKey, SetSpenderData,
    SetSpenderPayload, SpenderTransferData, SpenderTransferPayload, TransferData, TransferPayload,
    WithdrawData, WithdrawPayload,
};

#[contract]
pub(crate) struct AcceptAllVerifier;

#[contractimpl]
impl AcceptAllVerifier {
    pub fn verify_proof(_e: Env, _circuit: CircuitType, _inputs: Bytes, _proof: Bytes) -> bool {
        true
    }
}

static COMPLIANCE_KEYS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(2_000_000);

pub(crate) struct Sim {
    pub e: Env,
    pub token: ObibaConfidentialTokenClient<'static>,
    pub sac: TokenClient<'static>,
    pub mint: StellarAssetClient<'static>,
    pub timelock: Address,
    pub proposer: Address,
    pub executor: Address,
    pub registrar: Address,
    pub owner: Address,
    pub guardians: Vec<Address>,
    pub compliance_registrar: Address,
}

pub(crate) fn sim(guardian_count: u32, accept_all: bool) -> Sim {
    let e = Env::default();
    e.cost_estimate().budget().reset_unlimited();
    e.ledger().with_mut(|l| {
        l.sequence_number = 1_000_000;
        l.min_persistent_entry_ttl = 5_000_000;
        l.min_temp_entry_ttl = 5_000_000;
        l.max_entry_ttl = 6_312_000;
    });
    let proposer = Address::generate(&e);
    let executor = Address::generate(&e);
    let canceller = Address::generate(&e);
    let timelock = e.register(
        TimelockController,
        (
            MIN_DELAY,
            vec![&e, proposer.clone()],
            vec![&e, executor.clone()],
            vec![&e, canceller],
            None::<Address>,
        ),
    );
    let verifier = if accept_all {
        e.register(AcceptAllVerifier, ())
    } else {
        e.register(
            ObibaZkVerifier,
            (
                vk(&e, "register"),
                vk(&e, "withdraw"),
                vk(&e, "transfer"),
                vk(&e, "spender_transfer"),
                vk(&e, "set_spender"),
                vk(&e, "clawback"),
            ),
        )
    };
    let asset = e.register_stellar_asset_contract_v2(Address::generate(&e));
    asset
        .issuer()
        .set_flag(soroban_sdk::testutils::IssuerFlags::RevocableFlag);
    let underlying = asset.address();
    let auditor = e.register(
        obiba_auditor::contract::ConfidentialAuditorContract,
        (
            timelock.clone(),
            1u32,
            BytesN::<64>::from_array(&e, &GRUMPKIN_G),
        ),
    );
    let registrar = Address::generate(&e);
    let owner = Address::generate(&e);
    let token = e.register(
        wasm("obiba_confidential_token").as_slice(),
        (
            timelock.clone(),
            underlying.clone(),
            verifier,
            auditor.clone(),
            registrar.clone(),
        ),
    );
    let all = fixture_guardians(&e);
    let mut guardians = Vec::new(&e);
    for i in 0..guardian_count {
        guardians.push_back(all.get(i).unwrap());
    }
    e.mock_all_auths();
    let client = ObibaConfidentialTokenClient::new(&e, &token);
    client.set_guardians(&guardians, &timelock);
    let auditors = obiba_auditor::contract::ConfidentialAuditorContractClient::new(&e, &auditor);
    for id in 2..=3u32 {
        auditors.register_key(&id, &super::multiple_of_g(&e, id), &timelock);
    }
    auditors.set_registrar(&registrar, &timelock);
    auditors.set_ledger(&token, &timelock);
    let compliance_registrar = Address::generate(&e);
    auditors.set_compliance_registrar(&compliance_registrar, &timelock);
    for id in 1..=3u32 {
        client.create_group(&id, &owner, &registrar);
    }
    Sim {
        token: client,
        sac: TokenClient::new(&e, &underlying),
        mint: StellarAssetClient::new(&e, &underlying),
        e,
        timelock,
        proposer,
        executor,
        registrar,
        owner,
        guardians,
        compliance_registrar,
    }
}

impl Sim {
    pub fn user(&self, auditor_id: u32) -> Address {
        self.user_in(auditor_id, auditor_id)
    }

    pub fn user_in(&self, auditor_id: u32, group_id: u32) -> Address {
        let address = Address::generate(&self.e);
        self.e.as_contract(&self.token.address, || {
            let point = BytesN::from_array(&self.e, &[0; 64]);
            self.e.storage().persistent().set(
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
        super::enroll(&self.e, &self.token.address, &address, group_id);
        self.token.set_admitted(&address, &true, &self.registrar);
        address
    }

    pub fn allow(&self, account: &Address, group_id: u32, registrar: &Address) -> u32 {
        let auditor_id = super::bind_auditor(&self.e, &self.token, account);
        self.token.allow_registration(
            account,
            &auditor_id,
            &group_id,
            &(self.now() + 1_000),
            &super::next_grant(&self.e),
            registrar,
            &self.owner,
        );
        auditor_id
    }

    pub fn registry(&self) -> obiba_auditor::contract::ConfidentialAuditorContractClient<'static> {
        obiba_auditor::contract::ConfidentialAuditorContractClient::new(&self.e, &self.token.auditor())
    }

    pub fn bound_user_in(&self, group_id: u32) -> Address {
        let address = Address::generate(&self.e);
        let id = super::next_auditor_id();
        self.registry().add_account_key(&id, &super::multiple_of_g(&self.e, id), &address, &self.registrar);
        self.e.as_contract(&self.token.address, || {
            let point = BytesN::from_array(&self.e, &[0; 64]);
            self.e.storage().persistent().set(
                &ConfidentialTokenStorageKey::Account(address.clone()),
                &ConfidentialAccount {
                    spending_public_key: point.clone(),
                    viewing_public_key: point.clone(),
                    spendable_commitment: point.clone(),
                    receiving_commitment: point,
                    auditor_id: id,
                },
            );
        });
        super::enroll(&self.e, &self.token.address, &address, group_id);
        self.token.set_admitted(&address, &true, &self.registrar);
        address
    }

    pub fn comply(&self, account: &Address) -> BytesN<64> {
        let id = self.token.confidential_balance(account).auditor_id;
        let n = COMPLIANCE_KEYS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let point = super::multiple_of_g(&self.e, n);
        self.registry().add_compliance_key(&id, &point, account, &self.compliance_registrar);
        point
    }

    pub fn authorize_claw(&self, account: &Address, amount: i128, destination: &Address) {
        let proof = soroban_sdk::Bytes::new(&self.e);
        self.token.authorize_clawback(
            account,
            &amount,
            destination,
            &self.token.clawback_nonce(account),
            &self.e.crypto().sha256(&proof).to_bytes(),
            &self.timelock,
            &self.timelock,
        );
    }

    pub fn claw_data(&self) -> soroban_sdk::Bytes {
        use soroban_sdk::xdr::ToXdr;
        stellar_confidential::compliance::ClawbackData { proof: soroban_sdk::Bytes::new(&self.e) }.to_xdr(&self.e)
    }

    pub fn claw(&self, account: &Address, amount: i128, destination: &Address) {
        self.authorize_claw(account, amount, destination);
        self.token.clawback(account, &self.claw_data());
    }

    pub fn guardian(&self, i: u32) -> Address {
        self.guardians.get(i).unwrap()
    }

    pub fn now(&self) -> u32 {
        self.e.ledger().sequence()
    }

    pub fn advance(&self, ledgers: u32) {
        self.e
            .ledger()
            .with_mut(|l| l.sequence_number += ledgers);
    }

    pub fn advance_to(&self, ledger: u32) {
        self.e.ledger().with_mut(|l| l.sequence_number = ledger);
    }

    pub fn reserve(&self) -> i128 {
        self.sac.balance(&self.token.address)
    }
}

pub(crate) fn zero_point(e: &Env) -> BytesN<64> {
    BytesN::from_array(e, &[0; 64])
}

pub(crate) fn zero_field(e: &Env) -> BytesN<32> {
    BytesN::from_array(e, &[0; 32])
}

pub(crate) fn withdraw_data(e: &Env) -> Bytes {
    let (z, s) = (zero_point(e), zero_field(e));
    WithdrawData {
        payload: WithdrawPayload {
            c_spend_new: z.clone(),
            b_tilde: s.clone(),
            r_e_point: z,
            sigma: s.clone(),
            b_tilde_aud_s: s.clone(),
            r_tilde_aud_s: s,
        },
        proof: Bytes::new(e),
    }
    .to_xdr(e)
}

pub(crate) fn transfer_data(e: &Env) -> Bytes {
    let (z, s) = (zero_point(e), zero_field(e));
    TransferData {
        payload: TransferPayload {
            c_spend_new: z.clone(),
            c_transfer: z.clone(),
            r_e_point: z,
            v_tilde: s.clone(),
            b_tilde: s.clone(),
            sigma: s.clone(),
            v_tilde_aud_r: s.clone(),
            r_tilde_aud_r: s.clone(),
            v_tilde_aud_s: s.clone(),
            b_tilde_aud_s: s.clone(),
            r_tilde_aud_s: s,
        },
        proof: Bytes::new(e),
    }
    .to_xdr(e)
}

pub(crate) fn spender_transfer_data(e: &Env) -> Bytes {
    let (z, s) = (zero_point(e), zero_field(e));
    SpenderTransferData {
        payload: SpenderTransferPayload {
            c_a_new: z.clone(),
            c_transfer: z.clone(),
            r_e_point: z,
            v_tilde: s.clone(),
            a_tilde_new: s.clone(),
            sigma_a_new: s.clone(),
            v_tilde_aud_r: s.clone(),
            r_tilde_aud_r: s.clone(),
            v_tilde_aud_s: s.clone(),
            a_tilde_aud_s: s.clone(),
            r_tilde_aud_s: s,
        },
        proof: Bytes::new(e),
    }
    .to_xdr(e)
}

pub(crate) fn set_spender_data(e: &Env) -> Bytes {
    let (z, s) = (zero_point(e), zero_field(e));
    SetSpenderData {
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
        proof: Bytes::new(e),
    }
    .to_xdr(e)
}

pub(crate) fn values_without_auth_nonces(e: &Env) -> std::vec::Vec<std::string::String> {
    e.to_ledger_snapshot()
        .ledger_entries
        .iter()
        .map(|(key, (entry, _))| std::format!("{key:?} {entry:?}"))
        .filter(|entry| !entry.contains("LedgerKeyNonce"))
        .collect()
}

pub(crate) struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}
