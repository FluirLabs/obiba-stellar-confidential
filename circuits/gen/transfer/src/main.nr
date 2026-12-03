use stellar_confidential_lib::{
    commit, derive_spend_r, derive_transfer_blind, domain, ecdh, encrypt_amount, encrypt_balance,
    H, scalar_mul, sponge_squeeze_2, sponge_squeeze_3, vk_from_sk,
};

global N: u32 = 50;

unconstrained fn main(inputs: [[Field; 10]; N]) -> pub [[Field; 30]; N] {
    let mut out = [[0; 30]; N];
    for i in 0..N {
        let row = inputs[i];
        let sk = row[0];
        let v = row[1];
        let r = row[2];
        let v_transfer = row[3];
        let r_e = row[4];
        let vk_b = row[5];
        let k_aud_r_scalar = row[6];
        let k_aud_s_scalar = row[7];
        let addr_f = row[8];
        let sigma = row[9];
        let c_spend = commit(v, r);
        let y = scalar_mul(sk, H);
        let pvk_b = scalar_mul(vk_b, H);
        let k_aud_r = scalar_mul(k_aud_r_scalar, H);
        let k_aud_s = scalar_mul(k_aud_s_scalar, H);
        let r_e_pt = scalar_mul(r_e, H);
        let vk = vk_from_sk(sk, addr_f);
        let v_new = v - v_transfer;
        let s = ecdh(r_e, pvk_b);
        let r_transfer = derive_transfer_blind(s, sigma);
        let c_transfer = commit(v_transfer, r_transfer);
        let v_tilde = encrypt_amount(v_transfer, s, sigma);
        let r_new = derive_spend_r(vk, sigma);
        let c_spend_new = commit(v_new, r_new);
        let b_tilde = encrypt_balance(v_new, vk, sigma);
        let m_r = sponge_squeeze_2(domain::AUDITOR_RECIPIENT, ecdh(r_e, k_aud_r), sigma);
        let m_s = sponge_squeeze_3(domain::AUDITOR_SENDER, ecdh(r_e, k_aud_s), sigma);
        out[i] = [
            sk, v, r, v_transfer, r_e, c_spend.x, c_spend.y, y.x, y.y, pvk_b.x, pvk_b.y, addr_f,
            k_aud_r.x, k_aud_r.y, k_aud_s.x, k_aud_s.y, c_spend_new.x, c_spend_new.y,
            c_transfer.x, c_transfer.y, r_e_pt.x, r_e_pt.y, v_tilde, b_tilde, sigma,
            v_transfer + m_r[0], r_transfer + m_r[1], v_transfer + m_s[0], v_new + m_s[1],
            r_new + m_s[2],
        ];
    }
    out
}
