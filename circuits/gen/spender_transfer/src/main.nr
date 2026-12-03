use stellar_confidential_lib::{
    commit, derive_allow_r, derive_transfer_blind, domain, ecdh, encrypt_allowance,
    encrypt_amount, H, scalar_mul, sponge_squeeze_2, sponge_squeeze_3,
};

global N: u32 = 50;

unconstrained fn main(inputs: [[Field; 10]; N]) -> pub [[Field; 31]; N] {
    let mut out = [[0; 31]; N];
    for i in 0..N {
        let row = inputs[i];
        let sk_op = row[0];
        let dvk_i = row[1];
        let v_a = row[2];
        let v_transfer = row[3];
        let r_e = row[4];
        let sigma_a = row[5];
        let sigma_a_new = row[6];
        let vk_recipient = row[7];
        let k_aud_r_scalar = row[8];
        let k_aud_s_scalar = row[9];
        let y_op = scalar_mul(sk_op, H);
        let r_a = derive_allow_r(dvk_i, sigma_a);
        let c_a = commit(v_a, r_a);
        let pvk_recipient = scalar_mul(vk_recipient, H);
        let k_aud_r = scalar_mul(k_aud_r_scalar, H);
        let k_aud_s = scalar_mul(k_aud_s_scalar, H);
        let r_e_pt = scalar_mul(r_e, H);
        let s = ecdh(r_e, pvk_recipient);
        let r_transfer = derive_transfer_blind(s, sigma_a_new);
        let c_transfer = commit(v_transfer, r_transfer);
        let v_tilde = encrypt_amount(v_transfer, s, sigma_a_new);
        let v_a_new = v_a - v_transfer;
        let r_a_new = derive_allow_r(dvk_i, sigma_a_new);
        let c_a_new = commit(v_a_new, r_a_new);
        let a_tilde_new = encrypt_allowance(v_a_new, dvk_i, sigma_a_new);
        let m_r = sponge_squeeze_2(domain::AUDITOR_RECIPIENT, ecdh(r_e, k_aud_r), sigma_a_new);
        let m_s = sponge_squeeze_3(domain::AUDITOR_SENDER, ecdh(r_e, k_aud_s), sigma_a_new);
        out[i] = [
            sk_op, dvk_i, v_a, r_a, v_transfer, r_e, c_a.x, c_a.y, sigma_a, y_op.x, y_op.y,
            pvk_recipient.x, pvk_recipient.y, k_aud_r.x, k_aud_r.y, k_aud_s.x, k_aud_s.y,
            c_a_new.x, c_a_new.y, c_transfer.x, c_transfer.y, r_e_pt.x, r_e_pt.y, v_tilde,
            a_tilde_new, sigma_a_new, v_transfer + m_r[0], r_transfer + m_r[1],
            v_transfer + m_s[0], v_a_new + m_s[1], r_a_new + m_s[2],
        ];
    }
    out
}
