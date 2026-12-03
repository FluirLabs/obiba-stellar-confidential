use stellar_confidential_lib::{
    commit, derive_allow_r, derive_spend_r, domain, dvk_from_vk_op, ecdh, encrypt_allowance,
    encrypt_balance, encrypt_esc_allow_r_auditor, encrypt_esc_dvk, H, scalar_mul, sponge_squeeze_3,
    vk_from_sk,
};

global N: u32 = 50;

unconstrained fn main(inputs: [[Field; 11]; N]) -> pub [[Field; 31]; N] {
    let mut out = [[0; 31]; N];
    for i in 0..N {
        let row = inputs[i];
        let sk = row[0];
        let v = row[1];
        let r = row[2];
        let v_a = row[3];
        let r_e = row[4];
        let sk_op = row[5];
        let op_i = row[6];
        let k_aud_s_scalar = row[7];
        let addr_f = row[8];
        let sigma = row[9];
        let sigma_a = row[10];
        let c_spend = commit(v, r);
        let y = scalar_mul(sk, H);
        let y_op = scalar_mul(sk_op, H);
        let k_aud_s = scalar_mul(k_aud_s_scalar, H);
        let r_e_pt = scalar_mul(r_e, H);
        let vk = vk_from_sk(sk, addr_f);
        let dvk = dvk_from_vk_op(vk, op_i);
        let r_a = derive_allow_r(dvk, sigma_a);
        let c_a = commit(v_a, r_a);
        let a_tilde = encrypt_allowance(v_a, dvk, sigma_a);
        let v_new = v - v_a;
        let r_new = derive_spend_r(vk, sigma);
        let c_spend_new = commit(v_new, r_new);
        let b_tilde = encrypt_balance(v_new, vk, sigma);
        let escrowed_dvk_cipher = encrypt_esc_dvk(dvk, ecdh(r_e, y_op), op_i);
        let s_a_s = ecdh(r_e, k_aud_s);
        let m_s = sponge_squeeze_3(domain::AUDITOR_SENDER, s_a_s, sigma);
        out[i] = [
            sk, v, r, v_a, r_e, c_spend.x, c_spend.y, y.x, y.y, y_op.x, y_op.y, op_i, addr_f,
            k_aud_s.x, k_aud_s.y, c_spend_new.x, c_spend_new.y, c_a.x, c_a.y, r_e_pt.x,
            escrowed_dvk_cipher, b_tilde, a_tilde, sigma, sigma_a, r_e_pt.x, r_e_pt.y,
            v_a + m_s[0], v_new + m_s[1], r_new + m_s[2],
            encrypt_esc_allow_r_auditor(r_a, s_a_s, op_i),
        ];
    }
    out
}
