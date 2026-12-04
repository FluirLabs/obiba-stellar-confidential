use obiba_batch_lib::line_tag;
use stellar_confidential_lib::{
    commit, derive_spend_r, derive_transfer_blind, domain, ecdh, encrypt_amount, encrypt_balance, H, scalar_mul,
    sponge_squeeze_2, sponge_squeeze_3, vk_from_sk,
};

global K: u32 = 8;
global IN: u32 = 8 + 6 * K;
global OUT: u32 = 4 + 3 * K + 16 + 12 * K;

unconstrained fn main(inputs: [Field; IN]) -> pub [Field; OUT] {
    let sk = inputs[0];
    let v = inputs[1];
    let r = inputs[2];
    let r_e = inputs[3];
    let addr_f = inputs[4];
    let sigma = inputs[5];
    let k_aud_s = scalar_mul(inputs[6], H);
    let statement = inputs[7];
    let y = scalar_mul(sk, H);
    let vk = vk_from_sk(sk, addr_f);
    let c_spend = commit(v, r);
    let r_e_point = scalar_mul(r_e, H);
    let s_a_s = ecdh(r_e, k_aud_s);

    let mut amounts = [0; K];
    let mut salts = [0; K];
    let mut data = [0; K];
    let mut lines = [[0; 12]; K];
    let mut total = 0;
    for i in 0..K {
        let base = 8 + 6 * i;
        let v_i = inputs[base];
        let pvk = scalar_mul(inputs[base + 1], H);
        let k_aud_r = scalar_mul(inputs[base + 2], H);
        let sigma_i = inputs[base + 3];
        amounts[i] = v_i;
        salts[i] = inputs[base + 4];
        data[i] = inputs[base + 5];
        total += v_i;
        let shared = ecdh(r_e, pvk);
        let r_transfer = derive_transfer_blind(shared, sigma_i);
        let c_transfer = commit(v_i, r_transfer);
        let m_r = sponge_squeeze_2(domain::AUDITOR_RECIPIENT, ecdh(r_e, k_aud_r), sigma_i);
        let m_s = sponge_squeeze_3(domain::AUDITOR_SENDER, s_a_s, sigma_i);
        lines[i] = [
            pvk.x, pvk.y, k_aud_r.x, k_aud_r.y, c_transfer.x, c_transfer.y,
            encrypt_amount(v_i, shared, sigma_i), sigma_i, v_i + m_r[0], r_transfer + m_r[1], v_i + m_s[0],
            line_tag(v_i, salts[i], data[i]),
        ];
    }
    let v_new = v - total;
    let r_new = derive_spend_r(vk, sigma);
    let c_spend_new = commit(v_new, r_new);
    let m = sponge_squeeze_3(domain::AUDITOR_SENDER, s_a_s, sigma);

    let mut out = [0; OUT];
    out[0] = sk;
    out[1] = v;
    out[2] = r;
    out[3] = r_e;
    for i in 0..K {
        out[4 + i] = amounts[i];
        out[4 + K + i] = salts[i];
        out[4 + 2 * K + i] = data[i];
    }
    let h = 4 + 3 * K;
    let head = [
        c_spend.x, c_spend.y, y.x, y.y, addr_f, k_aud_s.x, k_aud_s.y, c_spend_new.x, c_spend_new.y, r_e_point.x,
        r_e_point.y, encrypt_balance(v_new, vk, sigma), sigma, v_new + m[1], r_new + m[2], statement,
    ];
    for j in 0..16 {
        out[h + j] = head[j];
    }
    for f in 0..12 {
        for i in 0..K {
            out[h + 16 + f * K + i] = lines[i][f];
        }
    }
    out
}
