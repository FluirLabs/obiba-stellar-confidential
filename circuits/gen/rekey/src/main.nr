use stellar_confidential_lib::{
    commit, derive_spend_r, domain, ecdh, encrypt_balance, pvk_from_vk, scalar_mul, sponge_squeeze_3, vk_from_sk, H,
};

unconstrained fn main(inputs: [Field; 11]) -> pub [Field; 25] {
    let sk_new = inputs[0];
    let v = inputs[1];
    let r = inputs[2];
    let r_e = inputs[3];
    let k_aud_s = scalar_mul(inputs[4], H);
    let addr_f = inputs[5];
    let acct_f = inputs[6];
    let epoch = inputs[7];
    let sigma = inputs[8];
    let c_spend = commit(v, r);
    let y_new = scalar_mul(sk_new, H);
    let vk = vk_from_sk(sk_new, addr_f);
    let pvk = pvk_from_vk(vk);
    let r_new = derive_spend_r(vk, sigma);
    let c_spend_new = commit(v, r_new);
    let r_e_point = scalar_mul(r_e, H);
    let m = sponge_squeeze_3(domain::AUDITOR_SENDER, ecdh(r_e, k_aud_s), sigma);
    [
        sk_new, v, r, r_e, c_spend.x, c_spend.y, inputs[9], inputs[10], addr_f, acct_f, epoch, k_aud_s.x, k_aud_s.y,
        y_new.x, y_new.y, pvk.x, pvk.y, c_spend_new.x, c_spend_new.y, sigma, encrypt_balance(v, vk, sigma),
        r_e_point.x, r_e_point.y, v + m[1], r_new + m[2],
    ]
}
