use stellar_confidential_lib::{
    assert_on_curve_non_identity, commit, derive_spend_r, domain, ecdh, encrypt_balance, pvk_from_vk, scalar_mul,
    sponge_squeeze_3, vk_from_sk, H,
};
use std::embedded_curve_ops::EmbeddedCurvePoint;

fn main(
    sk_new: Field,
    v: Field,
    r: Field,
    r_e: Field,
    c_spend_x: pub Field,
    c_spend_y: pub Field,
    _y_x: pub Field,
    _y_y: pub Field,
    addr_f: pub Field,
    _acct_f: pub Field,
    _epoch: pub Field,
    k_aud_s_x: pub Field,
    k_aud_s_y: pub Field,
    y_new_x: pub Field,
    y_new_y: pub Field,
    pvk_new_x: pub Field,
    pvk_new_y: pub Field,
    c_spend_new_x: pub Field,
    c_spend_new_y: pub Field,
    sigma: pub Field,
    b_tilde: pub Field,
    r_e_x: pub Field,
    r_e_y: pub Field,
    b_tilde_aud_s: pub Field,
    r_tilde_aud_s: pub Field,
) {
    assert(r_e != 0);
    assert(sk_new != 0);
    let y_new = scalar_mul(sk_new, H);
    assert(y_new.x == y_new_x);
    assert(y_new.y == y_new_y);
    let vk = vk_from_sk(sk_new, addr_f);
    assert(vk != 0);
    let pvk = pvk_from_vk(vk);
    assert(pvk.x == pvk_new_x);
    assert(pvk.y == pvk_new_y);
    let c_spend = commit(v, r);
    assert(c_spend.x == c_spend_x);
    assert(c_spend.y == c_spend_y);
    v.assert_max_bit_size::<127>();
    let r_new = derive_spend_r(vk, sigma);
    let c_spend_new = commit(v, r_new);
    assert(c_spend_new.x == c_spend_new_x);
    assert(c_spend_new.y == c_spend_new_y);
    assert(encrypt_balance(v, vk, sigma) == b_tilde);
    let r_e_point = scalar_mul(r_e, H);
    assert(r_e_point.x == r_e_x);
    assert(r_e_point.y == r_e_y);
    let k_aud_s = EmbeddedCurvePoint { x: k_aud_s_x, y: k_aud_s_y, is_infinite: false };
    assert_on_curve_non_identity(k_aud_s);
    let m = sponge_squeeze_3(domain::AUDITOR_SENDER, ecdh(r_e, k_aud_s), sigma);
    assert(v + m[1] == b_tilde_aud_s);
    assert(r_new + m[2] == r_tilde_aud_s);
}
