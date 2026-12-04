use stellar_confidential_lib::{
    assert_on_curve_non_identity, commit, derive_spend_r, derive_transfer_blind, domain, ecdh, encrypt_amount,
    encrypt_balance, poseidon_with_domain, scalar_mul, sponge_squeeze_2, sponge_squeeze_3, vk_from_sk, H,
};
use std::embedded_curve_ops::EmbeddedCurvePoint;

pub global LINE_TAG: Field = 1001;

pub struct Sender {
    pub c_spend_x: Field,
    pub c_spend_y: Field,
    pub y_x: Field,
    pub y_y: Field,
    pub addr_f: Field,
    pub k_aud_s_x: Field,
    pub k_aud_s_y: Field,
    pub c_spend_new_x: Field,
    pub c_spend_new_y: Field,
    pub r_e_x: Field,
    pub r_e_y: Field,
    pub b_tilde: Field,
    pub sigma: Field,
    pub b_tilde_aud_s: Field,
    pub r_tilde_aud_s: Field,
}

pub struct Lines<let K: u32> {
    pub pvk_x: [Field; K],
    pub pvk_y: [Field; K],
    pub k_aud_r_x: [Field; K],
    pub k_aud_r_y: [Field; K],
    pub c_transfer_x: [Field; K],
    pub c_transfer_y: [Field; K],
    pub v_tilde: [Field; K],
    pub sigmas: [Field; K],
    pub v_tilde_aud_r: [Field; K],
    pub r_tilde_aud_r: [Field; K],
    pub v_tilde_aud_s: [Field; K],
    pub line_tags: [Field; K],
}

pub fn line_tag(v: Field, salt: Field, data: Field) -> Field {
    poseidon_with_domain(LINE_TAG, [v, salt, data])
}

pub fn check<let K: u32>(
    sk: Field,
    v: Field,
    r: Field,
    r_e: Field,
    amounts: [Field; K],
    salts: [Field; K],
    data: [Field; K],
    s: Sender,
    l: Lines<K>,
) {
    assert(r_e != 0);
    let y = scalar_mul(sk, H);
    assert(y.x == s.y_x);
    assert(y.y == s.y_y);
    let vk = vk_from_sk(sk, s.addr_f);
    let c_spend = commit(v, r);
    assert(c_spend.x == s.c_spend_x);
    assert(c_spend.y == s.c_spend_y);
    v.assert_max_bit_size::<127>();
    let r_e_point = scalar_mul(r_e, H);
    assert(r_e_point.x == s.r_e_x);
    assert(r_e_point.y == s.r_e_y);
    let k_aud_s = EmbeddedCurvePoint { x: s.k_aud_s_x, y: s.k_aud_s_y, is_infinite: false };
    assert_on_curve_non_identity(k_aud_s);
    let s_a_s = ecdh(r_e, k_aud_s);

    let mut total = 0;
    for i in 0..K {
        let v_i = amounts[i];
        let sigma_i = l.sigmas[i];
        assert(sigma_i != s.sigma);
        v_i.assert_max_bit_size::<127>();
        total += v_i;
        let pvk = EmbeddedCurvePoint { x: l.pvk_x[i], y: l.pvk_y[i], is_infinite: false };
        let shared = ecdh(r_e, pvk);
        let r_transfer = derive_transfer_blind(shared, sigma_i);
        let c_transfer = commit(v_i, r_transfer);
        assert(c_transfer.x == l.c_transfer_x[i]);
        assert(c_transfer.y == l.c_transfer_y[i]);
        assert(encrypt_amount(v_i, shared, sigma_i) == l.v_tilde[i]);
        let k_aud_r = EmbeddedCurvePoint { x: l.k_aud_r_x[i], y: l.k_aud_r_y[i], is_infinite: false };
        assert_on_curve_non_identity(k_aud_r);
        let m_r = sponge_squeeze_2(domain::AUDITOR_RECIPIENT, ecdh(r_e, k_aud_r), sigma_i);
        assert(v_i + m_r[0] == l.v_tilde_aud_r[i]);
        assert(r_transfer + m_r[1] == l.r_tilde_aud_r[i]);
        let m_s = sponge_squeeze_3(domain::AUDITOR_SENDER, s_a_s, sigma_i);
        assert(v_i + m_s[0] == l.v_tilde_aud_s[i]);
        assert(line_tag(v_i, salts[i], data[i]) == l.line_tags[i]);
    }

    let v_new = v - total;
    v_new.assert_max_bit_size::<127>();
    let r_new = derive_spend_r(vk, s.sigma);
    let c_spend_new = commit(v_new, r_new);
    assert(c_spend_new.x == s.c_spend_new_x);
    assert(c_spend_new.y == s.c_spend_new_y);
    assert(encrypt_balance(v_new, vk, s.sigma) == s.b_tilde);
    let m = sponge_squeeze_3(domain::AUDITOR_SENDER, s_a_s, s.sigma);
    assert(v_new + m[1] == s.b_tilde_aud_s);
    assert(r_new + m[2] == s.r_tilde_aud_s);
}
