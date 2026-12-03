use stellar_confidential_lib::{domain, ecdh, sponge_squeeze_2, sponge_squeeze_3};
use std::embedded_curve_ops::EmbeddedCurvePoint;

global N: u32 = 50;

unconstrained fn main(inputs: [[Field; 6]; N]) -> pub [[Field; 2]; N] {
    let mut out = [[0; 2]; N];
    for i in 0..N {
        let row = inputs[i];
        let r_e = EmbeddedCurvePoint { x: row[1], y: row[2], is_infinite: false };
        let s = ecdh(row[0], r_e);
        let m_r = sponge_squeeze_2(domain::AUDITOR_RECIPIENT, s, row[3]);
        let m_s = sponge_squeeze_3(domain::AUDITOR_SENDER, s, row[3]);
        out[i] = [row[4] - m_r[0], row[5] - m_s[0]];
    }
    out
}
