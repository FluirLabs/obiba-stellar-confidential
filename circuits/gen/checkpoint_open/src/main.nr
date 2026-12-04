use stellar_confidential_lib::{domain, ecdh, encrypt_balance, sponge_squeeze_3};
use std::embedded_curve_ops::EmbeddedCurvePoint;

global N: u32 = 50;

unconstrained fn main(inputs: [[Field; 8]; N]) -> pub [[Field; 3]; N] {
    let mut out = [[0; 3]; N];
    for i in 0..N {
        let row = inputs[i];
        let r_e = EmbeddedCurvePoint { x: row[1], y: row[2], is_infinite: false };
        let m = sponge_squeeze_3(domain::AUDITOR_SENDER, ecdh(row[0], r_e), row[3]);
        out[i] = [row[4] - m[1], row[6] - m[2], row[5] - encrypt_balance(0, row[7], row[3])];
    }
    out
}
