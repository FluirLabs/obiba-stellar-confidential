use stellar_confidential_lib::{commit, derive_transfer_blind, ecdh};
use std::embedded_curve_ops::EmbeddedCurvePoint;

global N: u32 = 50;

unconstrained fn main(inputs: [[Field; 5]; N]) -> pub [[Field; 2]; N] {
    let mut out = [[0; 2]; N];
    for i in 0..N {
        let row = inputs[i];
        let pvk_b = EmbeddedCurvePoint { x: row[2], y: row[3], is_infinite: false };
        let s = ecdh(row[1], pvk_b);
        let c = commit(row[0], derive_transfer_blind(s, row[4]));
        out[i] = [c.x, c.y];
    }
    out
}
