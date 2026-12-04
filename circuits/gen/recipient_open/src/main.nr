use stellar_confidential_lib::{derive_transfer_blind, ecdh, encrypt_amount};
use std::embedded_curve_ops::EmbeddedCurvePoint;

unconstrained fn main(inputs: [Field; 5]) -> pub [Field; 2] {
    let r_e = EmbeddedCurvePoint { x: inputs[1], y: inputs[2], is_infinite: false };
    let shared = ecdh(inputs[0], r_e);
    let amount = inputs[4] - encrypt_amount(0, shared, inputs[3]);
    [amount, derive_transfer_blind(shared, inputs[3])]
}
