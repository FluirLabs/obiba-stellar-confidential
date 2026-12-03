use stellar_confidential_lib::derive_spend_r;

global N: u32 = 50;

unconstrained fn main(inputs: [[Field; 2]; N]) -> pub [[Field; 1]; N] {
    let mut out = [[0; 1]; N];
    for i in 0..N {
        let row = inputs[i];
        out[i] = [derive_spend_r(row[0], row[1])];
    }
    out
}
