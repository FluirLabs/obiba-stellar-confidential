use stellar_confidential_lib::{H, pvk_from_vk, scalar_mul, vk_from_sk};

global N: u32 = 50;

unconstrained fn main(inputs: [[Field; 3]; N]) -> pub [[Field; 7]; N] {
    let mut out = [[0; 7]; N];
    for i in 0..N {
        let row = inputs[i];
        let sk = row[0];
        let addr_f = row[1];
        let acct_f = row[2];
        let y = scalar_mul(sk, H);
        let pvk = pvk_from_vk(vk_from_sk(sk, addr_f));
        out[i] = [sk, y.x, y.y, pvk.x, pvk.y, addr_f, acct_f];
    }
    out
}
