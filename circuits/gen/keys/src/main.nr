use stellar_confidential_lib::{dvk_from_vk_op, H, pvk_from_vk, scalar_mul, vk_from_sk};

global N: u32 = 50;

unconstrained fn main(inputs: [[Field; 3]; N]) -> pub [[Field; 7]; N] {
    let mut out = [[0; 7]; N];
    for i in 0..N {
        let row = inputs[i];
        let sk = row[0];
        let addr_f = row[1];
        let op_i = row[2];
        let y = scalar_mul(sk, H);
        let vk = vk_from_sk(sk, addr_f);
        let pvk = pvk_from_vk(vk);
        out[i] = [sk, y.x, y.y, vk, pvk.x, pvk.y, dvk_from_vk_op(vk, op_i)];
    }
    out
}
