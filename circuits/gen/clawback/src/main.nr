use stellar_confidential_lib::{commit, H, scalar_mul};

global N: u32 = 50;

unconstrained fn main(inputs: [[Field; 10]; N]) -> pub [[Field; 16]; N] {
    let mut out = [[0; 16]; N];
    for i in 0..N {
        let row = inputs[i];
        let k_aud = row[0];
        let v_s = row[1];
        let r_s = row[2];
        let v_r = row[3];
        let r_r = row[4];
        let alpha = row[5];
        let addr_f = row[6];
        let acct_f = row[7];
        let dest_f = row[8];
        let nonce = row[9];
        let c_spend = commit(v_s, r_s);
        let c_receive = commit(v_r, r_r);
        let k_aud_pt = scalar_mul(k_aud, H);
        out[i] = [
            k_aud, v_s, r_s, v_r, r_r, c_spend.x, c_spend.y, c_receive.x, c_receive.y, k_aud_pt.x,
            k_aud_pt.y, alpha, addr_f, acct_f, dest_f, nonce,
        ];
    }
    out
}
