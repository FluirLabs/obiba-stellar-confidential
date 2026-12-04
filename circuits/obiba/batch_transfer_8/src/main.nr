use obiba_batch_lib::{check, Lines, Sender};

global K: u32 = 8;

fn main(
    sk: Field,
    v: Field,
    r: Field,
    r_e: Field,
    amounts: [Field; K],
    salts: [Field; K],
    data: [Field; K],
    c_spend_x: pub Field,
    c_spend_y: pub Field,
    y_x: pub Field,
    y_y: pub Field,
    addr_f: pub Field,
    k_aud_s_x: pub Field,
    k_aud_s_y: pub Field,
    c_spend_new_x: pub Field,
    c_spend_new_y: pub Field,
    r_e_x: pub Field,
    r_e_y: pub Field,
    b_tilde: pub Field,
    sigma: pub Field,
    b_tilde_aud_s: pub Field,
    r_tilde_aud_s: pub Field,
    statement: pub Field,
    pvk_x: pub [Field; K],
    pvk_y: pub [Field; K],
    k_aud_r_x: pub [Field; K],
    k_aud_r_y: pub [Field; K],
    c_transfer_x: pub [Field; K],
    c_transfer_y: pub [Field; K],
    v_tilde: pub [Field; K],
    sigmas: pub [Field; K],
    v_tilde_aud_r: pub [Field; K],
    r_tilde_aud_r: pub [Field; K],
    v_tilde_aud_s: pub [Field; K],
    line_tags: pub [Field; K],
) {
    let _ = statement;
    check(
        sk,
        v,
        r,
        r_e,
        amounts,
        salts,
        data,
        Sender {
            c_spend_x, c_spend_y, y_x, y_y, addr_f, k_aud_s_x, k_aud_s_y, c_spend_new_x, c_spend_new_y, r_e_x,
            r_e_y, b_tilde, sigma, b_tilde_aud_s, r_tilde_aud_s,
        },
        Lines {
            pvk_x, pvk_y, k_aud_r_x, k_aud_r_y, c_transfer_x, c_transfer_y, v_tilde, sigmas, v_tilde_aud_r,
            r_tilde_aud_r, v_tilde_aud_s, line_tags,
        },
    );
}
