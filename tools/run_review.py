import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))


def commitment(amount, r_e, pvk_x, pvk_y, sigma):
    import prove_op

    row = prove_op.generate("transfer_commit", ["c_x", "c_y"],
                            [hex(int(amount)), r_e, pvk_x, pvk_y, sigma])
    return int(row["c_x"], 16), int(row["c_y"], 16)


def line_opens_to(amount, opening, payload):
    expected = commitment(amount, opening["r_e"], opening["pvk_b_x"], opening["pvk_b_y"], payload["sigma"])
    return expected == (int(payload["c_transfer_x"], 16), int(payload["c_transfer_y"], 16))


def review(lines):
    return [i for i, line in enumerate(lines) if not line_opens_to(line["amount"], line["opening"], line["payload"])]
