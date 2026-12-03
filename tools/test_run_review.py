import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import prove_op
import run_review
from witness_gen import field


def transfer(amount):
    balance = 10_000_000
    p = prove_op.prove("transfer", [hex(field()), hex(balance), "0x0", hex(amount), hex(field()), hex(field()),
                                    hex(field()), hex(field()), hex(field()), hex(field())])
    params = p["params"]
    opening = {k: params[k] for k in ("r_e", "pvk_b_x", "pvk_b_y")}
    payload = {k: params[k] for k in ("sigma", "c_transfer_x", "c_transfer_y")}
    return {"amount": amount, "opening": opening, "payload": payload}


class RunReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lines = [transfer(1_250_000), transfer(830_000)]

    def test_honest_lines_open_to_their_amounts(self):
        self.assertEqual(run_review.review(self.lines), [])

    def test_a_changed_amount_is_caught(self):
        lines = [dict(l) for l in self.lines]
        lines[1]["amount"] += 1
        self.assertEqual(run_review.review(lines), [1])

    def test_a_wrong_opening_is_caught(self):
        lines = [dict(l, opening=dict(l["opening"])) for l in self.lines]
        lines[0]["opening"]["r_e"] = hex(field())
        self.assertEqual(run_review.review(lines), [0])

    def test_a_payload_swapped_between_lines_is_caught(self):
        lines = [dict(self.lines[0], payload=self.lines[1]["payload"]), dict(self.lines[1], payload=self.lines[0]["payload"])]
        self.assertEqual(run_review.review(lines), [0, 1])


if __name__ == "__main__":
    unittest.main()
