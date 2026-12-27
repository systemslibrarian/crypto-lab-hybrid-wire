"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest
from collections import Counter

from kit_checks import ROOT, FrameChecks, oracle, run_game

SCENARIOS = json.loads((ROOT / "fixtures" / "scenarios.json").read_text(encoding="utf-8"))["scenarios"]


class HybridWireTests(FrameChecks, unittest.TestCase):
    EXERCISE = "which-sessions-open"
    SOLUTION = STARTER = "which_sessions_open.py"
    # This program says that one recovered secret is enough.
    CONTROL = ("x25519_known and mlkem_known", "x25519_known or mlkem_known")
    WRONG_ITEMS = (1, 0, "True", None, [True])

    def test_scenarios_worked_out_by_hand_are_reproduced(self):
        for one in SCENARIOS:
            with self.subTest(one["why"]):
                scenario = one["sessions"], one["recovered"]
                self.assertEqual([outcome.answer for outcome in oracle.attack(*scenario)], one["decrypts"])
                self.assertEqual([line[0] for line in oracle.read_scenario(*scenario)], one["decrypts"])
                game = oracle.create_game(self.EXERCISE, scenario)
                self.assertEqual(self.program()(run_game.open_oracle(game)[0]), one["decrypts"])

    def test_every_scenario_makes_sense_and_all_answers_are_equally_likely(self):
        answers = Counter()
        for _ in range(3000):
            sessions, recovered = oracle.draw_scenario()
            self.assertEqual([one["session"] for one in sessions], oracle.SESSIONS)
            self.assertTrue(all({one["bob_x25519_key"], one["bob_mlkem_key"]} <= {1, 2, 3} for one in sessions))
            kinds = Counter(one["secret"] for one in recovered)
            self.assertEqual(len({tuple(one.items()) for one in recovered}), len(recovered))
            self.assertTrue(1 <= kinds["bob_x25519_private_key"] <= 2 and 1 <= kinds["bob_mlkem_private_key"] <= 2)
            self.assertTrue(1 <= kinds["alice_x25519_private_key"] <= 3 and 1 <= kinds["mlkem_shared_secret"] <= 3)
            right, *careless = zip(*oracle.read_scenario(sessions, recovered))
            self.assertNotIn(right, careless)
            answers[right] += 1
        # C(6,2) + C(6,3) + C(6,4) = 50 lists, 60 games each on average. 8 is about one deviation.
        self.assertEqual(len(answers), 50)
        self.assertTrue(all(10 < count < 125 for count in answers.values()))

    def test_x25519_matches_the_published_values(self):
        # RFC 7748, section 6.1.
        alice, bob, alice_public, bob_public, shared = map(bytes.fromhex, (
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"))
        base = (9).to_bytes(32, "little")
        self.assertEqual((oracle.x25519(alice, base), oracle.x25519(bob, base)), (alice_public, bob_public))
        self.assertEqual((oracle.x25519(alice, bob_public), oracle.x25519(bob, alice_public)), (shared, shared))

    def test_the_lattice_kem_and_the_record_open_only_with_the_right_key(self):
        private, public = oracle.kem_pair()
        secret, ciphertext = oracle.encapsulate(public)
        self.assertEqual(oracle.decapsulate(private, ciphertext), secret)
        self.assertNotEqual(oracle.decapsulate(oracle.kem_pair()[0], ciphertext), secret)
        self.assertNotEqual(oracle.encapsulate(public)[0], secret)
        record = oracle.seal(oracle.combine(secret, secret), oracle.RECORD)
        self.assertEqual(oracle.unseal(oracle.combine(secret, secret), record), oracle.RECORD)
        self.assertIsNone(oracle.unseal(oracle.combine(secret, bytes(32)), record))


if __name__ == "__main__":
    unittest.main()
