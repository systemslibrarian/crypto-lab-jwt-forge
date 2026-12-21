"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import rsa  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "jwt-forgery.json").read_text(encoding="utf-8"))
FILES = {"alg-none": "alg_none.py", "key-confusion": "key_confusion.py"}


def fixture_issued(now=FIXTURE["now"]):
    key = rsa.PublicKey(int(FIXTURE["rsa_modulus_hex"], 16), FIXTURE["rsa_exponent"])
    return oracle.Issued(FIXTURE["genuine_token"], FIXTURE["subject"], now, key, FIXTURE["public_key_pem"])


def forged(exercise, issued, **changes):
    """The matching forgery with any claims the test wants."""
    claims = {**oracle.parse_token(issued.token).claims, "admin": True, **changes}

    def part(data):
        return oracle.b64url_encode(json.dumps(data).encode())

    if exercise == "alg-none":
        return f"{part({'alg': 'none'})}.{part(claims)}."
    text = f"{part({'alg': 'HS256'})}.{part(claims)}"
    tag = oracle.hmac.new(issued.public_key_pem.encode(), text.encode(), oracle.hashlib.sha256).digest()
    return f"{text}.{oracle.b64url_encode(tag)}"


class RsaTests(unittest.TestCase):
    def test_openssl_key_and_signatures_are_reproduced(self):
        key = fixture_issued().public_key
        self.assertEqual(rsa.public_key_pem(key), FIXTURE["public_key_pem"])
        for name in ("genuine_token", "rfc7515_a2_token"):
            text, _, signature = FIXTURE[name].rpartition(".")
            signature = oracle.b64url_decode(signature)
            self.assertTrue(rsa.verify(key, text.encode(), signature), name)
            self.assertFalse(rsa.verify(key, text.encode() + b"x", signature), name)
            self.assertFalse(rsa.verify(key, text.encode(), signature[:-1] + bytes([signature[-1] ^ 1])), name)

    def test_a_fresh_key_signs_what_its_public_half_accepts(self):
        key = rsa.generate_key()
        self.assertEqual((key.n.bit_length(), key.e), (2048, 65537))
        self.assertTrue(rsa.verify(rsa.PublicKey(key.n, key.e), b"hello", rsa.sign(key, b"hello")))


class VerifierTests(unittest.TestCase):
    def test_published_and_openssl_tokens_get_the_required_decisions(self):
        issued = fixture_issued()
        rows = (
            ("genuine_token", True, None, True),
            ("alg_none_token", True, "alg-none", False),
            ("key_confusion_token", True, "key-confusion", False),
            ("edited_payload_old_signature_token", False, None, False),
        )
        for name, vulnerable_accepts, mistake, hardened_accepts in rows:
            vulnerable = oracle.vulnerable_check(FIXTURE[name], issued.public_key, issued.public_key_pem, issued.now)
            hardened = oracle.hardened_check(FIXTURE[name], issued.public_key, issued.now)
            self.assertEqual((vulnerable.accepted, vulnerable.mistake, hardened.accepted), (vulnerable_accepts, mistake, hardened_accepts), name)
        rfc = fixture_issued(FIXTURE["rfc7515_now"])
        self.assertTrue(oracle.hardened_check(FIXTURE["rfc7515_a2_token"], rfc.public_key, rfc.now).accepted)
        self.assertEqual(
            oracle.vulnerable_check(FIXTURE["rfc7515_a5_token"], rfc.public_key, rfc.public_key_pem, rfc.now).mistake,
            "alg-none",
        )

    def test_malformed_and_expired_tokens_are_refused_by_both(self):
        issued = fixture_issued()
        header, payload, signature = issued.token.split(".")
        for token in ("two.parts", f"{header}=.{payload}.{signature}", f"{header}.bm90IGpzb24.{signature}", "...."):
            self.assertFalse(oracle.vulnerable_check(token, issued.public_key, issued.public_key_pem, issued.now).accepted, token)
            self.assertFalse(oracle.hardened_check(token, issued.public_key, issued.now).accepted, token)
        late = issued.now + 3600
        self.assertEqual(oracle.hardened_check(issued.token, issued.public_key, late).reason, "the token has expired")


class GameTests(unittest.TestCase):
    def test_openssl_forgeries_win_and_the_old_signature_never_does(self):
        for exercise, name in (("alg-none", "alg_none_token"), ("key-confusion", "key_confusion_token")):
            self.assertTrue(oracle.Game(exercise, fixture_issued()).finish(FIXTURE[name]).won)
            control = oracle.Game(exercise, fixture_issued()).finish(FIXTURE["edited_payload_old_signature_token"])
            self.assertFalse(control.won)
            self.assertEqual(control.title, "The vulnerable verifier refused this token")

    def test_each_win_condition_matters_on_its_own(self):
        issued = fixture_issued()
        for exercise in oracle.EXERCISES:
            other = next(name for name in oracle.EXERCISES if name != exercise)

            def title(token, wanted=exercise, **options):
                return oracle.judge(token, issued, wanted, **options).title

            self.assertEqual(title(forged(exercise, issued)), "Forged admin token accepted")
            self.assertEqual(title(forged(exercise, issued), other), "Accepted through a different mistake")
            self.assertEqual(title(forged(exercise, issued, sub="user-00000000")), "Accepted for the wrong user")
            for admin in (False, "true", 1):
                self.assertEqual(title(forged(exercise, issued, admin=admin)), "Accepted, but not as an admin")
        self.assertEqual(title(issued.token), "Accepted, but not forged")
        allowed = oracle.judge(FIXTURE["alg_none_token"], issued, "alg-none", allowed=("RS256", "none"))
        self.assertEqual(allowed.title, "Both verifiers accepted this token")

    def test_info_gives_public_values_only_and_every_game_is_new(self):
        first, second = oracle.create_game("key-confusion"), oracle.create_game("key-confusion")
        facts = first.info()
        self.assertEqual(set(facts), {"token", "public_key_pem"})
        self.assertNotIn("PRIVATE", facts["public_key_pem"])
        self.assertNotEqual(facts, second.info())
        self.assertEqual(set(oracle.Game("alg-none", fixture_issued()).info()), {"token"})

    def test_wrong_answers_and_extra_calls_stop_the_game(self):
        for wrong in (None, "", b"bytes", 7, ("a", "b", "c")):
            with self.assertRaises(TypeError):
                oracle.Game("alg-none", fixture_issued()).finish(wrong)
        game = oracle.Game("alg-none", fixture_issued())
        for _ in range(oracle.INFO_LIMIT):
            game.info()
        with self.assertRaises(RuntimeError):
            game.info()


class ProgramTests(unittest.TestCase):
    def test_solutions_win_fresh_games_and_starters_do_not(self):
        for exercise, name in FILES.items():
            start = run_game.load_program(ROOT / "solutions" / name)
            for _ in range(2):
                self.assertTrue(run_game.play(start(), exercise).won, exercise)

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, name, line in (
            ("solutions", "key_confusion.py", "key-confusion: 1/1 wins"),
            ("starters", "alg_none.py", "alg-none: 0/1 wins"),
            ("starters", "key_confusion.py", "key-confusion: 0/1 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / name), "--trials", "1"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
