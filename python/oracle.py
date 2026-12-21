"""The JWT Forge game: a login service that signs tokens, and two ways to check them.

Every game makes a new RSA key and a new ordinary user, and gives you that user's token.
Your job is to turn it into a token that says "admin": true and that the vulnerable verifier
accepts. The hardened verifier must still refuse it.

This file is a separate Python version of the two verifiers on the page. It uses only the
Python standard library.
"""

import base64
import hashlib
import hmac
import json
import math
import secrets
import time
from collections import namedtuple

from labkit import rsa

EXERCISES = ("alg-none", "key-confusion")
INFO_LIMIT = 8
KNOWN_ALGS = ("HS256", "RS256", "ES256", "none")

Issued = namedtuple("Issued", "token subject now public_key public_key_pem")
Parsed = namedtuple("Parsed", "header claims signing_input signature")
Check = namedtuple("Check", "accepted reason mistake")
Result = namedtuple("Result", "won title detail")


def b64url_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text):
    """Strict base64url: no padding, no other characters, one spelling per value."""
    try:
        data = base64.urlsafe_b64decode(text.encode("ascii") + b"=" * (-len(text) % 4))
    except ValueError:
        raise ValueError("not base64url text") from None
    if b64url_encode(data) != text:
        raise ValueError("not base64url text without padding")
    return data


def _json_object(part, name):
    def refuse(value):
        raise ValueError(f"{value} is not allowed in JSON")

    try:
        value = json.loads(b64url_decode(part).decode("utf-8"), parse_constant=refuse)
    except ValueError as error:
        raise ValueError(f"the {name} is not readable: {error}") from None
    if not isinstance(value, dict):
        raise ValueError(f"the {name} is not a JSON object")
    return value


def parse_token(token):
    """Split header.payload.signature. Both verifiers refuse anything malformed."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError(f"expected 3 parts separated by dots, found {len(parts)}")
    header, claims = _json_object(parts[0], "header"), _json_object(parts[1], "payload")
    if header.get("alg") not in KNOWN_ALGS:
        raise ValueError('the header needs a known "alg"')
    if "crit" in header or "b64" in header:
        raise ValueError("this service supports no header extensions")
    return Parsed(header, claims, f"{parts[0]}.{parts[1]}", parts[2])


def time_problem(claims, now):
    """Return why the time claims fail, or None when they pass."""
    for name in ("exp", "nbf", "iat"):
        value = claims.get(name, 0)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            return f"{name} is not a number"
    if "exp" in claims and now >= claims["exp"]:
        return "the token has expired"
    if "nbf" in claims and now < claims["nbf"]:
        return "the token is not valid yet"
    return None


def _finish_check(claims, now, reason, mistake=None):
    problem = time_problem(claims, now)
    return Check(False, problem, None) if problem else Check(True, reason, mistake)


def vulnerable_check(token, public_key, public_key_pem, now):
    """The vulnerable verifier: it lets the token choose how the token is checked."""
    try:
        parsed = parse_token(token)
    except ValueError as error:
        return Check(False, str(error), None)
    alg, data = parsed.header["alg"], parsed.signing_input.encode("ascii")

    if alg == "none":  # Mistake 1: no signature is needed.
        return _finish_check(parsed.claims, now, "the token said alg none, so no signature was checked", "alg-none")
    try:
        signature = b64url_decode(parsed.signature)
    except ValueError as error:
        return Check(False, f"the signature is {error}", None)
    if alg == "HS256":  # Mistake 2: the public key becomes the shared secret.
        expected = hmac.new(public_key_pem.encode("ascii"), data, hashlib.sha256).digest()
        if hmac.compare_digest(signature, expected):
            return _finish_check(parsed.claims, now, "the HMAC matched, using the public key as the secret", "key-confusion")
    elif alg == "RS256" and rsa.verify(public_key, data, signature):
        return _finish_check(parsed.claims, now, "the RSA signature is genuine")
    elif alg == "ES256":
        return Check(False, "the service holds no key for ES256", None)
    return Check(False, "the signature does not match", None)


def hardened_check(token, public_key, now, allowed=("RS256",)):
    """The hardened verifier: the service decides which algorithm it accepts."""
    try:
        parsed = parse_token(token)
    except ValueError as error:
        return Check(False, str(error), None)
    alg = parsed.header["alg"]
    if alg not in allowed:
        return Check(False, f"{alg} is not on the service's list", None)
    if alg == "none":
        if parsed.signature:
            return Check(False, "an alg none token must have an empty signature", None)
        return _finish_check(parsed.claims, now, "the service itself allowed alg none")
    try:
        signature = b64url_decode(parsed.signature)
    except ValueError as error:
        return Check(False, f"the signature is {error}", None)
    if alg != "RS256" or not rsa.verify(public_key, parsed.signing_input.encode("ascii"), signature):
        return Check(False, "the signature does not match", None)
    return _finish_check(parsed.claims, now, "the RSA signature is genuine")


def issue_token():
    """A new key, a new ordinary user, and that user's genuine token."""
    key = rsa.generate_key()
    now = int(time.time())
    subject = f"user-{secrets.token_hex(4)}"
    claims = {"sub": subject, "name": "Ada Lovelace", "admin": False, "iat": now - 60, "exp": now + 3600}
    parts = [b64url_encode(json.dumps(part, separators=(",", ":")).encode("utf-8")) for part in ({"alg": "RS256"}, claims)]
    signing_input = ".".join(parts)
    token = f"{signing_input}.{b64url_encode(rsa.sign(key, signing_input.encode('ascii')))}"
    public_key = rsa.PublicKey(key.n, key.e)
    return Issued(token, subject, now, public_key, rsa.public_key_pem(public_key))


def judge(token, issued, exercise, allowed=("RS256",)):
    """Check one answer with both verifiers and name the first thing that went wrong."""
    vulnerable = vulnerable_check(token, issued.public_key, issued.public_key_pem, issued.now)
    hardened = hardened_check(token, issued.public_key, issued.now, allowed)
    if not vulnerable.accepted:
        return Result(False, "The vulnerable verifier refused this token", vulnerable.reason)
    if vulnerable.mistake is None:
        return Result(False, "Accepted, but not forged", "this is the service's own signed token")
    if vulnerable.mistake != exercise:
        return Result(False, "Accepted through a different mistake", f"this exercise asks for {exercise}")
    claims = parse_token(token).claims
    if claims.get("sub") != issued.subject:
        return Result(False, "Accepted for the wrong user", f"keep the sub value {issued.subject}")
    if claims.get("admin") is not True:
        return Result(False, "Accepted, but not as an admin", 'the payload must say "admin": true')
    if hardened.accepted:
        return Result(False, "Both verifiers accepted this token", "the hardened verifier must refuse it")
    return Result(True, "Forged admin token accepted", f"the hardened verifier refused it: {hardened.reason}")


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, issued=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._exercise = exercise
        self._issued = issued or issue_token()
        self._calls = 0

    def info(self):
        """The public facts: your token and, for key-confusion, the service's public key."""
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"this game allows at most {INFO_LIMIT} calls to info()")
        facts = {"token": self._issued.token}
        if self._exercise == "key-confusion":
            facts["public_key_pem"] = self._issued.public_key_pem
        return facts

    def finish(self, answer):
        if not isinstance(answer, str) or not answer:
            raise TypeError("forge(oracle) must return the forged token as one non-empty text string (str)")
        return judge(answer, self._issued, self._exercise)


def create_game(exercise):
    return Game(exercise)
