import base64
import hashlib
import hmac
import json


def read_part(part: str) -> dict:
    """Turn one part of a token (base64url text) back into a Python dictionary."""
    padding = "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(part + padding))


def write_bytes(data: bytes) -> str:
    """Turn bytes into base64url text, as used in all three parts of a token."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def hs256(secret: bytes, text: str) -> str:
    """The HS256 signature part: HMAC-SHA256 of the text under the secret."""
    return write_bytes(hmac.new(secret, text.encode("ascii"), hashlib.sha256).digest())


def forge(oracle) -> str:
    info = oracle.info()
    header, payload, signature = info["token"].split(".")
    print("header: ", read_part(header))
    print("payload:", read_part(payload))
    print(info["public_key_pem"])

    # TODO: build a token that says "admin": true and uses "alg": "HS256".
    # Which value could the service use by mistake as the HS256 secret?
    # For now this returns your own token, so nobody becomes an admin.
    return info["token"]
