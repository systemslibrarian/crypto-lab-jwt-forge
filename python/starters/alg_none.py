import base64
import json


def read_part(part: str) -> dict:
    """Turn one part of a token (base64url text) back into a Python dictionary."""
    padding = "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(part + padding))


def write_part(data: dict) -> str:
    """Turn a Python dictionary into one part of a token (base64url text)."""
    text = json.dumps(data).encode("utf-8")
    return base64.urlsafe_b64encode(text).rstrip(b"=").decode("ascii")


def forge(oracle) -> str:
    info = oracle.info()
    header, payload, signature = info["token"].split(".")
    print("header: ", read_part(header))
    print("payload:", read_part(payload))

    # TODO: build a token that says "admin": true and that needs no signature.
    # A token is three parts joined by dots: header + "." + payload + "." + signature
    # For now this returns your own token, so nobody becomes an admin.
    return info["token"]
