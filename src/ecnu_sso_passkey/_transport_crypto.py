"""ECNU's RSA/PKCS1v15 + AES-128-ECB request envelope.

This is the site's wire protocol, not the keystore encryption format.
"""

import base64
import json
import os
import re

from cryptography.hazmat.primitives import padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .errors import SSORequestError


def public_key_from_script(script):
    match = re.search(
        r"-----BEGIN PUBLIC KEY-----\s+[A-Za-z0-9+/=\s]+-----END PUBLIC KEY-----",
        script,
    )
    if not match:
        raise SSORequestError("ECNU WebAuthn script has no transport public key")
    try:
        key = serialization.load_pem_public_key(match.group().encode("ascii"))
    except ValueError as exc:
        raise SSORequestError("Invalid transport public key") from exc
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise SSORequestError("Unsupported transport public key")
    return key


class RequestEnvelope:
    def __init__(self, public_key):
        self.key = os.urandom(16)
        self.wrapped_key = base64.b64encode(
            public_key.encrypt(base64.b64encode(self.key), rsa_padding.PKCS1v15())
        ).decode("ascii")

    def encrypt(self, value):
        plaintext = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
        padder = padding.PKCS7(128).padder()
        padded = padder.update(plaintext) + padder.finalize()
        cipher = Cipher(algorithms.AES(self.key), modes.ECB()).encryptor()
        return base64.b64encode(cipher.update(padded) + cipher.finalize()).decode(
            "ascii"
        )

    def decode(self, body):
        # The live protocol accepts plain JSON as well as nested encrypted bodies.
        # Bound nesting, and never turn malformed data into a successful response.
        for _ in range(4):
            try:
                value = json.loads(body)
                if isinstance(value, dict):
                    return value
                if isinstance(value, str):
                    body = value
                else:
                    raise SSORequestError("Unexpected ECNU response type")
            except json.JSONDecodeError:
                pass
            try:
                encrypted = base64.b64decode(body, validate=True)
                cipher = Cipher(algorithms.AES(self.key), modes.ECB()).decryptor()
                padded = cipher.update(encrypted) + cipher.finalize()
                unpadder = padding.PKCS7(128).unpadder()
                body = (unpadder.update(padded) + unpadder.finalize()).decode("utf-8")
            except (ValueError, UnicodeError) as exc:
                raise SSORequestError("Invalid encrypted ECNU response") from exc
        raise SSORequestError("ECNU response exceeds supported encryption depth")
