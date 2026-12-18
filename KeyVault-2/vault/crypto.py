"""Version 1 of the on-disk format. KDF settings are part of that format."""

import secrets
import string

from argon2.low_level import Type, hash_secret_raw
from Cryptodome.Cipher import AES


def wrapping_key(password: str, salt: bytes) -> bytes:
    return hash_secret_raw(
        password.encode("utf-8"),
        salt,
        time_cost=3,
        memory_cost=65536,
        parallelism=1,
        hash_len=32,
        type=Type.ID,
        version=19,
    )


def seal(key: bytes, data: bytes, context: str) -> bytes:
    nonce = secrets.token_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=16)
    cipher.update(context.encode())
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return nonce + ciphertext + tag


def unseal(key: bytes, blob: bytes, context: str) -> bytes:
    if not isinstance(blob, bytes) or len(blob) < 28:
        raise ValueError("Incomplete encrypted record")
    cipher = AES.new(key, AES.MODE_GCM, nonce=blob[:12], mac_len=16)
    cipher.update(context.encode())
    return cipher.decrypt_and_verify(blob[12:-16], blob[-16:])


def generate(length: int, symbols: bool) -> str:
    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        groups.append("!#$%&*+-=?@^_~")
    alphabet = "".join(groups)
    while True:
        candidate = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(char in group for char in candidate) for group in groups):
            return candidate
