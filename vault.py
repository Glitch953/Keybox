"""Encryption and the password file. No UI code here.

File layout:  magic (4) | salt (16) | nonce (12) | AES-GCM ciphertext

The key comes from the master password through scrypt. The master password
itself is never stored anywhere.
"""

import hashlib
import json
import os
import secrets
import string
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"KBX1"
SALT_LEN = 16
NONCE_LEN = 12
MIN_MASTER = 10
SYMBOLS = "!@#$%^&*()-_=+?"

DEFAULT_PATH = Path.home() / ".keybox.vault"


class WrongPassword(Exception):
    """Wrong master password, or the file was damaged. GCM can't tell which."""


def derive_key(password, salt):
    # slow and memory hungry on purpose, makes guessing expensive
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**17,
        r=8,
        p=1,
        maxmem=256 * 1024 * 1024,
        dklen=32,
    )


def generate_password(length=20, symbols=True):
    if length < 8:
        raise ValueError("Use at least 8 characters")
    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        groups.append(SYMBOLS)
    alphabet = "".join(groups)
    # secrets, not random: random is predictable
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in group for c in password) for group in groups):
            return password


class Vault:
    def __init__(self, path, key, salt, entries):
        self.path = Path(path)
        self.key = key
        self.salt = salt
        self.entries = entries  # {site: {"username": ..., "password": ...}}

    @classmethod
    def create(cls, password, path=DEFAULT_PATH):
        if len(password) < MIN_MASTER:
            raise ValueError(f"Master password needs at least {MIN_MASTER} characters")
        if Path(path).exists():
            raise FileExistsError("A vault already exists here")
        salt = os.urandom(SALT_LEN)
        vault = cls(path, derive_key(password, salt), salt, {})
        vault.save()
        return vault

    @classmethod
    def open(cls, password, path=DEFAULT_PATH):
        data = Path(path).read_bytes()
        header = len(MAGIC) + SALT_LEN
        if len(data) < header + NONCE_LEN + 16 or not data.startswith(MAGIC):
            raise ValueError("This is not a Keybox vault")

        salt = data[len(MAGIC):header]
        nonce = data[header:header + NONCE_LEN]
        key = derive_key(password, salt)
        try:
            plain = AESGCM(key).decrypt(nonce, data[header + NONCE_LEN:], data[:header])
        except InvalidTag:
            raise WrongPassword("Wrong password (or the file is damaged)") from None
        return cls(path, key, salt, json.loads(plain))

    def save(self):
        header = MAGIC + self.salt
        nonce = os.urandom(NONCE_LEN)  # must be new on every save
        plain = json.dumps(self.entries).encode("utf-8")
        blob = header + nonce + AESGCM(self.key).encrypt(nonce, plain, header)

        # write to a temp file first, so a crash can't leave half a vault
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".keybox-")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(blob)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)

    def put(self, site, username, password):
        site = site.strip()
        if not site or not password:
            raise ValueError("Site and password are required")
        self.entries[site] = {"username": username.strip(), "password": password}
        self.save()

    def delete(self, site):
        if self.entries.pop(site, None) is not None:
            self.save()

    def search(self, text=""):
        text = text.lower()
        return sorted((s for s in self.entries if text in s.lower()), key=str.lower)
