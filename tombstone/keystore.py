"""
keystore.py  -  Envelope-encryption key store (v0.4 hardening).

THE PROBLEM WITH THE OLD DESIGN
The first version stored each subject key as raw bytes on disk, and "erase"
overwrote and deleted that file. On modern SSDs that is NOT a guarantee:
wear-leveling means the controller may keep the old bytes physically present
somewhere you cannot reach or scrub. So erasure secretly depended on the disk
cooperating. That is a real soft spot in a tool whose whole job is erasure.

THE FIX: ENVELOPE ENCRYPTION
We never store a usable subject key in the clear. Instead:

  - There is ONE master key (stored once).
  - Each subject key is generated, then WRAPPED (encrypted) under the master
    key. Only the wrapped form touches disk.
  - To use a subject key, we unwrap it in memory with the master key.

Two ways to erase, neither depending on physically scrubbing the disk:

  1. Erase ONE subject: destroy their wrapped key. Without it there is nothing
     to unwrap, so their data is unrecoverable.

  2. Erase EVERYONE at once: destroy the MASTER key. Every subject key on disk
     becomes ciphertext that can never be unwrapped, so ALL data dies at once,
     even copies of wrapped keys an attacker squirreled away.

BACKUPS
Destroying a key only counts if no copy of the key survives. Keep the key
folder OUT of the folder you back up with your data (Vault(..., key_dir=...)).
If you back up the keys as well, expire those backups quickly: restoring an
old key backup next to an old data backup brings an erased person back.

HONEST LIMIT (documented, not hidden)
The master key here lives in a local file. Truly hardened, it belongs in a
KMS/HSM that performs and attests its own destruction. This module makes the
DESIGN correct; a KMS integration makes the DEPLOYMENT hardened. The
wrap/unwrap interface is exactly what a KMS would slot into.
"""

import hashlib
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class MasterKeyDestroyed(Exception):
    """Raised when the master key is gone, so no subject key can be unwrapped."""


class KeyStore:
    """Per-subject keys, wrapped under a master key (envelope encryption)."""

    def __init__(self, key_dir: str = ".tombstone_keys"):
        self.key_dir = Path(key_dir)
        self.key_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._master_path = self.key_dir / "_master.key"
        # A random id marks this folder as an initialized key store. It lets a
        # vault detect that it was pointed at the wrong folder, and it is why a
        # destroyed master key stays destroyed: a new master is only ever
        # created for a folder that has never been a key store.
        self._id_path = self.key_dir / "_store.id"
        if not self._id_path.exists():
            if not self._master_path.exists() and not any(self.key_dir.glob("*.key")):
                self._write_private(self._master_path, secrets.token_bytes(32))
            self._write_private(self._id_path, secrets.token_hex(16).encode())
        self.store_id = self._id_path.read_text().strip()

    # ---- master key handling ----

    def _master(self) -> bytes:
        if not self._master_path.exists():
            raise MasterKeyDestroyed(
                "master key destroyed; no subject data can be decrypted"
            )
        return self._master_path.read_bytes()

    def destroy_master(self) -> bool:
        """Crypto-erase the ENTIRE store by destroying the master key."""
        if not self._master_path.exists():
            return False
        self._secure_unlink(self._master_path)
        return True

    # ---- per-subject keys (wrapped) ----

    def _key_path(self, subject_id: str) -> Path:
        # Hashed, so two different ids can never land on the same file.
        name = hashlib.sha256(subject_id.encode()).hexdigest()
        return self.key_dir / f"{name}.key"

    def _legacy_path(self, subject_id: str) -> Path | None:
        """Where versions before 0.8 kept this key. Those names dropped
        punctuation, so "user.1" and "user1" shared a file. Still read (and
        destroyed) if present, never created."""
        safe = "".join(c for c in subject_id if c.isalnum() or c in "-_")
        return None if safe == "_master" else self.key_dir / f"{safe}.key"

    def _find(self, subject_id: str) -> Path | None:
        """The existing key file for a subject, or None."""
        for path in (self._key_path(subject_id), self._legacy_path(subject_id)):
            if path is not None and path.exists():
                return path
        return None

    def _wrap(self, plaintext_key: bytes) -> bytes:
        aes = AESGCM(self._master())
        nonce = os.urandom(12)
        return nonce + aes.encrypt(nonce, plaintext_key, None)

    def _unwrap(self, wrapped: bytes) -> bytes:
        aes = AESGCM(self._master())
        nonce, ct = wrapped[:12], wrapped[12:]
        return aes.decrypt(nonce, ct, None)

    def create_key(self, subject_id: str) -> bytes:
        """Make/fetch a subject key. Only the WRAPPED form is ever on disk."""
        path = self._find(subject_id)
        if path is not None:
            return self._unwrap(path.read_bytes())
        key = secrets.token_bytes(32)
        self._write_private(self._key_path(subject_id), self._wrap(key))
        return key

    def get_key(self, subject_id: str) -> bytes | None:
        """Usable key, or None if the subject OR the master key is gone."""
        path = self._find(subject_id)
        if path is None:
            return None
        try:
            return self._unwrap(path.read_bytes())
        except MasterKeyDestroyed:
            return None

    def destroy_key(self, subject_id: str) -> bool:
        """Erase ONE subject: destroy their wrapped key."""
        destroyed = False
        while (path := self._find(subject_id)) is not None:
            self._secure_unlink(path)
            destroyed = True
        return destroyed

    def has_key(self, subject_id: str) -> bool:
        return self._find(subject_id) is not None and self._master_path.exists()

    # ---- helpers ----

    @staticmethod
    def _write_private(path: Path, data: bytes) -> None:
        """Create a file only its owner can read. Written to a temporary name
        first, so a crash cannot leave a half-written key behind."""
        tmp = path.with_name(path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)

    @staticmethod
    def _secure_unlink(path: Path) -> None:
        """Overwrite with random bytes, fsync, then delete. Defense in depth."""
        size = path.stat().st_size
        with open(path, "wb") as f:
            f.write(secrets.token_bytes(size))
            f.flush()
            os.fsync(f.fileno())
        path.unlink()
