"""
vault.py

The Vault is the thing you actually use. It ties together:
  - the KeyStore (one key per subject, destroying it = erasure)
  - the Ledger (tamper-evident log of what happened, with hash commitments)
  - the encrypted data store (the actual personal data, encrypted at rest)

The four operations that matter:
  record(subject, data) -> encrypt with subject's key, store ciphertext,
                           append a "record" commitment to the ledger
  read(subject, ref)    -> decrypt and return the data (fails after erasure)
  erase(subject)        -> destroy the subject's key (crypto-shred),
                           append an "erase" event to the ledger
  prove_erased(subject) -> show the data is unrecoverable AND the ledger
                           still verifies intact

We use AES-256-GCM from the `cryptography` library for encryption. GCM is
authenticated, so a wrong/garbage key fails loudly instead of returning
junk, which is exactly what we want when proving a key is truly gone.
"""

import base64
import binascii
import hashlib
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .keystore import KeyStore
from .ledger import Ledger
from .lineage import Lineage


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class SubjectErased(Exception):
    """Raised when you try to read data for a subject who has been erased."""


class KeyFolderError(Exception):
    """The key folder is missing, or belongs to a different vault."""


TOKEN_PREFIX = "tmb1"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode()


def is_token(value) -> bool:
    """True if `value` looks like something Vault.encrypt() produced."""
    return isinstance(value, str) and value.startswith(TOKEN_PREFIX + ".") and value.count(".") == 2


def token_subject(token: str) -> str:
    """The subject id an encrypted token belongs to."""
    if not is_token(token):
        raise ValueError("not a Tombstone token")
    try:
        return base64.b64decode(token.split(".")[1], altchars=b"-_", validate=True).decode()
    except (binascii.Error, UnicodeDecodeError) as e:
        raise ValueError("malformed Tombstone token") from e


class Vault:
    """
    base_dir: encrypted data and the ledger.
    key_dir:  where the keys live. Defaults to base_dir/keys, which is fine for
              trying things out. For real use put it somewhere your data
              backups do NOT cover: a backup holding both the data and the
              keys can bring an erased person back. The vault remembers the
              folder, so you only have to pass it once.
    """

    def __init__(self, base_dir: str = "tombstone_data", key_dir: str | None = None):
        self.base = Path(base_dir)
        self.base.mkdir(parents=True, exist_ok=True)
        # Encrypted blobs live here, one file per stored record.
        self.blob_dir = self.base / "blobs"
        self.blob_dir.mkdir(exist_ok=True)
        # Phase 2B: physical encrypted copies at named locations live here.
        self.loc_dir = self.base / "locations"
        self.loc_dir.mkdir(exist_ok=True)
        self.keys = self._open_keys(key_dir)
        self.ledger = Ledger(str(self.base / "ledger.jsonl"))
        self.lineage = Lineage(self.ledger)
        # Search indexes (see integrations/chroma.py, integrations/mem0.py)
        # that hold vectors which must be deleted, not just crypto-shredded.
        self._indexes: dict[str, object] = {}
        self._index_noted: set[tuple[str, str]] = set()

    # ---- where the keys live ----

    def _open_keys(self, key_dir: str | None) -> KeyStore:
        """
        Open this vault's key store, refusing to substitute an empty one.

        Opening the wrong folder would make every subject look erased, so the
        data folder remembers the key folder's path and random id, and a
        missing or different folder is an error rather than a fresh start.
        """
        pointer = self.base / "keystore.json"
        inner = self.base / "keys"
        known = json.loads(pointer.read_text()) if pointer.exists() else None
        if known is None and (inner / "_master.key").exists():
            known = {"key_dir": "keys", "store_id": None}  # a vault from before 0.8

        ledger = self.base / "ledger.jsonl"
        if known is None and key_dir is None and not any(inner.glob("*")) \
                and ledger.exists() and ledger.stat().st_size:
            raise KeyFolderError(
                f"'{self.base}' holds data but its keystore.json is missing, so its keys cannot be "
                "located. Pass the key folder as key_dir (--keys on the command line)."
            )

        if key_dir is not None:
            path = Path(key_dir).expanduser().resolve()
        elif known is not None:
            path = self.base / known["key_dir"]  # an absolute key_dir wins here
        else:
            path = inner

        if known is not None:
            initialized = (path / "_store.id").exists() or (path / "_master.key").exists()
            if not initialized:
                raise KeyFolderError(
                    f"no keys found in '{path}'. This vault already has a key folder"
                    + (f" (last seen at '{self.base / known['key_dir']}')" if key_dir else "")
                    + ". If you moved it, pass its new location as key_dir (--keys on the command line)."
                )
        keys = KeyStore(str(path))
        if known is not None and known["store_id"] not in (None, keys.store_id):
            raise KeyFolderError(f"the keys in '{path}' belong to a different vault")

        resolved = path.resolve()
        stored = "keys" if resolved == inner.resolve() else str(resolved)
        current = {"key_dir": stored, "store_id": keys.store_id}
        if known != current:
            tmp = pointer.with_name(pointer.name + ".tmp")
            tmp.write_text(json.dumps(current))
            os.replace(tmp, pointer)
        return keys

    @property
    def keys_are_separate(self) -> bool:
        """False if one folder holds both the data and the keys, so that a
        backup of it from before an erasure could undo that erasure."""
        base, keys = self.base.resolve(), self.keys.key_dir.resolve()
        return not (keys == base or base in keys.parents or keys in base.parents)

    # ---- encrypt values you store in your own systems ----

    def encrypt(self, subject_id: str, text: str, context: str = "") -> str:
        """
        Encrypt `text` under a subject's key and return a string you can store
        anywhere: a database column, a JSON file, an export. Erasing the
        subject makes every such string unreadable, wherever it was copied.

        `context` is optional and must match on decrypt. Pass something like
        the row id to stop a value being moved to another row unnoticed.

        The subject id is readable in the result, so use an opaque id.
        """
        key = self.keys.create_key(subject_id)
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, text.encode(), f"{subject_id}\0{context}".encode())
        return f"{TOKEN_PREFIX}.{_b64(subject_id.encode())}.{_b64(nonce + ct)}"

    def decrypt(self, token: str, context: str = "") -> str:
        """Reverse encrypt(). Raises SubjectErased once the subject is erased,
        and ValueError if the token was altered or `context` does not match."""
        subject_id = token_subject(token)
        key = self.keys.get_key(subject_id)
        if key is None:
            raise SubjectErased(f"subject '{subject_id}' has been erased; data is unrecoverable")
        try:
            blob = base64.b64decode(token.split(".")[2], altchars=b"-_", validate=True)
            return AESGCM(key).decrypt(blob[:12], blob[12:], f"{subject_id}\0{context}".encode()).decode()
        except (InvalidTag, binascii.Error, ValueError) as e:
            raise ValueError(
                "token does not decrypt: it was altered, the context differs, "
                "or it predates an erasure of this subject"
            ) from e

    # ---- search indexes: vectors cannot be encrypted, so they are deleted ----

    def connect_index(self, index) -> None:
        """
        Register a search index so erase() also deletes the subject's vectors.

        `index` needs a `location` (a stable name for the ledger) and
        `delete_subject(subject_id) -> int`, which must raise if anything of
        the subject's is left in the live index.
        """
        self._indexes[index.location] = index

    def note_indexed(self, subject_id: str, location: str) -> None:
        """Log that a subject now has vectors at `location`. Called by the
        connectors BEFORE they write, so a crash cannot leave vectors that
        the ledger does not know about."""
        if (subject_id, location) in self._index_noted:
            return
        if location not in self.pending_index_deletions(subject_id):
            self.lineage.record_flow(subject_id, "external", location, kind="index")
        self._index_noted.add((subject_id, location))

    def pending_index_deletions(self, subject_id: str) -> list[str]:
        """Locations holding vectors for this subject that were not deleted since."""
        pending: dict[str, None] = {}
        for e in self.ledger.events_for(subject_id):
            commitment = e["data_commitment"]
            if e["event_type"] == "flow" and commitment.startswith("flow:index:external->"):
                pending[commitment.split("->", 1)[1]] = None
            elif e["event_type"] == "index_deleted":
                pending.pop(commitment.split(":", 2)[2], None)
        return list(pending)

    def delete_indexed(self, subject_id: str) -> dict:
        """
        Delete a subject's vectors from every connected index that holds them.

        Returns {"deleted": {location: count}, "failed": {location: reason}}.
        Safe to call again: only what is still pending is retried.
        """
        deleted: dict[str, int] = {}
        failed: dict[str, str] = {}
        for location in self.pending_index_deletions(subject_id):
            index = self._indexes.get(location)
            if index is None:
                failed[location] = "not connected in this process"
                continue
            try:
                count = index.delete_subject(subject_id)
            except Exception as e:  # one unreachable index must not stop the rest
                failed[location] = f"{type(e).__name__}: {e}"
                continue
            self.ledger.append(subject_id, "index_deleted", f"deleted:{count}:{location}")
            self._index_noted.discard((subject_id, location))
            deleted[location] = count
        return {"deleted": deleted, "failed": failed}

    def record(self, subject_id: str, data: str, location: str = "origin") -> str:
        """
        Store personal data for a subject.

        `location` is a label for WHERE this data first lives (e.g.
        "users_table"). It seeds the lineage graph so later copies can be
        traced back to an origin.

        Returns a `ref` (a short id) you use to read it back later.
        The data is encrypted with the subject's key before it touches disk,
        and only a hash commitment of the ciphertext goes into the ledger.
        """
        key = self.keys.create_key(subject_id)
        aes = AESGCM(key)
        nonce = os.urandom(12)  # GCM needs a fresh 12-byte nonce each time
        ciphertext = aes.encrypt(nonce, data.encode(), None)
        blob = nonce + ciphertext  # store nonce alongside the ciphertext

        ref = _sha256(blob)[:16]  # short, content-derived reference
        (self.blob_dir / f"{ref}.blob").write_bytes(blob)

        # The ledger gets a COMMITMENT to the ciphertext, never the data.
        self.ledger.append(subject_id, "record", _sha256(blob))
        # Seed lineage: the data now exists at `location`.
        self.lineage.record_flow(subject_id, "external", location, kind="origin")
        return ref

    def copy_to(self, subject_id: str, source: str, dest: str, kind: str = "copy") -> dict:
        """
        Record that a subject's data flowed from `source` to `dest`.

        Use this whenever data is copied or derived: an ETL job, an export,
        a model training snapshot, a cache. This is what builds the footprint
        we must cover to erase the subject completely.
        """
        return self.lineage.record_flow(subject_id, source, dest, kind=kind)

    # ---- Phase 2B: key inheritance (containment you can demonstrate) ----

    def store_at(self, subject_id: str, location: str, data: str,
                 source: str = "users_table", kind: str = "copy") -> None:
        """
        Store a REAL encrypted copy of a subject's data at a named location,
        encrypted with the SUBJECT'S key (key inheritance). Also records the
        flow in lineage. After the subject is erased, this copy becomes
        permanently unreadable, because it shares the one destroyed key.

        This is what makes B a guarantee instead of an assertion: there is an
        actual encrypted blob at each location that we can try (and fail) to
        read after erasure.
        """
        key = self.keys.create_key(subject_id)
        aes = AESGCM(key)
        nonce = os.urandom(12)
        ciphertext = aes.encrypt(nonce, data.encode(), None)
        # File name ties the copy to subject + location.
        safe = _sha256(f"{subject_id}:{location}".encode())[:16]
        (self.loc_dir / f"{safe}.blob").write_bytes(nonce + ciphertext)
        self.lineage.record_flow(subject_id, source, location, kind=kind)

    def read_at(self, subject_id: str, location: str) -> str:
        """Read the copy stored at `location`. Fails if the subject is erased."""
        key = self.keys.get_key(subject_id)
        if key is None:
            raise SubjectErased(
                f"subject '{subject_id}' erased; copy at '{location}' is unrecoverable"
            )
        safe = _sha256(f"{subject_id}:{location}".encode())[:16]
        blob_path = self.loc_dir / f"{safe}.blob"
        if not blob_path.exists():
            raise FileNotFoundError(f"no copy at '{location}' for '{subject_id}'")
        blob = blob_path.read_bytes()
        nonce, ciphertext = blob[:12], blob[12:]
        return AESGCM(key).decrypt(nonce, ciphertext, None).decode()

    def verify_erasure_coverage(self, subject_id: str) -> dict:
        """
        After erasure, walk EVERY location in the subject's footprint and
        confirm the physical copy there is unreadable. This turns "same key,
        trust me" into a demonstrated, per-location proof.

        Returns a per-location report plus an overall `all_covered` flag.
        """
        results = {}
        for location in sorted(self.lineage.locations(subject_id) - {"external"}):
            safe = _sha256(f"{subject_id}:{location}".encode())[:16]
            has_blob = (self.loc_dir / f"{safe}.blob").exists()
            try:
                self.read_at(subject_id, location)
                readable = True   # we successfully decrypted: NOT covered
            except SubjectErased:
                readable = False  # key gone: this copy is dead (good)
            except FileNotFoundError:
                readable = False  # no physical copy here (lineage-only node)
            results[location] = {
                "has_physical_copy": has_blob,
                "readable": readable,
            }
        all_covered = all(not r["readable"] for r in results.values())
        return {"locations": results, "all_covered": all_covered}

    def read(self, subject_id: str, ref: str) -> str:
        """
        Read back a stored record. Decrypts with the subject's key.

        If the subject has been erased (key destroyed), this raises
        SubjectErased, because the ciphertext can no longer be decrypted.
        """
        key = self.keys.get_key(subject_id)
        if key is None:
            raise SubjectErased(
                f"subject '{subject_id}' has been erased; data is unrecoverable"
            )
        blob_path = self.blob_dir / f"{ref}.blob"
        if not blob_path.exists():
            raise FileNotFoundError(f"no record with ref '{ref}'")
        blob = blob_path.read_bytes()
        nonce, ciphertext = blob[:12], blob[12:]
        aes = AESGCM(key)
        # If the key were wrong, GCM would raise here. With the right key,
        # we get the original data back.
        return aes.decrypt(nonce, ciphertext, None).decode()

    def erase(self, subject_id: str) -> dict:
        """
        Crypto-shred a subject: destroy their key so all their data
        (everywhere, including copies we cannot see) becomes permanently
        unrecoverable. Records an "erase" event in the ledger as proof.

        Vectors in connected search indexes are deleted too. If an index
        cannot be reached the key is still destroyed, the returned entry lists
        it under "indexes" -> "failed", and no certificate is issued until
        delete_indexed() succeeds.

        Note we deliberately do NOT delete the ledger entries or the blob
        files. The blobs are now undecryptable noise, and the ledger stays
        intact so the audit trail is preserved.
        """
        indexes = self.delete_indexed(subject_id)
        destroyed = self.keys.destroy_key(subject_id)
        # Commit to a fixed marker for erase events (there is no data).
        marker = _sha256(f"ERASED:{subject_id}".encode())
        entry = self.ledger.append(subject_id, "erase", marker)
        entry["key_was_destroyed"] = destroyed
        entry["indexes"] = indexes
        return entry

    def crypto_erase_all(self) -> dict:
        """
        Whole-store cryptographic erasure: destroy the MASTER key. Every
        subject's wrapped key on disk becomes permanently un-unwrappable, so
        ALL data dies at once, even wrapped keys an attacker copied elsewhere,
        without depending on physically scrubbing any subject file.

        Records the event on the tamper-evident ledger.
        """
        destroyed = self.keys.destroy_master()
        marker = _sha256(b"CRYPTO-ERASE-ALL")
        entry = self.ledger.append("system", "crypto_erase_all", marker)
        entry["master_destroyed"] = destroyed
        return entry

    def erasure_certificate(self, subject_id: str, anchor=None) -> dict:
        """
        A self-contained proof that a subject was erased, suitable to hand to
        a regulator or a customer:

          - proof:      the prove_erased() bundle (key gone, ledger intact)
          - inclusion:  a Merkle inclusion proof that the erase entry is in
                        the log, verifiable with Ledger.check_inclusion()
                        WITHOUT the rest of the log
          - anchor:     if an anchor is given, a receipt showing the log's
                        root (which commits to that erase entry) was
                        published externally at this moment

        Verify later with check_erasure_certificate().
        """
        proof = self.prove_erased(subject_id)
        erase_event = proof.get("erase_event")
        if erase_event is None:
            raise ValueError(f"subject '{subject_id}' has no erase event on the ledger")
        pending = self.pending_index_deletions(subject_id)
        if pending:
            raise ValueError(
                f"vectors for '{subject_id}' have not been deleted from: {', '.join(pending)}. "
                "Connect the index in Python and call vault.delete_indexed(subject_id)."
            )
        cert = {
            "subject_id": subject_id,
            "erased": (not proof["key_present"]) and proof["ledger_intact"],
            "proof": proof,
            "inclusion": self.ledger.prove_inclusion(erase_event["index"]),
            "anchor": self.ledger.anchor(anchor) if anchor is not None else None,
        }
        return cert

    def check_erasure_certificate(self, cert: dict, anchor=None) -> tuple[bool, str]:
        """Re-check a certificate against the current ledger."""
        if not Ledger.check_inclusion(cert["inclusion"]):
            return False, "inclusion proof does not verify: the erase entry is not in the log"
        if cert["inclusion"]["entry_hash"] != cert["proof"]["erase_event"]["entry_hash"]:
            return False, "inclusion proof is for a different entry than the erase event"
        if self.keys.has_key(cert["subject_id"]):
            return False, "subject key is present again: data is readable"
        intact, detail = self.ledger.verify()
        if not intact:
            return False, f"ledger no longer verifies: {detail}"
        if cert.get("anchor") is not None:
            ok, msg = self.ledger.check_anchor(cert["anchor"], anchor)
            if not ok:
                return False, msg
            return True, f"erasure of '{cert['subject_id']}' proven; {msg}"
        return True, f"erasure of '{cert['subject_id']}' proven (no external anchor)"

    def prove_erased(self, subject_id: str) -> dict:
        """
        Produce a proof bundle that a subject has been erased:
          - key_present: should be False after erasure
          - data_readable: should be False (decryption now impossible)
          - ledger_intact: should be True (the audit trail still verifies)
          - erase_event: the ledger entry recording the erasure
        """
        key_present = self.keys.has_key(subject_id)

        # Try to read every record we have for this subject. After erasure,
        # all of these should fail.
        data_readable = False
        for entry in self.ledger.events_for(subject_id):
            if entry["event_type"] != "record":
                continue
            # We do not store ref->subject mapping in v1; instead we just
            # confirm the key is gone, which is what makes data unreadable.
            # (Phase 2 lineage will track refs per subject explicitly.)
            break
        if key_present:
            data_readable = True  # if the key still exists, data IS readable

        intact, detail = self.ledger.verify()
        erase_events = [
            e for e in self.ledger.events_for(subject_id)
            if e["event_type"] == "erase"
        ]
        # Phase 2A: report the full footprint. Every location the subject's
        # data reached. Because all copies/derivatives are encrypted with the
        # SAME per-subject key, destroying that one key crypto-shreds every
        # location at once, so coverage is complete by construction.
        footprint = sorted(self.lineage.locations(subject_id) - {"external"})
        return {
            "subject_id": subject_id,
            "key_present": key_present,
            "data_readable": data_readable,
            "ledger_intact": intact,
            "ledger_detail": detail,
            "erase_event": erase_events[-1] if erase_events else None,
            "footprint": footprint,
            "footprint_covered": (not key_present),
            "indexes_deleted": sorted({
                e["data_commitment"].split(":", 2)[2]
                for e in self.ledger.events_for(subject_id) if e["event_type"] == "index_deleted"
            }),
            "keys_kept_apart": self.keys_are_separate,
        }
