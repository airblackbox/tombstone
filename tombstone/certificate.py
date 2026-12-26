"""
certificate.py  -  check an erasure certificate WITHOUT access to the issuer.

A certificate (from Vault.erasure_certificate) is meant to be handed to someone
outside the company: an auditor, a regulator, the person who asked to be
forgotten. This module lets that person check it with nothing but the file:

  1. the erase event is well formed and its hash matches its contents
  2. a Merkle inclusion proof shows that exact event is in the issuer's log
  3. (if anchored in Rekor) the log root that proof leads to was published in
     Sigstore's public transparency log, fetched and signature-checked live

What it CANNOT tell an outsider: whether the issuer encrypted every copy of
the data with Tombstone in the first place. The certificate proves the key
was destroyed and the record of that cannot be quietly rewritten; it does not
prove that no unencrypted copy exists elsewhere. Say so when you hand it over.

    from tombstone.certificate import verify_certificate
    report = verify_certificate(json.load(open("cert.json")))
    report["ok"]        # False if any check failed
    report["checks"]    # list of {"name", "status", "detail"}

status is "pass", "fail", or "warn" (a limitation worth knowing, not a failure).
"""

import base64
import hashlib
import re
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .anchor import REKOR_PUBLIC_URL, RekorAnchor, AnchorError, key_fingerprint, statement_bytes
from .ledger import Ledger

PASS, FAIL, WARN = "pass", "fail", "warn"


def _check(checks, name, status, detail):
    checks.append({"name": name, "status": status, "detail": detail})
    return status != FAIL


def _when(ts) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(float(ts)))
    except (TypeError, ValueError, OverflowError):
        return "unknown time"


def normalize_fingerprint(value: str) -> str:
    """Accept a fingerprint with spaces, colons, capitals or a sha256: prefix.
    The whole value is required: a shortened one can be forged."""
    fp = re.sub(r"[\s:]", "", value.lower().removeprefix("sha256:"))
    if not re.fullmatch(r"[0-9a-f]{64}", fp):
        raise ValueError("a key fingerprint is 64 hexadecimal characters")
    return fp


def _check_signer(receipt, expected: str) -> tuple[bool, str]:
    """Is the anchored log root signed by the key the verifier expects?"""
    if not isinstance(receipt, dict) or not isinstance(receipt.get("anchor"), dict):
        return False, "the certificate has no Rekor anchor, so nothing in it is signed"
    inner = receipt["anchor"]
    try:
        actual = key_fingerprint(inner["public_key_pem"])
        if actual != expected:
            return False, f"signed by a different key: {actual}"
        serialization.load_pem_public_key(inner["public_key_pem"].encode()).verify(
            base64.b64decode(inner["signature_b64"]),
            statement_bytes(receipt["size"], receipt["root"]),
            ec.ECDSA(hashes.SHA256()),
        )
    except Exception:  # untrusted input: missing, malformed or forged
        return False, "the signature does not verify under the expected key"
    return True, "the log root is signed by the key you expected"


def verify_certificate(cert: dict, online: bool = True, rekor_url: str = REKOR_PUBLIC_URL,
                       transport=None, expect_key: str | None = None) -> dict:
    """Check a certificate on its own. See the module docstring for scope.

    online:     fetch the Rekor entry and check it live (default). With False,
                the anchor is only checked for consistency with the proof.
    rekor_url:  the transparency log you trust. A receipt that points anywhere
                else is rejected, so a forged certificate cannot send you to a
                look-alike log it controls.
    expect_key: the issuer's key fingerprint, obtained from them directly (their
                website, a contract). Without it the checks show that SOMEONE
                published this log root, not that a particular company did.
    transport:  swap the HTTP layer (tests).
    """
    checks: list[dict] = []

    # 1. Shape -------------------------------------------------------------
    if not isinstance(cert, dict):
        _check(checks, "format", FAIL, "certificate is not a JSON object")
        return {"ok": False, "subject_id": None, "checks": checks}
    subject = cert.get("subject_id")
    proof = cert.get("proof") if isinstance(cert.get("proof"), dict) else {}
    event = proof.get("erase_event")
    inclusion = cert.get("inclusion")
    if not isinstance(subject, str) or not isinstance(event, dict) or not isinstance(inclusion, dict):
        _check(checks, "format", FAIL,
               "missing subject_id, proof.erase_event or inclusion: not a Tombstone erasure certificate")
        return {"ok": False, "subject_id": subject, "checks": checks}

    # 2. The erase event itself ---------------------------------------------
    try:
        recomputed = Ledger.compute_entry_hash(event)
    except Exception:  # untrusted input: any malformed field is a failure, never a crash
        recomputed = None
    expected_marker = hashlib.sha256(f"ERASED:{subject}".encode()).hexdigest()
    if recomputed is None:
        _check(checks, "erase event", FAIL, "erase event is missing fields")
    elif recomputed != event.get("entry_hash"):
        _check(checks, "erase event", FAIL, "erase event was edited after it was logged (hash mismatch)")
    elif event.get("event_type") != "erase":
        _check(checks, "erase event", FAIL, f"event is '{event.get('event_type')}', not an erasure")
    elif event.get("subject_id") != subject:
        _check(checks, "erase event", FAIL,
               f"event is about '{event.get('subject_id')}', certificate claims '{subject}'")
    elif event.get("data_commitment") != expected_marker:
        _check(checks, "erase event", FAIL, "erase event does not commit to this subject's erasure marker")
    else:
        _check(checks, "erase event", PASS,
               f"'{subject}' erased at {_when(event.get('timestamp'))} (log entry #{event.get('index')})")

    # 3. Inclusion proof ----------------------------------------------------
    try:
        included = Ledger.check_inclusion(inclusion) is True
    except Exception:
        included = False
    if not included:
        _check(checks, "inclusion proof", FAIL, "the Merkle proof does not verify")
    elif inclusion.get("entry_hash") != event.get("entry_hash") or inclusion.get("index") != event.get("index"):
        _check(checks, "inclusion proof", FAIL, "the Merkle proof is for a different log entry")
    else:
        _check(checks, "inclusion proof", PASS,
               f"entry #{inclusion['index']} is in a log of {inclusion['size']} entries "
               f"with root {str(inclusion['root'])[:16]}...")

    # 4. What the issuer reported at the time -------------------------------
    if proof.get("key_present") is False and proof.get("ledger_intact") is True and cert.get("erased") is True:
        _check(checks, "issuer report", PASS,
               "issuer reported the key destroyed and its ledger intact "
               "(self-reported: re-check with --data if you hold the ledger)")
    else:
        _check(checks, "issuer report", FAIL,
               "the certificate itself says the key was present or the ledger was not intact")

    if proof.get("indexes_deleted"):
        _check(checks, "search indexes", PASS,
               f"issuer reported vectors deleted from {proof['indexes_deleted']} (self-reported). "
               "Older backups of an index can still hold its embedding numbers.")
    if proof.get("keys_kept_apart") is True:
        _check(checks, "key storage", PASS,
               "issuer reported keys kept in a separate folder from the data (self-reported)")
    else:
        _check(checks, "key storage", WARN,
               "keys were not kept apart from the data: restoring a backup of that folder from "
               "before the erasure would bring the data back")

    # 5. External anchor ----------------------------------------------------
    receipt = cert.get("anchor")
    if receipt is None:
        _check(checks, "external anchor", WARN,
               "none: this shows the issuer's log contains the erasure, but not that the log "
               "was never rewritten. Issue certificates with an anchor for independent proof.")
    elif not isinstance(receipt, dict) or not isinstance(receipt.get("anchor"), dict):
        _check(checks, "external anchor", FAIL, "anchor receipt is malformed")
    elif receipt.get("size") != inclusion.get("size") or receipt.get("root") != inclusion.get("root"):
        _check(checks, "external anchor", FAIL,
               "the anchored log root is not the root the inclusion proof leads to")
    else:
        inner = receipt["anchor"]
        provider = inner.get("provider")
        if provider == "local" or inner.get("independent") is False:
            _check(checks, "external anchor", WARN,
                   "local anchor only: it is not independent and proves nothing to a third party")
        elif provider != "rekor":
            _check(checks, "external anchor", FAIL, f"unknown anchor provider '{provider}'")
        elif str(inner.get("url", "")).rstrip("/") != rekor_url.rstrip("/"):
            _check(checks, "external anchor", FAIL,
                   f"receipt points to {inner.get('url')!r}, not {rekor_url!r}. "
                   "If you trust that log, re-run with --rekor-url.")
        elif not online:
            _check(checks, "external anchor", WARN,
                   f"Rekor log index {inner.get('log_index')} not checked (offline mode)")
        else:
            try:
                ok, msg, facts = RekorAnchor(rekor_url, key_path=None, transport=transport).verify_entry(
                    receipt["size"], receipt["root"], inner)
            except AnchorError as e:
                ok, msg, facts = False, str(e), {}
            except Exception as e:  # malformed receipt fields
                ok, msg, facts = False, f"anchor receipt could not be checked: {e}", {}
            if ok:
                key_fp = key_fingerprint(facts["public_key_pem"])
                _check(checks, "external anchor", PASS,
                       f"{msg}, published {_when(facts.get('integrated_time'))} "
                       f"(signing key fingerprint {key_fp})")
            else:
                _check(checks, "external anchor", FAIL, msg)

    # 6. Who signed it -------------------------------------------------------
    if expect_key is not None:
        try:
            signed, msg = _check_signer(receipt, normalize_fingerprint(expect_key))
        except ValueError as e:
            signed, msg = False, str(e)
        _check(checks, "signer", PASS if signed else FAIL, msg)

    ok = all(c["status"] != FAIL for c in checks)
    return {"ok": ok, "subject_id": subject, "checks": checks}
