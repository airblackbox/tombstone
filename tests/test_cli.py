"""The `tombstone` command and the standalone certificate verifier.

The verifier is what an outsider runs, so most of these tests hand it a
certificate that was tampered with in one specific way and expect a FAIL."""
import copy
import json
from pathlib import Path

import pytest

import tombstone.anchor as anchor_mod
from tombstone import Vault, RekorAnchor, AnchorError, verify_certificate
from tombstone.cli import main

from test_anchor import FakeRekor


@pytest.fixture
def data(tmp_path):
    """A vault with one person's data spread across two locations."""
    d = tmp_path / "tombstone_data"
    v = Vault(str(d), key_dir=str(tmp_path / "keys"))
    v.record("jose", "Jose Rios, jose@example.com", location="users_table")
    v.store_at("jose", "vector_store", "Jose profile")
    return d


@pytest.fixture
def fake_rekor(monkeypatch):
    fake = FakeRekor()
    monkeypatch.setattr(anchor_mod, "_default_transport", fake)
    return fake


def _run(capsys, *argv):
    code = main([str(a) for a in argv])
    out = capsys.readouterr()
    return code, out.out + out.err


def _statuses(report):
    return {c["name"]: c["status"] for c in report["checks"]}


def _anchored_cert(data, fake_rekor):
    v = Vault(str(data))
    v.erase("jose")
    return v.erasure_certificate("jose", anchor=RekorAnchor(key_path=str(data / "k.pem")))


# ---- the command --------------------------------------------------------------

def test_forget_certificate_verify_flow(data, tmp_path, capsys):
    code, out = _run(capsys, "forget", "jose", "--data", data)
    assert code == 0 and "key destroyed" in out and "vector_store" in out

    code, out = _run(capsys, "forget", "jose", "--data", data)
    assert code == 0 and "already erased" in out

    cert = tmp_path / "cert.json"
    code, out = _run(capsys, "certificate", "jose", "--data", data, "-o", cert)
    assert code == 0 and cert.exists()

    code, out = _run(capsys, "verify", cert)
    assert code == 0 and "VERIFIED, with warnings" in out and "[WARN] external anchor" in out

    # No independent anchor, so --strict refuses it.
    code, out = _run(capsys, "verify", cert, "--strict")
    assert code == 1 and "NOT VERIFIED (--strict)" in out

    code, out = _run(capsys, "verify", cert, "--data", data, "--json")
    report = json.loads(out)
    assert code == 0 and report["ok"] and _statuses(report)["issuer's ledger"] == "pass"


def test_forget_unknown_subject_is_refused(data, capsys):
    code, out = _run(capsys, "forget", "nobody", "--data", data)
    assert code == 1 and "nothing has been recorded" in out


def test_certificate_before_forget_is_refused(data, capsys):
    code, out = _run(capsys, "certificate", "jose", "--data", data)
    assert code == 1 and "has not been erased" in out


def test_missing_data_folder_is_not_silently_created(tmp_path, capsys):
    missing = tmp_path / "nope"
    code, out = _run(capsys, "forget", "jose", "--data", missing)
    assert code == 1 and "no Tombstone data" in out
    assert not missing.exists()


def test_verify_rejects_garbage(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("not json")
    assert _run(capsys, "verify", bad)[0] == 1
    bad.write_text('{"hello": "world"}')
    code, out = _run(capsys, "verify", bad)
    assert code == 1 and "not a Tombstone erasure certificate" in out
    assert _run(capsys, "verify", tmp_path / "missing.json")[0] == 1


def test_no_command_prints_help(capsys):
    code, out = _run(capsys)
    assert code == 2 and "forget" in out and "verify" in out


def test_rekor_anchored_certificate_passes_strict(data, tmp_path, fake_rekor, capsys):
    assert _run(capsys, "forget", "jose", "--data", data)[0] == 0
    cert = tmp_path / "cert.json"
    code, out = _run(capsys, "certificate", "jose", "--data", data, "--anchor", "rekor", "-o", cert)
    assert code == 0 and "search.sigstore.dev" in out
    assert (data / "anchor_key.pem").exists()

    code, out = _run(capsys, "verify", cert, "--strict")
    assert code == 0 and "VERIFIED." in out and "anchored in rekor at log index 100" in out

    code, out = _run(capsys, "verify", cert, "--offline")
    assert code == 0 and "not checked (offline mode)" in out


def test_verify_with_data_catches_rewritten_ledger(data, tmp_path, capsys):
    assert _run(capsys, "forget", "jose", "--data", data)[0] == 0
    cert = tmp_path / "cert.json"
    assert _run(capsys, "certificate", "jose", "--data", data, "-o", cert)[0] == 0
    ledger = data / "ledger.jsonl"
    lines = ledger.read_text().splitlines()
    first = json.loads(lines[0]); first["subject_id"] = "someone-else"; lines[0] = json.dumps(first)
    ledger.write_text("\n".join(lines) + "\n")
    code, out = _run(capsys, "verify", cert, "--data", data)
    assert code == 1 and "[FAIL] issuer's ledger" in out


# ---- the standalone verifier: one tamper at a time ----------------------------

def test_untampered_anchored_certificate_all_pass(data, fake_rekor):
    report = verify_certificate(_anchored_cert(data, fake_rekor))
    assert report["ok"]
    assert set(_statuses(report).values()) == {"pass"}


@pytest.mark.parametrize("tamper, failing", [
    (lambda c: c.update(subject_id="maria"), "erase event"),
    (lambda c: c["proof"]["erase_event"].update(timestamp=1.0), "erase event"),
    (lambda c: c["proof"]["erase_event"].update(event_type="record"), "erase event"),
    (lambda c: c["inclusion"]["proof"].__setitem__(0, "00" * 32), "inclusion proof"),
    (lambda c: c["inclusion"].update(index=0), "inclusion proof"),
    (lambda c: c["proof"].update(key_present=True), "issuer report"),
    (lambda c: c["anchor"].update(root="ab" * 32), "external anchor"),
    (lambda c: c["anchor"]["anchor"].update(url="https://rekor.evil.example"), "external anchor"),
    (lambda c: c["anchor"]["anchor"].update(uuid="does-not-exist"), "external anchor"),
])
def test_tampered_certificate_fails(data, fake_rekor, tamper, failing):
    bad = copy.deepcopy(_anchored_cert(data, fake_rekor))
    tamper(bad)
    report = verify_certificate(bad)
    assert not report["ok"]
    assert _statuses(report)[failing] == "fail", report


def test_receipt_claiming_a_different_signer_fails(data, fake_rekor, tmp_path):
    bad = _anchored_cert(data, fake_rekor)
    other = RekorAnchor(key_path=str(tmp_path / "other.pem"), transport=fake_rekor)
    bad["anchor"]["anchor"]["public_key_pem"] = other.public_key_pem().decode()
    report = verify_certificate(bad)
    assert _statuses(report)["external anchor"] == "fail"
    assert "not the one recorded in rekor" in report["checks"][-1]["detail"]


def test_verifier_trusts_only_the_rekor_url_it_was_given(data, fake_rekor):
    cert = _anchored_cert(data, fake_rekor)
    report = verify_certificate(cert, rekor_url="https://my-private-rekor.example")
    assert not report["ok"] and "re-run with --rekor-url" in report["checks"][-1]["detail"]


def test_verify_only_rekor_client_makes_no_key(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    client = RekorAnchor(key_path=None)
    assert list(tmp_path.iterdir()) == []
    with pytest.raises(AnchorError):
        client.publish(1, "00" * 32)


@pytest.mark.parametrize("junk", [None, [], "x", 5, {"subject_id": "x", "proof": 5, "inclusion": {}},
                                  {"subject_id": "x", "proof": {"erase_event": {}}, "inclusion": {"index": "a"}}])
def test_malformed_certificates_fail_cleanly(junk):
    report = verify_certificate(junk)
    assert report["ok"] is False


# ---- who signed it, and where the keys were -------------------------------------

def test_expect_key_pins_the_issuer(data, tmp_path, fake_rekor, capsys):
    cert = tmp_path / "cert.json"
    assert _run(capsys, "fingerprint", "--data", data)[0] == 1  # no key yet
    _run(capsys, "forget", "jose", "--data", data)
    _run(capsys, "certificate", "jose", "--data", data, "--anchor", "rekor", "-o", cert)
    assert main(["fingerprint", "--data", str(data)]) == 0
    fp = capsys.readouterr().out.strip()

    code, out = _run(capsys, "verify", cert, "--strict", "--expect-key", fp.upper())
    assert code == 0 and "[PASS] signer" in out and fp in out
    code, out = _run(capsys, "verify", cert, "--expect-key", "ab" * 32)
    assert code == 1 and "signed by a different key" in out
    # A shortened fingerprint is easy to forge, so it is refused outright.
    with pytest.raises(SystemExit):
        main(["verify", str(cert), "--expect-key", fp[:16]])


def test_expect_key_catches_a_borrowed_key_and_a_missing_anchor(data, fake_rekor):
    from tombstone.anchor import key_fingerprint
    cert = _anchored_cert(data, fake_rekor)
    fp = key_fingerprint(cert["anchor"]["anchor"]["public_key_pem"])
    assert verify_certificate(cert, online=False, expect_key=fp)["ok"]

    forged = copy.deepcopy(cert)  # right public key, signature over something else
    forged["anchor"]["anchor"]["signature_b64"] = "AAAA"
    assert _statuses(verify_certificate(forged, online=False, expect_key=fp))["signer"] == "fail"
    assert _statuses(verify_certificate({**cert, "anchor": None}, expect_key=fp))["signer"] == "fail"


def test_keys_inside_the_data_folder_are_called_out(tmp_path, capsys):
    d = tmp_path / "all_in_one"
    Vault(str(d)).record("jose", "x")
    code, out = _run(capsys, "forget", "jose", "--data", d)
    assert code == 0 and "WARNING: your keys are stored inside the data folder" in out
    cert = tmp_path / "cert.json"
    _run(capsys, "certificate", "jose", "--data", d, "-o", cert)
    code, out = _run(capsys, "verify", cert)
    assert code == 0 and "[WARN] key storage" in out


def test_forget_reports_vectors_it_cannot_reach(data, tmp_path, capsys):
    Vault(str(data)).note_indexed("jose", "chroma:docs")
    code, out = _run(capsys, "forget", "jose", "--data", data)
    assert code == 0 and "STILL TO DO" in out and "chroma:docs" in out
    code, out = _run(capsys, "certificate", "jose", "--data", data)
    assert code == 1 and "have not been deleted" in out


def test_moved_key_folder(data, tmp_path, capsys):
    (tmp_path / "keys").rename(tmp_path / "moved")
    code, out = _run(capsys, "forget", "jose", "--data", data)
    assert code == 1 and "no keys found" in out
    assert _run(capsys, "forget", "jose", "--data", data, "--keys", tmp_path / "moved")[0] == 0
