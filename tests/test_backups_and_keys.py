"""Key storage: whose key is whose, where keys live, and what a restored
backup can and cannot bring back."""
import os
import shutil
import stat

import pytest

from tombstone import KeyFolderError, SubjectErased, Vault
from tombstone.keystore import KeyStore


# ---- one person, one key ------------------------------------------------------

@pytest.mark.parametrize("a, b", [("user.1", "user1"), ("jose@example.com", "joseexample.com"),
                                  ("Jose", "jose"), ("", "@"), ("_master", "bob")])
def test_similar_ids_do_not_share_a_key(tmp_path, a, b):
    v = Vault(str(tmp_path / "d"))
    v.record(a, "A")
    ref = v.record(b, "B")
    v.erase(a)
    assert v.read(b, ref) == "B"
    assert not v.keys.has_key(a)


def test_keys_from_before_0_8_still_work_and_can_be_destroyed(tmp_path):
    v = Vault(str(tmp_path / "d"))
    ref = v.record("jose-rios", "old data")
    # Recreate the 0.7 layout: readable file names, no store id, no pointer.
    v.keys._key_path("jose-rios").rename(tmp_path / "d/keys/jose-rios.key")
    (tmp_path / "d/keys/_store.id").unlink()
    (tmp_path / "d/keystore.json").unlink()

    v = Vault(str(tmp_path / "d"))
    assert v.read("jose-rios", ref) == "old data"
    v.erase("jose-rios")
    assert not (tmp_path / "d/keys/jose-rios.key").exists()
    with pytest.raises(SubjectErased):
        v.read("jose-rios", ref)


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_key_files_are_private(tmp_path):
    v = Vault(str(tmp_path / "d"), key_dir=str(tmp_path / "k"))
    v.record("jose", "x")
    assert {stat.S_IMODE(p.stat().st_mode) for p in (tmp_path / "k").iterdir()} == {0o600}


def test_destroyed_master_stays_destroyed_after_reopening(tmp_path):
    v = Vault(str(tmp_path / "d"))
    ref = v.record("jose", "x")
    v.crypto_erase_all()
    again = Vault(str(tmp_path / "d"))
    assert not again.keys.has_key("jose")
    with pytest.raises(SubjectErased):
        again.read("jose", ref)


# ---- where the keys live ------------------------------------------------------

def test_key_folder_is_remembered(tmp_path):
    ref = Vault(str(tmp_path / "d"), key_dir=str(tmp_path / "k")).record("jose", "x")
    v = Vault(str(tmp_path / "d"))
    assert v.read("jose", ref) == "x" and v.keys_are_separate
    assert not (tmp_path / "d/keys").exists()


def test_missing_or_foreign_key_folder_is_an_error_not_an_erasure(tmp_path):
    """If these opened quietly, everyone would look erased."""
    Vault(str(tmp_path / "d"), key_dir=str(tmp_path / "k")).record("jose", "x")
    KeyStore(str(tmp_path / "other"))
    with pytest.raises(KeyFolderError, match="different vault"):
        Vault(str(tmp_path / "d"), key_dir=str(tmp_path / "other"))
    with pytest.raises(KeyFolderError, match="no keys found"):
        Vault(str(tmp_path / "d"), key_dir=str(tmp_path / "typo"))
    assert not (tmp_path / "typo").exists()

    (tmp_path / "k").rename(tmp_path / "moved")
    with pytest.raises(KeyFolderError, match="no keys found"):
        Vault(str(tmp_path / "d"))
    assert Vault(str(tmp_path / "d"), key_dir=str(tmp_path / "moved")).keys.has_key("jose")

    (tmp_path / "d/keystore.json").unlink()
    with pytest.raises(KeyFolderError, match="keystore.json is missing"):
        Vault(str(tmp_path / "d"))


def test_existing_vault_can_move_its_keys_out(tmp_path):
    ref = Vault(str(tmp_path / "d")).record("jose", "x")
    (tmp_path / "d/keys").rename(tmp_path / "k")
    v = Vault(str(tmp_path / "d"), key_dir=str(tmp_path / "k"))
    assert v.read("jose", ref) == "x" and v.keys_are_separate


# ---- the backup question ------------------------------------------------------

@pytest.mark.parametrize("separate", [True, False])
def test_restoring_a_data_backup_after_erasure(tmp_path, separate):
    keys = str(tmp_path / "k") if separate else None
    v = Vault(str(tmp_path / "d"), key_dir=keys)
    ref = v.record("jose", "SECRET")
    shutil.copytree(tmp_path / "d", tmp_path / "backup")
    v.erase("jose")
    assert v.prove_erased("jose")["keys_kept_apart"] is separate

    restored = Vault(str(tmp_path / "backup"))
    if separate:
        with pytest.raises(SubjectErased):
            restored.read("jose", ref)
    else:
        # The documented limit: the key was in the backup too.
        assert restored.read("jose", ref) == "SECRET"


# ---- encrypt()/decrypt() for your own database ----------------------------------

def test_encrypt_roundtrip_and_erasure(tmp_path):
    v = Vault(str(tmp_path / "d"))
    token = v.encrypt("jose@x.com", "naïve ☕", context="row-1")
    assert "naïve" not in token and v.decrypt(token, "row-1") == "naïve ☕"
    with pytest.raises(ValueError):
        v.decrypt(token, "row-2")
    with pytest.raises(ValueError):
        v.decrypt(token[:-6] + "AAAAA=", "row-1")
    with pytest.raises(ValueError):
        v.decrypt("plain text")
    v.erase("jose@x.com")
    with pytest.raises(SubjectErased):
        v.decrypt(token, "row-1")


# ---- search indexes -------------------------------------------------------------

class FakeIndex:
    location = "fake:index"

    def __init__(self, broken=False):
        self.broken, self.rows = broken, 3

    def delete_subject(self, subject_id):
        if self.broken:
            raise ConnectionError("index is down")
        n, self.rows = self.rows, 0
        return n


def test_erase_deletes_vectors_and_logs_it(tmp_path):
    v = Vault(str(tmp_path / "d"))
    v.connect_index(FakeIndex())
    v.note_indexed("jose", "fake:index")
    v.note_indexed("jose", "fake:index")  # logged once
    assert len(v.ledger.events_for("jose")) == 1
    assert v.erase("jose")["indexes"] == {"deleted": {"fake:index": 3}, "failed": {}}
    assert v.erasure_certificate("jose")["proof"]["indexes_deleted"] == ["fake:index"]


def test_no_certificate_while_vectors_remain(tmp_path):
    v = Vault(str(tmp_path / "d"))
    v.encrypt("jose", "x")
    v.note_indexed("jose", "fake:index")
    v.connect_index(index := FakeIndex(broken=True))
    result = v.erase("jose")
    assert "index is down" in result["indexes"]["failed"]["fake:index"]
    assert not v.keys.has_key("jose")  # the key still goes immediately
    with pytest.raises(ValueError, match="have not been deleted from: fake:index"):
        v.erasure_certificate("jose")
    index.broken = False
    assert v.delete_indexed("jose")["deleted"] == {"fake:index": 3}
    assert v.erasure_certificate("jose")["erased"]
