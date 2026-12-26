"""The Chroma connector, against a real Chroma database on disk."""
import shutil
import zlib

import pytest

chromadb = pytest.importorskip("chromadb")

from tombstone import Vault
from tombstone.integrations.chroma import ProtectedCollection

SECRET = b"nut allergy"


def embed(texts):
    """A tiny stand-in for an embedding model: hashed word counts."""
    out = []
    for t in texts:
        v = [0.01] * 32
        for w in t.lower().split():
            v[zlib.crc32(w.encode()) % 32] += 1.0
        out.append(v)
    return out


def bytes_on_disk(folder):
    return b"".join(p.read_bytes() for p in folder.rglob("*") if p.is_file())


def open_docs(folder, vault):
    client = chromadb.PersistentClient(
        str(folder), settings=chromadb.config.Settings(anonymized_telemetry=False))
    return ProtectedCollection(client.get_or_create_collection("docs", embedding_function=None), vault, embed)


@pytest.fixture
def vault(tmp_path):
    return Vault(str(tmp_path / "d"), key_dir=str(tmp_path / "k"))


@pytest.fixture
def docs(tmp_path, vault):
    docs = open_docs(tmp_path / "chroma", vault)
    docs.add("jose", ["j1", "j2"], ["jose has a nut allergy", "jose likes tea"],
             metadatas=[{"clinic": "north"}, None], public_metadatas=[{"kind": "health"}, {"kind": "taste"}])
    docs.add("ana", ["a1"], ["ana likes coffee"])
    return docs


def test_search_works_and_nothing_readable_reaches_disk(tmp_path, docs):
    hit = docs.query("nut allergy", n_results=1)
    assert hit["ids"] == ["j1"] and hit["documents"] == ["jose has a nut allergy"]
    assert hit["metadatas"] == [{"clinic": "north"}]
    assert docs.query("likes", subject_id="ana")["ids"] == ["a1"]
    assert docs.query("jose", where={"kind": "taste"}, subject_id="jose")["ids"] == ["j2"]
    raw = bytes_on_disk(tmp_path / "chroma")
    assert SECRET not in raw and b"north" not in raw


def test_erase_removes_one_person_only(docs, vault):
    assert vault.erase("jose")["indexes"]["deleted"] == {"chroma:docs": 2}
    assert docs.count() == 1
    assert docs.query("nut allergy")["ids"] == ["a1"]
    assert vault.erasure_certificate("jose")["erased"]


def test_restored_backup_is_unreadable(tmp_path, docs, vault):
    shutil.copytree(tmp_path / "chroma", tmp_path / "backup")
    vault.erase("jose")
    old = open_docs(tmp_path / "backup", vault).get(subject_id="jose")
    assert old == {"ids": [], "documents": [], "metadatas": [], "unreadable": 2}


def test_large_deletes_and_upsert(docs, vault):
    ids = [f"b{i}" for i in range(2300)]
    docs.upsert("bulk", ids, ["x"] * 2300, embeddings=[[1.0] * 32] * 2300)
    docs.upsert("bulk", ["b0"], ["changed"])
    assert docs.get(ids=["b0"])["documents"] == ["changed"]
    assert vault.erase("bulk")["indexes"]["deleted"] == {"chroma:docs": 2300}


def test_bad_input(docs):
    with pytest.raises(TypeError):
        docs.add("jose", ["x"], "a string")
    with pytest.raises(ValueError):
        docs.add("jose", ["x"], ["a", "b"])
    with pytest.raises(ValueError, match="reserved"):
        docs.add("jose", ["x"], ["a"], public_metadatas=[{"tombstone_subject": "ana"}])
    with pytest.raises(ValueError):
        docs.query()
