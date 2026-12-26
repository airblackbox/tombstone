"""The Mem0 connector, against real Mem0 and Chroma. Only the LLM and the
embedding model are faked, so no API key or network is needed."""
import json
import os
import shutil
import sqlite3
import tempfile

import pytest

os.environ["MEM0_TELEMETRY"] = "False"
os.environ.setdefault("MEM0_DIR", tempfile.mkdtemp())
os.environ.setdefault("OPENAI_API_KEY", "not-used")
mem0 = pytest.importorskip("mem0")
pytest.importorskip("chromadb")

import mem0.memory.main as mem0_main
from tombstone import Vault
from tombstone.integrations.mem0 import protect_mem0
from test_chroma import bytes_on_disk, embed


class FakeEmbedder:
    def embed(self, text, action=None):
        return embed([text])[0]

    def embed_batch(self, texts, action=None):
        return embed(texts)


class FakeLLM:
    """Pretends to extract one memory per call, and keeps what it was shown."""
    fact, seen = "", ""

    def generate_response(self, messages, **kwargs):
        self.seen = json.dumps(messages)
        return json.dumps({"memory": [{"text": self.fact}]})


def make(folder, vault, **kwargs):
    memory = mem0.Memory.from_config({
        "vector_store": {"provider": "chroma", "config": {"collection_name": "mem", "path": str(folder / "vec")}},
        "history_db_path": str(folder / "history.db"),
    })
    memory.embedding_model, memory.llm = FakeEmbedder(), FakeLLM()
    return protect_mem0(memory, vault, **kwargs)


@pytest.fixture
def vault(tmp_path):
    return Vault(str(tmp_path / "d"), key_dir=str(tmp_path / "k"))


@pytest.fixture
def store(tmp_path):
    (tmp_path / "store").mkdir()
    return tmp_path / "store"


@pytest.fixture
def memory(store, vault, monkeypatch):
    # Entity extraction needs a language model download; a fixed answer
    # exercises the same storage path.
    monkeypatch.setattr(mem0_main, "extract_entities_batch",
                        lambda texts: [[("PERSON", "Josefina")] if "Josefina" in t else [] for t in texts])
    return make(store, vault)


def found(memory, user, query="allergy"):
    return [r["memory"] for r in memory.search(query, filters={"user_id": user}, threshold=0.0)["results"]]


def test_full_pipeline_leaves_nothing_readable(store, vault, memory):
    memory.llm.fact = "Josefina has a nut allergy"
    memory.add("I told Josefina about the peanuts", user_id="u1", metadata={"source": "clinic-7"})
    memory.add("hello there", user_id="u2", infer=False)

    assert found(memory, "u1") == ["Josefina has a nut allergy"]
    row = memory.get_all(filters={"user_id": "u1"})["results"][0]
    assert row["metadata"]["source"] == "clinic-7"
    assert memory.history(row["id"])[0]["new_memory"] == "Josefina has a nut allergy"
    assert memory._entity_store._store.collection.count() == 1

    # The next call shows the LLM the recent raw messages, decrypted.
    memory.llm.fact = "Josefina likes tea"
    memory.add("tea please", user_id="u1")
    assert "about the peanuts" in memory.llm.seen

    raw = bytes_on_disk(store)
    for text in (b"Josefina", b"josefina", b"allergy", b"peanuts", b"clinic-7", b"hello there"):
        assert text not in raw, text


def test_erase_forgets_one_user_everywhere(store, vault, memory):
    memory.llm.fact = "Josefina has a nut allergy"
    memory.add("about Josefina", user_id="u1")
    memory.add("u2 has an allergy", user_id="u2", infer=False)
    memory_id = memory.get_all(filters={"user_id": "u1"})["results"][0]["id"]
    shutil.copytree(store, store.parent / "backup")

    assert vault.erase("u1")["indexes"]["deleted"] == {"mem0:mem": 2}  # one memory, one entity
    assert found(memory, "u1") == [] and memory.history(memory_id) == []
    assert memory.get(memory_id) is None
    assert found(memory, "u2") == ["u2 has an allergy"]
    assert vault.erasure_certificate("u1")["erased"]

    restored = make(store.parent / "backup", vault)
    assert restored.vector_store._store.collection.count() == 2  # the rows are back...
    assert found(restored, "u1") == []                           # ...but unreadable
    assert restored.history(memory_id) == []
    assert found(restored, "u2") == ["u2 has an allergy"]


def test_update_delete_and_history_stay_encrypted(store, memory):
    memory.add("allergy to walnuts", user_id="u1", infer=False)
    mid = memory.get_all(filters={"user_id": "u1"})["results"][0]["id"]
    memory.update(mid, "allergy to cashews")
    assert found(memory, "u1") == ["allergy to cashews"]
    memory.delete(mid)
    assert [h["event"] for h in memory.history(mid)] == ["ADD", "UPDATE", "DELETE"]
    assert memory.history(mid)[2]["old_memory"] == "allergy to cashews"
    rows = sqlite3.connect(store / "history.db").execute("select old_memory, new_memory from history").fetchall()
    assert all(t is None or t.startswith("tmb1.") for row in rows for t in row)
    assert b"walnuts" not in bytes_on_disk(store) and b"cashews" not in bytes_on_disk(store)


def test_delete_all_and_reset_keep_protection(store, memory):
    memory.add("first allergy", user_id="u1", infer=False)
    memory.delete_all(user_id="u1")
    assert found(memory, "u1") == []
    memory.reset()
    memory.llm.fact = "Josefina after the reset"
    memory.add("second message", user_id="u1")
    assert found(memory, "u1") == ["Josefina after the reset"]
    assert b"Josefina" not in bytes_on_disk(store) and b"second message" not in bytes_on_disk(store)


def test_user_id_required_and_encrypted_filters_refused(store, vault, memory):
    with pytest.raises(ValueError, match="user_id"):
        memory.add("whose is this?", agent_id="a1", infer=False)
    with pytest.raises(ValueError, match="plain_fields"):
        memory.search("x", filters={"user_id": "u1", "source": "clinic"})
    with pytest.raises(ValueError, match="already protected"):
        protect_mem0(memory, vault)


def test_plain_fields_can_be_filtered(store, vault):
    memory = make(store, vault, plain_fields=["kind"])
    memory.add("an allergy", user_id="u1", infer=False, metadata={"kind": "health"})
    memory.add("an allergy joke", user_id="u1", infer=False, metadata={"kind": "fun"})
    hits = memory.search("allergy", filters={"user_id": "u1", "kind": "fun"}, threshold=0.0)["results"]
    assert [h["memory"] for h in hits] == ["an allergy joke"]
