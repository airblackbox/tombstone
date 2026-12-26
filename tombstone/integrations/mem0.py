"""
Mem0 connector: agent memory that can really forget a user.

    from mem0 import Memory
    from tombstone import Vault
    from tombstone.integrations.mem0 import protect_mem0

    vault = Vault("tombstone_data", key_dir="/somewhere/not/backed/up/with/data")
    memory = protect_mem0(Memory(), vault)      # then use Mem0 as usual

    memory.add("I'm allergic to nuts", user_id="user-42")
    vault.erase("user-42")

Mem0 keeps a person's words in four places: the memory itself, the entities
pulled out of it, a change history, and the last few raw messages. The last two
live in a separate SQLite file, and deleting a memory writes its old text INTO
the history. This encrypts all four with the user's key. Erasing the user makes
them unreadable everywhere, backups included, and deletes the vectors.

Limits:
  - Every call to add() needs a user_id. That is who gets erased.
  - Embedding numbers cannot be encrypted (see integrations/chroma.py).
  - Keyword (BM25) search is off, because it needs plain text in the store.
    Search uses embeddings only.
  - Filters work on user_id, agent_id, run_id, the timestamps, and any metadata
    you name in `plain_fields`. Other metadata is encrypted.
  - Text you send to your LLM and embedding provider, and Mem0's own log
    output, are outside what this can protect.
  - Protects new memories. Start from an empty store.
  - Works with the self-hosted, synchronous `Memory` class. Tested with
    Mem0 2.2.
"""

import json
from collections import OrderedDict

from ..vault import SubjectErased, is_token

_PLAIN = frozenset({"user_id", "agent_id", "run_id", "created_at", "updated_at", "expiration_date"})
_SEALED = "tombstone"
_BATCH = 1000


def _rows(listed):
    """Stores return a list, a list holding a list, or a (rows, cursor) tuple."""
    if isinstance(listed, (list, tuple)) and listed and isinstance(listed[0], list):
        return listed[0]
    return listed or []


class _Shared:
    """State shared by the wrapped stores of one Memory."""

    def __init__(self, vault, location, plain_fields):
        self.vault = vault
        self.location = location
        self.plain = _PLAIN | set(plain_fields)
        # The history table only gets a memory id, so remember whose it is.
        self._owner: OrderedDict[str, str] = OrderedDict()

    def remember(self, memory_id, subject):
        self._owner[str(memory_id)] = subject
        self._owner.move_to_end(str(memory_id))
        while len(self._owner) > 50_000:
            self._owner.popitem(last=False)

    def owner(self, memory_id):
        subject = self._owner.get(str(memory_id))
        if subject is None:
            raise ValueError(f"cannot tell which user memory '{memory_id}' belongs to; not storing its text")
        return subject

    def open(self, value, context):
        return self.vault.decrypt(value, context) if is_token(value) else value


class _ProtectedStore:
    """Stands in for a Mem0 vector store, encrypting payloads on the way in."""

    def __init__(self, store, shared):
        self._store = store
        self._shared = shared

    # Read-only details Mem0 looks up on its store. Everything else is explicit
    # below, so a new Mem0 write method fails loudly instead of skipping encryption.
    @property
    def client(self):
        return self._store.client

    @property
    def collection_name(self):
        return self._store.collection_name

    def _seal(self, vector_id, payload):
        payload = dict(payload or {})
        subject = payload.get("user_id")
        if not subject:
            raise ValueError("Tombstone needs a user_id on every memory, so it knows whom to forget")
        private = {k: v for k, v in payload.items() if k not in self._shared.plain}
        out = {k: v for k, v in payload.items() if k in self._shared.plain}
        out[_SEALED] = self._shared.vault.encrypt(subject, json.dumps(private), context=f"mem0:{vector_id}")
        self._shared.remember(vector_id, subject)
        return out

    def _open(self, row):
        """Decrypt one row in place, or return None if it cannot be read."""
        payload = dict(getattr(row, "payload", None) or {})
        sealed = payload.pop(_SEALED, None)
        if sealed is None:
            return None
        try:
            payload.update(json.loads(self._shared.vault.decrypt(sealed, context=f"mem0:{row.id}")))
        except (SubjectErased, ValueError):
            return None
        row.payload = payload
        self._shared.remember(row.id, payload["user_id"])
        return row

    def _open_all(self, rows):
        return [r for r in map(self._open, rows) if r is not None]

    def _check_filters(self, filters):
        for key, value in (filters or {}).items():
            if key.startswith("$") or key in ("AND", "OR", "NOT"):
                for part in value if isinstance(value, list) else [value]:
                    self._check_filters(part)
            elif key not in self._shared.plain:
                raise ValueError(
                    f"cannot filter on '{key}' because it is encrypted. If it holds no personal data, "
                    f"pass plain_fields=['{key}'] to protect_mem0()"
                )

    def insert(self, vectors, payloads=None, ids=None):
        if not payloads or not ids:
            raise ValueError("payloads and ids are required")
        sealed = [self._seal(i, p) for i, p in zip(ids, payloads)]
        for subject in {p["user_id"] for p in sealed}:
            self._shared.vault.note_indexed(subject, self._shared.location)
        return self._store.insert(vectors=vectors, payloads=sealed, ids=ids)

    def update(self, vector_id, vector=None, payload=None):
        sealed = self._seal(vector_id, payload) if payload is not None else None
        return self._store.update(vector_id=vector_id, vector=vector, payload=sealed)

    def search(self, query, vectors, top_k=5, filters=None):
        self._check_filters(filters)
        return self._open_all(_rows(self._store.search(
            query=query, vectors=vectors, top_k=top_k, filters=filters)))

    def search_batch(self, queries, vectors_list, top_k=1, filters=None):
        return [self.search(q, v, top_k, filters) for q, v in zip(queries, vectors_list)]

    def keyword_search(self, query, top_k=5, filters=None):
        return None  # Mem0's documented "not supported" answer

    def get(self, vector_id):
        row = self._store.get(vector_id=vector_id)
        return None if row is None else self._open(row)

    def list(self, filters=None, top_k=None):
        self._check_filters(filters)
        return [self._open_all(_rows(self._store.list(filters=filters, top_k=top_k or _BATCH)))]

    def delete(self, vector_id):
        return self._store.delete(vector_id=vector_id)

    def create_col(self, *args, **kwargs):
        return self._store.create_col(*args, **kwargs)

    def list_cols(self):
        return self._store.list_cols()

    def delete_col(self):
        return self._store.delete_col()

    def col_info(self):
        return self._store.col_info()

    def reset(self):
        return self._store.reset()

    def purge(self, subject) -> int:
        """Delete every row of a user from the real store, readable or not."""
        total, previous = 0, None
        while ids := [r.id for r in _rows(self._store.list(filters={"user_id": subject}, top_k=_BATCH))]:
            if ids == previous:
                raise RuntimeError("the vector store still returns deleted memories")
            for vector_id in ids:
                self._store.delete(vector_id=vector_id)
            total, previous = total + len(ids), ids
        return total


class _ProtectedHistory:
    """Stands in for Mem0's SQLite manager (change history and recent messages)."""

    def __init__(self, db, shared):
        self._db = db
        self._shared = shared

    def _seal(self, memory_id, text):
        if text is None:
            return None
        return self._shared.vault.encrypt(self._shared.owner(memory_id), text, context=f"mem0-history:{memory_id}")

    def add_history(self, memory_id, old_memory, new_memory, event, **kwargs):
        actor = kwargs.pop("actor_id", None)
        return self._db.add_history(memory_id, self._seal(memory_id, old_memory),
                                    self._seal(memory_id, new_memory), event,
                                    actor_id=self._seal(memory_id, actor), **kwargs)

    def batch_add_history(self, records):
        return self._db.batch_add_history([
            {**r, **{k: self._seal(r["memory_id"], r.get(k)) for k in ("old_memory", "new_memory", "actor_id")}}
            for r in records
        ])

    def get_history(self, memory_id):
        out = []
        for row in self._db.get_history(memory_id):
            try:
                for k in ("old_memory", "new_memory", "actor_id"):
                    row[k] = self._shared.open(row[k], f"mem0-history:{memory_id}")
            except (SubjectErased, ValueError):
                continue
            out.append(row)
        return out

    @staticmethod
    def _scope_subject(session_scope):
        for part in session_scope.split("&"):
            key, _, value = part.partition("=")
            if key == "user_id":
                # Undo Mem0's own escaping of the scope string.
                return value.replace("%3D", "=").replace("%26", "&").replace("%25", "%")
        raise ValueError("Tombstone needs a user_id on every message, so it knows whom to forget")

    def save_messages(self, messages, session_scope):
        subject = self._scope_subject(session_scope)
        context = f"mem0-messages:{session_scope}"

        def seal(value):
            if value is None:
                return None
            text = value if isinstance(value, str) else json.dumps(value)
            return self._shared.vault.encrypt(subject, text, context=context)

        return self._db.save_messages(
            [{**m, "content": seal(m.get("content")), "name": seal(m.get("name"))} for m in messages],
            session_scope)

    def get_last_messages(self, session_scope, limit=10):
        out = []
        for row in self._db.get_last_messages(session_scope, limit):
            try:
                for k in ("content", "name"):
                    row[k] = self._shared.open(row[k], f"mem0-messages:{session_scope}")
            except (SubjectErased, ValueError):
                continue
            out.append(row)
        return out

    def reset(self):
        return self._db.reset()

    def close(self):
        return self._db.close()


class _Mem0Index:
    """What the vault calls to delete a user's vectors."""

    def __init__(self, memory, location):
        self._memory = memory
        self.location = location

    def delete_subject(self, subject_id) -> int:
        return self._memory.vector_store.purge(subject_id) + self._memory._entity_store.purge(subject_id)


def protect_mem0(memory, vault, plain_fields=()):
    """
    Encrypt everything a Mem0 `Memory` stores, per user, and hook it up to
    vault.erase(). Returns the same object, ready to use.

    plain_fields: metadata names to leave readable so you can filter on them.
                  Never list a field that holds personal data.
    """
    if type(memory).__name__ == "AsyncMemory":
        raise TypeError("AsyncMemory is not supported yet; use Memory")
    if not all(hasattr(memory, a) for a in ("vector_store", "db", "_entity_store", "collection_name")):
        raise TypeError("expected a self-hosted mem0.Memory (the hosted MemoryClient cannot be protected)")
    if isinstance(memory.vector_store, _ProtectedStore):
        raise ValueError("this Memory is already protected")

    location = f"mem0:{memory.collection_name}"
    shared = _Shared(vault, location, plain_fields)

    def wrap_side_stores():
        # entity_store is created on first use; create it now so it is never
        # used unwrapped.
        memory._entity_store = _ProtectedStore(memory.entity_store, shared)
        memory.db = _ProtectedHistory(memory.db, shared)

    real_store = memory.vector_store
    wrap_side_stores()
    memory.vector_store = _ProtectedStore(real_store, shared)

    plain_add, plain_reset = memory.add, memory.reset

    def add(messages, *, user_id=None, **kwargs):
        if not user_id:
            raise ValueError("Tombstone needs a user_id on every memory, so it knows whom to forget")
        return plain_add(messages, user_id=user_id, **kwargs)

    def reset():
        # Mem0 swaps in fresh, unwrapped stores here: wrap those too.
        plain_reset()
        wrap_side_stores()

    memory.add, memory.reset = add, reset
    vault.connect_index(_Mem0Index(memory, location))
    return memory
