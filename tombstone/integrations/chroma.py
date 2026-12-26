"""
Chroma connector: keep using Chroma, make every person in it erasable.

    import chromadb
    from tombstone import Vault
    from tombstone.integrations.chroma import ProtectedCollection

    vault = Vault("tombstone_data", key_dir="/somewhere/not/backed/up/with/data")
    client = chromadb.PersistentClient("chroma_db")
    docs = ProtectedCollection(client.get_or_create_collection("docs"), vault)

    docs.add("user-42", ids=["m1"], documents=["Jose likes green tea"])
    docs.query("what does he drink?", subject_id="user-42")["documents"]

    vault.erase("user-42")      # key destroyed, vectors deleted, both logged

What is protected: documents and metadata are encrypted with the person's key
before Chroma sees them. After erasure they are unreadable in the live
database, in old backups, and in the leftover bytes Chroma keeps on disk after
a delete.

What is not: Chroma has to see the embedding numbers to search them. Erasure
deletes them from the live index, but copies can remain in old backups and, for
a time, in Chroma's own files. Embeddings can leak something about the text
they came from, so keep index backups short-lived. The ids you choose, the
subject id, and anything passed as `public_metadatas` are stored as plain text.

Use a collection that Tombstone alone writes to. Records added around the
wrapper are not encrypted; they are left out of results and counted under
"unreadable".
"""

import json

from ..vault import SubjectErased

SUBJECT_FIELD = "tombstone_subject"
_BATCH = 1000


class ProtectedCollection:
    """A Chroma collection whose contents are encrypted per person."""

    def __init__(self, collection, vault, embedding_function=None):
        """
        embedding_function: turns a list of texts into vectors, used for both
        add and query. Defaults to Chroma's own default model. If you normally
        give your collection a custom one, pass the same one here.
        """
        self._col = collection
        self._vault = vault
        self._embed_fn = embedding_function
        self.location = f"chroma:{collection.name}"
        vault.connect_index(self)

    def _embed(self, texts):
        if self._embed_fn is None:
            from chromadb.utils.embedding_functions import DefaultEmbeddingFunction
            self._embed_fn = DefaultEmbeddingFunction()
        return self._embed_fn(list(texts))

    # ---- writing ----

    def add(self, subject_id: str, ids, documents, metadatas=None, embeddings=None,
            public_metadatas=None) -> None:
        """
        Store documents about one person.

        metadatas:        encrypted along with the document.
        public_metadatas: stored as plain text so you can filter on them with
                          `where`. Never put personal data here.
        """
        self._write(self._col.add, subject_id, ids, documents, metadatas, embeddings, public_metadatas)

    def upsert(self, subject_id: str, ids, documents, metadatas=None, embeddings=None,
               public_metadatas=None) -> None:
        """Like add(), but replaces records whose id already exists."""
        self._write(self._col.upsert, subject_id, ids, documents, metadatas, embeddings, public_metadatas)

    def _write(self, method, subject_id, ids, documents, metadatas, embeddings, public_metadatas):
        n = len(ids)
        metadatas = metadatas if metadatas is not None else [None] * n
        public = public_metadatas if public_metadatas is not None else [None] * n
        if isinstance(ids, str) or isinstance(documents, str):
            raise TypeError("ids and documents must be lists")
        if not (len(documents) == len(metadatas) == len(public) == n):
            raise ValueError("ids, documents and metadatas must have the same length")
        if any(SUBJECT_FIELD in (p or {}) for p in public):
            raise ValueError(f"'{SUBJECT_FIELD}' is reserved")
        # Embed the plain text ourselves: Chroma must only ever see ciphertext.
        if embeddings is None:
            embeddings = self._embed(documents)
        sealed = [
            self._vault.encrypt(subject_id, json.dumps({"document": d, "metadata": m}), context=i)
            for i, d, m in zip(ids, documents, metadatas)
        ]
        self._vault.note_indexed(subject_id, self.location)
        method(
            ids=list(ids), documents=sealed, embeddings=embeddings,
            metadatas=[{**(p or {}), SUBJECT_FIELD: subject_id} for p in public],
        )

    # ---- reading ----

    def _where(self, subject_id, where):
        if subject_id is None:
            return where
        mine = {SUBJECT_FIELD: {"$eq": subject_id}}
        return {"$and": [mine, where]} if where else mine

    def _open(self, rows):
        """Decrypt rows of (id, sealed, distance), dropping what is unreadable."""
        out = {"ids": [], "documents": [], "metadatas": [], "distances": [], "unreadable": 0}
        for rid, sealed, distance in rows:
            try:
                body = json.loads(self._vault.decrypt(sealed, context=rid))
            except (SubjectErased, ValueError):
                out["unreadable"] += 1
                continue
            out["ids"].append(rid)
            out["documents"].append(body["document"])
            out["metadatas"].append(body["metadata"])
            out["distances"].append(distance)
        return out

    def query(self, text: str | None = None, n_results: int = 10, subject_id: str | None = None,
              where=None, embedding=None) -> dict:
        """
        Search with one text (or one ready-made embedding). Returns flat lists:
        ids, documents, metadatas, distances, plus a count of unreadable hits.
        Pass subject_id to search only that person's records.
        """
        if (text is None) == (embedding is None):
            raise ValueError("pass either text or embedding")
        vector = self._embed([text])[0] if embedding is None else embedding
        res = self._col.query(query_embeddings=[vector], n_results=n_results,
                              where=self._where(subject_id, where), include=["documents", "distances"])
        return self._open(zip(res["ids"][0], res["documents"][0], res["distances"][0]))

    def get(self, ids=None, subject_id: str | None = None, where=None, limit=None) -> dict:
        """Fetch records by id, person or public metadata."""
        res = self._col.get(ids=ids, where=self._where(subject_id, where), limit=limit,
                            include=["documents"])
        found = self._open((i, d, None) for i, d in zip(res["ids"], res["documents"]))
        del found["distances"]
        return found

    def count(self) -> int:
        return self._col.count()

    # ---- deleting ----

    def delete(self, ids) -> None:
        """Delete individual records. To forget a person use vault.erase()."""
        self._col.delete(ids=list(ids))

    def delete_subject(self, subject_id: str) -> int:
        """Delete a person's records from the live index. Called by vault.erase()."""
        mine = self._where(subject_id, None)
        total = 0
        while ids := self._col.get(where=mine, limit=_BATCH, include=[])["ids"]:
            self._col.delete(ids=ids)
            left = set(self._col.get(ids=ids, include=[])["ids"])
            if left:
                raise RuntimeError(f"Chroma still returns {len(left)} deleted records")
            total += len(ids)
        return total
