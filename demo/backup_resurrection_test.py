"""
The Backup Resurrection Test.

You deleted someone. Last night's backup still has them. Restore it: are they
back?

This saves one person's data in a SQLite database, a CSV export and (if
installed) a Chroma vector database, takes a backup, deletes the person,
restores the backup, and looks for them. It does that three ways:

  1. plain delete              what most systems do
  2. Tombstone, keys with data the easy setup, and its weak spot
  3. Tombstone, keys apart     the recommended setup

    python demo/backup_resurrection_test.py
    pip install chromadb          # to include a real vector database

It works in a temporary folder and needs no network. The exit code is 0 only
if all three runs end the way this file says they should.
"""

import csv
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tombstone import SubjectErased, Vault

try:
    import chromadb
    from tombstone.integrations.chroma import ProtectedCollection
except ImportError:
    chromadb = None

PERSON = "user-42"
SECRET = "Jose is allergic to peanuts"
VECTOR = [0.9, 0.1, 0.3, 0.7]
TABLE = "create table notes (id text primary key, person text, body text)"


def open_chroma(folder):
    client = chromadb.PersistentClient(
        str(folder / "chroma"), settings=chromadb.config.Settings(anonymized_telemetry=False))
    return client.get_or_create_collection("notes", embedding_function=None)


def sqlite_run(folder, sql, args=()):
    db = sqlite3.connect(folder / "app.db")
    try:
        rows = db.execute(sql, args).fetchall()
        db.commit()
        return rows
    finally:
        db.close()


def save(folder, vault):
    body = vault.encrypt(PERSON, SECRET, "n1") if vault else SECRET
    sqlite_run(folder, TABLE)
    sqlite_run(folder, "insert into notes values ('n1', ?, ?)", (PERSON, body))
    with open(folder / "export.csv", "w", newline="") as f:
        csv.writer(f).writerow(["n1", PERSON, body])
    if chromadb and vault:
        ProtectedCollection(open_chroma(folder), vault).add(PERSON, ["n1"], [SECRET], embeddings=[VECTOR])
    elif chromadb:
        open_chroma(folder).add(ids=["n1"], documents=[SECRET], embeddings=[VECTOR])


def delete(folder, vault):
    """Delete the person the way an app would: row, file, vector-store record."""
    if vault:
        vault.erase(PERSON)
    elif chromadb:
        open_chroma(folder).delete(ids=["n1"])
    sqlite_run(folder, "delete from notes where person = ?", (PERSON,))
    (folder / "export.csv").unlink()


def readable_in(folder, vault):
    """Read everything back through the normal APIs. Which places have the secret?"""
    def reveal(body):
        if not vault:
            return body
        try:
            return vault.decrypt(body, "n1")
        except SubjectErased:
            return None

    found = {"SQLite": any(reveal(b) == SECRET for (b,) in sqlite_run(folder, "select body from notes"))}
    export = folder / "export.csv"
    found["CSV export"] = export.exists() and any(
        reveal(row[2]) == SECRET for row in csv.reader(export.open(newline="")))
    if chromadb:
        docs = (ProtectedCollection(open_chroma(folder), vault).get(ids=["n1"]) if vault
                else open_chroma(folder).get(ids=["n1"]))["documents"]
        found["Chroma"] = SECRET in docs
    return found


def raw_hits(folder):
    """Files that contain the secret as plain bytes, whatever the database says."""
    return sorted(str(p.relative_to(folder)) for p in folder.rglob("*")
                  if p.is_file() and SECRET.encode() in p.read_bytes())


def run(title, root, tombstone, keys_apart=False):
    live, backup = root / "live", root / "backup"
    live.mkdir(parents=True)
    vault = None
    if tombstone:
        vault = Vault(str(live / "tombstone"), key_dir=str(root / "keys") if keys_apart else None)
    save(live, vault)
    assert all(readable_in(live, vault).values()), "setup failed: data should be readable before deletion"

    shutil.copytree(live, backup)
    delete(live, vault)
    leftovers = raw_hits(live)

    # Restore: open the backup exactly as the app would.
    restored_vault = Vault(str(backup / "tombstone")) if tombstone else None
    back = [place for place, yes in readable_in(backup, restored_vault).items() if yes]
    raw = raw_hits(backup)

    print(f"\n{title}")
    print(f"  live system, readable bytes left on disk: {', '.join(leftovers) or 'none'}")
    print(f"  restored backup, readable through:        {', '.join(back) or 'nothing'}")
    print(f"  restored backup, plain text in files:     {', '.join(raw) or 'none'}")
    print(f"  => {'THE PERSON IS BACK' if back or raw else 'still gone'}")
    if tombstone and chromadb:
        n = open_chroma(backup).count()
        print(f"  note: {n} embedding vector is in the restored Chroma backup. Vectors cannot be encrypted.")
    return bool(back or raw)


def main():
    print("BACKUP RESURRECTION TEST: save, back up, delete, restore. Is the person back?")
    if not chromadb:
        print("(chromadb is not installed: testing SQLite and CSV only)")
    root = Path(tempfile.mkdtemp(prefix="resurrection-"))
    try:
        came_back = [
            run("1. Plain delete", root / "plain", tombstone=False),
            run("2. Tombstone, keys stored inside the data folder", root / "together", tombstone=True),
            run("3. Tombstone, keys stored apart from the data", root / "apart", tombstone=True, keys_apart=True),
        ]
    finally:
        shutil.rmtree(root, ignore_errors=True)

    ok = came_back == [True, True, False]
    print("\nWhat this shows: a backup undoes a delete, and it undoes a key deletion too if the")
    print("key was in the backup. Keep the keys apart and the backup holds nothing readable.")
    print("RESULT:", "as expected" if ok else "NOT AS EXPECTED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
