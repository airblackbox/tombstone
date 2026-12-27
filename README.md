# Tombstone

[![tests](https://github.com/airblackbox/tombstone/actions/workflows/tests.yml/badge.svg)](https://github.com/airblackbox/tombstone/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/tombstone-ai)](https://pypi.org/project/tombstone-ai/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/airblackbox/tombstone/blob/main/LICENSE)

**Other tools prove you deleted the row. Tombstone makes the copies you missed unreadable, backups included, and gives you a receipt anyone can check.**

Personal data does not stay in one table. It gets copied into a marketing export, embedded into a vector store, rolled into a training set, cached by an agent. When that person says "delete me", you have to cover all of it, and you have to be able to prove you did.

Tombstone is a small Python library that does three things:

- **Erases everywhere at once.** Each person's data is encrypted under their own key before it touches disk, in every location. Erasure destroys the key. Every encrypted copy becomes permanent noise in the same instant, including copies you cannot reach, as long as [the key itself was not in your backups](#keep-the-keys-out-of-your-backups).
- **Proves it on a ledger nobody can quietly rewrite.** Every store, copy, decision and erasure is one entry in a hash-chained, Merkle-tree ledger. The ledger's root can be anchored in [Sigstore Rekor](https://rekor.sigstore.dev), a public append-only log, so rewriting history would mean rewriting a log you don't control.
- **Guards the agents that touch the data.** An MCP proxy or a two-line wrapper sits between your AI agents and your tools. It blocks destructive calls on protected paths, blocks tool arguments that carry a protected person's data, kills runaway loops, and records every decision to the same ledger.

Runs locally. One dependency (`cryptography`). Python 3.10+. Apache 2.0.

```bash
pip install tombstone-ai
```

The name `tombstone` on PyPI belongs to an unrelated project. You install `tombstone-ai`, then `import tombstone`, and the command is `tombstone`.

## Try it in 60 seconds

Store a made-up person in two places, with the keys in their own folder. Save this as `try_it.py` and run `python try_it.py`:

```python
from tombstone import Vault

vault = Vault("tombstone_data", key_dir="tombstone_keys")
vault.record("user-42", "Ada Example, ada@example.com", location="users_table")
vault.store_at("user-42", "vector_store", "Allergic to peanuts")
```

Now they ask to be forgotten:

```bash
tombstone forget user-42                        # destroy their key: every copy dies
tombstone certificate user-42 -o cert.json      # write the proof, with no personal data in it
tombstone verify cert.json                      # check it, as an auditor would
```

The last line reads `VERIFIED, with warnings above.` The warning is there because the certificate is not anchored yet. Add `--anchor rekor` to the second command to publish one hash to a public log, so that nobody has to take your word for it.

Now change one character of the subject id inside `cert.json` and verify it again: `NOT VERIFIED`.

To see an attempt to rewrite history get caught, run the longer demo from a clone:

```bash
git clone https://github.com/airblackbox/tombstone
cd tombstone
python demo/demo_certificate.py
```

## The Backup Resurrection Test

You deleted someone. Last night's backup still has them. Restore it: are they back?

From a clone of this repository:

```bash
pip install chromadb                       # optional: adds a real vector database to the test
python demo/backup_resurrection_test.py
```

| After deleting the person and restoring the backup | SQLite | CSV export | Chroma documents |
|---|---|---|---|
| Plain delete | back | back | back |
| Tombstone, keys stored inside the data folder | back | back | back |
| **Tombstone, keys stored apart** | **unreadable** | **unreadable** | **unreadable** |

With a plain delete, the test also finds the person's text still sitting in the live SQLite and Chroma files. Databases mark deleted space as free long before they overwrite it.

### Keep the keys out of your backups

The middle row is the one mistake that undoes everything: a backup that holds both the data and its key can bring an erased person back. Give the keys their own folder, once, and the vault remembers it:

```python
vault = Vault("tombstone_data", key_dir="/var/lib/tombstone-keys")
```

- Leave that folder out of your normal data backups.
- You do need some copy of the keys, because losing them loses everyone's data. Keep key backups separately and expire them within your deletion deadline. Until an old key backup expires, it can undo an erasure.
- Already have a vault? Move its `keys` folder somewhere else and pass the new place as `key_dir`. Backups you took before the move still contain the keys.

`tombstone forget` warns when keys and data share a folder, and certificates say so too.

### What it does not cover

- **Embedding vectors.** A vector database needs the raw numbers to search. Tombstone deletes them from the live index, but they can remain in old backups, and embeddings can leak something about the text they came from. Keep index backups short-lived.
- **Copies written without Tombstone**: logs, prompts sent to a model provider, a model already trained on the data.
- **The subject id.** It stays readable in the ledger and next to encrypted values. Use an opaque id, not an email address.

## Use it with what you already run

### Chroma

```python
import chromadb
from tombstone import Vault
from tombstone.integrations.chroma import ProtectedCollection     # pip install "tombstone-ai[chroma]"

vault = Vault("tombstone_data", key_dir="/var/lib/tombstone-keys")
client = chromadb.PersistentClient("chroma_db")
docs = ProtectedCollection(client.get_or_create_collection("docs"), vault)

docs.add("user-42", ids=["m1"], documents=["Allergic to peanuts"])
docs.query("any allergies?", subject_id="user-42")["documents"]    # search works as usual

vault.erase("user-42")                                             # key destroyed, vectors deleted
```

### Mem0

```python
from mem0 import Memory
from tombstone.integrations.mem0 import protect_mem0              # pip install "tombstone-ai[mem0]"

memory = protect_mem0(Memory(), vault)      # then use Mem0 as before
memory.add("I'm allergic to peanuts", user_id="user-42")
vault.erase("user-42")
```

Mem0 also keeps recent raw messages and a change history in a separate SQLite file. In our test against Mem0 2.2.1, its own `delete_all()` left a user's words readable in both. With Tombstone all of it is encrypted per user. Keyword search is turned off, because it needs plain text; see the module's notes for the other limits.

### Anything else

Encrypt a value, store it wherever you like, and it dies with the person's key:

```python
token = vault.encrypt("user-42", "Allergic to peanuts", context="row-1")   # a string: put it in any column
vault.decrypt(token, context="row-1")
```

## The erasure certificate

```python
from tombstone import Vault, RekorAnchor

vault = Vault("tombstone_data", key_dir="/var/lib/tombstone-keys")
ref = vault.record("jose-rios", "Jose Rios, jose@example.com", location="users_table")
vault.store_at("jose-rios", "vector_store", "profile embedding source")   # a real encrypted copy
vault.copy_to("jose-rios", "vector_store", "ml_training_set", kind="derive")

vault.erase("jose-rios")                       # destroy the one key every copy shares

cert = vault.erasure_certificate("jose-rios", anchor=RekorAnchor())
ok, msg = vault.check_erasure_certificate(cert, RekorAnchor())   # issuer: re-check against the ledger
```

The certificate holds:

- the proof bundle: key gone, data unreadable at every recorded location, ledger intact
- a Merkle inclusion proof for the erase entry, checkable with `Ledger.check_inclusion()` and nothing else. You never have to hand over the rest of the log.
- the anchor receipt: the ledger root at that moment, published to Rekor, with the log index

No personal data appears in the certificate or the ledger. Only hash commitments and the subject id you chose, so use an opaque id (a user number, not an email address) if the certificate will leave your company.

## From the command line

When a person asks to be forgotten:

```bash
tombstone forget jose-rios                                   # destroy the key: every copy dies
tombstone certificate jose-rios --anchor rekor -o cert.json  # write the certificate, anchored in Rekor
```

`--anchor rekor` publishes one hash (the ledger root, no personal data) to Sigstore's public log. Leave it off to stay offline; the certificate then says it has no independent anchor.

### Verify a certificate (anyone can do this)

Hand `cert.json` to an auditor, a regulator or the person themselves. They need only Tombstone and the file, not access to your systems:

```bash
pip install tombstone-ai
tombstone verify cert.json
```

Example output (your values will differ):

```
Erasure certificate for 'jose-rios'
  [PASS] erase event: 'jose-rios' erased at 2026-12-26 01:24:41 UTC (log entry #2)
  [PASS] inclusion proof: entry #2 is in a log of 3 entries with root 57a0eb1c1bcc6759...
  [PASS] issuer report: issuer reported the key destroyed and its ledger intact (self-reported: re-check with --data if you hold the ledger)
  [PASS] key storage: issuer reported keys kept in a separate folder from the data (self-reported)
  [PASS] external anchor: anchored in rekor at log index 2969321410, published 2026-12-26 01:24:43 UTC (signing key fingerprint 7df2cf58...)
VERIFIED.
```

It checks that the erase event was not edited, that a Merkle proof places it in the log, and that the log root it leads to was published in Rekor (fetched live and signature-checked). `--strict` fails on warnings (no anchor, or a local one), `--json` gives machine-readable output, `--offline` skips the Rekor lookup. If you hold the ledger, add `--data tombstone_data` to also re-check it against the live log. From Python: `tombstone.verify_certificate(cert)`.

**Check who issued it.** Anyone can publish to Rekor, so on its own this shows that *someone* signed the certificate. If you issue certificates, run `tombstone fingerprint` and publish the result somewhere people already trust, such as your website. They can then require it:

```bash
tombstone verify cert.json --expect-key <your fingerprint>
```

What it cannot prove: that every copy of the data was encrypted with Tombstone to begin with. A copy written somewhere without Tombstone is not covered by the key destruction.

## Guard the agents

### MCP proxy (no code changes)

Put Tombstone in front of any MCP server. Works with Claude Code, Cursor, and any MCP host.

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "python",
      "args": [
        "-m", "tombstone.mcp_proxy",
        "--protect", "/Users/me/data",
        "--protect-value", "jose@example.com",
        "--ledger", "/Users/me/tombstone_ledger.jsonl",
        "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/Users/me/workspace"
      ]
    }
  }
}
```

Every `tools/call` is checked before it reaches the server:

- a delete, drop, remove or overwrite on anything under a protected path is blocked
- arguments containing a protected person's data (or, with `--block-pii`, anything that looks like an email, SSN or card number) are blocked
- more than `--budget` calls in a session, or the same call repeated `--loop` times, is blocked

The agent gets a normal tool result with `isError: true` and a plain-English reason. The decision is sealed to the ledger.

![Tombstone blocks an agent from deleting real files, then proves it](https://raw.githubusercontent.com/airblackbox/tombstone/main/demo.gif)

### Two lines in Python

```python
from tombstone.easy import Tombstone

tb = Tombstone(protect=["./data"], budget=50)
tools = tb.guard_all(tools)      # plain functions or LangChain tools
```

From a clone:

```bash
python3 demo/demo_agent_guardrail.py   # scripted agent, blocked and killed
pip install flask && python3 cockpit.py             # same thing in the browser, http://127.0.0.1:5001
```

## How the proof works

Four layers, each catching something the one below cannot:

1. **Hash chain.** Every entry commits to the previous one. Alter any entry and every later hash breaks.
2. **Authenticated head.** An HMAC over the chain's length and tip. Chop entries off the end and the log disagrees with the head. Delete the head and verification refuses.
3. **Merkle tree** (RFC 6962, the Certificate Transparency scheme). Inclusion proofs of about log2(n) hashes let you prove one entry is in the log without revealing the others. Consistency proofs show the log only ever grew.
4. **External anchor.** Layers 1 to 3 are checked by whoever holds the ledger and its HMAC secret. An operator who rewrites history and re-signs passes all three. Anchoring publishes the Merkle root to Rekor, so a rewrite of anything before an anchor is caught by anyone holding the receipt.

```python
receipt = ledger.anchor(RekorAnchor())
ok, msg = ledger.check_anchor(receipt, RekorAnchor())
```

## Honest scope

- **Erasure** is guaranteed for data that went through Tombstone, because it inherits the subject's key. A plaintext copy made by bypassing Tombstone entirely cannot be crypto-shredded by anyone. Lineage tracking is how you find those flows and route them through.
- **The master key** that wraps subject keys lives in a local file. Hardened, it belongs in a KMS or HSM that attests its own destruction. The wrap/unwrap interface is where that slots in.
- **Anchoring** proves the log was not rewritten after the anchor was published. Entries added since the last anchor are protected only by the local chain until the next one. Anchor as often as your evidence needs.
- **The guard** covers actions taken through guarded tools or the proxy. Hand an agent a raw, unguarded capability and it can bypass. The rule is simple: everything risky goes through Tombstone.
- **Payload inspection** is a regex layer. It defeats spacing and `[at]`/`[dot]` tricks, not encoding or encryption.

## Everything else that is in the box

Each has a runnable demo. Run them from a clone, in its top folder. **Several of them delete and recreate a `tombstone_data` folder in the folder you run them from, so never run them where you keep a real vault.**

| What | Demo | Notes |
|---|---|---|
| **Backup Resurrection Test** | `python demo/backup_resurrection_test.py` | delete, restore a backup, look for the person |
| Five-step erasure thesis | `python demo/demo.py` | store, verify, read, erase, prove |
| Lineage across systems | `python demo/demo_lineage.py` | `vault.lineage.graph()`, `locations()`, `trace()` |
| Containment by key inheritance | `python demo/demo_containment.py` | `verify_erasure_coverage()` walks every copy |
| Envelope encryption, erase everyone | `python demo/demo_envelope.py` | destroy the master key, every wrapped key dies |
| Merkle inclusion and consistency | `python demo/demo_merkle.py` | prove one erasure privately, reject a forgery |
| HTTP egress proxy | `python demo/demo_proxy.py` | blocks a person's data leaving over plain HTTP, 451 |
| Attack your own ledger | `python attack.py` | forge, reorder, truncate, recover, evade: all defended |
| Real LLM agents, stopped | `demo/demo_langchain_agent.py`, `demo/injection_attack.py`, `demo/runaway_agents.py` | need `ANTHROPIC_API_KEY` |

## Optional extras

```bash
pip install "tombstone-ai[chroma]"     # adds the Chroma connector
pip install "tombstone-ai[mem0]"       # adds the Mem0 connector
pip install "tombstone-ai[cockpit]"    # adds flask for the browser demo
pip install "tombstone-ai[langchain]"  # adds langchain-core for guarded LangChain tools
```

From a clone, for development:

```bash
pip install -e ".[dev]"
pytest tests/                          # connector tests are skipped unless chromadb and mem0ai are installed
```

## Part of AIR Blackbox

Tombstone proves that data was erased. [AIR Blackbox](https://github.com/airblackbox/airblackbox) records what your AI did, in a file anyone can check. Each works without the other.
