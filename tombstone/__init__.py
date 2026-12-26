"""Tombstone: provable erasure for AI data pipelines.

Crypto-shred every copy of a person's data, prove it on a tamper-evident ledger
anchored to a public transparency log, and guard the agents that touch the data.
"""

from .vault import Vault, SubjectErased, KeyFolderError
from .ledger import Ledger
from .keystore import KeyStore, MasterKeyDestroyed
from .lineage import Lineage
from .policy import Policy, Decision
from .proxy import TombstoneProxy
from . import merkle
from .anchor import RekorAnchor, LocalAnchor, AnchorError
from .certificate import verify_certificate

__all__ = [
    "Vault", "SubjectErased", "KeyFolderError", "Ledger", "KeyStore", "MasterKeyDestroyed", "Lineage",
    "Policy", "Decision", "TombstoneProxy", "merkle",
    "RekorAnchor", "LocalAnchor", "AnchorError", "verify_certificate",
]
__version__ = "0.8.0"
