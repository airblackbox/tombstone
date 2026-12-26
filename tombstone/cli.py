"""
cli.py  -  the `tombstone` command.

    tombstone forget SUBJECT              crypto-shred everything stored for SUBJECT
    tombstone certificate SUBJECT -o FILE write an erasure certificate
    tombstone verify FILE                 check a certificate (anyone can run this)
    tombstone fingerprint                 show the key your certificates are signed with

Data is read from ./tombstone_data unless you pass --data DIR. Recording data
is done from Python (Vault.record / Vault.store_at); the CLI covers the steps
that happen when a person asks to be forgotten, and the check a third party runs.

Exit codes: 0 ok, 1 a check failed or the action was refused, 2 bad usage.
"""

import argparse
import json
import shlex
import sys
from pathlib import Path

from . import __version__
from .anchor import REKOR_PUBLIC_URL, AnchorError, LocalAnchor, RekorAnchor, key_fingerprint
from .certificate import FAIL, PASS, WARN, normalize_fingerprint, verify_certificate
from .vault import KeyFolderError, Vault

DEFAULT_DATA = "tombstone_data"
_MARK = {PASS: "PASS", FAIL: "FAIL", WARN: "WARN"}


def _err(msg: str) -> int:
    print(f"tombstone: {msg}", file=sys.stderr)
    return 1


def _open_vault(data_dir: str, key_dir: str | None = None):
    """Open an EXISTING vault. Refuse rather than silently create an empty one."""
    if not (Path(data_dir) / "ledger.jsonl").exists():
        return None
    return Vault(data_dir, key_dir=key_dir)


def _next_steps(vault, args) -> None:
    pending = vault.pending_index_deletions(args.subject)
    if pending:
        print(f"STILL TO DO: search vectors remain in {', '.join(pending)}.")
        print("  From the Python app connected to that index, run:")
        print(f"  vault.delete_indexed({args.subject!r})")
        print("  No certificate can be issued until that is done.")
    else:
        print(f"Next: tombstone certificate {shlex.quote(args.subject)} --data {shlex.quote(args.data)} "
              "-o certificate.json")


def _no_vault(data_dir: str) -> int:
    return _err(f"no Tombstone data found in '{data_dir}' (use --data DIR to point at it)")


# ---- forget ---------------------------------------------------------------

def cmd_forget(args) -> int:
    vault = _open_vault(args.data, args.keys)
    if vault is None:
        return _no_vault(args.data)
    events = vault.ledger.events_for(args.subject)
    if not events:
        return _err(f"nothing has been recorded for '{args.subject}'; check the subject id")
    already = any(e["event_type"] == "erase" for e in events) and not vault.keys.has_key(args.subject)
    if already:
        print(f"'{args.subject}' was already erased. The key is gone.")
        _next_steps(vault, args)
        return 0
    footprint = sorted(vault.lineage.locations(args.subject) - {"external"})
    entry = vault.erase(args.subject)
    print(f"Erased '{args.subject}': key destroyed, every encrypted copy is now unreadable.")
    if not vault.keys_are_separate:
        print("  WARNING: your keys are stored inside the data folder. A backup of that folder from")
        print("  before now can bring this person back. Delete those backups, and keep keys apart")
        print("  (see 'Keep the keys out of your backups' in the README).")
    if footprint:
        print(f"  copies covered: {', '.join(footprint)}")
    print(f"  logged as ledger entry #{entry['index']}")
    _next_steps(vault, args)
    return 0


# ---- certificate ----------------------------------------------------------

def cmd_certificate(args) -> int:
    vault = _open_vault(args.data, args.keys)
    if vault is None:
        return _no_vault(args.data)
    if vault.keys.has_key(args.subject):
        return _err(f"'{args.subject}' has not been erased yet. "
                    f"Run: tombstone forget {shlex.quote(args.subject)}")

    anchor = None
    if args.anchor == "rekor":
        key_path = args.rekor_key or str(Path(args.data) / "anchor_key.pem")
        anchor = RekorAnchor(args.rekor_url, key_path=key_path)
    elif args.anchor == "local":
        anchor = LocalAnchor(str(Path(args.data) / "anchors"))

    try:
        cert = vault.erasure_certificate(args.subject, anchor=anchor)
    except ValueError as e:
        return _err(str(e))
    except AnchorError as e:
        return _err(f"could not anchor: {e}")

    text = json.dumps(cert, indent=2)
    if args.output in (None, "-"):
        print(text)
    else:
        Path(args.output).write_text(text + "\n")
        print(f"Wrote erasure certificate for '{args.subject}' to {args.output}")
        if cert.get("anchor") and cert["anchor"]["anchor"].get("lookup"):
            print(f"  public record: {cert['anchor']['anchor']['lookup']}")
        elif args.anchor == "none":
            print("  not anchored: add --anchor rekor to publish the log root (a hash, no personal")
            print("  data) to Sigstore's public log, so others can check it independently.")
        print(f"Anyone can check it with: tombstone verify {args.output}")
    return 0


# ---- verify ---------------------------------------------------------------

def cmd_verify(args) -> int:
    try:
        raw = sys.stdin.read() if args.file == "-" else Path(args.file).read_text()
    except OSError as e:
        return _err(f"cannot read {args.file}: {e.strerror}")
    try:
        cert = json.loads(raw)
    except ValueError:
        return _err(f"{args.file} is not valid JSON")

    report = verify_certificate(cert, online=not args.offline, rekor_url=args.rekor_url,
                                expect_key=args.expect_key)

    if args.data:
        vault = _open_vault(args.data, args.keys)
        if vault is None:
            return _no_vault(args.data)
        try:
            ok, msg = vault.check_erasure_certificate(cert)
        except (KeyError, TypeError, ValueError) as e:
            ok, msg = False, f"certificate could not be checked against the ledger: {e}"
        report["checks"].append({"name": "issuer's ledger", "status": PASS if ok else FAIL, "detail": msg})
        report["ok"] = report["ok"] and ok

    warned = any(c["status"] == WARN for c in report["checks"])
    passed = report["ok"] and not (args.strict and warned)

    if args.json:
        report["strict"] = args.strict
        report["verdict"] = "verified" if passed else "not verified"
        print(json.dumps(report, indent=2))
    else:
        print(f"Erasure certificate for '{report.get('subject_id')}'")
        for c in report["checks"]:
            print(f"  [{_MARK[c['status']]}] {c['name']}: {c['detail']}")
        if not report["ok"]:
            print("NOT VERIFIED: a check failed. Do not rely on this certificate.")
        elif warned and args.strict:
            print("NOT VERIFIED (--strict): see the warnings above.")
        elif warned:
            print("VERIFIED, with warnings above.")
        else:
            print("VERIFIED.")
    return 0 if passed else 1


# ---- fingerprint ----------------------------------------------------------

def cmd_fingerprint(args) -> int:
    path = Path(args.rekor_key or Path(args.data) / "anchor_key.pem")
    if not path.exists():
        return _err(f"no signing key at '{path}'. One is created the first time you run: "
                    "tombstone certificate SUBJECT --anchor rekor")
    print(key_fingerprint(RekorAnchor(key_path=str(path)).public_key_pem()))
    print("Publish this where people already trust you, such as your website. They can then run:\n"
          "  tombstone verify certificate.json --expect-key FINGERPRINT", file=sys.stderr)
    return 0


def _fingerprint_arg(value: str) -> str:
    try:
        return normalize_fingerprint(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e))


# ---- entry point ----------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tombstone",
        description="Provable erasure: forget a person, issue a certificate, verify it.",
    )
    p.add_argument("--version", action="version", version=f"tombstone {__version__}")
    sub = p.add_subparsers(dest="command", metavar="COMMAND")

    def data_opt(sp, required_hint=False):
        sp.add_argument("--data", default=None if required_hint else DEFAULT_DATA, metavar="DIR",
                        help=("also re-check against the issuer's ledger in DIR" if required_hint
                              else f"Tombstone data folder (default: {DEFAULT_DATA})"))
        sp.add_argument("--keys", default=None, metavar="DIR",
                        help="key folder, if it moved since the vault was last used")

    f = sub.add_parser("forget", help="crypto-shred everything stored for a subject")
    f.add_argument("subject", help="the subject id used when the data was recorded")
    data_opt(f)
    f.set_defaults(func=cmd_forget)

    c = sub.add_parser("certificate", help="write an erasure certificate for an erased subject")
    c.add_argument("subject")
    data_opt(c)
    c.add_argument("-o", "--output", metavar="FILE", help="where to write it (default: print)")
    c.add_argument("--anchor", choices=["none", "local", "rekor"], default="none",
                   help="publish the log root externally: rekor = Sigstore's public log "
                        "(needs internet; publishes a hash only). Default: none")
    c.add_argument("--rekor-url", default=REKOR_PUBLIC_URL, help=argparse.SUPPRESS)
    c.add_argument("--rekor-key", metavar="PEM",
                   help="signing key for Rekor (default: DIR/anchor_key.pem, created if missing)")
    c.set_defaults(func=cmd_certificate)

    v = sub.add_parser("verify", help="check an erasure certificate (no access to the issuer needed)")
    v.add_argument("file", help="certificate JSON file, or - for stdin")
    data_opt(v, required_hint=True)
    v.add_argument("--offline", action="store_true", help="do not contact Rekor")
    v.add_argument("--strict", action="store_true", help="treat warnings as failures")
    v.add_argument("--expect-key", metavar="FINGERPRINT", type=_fingerprint_arg,
                   help="require this signing key (get the fingerprint from the issuer directly)")
    v.add_argument("--json", action="store_true", help="machine-readable output")
    v.add_argument("--rekor-url", default=REKOR_PUBLIC_URL,
                   help="the transparency log you trust (default: public Sigstore Rekor)")
    v.set_defaults(func=cmd_verify)

    k = sub.add_parser("fingerprint", help="show the fingerprint of your certificate signing key")
    k.add_argument("--data", default=DEFAULT_DATA, metavar="DIR",
                   help=f"Tombstone data folder (default: {DEFAULT_DATA})")
    k.add_argument("--rekor-key", metavar="PEM", help="signing key (default: DIR/anchor_key.pem)")
    k.set_defaults(func=cmd_fingerprint)
    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 2
    try:
        return args.func(args)
    except KeyFolderError as e:
        return _err(str(e))


if __name__ == "__main__":
    sys.exit(main())
