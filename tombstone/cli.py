"""
cli.py  -  the `tombstone` command.

    tombstone forget SUBJECT              crypto-shred everything stored for SUBJECT
    tombstone certificate SUBJECT -o FILE write an erasure certificate
    tombstone verify FILE                 check a certificate (anyone can run this)

Data is read from ./tombstone_data unless you pass --data DIR. Recording data
is done from Python (Vault.record / Vault.store_at); the CLI covers the steps
that happen when a person asks to be forgotten, and the check a third party runs.

Exit codes: 0 ok, 1 a check failed or the action was refused, 2 bad usage.
"""

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .anchor import REKOR_PUBLIC_URL, AnchorError, LocalAnchor, RekorAnchor
from .certificate import FAIL, PASS, WARN, verify_certificate

DEFAULT_DATA = "tombstone_data"
_MARK = {PASS: "PASS", FAIL: "FAIL", WARN: "WARN"}


def _err(msg: str) -> int:
    print(f"tombstone: {msg}", file=sys.stderr)
    return 1


def _open_vault(data_dir: str):
    """Open an EXISTING vault. Refuse rather than silently create an empty one."""
    if not (Path(data_dir) / "ledger.jsonl").exists():
        return None
    from .vault import Vault
    return Vault(data_dir)


def _no_vault(data_dir: str) -> int:
    return _err(f"no Tombstone data found in '{data_dir}' (use --data DIR to point at it)")


# ---- forget ---------------------------------------------------------------

def cmd_forget(args) -> int:
    vault = _open_vault(args.data)
    if vault is None:
        return _no_vault(args.data)
    events = vault.ledger.events_for(args.subject)
    if not events:
        return _err(f"nothing has been recorded for '{args.subject}'; check the subject id")
    already = any(e["event_type"] == "erase" for e in events) and not vault.keys.has_key(args.subject)
    if already:
        print(f"'{args.subject}' was already erased. Nothing to do.")
        print(f"Next: tombstone certificate {args.subject} --data {args.data} -o {args.subject}-erasure.json")
        return 0
    footprint = sorted(vault.lineage.locations(args.subject) - {"external"})
    entry = vault.erase(args.subject)
    print(f"Erased '{args.subject}': key destroyed, every encrypted copy is now unreadable.")
    if footprint:
        print(f"  copies covered: {', '.join(footprint)}")
    print(f"  logged as ledger entry #{entry['index']}")
    print(f"Next: tombstone certificate {args.subject} --data {args.data} -o {args.subject}-erasure.json")
    return 0


# ---- certificate ----------------------------------------------------------

def cmd_certificate(args) -> int:
    vault = _open_vault(args.data)
    if vault is None:
        return _no_vault(args.data)
    if vault.keys.has_key(args.subject):
        return _err(f"'{args.subject}' has not been erased yet. Run: tombstone forget {args.subject}")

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

    report = verify_certificate(cert, online=not args.offline, rekor_url=args.rekor_url)

    if args.data:
        vault = _open_vault(args.data)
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
    v.add_argument("--json", action="store_true", help="machine-readable output")
    v.add_argument("--rekor-url", default=REKOR_PUBLIC_URL,
                   help="the transparency log you trust (default: public Sigstore Rekor)")
    v.set_defaults(func=cmd_verify)
    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
