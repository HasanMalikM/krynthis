
"""Command-line entry point."""
import argparse
import sys
from pathlib import Path
import json

from .engine.orchestrator import scan_project
from .reports.json_report import to_json
from .reports.csv_report import to_csv
from .reports.html_report import to_html
from .core.krynthis_core import KrynthisCore, generate_recipient_keys

def main(argv=None):
    parser = argparse.ArgumentParser(prog="krynthis-inspector")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan")
    scan.add_argument("project")
    scan.add_argument("--output", "-o", default="./krynthis-report")

    migrate = sub.add_parser("migrate")
    migrate.add_argument("file")
    migrate.add_argument("--output", "-o", default="./migrated")

    args = parser.parse_args(argv)

    if args.command == "scan":
        print(f"[krynthis] Scanning {args.project}...")
        result = scan_project(args.project)
        out = Path(args.output)
        out.mkdir(parents=True, exist_ok=True)
        (out / "report.json").write_text(to_json(result), encoding="utf-8")
        (out / "report.csv").write_text(to_csv(result), encoding="utf-8")
        (out / "report.html").write_text(to_html(result), encoding="utf-8")
        print(f"[krynthis] Findings: {len(result.findings)}")
        return 0

    elif args.command == "migrate":
        target_file = Path(args.file)
        if not target_file.exists():
            print(f"[krynthis] Error: File {target_file} not found.")
            return 1
        print(f"[krynthis] Migrating {target_file.name} to Hybrid PQC...")
        data = target_file.read_bytes()
        keys = generate_recipient_keys()
        client = KrynthisCore()
        envelope = client.encrypt(data, keys["x25519_pub"], keys["mlkem_pub"])
        out_dir = Path(args.output)
        out_dir.mkdir(parents=True, exist_ok=True)
        enc_path = out_dir / (target_file.name + ".krynthis")
        with open(enc_path, "wb") as f:
            f.write(envelope.encrypted_payload)
        key_path = out_dir / (target_file.name + ".key")
        with open(key_path, "w") as f:
            json.dump({"x25519_priv": keys["x25519_priv"].hex(), "mlkem_priv": keys["mlkem_priv"].hex()}, f)
        print(f"[krynthis] Success! Migrated file saved to: {enc_path}")
        print(f"[krynthis] Decryption key saved to: {key_path}")
        return 0

    return 1

if __name__ == "__main__":
    raise SystemExit(main())
