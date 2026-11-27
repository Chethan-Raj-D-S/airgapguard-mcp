"""Command-line interface for AirgapGuard."""
from __future__ import annotations

import argparse
import json
import sys
from airgapguard.core.auditor import WorkspaceAuditor
from airgapguard.core.entropy import calculate_shannon_entropy
from airgapguard.core.sanitizer import SecretSanitizer
from airgapguard.mcp.server import main as run_mcp_server


def main():
    parser = argparse.ArgumentParser(
        prog="airgapguard",
        description="100% Offline Secret & PII Scrubbing Sentinel MCP Server",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # Serve command (MCP stdio)
    subparsers.add_parser("serve", help="Launch the JSON-RPC 2.0 stdio MCP server")

    # Sanitize command
    san_parser = subparsers.add_parser("sanitize", help="Scrub credentials and PII from a file or string")
    san_parser.add_argument("input", help="Text string or path to a file to sanitize")

    # Desanitize command
    desan_parser = subparsers.add_parser("desanitize", help="Restore original secrets into a sanitized patch")
    desan_parser.add_argument("sanitized_text", help="Text containing <AIRGAP_...> placeholders")
    desan_parser.add_argument("--session", required=True, help="Session mapping ID")

    # Audit command
    audit_parser = subparsers.add_parser("audit", help="Audit workspace for exposed credential files")
    audit_parser.add_argument("directory", nargs="?", default=".", help="Directory to audit")

    # Entropy command
    ent_parser = subparsers.add_parser("entropy", help="Calculate Shannon entropy for candidate secret")
    ent_parser.add_argument("token", help="Candidate token or string")

    # Canary command
    subparsers.add_parser("canary", help="Generate safe mock canary environment variables")

    args = parser.parse_args()

    if args.command == "serve" or args.command is None:
        run_mcp_server()
        return

    sanitizer = SecretSanitizer()

    if args.command == "sanitize":
        import pathlib
        p = pathlib.Path(args.input)
        raw_text = p.read_text(encoding="utf-8") if p.exists() and p.is_file() else args.input
        res = sanitizer.sanitize(raw_text)
        print(f"\n[SANITIZATION COMPLETE ({res.elapsed_ms}ms)]")
        print(f"Session ID: {res.mapping_session_id}")
        print(f"Secrets Detected: {res.detections_count} (Categories: {', '.join(res.detected_categories) if res.detected_categories else 'None'})")
        print("-" * 60)
        print(res.sanitized_text)

    elif args.command == "desanitize":
        try:
            res = sanitizer.desanitize(args.sanitized_text, args.session)
            print(f"\n[DESANITIZATION RESTORED ({res.elapsed_ms}ms)]")
            print(f"Replacements: {res.replacements_count}")
            print("-" * 60)
            print(res.restored_text)
        except KeyError as e:
            print(f"Error: {e}")
            sys.exit(1)

    elif args.command == "audit":
        auditor = WorkspaceAuditor(args.directory)
        rep = auditor.audit()
        print(f"\n[WORKSPACE AUDIT REPORT: {rep.scanned_path}]")
        print(f"Risk Level: {rep.risk_level} | Files Scanned: {rep.total_files_scanned} | Exposed: {rep.exposed_files_count}")
        if rep.exposed_files:
            print("-" * 60)
            for f in rep.exposed_files:
                print(f"[{f.severity}] {f.file_type}: {f.relative_path} ({round(f.size_bytes/1024, 1)} KB)")
        if rep.recommendations:
            print("\nRecommendations:")
            for r in rep.recommendations:
                print(f"  • {r}")

    elif args.command == "entropy":
        score = calculate_shannon_entropy(args.token)
        print(f"Token Length: {len(args.token)}")
        print(f"Shannon Entropy: {score} bits/char (Threshold: 4.3)")
        print(f"Verdict: {'Probable High-Entropy Secret / Password' if score >= 4.3 and len(args.token) >= 16 else 'Normal Text'}")

    elif args.command == "canary":
        canaries = {
            "DATABASE_URL": "postgresql://canary_user:mock_pass_837194@localhost:5432/canary_db",
            "OPENAI_API_KEY": "sk-proj-CANARYmock000000000000000000000000000000000000000000000000",
            "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7CANARY0",
            "AWS_SECRET_ACCESS_KEY": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYCANARYmock8",
        }
        print("\n[MOCK CANARY ENVIRONMENT VARIABLES]")
        for k, v in canaries.items():
            print(f"{k}={v}")


if __name__ == "__main__":
    main()
