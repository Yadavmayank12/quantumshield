import argparse
import sys
import os
import json

# Ensure stdout handles UTF-8 on Windows consoles
if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except Exception:
        pass

from .discovery import CryptoScanner
from .cbom import CBOMGenerator
from .risk import RiskCalculator
from .recommender import MigrationRecommender
from .refactor import CodeRefactorer
from .web import start_server

def main():
    parser = argparse.ArgumentParser(
        prog="quantumshield",
        description="QuantumShield: Post-Quantum Cryptography Migration Toolkit"
    )

    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # SCAN subcommand
    scan_parser = subparsers.add_parser("scan", help="Scan codebase for quantum-vulnerable crypto and generate CBOM")
    scan_parser.add_argument("path", help="Directory or file path to scan")
    scan_parser.add_argument("--output", "-o", help="Path to save CycloneDX CBOM JSON file")
    scan_parser.add_argument("--fail-on-critical", action="store_true", help="Exit with non-zero status if CRITICAL findings exist")

    # RISK subcommand
    risk_parser = subparsers.add_parser("risk", help="Calculate quantum risk score for findings")
    risk_parser.add_argument("path", help="Directory path to evaluate")
    risk_parser.add_argument("--exposure", choices=["public", "internal", "offline"], default="public", help="Network exposure level")
    risk_parser.add_argument("--retention", choices=["10+", "5-10", "1-5", "<1"], default="10+", help="Data shelf-life retention years")
    risk_parser.add_argument("--compliance", choices=["cnsa", "pci", "internal"], default="cnsa", help="Compliance framework")

    # REFACTOR subcommand
    refactor_parser = subparsers.add_parser("refactor", help="Automatically refactor vulnerable crypto code to NIST PQC")
    refactor_parser.add_argument("path", help="File or directory path to refactor")
    refactor_parser.add_argument("--mode", choices=["hybrid", "pqc"], default="hybrid", help="Refactoring mode (hybrid or direct pqc)")
    refactor_parser.add_argument("--write", "-w", action="store_true", help="Overwrites target file(s) with refactored PQC code")

    # UI subcommand
    ui_parser = subparsers.add_parser("ui", help="Launch interactive Web Dashboard GUI")
    ui_parser.add_argument("--port", type=int, default=None, help="Port to run web server on (defaults to PORT env or 8080)")
    ui_parser.add_argument("--host", default="0.0.0.0", help="Host interface to bind (default 0.0.0.0)")
    ui_parser.add_argument("--no-browser", action="store_true", help="Do not automatically open browser")
    ui_parser.add_argument("--app", action="store_true", help="Open GUI in a standalone desktop app window")

    # GUI subcommand (alias for standalone window)
    gui_parser = subparsers.add_parser("gui", help="Launch QuantumShield in a standalone desktop GUI window")
    gui_parser.add_argument("--port", type=int, default=None, help="Port to run web server on (defaults to PORT env or 8080)")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    if args.command == "scan":
        scanner = CryptoScanner(args.path)
        findings = scanner.scan()

        print("==================================================")
        print("[QuantumShield] Crypto Discovery Engine")
        print(f"Scanning target: {os.path.abspath(args.path)}")
        print(f"Total findings: {len(findings)}")
        print("==================================================")

        for idx, f in enumerate(findings, 1):
            print(f"[{idx}] {f.severity} | {f.algorithm} ({f.category})")
            print(f"    File: {f.file_path}:{f.line_number}")
            print(f"    Code: {f.line_content}")
            print(f"    Recommendation: {f.recommendation}\n")

        if args.output:
            generator = CBOMGenerator(project_name=os.path.basename(os.path.abspath(args.path)))
            generator.export_json(findings, args.output)
            print(f"[+] Exported CycloneDX 1.6 CBOM to: {args.output}")

        if args.fail_on_critical:
            criticals = sum(1 for f in findings if f.severity == "CRITICAL")
            if criticals > 0:
                print(f"[!] CI/CD Check Failed: Found {criticals} CRITICAL quantum-vulnerable usages.")
                sys.exit(1)

    elif args.command == "risk":
        scanner = CryptoScanner(args.path)
        findings = scanner.scan()
        calculator = RiskCalculator(exposure=args.exposure, retention=args.retention, compliance=args.compliance)
        assessment = calculator.evaluate(findings)

        print("==================================================")
        print("[QuantumShield] Risk Assessment")
        print(f"Overall Risk Score: {assessment['overall_score']}/100 [{assessment['risk_level']}]")
        print(f"HNDL Exposure: {assessment['hndl_exposure']}")
        print(f"Summary: {assessment['summary']}")
        print("==================================================")

    elif args.command == "refactor":
        target = os.path.abspath(args.path)
        if os.path.isfile(target):
            files = [target]
        else:
            files = [os.path.join(r, f) for r, _, fs in os.walk(target) for f in fs]

        total_changes = 0
        for fpath in files:
            try:
                refactored_code, count = CodeRefactorer.refactor_file(fpath, write=args.write, mode=args.mode)
                if count > 0:
                    total_changes += count
                    status = "WRITTEN" if args.write else "DRY-RUN (Use --write to apply)"
                    print(f"[{status}] {fpath} ({count} refactored statements)")
            except Exception:
                pass

        print(f"\nCompleted refactoring. Total transformations: {total_changes}")

    elif args.command == "ui":
        start_server(
            port=args.port,
            host=args.host,
            open_browser=not args.no_browser,
            app_window=args.app
        )

    elif args.command == "gui":
        start_server(
            port=args.port,
            host="127.0.0.1",
            open_browser=True,
            app_window=True
        )

if __name__ == "__main__":
    main()
