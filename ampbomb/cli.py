import argparse
import sys
from pathlib import Path

from ampbomb import report
from ampbomb.scanner import scan

_FORMATTERS = {
    "json": report.to_json,
    "sarif": report.to_sarif,
    "markdown": report.to_markdown,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ampbomb")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="scan a path, org, or repo")
    scan_parser.add_argument("path", nargs="?", default=".", help="path to scan")
    scan_parser.add_argument("--org", help="scan every repo in a GitHub org")
    scan_parser.add_argument("--repo", help="scan a single GitHub repo (owner/name)")
    scan_parser.add_argument(
        "--format",
        choices=["json", "sarif", "markdown"],
        default="sarif",
        help="output format",
    )
    scan_parser.add_argument("--output", help="write output to this file instead of stdout")
    scan_parser.add_argument(
        "--fail-on-severity",
        dest="fail_on_severity",
        choices=["critical", "high", "medium", "low", "none"],
        default=None,
        help="exit with a non-zero status if any finding is at or above this severity",
    )
    scan_parser.add_argument(
        "--experimental-recursive-depth",
        dest="experimental_recursive_depth",
        action=argparse.BooleanOptionalAction,
        default=False,
        help=(
            "run the recursive-depth check (off by default - dogfooding against "
            "real repos found a 2-in-3 false-positive rate, see README)"
        ),
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        return _run_scan(args)

    parser.print_help()
    return 1


def _run_scan(args: argparse.Namespace) -> int:
    if args.org or args.repo:
        print("scanning a --org or --repo is not implemented yet", file=sys.stderr)
        return 1

    exclude_checks = frozenset() if args.experimental_recursive_depth else frozenset({"recursive-depth"})

    try:
        findings = scan(Path(args.path), exclude_checks=exclude_checks)
    except FileNotFoundError as e:
        print(str(e), file=sys.stderr)
        return 1

    output_text = _FORMATTERS[args.format](findings)

    if args.output:
        Path(args.output).write_text(output_text)
    else:
        print(output_text)

    if args.fail_on_severity and args.fail_on_severity != "none" and any(
        report.SEVERITY_RANK.get(f.severity, 0) >= report.SEVERITY_RANK[args.fail_on_severity]
        for f in findings
    ):
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
