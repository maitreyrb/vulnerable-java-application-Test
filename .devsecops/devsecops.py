from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True

from assurance.agents import validate_kimi_base_url
from assurance.models import read_json
from assurance.pipeline import LocalPipeline

ROOT = Path(__file__).resolve().parent


def load_config(path: Path) -> dict:
    config = read_json(path)
    required = {"images", "timeouts_seconds", "blocked_severities", "ai"}
    missing = required.difference(config)
    if missing:
        raise ValueError(f"Missing configuration keys: {', '.join(sorted(missing))}")
    return config


def doctor(config: dict, runtime: str) -> int:
    healthy = True
    executable = shutil.which(runtime)
    if not executable:
        print(f"FAIL {runtime}: executable not found")
        return 2
    try:
        result = subprocess.run(
            [runtime, "version", "--format", "{{.Server.Version}}"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if result.returncode == 0:
            print(f"OK   {runtime}: server {result.stdout.strip()}")
        else:
            healthy = False
            print(f"FAIL {runtime}: daemon unavailable; start Docker Desktop or your container service")
    except (OSError, subprocess.TimeoutExpired) as exc:
        healthy = False
        print(f"FAIL {runtime}: {exc}")
    for tool, image in config["images"].items():
        print(f"INFO {tool}: {image}")
    validate_kimi_base_url(config["ai"]["base_url"])
    print(f"INFO Kimi model: {config['ai']['model']}")
    print(f"INFO KIMI_API_KEY: {'set' if os.environ.get('KIMI_API_KEY') else 'not set; required with --ai'}")
    return 0 if healthy else 2


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description="Local, evidence-driven open-source DevSecOps pipeline")
    subparsers = result.add_subparsers(dest="command", required=True)
    scan = subparsers.add_parser("scan", help="Scan a source directory without executing repository code")
    scan.add_argument("target", nargs="?", default=".", help="Source directory to scan")
    scan.add_argument("--output", type=Path, help="New output directory; defaults to .devsecops-results/<run-id>")
    scan.add_argument("--config", type=Path, default=ROOT / "config.json")
    scan.add_argument("--runtime", default="docker", help="Container executable (default: docker)")
    scan.add_argument("--ai", action="store_true", help="Add advisory Kimi explanations; never changes policy")
    scan.add_argument("--require-ai", action="store_true", help="Return operational failure if any required Kimi review fails")
    scan.add_argument("--kimi-model", help="Override the configured Kimi model")
    scan.add_argument("--kimi-base-url", help="Official HTTPS Kimi API base URL")
    scan.add_argument("--cosign-key", type=Path, help="Existing Cosign private key used to sign evidence")
    check = subparsers.add_parser("doctor", help="Check local container and Kimi configuration")
    check.add_argument("--config", type=Path, default=ROOT / "config.json")
    check.add_argument("--runtime", default="docker")
    return result


def main() -> int:
    args = parser().parse_args()
    try:
        config = load_config(args.config.resolve())
        if args.command == "doctor":
            return doctor(config, args.runtime)
        if args.kimi_model:
            config["ai"]["model"] = args.kimi_model
        if args.kimi_base_url:
            config["ai"]["base_url"] = args.kimi_base_url
        run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        target = Path(args.target).resolve()
        default_base = ROOT / ".devsecops-results"
        if target == default_base or target in default_base.parents:
            default_base = target.parent / ".devsecops-results"
        output = args.output or default_base / run_id
        pipeline = LocalPipeline(
            root=ROOT,
            target=target,
            output=output,
            config=config,
            runtime=args.runtime,
            ai_enabled=args.ai,
            require_ai=args.require_ai,
            cosign_key=args.cosign_key,
        )
        return pipeline.run()
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
