from __future__ import annotations

import hashlib
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .agents import build_remediation_plan, enrich_with_kimi, route_risk, triage_findings
from .models import Coverage, Finding, load_findings, read_json, write_json
from .reporting import render_report


class LocalPipeline:
    def __init__(
        self,
        root: Path,
        target: Path,
        output: Path,
        config: dict[str, Any],
        runtime: str = "docker",
        ai_enabled: bool = False,
        require_ai: bool = False,
        cosign_key: Path | None = None,
    ) -> None:
        self.root = root.resolve()
        self.target = target.resolve()
        self.output = output.resolve()
        self.config = config
        self.runtime = runtime
        self.ai_enabled = ai_enabled
        self.require_ai = require_ai
        self.cosign_key = cosign_key.resolve() if cosign_key else None
        self.cache = self.root / ".devsecops-cache"
        if self.target == self.cache or self.target in self.cache.parents:
            self.cache = self.target.parent / ".devsecops-cache"
        self.coverage: list[Coverage] = []
        self.findings: list[Finding] = []

    def run(self) -> int:
        self._validate()
        self.output.mkdir(parents=True, exist_ok=False)
        for directory in ("raw", "sbom", "agents", "evidence", "logs"):
            (self.output / directory).mkdir()
        self.cache.mkdir(parents=True, exist_ok=True)

        self._run_scanners()
        self.findings = load_findings(self.output)
        finding_dicts = [item.to_dict() for item in self.findings]
        write_json(self.output / "findings.json", finding_dicts)
        for item in self.coverage:
            item.findings = sum(finding.tool == item.tool for finding in self.findings)
        write_json(self.output / "coverage.json", [item.to_dict() for item in self.coverage])

        risk = route_risk(self.target)
        triage = triage_findings(self.findings)
        remediation = build_remediation_plan(self.findings)
        write_json(self.output / "agents" / "risk.json", risk)
        write_json(self.output / "agents" / "triage.json", triage)
        write_json(self.output / "agents" / "remediation.json", remediation)

        ai_review = None
        ai_ok = True
        if self.ai_enabled:
            try:
                ai_review = enrich_with_kimi(triage, self.config["ai"])
                ai_review["status"] = "failed" if ai_review["errors"] else "success"
                ai_ok = ai_review["status"] == "success"
            except (OSError, ValueError) as exc:
                ai_review = {"agent": "optional-kimi-reviewer", "status": "failed", "error": str(exc)}
                ai_ok = False
            write_json(self.output / "agents" / "kimi-review.json", ai_review)

        decision, opa_ok = self._evaluate_policy(finding_dicts)
        report = render_report(
            str(self.target), finding_dicts, [item.to_dict() for item in self.coverage], decision, risk, triage, ai_review
        )
        (self.output / "report.html").write_text(report, encoding="utf-8")
        self._write_evidence(decision, risk, ai_review)

        signature_ok = True
        if self.cosign_key:
            signature_ok = self._sign_evidence()
        print(f"Results: {self.output}")
        print(f"Release decision: {'ALLOW' if decision.get('allow') else 'DENY'}")
        for violation in decision.get("violations", [])[:20]:
            print(f"- {violation}")
        if len(decision.get("violations", [])) > 20:
            print(f"- ... {len(decision['violations']) - 20} more violations")
        if self.require_ai and not ai_ok:
            print("Required Kimi review failed; see agents/kimi-review.json")
        if (
            not opa_ok
            or not signature_ok
            or (self.require_ai and not ai_ok)
            or any(item.required and item.status != "success" for item in self.coverage)
        ):
            return 2
        return 0 if decision.get("allow") else 1

    def _validate(self) -> None:
        if self.require_ai and not self.ai_enabled:
            raise ValueError("--require-ai also requires --ai")
        if not self.target.is_dir():
            raise ValueError(f"Target is not a directory: {self.target}")
        if self.output == self.target or self.target in self.output.parents:
            raise ValueError("Output must be outside the scanned source tree")
        if self.output.exists():
            raise ValueError(f"Output directory already exists: {self.output}")
        if self.cosign_key and not self.cosign_key.is_file():
            raise ValueError(f"Cosign key is not a file: {self.cosign_key}")

    def _base_command(self, tool: str, network: bool = True) -> list[str]:
        command = [
            self.runtime,
            "run",
            "--rm",
            "--init",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--pids-limit",
            "256",
            "--memory",
            "2g",
            "--cpus",
            "2",
            "--mount",
            f"type=bind,source={self.target},target=/src,readonly",
            "--mount",
            f"type=bind,source={self.output},target=/out",
        ]
        if hasattr(os, "getuid") and hasattr(os, "getgid"):
            command.extend(["--user", f"{os.getuid()}:{os.getgid()}"])
        if not network:
            command.extend(["--network", "none"])
        return command

    def _execute(
        self,
        tool: str,
        arguments: list[str],
        expected_output: Path | None,
        network: bool = True,
        extra: list[str] | None = None,
        required: bool = True,
    ) -> tuple[bool, dict[str, Any]]:
        image = self.config["images"][tool]
        command = self._base_command(tool, network)
        command.extend(extra or [])
        command.extend([image, *arguments])
        timeout = int(self.config["timeouts_seconds"][tool])
        environment = os.environ.copy()
        environment.pop("KIMI_API_KEY", None)
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
                env=environment,
            )
            exit_code: int | None = result.returncode
            stdout, stderr = result.stdout, result.stderr
        except subprocess.TimeoutExpired as exc:
            exit_code = None
            stdout = str(exc.stdout or "")
            stderr = str(exc.stderr or "") + f"\nTimed out after {timeout} seconds"
        except OSError as exc:
            exit_code = None
            stdout, stderr = "", str(exc)
        (self.output / "logs" / f"{tool}.stdout.log").write_text(stdout, encoding="utf-8")
        (self.output / "logs" / f"{tool}.stderr.log").write_text(stderr, encoding="utf-8")
        output_ok = expected_output is None or (expected_output.is_file() and expected_output.stat().st_size > 0)
        success = exit_code == 0 and output_ok
        error = ""
        if exit_code != 0:
            error = (stderr.strip().splitlines() or ["Scanner execution failed"])[-1][:1000]
        elif not output_ok:
            error = "Scanner exited successfully but did not produce its required output"
        if tool != "opa" and tool != "cosign":
            self.coverage.append(
                Coverage(
                    tool=tool,
                    required=required,
                    status="success" if success else "failed",
                    image=image,
                    exit_code=exit_code,
                    error=error,
                )
            )
        return success, {"exit_code": exit_code, "error": error, "stdout": stdout, "stderr": stderr}

    def _run_scanners(self) -> None:
        gitleaks_arguments = [
            "detect",
            "--source=/src",
            "--report-format=json",
            "--report-path=/out/raw/gitleaks.json",
            "--redact=100",
            "--exit-code=0",
            "--no-banner",
        ]
        if not (self.target / ".git").exists():
            gitleaks_arguments.append("--no-git")
        self._execute(
            "gitleaks",
            gitleaks_arguments,
            self.output / "raw" / "gitleaks.json",
            network=False,
        )
        self._execute(
            "semgrep",
            [
                "scan",
                "--config=p/default",
                "--metrics=off",
                "--json",
                "--output=/out/raw/semgrep.json",
                "--exclude=.git",
                "/src",
            ],
            self.output / "raw" / "semgrep.json",
            extra=["--entrypoint", "semgrep"],
        )
        self.cache.joinpath("trivy").mkdir(parents=True, exist_ok=True)
        self._execute(
            "trivy",
            [
                "fs",
                "--scanners=vuln,misconfig",
                "--format=json",
                "--output=/out/raw/trivy.json",
                "--cache-dir=/cache/trivy",
                "/src",
            ],
            self.output / "raw" / "trivy.json",
            extra=["--mount", f"type=bind,source={self.cache / 'trivy'},target=/cache/trivy"],
        )
        self._execute(
            "syft",
            ["dir:/src", "-o", "spdx-json=/out/sbom/sbom.spdx.json"],
            self.output / "sbom" / "sbom.spdx.json",
            network=False,
            extra=["-e", "SYFT_CHECK_FOR_APP_UPDATE=false"],
        )

    def _evaluate_policy(self, findings: list[dict[str, Any]]) -> tuple[dict[str, Any], bool]:
        policy_input = {
            "findings": findings,
            "coverage": [item.to_dict() for item in self.coverage],
            "blocked_severities": self.config["blocked_severities"],
        }
        write_json(self.output / "policy-input.json", policy_input)
        output_path = self.output / "opa-result.json"
        success, result = self._execute(
            "opa",
            [
                "eval",
                "--format=json",
                "--data=/policy/release.rego",
                "--input=/out/policy-input.json",
                "data.devsecops.release",
            ],
            None,
            network=False,
            extra=["--mount", f"type=bind,source={self.root / 'policy' / 'release.rego'},target=/policy/release.rego,readonly"],
        )
        if not success:
            decision = {"allow": False, "violations": ["Policy engine failed; release denied"], "error": result["error"]}
            write_json(self.output / "decision.json", decision)
            return decision, False
        (self.output / "logs" / "opa.stdout.log").rename(output_path)
        try:
            payload = read_json(output_path)
            value = payload["result"][0]["expressions"][0]["value"]
            decision = {"allow": bool(value["allow"]), "violations": sorted(value.get("violations", []))}
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            decision = {"allow": False, "violations": ["Invalid policy-engine response; release denied"], "error": str(exc)}
            write_json(self.output / "decision.json", decision)
            return decision, False
        write_json(self.output / "decision.json", decision)
        return decision, True

    def _source_digest(self) -> str:
        digest = hashlib.sha256()
        paths = sorted((path for path in self.target.rglob("*") if path.is_file() and not path.is_symlink()), key=lambda p: p.as_posix())
        for path in paths:
            if ".git" in path.parts:
                continue
            relative = path.relative_to(self.target).as_posix()
            digest.update(relative.encode("utf-8"))
            digest.update(b"\0")
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            digest.update(b"\0")
        return digest.hexdigest()

    def _write_evidence(self, decision: dict[str, Any], risk: dict[str, Any], ai_review: dict[str, Any] | None) -> None:
        artifacts = {}
        for path in sorted(self.output.rglob("*")):
            if path.is_file() and path.name != "manifest.json":
                artifacts[path.relative_to(self.output).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
        manifest = {
            "schema_version": "1.0",
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "source_sha256": self._source_digest(),
            "target_name": self.target.name,
            "source_file_count": risk["file_count"],
            "policy_sha256": hashlib.sha256((self.root / "policy" / "release.rego").read_bytes()).hexdigest(),
            "images": {key: self.config["images"][key] for key in ("gitleaks", "semgrep", "trivy", "syft", "opa")},
            "coverage": [item.to_dict() for item in self.coverage],
            "decision": decision,
            "ai_used": self.ai_enabled,
            "ai_authority": "advisory only",
            "artifacts_sha256": artifacts,
            "trust_boundary": "Local evidence is supporting evidence; independently verify source and artifacts in CI/CD",
        }
        write_json(self.output / "evidence" / "manifest.json", manifest)

    def _sign_evidence(self) -> bool:
        extra = [
            "--mount",
            f"type=bind,source={self.cosign_key},target=/key/cosign.key,readonly",
            "-e",
            "COSIGN_PASSWORD",
        ]
        success, _ = self._execute(
            "cosign",
            [
                "sign-blob",
                "--yes",
                "--key=/key/cosign.key",
                "--output-signature=/out/evidence/manifest.sig",
                "/out/evidence/manifest.json",
            ],
            self.output / "evidence" / "manifest.sig",
            network=False,
            extra=extra,
        )
        return success
