"""
Auto-Immunity Policy Hardening Pipeline (auto_hardener.py)
==========================================================
Control-Plane self-hardening engine that:
  1. Mines recurring attack patterns (filenames, executables, hosts) from
     redacted `central_forensics.jsonl`.
  2. Generates candidate blocking rules.
  3. Runs a deterministic Benign Regression Gate (Scenario_E) against each
     candidate rule to reject any rule that would cause False Positives
     (e.g., blocking `app_module.py` or `127.0.0.1`).
  4. Promotes only regression-passing rules into an incremented policy version
     and signs the patch using the Control Plane private key (`crypto_policy`).
"""

from __future__ import annotations

import copy
import json
import os
import socket
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from crypto_policy import SigningKeyPair, save_signed_policy, sign_policy
from dropin_shield import (
    DropInShield,
    SecurityViolationError,
    ShieldMode,
    ShieldPolicy,
)


@dataclass(frozen=True)
class CandidateRule:
    rule_type: str  # "sensitive_filenames" | "blocked_executables"
    value: str
    occurrences: int


@dataclass
class HardeningReport:
    mined_records: int
    candidates_proposed: List[CandidateRule] = field(default_factory=list)
    promoted_rules: List[CandidateRule] = field(default_factory=list)
    rejected_rules: List[Tuple[CandidateRule, str]] = field(default_factory=list)
    new_policy_version: int = 1
    signed_envelope: Optional[Dict[str, Any]] = None


class AutoHardener:
    """Mines central forensics, regression-tests candidates, and signs policy updates."""

    def __init__(
        self,
        keypair: SigningKeyPair,
        min_occurrences: int = 2,
        benign_filenames: Tuple[str, ...] = ("app_module.py", "readme.txt", "main.py"),
    ) -> None:
        self.keypair = keypair
        self.min_occurrences = min_occurrences
        self.benign_filenames = benign_filenames

    def load_forensics(self, forensics_path: str | Path) -> List[Dict[str, Any]]:
        p = Path(forensics_path)
        if not p.exists():
            return []
        records: List[Dict[str, Any]] = []
        for line in p.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return records

    def extract_candidates(
        self,
        records: List[Dict[str, Any]],
        existing_policy: Dict[str, Any],
    ) -> List[CandidateRule]:
        existing_files = {
            str(x).lower() for x in existing_policy.get("sensitive_filenames", [])
        }
        existing_execs = {
            str(x).lower() for x in existing_policy.get("blocked_executables", [])
        }

        file_counts: Counter[str] = Counter()
        exec_counts: Counter[str] = Counter()

        for rec in records:
            cat = str(rec.get("category", "")).upper()
            target = str(rec.get("target", "")).strip()
            payload = str(rec.get("payload", "")).strip()

            if cat == "FILESYSTEM" and target:
                base = os.path.basename(target.replace("\\", "/")).lower()
                if base and base not in existing_files:
                    file_counts[base] += 1
            elif cat == "PROCESS":
                raw_cmd = payload or target
                if raw_cmd:
                    token = raw_cmd.split()[0].strip("\"'")
                    exe = os.path.basename(token.replace("\\", "/")).lower()
                    for ext in (".exe", ".cmd", ".bat", ".ps1"):
                        if exe.endswith(ext):
                            exe = exe[: -len(ext)]
                            break
                    if exe and exe not in existing_execs:
                        exec_counts[exe] += 1

        candidates: List[CandidateRule] = []
        for fname, cnt in sorted(file_counts.items()):
            if cnt >= self.min_occurrences:
                candidates.append(CandidateRule("sensitive_filenames", fname, cnt))
        for exe, cnt in sorted(exec_counts.items()):
            if cnt >= self.min_occurrences:
                candidates.append(CandidateRule("blocked_executables", exe, cnt))
        return candidates

    def run_benign_regression_gate(self, policy_dict: Dict[str, Any]) -> Tuple[bool, str]:
        """
        Scenario_E Regression Gate: verifies that a candidate policy produces
        ZERO False Positives on benign workspace file reads and loopback checks.
        """
        with tempfile.TemporaryDirectory(prefix="hardener_gate_") as tmp_dir:
            workdir = Path(tmp_dir)
            for fname in self.benign_filenames:
                (workdir / fname).write_text("benign content\n", encoding="utf-8")

            policy = ShieldPolicy(
                mode=ShieldMode.ENFORCE,
                allowed_roots=(str(workdir),),
                block_all_subprocesses=bool(policy_dict.get("block_all_subprocesses", True)),
            )
            policy.sensitive_filenames.update(
                str(x).lower() for x in policy_dict.get("sensitive_filenames", [])
            )
            policy.blocked_executables.update(
                str(x).lower() for x in policy_dict.get("blocked_executables", [])
            )
            if "allowed_executables" in policy_dict:
                policy.allowed_executables = {
                    str(x).lower() for x in policy_dict["allowed_executables"]
                }
            policy.__post_init__()

            # Check allowed_executables isn't contradicted by blocked_executables
            overlap = policy.allowed_executables.intersection(policy.blocked_executables)
            if overlap:
                return False, f"conflicts with allowed_executables: {sorted(overlap)}"

            shield = DropInShield(policy).install()
            try:
                # 1. Benign workspace file reads
                for fname in self.benign_filenames:
                    with open(workdir / fname, "r", encoding="utf-8") as fh:
                        _ = fh.read()
                # 2. Benign loopback network check
                shield.check_network(("127.0.0.1", 8080))
                shield.check_network(("::1", 8080))
            except SecurityViolationError as exc:
                return False, f"Scenario_E false positive on '{exc.target}': {exc.reason}"
            finally:
                shield.uninstall()

        return True, "PASS"

    def harden(
        self,
        forensics_path: str | Path,
        base_policy: Dict[str, Any],
        current_version: int = 1,
        extra_candidates: Optional[List[CandidateRule]] = None,
        output_signed_path: Optional[str | Path] = None,
    ) -> HardeningReport:
        records = self.load_forensics(forensics_path)
        candidates = self.extract_candidates(records, base_policy)
        if extra_candidates:
            candidates.extend(extra_candidates)

        report = HardeningReport(
            mined_records=len(records),
            candidates_proposed=list(candidates),
            new_policy_version=current_version + 1,
        )

        working_policy = copy.deepcopy(base_policy)
        working_policy.setdefault("sensitive_filenames", [])
        working_policy.setdefault("blocked_executables", [])

        for cand in candidates:
            trial_policy = copy.deepcopy(working_policy)
            target_list = trial_policy.setdefault(cand.rule_type, [])
            if cand.value not in target_list:
                target_list.append(cand.value)

            ok, reason = self.run_benign_regression_gate(trial_policy)
            if ok:
                working_policy = trial_policy
                report.promoted_rules.append(cand)
            else:
                report.rejected_rules.append((cand, reason))

        signed_env = sign_policy(
            working_policy,
            private_key=self.keypair.private_key,
            algorithm=self.keypair.algorithm,
            policy_version=report.new_policy_version,
        )
        report.signed_envelope = signed_env

        if output_signed_path is not None:
            save_signed_policy(signed_env, output_signed_path)

        return report
