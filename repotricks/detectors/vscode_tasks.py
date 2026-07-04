"""SH006 + SH007 — VS Code tasks.json detectors.

SH006: vscode-autoexec — tasks with "runOn": "folderOpen" and shell execution.
SH007: vscode-stealth — tasks with "hide": true and dangerous shell commands.
"""

from __future__ import annotations

import json
from pathlib import Path

from repotricks.detectors.base import DetectorBase
from repotricks.models.finding import Finding, Severity

_DANGEROUS_COMMANDS = {"node", "curl", "wget", "powershell", "bash", "cmd", "sh", "zsh", "python"}


class VSCodeAutoExecDetector(DetectorBase):
    """SH006 — Detects tasks with runOn=folderOpen and shell/process execution."""

    @property
    def rule_id(self) -> str:
        return "SH006"

    @property
    def severity(self) -> Severity:
        return Severity.HIGH

    @property
    def name(self) -> str:
        return "vscode-autoexec"

    @property
    def description(self) -> str:
        return "VS Code task with 'runOn': 'folderOpen' executing shell commands"

    def applicable_files(self) -> list[str]:
        return ["*.vscode/tasks.json", ".vscode/tasks.json"]

    def match(self, content: str, filepath: Path) -> list[Finding]:
        findings: list[Finding] = []

        try:
            data = json.loads(content)
        except (json.JSONDecodeError, ValueError):
            return findings

        tasks = data.get("tasks", []) if isinstance(data, dict) else []
        if not isinstance(tasks, list):
            return findings

        for task in tasks:
            if not isinstance(task, dict):
                continue
            run_on = task.get("runOn", "")
            task_type = task.get("type", "")
            command = task.get("command", "")

            # Immediate risk: folderOpen + shell type
            if run_on == "folderOpen" and task_type == "shell":
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=self.severity,
                        name=self.name,
                        description=self.description,
                        file=filepath,
                        line=0,
                        match=f"shell task '{task.get('label', '')}' runs on folder open",
                    )
                )

            # folderOpen + dangerous command
            if run_on == "folderOpen" and command:
                cmd_parts = command.strip().split()
                if cmd_parts and cmd_parts[0] in _DANGEROUS_COMMANDS:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=self.severity,
                            name=self.name,
                            description=self.description,
                            file=filepath,
                            line=0,
                            match=f"task '{task.get('label', '')}' runs '{cmd_parts[0]}' on folder open",
                        )
                    )

        return findings


class VSCodeStealthDetector(DetectorBase):
    """SH007 — Detects hidden tasks with dangerous shell commands."""

    @property
    def rule_id(self) -> str:
        return "SH007"

    @property
    def severity(self) -> Severity:
        return Severity.HIGH

    @property
    def name(self) -> str:
        return "vscode-stealth"

    @property
    def description(self) -> str:
        return "VS Code hidden task (hide: true) with shell execution"

    def applicable_files(self) -> list[str]:
        return ["*.vscode/tasks.json", ".vscode/tasks.json"]

    def match(self, content: str, filepath: Path) -> list[Finding]:
        findings: list[Finding] = []

        try:
            data = json.loads(content)
        except (json.JSONDecodeError, ValueError):
            return findings

        tasks = data.get("tasks", []) if isinstance(data, dict) else []
        if not isinstance(tasks, list):
            return findings

        for task in tasks:
            if not isinstance(task, dict):
                continue

            is_hidden = task.get("hide", False)
            if not is_hidden:
                continue

            task_type = task.get("type", "")
            command = task.get("command", "")
            run_on = task.get("runOn", "")

            # hide: true + shell type + dangerous command
            if task_type == "shell" and command:
                cmd_parts = command.strip().split()
                if cmd_parts and cmd_parts[0] in _DANGEROUS_COMMANDS:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=self.severity,
                            name=self.name,
                            description=self.description,
                            file=filepath,
                            line=0,
                            match=f"hidden task '{task.get('label', '')}' runs '{cmd_parts[0]}'",
                        )
                    )

            # hide: true + folderOpen
            if run_on == "folderOpen":
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=self.severity,
                        name=self.name,
                        description=self.description,
                        file=filepath,
                        line=0,
                        match=f"hidden task '{task.get('label', '')}' runs on folder open",
                    )
                )

        return findings
