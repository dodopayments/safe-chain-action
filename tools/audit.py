#!/usr/bin/env python3
"""Audit GitHub Actions workflows and local composite actions for safe-chain coverage.

For every job (or composite action) that runs a package install command, every install step must
be preceded by a ``dodopayments/safe-chain-action@<40-hex SHA>`` step that comes after the most
recent toolchain-setup step (setup-node, setup-python, setup-uv, setup-bun, pnpm/action-setup).
A toolchain setup prepends its own bin directory to PATH, which would shadow the safe-chain shims
if it ran after the action.

Usage:
    audit.py [--json] PATH [PATH ...]

Each PATH is a repository root (``.github/workflows/*.y[a]ml`` and ``.github/actions/**/action.y[a]ml``
are scanned) or a single workflow / action file. Exit status: 0 when there are no violations,
1 when there is at least one violation (unparsable files count as violations), 2 on usage errors.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

ACTION_REPO = "dodopayments/safe-chain-action"
_ACTION_USES = re.compile(r"^dodopayments/safe-chain-action@(?P<ref>\S+)$", re.IGNORECASE)
_SHA = re.compile(r"^[0-9a-f]{40}$")

TOOLCHAIN_ACTIONS = (
    "actions/setup-node",
    "actions/setup-python",
    "astral-sh/setup-uv",
    "oven-sh/setup-bun",
    "pnpm/action-setup",
)

# A command word at the start of a shell command: line start, or after ; & | ( ` $( or `then`/`do`.
_CMD_START = r"(?:^|[;&|(`]|\$\(|\bthen\b|\bdo\b|\bexec\b|\bsudo\b|\bxargs\b)\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*"
_END = r"(?=$|[\s;&|)`])"
# Global options before the subcommand, e.g. `npm --prefix web ci`, `uv --directory web sync`,
# `pip --disable-pip-version-check install`. Whether an option takes a separate value is unknown,
# so the value is optional and the regex backtracks: `npm --prefix tool ci` reads `tool` as the
# value, `npm --silent install` reads `install` as the subcommand. Any directory name works.
_OPTS = r"(?:-{1,2}[A-Za-z][\w-]*(?:=\S+|\s+[^\s;&|-][^\s;&|]*)?\s+)*"
_PIP = r"(?:pip3?|python[0-9.]*\s+-m\s+pip)\s+" + _OPTS
# `yarn --version`, `yarn -v`, `yarn --help`, `yarn -h` only print information.
_YARN_INFO = r"-(?:-version|-help|v|h)" + _END
INSTALL_PATTERNS = [
    ("npm", re.compile(
        _CMD_START + r"npm\s+" + _OPTS
        + r"(?:install|i|ci|add|it|cit|clean-install|install-test|install-ci-test)" + _END, re.M)),
    # Bare `yarn` (optionally followed by flags) installs; `yarn build` and `yarn --version` do not.
    ("yarn", re.compile(_CMD_START + r"yarn(?=$|[;&|)`]|\s*$|\s+-(?!" + _YARN_INFO[1:] + r"))", re.M)),
    ("yarn", re.compile(_CMD_START + r"yarn\s+" + _OPTS + r"(?:install|add)" + _END, re.M)),
    ("pnpm", re.compile(_CMD_START + r"pnpm\s+" + _OPTS + r"(?:install|i|add)" + _END, re.M)),
    ("bun", re.compile(_CMD_START + r"bun\s+" + _OPTS + r"(?:install|i|add)" + _END, re.M)),
    ("pip", re.compile(_CMD_START + _PIP + r"install" + _END, re.M)),
    ("uv", re.compile(
        _CMD_START + r"uv\s+" + _OPTS + r"(?:sync|add|pip\s+" + _OPTS + r"install|tool\s+" + _OPTS + r"install)"
        + _END, re.M)),
    ("pipx", re.compile(_CMD_START + r"pipx\s+" + _OPTS + r"install" + _END, re.M)),
    ("poetry", re.compile(_CMD_START + r"poetry\s+" + _OPTS + r"(?:install|add)" + _END, re.M)),
    # Download-and-run commands fetch packages from the registry too.
    ("npx", re.compile(_CMD_START + r"(?:npx|pnpx)(?!\s+(?:--no-install|--no|--version|--help|-v|-h)" + _END + r")" + _END, re.M)),
    ("npx", re.compile(_CMD_START + r"(?:bunx|uvx)(?!\s+(?:--version|--help|-h)" + _END + r")" + _END, re.M)),
    ("npx", re.compile(_CMD_START + r"(?:pnpm|yarn)\s+" + _OPTS + r"dlx" + _END, re.M)),
    ("npx", re.compile(_CMD_START + r"npm\s+" + _OPTS + r"exec" + _END, re.M)),
    ("npx", re.compile(_CMD_START + r"bun\s+" + _OPTS + r"x" + _END, re.M)),
    ("npx", re.compile(_CMD_START + r"(?:uv\s+" + _OPTS + r"tool|pipx)\s+" + _OPTS + r"run" + _END, re.M)),
]

# `if:` values that do not make a step conditional on anything but earlier steps' success.
_UNCONDITIONAL = {"", "true", "success()"}
# Status functions that let a step run after an earlier step failed, i.e. possibly after the
# safe-chain step was skipped by the default success() check.
_STATUS_OVERRIDE = re.compile(r"\b(?:always|failure|cancelled)\s*\(\s*\)")
# `enabled:` values that turn the action off: literal strings, not expressions such as the
# kill-switch `${{ vars.SAFE_CHAIN_ENABLED != 'false' }}`.
_ENABLED_ON = {"true"}

# Workflows whose only triggers are these, and whose name or path matches _RELEASE_NAME, are out of
# scope for the rollout (release/publish/deploy/docker workflows, follow-up wave R). Branch pushes
# count: a deploy-on-merge workflow must not be blocked by the 48h rule after the PR merged. A
# workflow that also runs on pull_request is checked.
_RELEASE_TRIGGERS = {"release", "workflow_dispatch", "schedule", "workflow_run"}
_RELEASE_NAME = re.compile(r"release|publish|deploy|docker|rollback", re.IGNORECASE)


@dataclass
class Finding:
    file: str
    job: str
    message: str


@dataclass
class Report:
    checked: list[str] = field(default_factory=list)
    skipped: list[Finding] = field(default_factory=list)
    violations: list[Finding] = field(default_factory=list)


def _strip_comments(script: str) -> str:
    return "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))


def install_commands(script: str) -> list[str]:
    """Return the package managers whose install commands appear in a shell script."""
    # Join backslash line continuations (`npm \` + newline + `  ci`) before matching.
    text = re.sub(r"\\\r?\n\s*", " ", _strip_comments(script))
    found: list[str] = []
    for manager, pattern in INSTALL_PATTERNS:
        if pattern.search(text) and manager not in found:
            found.append(manager)
    return found


def _uses_name(uses: str) -> str:
    return uses.split("@", 1)[0].lower()


def _is_toolchain(step: dict[str, Any]) -> bool:
    uses = step.get("uses")
    return isinstance(uses, str) and _uses_name(uses) in TOOLCHAIN_ACTIONS


def _safe_chain_ref(step: dict[str, Any]) -> str | None:
    uses = step.get("uses")
    if not isinstance(uses, str):
        return None
    match = _ACTION_USES.match(uses.strip())
    return match.group("ref") if match else None


def _strip_expr(value: Any) -> str:
    text = str(value).strip()
    match = re.fullmatch(r"\$\{\{(.*)\}\}", text, re.S)
    if match:
        text = match.group(1).strip()
    return " ".join(text.split())


def _condition(step: dict[str, Any]) -> str:
    """Normalised `if:` of a step: `${{ }}` stripped, whitespace collapsed; '' if unconditional."""
    cond = step.get("if")
    if cond is None or cond is True:
        return ""
    text = _strip_expr(cond)
    return "" if text.lower() in _UNCONDITIONAL else text


def _safe_chain_gap(step: dict[str, Any]) -> str | None:
    """Why a SHA-pinned safe-chain step may not protect later steps, or None if it does."""
    coe = step.get("continue-on-error")
    if coe is not None and coe is not False and _strip_expr(coe).lower() != "false":
        return "has continue-on-error, so later installs run even if it fails"
    with_ = step.get("with")
    enabled = with_.get("enabled") if isinstance(with_, dict) else None
    if enabled is not None:
        raw = str(enabled).strip()
        is_expression = "${{" in raw
        if not is_expression and raw.lower() not in _ENABLED_ON:
            return f"is disabled with enabled: {raw!r}"
    return None


def _local_action_steps(step: dict[str, Any], local: dict[str, list[Any]]) -> list[Any] | None:
    uses = step.get("uses")
    if not isinstance(uses, str) or not uses.startswith("./"):
        return None
    return local.get(uses.strip().rstrip("/"))


def _covers(steps: list[Any], local: dict[str, list[Any]],
            seen: frozenset[str] = frozenset()) -> tuple[bool, bool]:
    """(sets up a toolchain, ends with safe-chain active) for a list of steps.

    Local composite actions are followed recursively (cycles stop the walk). A local step with
    continue-on-error, or with an `if:`, gets no safe-chain credit: it may not have protected anything.
    """
    toolchain, safe = -1.0, -1.0
    for i, s in enumerate(steps):
        if not isinstance(s, dict):
            continue
        if _is_toolchain(s):
            toolchain = i
        ref = _safe_chain_ref(s)
        if ref and _SHA.match(ref) and not _safe_chain_gap(s) and not _condition(s):
            safe = i
        inner = _local_action_steps(s, local)
        uses = str(s.get("uses", "")).strip().rstrip("/")
        if inner is not None and uses not in seen:
            t, c = _covers(inner, local, seen | {uses})
            if t:
                toolchain = i
            if c and not _safe_chain_gap(s) and not _condition(s):
                safe = i + 0.5  # after the action's own toolchain setup
    return toolchain >= 0, safe >= 0 and safe > toolchain


def check_steps(steps: Any, file: str, job: str, report: Report,
                local: dict[str, list[Any]] | None = None) -> None:
    """Check one job's (or composite action's) steps and record violations.

    `local` maps `./path` of the repo's composite actions to their steps: a step using one counts
    as a toolchain step if the action sets one up, and as a safe-chain step if it ends with one.
    """
    if not isinstance(steps, list):
        return
    local = local or {}
    last_toolchain = -1
    last_safe_chain = -1  # index of the latest SHA-pinned safe-chain step seen so far
    safe_chain_condition = ""  # its normalised `if:`; '' when it runs whenever earlier steps succeeded
    safe_chain_always = False  # its `if:` is always(): it also runs after an earlier failure
    for index, step in enumerate(steps):
        if not isinstance(step, dict):
            continue
        ref = _safe_chain_ref(step)
        if ref is not None:
            if _SHA.match(ref):
                gap = _safe_chain_gap(step)
                if gap:
                    # Not counted as coverage; installs after it are reported as unprotected.
                    report.violations.append(Finding(file, job, f"step {index + 1}: {ACTION_REPO} {gap}"))
                    continue
                last_safe_chain = index
                safe_chain_condition = _condition(step)
                safe_chain_always = safe_chain_condition.lower() == "always()"
                if safe_chain_always:
                    safe_chain_condition = ""
            else:
                report.violations.append(Finding(
                    file, job, f"step {index + 1}: {ACTION_REPO}@{ref} is not pinned to a 40-character commit SHA"))
            continue
        if _is_toolchain(step):
            last_toolchain = index
            continue
        if _local_action_steps(step, local) is not None:
            toolchain, safe = _covers([step], local)
            if toolchain:
                last_toolchain = index
            if safe:
                last_safe_chain, safe_chain_condition, safe_chain_always = index, "", False
            continue
        run = step.get("run")
        if not isinstance(run, str):
            continue
        managers = install_commands(run)
        if not managers:
            continue
        label = step.get("name") or f"step {index + 1}"
        what = ", ".join(managers)
        if last_safe_chain < 0:
            report.violations.append(Finding(
                file, job, f"{label!s} ({what} install) has no {ACTION_REPO}@<sha> step before it"))
        elif last_safe_chain < last_toolchain:
            report.violations.append(Finding(
                file, job,
                f"{label!s} ({what} install): toolchain setup at step {last_toolchain + 1} runs after the "
                f"safe-chain step at step {last_safe_chain + 1} and shadows its shims"))
        elif _STATUS_OVERRIDE.search(_condition(step)) and not safe_chain_always:
            # e.g. `if: always()` / `failure()`: the install can run after an earlier step failed,
            # when the safe-chain step was skipped by its implicit success() check.
            report.violations.append(Finding(
                file, job,
                f"{label!s} ({what} install) runs with `if: {_condition(step)}` and can run after the "
                f"safe-chain step at step {last_safe_chain + 1} was skipped; give that step `if: always()`"))
        elif safe_chain_condition and _condition(step) != safe_chain_condition:
            # The safe-chain step can be skipped (if: ...) while this install still runs. An install
            # guarded by exactly the same condition is covered; anything else is reported.
            report.violations.append(Finding(
                file, job,
                f"{label!s} ({what} install): the safe-chain step at step {last_safe_chain + 1} only runs "
                f"if `{safe_chain_condition}`, but this install does not share that condition"))


def _triggers(doc: dict[str, Any]) -> dict[str, Any]:
    # PyYAML (YAML 1.1) reads the bare key `on` as boolean True.
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        return {on: None}
    if isinstance(on, list):
        return {str(t): None for t in on}
    if isinstance(on, dict):
        return {str(k): v for k, v in on.items()}
    return {}


def release_only_reason(doc: dict[str, Any], rel_path: str, release_callers_only: bool = False) -> str | None:
    """Return a skip reason if this is an out-of-scope release/publish/deploy/docker workflow.

    `workflow_call` counts as a release trigger only when every caller in the repo is release-only.
    """
    triggers = _triggers(doc)
    if not triggers:
        return None
    for name, config in triggers.items():
        if name in _RELEASE_TRIGGERS or (name == "workflow_call" and release_callers_only):
            continue
        if name == "push":
            continue
        return None
    name = str(doc.get("name") or "")
    if _RELEASE_NAME.search(name) or _RELEASE_NAME.search(rel_path):
        return "release-only workflow (triggers: " + ", ".join(sorted(triggers)) + ")"
    return None


# A job `if:` that runs the job only for `release` events: out of scope like release-only workflows.
_RELEASE_JOB_IF = re.compile(
    r"^\s*(?:\$\{\{)?\s*github\.event_name\s*==\s*'release'\s*(?:\}\})?\s*$")


def release_job_reason(job: dict[str, Any]) -> str | None:
    cond = job.get("if")
    if isinstance(cond, str) and _RELEASE_JOB_IF.match(cond):
        return "release-only job (if: github.event_name == 'release')"
    return None


def _musl_container(job: dict[str, Any]) -> str | None:
    container = job.get("container")
    image = container.get("image") if isinstance(container, dict) else container
    if isinstance(image, str) and "alpine" in image.lower():
        return image
    return None


def audit_workflow(doc: Any, rel_path: str, report: Report, local: dict[str, list[Any]] | None = None,
                   release_callers_only: bool = False) -> None:
    if not isinstance(doc, dict):
        report.violations.append(Finding(rel_path, "-", "not a YAML mapping"))
        return
    reason = release_only_reason(doc, rel_path, release_callers_only)
    if reason:
        report.skipped.append(Finding(rel_path, "-", reason))
        return
    report.checked.append(rel_path)
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict):
        return
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        if "uses" in job:
            report.skipped.append(Finding(rel_path, str(job_id), "calls a reusable workflow; the callee is audited"))
            continue
        reason = release_job_reason(job)
        if reason:
            report.skipped.append(Finding(rel_path, str(job_id), reason))
            continue
        image = _musl_container(job)
        if image:
            report.skipped.append(Finding(
                rel_path, str(job_id), f"musl container {image}: safe-chain cannot run there (accepted gap)"))
            continue
        check_steps(job.get("steps"), rel_path, str(job_id), report, local)


def audit_action(doc: Any, rel_path: str, report: Report, local: dict[str, list[Any]] | None = None) -> None:
    if not isinstance(doc, dict):
        report.violations.append(Finding(rel_path, "-", "not a YAML mapping"))
        return
    runs = doc.get("runs")
    if not isinstance(runs, dict) or runs.get("using") != "composite":
        report.skipped.append(Finding(rel_path, "-", "not a composite action"))
        return
    report.checked.append(rel_path)
    check_steps(runs.get("steps"), rel_path, "(composite)", report, local)


def _is_action_file(path: Path) -> bool:
    return path.name in ("action.yml", "action.yaml")


def discover(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    files: list[Path] = []
    workflows = root / ".github" / "workflows"
    if workflows.is_dir():
        files += sorted(p for p in workflows.iterdir() if p.is_file() and p.suffix in (".yml", ".yaml"))
    actions = root / ".github" / "actions"
    if actions.is_dir():
        files += sorted(p for p in actions.rglob("action.y*ml") if p.is_file() and _is_action_file(p))
    return files


def load_local_actions(root: Path) -> dict[str, list[Any]]:
    """`./<dir>` -> steps of each local composite action under .github/actions."""
    local: dict[str, list[Any]] = {}
    actions = root / ".github" / "actions"
    if not actions.is_dir():
        return local
    for path in actions.rglob("action.y*ml"):
        if not _is_action_file(path):
            continue
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            continue
        runs = doc.get("runs") if isinstance(doc, dict) else None
        if isinstance(runs, dict) and runs.get("using") == "composite" and isinstance(runs.get("steps"), list):
            local["./" + path.parent.relative_to(root).as_posix()] = runs["steps"]
    return local


def release_only_callees(root: Path) -> set[str]:
    """`.github/workflows/<file>` reusable workflows whose callers in this repo are all release-only.

    Resolved to a fixpoint, so release status carries through chains of reusable workflows.
    """
    workflows = root / ".github" / "workflows"
    if not workflows.is_dir():
        return set()
    docs: dict[str, dict[str, Any]] = {}
    for path in workflows.iterdir():
        if path.suffix not in (".yml", ".yaml"):
            continue
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            continue
        if isinstance(doc, dict) and isinstance(doc.get("jobs"), dict):
            docs[f".github/workflows/{path.name}"] = doc
    release: set[str] = set()
    while True:
        callers: dict[str, list[bool]] = {}
        for rel, doc in docs.items():
            whole = release_only_reason(doc, rel, rel in release) is not None
            for job in doc["jobs"].values():
                uses = job.get("uses") if isinstance(job, dict) else None
                if isinstance(uses, str) and uses.startswith("./.github/workflows/"):
                    callee = uses[2:].split("@", 1)[0]
                    callers.setdefault(callee, []).append(whole or release_job_reason(job) is not None)
        found = {callee for callee, flags in callers.items() if all(flags)}
        if found == release:
            return release
        release = found


def audit_paths(paths: list[Path]) -> Report:
    report = Report()
    for root in paths:
        root = root.resolve()
        base = root.parent if root.is_file() else root
        local = {} if root.is_file() else load_local_actions(root)
        release_callees = set() if root.is_file() else release_only_callees(root)
        for path in discover(root):
            rel = f"{base.name}/{path.relative_to(base).as_posix()}"
            try:
                doc = yaml.safe_load(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
                report.violations.append(Finding(rel, "-", f"cannot parse: {exc}".splitlines()[0]))
                continue
            if _is_action_file(path):
                audit_action(doc, rel, report, local)
            else:
                rel_in_repo = path.relative_to(root).as_posix() if not root.is_file() else ""
                audit_workflow(doc, rel, report, local, rel_in_repo in release_callees)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("paths", nargs="+", type=Path, help="repository roots or workflow/action files")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args(argv)

    missing = [str(p) for p in args.paths if not p.exists()]
    if missing:
        parser.error("no such path: " + ", ".join(missing))

    report = audit_paths(args.paths)
    if args.json:
        print(json.dumps({
            "checked": report.checked,
            "skipped": [asdict(f) for f in report.skipped],
            "violations": [asdict(f) for f in report.violations],
        }, indent=2))
    else:
        for f in report.skipped:
            print(f"SKIP {f.file} [{f.job}]: {f.message}")
        for f in report.violations:
            print(f"VIOLATION {f.file} [{f.job}]: {f.message}")
        print(f"checked={len(report.checked)} skipped={len(report.skipped)} violations={len(report.violations)}")
    return 1 if report.violations else 0


if __name__ == "__main__":
    sys.exit(main())
