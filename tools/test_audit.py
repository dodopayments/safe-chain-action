"""Unit tests for tools/audit.py. Run: python3 -m unittest discover -s tools -p 'test_*.py'"""

from __future__ import annotations

import contextlib
import io
import tempfile
import textwrap
import unittest
from pathlib import Path

import audit

SHA = "0123456789abcdef0123456789abcdef01234567"
SC = f"dodopayments/safe-chain-action@{SHA}"


def run_audit(files: dict[str, str]) -> audit.Report:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "repo"
        for rel, content in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(textwrap.dedent(content), encoding="utf-8")
        return audit.audit_paths([root])


def workflow(steps: str, on: str = "pull_request", extra_job: str = "") -> str:
    body = textwrap.indent(textwrap.dedent(steps).strip("\n"), " " * 6)
    return f"name: ci\non: {on}\njobs:\n  build:\n    runs-on: ubuntu-latest\n{extra_job}    steps:\n{body}\n"


class InstallCommandTest(unittest.TestCase):
    def assertFinds(self, script: str, manager: str) -> None:
        self.assertIn(manager, audit.install_commands(script), script)

    def assertNone(self, script: str) -> None:
        self.assertEqual(audit.install_commands(script), [], script)

    def test_detects_install_commands(self) -> None:
        for script, manager in [
            ("npm ci", "npm"), ("npm install", "npm"), ("npm i lodash", "npm"),
            ("npm --prefix web ci", "npm"), ("cd web && npm ci", "npm"), ("NODE_ENV=ci npm ci", "npm"),
            ("yarn", "yarn"), ("yarn --frozen-lockfile", "yarn"), ("yarn install --immutable", "yarn"),
            ("pnpm install --frozen-lockfile", "pnpm"), ("pnpm -r --filter app i", "pnpm"),
            ("bun install", "bun"), ("bun add zod", "bun"),
            ("pip install -r requirements.txt", "pip"), ("pip3 install x", "pip"),
            ("python -m pip install x", "pip"), ("python3.12 -m pip install x", "pip"),
            ("sudo pip install x", "pip"), ("uv sync --frozen", "uv"), ("uv pip install x", "uv"),
            ("uv tool install ruff", "uv"), ("pipx install poetry", "pipx"), ("poetry install", "poetry"),
            ("if true; then npm ci; fi", "npm"),
            ("npm \\\n  ci", "npm"), ("pip \\\n  install \\\n  -r req.txt", "pip"),
            ("npm --prefix web \\\n    install", "npm"),
            ("pip --disable-pip-version-check install -r requirements.txt", "pip"),
            ("python -m pip --no-cache-dir install x", "pip"), ("uv --directory web sync", "uv"),
            ("uv --project api pip install x", "uv"), ("uv pip --quiet install x", "uv"),
            ("yarn --immutable", "yarn"),
            ("npm --prefix tool ci", "npm"), ("npm --prefix pip install", "npm"),
            ("npm --prefix sync ci", "npm"), ("npm --prefix install ci", "npm"),
            ("uv --directory tool sync", "uv"), ("uv --directory sync sync", "uv"),
            ("pip --target pip install x", "pip"), ("pnpm --dir i install", "pnpm"),
            ("npm --silent install", "npm"),
            ("npx --yes agnix@1.0.0 .", "npx"), ("npx prettier --check .", "npx"), ("bunx tsc", "npx"),
            ("pnpx vitest", "npx"), ("uvx ruff check", "npx"), ("pnpm dlx create-app", "npx"),
            ("yarn dlx eslint", "npx"), ("npm exec -- eslint", "npx"), ("bun x tsc", "npx"),
            ("uv tool run ruff", "npx"), ("pipx run black .", "npx"),
            ("uvx -v ruff check", "npx"), ("bunx -v tsc", "npx"),
        ]:
            with self.subTest(script=script):
                self.assertFinds(script, manager)

    def test_ignores_non_install_commands(self) -> None:
        for script in [
            "npm run build", "npm test", "npm --silent run lint", "yarn build", "yarn test --ci",
            "pnpm run i18n", "bun run build", "pip list", "pip freeze", "uv run pytest",
            "# npm ci", "echo done", "npm-install-helper", "mynpm ci",
            "yarn --version", "yarn -v", "yarn --help", "yarn -h", "yarn --version && node -v",
            "pip --version", "uv --version", "uv --directory web run pytest",
            "npxyz", "bun xyz", "pipx list", "npx --version", "npx -v", "uvx --help", "bunx -h",
            "npx --no-install nango compile", "npx --no tsc",
        ]:
            with self.subTest(script=script):
                self.assertNone(script)


class WorkflowAuditTest(unittest.TestCase):
    def test_install_without_action_is_violation(self) -> None:
        report = run_audit({".github/workflows/ci.yml": workflow("""
            - uses: actions/checkout@v4
            - run: npm ci
        """)})
        self.assertEqual(len(report.violations), 1)
        self.assertIn("no dodopayments/safe-chain-action", report.violations[0].message)

    def test_action_after_toolchain_and_before_install_passes(self) -> None:
        report = run_audit({".github/workflows/ci.yml": workflow(f"""
            - uses: actions/checkout@v4
            - uses: actions/setup-node@v4
            - uses: {SC} # v1.0.0
              with:
                enabled: ${{{{ vars.SAFE_CHAIN_ENABLED != 'false' }}}}
            - run: npm ci
            - run: npm test
        """)})
        self.assertEqual(report.violations, [])
        self.assertEqual(report.checked, ["repo/.github/workflows/ci.yml"])

    def test_action_after_install_is_violation(self) -> None:
        report = run_audit({".github/workflows/ci.yml": workflow(f"""
            - run: npm ci
            - uses: {SC}
        """)})
        self.assertEqual(len(report.violations), 1)

    def test_release_only_job_is_skipped(self) -> None:
        report = run_audit({".github/workflows/ci.yml": workflow("""
            - run: npm ci
        """, on="[push, release]", extra_job="    if: github.event_name == 'release'\n")})
        self.assertEqual(report.violations, [])
        self.assertIn("release-only job", report.skipped[0].message)

    def test_job_running_on_other_events_is_checked(self) -> None:
        report = run_audit({".github/workflows/ci.yml": workflow("""
            - run: npm ci
        """, on="[push, release]", extra_job="    if: github.event_name == 'release' || github.event_name == 'push'\n")})
        self.assertEqual(len(report.violations), 1)

    def test_toolchain_after_action_is_violation(self) -> None:
        report = run_audit({".github/workflows/ci.yml": workflow(f"""
            - uses: {SC}
            - uses: actions/setup-python@v5
            - run: pip install -r requirements.txt
        """)})
        self.assertEqual(len(report.violations), 1)
        self.assertIn("shadows its shims", report.violations[0].message)

    def test_second_toolchain_needs_second_action(self) -> None:
        steps = f"""
            - uses: actions/setup-node@v4
            - uses: {SC}
            - run: npm ci
            - uses: actions/setup-python@v5
            - run: pip install x
        """
        self.assertEqual(len(run_audit({".github/workflows/ci.yml": workflow(steps)}).violations), 1)
        fixed = f"""
            - uses: actions/setup-node@v4
            - uses: {SC}
            - run: npm ci
            - uses: actions/setup-python@v5
            - uses: {SC}
            - run: pip install x
        """
        self.assertEqual(run_audit({".github/workflows/ci.yml": workflow(fixed)}).violations, [])

    def test_unpinned_action_is_violation(self) -> None:
        report = run_audit({".github/workflows/ci.yml": workflow("""
            - uses: dodopayments/safe-chain-action@v1.0.0
            - run: npm ci
        """)})
        messages = [v.message for v in report.violations]
        self.assertEqual(len(messages), 2, messages)
        self.assertTrue(any("not pinned" in m for m in messages))

    def test_conditional_action_with_unconditional_install_is_violation(self) -> None:
        for cond in ("${{ false }}", "github.event_name == 'push'"):
            with self.subTest(cond=cond):
                report = run_audit({".github/workflows/ci.yml": workflow(f"""
                    - uses: {SC}
                      if: {cond}
                    - run: npm ci
                """)})
                self.assertEqual(len(report.violations), 1)
                self.assertIn("only runs if", report.violations[0].message)

    def test_conditional_action_with_same_condition_passes(self) -> None:
        report = run_audit({".github/workflows/ci.yml": workflow(f"""
            - uses: {SC}
              if: ${{{{ matrix.os != 'alpine' }}}}
            - run: npm ci
              if: matrix.os != 'alpine'
        """)})
        self.assertEqual(report.violations, [])

    def test_install_after_failure_needs_always_safe_chain(self) -> None:
        for cond in ("always()", "${{ failure() }}", "always() && matrix.x", "cancelled()"):
            with self.subTest(cond=cond):
                report = run_audit({".github/workflows/ci.yml": workflow(f"""
                    - uses: {SC}
                    - run: npm ci
                      if: {cond}
                """)})
                self.assertEqual(len(report.violations), 1)
                self.assertIn("can run after", report.violations[0].message)
        report = run_audit({".github/workflows/ci.yml": workflow(f"""
            - uses: {SC}
              if: ${{{{ always() }}}}
            - run: npm ci
              if: always()
            - run: pip install x
        """)})
        self.assertEqual(report.violations, [])

    def test_continue_on_error_safe_chain_is_not_coverage(self) -> None:
        for coe in ("true", "${{ matrix.experimental }}"):
            with self.subTest(coe=coe):
                report = run_audit({".github/workflows/ci.yml": workflow(f"""
                    - uses: {SC}
                      continue-on-error: {coe}
                    - run: npm ci
                """)})
                messages = [v.message for v in report.violations]
                self.assertEqual(len(messages), 2, messages)
                self.assertTrue(any("continue-on-error" in m for m in messages))
        report = run_audit({".github/workflows/ci.yml": workflow(f"""
            - uses: {SC}
              continue-on-error: false
            - run: npm ci
        """)})
        self.assertEqual(report.violations, [])

    def test_literally_disabled_safe_chain_is_not_coverage(self) -> None:
        report = run_audit({".github/workflows/ci.yml": workflow(f"""
            - uses: {SC}
              with:
                enabled: 'false'
            - run: npm ci
        """)})
        messages = [v.message for v in report.violations]
        self.assertEqual(len(messages), 2, messages)
        self.assertTrue(any("is disabled" in m for m in messages))
        for enabled in ("'true'", "true", "${{ vars.SAFE_CHAIN_ENABLED != 'false' }}"):
            with self.subTest(enabled=enabled):
                report = run_audit({".github/workflows/ci.yml": workflow(f"""
                    - uses: {SC}
                      with:
                        enabled: {enabled}
                    - run: npm ci
                """)})
                self.assertEqual(report.violations, [])

    def test_success_condition_counts_as_unconditional(self) -> None:
        report = run_audit({".github/workflows/ci.yml": workflow(f"""
            - uses: {SC}
              if: ${{{{ success() }}}}
            - run: npm ci
        """)})
        self.assertEqual(report.violations, [])

    def test_line_continuation_install_is_violation(self) -> None:
        report = run_audit({".github/workflows/ci.yml": workflow("""
            - run: |
                npm \\
                  ci
        """)})
        self.assertEqual(len(report.violations), 1)

    def test_job_without_install_needs_nothing(self) -> None:
        report = run_audit({".github/workflows/ci.yml": workflow("- run: npm test")})
        self.assertEqual(report.violations, [])

    def test_release_only_workflow_is_skipped(self) -> None:
        for on in ("release", "workflow_dispatch", "{push: {tags: ['v*']}}", "[release, workflow_dispatch]"):
            with self.subTest(on=on):
                report = run_audit({".github/workflows/publish.yml": workflow("- run: npm ci", on=on)})
                self.assertEqual(report.violations, [])
                self.assertEqual(len(report.skipped), 1)

    def test_release_named_workflow_with_pr_trigger_is_checked(self) -> None:
        report = run_audit({".github/workflows/release.yml": workflow("- run: npm ci", on="pull_request")})
        self.assertEqual(len(report.violations), 1)

    def test_dispatch_only_workflow_not_named_release_is_checked(self) -> None:
        report = run_audit({".github/workflows/sync.yml": workflow("- run: bun install", on="workflow_dispatch")})
        self.assertEqual(len(report.violations), 1)

    def test_deploy_on_branch_push_is_skipped(self) -> None:
        report = run_audit({".github/workflows/deploy.yml": workflow(
            "- run: npm ci", on="{push: {branches: [main], tags: ['v*']}, workflow_dispatch: {}}")})
        self.assertEqual(report.violations, [])
        self.assertEqual(len(report.skipped), 1)

    def test_deploy_that_also_builds_pull_requests_is_checked(self) -> None:
        report = run_audit({".github/workflows/deploy.yml": workflow(
            "- run: npm ci", on="{push: {branches: [main]}, pull_request: {}}")})
        self.assertEqual(len(report.violations), 1)

    def test_ci_on_branch_push_is_checked(self) -> None:
        report = run_audit({".github/workflows/ci.yml": workflow("- run: npm ci", on="push")})
        self.assertEqual(len(report.violations), 1)

    def test_local_action_with_safe_chain_covers_job(self) -> None:
        action = f"""
            runs:
              using: composite
              steps:
                - uses: actions/setup-node@v4
                - uses: {SC}
                - run: npm ci
                  shell: bash
        """
        report = run_audit({
            ".github/actions/setup-deps/action.yml": action,
            ".github/workflows/ci.yml": workflow("""
                - uses: actions/checkout@v4
                - uses: ./.github/actions/setup-deps
                - run: npx vitest run
            """)})
        self.assertEqual(report.violations, [])

    def test_local_toolchain_action_after_safe_chain_shadows_it(self) -> None:
        action = """
            runs:
              using: composite
              steps:
                - uses: actions/setup-node@v4
        """
        report = run_audit({
            ".github/actions/node/action.yml": action,
            ".github/workflows/ci.yml": workflow(f"""
                - uses: {SC}
                - uses: ./.github/actions/node
                - run: npm ci
            """)})
        self.assertEqual(len(report.violations), 1)
        self.assertIn("shadows its shims", report.violations[0].message)

    def test_reusable_workflow_called_only_from_release_is_skipped(self) -> None:
        caller = "name: release\non: release\njobs:\n  d:\n    uses: ./.github/workflows/deploy-target.yml\n"
        report = run_audit({
            ".github/workflows/release.yml": caller,
            ".github/workflows/deploy-target.yml": workflow("- run: npm ci", on="workflow_call")})
        self.assertEqual(report.violations, [])

    def test_release_status_carries_through_nested_reusable_workflows(self) -> None:
        call = "name: {n}\non: {on}\njobs:\n  d:\n    uses: ./.github/workflows/{t}\n"
        report = run_audit({
            ".github/workflows/release.yml": call.format(n="release", on="release", t="deploy-middle.yml"),
            ".github/workflows/deploy-middle.yml": call.format(n="middle", on="workflow_call", t="deploy-target.yml"),
            ".github/workflows/deploy-target.yml": workflow("- run: npm ci", on="workflow_call")})
        self.assertEqual(report.violations, [])

    def test_reusable_workflow_called_from_pull_request_is_checked(self) -> None:
        pr = "name: ci\non: pull_request\njobs:\n  d:\n    uses: ./.github/workflows/docker-build.yml\n"
        report = run_audit({
            ".github/workflows/ci.yml": pr,
            ".github/workflows/docker-build.yml": workflow("- run: npm ci", on="workflow_call")})
        self.assertEqual(len(report.violations), 1)

    def test_nested_local_toolchain_after_safe_chain_is_not_coverage(self) -> None:
        report = run_audit({
            ".github/actions/node/action.yml": "runs:\n  using: composite\n  steps:\n    - uses: actions/setup-node@v4\n",
            ".github/actions/wrap/action.yml":
                f"runs:\n  using: composite\n  steps:\n    - uses: {SC}\n    - uses: ./.github/actions/node\n",
            ".github/workflows/ci.yml": workflow("""
                - uses: ./.github/actions/wrap
                - run: npm ci
            """)})
        self.assertEqual(len(report.violations), 1)

    def test_local_action_with_continue_on_error_is_not_coverage(self) -> None:
        report = run_audit({
            ".github/actions/sc/action.yml": f"runs:\n  using: composite\n  steps:\n    - uses: {SC}\n",
            ".github/workflows/ci.yml": workflow("""
                - uses: ./.github/actions/sc
                  continue-on-error: true
                - run: npm ci
            """)})
        self.assertEqual(len(report.violations), 1)

    def test_local_action_cycle_terminates(self) -> None:
        report = run_audit({
            ".github/actions/a/action.yml": "runs:\n  using: composite\n  steps:\n    - uses: ./.github/actions/a\n",
            ".github/workflows/ci.yml": workflow("""
                - uses: ./.github/actions/a
                - run: npm ci
            """)})
        self.assertEqual(len(report.violations), 1)

    def test_alpine_container_job_is_skipped(self) -> None:
        report = run_audit({".github/workflows/ci.yml": workflow(
            "- run: npm ci", extra_job="    container: node:20-alpine\n")})
        self.assertEqual(report.violations, [])
        self.assertIn("musl", report.skipped[0].message)

    def test_reusable_workflow_job_is_skipped(self) -> None:
        report = run_audit({".github/workflows/ci.yml":
                            "on: push\njobs:\n  call:\n    uses: ./.github/workflows/build.yml\n"})
        self.assertEqual(report.violations, [])
        self.assertEqual(len(report.skipped), 1)

    def test_unparsable_file_is_violation(self) -> None:
        report = run_audit({".github/workflows/bad.yml": "jobs: [\n"})
        self.assertEqual(len(report.violations), 1)
        self.assertIn("cannot parse", report.violations[0].message)


class CompositeActionAuditTest(unittest.TestCase):
    def action(self, steps: str) -> str:
        body = textwrap.indent(textwrap.dedent(steps).strip("\n"), " " * 4)
        return f"name: setup\nruns:\n  using: composite\n  steps:\n{body}\n"

    def test_composite_install_without_action_is_violation(self) -> None:
        report = run_audit({".github/actions/setup-deps/action.yml": self.action("""
            - uses: actions/setup-node@v4
            - run: npm ci
              shell: bash
        """)})
        self.assertEqual(len(report.violations), 1)
        self.assertEqual(report.violations[0].job, "(composite)")

    def test_composite_with_action_passes(self) -> None:
        report = run_audit({".github/actions/setup/action.yaml": self.action(f"""
            - uses: oven-sh/setup-bun@v2
            - uses: {SC}
              with:
                enabled: 'true'
            - run: bun install
              shell: bash
        """)})
        self.assertEqual(report.violations, [])
        self.assertEqual(report.checked, ["repo/.github/actions/setup/action.yaml"])

    def test_non_composite_action_is_skipped(self) -> None:
        report = run_audit({".github/actions/js/action.yml": "runs:\n  using: node20\n  main: index.js\n"})
        self.assertEqual(report.violations, [])
        self.assertEqual(len(report.skipped), 1)


class MainTest(unittest.TestCase):
    def test_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wf = Path(tmp) / "ci.yml"
            wf.write_text(workflow(f"- uses: {SC}\n- run: npm ci"), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(audit.main([str(wf)]), 0)
            wf.write_text(workflow("- run: npm ci"), encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(audit.main(["--json", str(wf)]), 1)
            self.assertIn('"violations"', out.getvalue())


if __name__ == "__main__":
    unittest.main()
