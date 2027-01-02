# safe-chain-action

Composite GitHub Action that installs [Aikido safe-chain](https://github.com/AikidoSec/safe-chain)
1.5.30 on the runner from a hash-pinned release binary. Every npm, npx, yarn, pnpm, bun, pip, uv,
poetry and pipx command in later steps of the same job then goes through safe-chain, which blocks:

- packages listed as malware by [Aikido Intel](https://intel.aikido.dev/?tab=malware), including
  deep dependencies;
- package versions published less than 48 hours ago (see [Exemptions](#exemptions)).

## Usage

Add the step after the last toolchain setup step (`actions/setup-node`, `actions/setup-python`,
`astral-sh/setup-uv`, `oven-sh/setup-bun`, `pnpm/action-setup`) and before the first install
command. Toolchain setup actions prepend their own directories to `PATH`; if one runs after this
action it shadows the safe-chain shims.

```yaml
steps:
  - uses: actions/checkout@<sha> # v7
  - uses: actions/setup-node@<sha> # v7
    with:
      node-version: 20
  - name: Block malicious packages (safe-chain)
    uses: dodopayments/safe-chain-action@<sha> # v1.0.0
    with:
      enabled: ${{ vars.SAFE_CHAIN_ENABLED != 'false' }}
  - run: npm ci
```

Always pin the action by full commit SHA, never by tag alone.

### Inputs

| Input | Default | Meaning |
|---|---|---|
| `enabled` | `'true'` | `'true'` installs safe-chain. Any other value makes the action a no-op (it prints `safe-chain disabled by input/kill-switch`). |
| `version` | `'1.5.30'` | Only `1.5.30` is supported: it is the only release whose binary hashes are pinned in this action. Any other value fails the step. |

### Outputs

| Output | Values |
|---|---|
| `status` | `active`: installed, shims on `PATH` for the rest of the job. `disabled`: `enabled` was not `'true'`. `unsupported-musl` / `unsupported-platform`: nothing installed, a warning annotation says why. |

### Platforms

| Runner | Asset |
|---|---|
| Linux x64 / arm64 (glibc) | `safe-chain-linux-x64` / `safe-chain-linux-arm64` |
| macOS x64 / arm64 | `safe-chain-macos-x64` / `safe-chain-macos-arm64` |
| Windows x64 / arm64 | `safe-chain-win-x64.exe` / `safe-chain-win-arm64.exe` |

On musl-based containers (Alpine: `/etc/alpine-release` present or `ldd --version` reports musl)
and on any other OS/architecture the action emits a `::warning::`, sets `status` accordingly and
installs nothing; the job continues unprotected.

## Kill-switch

Callers pass `enabled: ${{ vars.SAFE_CHAIN_ENABLED != 'false' }}`. The organisation variable
`SAFE_CHAIN_ENABLED` turns the action off everywhere at once:

```sh
gh variable set SAFE_CHAIN_ENABLED --org dodopayments --visibility all --body false   # off
gh variable set SAFE_CHAIN_ENABLED --org dodopayments --visibility all --body true    # on
```

An unset variable also means enabled. Local composite actions cannot read `vars`, so they pass
`enabled: 'true'`; the kill-switch does not reach those.

## Exemptions

### The 48-hour rule

safe-chain hides package versions younger than 48 hours from registry metadata, so a lockfile or
an explicit pin that names such a version fails to install. Aikido exempts urgent CVE fixes once
it has checked them. Usually the fix is to wait until the version is 48 hours old.

The action writes `$RUNNER_TEMP/safe-chain/config.json`, which already exempts our own packages:

```json
{"_managedBy":"dodopayments/safe-chain-action",
 "npm":{"minimumPackageAgeExclusions":["@dodopayments/*","dodopayments","dodopayments-mcp","dodopayments-checkout"]},
 "pip":{"minimumPackageAgeExclusions":["dodopayments"]}}
```

To exempt more packages for one repository, commit a `.aikido` file at the repository root
(safe-chain only reads its `safe-chain:` section). Arrays are merged with the config above:

```yaml
safe-chain:
  npm:
    minimumPackageAgeExclusions:
      - "@some-scope/*"
      - some-package
  pip:
    minimumPackageAgeExclusions:
      - some-package
```

For a single step, set the environment variable
`SAFE_CHAIN_MINIMUM_PACKAGE_AGE_EXCLUSIONS` (comma separated). Exemptions only affect the age
check: malware is blocked regardless.

### Malware blocks

There is no exemption for a package flagged as malware. Treat a block as an incident: do not
retry with safe-chain disabled; report it to the security team.

## How it works

1. Picks the release asset for `runner.os`/`runner.arch` and its pinned SHA-256 (table below).
2. Restores `$RUNNER_TEMP/safe-chain-dl` from `actions/cache` (key `safe-chain-1.5.30-<platform>`),
   otherwise downloads
   `https://github.com/AikidoSec/safe-chain/releases/download/1.5.30/<asset>` (curl with 5 retries
   on Linux/macOS, `Invoke-WebRequest` with 3 attempts on Windows).
3. Verifies the SHA-256 every time, including after a cache restore. On mismatch it fails with
   `::error::` and deletes the file so it is not cached.
4. Installs the binary to `$RUNNER_TEMP/safe-chain/bin/`, writes `config.json` next to it and runs
   `safe-chain setup-ci`, which creates the shims in `$RUNNER_TEMP/safe-chain/shims` and appends
   the shims and bin directories to `GITHUB_PATH`.

The upstream `install-safe-chain.sh` installer is not used.

### Pinned hashes (safe-chain 1.5.30)

| Asset | SHA-256 |
|---|---|
| `safe-chain-linux-x64` | `3ccb658526091bfc45fbd6a538206ab907944515f3712e32021eb039698a32c8` |
| `safe-chain-linux-arm64` | `2f42b9a2841ad52ed928b5331fda8ceb44dc9e781b601aca61e3774d8a1b01a4` |
| `safe-chain-macos-x64` | `491605acde4bd0171e6f2c36b865f8fbc19da75b57e3f0d372932bf5b2e00d2e` |
| `safe-chain-macos-arm64` | `58da7317a3429a46bd8e4b38a03a72b6a61e51864190904056fd61ef6cc77fe0` |
| `safe-chain-win-x64.exe` | `35d844a37ae51ade10d85e2a9021b83f879707052c5432c622af73b450c50e51` |
| `safe-chain-win-arm64.exe` | `2ed5694e9a63805effbcabb5c3726d0e1803611f7cd011d5e57ef99ed1362c1f` |

They match the digests GitHub publishes for the (immutable) 1.5.30 release.

## Limitations

- Package tarballs restored from `actions/cache` or the setup-node/setup-python caches are not
  re-scanned.
- Installs inside Docker builds (`RUN npm ci`) and in musl containers are not covered.
- A later step that prepends its own Node/Python to `PATH` shadows the shims.

## Audit tool

`tools/audit.py` checks that every job (or local composite action) running an install command
or a download-and-run command (`npx`, `pnpx`, `bunx`, `uvx`, `pnpm`/`yarn dlx`, `npm exec`,
`uv tool run`, `pipx run`) has a SHA-pinned `dodopayments/safe-chain-action` step after the last
toolchain setup step and before the install. Release-only workflows, jobs gated on
`if: github.event_name == 'release'`, reusable-workflow callers and Alpine container jobs are
listed as skipped with a reason. A step using a local composite action (`uses: ./...`) counts as
the toolchain setup and/or safe-chain step that action contains. A workflow named like release/publish/deploy/docker/rollback counts as
release-only when it has no `pull_request` trigger (for example deploy on push to main): the 48h
rule must not block a deploy after the change already merged. A reusable (`workflow_call`) workflow is release-only when
every caller in the repo is.

```sh
pip install --require-hashes -r tools/requirements.txt
python3 tools/audit.py path/to/repo [more repos or workflow files...]   # --json for JSON
python3 -m unittest discover -s tools -p 'test_*.py'
```

Exit status is 0 when there are no violations and 1 otherwise.

## Self-test

`.github/workflows/self-test.yml` runs on every pull request and push to `main`. It installs the
action on ubuntu x64, ubuntu arm64, Windows and macOS. Each of those jobs asserts that
`npm i safe-chain-test` is blocked and `npm i lodash@4.17.21` succeeds. A pip job asserts that
`safe-chain-pi-test` is blocked and `requests==2.32.3` installs. The remaining jobs check the
Alpine skip path and the disabled path, and run the audit tool's unit tests.

## License

The code in this repository is released under the [MIT License](LICENSE).

safe-chain itself is a separate project by Aikido Security, offered under the
[AGPL-3.0 or a commercial license](https://github.com/AikidoSec/safe-chain/blob/1.5.30/LICENSE).
This action downloads the unmodified official release binary at run time and does not
redistribute or modify it.
