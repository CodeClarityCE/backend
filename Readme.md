<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/CodeClarityCE/identity/main/logo/vectorized/logo_name_white.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/CodeClarityCE/identity/main/logo/vectorized/logo_name_black.svg">
  <img alt="CodeClarity logo" src="https://raw.githubusercontent.com/CodeClarityCE/identity/main/logo/vectorized/logo_name_black.svg">
</picture>
<br>
<br>

Secure your software empower your team.

[![License](https://img.shields.io/github/license/codeclarityce/backend)](LICENSE)

<details open="open">
<summary>Table of Contents</summary>

- [CodeClarity Backend](#codeclarity-backend)
  - [Contributing](#contributing)
  - [Reporting Issues](#reporting-issues)

</details>

---

# CodeClarity Backend

## CLI

The module at the root of this repository is the `codeclarity` CLI, which a CI pipeline uses to analyse a project.
An organization admin creates an Organization token (scope `analyze`) on the instance's Organization tokens page.

```sh
export CODECLARITY_TOKEN=ccot_...
codeclarity login --url https://codeclarity.example.com/api --org <organization id>
codeclarity analyze . --analyzer "Default Analyzer" --timeout 20m
codeclarity results --format json > findings.json
codeclarity results --format sarif --fail-on high > codeclarity.sarif
```

- `login` checks the token and stores it in `~/.codeclarity/credentials.json` (mode 0600). A pipeline can skip it by
  setting `CODECLARITY_URL`, `CODECLARITY_ORG` and `CODECLARITY_TOKEN`; the variables override the stored login.
- `analyze` uploads the directory (without `.git`, `node_modules` and `vendor`) as a new project and starts an
  analysis. It prints the organization, project and analysis ids as JSON. It waits for the analysis to end and fails
  when the analysis fails or `--timeout` passes; `--no-wait` returns once the analysis has started.
- Exceptions apply a few seconds after an analysis succeeds. `analyze` (unless `--no-wait`) and `results` wait for that,
  each for up to a minute on top of `--timeout`. If they still do not apply, the command warns on stderr that excepted
  vulnerabilities may still be counted, and goes on. A refused read (such as HTTP 401) ends the wait at once, and
  the warning names it. `results --format cyclonedx` without `--fail-on` does not wait, and
  neither command waits on an older instance that does not report whether exceptions apply.
- An analyzer that includes CodeQL needs `--codeql-language`, such as `javascript-typescript`. Without it `analyze`
  stops before uploading or starting anything; the CodeQL step names the languages it accepts when it refuses one.
- `analyze --project <id>` analyses a project already on the instance, such as one linked from GitHub or GitLab,
  without uploading anything: on its default branch, or on `--branch`. The instance fetches the code.
- `results` prints the findings of the last analysis, or of `--project` and `--analysis`, as `--format json`
  (default), `sarif` or `cyclonedx`.
- `--format sarif` writes SARIF 2.1.0 for GitHub code scanning: one alert per vulnerable dependency, located at the
  first line of `--manifest` (by default the first of `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`,
  `composer.lock`, `package.json`, `composer.json` in the working directory, which should be the repository root).
  Upload it with `github/codeql-action/upload-sarif`.
- Known malicious packages are listed apart from the findings: under `malicious_packages` in JSON, and on stderr for
  every format but `cyclonedx`. An older instance does not report them: JSON then has `null`, and a warning says so.
- Excepted findings stay in the output with their exception: JSON adds `exception` to each affected entry it applies to,
  and SARIF gives those results a suppression (`status: accepted`, justification `<kind>: <statement>`).
- `--format cyclonedx` prints the analysis's SBOM as CycloneDX 1.6 JSON instead, with every workspace unless
  `--workspace` names one; `--component-name` and `--component-version` name the analysed software in it.
- `results --fail-on <severity>` (`critical`, `high`, `medium`, `low` or `none`) still prints every finding, then exits
  with code 3 when one is at or above that severity and has an affected entry no exception applies to, or when a
  package is known to be malicious, whatever the severity. Every other error exits with code 1.
- An analysis can skip folders, such as one with a `package.json` but no lockfile, so findings may be missing.
  `analyze`, `results`, `licenses` and `explain` then list the first 20 with their reasons on stderr. With `--fail-on`,
  `results` also fails: with code 1, since code 3 means findings, or with code 3 when there are findings too.
  `results --allow-skipped-folders` accepts the skipped folders, and the severity threshold still applies. Without
  `--fail-on`, and in `analyze`, skipped folders only warn.
- An instance with a private CA: point `SSL_CERT_FILE` at the CA certificate.

A token of scope `read` is enough for `results` and for these commands, which print the API's answer as JSON:

```sh
codeclarity analyses --project <id>          # the project's analyses: status, branch, tag, commit, dates
codeclarity licenses --workspace .           # the licenses of an analysis and the dependencies under each
codeclarity explain lodash@4.17.20           # one dependency and the graph that leads to it
codeclarity fix-next --limit 5               # the organization's upgrades that fix the most first
codeclarity vuln CVE-2021-23337              # a vulnerability and the organization's projects it affects
codeclarity vex --project <id> --format openvex > vex.json   # the project's VEX document (openvex or cyclonedx), as the API writes it
```

`analyses` defaults to the last analysis's project; `licenses` and `explain` to the last analysis, or take
`--project` and `--analysis`. `vex` states `--project`'s last finished analysis unless `--analysis` names one, and
the last analysis without `--project`. It waits until that analysis's results are stored, and names it on stderr.

## Contributing

If you'd like to contribute code or documentation, please see [CONTRIBUTING.md](https://github.com/CodeClarityCE/codeclarity-dev/blob/main/CONTRIBUTING.md) for guidelines on how to do so.

## Reporting Issues

Please report any issues with the setup process or other problems encountered while using this repository by opening a new issue in this project's GitHub page.
