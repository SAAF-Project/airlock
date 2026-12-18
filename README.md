# Airlock

**The commit-time layer for SAAF agent repos.** Airlock checks staged changes for recognised secret and unsafe-code patterns and refuses commits with High or Critical findings.

Built at the SAAF Security Challenge (Session #10, 10 Nov 2026).

## Overview

On 10 Nov 2026 the challenge teams found 61 weaknesses in 29 SAAF repos. [SAAF Guard](https://github.com/SAAF-Project/saaf-guard) turned them into 17 rules that run in CI on every push.

CI runs *after* the push. By then a key is already in the remote history, and on a public repo it has leaked. SAAF Guard's README asks developers to run the check before committing, but nothing enforces it.

When installed, Airlock runs its own rules, plus SAAF Guard's rules when that optional package is available, on the staged files at `git commit`, and refuses the commit on High or Critical findings.

## Input and output

| Command | Input | Output |
|---|---|---|
| `staged` | Staged Git changes in the current repository | A commit decision and masked diagnostics. Exit 0 allows the commit, 1 blocks it on findings and 2 means the check could not complete. |
| `scan` | One or more Git repositories, including the selected source and history | A decision and summary for each completed scan. Optional JSON and CSV carry the findings. Exit 1 reflects the configured `--fail-on` threshold. An incomplete scan exits 2 and leaves existing exports in place. |
| `install` | A local Git repository and, optionally, `--chain` | A pre-commit hook or a refusal with a reason. Explicit chaining retains the previous hook. |

Airlock's built-in checks run locally. The findings describe the rules that
ran on the selected Git scope. Review them before using them as audit evidence.

## What it blocks at commit

| Recognised pattern | Example | Rule |
|---|---|---|
| Key or `.env` file committed | `git add .` picks up `.env` | Airlock + SAAF Guard SG01 |
| `.env.example` with real values instead of placeholders | key copied from `.env` | **Airlock only** |
| Auditee document sent to the LLM without a fence (prompt injection) | `f"Review this report: {pdf_text}"` | SAAF Guard SG02 (+ Airlock fallback) |
| Fail-open verdict inside an error branch | `except: return "Green"` | **Airlock only** (SG03 checks only a function's last line) |
| Agent server open to the network | `app.run(host="0.0.0.0", debug=True)` | SAAF Guard SG05 (+ Airlock fallback) |
| Dynamic Python execution | `eval(model_output)` | SAAF Guard SG06 (+ Airlock fallback) |

Every block shows file, line, which rule fired and the fix. Secret values are masked.

**For secrets, use a dedicated scanner too.** [gitleaks](https://github.com/gitleaks/gitleaks) and similar tools know hundreds of key formats; Airlock knows about ten. Airlock's value is the AI-agent rules that generic hooks cannot see.

## Install (any SAAF repo, one command)

Requires Python 3.9+ and Git; CI verifies Python 3.11 and 3.12 on Linux. Standard library only, works offline.

```bash
python airlock.py install path/to/your-agent-repo
```

Add `--chain` if the repo already has a pre-commit hook. Airlock keeps that hook and runs it first. An executable hook uses its declared interpreter. A regular hook file without execute permission keeps the previous shell fallback. A failed hook stops the commit before Airlock runs.

```bash
python airlock.py install path/to/your-agent-repo --chain
```

The hook fails closed: if Python is missing or git cannot be read, the commit is refused with a message, not silently let through.

SAAF Guard is used automatically when it is importable: `pip install -e` it, set `AIRLOCK_SAAF_GUARD=/path/to/saaf-guard`, or keep it next to Airlock (`../saaf-guard`). Without it, Airlock's own rules still run.

Alternatives:

- [pre-commit](https://pre-commit.com) framework: add this repo with hook id `airlock`. pre-commit installs Airlock from `pyproject.toml`, so nothing has to be copied into your repo.
- CI: copy `airlock.py` and `.github/workflows/airlock.yml` for a full repo + history scan on every push.

Full scan of an existing repo (auditors, maintainers):

```bash
python airlock.py scan repo1 repo2 --csv findings.csv   # challenge CSV format, verified=no
python airlock.py scan . --fail-on high                 # exit 1 for CI
```

The scan prints the decision first (`BLOCK · 2 blocking findings` or `PASS`); the score is secondary. A folder that is not a Git repo, a Git error, or Python source that cannot be parsed gives `SCAN FAILED · not assessed` and exit code 2, never a score.

## Tests

```bash
python -m unittest discover -s tests -v
```

Offline, standard library only. Covers filenames with spaces, partial staging, history-only secrets, masking in every evidence field, existing hooks, non-git folders and a clean repo.

## Live demo

```bash
python demo.py          # Enter between steps
python demo.py --auto   # no pauses
```

Creates a new temporary "vendor review agent" repository and prints its location.
Use `--directory path/to/new-demo` for a chosen destination; an existing path is
refused without changing its contents. The demo checks four synthetic mistakes:
a fake key/environment file, an unfenced document, a fail-open rating and an open
debug server. Each bad commit must fail and each corrected commit must succeed;
an unexpected result stops the demo. No fixture agent or model call is executed.
The fake key is generated at runtime. The resulting demo directory is retained
for inspection; remove it yourself when no longer needed.

## Limitations

- Python code calls use syntax trees; other checks use patterns. Quoted fixture strings and rule descriptions are not treated as Python calls, while secrets are still scanned in all text. Direct-call recognition misses aliases and settings computed elsewhere. These are static checks. They miss things (a prompt built in another file, unknown key formats) and can raise false alarms.
- The fence check is file-level: a fence marker anywhere in the code (comments do not count) counts as fenced. It shows a marker is missing; it does not prove the prompt is safe, and every untrusted input is not traced.
- A fence marker is not evidence that a model resists prompt injection. No model evaluation is performed in this repository's CI.
- The fail-open check recognises pass-like return statements, including nested branches, inside `except`, `if not x`, `if len(x) == 0` and `if x is None` bodies. It does not trace helper functions, deferred nested functions or every control-flow shape.
- About 30 of today's 61 findings are design flaws no static check can see (approvals from the request body, ungrounded quotes). SAAF Guard's build rules cover those during design.
- A local hook can be skipped with `git commit --no-verify`. Keep the CI check as the backstop.
- Python and JavaScript focused.
- Selected text files that are missing, unreadable, invalid UTF-8, symlinked or over 2 MB stop the scan with exit 2 before a score/report is produced for that repository. An empty selected scope is not assessed. If any requested repository is incomplete, no new JSON/CSV export is written; old output files remain unchanged and are not a new result. Existing binary/build exclusions remain outside scope. Sources are read once per scan, but this is not a concurrent-filesystem snapshot; inspect a stable checkout. A failed index/blob read refuses the commit rather than treating the content as empty.

## Credits

Builds on SAAF Guard's rules and today's findings from the SAAF Security Challenge teams. Part of the [SAAF Project](https://saafproject.com).

## Evidence and open decisions

[agent.yaml](agent.yaml) describes the intended scope; it is not a runtime permission
engine. [AUDIT-CRITERIA.md](AUDIT-CRITERIA.md) links draft criteria to executable
synthetic tests. [DEPENDENCIES.md](DEPENDENCIES.md) separates the built-in scanner
from optional integration dependencies. Historical challenge counts above are a
10 November snapshot, not a current portfolio measurement.

SAAF uses the [MIT licence](LICENSE) for its original work. See [coverage and exceptions](NOTICE.md) for the contributions covered here. Other authors retain their rights.
Operational ownership remains open. A successful test or self-scan assigns neither rights nor an owner.

Security reporting follows the [central organization policy](https://github.com/SAAF-Project/.github/blob/main/SECURITY.md).
