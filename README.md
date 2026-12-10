# Codebase assessment

By [Grail](https://grail.computer).

A read-only script, plus instructions for your own AI coding agent. Together they produce a short report on your codebase that your team reviews before deciding whether to share it.

## What it never does

- **No network.** It imports no HTTP library and switches Python networking off when it starts. Git runs with every remote protocol disabled, so nothing is fetched or pushed.
- **No writes outside one output folder.** The default folder is `~/codebase-assessment`. One function does all the writing, and it refuses any other path. It refuses an output folder that is inside the folder being scanned, and Python bytecode caching is off.
- **Runs nothing from your projects.** No build, test, install, package script, Docker, Make or git hook. The only program it starts is `git`, limited to five read-only subcommands (`log`, `rev-parse`, `rev-list`, `for-each-ref`, `ls-files`). Hooks, fsmonitor, external diff and textconv are all disabled.
- **Never copies your content.** No source code, snippets, file contents, secrets, `.env` values (it never opens `.env` files), customer data, people's names, emails or commit messages go into the output.
  - Contributors are hashed in memory and reported as counts only.
  - Suspected secrets are reported as counts by type, with no paths.
  - Folder names appear to two levels by default; each app, service or library is named by its own folder path. File names never appear. `--hide-paths` replaces every repository and folder name with a label such as `area-03`.
  - Company and product names are hidden. The script takes them from git remote owners, package scopes, shared repository-name prefixes and the scanned folder's name, adds any you give with `--hide-name`, and replaces them with "company" in every output file. Only salted fingerprints of the names are kept, so `check` can prove none is left without the names being stored. `--show-names` turns this off.
  - A final filter removes anything shaped like an email, key, token or password-bearing URL from every output file, and counts what it removed in `manifest.json`.

Every rule is marked `SAFETY` in `scripts/assess.py`, a single standard-library Python file of about 3,200 lines. Most safety rules sit near the top; search for `SAFETY` to find each one.

## What it measures

- Repositories, apps, services, libraries and test suites, with their languages, size and frameworks.
- Coupling: which parts import each other, the most shared folders, and how widely direct database access is spread.
- Code that cuts across the system: cookies, analytics tags, consent, authentication, feature flags and experiments.
- Tests by type (unit, integration, end-to-end) and by tool (Selenium, Playwright, Cypress and others), plus coverage reports that are already on disk.
- Pipelines: stages, triggers, environments and timeouts.
- From git history, as counts only: release rhythm, change churn, busiest folders, how concentrated knowledge is, and AI-assisted commits.
- Mobile readiness: server endpoints, API descriptions and sign-in style.
- Languages and translations: files and keys per language, and keys missing compared with the main language.
- Infrastructure as code, environments, monitoring and alerting.
- Dependency age and deprecated packages, checked offline. There is no vulnerability lookup.
- AI tool configuration: CLAUDE.md, skills, Copilot and CodeRabbit.

It ends with a scorecard (0–5 per area, rules in the appendix) and a ranking of the parts that could be worked on separately.

## How to run it

You need git and [uv](https://docs.astral.sh/uv/). `scripts/assess.py` is a self-contained uv script: its header declares Python 3.8+ and no packages, so `uv run` installs nothing. uv downloads Python only if none is on the machine, and keeps its own cache in its usual folder; both happen before the script starts. If you would rather not use uv, `python3 scripts/assess.py ...` runs the same file.

**With Claude Code.** Put this folder in `.claude/skills/codebase-assessment/`, in your home directory or in a project. Then ask:

> Run the codebase assessment on ~/code

The agent runs the script, reads the results, checks them against the code with read-only viewing, writes plain-English notes (candidate areas, test priorities, risks), renders the report and runs the leak check. Codex, Copilot or another agent can do the same: point it at `SKILL.md`.

**Without an agent.** Use one command on the folder that holds your repositories:

```
uv run scripts/assess.py ~/code
```

Useful options:
- `--out DIR`: output folder.
- `--hide-paths`: anonymise folder names.
- `--exclude 'archive/*'`: skip paths.
- `--months 12`: history window.
- `--hide-name "Name"`: a product or brand name to hide, repeatable. Short forms count too.
- `--show-names`: keep the names found automatically.
- `--org "Name"`: put an organisation name in the report header. Off by default.

Add notes later by editing `~/codebase-assessment/notes.json`, then run `uv run scripts/assess.py render`.

## How to review before sharing

1. Open `~/codebase-assessment/report.html` in a browser and read it in full. It prints to PDF.
2. Run `uv run scripts/assess.py check`, with the same `--hide-name` values if you used any. It should report 0 issues; it fails if a hidden name, an email, a key or a code snippet is in any output file.
3. Read the section "What this report contains and what it does not".
4. Share `report.html` or the PDF. `facts.json` holds the raw counts behind the report; sharing it is optional.
5. To verify that the script that ran is the one you reviewed, compare `script_sha256` in `manifest.json` with `shasum -a 256 scripts/assess.py`.

## Files

```
codebase-assessment/
  README.md          this file
  LICENSE            MIT
  SKILL.md           instructions for an AI coding agent
  scripts/assess.py  the read-only collector and report renderer
```
