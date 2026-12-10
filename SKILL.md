---
name: codebase-assessment
description: Produce a read-only, shareable assessment of this organisation's codebase (structure, tests, delivery, coupling, mobile readiness, translations, platform, dependencies, AI tooling), with a scorecard and the parts that could be worked on separately. Use when asked to "run the codebase assessment", "assess our repos", or to prepare the assessment report for review before sharing.
---

# Codebase assessment

## Safety rules (read first, never break them)

1. **No network.** Do not fetch, install, search the web or call any service. The script disables network access itself; you must not work around it.
2. **Write only inside the output folder** (default `~/codebase-assessment`). Do not create, edit or delete anything in the repositories.
3. **Run nothing from the projects.** No builds, tests, installs, package scripts, `docker`, `make` or hooks. The only commands you run are `uv run scripts/assess.py ...` and read-only file viewing/searching.
4. **Never copy into the output:** source code or snippets, secrets or keys, values from `.env` files, customer or production data, people's names, emails or usernames, commit messages, or file-level paths to suspected secrets. Describe things in plain words and counts. Name folders at the level the report already uses.
5. **No company or product names.** The report never names the organisation or its products. The script hides the names it finds; in your notes write "the company", "the main website", "the customer app" instead.

If a step would break a rule, skip it and say so in `measurement_corrections`.

## What this produces

`report.html` (prints to PDF) and `report.md` for your team to review and, if approved, share. `facts.json` holds the raw counts behind them. `manifest.json` records file hashes and the script's own hash.

## Steps

1. **Measure.** Ask which folder holds the repositories if it is not obvious, then run:
   ```
   uv run scripts/assess.py <folder-with-repos> --out ~/codebase-assessment
   ```
   The script hides the company names it finds (from git remotes, package scopes, shared repository-name prefixes and the folder name). Add `--hide-name "Name"` only if the person running this asks for another name to be hidden. Add `--hide-paths` if folder names are sensitive, `--exclude 'pattern/*'` to skip something. Do not pass `--org`. It takes from a few seconds to a few minutes.

2. **Read the facts.** Open `~/codebase-assessment/report.md` and `facts.json`. Note the scorecard, the parts table, the isolation ranking, "What makes changes slow", testing and delivery.

3. **Check the measurements against the code.** Using read-only viewing and search, look at the parts the report ranks highest and lowest, the most shared folders, and the end-to-end tests. Confirm or correct:
   - what each main part actually does for users (for example "product comparison pages", "customer account back end");
   - whether a part that looks separate really is (shared database tables, shared session or cookie logic, shared components copied rather than imported);
   - which user journeys the end-to-end tests cover, and which important ones they miss;
   - where cookie, analytics and consent logic is concentrated, and why changing it is slow;
   - what a mobile app could reuse (server endpoints with token sign-in) and what lives only in browser code (for example pricing or eligibility rules).
   Put anything the script got wrong in `measurement_corrections` (one sentence each).

4. **Write the notes.** Edit `~/codebase-assessment/notes.json`. Every field is plain English, short, no code, no people's names, no company or product names. Leave a field empty to omit it.
   - `prepared_by_role`: a role, such as "Engineering lead", never a name.
   - `executive_summary`: 4-6 sentences a non-engineer can read: what the system is, the biggest strengths, the biggest constraints, the best first area.
   - `system_overview`: one paragraph on how the parts fit together.
   - `candidate_first_areas`: 2-4 areas that one team could own and change without coordinating with the rest. For each: what it is, why it can be separated, what it depends on, size (S/M/L), risks, and a first deliverable that proves value in about a month. Include at least one option that is new work (for example a mobile app on existing endpoints) and one that is existing work (for example one team's backlog).
   - `regression_priorities`: the 5-10 user journeys that most need automated end-to-end tests, why, what protects them today, and what tests to add.
   - `change_cost_notes`: why a change that cuts across the system (for example consent, tracking or sign-in) takes long, in concrete terms.
   - `mobile_readiness_notes`: what exists, what is missing.
   - `transition_risks`: risks of moving work to a new team (knowledge held by one person, manual release steps, missing environments, vendor access) with a mitigation each.
   - `team_answers`: leave answers empty unless the person running this gives them to you; they are for your team to fill in.

5. **Render and check.**
   ```
   uv run scripts/assess.py render --out ~/codebase-assessment
   uv run scripts/assess.py check  --out ~/codebase-assessment
   ```
   `check` must report 0 issues. If it finds a name or anything else, fix `notes.json` and render again.

6. **Hand over for review.** Tell the person: the report is in `~/codebase-assessment/report.html`; a human should read it in full before sharing; the "What this report contains and what it does not" section is written for their security reviewer. Do not send it anywhere yourself.

## Notes on reading the numbers

- Counts come from pattern matching and are estimates. Say "about" when quoting them.
- Commit counts exclude merges. "Merges" approximates merged pull requests only when the team uses merge commits; squash-merge teams show few merges, so use commits and tags instead.
- Coverage is reported only if coverage files already exist on disk. The script never runs tests to measure it.
- Vulnerabilities (CVEs) are not checked, because that needs the network. Framework versions are compared with an offline table dated December 2026.
