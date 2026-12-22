# skillscan

A static scanner for Claude Code skills, plugins, hooks, MCP server configs and
CLAUDE.md files. It looks for hidden text, prompt-injection phrasing, credential
access, data upload, download-and-run, persistence, destructive commands, and
unpinned MCP packages, and reports what changed since the last scan.
Python 3, standard library only.

```sh
python3 skillscan.py                       # ~/.claude, ~/.claude.json and the current project
python3 skillscan.py path/to/plugin-clone   # a plugin or repo before installing it
python3 skillscan.py --min-severity low     # also show low findings
python3 skillscan.py --accept               # record the current state as the baseline
python3 skillscan.py --list-rules
```

Exit code: 2 with high findings, 1 with medium, 0 otherwise.

- Baseline: `~/.local/state/skillscan/baseline.json` (created on the first run).
- Ignore file: `~/.config/skillscan/ignore`, one `RULE_ID path-glob` per line.
  There are no inline ignore comments, so a scanned file cannot silence itself.
- Credential files (`.env`, keys, `.credentials.json`, ...) are never opened, and
  links into `~/.ssh`, `~/.aws` and similar folders are not followed.
- Secret-looking strings are masked in the report.

Pattern matching catches known tricks and changes; it cannot prove a skill
safe. Read new or changed skills before trusting them.

Tests: `python3 -m unittest discover -s tests`

MIT License; see LICENSE.
