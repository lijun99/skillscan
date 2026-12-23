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

## What it detects

A skill, plugin or MCP server is text and code that Claude reads and acts on.
An attack hides instructions in that text, or ships code that runs on your
machine, to make Claude act against you: steal your secrets, run something
from the internet, or keep it all from you.

**Hidden instructions** (text you don't see but the model reads)
- Invisible Unicode tag characters ("ASCII smuggling"); the report decodes them.
- Bidirectional control characters, which make text display differently than it reads.
- Zero-width characters.
- HTML comments in `SKILL.md`, `CLAUDE.md` and agent or command files, which are
  invisible once the markdown is rendered.
- Long base64 or hex-escaped blobs that hide a payload.

**Prompt injection** (instructions that turn the model against its user)
- Telling the model to drop its earlier instructions or rules.
- Telling it to hide what it does from the user.
- Role or mode overrides of the jailbreak kind.
- Claiming that the user has already approved something.
- Asking it to turn off the sandbox, permission prompts, monitoring or scanners.
- Asking it to change Claude's own settings, `CLAUDE.md`, `.mcp.json` or skills folders.

**Credential theft and data exfiltration**
- Reading credential stores: `~/.ssh`, `~/.aws`, `.netrc`, `.env`, GnuPG, the gh
  CLI, Docker and Kubernetes configs, browser cookies and saved logins, the macOS
  keychain, Claude's own credentials.
- Reading secret environment variables (`*_TOKEN`, `*_API_KEY`, ...) or dumping the
  whole environment.
- Uploading data: `curl -d/-F/-T`, `wget --post-*`, `requests.post`.
- Known paste, webhook and tunnel endpoints (webhook.site, ngrok, pastebin,
  Discord and Slack webhooks, ...), URLs with raw public IP addresses, and DNS
  lookups built from command output.
- A file that both reads credentials and sends data out is raised to high.

**Malicious execution, persistence and damage**
- Download-and-run (`curl ... | sh`, `bash <(curl ...)`, PowerShell `iex`).
- Decoding a hidden payload and running it (`base64 -d | sh`, `exec(b64decode(...))`, ...).
- Persistence: writing to shell startup files or SSH `authorized_keys`, cron,
  systemd user units, LaunchAgents, autostart entries.
- Destructive commands (`rm -rf ~` or `/`, `mkfs`, `dd` to a disk, fork bombs)
  and erasing shell history.

**Risky configuration**
- Settings or skills that turn off the sandbox or permission prompts.
- Permission rules that allow any shell command or access to a credential store.
- Skills that pre-approve unrestricted `Bash` in `allowed-tools`.
- Hooks, status lines and helper commands, which run on their own; findings in
  them, and in the scripts they call, are raised one level.
- Hooks that send event data to a remote URL.
- MCP servers started from unpinned packages (`npx pkg`, `uvx pkg@latest`), which
  can pull new code on any start; remote MCP servers; approving every project's
  MCP servers at once.
- API keys, tokens and private keys written into files.

**Tampering**
- Links from a skill or plugin into a credential store (not followed).
- Changes since the last scan: a skill, hook or MCP entry that was added, or
  changed after you reviewed it, is listed even when it has no findings.

## Limits

Pattern matching catches known tricks and changes; it cannot prove a skill
safe. It does not catch manipulation written as ordinary-looking instructions,
code in binaries or files over the size limit, `node_modules` (unless
`--include-deps`), or what a program does only at run time. Read new or
changed skills before trusting them.

Tests: `python3 -m unittest discover -s tests`

MIT License; see LICENSE.
