# harnesscheck

A security linter for AI coding agent configs. It reads the settings, MCP server and plugin files of Claude Code and the `cordis.yml` composition files of DeepSeek Harness (dsh), works out what the agent can really do without asking, and gives you a risk score, a terminal report, an HTML report and SARIF for CI.

One static binary. No network calls, no telemetry, no dependencies beyond Go. It only reads files, and `-fix` is a preview unless you add `-apply`. MIT licence.

## Start here

1. Install it with Go 1.21 or newer:

   ```sh
   go install github.com/lumiocraft/harnesscheck@latest
   ```

2. Scan the agent config on this machine:

   ```sh
   harnesscheck scan .
   ```

3. It prints a risk score and the findings behind it. `-fix` previews changes; nothing is written unless you add `-apply`.

## The problem

Agent harnesses grant power through a pile of small config files: an allow list, a few hooks, some MCP servers started with `npx`, an API key in `env`. Nobody sees the sum. One line like `"Bash"` in the allow list means the agent can run any command with no prompt, and any command can read a secret and post it somewhere. Real config on a developer machine tends to look like this (demo values, none are real secrets):

![the risky input files](docs/input.png)

## What it does

It prints the effective permissions (approval mode, shell, network, file writes, plaintext secrets, credential deny rules), then each finding with file, line, why it matters and a fix.

```
harnesscheck scan examples/risky
```

![the terminal run](docs/run.png)

A DeepSeek Harness file works the same way:

```
harnesscheck scan examples/risky/cordis.yml
```

![the dsh run](docs/dsh.png)

The same scan as an HTML file:

```
harnesscheck scan -format html -o report.html .
```

![the HTML report](docs/report.png)

The four images above come from real runs of this program against the files in `examples/risky`. The terminal and file views are the real text rendered in a page and captured headless (`python3 docs/make-screens.py` rebuilds them). They are not photos of a live terminal window.

## Install

Build with Go 1.21 or newer:

```
go install github.com/lumiocraft/harnesscheck@latest
```

or clone and run `go build -o harnesscheck .`.

## Use

```
harnesscheck scan [flags] [dir-or-file ...]
```

| Flag | Meaning |
|---|---|
| `-format text\|json\|html\|sarif` | Output format. Default text. |
| `-o FILE` | Write the report to a file. |
| `-fail-on LEVEL` | Exit 1 at or above `info`, `low`, `medium`, `high` (default) or `critical`. `none` never fails. |
| `-user` | Also read `~/.claude/settings.json` and `~/.claude.json`. |
| `-fix` | Preview safe tightening of settings files. |
| `-apply` | With `-fix`, write the changes. A `.harnesscheck.bak` copy is saved first and never overwritten. |

Exit codes: 0 clean at the chosen level, 1 findings at or above it, 2 usage or file error. A file that is not valid JSON is a finding (HC000), not a skip. A directory with no known config is exit 2, never a silent pass.

Looked for in a directory (dsh files up to four folders deep, skipping `node_modules` and `.git`): `cordis.yml`, `cordis.patch.yml`, `.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`, `.claude-plugin/plugin.json`, `plugins/*/.claude-plugin/plugin.json`, `plugins/*/.mcp.json`. You can also pass any `.json` file with `permissions`, `hooks`, `env` or `mcpServers` keys, or any `.yml` file.

Flags can come before or after the paths: `harnesscheck scan . -format sarif`.

### In CI

```yaml
- run: harnesscheck scan -format sarif -o harnesscheck.sarif -fail-on high .
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: harnesscheck.sarif }
```

### `-fix`

Claude Code settings only. dsh YAML files are never rewritten, because that would drop their comments. Safe, mechanical changes only: take bare `Bash` and dangerous prefixes (`curl`, `sh`, `python`, `rm` and similar) from `allow` to `ask`, add deny rules for `.env*`, `~/.ssh` and `~/.aws`, turn off `bypassPermissions` and `enableAllProjectMcpServers`. It does not touch plaintext secrets, unpinned packages, remote URLs or hooks, because those need a person. The score after `-fix -apply` on the risky example drops but stays high, since the secrets and servers remain.

## Rules

| ID | Severity | What it flags |
|---|---|---|
| HC000 | high | Config could not be read or parsed, so it was not audited |
| HC001 | critical | Unrestricted shell in `allow` (`Bash`, `Bash(*)`, `Bash(:*)`) |
| HC002 | high | Auto-approved shell prefix that gives broad power (interpreters, `curl`, `ssh`, `sudo`, `rm`, `git` and more) |
| HC003 | critical / medium | `bypassPermissions` / `acceptEdits` |
| HC004 | medium | No deny rule for `.env` files or `~/.ssh` and `~/.aws` while the agent can act freely |
| HC005 | medium / low | Unscoped `WebFetch`, `Edit`, `Write`; whole-server MCP tool approval |
| HC006 | high | Plaintext secret in `env`, MCP `env` or `headers` (value is never printed) |
| HC007 | medium / low | MCP server run from an unpinned `npx`, `uvx`, `pipx` or `docker` image; plugin without an exact version |
| HC008 | high / low | Remote MCP server over plain http / remote server over https |
| HC009 | high | `enableAllProjectMcpServers: true` |
| HC010 | high / medium / info | Hook that pipes a download into a shell / reaches a URL / any hook |
| HC011 | high | Plaintext secrets plus MCP servers, hooks or plugins that inherit them |
| HC012 | critical | Shell without approval and network reachable at once |
| HC013 | high | MCP server started through `sh -c`, `cmd /c` or similar |
| HD001 | high | dsh sandbox `danger-full-access` selected (also when a `!!js` default falls back to it) |
| HD002 | high / medium | dsh approval `never` with a writable sandbox / sandbox not visible |
| HD003 | high | `additionalWritableRoots` containing `/`, `~`, `$HOME`, a drive root, `/etc` and similar |
| HD004 | high | dsh listener with a host other than loopback; webhook plugin with no `secretEnv` |
| HD005 | medium | Plugin that is not `@deepseek-ai/` and not a local path, with no exact version |
| HD006 | medium | Credentials file that group or others can read (Linux and macOS) |
| HD007 | info | Values computed with `!!js`, which are never run and cannot be checked |
| HD008 | high | Literal secret in the file instead of a `...Env` key |
| HD009 | low | Bash plugin with no sandbox-policy entry in the same file |

Score: findings add critical 40, high 20, medium 8, low 2 to a total T. Score is 100 x T / (T + 50). Grades: A is 0, B under 15, C under 35, D under 60, F otherwise.

## Honest limits

- It checks config files, not behaviour. It cannot see what a plugin does at run time, and a clean report is not a safety proof.
- Supported formats: Claude Code `settings.json` and `settings.local.json`, MCP `mcpServers` blocks, Claude Code plugin manifests, and dsh `cordis.yml` and `cordis.patch.yml`. Other harnesses are not parsed.
- The dsh rules look for keys by name wherever they appear (`mode`, `permissionPreset`, `sandbox`, `approval`, `additionalWritableRoots`, `host` with `port`, `secretEnv`). I checked the parser against a reconstruction of the public `examples/headless-agent/cordis.yml` and built the key names from the dsh documentation I was given, not from reading the plugin source. If a plugin names these settings differently, the rule stays silent for it. Preset definitions named `danger-full-access` are not flagged, only selections of it.
- The YAML reader is a small subset written for these files: block and flow collections, quoted and plain scalars, `|` and `>` blocks, comments and `!!js`. Anchors, aliases, merge keys, multi-document files and multi-line quoted strings are refused with HC000 instead of being half read. `!!js` values are never run.
- A dsh overlay (`cordis.patch.yml`) is read on its own. The real effective config after patches is not computed, so a setting in one file can be overridden in another. Scan the whole bundle folder.
- Permissions from all files are combined as a union. It does not model Claude Code's exact precedence between user, project, local and managed settings, and it does not read enterprise managed policy files. A deny rule that really overrides an allow is not credited against that allow.
- Rule names and defaults follow the Claude Code documentation as I understood it when this was written. Tools change, so check a finding against your version before acting on it.
- Package pinning checks the version text only. It cannot tell whether `1.2.3` is a good release.
- `-fix -apply` rewrites JSON with sorted keys and two-space indent, so key order changes. Review the diff, or use the backup.
- Secret detection uses key names and well-known prefixes. It will miss a secret under a bland key name and may flag a harmless value under a key such as `AUTH_MODE`.
- Screenshots use demo files with made-up values. They show the tool, not a real developer's machine.

## Build and test

```
go vet ./...
go test ./...
go build -o harnesscheck .
```

CI runs this on Linux, Windows and macOS, checks that the safe example exits 0 and the risky example exits 1, and keeps the SARIF as an artifact.

---

Made by Lumiocraft - https://github.com/lumiocraft
