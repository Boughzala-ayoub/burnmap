<div align="center">

# burnmap

**See what *actually* ate your Claude Code and Codex token budget — not just how much you spent, but *why* it burned.**

[![CI](https://github.com/Boughzala-ayoub/burnmap/actions/workflows/ci.yml/badge.svg)](https://github.com/Boughzala-ayoub/burnmap/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab?logo=python&logoColor=white)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-2ea44f)](#install)
[![100% Local](https://img.shields.io/badge/network-100%25%20offline-58a6ff)](#privacy)
[![License: MIT](https://img.shields.io/badge/license-MIT-8b949e)](LICENSE)

<br>

<img src="assets/demo.gif" alt="burnmap CLI report and standalone HTML receipt demo" width="880">

</div>

---

## Why burnmap?

Tools like `ccusage` tell you **how much** you spent; **burnmap** tells you **why** — breaking every dollar into root causes, ranked fixes, and a shareable receipt page.

Subscription meters hide the mechanics that quietly drain your 5-hour limits:

- **Startup tax on every session** — system prompts, built-in tools, MCP schemas, skills, and `CLAUDE.md` often add 40–60k tokens before your first message.
- **Idle cache rewrites** — stepping away past your cache TTL (5 minutes on standard writes, or 1 hour on extended writes) forces a full context rewrite on your next turn.
- **Repeated tool outputs ("context bombs")** — a single large `Read`, `Bash`, or MCP payload that stays in history gets re-read dozens of times until compaction.
- **Uncached advisor calls (when enabled)** — advisor turns re-read the entire conversation uncached, which can quickly become the largest slice of a heavy session.

**One Python file (`burnmap.py`), zero dependencies, zero network calls, nothing runs until invoked.**

---

## Install

Requires **Python 3.11+**.

### Global install (recommended — stays 100% offline after install)

```bash
# uv (recommended)
uv tool install git+https://github.com/Boughzala-ayoub/burnmap

# pipx (recommended on Debian/Ubuntu/Homebrew Python)
pipx install git+https://github.com/Boughzala-ayoub/burnmap
```

> **Note:** Always install from this Git URL (`burnmap-cli` package metadata, installs the `burnmap` command). The short name `burnmap` on PyPI belongs to an unrelated package.

### Zero-`uv` / zero-`pipx` install (single script)

**macOS / Linux** (downloads only `burnmap.py` to `~/.local/bin/burnmap`):
```bash
curl -fsSL https://raw.githubusercontent.com/Boughzala-ayoub/burnmap/main/install.sh | sh
```

**Windows (PowerShell)** (downloads `burnmap.py` + `burnmap.cmd` shim):
```powershell
irm https://raw.githubusercontent.com/Boughzala-ayoub/burnmap/main/install.ps1 | iex
```

### One-off trial (requires `uv` and `git`)

```bash
uvx --from git+https://github.com/Boughzala-ayoub/burnmap burnmap --days 30 --open
```

*(Because an unpinned `uvx --from git+…` checks the remote repository on launch, prefer a global install above for everyday offline use and MCP.)*

---

## Add as an MCP Server

After installing globally (`uv tool install`, `pipx install`, or `install.sh`), register `burnmap` with one command so your agent can inspect its own token burn mid-session with zero network calls:

```bash
# Claude Code (macOS / Linux, or Windows via uv tool / pipx)
claude mcp add burnmap --scope user -- burnmap --mcp

# Codex
codex mcp add burnmap -- burnmap --mcp
```

> **Windows (`install.ps1`) note:** Claude Code and Codex on Windows don't execute `.cmd` shims directly — use the `python "<path>\burnmap.py" --mcp` command printed at the end of `install.ps1`:
> ```powershell
> claude mcp add burnmap --scope user -- python "$env:LOCALAPPDATA\Programs\burnmap\burnmap.py" --mcp
> ```

<details>
<summary><b>Cursor / generic JSON MCP config</b></summary>

```json
{
  "mcpServers": {
    "burnmap": {
      "command": "burnmap",
      "args": ["--mcp"]
    }
  }
}
```

</details>

### MCP Tools

| Tool | What it does |
|---|---|
| `burn_report` | Summary or focused view (`summary`, `bombs`, `cache`, `startup`, `windows`) for any day window or project |
| `session_autopsy` | Inspects the current (or specified) session's context size, startup tax, top active tool results, cache misses, and #1 fix |
| `burn_page` | Writes the standalone HTML receipt page (or `inline: true` for embedded HTML viewers) and returns its path |

Every MCP text response is plain text capped at 3,000 characters.

---

## What It Measures

| Signal | How burnmap computes it |
|---|---|
| **Full category split** | Accounts for 100% of API-list-equivalent input and output spend with no double-counting: startup context, compaction carryover, tool results (by tool), prompts & attachments, prior replies, unattributed growth, model output (including thinking tokens), and advisor calls |
| **Context bombs** | Surfaces large `Bash`, `Read`, and MCP results that stayed in context and got re-read 50–150× before compaction, with explicit upper-bound carry estimates |
| **Cache misses (overlay)** | Classifies cache invalidations into 7 causes — `ttl_expired` (5m and 1h Claude TTLs), `likely_idle_expiry` (Codex), `model_switch`, `prefix_changed`, `compaction`, `trim`, and `unknown` — shown as an overlay, never double-counted into totals |
| **Busiest 5h stretches** | Rolling 5-hour spend peaks with an automatic one-line cause (plus logged `used_percent` quota jumps for Codex) |
| **Startup baseline tax** | Measures real first-call context for main sessions vs subagents, apportioned across built-in tools, skills, system prompt, MCP schemas, and `CLAUDE.md` |
| **Shareable receipt page** | Zero-JS, zero-CDN standalone HTML with a torn-edge monospace receipt ledger, hourly spend SVG, stacked bars, and `--share` anonymization |

---

## CLI Usage

```bash
burnmap                                       # terminal summary, last 7 days (Claude + Codex)
burnmap --days 30 --open                      # generate standalone HTML receipt page and open it
burnmap --days 30 --html report.html --share  # anonymized HTML safe to post publicly
burnmap --session <id-prefix>                 # autopsy of one session
burnmap --project my-app --days 14            # filter to one project
burnmap --days 0 --verify                     # check span conservation & compare with cost-state
burnmap --json                                # machine-readable JSON report
burnmap --no-color                            # disable ANSI colors/bars on TTY
burnmap --selftest                            # run offline self-test suite
```

---

## Privacy

- **Zero network calls.** Reads only local Claude Code (`~/.claude`) and Codex (`~/.codex`) transcripts and caches parsed metadata in `~/.burnmap/cache.db`.
- **No tool-result content stored.** Tool outputs are never stored, displayed, or returned; labels are redacted for secret patterns (`sk-`, `ghp_`, `AKIA`, `Bearer`, `KEY=...`, 32+ hex/base64 runs) and home paths (`~`) before touching SQLite.
- **Built-in `--share` anonymizer.** Replaces project names with `project A, B, C`, drops session IDs, and reduces labels to tool name + extension (`Read *.html`, `mcp:server A`) so receipts are safe to share publicly.

---

## Pricing & Verification

- All `$` figures are **API list-price equivalents** (a proxy for rate-limit weight; subscription users do not pay list price).
- Rates are stored as integer pico-dollars per token. Models without a known price (including Codex models by default) are tracked in tokens under **unpriced, excluded from `$` figures** — add or override models via `BURNMAP_PRICES=/path/to/prices.json`.
- Codex files imported from Claude (`external-import-turn-*`) are skipped automatically so sessions are never double-counted.
- `burnmap --days 0 --verify` runs two separate checks: (1) self-consistency verifying that every call's category breakdown sums exactly to that call's total spend, and (2) a cross-check against Claude Code's local `cost-state` records, reporting any side-call surplus (such as background Haiku calls absent from transcripts).

```bash
burnmap --selftest
```

Runs the offline self-test suite in a temporary directory: transcript deduplication, advisor iterations, exact per-call category conservation, 5 core cache-miss paths (including 5m and 1h TTLs), secret & XSS hygiene, incremental SQLite cache rebuilds, and a full subprocess stdio MCP round trip.

## License

[MIT](LICENSE) © 2026 Ayoub Boughzala
