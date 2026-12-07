<div align="center">

# burnmap

**See what *actually* ate your Claude Code and Codex token budget — not just how much you spent, but *why* it burned.**

[![CI](https://github.com/Boughzala-ayoub/burnmap/actions/workflows/ci.yml/badge.svg)](https://github.com/Boughzala-ayoub/burnmap/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab?logo=python&logoColor=white)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-2ea44f)](#install)
[![100% Local](https://img.shields.io/badge/network-100%25%20offline-58a6ff)](#privacy)
[![License: MIT](https://img.shields.io/badge/license-MIT-8b949e)](LICENSE)

<br>

<img src="assets/demo.gif" alt="burnmap CLI X-Ray and standalone HTML receipt page demo" width="880">

</div>

---

## Why burnmap?

You hit your 5-hour Claude Code or Codex limit mid-sprint and have no idea what burned through it. Subscription meters only show a percentage bar — they hide the real culprits:

- **Hidden advisor tax** — advisor calls re-read your entire context *uncached* and are omitted from Claude Code's top-level usage totals.
- **Context bombs** — one 25k-token `Read` or `Bash` output carried across 100+ turns silently dominates your cache-read bill.
- **Idle cache misses** — stepping away for 6 minutes triggers a `ttl_expired` rewrite of 150k+ tokens on your next turn.
- **Startup tax** — system prompts, built-in tools, MCP schemas, `CLAUDE.md`, and skills quietly add 40–60k tokens to every fresh session.

**burnmap** reads your local transcripts and gives you a 100%-conserved cost breakdown, ranked fixes, and a shareable zero-JS HTML receipt page — in **one Python file**, with **zero dependencies** and **zero network calls**.

---

## Install

Requires **Python 3.11+**. Nothing runs in the background; nothing leaves your machine.

### Instant run (no install)

```bash
uvx --from git+https://github.com/Boughzala-ayoub/burnmap burnmap --days 30 --open
```

### Global install (single command)

```bash
# uv (recommended)
uv tool install git+https://github.com/Boughzala-ayoub/burnmap

# pip / pipx
pip install git+https://github.com/Boughzala-ayoub/burnmap
```

<details>
<summary><b>Zero-pip / zero-uv install (macOS, Linux, Windows PowerShell)</b></summary>

**macOS / Linux** (downloads only `burnmap.py` to `~/.local/bin/burnmap`):
```bash
curl -fsSL https://raw.githubusercontent.com/Boughzala-ayoub/burnmap/main/install.sh | sh
```

**Windows (PowerShell)** (downloads only `burnmap.py` + `burnmap.cmd` shim):
```powershell
irm https://raw.githubusercontent.com/Boughzala-ayoub/burnmap/main/install.ps1 | iex
```

</details>

---

## Add as an MCP Server (1 command)

Give Claude Code, Codex, Cursor, or T3 Code the ability to audit its own token burn mid-session:

```bash
# Claude Code (if installed globally)
claude mcp add burnmap --scope user -- burnmap --mcp

# Claude Code (zero-install via uvx)
claude mcp add burnmap --scope user -- uvx --from git+https://github.com/Boughzala-ayoub/burnmap burnmap --mcp

# Codex
codex mcp add burnmap -- burnmap --mcp
```

<details>
<summary><b>Cursor / T3 Code JSON config</b></summary>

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

Or without global install:
```json
{
  "mcpServers": {
    "burnmap": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/Boughzala-ayoub/burnmap", "burnmap", "--mcp"]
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
| `burn_page` | Generates the standalone HTML receipt page (or `inline: true` themed for T3 Code `html_render`) and returns its path |

Every MCP text response stays compact (capped at 3,000 characters) so inspecting token waste never creates token waste.

---

## What It Measures

| Signal | How burnmap computes it |
|---|---|
| **Exact category split** | Prefix-ordered context spans that sum to **100%** of API-list-equivalent input + output cost: startup context, compaction carryover, tool results (by tool), prompts & attachments, prior replies, model output (including thinking tokens), and **advisor calls** |
| **Context bombs** | Finds the exact `Bash`, `Read`, or MCP results that grew context and got re-read 50–150× before compaction, with honest upper-bound carry estimates |
| **Cache misses (overlay)** | Classifies cache invalidations into `ttl_expired`, `model_switch`, `prefix_changed`, `compaction`, `trim`, and `unknown` — shown as an overlay, never double-counted into totals |
| **Busiest 5h stretches** | Rolling 5-hour spend peaks with an automatic one-line root cause (plus logged `used_percent` quota jumps for Codex) |
| **Startup baseline tax** | Measures real first-call context for main sessions vs subagents, apportioned across built-in tools, skills, system prompt, MCP schemas, and `CLAUDE.md` |
| **Shareable receipt page** | Zero-JS, zero-CDN standalone HTML with a torn-edge monospace receipt ledger, hourly spend SVG, stacked bars, and `--share` anonymization |

---

## CLI Usage

```bash
burnmap                              # terminal summary, last 7 days (Claude + Codex)
burnmap --days 30 --open             # generate standalone HTML receipt page and open it
burnmap --days 30 --html report.html --share   # anonymized HTML safe to post publicly
burnmap --session <id-prefix>        # autopsy of one session
burnmap --project my-app --days 14   # filter to one project
burnmap --days 0 --verify            # assert exact 100% span conservation vs cost-state
burnmap --json                       # machine-readable JSON report
burnmap --selftest                   # run offline self-test suite
```

---

## Privacy

- **Zero network calls.** burnmap reads only local Claude Code (`~/.claude`) and Codex (`~/.codex`) transcripts and caches parsed metadata in `~/.burnmap/cache.db`.
- **No tool-result payloads stored.** Tool outputs are never stored, displayed, or returned; labels are redacted for secret patterns (`sk-`, `ghp_`, `AKIA`, `Bearer`, `KEY=...`, 32+ hex/base64 runs) and home paths (`~`) before touching SQLite.
- **Built-in `--share` anonymizer.** Replaces project names with `project A, B, C`, drops session IDs, and reduces labels to tool name + file extension (`Read *.ts`, `mcp:server A`) so you can share receipts safely.

---

## Pricing & Accuracy

- All `$` figures are **API list-price equivalents** (a proxy for rate-limit weight; subscription users do not pay list price).
- Rates are stored as integer pico-dollars per token. Models without a known price (including Codex models by default) are tracked accurately in tokens under **unpriced, excluded from `$` figures** — override or add models via `BURNMAP_PRICES=/path/to/prices.json`.
- Codex files imported from Claude (`external-import-turn-*`) are automatically skipped so sessions are never double-counted.
- Estimates are always explicitly labelled (`step_growth` / `apportioned`, `up to`, `apportioned by characters`, and `burnmap's own rolling measure`).

---

## Verify Locally

```bash
burnmap --selftest
```

Runs the offline self-test suite in a temporary directory: transcript deduplication, advisor iterations, exact integer span conservation, all 5 cache-miss causes, secret & XSS hygiene, incremental SQLite cache rebuilds, and a full subprocess stdio MCP round trip.

## License

[MIT](LICENSE) © 2026 Ayoub Boughzala
