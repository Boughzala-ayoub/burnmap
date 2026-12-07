#!/usr/bin/env python3
"""burnmap: see what actually ate your Claude Code and Codex token budget.

One file, Python 3.11+ stdlib only, zero network calls, nothing runs at import.

    python burnmap.py                    terminal report, last 7 days
    python burnmap.py --days 30 --open   generate & open standalone HTML receipt page
    python burnmap.py --html out.html    write standalone HTML page (add --share to anonymise)
    python burnmap.py --verify           verify exact span conservation & compare with cost-state
    python burnmap.py --mcp              stdio MCP server (3 tools: burn_report, session_autopsy, burn_page)
    python burnmap.py --selftest         offline self-test with synthetic fixtures + MCP round trip
"""
from __future__ import annotations

import argparse
import bisect
import datetime
import html as html_mod
import json
import math
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
import webbrowser
from collections import Counter, defaultdict
from pathlib import Path

SCHEMA = 5
VERSION = "0.1.0"
PICO = 1_000_000_000_000  # 1 USD in pico-dollars; $1 / MTok = 1_000_000 pico-dollars / token
MTOK = 1_000_000
MCP_CAP = 3000

# Pico-dollars per token: (input, write_5m, write_1h, cache_read, output)
# Verified against Claude Code's own cost-state records on 2026-12-06:
#   claude-opus-5-5:  70/70 exact
#   claude-fable-5-2: 74/75 exact
# Other Anthropic rows are list prices as of 2026-12-06 (unverified against local cost-state).
# claude-haiku-5-5 (tiered >100k) and Codex models intentionally start unpriced: never guess.
DEFAULT_PRICES: dict[str, tuple[int, int, int, int, int]] = {
    "claude-opus-5-5":  (4_000_000,  5_000_000,  8_000_000, 200_000, 20_000_000),
    "claude-fable-5-2": (8_000_000, 10_000_000, 16_000_000, 200_000, 40_000_000),
    "claude-opus-4-6":  (5_000_000,  6_250_000, 10_000_000, 500_000, 25_000_000),  # unverified list price 2026-12-06
    "claude-opus-4-5":  (5_000_000,  6_250_000, 10_000_000, 500_000, 25_000_000),  # unverified list price 2026-12-06
    "claude-sonnet-4-6": (3_000_000, 3_750_000,  6_000_000, 300_000, 15_000_000),  # unverified list price 2026-12-06
    "claude-sonnet-4-5": (3_000_000, 3_750_000,  6_000_000, 300_000, 15_000_000),  # unverified list price 2026-12-06
    "claude-haiku-4-5":  (1_000_000, 1_250_000,  2_000_000, 100_000,  5_000_000),  # unverified list price 2026-12-06
}

CATEGORY_ORDER = [
    ("startup", "Startup context"),
    ("carryover", "Compaction carryover"),
    ("tool_results", "Tool results"),
    ("prompts", "Prompts & attachments"),
    ("own_output", "Prior replies in context"),
    ("unattributed", "Unattributed growth"),
    ("output", "Model output"),
    ("advisor", "Advisor calls"),
]

# Secret redaction applied to every stored label before it touches SQLite or output.
_SECRET_RES = [
    re.compile(r"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|AKIA[0-9A-Z]{16}|xox[a-zA-Z]-[A-Za-z0-9-]{8,})(?![A-Za-z0-9_-])"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)\b([A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)[A-Z0-9_]*)\s*=\s*([^\s'\"`]+|'[^']*'|\"[^\"]*\")"),
    re.compile(r"\b[A-Fa-f0-9]{32,}\b"),
    re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{32,}(?![A-Za-z0-9+/=_-])"),
]
_STD_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_PATH_SEG_RE = re.compile(r"^(?:[a-z]+|[A-Z][a-z]+(?:[A-Z][a-z]+)*)$")
_SENSITIVE_KEY_RE = re.compile(r"(?i)(?:KEY|TOKEN|SECRET|PASSWORD)")
MAX_TOK = 1 << 60


def _has_surrogate(obj) -> bool:
    if isinstance(obj, str):
        try:
            obj.encode("utf-8")
            return False
        except UnicodeEncodeError:
            return True
    if isinstance(obj, dict):
        return any(_has_surrogate(k) or _has_surrogate(v) for k, v in obj.items())
    if isinstance(obj, list):
        return any(_has_surrogate(x) for x in obj)
    return False


def _parse_tok(val) -> int | None:
    if val is None:
        return 0
    if isinstance(val, bool) or not isinstance(val, int):
        return None
    if val < 0 or val > MAX_TOK:
        return None
    return val


def _home_variants() -> list[str]:
    h = str(Path.home())
    out = [h, h.replace("\\", "/"), h.replace("/", "\\")]
    # Also handle Git Bash style /c/Users/... on Windows
    if len(h) >= 2 and h[1] == ":":
        out.append("/" + h[0].lower() + h[2:].replace("\\", "/"))
    return sorted({x for x in out if len(x) >= 3}, key=len, reverse=True)


def redact_label(text: str) -> str:
    if not text:
        return ""
    s = re.sub(r"[\r\n\t]+", " ", str(text)).strip()
    for hv in _home_variants():
        if hv in s:
            s = s.replace(hv, "~")
        elif hv.lower() in s.lower():
            s = re.sub(re.escape(hv), "~", s, flags=re.I)
    # Apply specific secret patterns first, then generic long hex/base64 runs (preserving file paths)
    s = _SECRET_RES[0].sub("[redacted]", s)
    s = _SECRET_RES[1].sub("Bearer [redacted]", s)
    s = _SECRET_RES[2].sub(r"\1=[redacted]", s)
    s = _SECRET_RES[3].sub("[redacted]", s)
    def _b64_repl(m: re.Match) -> str:
        tok = m.group(0)
        if "\\" in tok or "." in tok:
            return tok
        if "/" in tok:
            if tok.startswith("/") or not _STD_B64_RE.fullmatch(tok):
                return tok
            if ("+" in tok) or tok.endswith("=") or any("0" <= ch <= "9" for ch in tok):
                return "[redacted]"
            # Distinguish unpadded base64 with / from human relative paths (e.g. src/components/Button)
            segs = tok.split("/")
            if all(seg and _PATH_SEG_RE.fullmatch(seg) for seg in segs):
                return tok
            return "[redacted]"
        return "[redacted]"
    s = _SECRET_RES[4].sub(_b64_repl, s)
    return s


def redact_tool_name(name: str) -> str:
    raw = re.sub(r"[\r\n\t]+", " ", str(name or "")).strip()
    if not raw:
        return "tool"
    if raw.startswith("mcp__"):
        parts = raw.split("__")
        return "mcp__" + "__".join(redact_label(seg) for seg in parts[1:])
    return redact_label(raw) or "tool"


def project_leaf(cwd: str) -> str:
    if not cwd:
        return "(unknown)"
    p = cwd.rstrip("/\\")
    if not p:
        return cwd
    return re.split(r"[/\\]", p)[-1] or p


def now_epoch() -> float:
    env_now = os.environ.get("BURNMAP_NOW")
    if env_now:
        return float(env_now)
    return time.time()


def fmt_ts(epoch: float, fmt: str = "%Y-%m-%d %H:%M") -> str:
    try:
        if os.environ.get("BURNMAP_NOW"):
            dt = datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc)
        else:
            dt = datetime.datetime.fromtimestamp(epoch)
        return dt.strftime(fmt)
    except (OSError, OverflowError, ValueError):
        return "?"


def parse_iso(ts: str | None) -> float | None:
    if not ts or not isinstance(ts, str):
        return None
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        val = dt.timestamp()
        if val < 0 or val > 4_102_444_800:  # reject pre-1970 or post-2100 timestamps
            return None
        return val
    except (ValueError, OverflowError, OSError):
        return None


def claude_root() -> Path:
    if os.environ.get("BURNMAP_CLAUDE_DIR"):
        return Path(os.environ["BURNMAP_CLAUDE_DIR"])
    if os.environ.get("CLAUDE_CONFIG_DIR"):
        return Path(os.environ["CLAUDE_CONFIG_DIR"]) / "projects"
    return Path.home() / ".claude" / "projects"


def codex_root() -> Path:
    if os.environ.get("BURNMAP_CODEX_DIR"):
        return Path(os.environ["BURNMAP_CODEX_DIR"])
    if os.environ.get("CODEX_HOME"):
        return Path(os.environ["CODEX_HOME"]) / "sessions"
    return Path.home() / ".codex" / "sessions"


def db_path() -> Path:
    if os.environ.get("BURNMAP_DB"):
        return Path(os.environ["BURNMAP_DB"])
    return Path.home() / ".burnmap" / "cache.db"


def load_prices() -> dict[str, tuple[int, int, int, int, int]]:
    prices = dict(DEFAULT_PRICES)
    override = os.environ.get("BURNMAP_PRICES")
    if override and os.path.isfile(override):
        raw = json.loads(Path(override).read_text(encoding="utf-8"))
        for model, vals in raw.items():
            if isinstance(vals, list) and len(vals) == 5:
                prices[model] = tuple(int(round(float(v) * MTOK)) for v in vals)
            elif isinstance(vals, dict):
                prices[model] = (
                    int(round(float(vals["input"]) * MTOK)),
                    int(round(float(vals["write_5m"]) * MTOK)),
                    int(round(float(vals["write_1h"]) * MTOK)),
                    int(round(float(vals["cache_read"]) * MTOK)),
                    int(round(float(vals["output"]) * MTOK)),
                )
    return prices


def lookup_price(model: str, fast: int, prices: dict[str, tuple[int, int, int, int, int]]) -> tuple[int, int, int, int, int] | None:
    if not model:
        return None
    best_k = None
    for k in prices:
        if model == k or model.startswith(k):
            if best_k is None or len(k) > len(best_k):
                best_k = k
    if best_k is None:
        return None
    r = prices[best_k]
    if fast:
        return tuple(x * 2 for x in r)
    return r


def fmt_usd(pico: int) -> str:
    return f"${pico / PICO:,.2f}"


def fmt_tok(n: int) -> str:
    if n >= 1_000_000_000:
        return f"{n / 1_000_000_000:.1f}B"
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    if n >= 1_000:
        return f"{n / 1_000:.1f}k"
    return str(n)


def content_chars(obj) -> int:
    if obj is None:
        return 0
    if isinstance(obj, str):
        return len(obj)
    if isinstance(obj, list):
        total = 0
        for item in obj:
            if isinstance(item, str):
                total += len(item)
            elif isinstance(item, dict):
                t = item.get("type")
                if t == "text" or "text" in item:
                    total += len(str(item.get("text") or ""))
                elif t == "input_text":
                    total += len(str(item.get("text") or ""))
                elif t == "image":
                    total += 0
                elif "content" in item:
                    total += content_chars(item.get("content"))
                else:
                    total += len(json.dumps(item, ensure_ascii=False))
            else:
                total += len(str(item))
        return total
    if isinstance(obj, dict):
        if "text" in obj:
            return len(str(obj.get("text") or ""))
        if "content" in obj:
            return content_chars(obj.get("content"))
        return len(json.dumps(obj, ensure_ascii=False))
    return len(str(obj))


def _scrub_structured(obj):
    if isinstance(obj, dict):
        return {
            k: ("[redacted]" if _SENSITIVE_KEY_RE.search(str(k)) else _scrub_structured(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_scrub_structured(x) for x in obj]
    return obj


def tool_label(name: str, inp) -> str:
    rname = redact_tool_name(name)
    inp = _scrub_structured(inp)
    if not isinstance(inp, dict):
        s = redact_label(str(inp or ""))
        return f"{rname}: {s[:60]}" if s else rname
    for k in ("file_path", "path", "notebook_path", "url"):
        v = inp.get(k)
        if v:
            return f"{rname} {redact_label(str(v))}"
    for k in ("command", "cmd", "query", "pattern"):
        v = inp.get(k)
        if v:
            cmd = redact_label(str(v))
            return f"{rname}: {cmd[:60]}"
    if inp:
        k0 = str(next(iter(inp)))
        rk0 = redact_label(k0)
        if _SENSITIVE_KEY_RE.search(k0):
            return f"{rname} {rk0}=[redacted]"
        pair = redact_label(f"{k0}={inp[k0]}")
        if "=" in pair:
            pk, pv = pair.split("=", 1)
            return f"{rname} {pk}={pv[:50]}"
        return f"{rname} {pair[:60]}"
    return rname


# ---------- SQLite cache ----------

def connect_db(path: Path | None = None, rebuild: bool = False) -> sqlite3.Connection:
    p = path or db_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p))
    cur_ver = conn.execute("PRAGMA user_version").fetchone()[0]
    if rebuild or cur_ver != SCHEMA:
        conn.executescript(
            """
            DROP TABLE IF EXISTS files;
            DROP TABLE IF EXISTS calls;
            DROP TABLE IF EXISTS adds;
            DROP TABLE IF EXISTS compactions;
            DROP TABLE IF EXISTS quota_samples;
            """
            f"PRAGMA user_version = {SCHEMA};"
        )
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS files (
            path TEXT PRIMARY KEY,
            source TEXT NOT NULL,
            size INTEGER NOT NULL,
            mtime_ns INTEGER NOT NULL,
            skipped INTEGER NOT NULL DEFAULT 0,
            bad_lines INTEGER NOT NULL DEFAULT 0,
            session_id TEXT,
            project TEXT,
            first_prompt TEXT,
            startup_json TEXT,
            cost_state_json TEXT
        );
        CREATE TABLE IF NOT EXISTS calls (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_path TEXT NOT NULL,
            source TEXT NOT NULL,
            call_key TEXT NOT NULL,
            msg_id TEXT NOT NULL,
            iter_idx INTEGER NOT NULL,
            chain TEXT NOT NULL,
            is_subagent INTEGER NOT NULL,
            session_id TEXT NOT NULL,
            project TEXT NOT NULL,
            seq INTEGER NOT NULL,
            t_req REAL,
            t_end REAL,
            ts_inferred INTEGER NOT NULL DEFAULT 0,
            model TEXT NOT NULL,
            kind TEXT NOT NULL,
            inp INTEGER NOT NULL,
            cw1 INTEGER NOT NULL,
            cw5 INTEGER NOT NULL,
            cr INTEGER NOT NULL,
            out_tok INTEGER NOT NULL,
            think_tok INTEGER NOT NULL,
            ttl INTEGER NOT NULL,
            shape TEXT,
            fast INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_calls_file ON calls(file_path);
        CREATE INDEX IF NOT EXISTS idx_calls_chain ON calls(chain, seq);
        CREATE TABLE IF NOT EXISTS adds (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_path TEXT NOT NULL,
            chain TEXT NOT NULL,
            before_seq INTEGER NOT NULL,
            kind TEXT NOT NULL,
            name TEXT NOT NULL,
            label TEXT NOT NULL,
            chars INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_adds_file ON adds(file_path);
        CREATE INDEX IF NOT EXISTS idx_adds_chain ON adds(chain, before_seq);
        CREATE TABLE IF NOT EXISTS compactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_path TEXT NOT NULL,
            chain TEXT NOT NULL,
            before_seq INTEGER NOT NULL,
            pre_tokens INTEGER NOT NULL,
            trigger TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_comp_file ON compactions(file_path);
        CREATE TABLE IF NOT EXISTS quota_samples (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_path TEXT NOT NULL,
            session_id TEXT NOT NULL,
            ts REAL NOT NULL,
            limit_id TEXT NOT NULL,
            used_percent REAL NOT NULL,
            window_minutes INTEGER NOT NULL,
            resets_at REAL
        );
        CREATE INDEX IF NOT EXISTS idx_quota_file ON quota_samples(file_path);
        """
    )
    return conn


# ---------- Parsers ----------

def _extract_claude_startup(
    shape: dict | None,
    instructions_files: list[dict],
    skill_chars: int,
    mcp_instr: dict[str, int],
    deferred_count: int,
    first_prompt_chars: int,
) -> dict | None:
    if not shape and not instructions_files and not skill_chars and not mcp_instr:
        return None
    parts: list[dict] = []
    if shape:
        sys_chars = content_chars(shape.get("system"))
        if sys_chars:
            parts.append({"label": "system prompt", "chars": sys_chars, "group": "system"})
        builtin_chars = 0
        builtin_n = 0
        mcp_chars: dict[str, int] = defaultdict(int)
        mcp_n: dict[str, int] = defaultdict(int)
        tools_val = shape.get("tools")
        for tool in (tools_val if isinstance(tools_val, list) else []):
            if not isinstance(tool, dict):
                continue
            tlen = len(json.dumps(tool, ensure_ascii=False))
            tname = str(tool.get("name") or "")
            if tname.startswith("mcp__"):
                seg = tname.split("__")
                srv = redact_label(seg[1] if len(seg) >= 2 and seg[1] else "unknown") or "unknown"
                mcp_chars[srv] += tlen
                mcp_n[srv] += 1
            else:
                builtin_chars += tlen
                builtin_n += 1
        if builtin_chars:
            parts.append({"label": "built-in tools", "chars": builtin_chars, "group": "builtin"})
        for srv, ch in sorted(mcp_chars.items(), key=lambda kv: -kv[1]):
            parts.append({"label": redact_label(f"mcp:{srv}"), "chars": ch, "group": "mcp", "server": srv})
    for f in instructions_files:
        if not isinstance(f, dict):
            continue
        ch = len(str(f.get("content") or ""))
        if ch:
            ftype = redact_label(str(f.get("type") or "instructions")) or "instructions"
            bname = redact_label(os.path.basename(str(f.get("path") or "")) or ftype) or ftype
            parts.append({"label": f"{ftype} ({bname})", "chars": ch, "group": "instructions", "ftype": ftype, "bname": bname})
    if skill_chars:
        parts.append({"label": "skill listing", "chars": skill_chars, "group": "skills"})
    for srv, ch in sorted(mcp_instr.items(), key=lambda kv: -kv[1]):
        if ch:
            rsrv = redact_label(srv) or "unknown"
            parts.append({"label": redact_label(f"mcp instructions:{rsrv}"), "chars": ch, "group": "mcp_instr", "server": rsrv})
    if first_prompt_chars:
        parts.append({"label": "first prompt", "chars": first_prompt_chars, "group": "prompt"})
    return {"parts": parts, "deferred_tools": deferred_count}


def parse_claude_file(path: Path) -> dict:
    fpath = str(path)
    is_sub_file = path.parent.name == "subagents"
    if is_sub_file:
        # <project>/<sessionId>/subagents/<agent>.jsonl
        default_sid = path.parent.parent.name or path.stem
    else:
        default_sid = path.stem

    bad_lines = 0
    project = ""
    session_id = default_sid
    first_prompt = ""
    first_prompt_chars = 0

    api_reqs: dict[str, tuple[float | None, str | None]] = {}
    shapes: dict[str, dict] = {}
    first_shape_hash: str | None = None
    tool_uses: dict[str, tuple[str, str]] = {}
    cost_state: dict | None = None

    # Startup composition collectors (only before first main call)
    saw_first_main_call = False
    startup_instructions: list[dict] = []
    startup_skill_chars = 0
    startup_mcp_instr: dict[str, int] = defaultdict(int)
    startup_deferred_count = 0

    # Per-chain state
    chain_msg_order: dict[str, list[str]] = defaultdict(list)
    chain_msgs: dict[tuple[str, str], dict] = {}
    chain_pending_adds: dict[str, list[tuple[str, str, str, int]]] = defaultdict(list)
    chain_adds_by_msg: dict[tuple[str, str], list[tuple[str, str, str, int]]] = defaultdict(list)
    chain_pending_comp: dict[str, list[tuple[int, str]]] = defaultdict(list)
    chain_comp_by_msg: dict[tuple[str, str], list[tuple[int, str]]] = defaultdict(list)
    chain_is_sub: dict[str, int] = {}

    def _chain_of(rec: dict) -> tuple[str, int]:
        side = bool(rec.get("isSidechain")) or is_sub_file
        if side:
            aid = rec.get("agentId") or (path.stem if is_sub_file else "sidechain")
            ch = f"{fpath}::sub::{aid}"
            chain_is_sub[ch] = 1
            return ch, 1
        ch = f"{fpath}::main"
        chain_is_sub[ch] = 0
        return ch, 0

    with open(path, "rb") as fh:
        for raw_line in fh:
            stripped = raw_line.lstrip()
            if not stripped:
                continue
            # Fast byte-prefix skip for api-request-blob (never json.loads blobs!)
            if stripped.startswith(b'{"type":"api-request-blob"') or stripped.startswith(b'{"type": "api-request-blob"'):
                continue
            try:
                rec = json.loads(stripped.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                bad_lines += 1
                continue
            if not isinstance(rec, dict):
                continue
            if (b"\\ud" in stripped or b"\\uD" in stripped) and _has_surrogate(rec):
                bad_lines += 1
                continue

            rtype = rec.get("type")
            # Privacy: skip session-owner, session_context, credential_org completely
            if rtype in ("session-owner", "session_context", "credential_org"):
                continue

            if not project and rec.get("cwd"):
                project = str(rec["cwd"])
            if not is_sub_file and rec.get("sessionId") and session_id == default_sid:
                session_id = str(rec["sessionId"])

            if rtype == "api-request":
                rid = rec.get("id")
                if rid:
                    sh = rec.get("shapeHash")
                    api_reqs[str(rid)] = (parse_iso(rec.get("timestamp")), str(sh) if sh else None)
                    if sh and first_shape_hash is None:
                        first_shape_hash = str(sh)
                continue

            if rtype == "api-request-shape":
                sh = rec.get("shapeHash") or rec.get("hash")
                shape_obj = rec.get("shape")
                if not isinstance(shape_obj, dict) or (
                    shape_obj.get("tools") is not None and not isinstance(shape_obj.get("tools"), list)
                ):
                    bad_lines += 1
                    continue
                if sh:
                    shapes[str(sh)] = shape_obj
                    if first_shape_hash is None:
                        first_shape_hash = str(sh)
                continue

            if rtype == "cost-state":
                mu = rec.get("modelUsage")
                if mu is not None and not isinstance(mu, dict):
                    bad_lines += 1
                    continue
                cost_state = {
                    "totalCostUSD": rec.get("totalCostUSD"),
                    "modelUsage": mu or {},
                }
                continue

            if rtype == "system" and rec.get("subtype") == "compact_boundary":
                ch, _ = _chain_of(rec)
                meta = rec.get("compactMetadata")
                if meta is not None and not isinstance(meta, dict):
                    bad_lines += 1
                    continue
                meta = meta or {}
                pre_tok = _parse_tok(meta.get("preTokens"))
                if pre_tok is None:
                    bad_lines += 1
                    continue
                chain_pending_comp[ch].append((pre_tok, redact_label(str(meta.get("trigger") or "compact"))))
                continue

            if rtype == "attachment":
                ch, is_sub = _chain_of(rec)
                att = rec.get("attachment")
                if att is not None and not isinstance(att, dict):
                    bad_lines += 1
                    continue
                att = att or {}
                atype = str(att.get("type") or "attachment")
                if not saw_first_main_call and not is_sub:
                    if atype == "instructions" and isinstance(att.get("files"), list):
                        startup_instructions.extend(att["files"])
                    elif atype == "skill_listing":
                        startup_skill_chars += len(str(att.get("content") or ""))
                    elif atype == "mcp_instructions_delta":
                        names = att.get("addedNames")
                        blocks = att.get("addedBlocks")
                        if isinstance(names, list) and isinstance(blocks, list):
                            for nm, blk in zip(names, blocks):
                                startup_mcp_instr[str(nm)] += len(str(blk or ""))
                    elif atype in ("deferred_tools_delta", "deferred_tools_record"):
                        dl = att.get("addedNames") or att.get("entries")
                        if isinstance(dl, list):
                            startup_deferred_count += len(dl)
                rchars = content_chars(rec.get("rendered"))
                if rchars > 0:
                    chain_pending_adds[ch].append(("attachment", atype, redact_label(f"attachment:{atype}"), rchars))
                continue

            if rtype == "user":
                ch, is_sub = _chain_of(rec)
                msg = rec.get("message")
                if msg is not None and not isinstance(msg, dict):
                    bad_lines += 1
                    continue
                msg = msg or {}
                content = msg.get("content")
                if isinstance(content, str):
                    if content:
                        if not first_prompt and not is_sub and not rec.get("isCompactSummary"):
                            first_prompt = redact_label(content)[:120]
                            first_prompt_chars = len(content)
                        chain_pending_adds[ch].append(("prompt", "prompt", "user prompt", len(content)))
                elif isinstance(content, list):
                    prompt_chars = 0
                    prompt_text_sample = ""
                    for b in content:
                        if not isinstance(b, dict):
                            continue
                        bt = b.get("type")
                        if bt == "tool_result":
                            tid = str(b.get("tool_use_id") or "")
                            tname, tlbl = tool_uses.get(tid, ("tool", "tool"))
                            # Strictly from block['content'], never toolUseResult
                            c_len = content_chars(b.get("content"))
                            if c_len > 0:
                                chain_pending_adds[ch].append(("tool_result", tname, tlbl, c_len))
                        elif bt == "text":
                            txt = str(b.get("text") or "")
                            if txt:
                                prompt_chars += len(txt)
                                if not prompt_text_sample:
                                    prompt_text_sample = txt
                    if prompt_chars > 0:
                        if not first_prompt and not is_sub and not rec.get("isCompactSummary"):
                            first_prompt = redact_label(prompt_text_sample)[:120]
                            first_prompt_chars = prompt_chars
                        chain_pending_adds[ch].append(("prompt", "prompt", "user prompt", prompt_chars))
                continue

            if rtype == "assistant":
                msg = rec.get("message")
                if msg is not None and not isinstance(msg, dict):
                    bad_lines += 1
                    continue
                if not isinstance(msg, dict):
                    continue
                # Collect tool_use ids for matching later tool_results
                content = msg.get("content")
                if isinstance(content, list):
                    for b in content:
                        if isinstance(b, dict) and b.get("type") == "tool_use":
                            tid = str(b.get("id") or "")
                            tname = redact_tool_name(str(b.get("name") or "tool"))
                            if tid:
                                tool_uses[tid] = (tname, tool_label(tname, b.get("input")))

                model = str(msg.get("model") or "")
                mid = msg.get("id")
                if not mid or model == "<synthetic>":
                    continue
                mid = str(mid)
                ch, is_sub = _chain_of(rec)
                if not is_sub:
                    saw_first_main_call = True
                ts = parse_iso(rec.get("timestamp"))
                usage = msg.get("usage")
                if usage is not None and not isinstance(usage, dict):
                    bad_lines += 1
                    continue
                req_ref = rec.get("requestRef")
                pcr = rec.get("promptCacheRequested")

                key = (ch, mid)
                if key not in chain_msgs:
                    chain_msg_order[ch].append(mid)
                    chain_msgs[key] = {
                        "mid": mid,
                        "chain": ch,
                        "is_sub": is_sub,
                        "first_ts": ts,
                        "last_ts": ts,
                        "model": model,
                        "usage": usage if isinstance(usage, dict) else {},
                        "req_ref": str(req_ref) if req_ref else None,
                        "pcr": str(pcr) if pcr else None,
                        "cwd": str(rec.get("cwd") or ""),
                    }
                    if chain_pending_adds[ch]:
                        chain_adds_by_msg[key].extend(chain_pending_adds[ch])
                        chain_pending_adds[ch] = []
                    if chain_pending_comp[ch]:
                        chain_comp_by_msg[key].extend(chain_pending_comp[ch])
                        chain_pending_comp[ch] = []
                else:
                    entry = chain_msgs[key]
                    if ts is not None:
                        if entry["first_ts"] is None:
                            entry["first_ts"] = ts
                        entry["last_ts"] = ts
                    if isinstance(usage, dict) and usage:
                        entry["usage"] = usage
                    if model:
                        entry["model"] = model
                    if req_ref:
                        entry["req_ref"] = str(req_ref)
                    if pcr:
                        entry["pcr"] = str(pcr)
                    if rec.get("cwd") and not entry["cwd"]:
                        entry["cwd"] = str(rec["cwd"])

    # Expand deduplicated messages into iteration call rows
    calls_out: list[dict] = []
    adds_out: list[tuple[str, int, str, str, str, int]] = []
    comps_out: list[tuple[str, int, int, str]] = []

    for ch, mids in chain_msg_order.items():
        seq = 0
        prev_ts: float | None = None
        carry_comp: list[tuple[int, str]] = []
        carry_adds: list[tuple[str, str, str, int]] = []
        for mid in mids:
            carry_comp.extend(chain_comp_by_msg.get((ch, mid), []))
            carry_adds.extend(chain_adds_by_msg.get((ch, mid), []))
            entry = chain_msgs[(ch, mid)]
            usage = entry["usage"] or {}
            pcr = entry["pcr"]
            req_ts, shape_hash = api_reqs.get(entry["req_ref"] or "", (None, None))
            t_req = req_ts if req_ts is not None else entry["first_ts"]
            t_end = entry["last_ts"] if entry["last_ts"] is not None else t_req
            ts_inferred = 0
            if t_req is None:
                t_req = prev_ts
                t_end = prev_ts
                ts_inferred = 1
            else:
                prev_ts = t_end if t_end is not None else t_req

            fast = 1 if usage.get("speed") == "fast" else 0
            top_od = usage.get("output_tokens_details")
            if top_od is not None and not isinstance(top_od, dict):
                bad_lines += 1
                continue
            top_think = _parse_tok((top_od or {}).get("thinking_tokens"))
            if top_think is None:
                bad_lines += 1
                continue
            iters = usage.get("iterations")
            if iters is not None:
                if not isinstance(iters, list) or any(not isinstance(it, dict) for it in iters):
                    bad_lines += 1
                    continue
                iter_list = iters
            else:
                iter_list = []

            msg_calls: list[dict] = []
            if iter_list:
                msg_iter_count = sum(1 for it in iter_list if it.get("type") != "advisor_message")
                for idx_i, it in enumerate(iter_list):
                    itype = it.get("type") or "message"
                    kind = "advisor" if itype == "advisor_message" else "message"
                    imodel = str(it.get("model") or entry["model"])
                    inp = _parse_tok(it.get("input_tokens"))
                    cr = _parse_tok(it.get("cache_read_input_tokens"))
                    cc_tot = _parse_tok(it.get("cache_creation_input_tokens"))
                    cc_obj = it.get("cache_creation")
                    od_obj = it.get("output_tokens_details")
                    if (cc_obj is not None and not isinstance(cc_obj, dict)) or (od_obj is not None and not isinstance(od_obj, dict)):
                        bad_lines += 1
                        continue
                    cc_obj = cc_obj or {}
                    cw1 = _parse_tok(cc_obj.get("ephemeral_1h_input_tokens"))
                    cw5 = _parse_tok(cc_obj.get("ephemeral_5m_input_tokens"))
                    out_t = _parse_tok(it.get("output_tokens"))
                    it_think = _parse_tok((od_obj or {}).get("thinking_tokens"))
                    if None in (inp, cr, cc_tot, cw1, cw5, out_t, it_think):
                        bad_lines += 1
                        continue
                    cw1, cw5 = _reconcile_cache_write(cw1, cw5, cc_tot, pcr)
                    if inp + cw1 + cw5 + cr > MAX_TOK:
                        bad_lines += 1
                        continue
                    if it_think == 0 and kind == "message" and msg_iter_count == 1:
                        it_think = top_think
                    ttl = 3600 if (cw1 > 0 or pcr == "1h") else 300
                    msg_calls.append({
                        "file_path": fpath,
                        "source": "claude",
                        "call_key": f"claude:{mid}:{idx_i}",
                        "msg_id": mid,
                        "iter_idx": idx_i,
                        "chain": ch,
                        "is_subagent": entry["is_sub"],
                        "session_id": session_id,
                        "project": entry["cwd"] or project,
                        "seq": seq,
                        "t_req": t_req,
                        "t_end": t_end,
                        "ts_inferred": ts_inferred,
                        "model": imodel,
                        "kind": kind,
                        "inp": inp,
                        "cw1": cw1,
                        "cw5": cw5,
                        "cr": cr,
                        "out_tok": out_t,
                        "think_tok": it_think,
                        "ttl": ttl,
                        "shape": shape_hash,
                        "fast": fast,
                    })
                    seq += 1
            else:
                inp = _parse_tok(usage.get("input_tokens"))
                cr = _parse_tok(usage.get("cache_read_input_tokens"))
                cc_tot = _parse_tok(usage.get("cache_creation_input_tokens"))
                cc_obj = usage.get("cache_creation")
                if cc_obj is not None and not isinstance(cc_obj, dict):
                    bad_lines += 1
                    continue
                cc_obj = cc_obj or {}
                cw1 = _parse_tok(cc_obj.get("ephemeral_1h_input_tokens"))
                cw5 = _parse_tok(cc_obj.get("ephemeral_5m_input_tokens"))
                out_t = _parse_tok(usage.get("output_tokens"))
                if None in (inp, cr, cc_tot, cw1, cw5, out_t):
                    bad_lines += 1
                    continue
                cw1, cw5 = _reconcile_cache_write(cw1, cw5, cc_tot, pcr)
                if inp + cw1 + cw5 + cr > MAX_TOK:
                    bad_lines += 1
                    continue
                ttl = 3600 if (cw1 > 0 or pcr == "1h") else 300
                msg_calls.append({
                    "file_path": fpath,
                    "source": "claude",
                    "call_key": f"claude:{mid}:0",
                    "msg_id": mid,
                    "iter_idx": 0,
                    "chain": ch,
                    "is_subagent": entry["is_sub"],
                    "session_id": session_id,
                    "project": entry["cwd"] or project,
                    "seq": seq,
                    "t_req": t_req,
                    "t_end": t_end,
                    "ts_inferred": ts_inferred,
                    "model": entry["model"],
                    "kind": "message",
                    "inp": inp,
                    "cw1": cw1,
                    "cw5": cw5,
                    "cr": cr,
                    "out_tok": out_t,
                    "think_tok": top_think,
                    "ttl": ttl,
                    "shape": shape_hash,
                    "fast": fast,
                })
                seq += 1

            if msg_calls:
                calls_out.extend(msg_calls)
                # Attach carried compactions and adds to the first kind=="message" iteration (never a leading advisor_message)
                target_seq = next((mc["seq"] for mc in msg_calls if mc["kind"] == "message"), None)
                if target_seq is not None:
                    for pre_tok, trig in carry_comp:
                        comps_out.append((ch, target_seq, pre_tok, trig))
                    _compress_and_append_adds(adds_out, ch, target_seq, carry_adds)
                    carry_comp = []
                    carry_adds = []
        # Emit any trailing compaction boundary recorded after the final assistant call
        carry_comp.extend(chain_pending_comp.get(ch, []))
        for pre_tok, trig in carry_comp:
            comps_out.append((ch, seq, pre_tok, trig))

    startup_obj = None
    if not is_sub_file:
        first_shape = shapes.get(first_shape_hash) if first_shape_hash else (next(iter(shapes.values())) if shapes else None)
        startup_obj = _extract_claude_startup(
            first_shape, startup_instructions, startup_skill_chars,
            startup_mcp_instr, startup_deferred_count, first_prompt_chars,
        )

    return {
        "source": "claude",
        "skipped": 0,
        "bad_lines": bad_lines,
        "session_id": session_id,
        "project": project,
        "first_prompt": first_prompt,
        "startup": startup_obj,
        "cost_state": cost_state,
        "calls": calls_out,
        "adds": adds_out,
        "compactions": comps_out,
        "quota_samples": [],
    }


def _reconcile_cache_write(cw1: int, cw5: int, cc_tot: int, pcr: str | None) -> tuple[int, int]:
    rem = cc_tot - (cw1 + cw5)
    if rem == 0:
        return cw1, cw5
    if pcr == "1h":
        c1 = max(0, min(cc_tot, cw1 + rem))
        return c1, cc_tot - c1
    c5 = max(0, min(cc_tot, cw5 + rem))
    return cc_tot - c5, c5


def _compress_and_append_adds(
    adds_out: list[tuple[str, int, str, str, str, int]],
    chain: str,
    before_seq: int,
    raw_adds: list[tuple[str, str, str, int]],
) -> None:
    if not raw_adds:
        return
    small_sums: dict[tuple[str, str], int] = defaultdict(int)
    for kind, name, label, ch in raw_adds:
        if ch >= 4000:
            adds_out.append((chain, before_seq, kind, name, label, ch))
        else:
            small_sums[(kind, name)] += ch
    for (kind, name), ch in small_sums.items():
        if ch > 0:
            lbl = name if kind != "tool_result" else f"{name} (small results)"
            adds_out.append((chain, before_seq, kind, name, lbl, ch))


def _validate_codex_usage(u) -> tuple[int, int, int, int, int] | None:
    if not isinstance(u, dict):
        return None
    raw_inp = _parse_tok(u.get("input_tokens"))
    cr = _parse_tok(u.get("cached_input_tokens"))
    cw5 = _parse_tok(u.get("cache_write_input_tokens"))
    out_t = _parse_tok(u.get("output_tokens"))
    think = _parse_tok(u.get("reasoning_output_tokens"))
    if None in (raw_inp, cr, cw5, out_t, think):
        return None
    inp = max(0, raw_inp - cr - cw5)
    if inp + cw5 + cr > MAX_TOK:
        return None
    return inp, cr, cw5, out_t, think


def parse_codex_file(path: Path) -> dict:
    fpath = str(path)
    chain = f"{fpath}::main"
    bad_lines = 0
    session_id = path.stem
    project = ""
    first_prompt = ""
    current_model = ""
    imported = False

    tool_calls: dict[str, tuple[str, str]] = {}
    tur_pending_adds: list[tuple[str, str, str, int]] = []
    tur_pending_comp: list[tuple[int, str]] = []
    tc_pending_adds: list[tuple[str, str, str, int]] = []
    tc_pending_comp: list[tuple[int, str]] = []

    tur_records: list[tuple[dict, list, list]] = []
    tc_records: list[tuple[dict, list, list]] = []
    last_tc_total: int | None = None
    quota_samples: list[tuple[str, float, str, float, int, float | None]] = []

    # Codex startup composition
    startup_parts: list[dict] = []
    saw_base_instr = False
    saw_add_tools = False
    saw_world_state = False

    with open(path, "rb") as fh:
        for raw_line in fh:
            stripped = raw_line.lstrip()
            if not stripped:
                continue
            try:
                rec = json.loads(stripped.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                bad_lines += 1
                continue
            if not isinstance(rec, dict):
                continue
            if (b"\\ud" in stripped or b"\\uD" in stripped) and _has_surrogate(rec):
                bad_lines += 1
                continue

            rtype = rec.get("type")
            pl = rec.get("payload") if isinstance(rec.get("payload"), dict) else {}
            pt = pl.get("type")
            ts = parse_iso(rec.get("timestamp"))

            if rtype == "session_meta":
                if pl.get("id"):
                    session_id = str(pl["id"])
                if pl.get("cwd"):
                    project = str(pl["cwd"])
                bi = (pl.get("base_instructions") or {}).get("text") if isinstance(pl.get("base_instructions"), dict) else None
                if bi and not saw_base_instr:
                    saw_base_instr = True
                    startup_parts.append({"label": "base instructions", "chars": len(str(bi)), "group": "system"})
                continue

            if rtype == "turn_context":
                if pl.get("model"):
                    current_model = str(pl["model"])
                if not project and pl.get("cwd"):
                    project = str(pl["cwd"])
                continue

            if rtype == "world_state" and not saw_world_state:
                saw_world_state = True
                st = pl.get("state") or {}
                if isinstance(st, dict):
                    am = (st.get("agents_md") or {}).get("text") if isinstance(st.get("agents_md"), dict) else None
                    if am:
                        startup_parts.append({"label": "AGENTS.md", "chars": len(str(am)), "group": "instructions"})
                    hs = st.get("host_skills")
                    if hs:
                        startup_parts.append({"label": "host skills", "chars": len(json.dumps(hs, ensure_ascii=False)), "group": "skills"})
                continue

            if rtype == "compacted" or (rtype == "event_msg" and pt == "compacted"):
                tur_pending_comp.append((0, "compacted"))
                tc_pending_comp.append((0, "compacted"))
                continue

            if rtype == "event_msg":
                if pt == "thread_settings_applied":
                    m = (pl.get("thread_settings") or {}).get("model") if isinstance(pl.get("thread_settings"), dict) else None
                    if m:
                        current_model = str(m)
                elif pt == "task_started":
                    ta = pl.get("turn_attribution") if isinstance(pl.get("turn_attribution"), dict) else {}
                    tid = str(pl.get("turn_id") or ta.get("turn_id") or "")
                    if tid.startswith("external-import"):
                        imported = True
                        break
                elif pt == "token_count":
                    info = pl.get("info") if isinstance(pl.get("info"), dict) else {}
                    rl = pl.get("rate_limits") if isinstance(pl.get("rate_limits"), dict) else {}
                    prim = rl.get("primary") if isinstance(rl.get("primary"), dict) else None
                    if prim is not None and prim.get("used_percent") is not None and ts is not None:
                        try:
                            raw_pct = prim["used_percent"]
                            if isinstance(raw_pct, bool):
                                raise ValueError("bool used_percent")
                            upct = float(raw_pct)
                            if not math.isfinite(upct) or upct < 0.0:
                                raise ValueError("non-finite used_percent")
                            wm = _parse_tok(prim.get("window_minutes"))
                            if wm is None:
                                raise ValueError("invalid window_minutes")
                            raw_ra = prim.get("resets_at")
                            if raw_ra is not None:
                                if isinstance(raw_ra, bool):
                                    raise ValueError("bool resets_at")
                                ra = float(raw_ra)
                                if not math.isfinite(ra) or abs(ra) > 1e15:
                                    raise ValueError("non-finite resets_at")
                            else:
                                ra = None
                            lid = redact_label(str(rl.get("limit_id") or "codex")) or "codex"
                            quota_samples.append((session_id, ts, lid, upct, wm, ra))
                        except (TypeError, ValueError, OverflowError):
                            bad_lines += 1
                    tot = info.get("total_token_usage") if isinstance(info.get("total_token_usage"), dict) else {}
                    last_u = info.get("last_token_usage") if isinstance(info.get("last_token_usage"), dict) else {}
                    tot_tok = tot.get("total_tokens")
                    tot_parsed = _parse_tok(tot_tok) if tot_tok is not None else None
                    if last_u and tot_tok is not None:
                        if tot_parsed is None:
                            bad_lines += 1
                        elif tot_parsed != last_tc_total:
                            if _validate_codex_usage(last_u) is None:
                                bad_lines += 1
                            else:
                                last_tc_total = tot_parsed
                                tc_records.append((
                                    {"ts": ts, "model": current_model, "usage": last_u, "rid": f"tc:{fpath}:{len(tc_records)}"},
                                    tc_pending_adds,
                                    tc_pending_comp,
                                ))
                                tc_pending_adds = []
                                tc_pending_comp = []
                continue

            if rtype == "response_item":
                if pt == "additional_tools" and not saw_add_tools:
                    saw_add_tools = True
                    tools = pl.get("tools") or []
                    if tools:
                        startup_parts.append({"label": "additional tools", "chars": len(json.dumps(tools, ensure_ascii=False)), "group": "builtin"})
                elif pt in ("custom_tool_call", "function_call"):
                    cid = str(pl.get("call_id") or "")
                    tname = redact_tool_name(str(pl.get("name") or "tool"))
                    raw_inp = pl.get("input") if pt == "custom_tool_call" else pl.get("arguments")
                    parsed_inp = raw_inp
                    if isinstance(raw_inp, str):
                        try:
                            parsed_inp = json.loads(raw_inp)
                        except ValueError:
                            parsed_inp = raw_inp
                        else:
                            if _has_surrogate(parsed_inp):
                                bad_lines += 1
                                continue
                    if cid:
                        tool_calls[cid] = (tname, tool_label(tname, parsed_inp))
                elif pt in ("custom_tool_call_output", "function_call_output"):
                    cid = str(pl.get("call_id") or "")
                    tname, tlbl = tool_calls.get(cid, ("tool", "tool"))
                    ch_len = content_chars(pl.get("output"))
                    if ch_len > 0:
                        item = ("tool_result", tname, tlbl, ch_len)
                        tur_pending_adds.append(item)
                        tc_pending_adds.append(item)
                elif pt == "message" and pl.get("role") == "user":
                    ch_len = content_chars(pl.get("content"))
                    if ch_len > 0:
                        if not first_prompt:
                            # Grab a short redacted preview
                            c = pl.get("content")
                            if isinstance(c, list) and c and isinstance(c[0], dict):
                                first_prompt = redact_label(str(c[0].get("text") or ""))[:120]
                            elif isinstance(c, str):
                                first_prompt = redact_label(c)[:120]
                        item = ("prompt", "prompt", "user prompt", ch_len)
                        tur_pending_adds.append(item)
                        tc_pending_adds.append(item)
                continue

            if rtype == "token_usage_record":
                u = pl.get("usage")
                if not isinstance(u, dict):
                    bad_lines += 1
                    continue
                rid = str(pl.get("response_id") or f"tur:{fpath}:{len(tur_records)}")
                tur_records.append((
                    {"ts": ts, "model": current_model, "usage": u, "rid": rid},
                    tur_pending_adds,
                    tur_pending_comp,
                ))
                tur_pending_adds = []
                tur_pending_comp = []
                continue

    if imported:
        return {
            "source": "codex",
            "skipped": 1,
            "bad_lines": bad_lines,
            "session_id": session_id,
            "project": project,
            "first_prompt": "",
            "startup": None,
            "cost_state": None,
            "calls": [],
            "adds": [],
            "compactions": [],
            "quota_samples": [],
        }

    chosen = tur_records if tur_records else tc_records
    calls_out: list[dict] = []
    adds_out: list[tuple[str, int, str, str, str, int]] = []
    comps_out: list[tuple[str, int, int, str]] = []
    prev_ts: float | None = None
    seen_rids: set[str] = set()

    seq = 0
    carry_adds: list[tuple[str, str, str, int]] = []
    carry_comp: list[tuple[int, str]] = []
    for rec_info, r_adds, r_comps in chosen:
        carry_adds.extend(r_adds)
        carry_comp.extend(r_comps)
        rid = rec_info["rid"]
        if rid in seen_rids:
            continue
        parsed_u = _validate_codex_usage(rec_info["usage"])
        if parsed_u is None:
            bad_lines += 1
            continue
        inp, cr, cw5, out_t, think = parsed_u
        seen_rids.add(rid)
        ts = rec_info["ts"]
        ts_inf = 0
        if ts is None:
            ts = prev_ts
            ts_inf = 1
        else:
            prev_ts = ts

        for pre_tok, trig in carry_comp:
            comps_out.append((chain, seq, pre_tok, trig))
        _compress_and_append_adds(adds_out, chain, seq, carry_adds)
        carry_comp = []
        carry_adds = []

        calls_out.append({
            "file_path": fpath,
            "source": "codex",
            "call_key": f"codex:{rid}",
            "msg_id": rid,
            "iter_idx": 0,
            "chain": chain,
            "is_subagent": 0,
            "session_id": session_id,
            "project": project,
            "seq": seq,
            "t_req": ts,
            "t_end": ts,
            "ts_inferred": ts_inf,
            "model": rec_info["model"] or "codex-unknown",
            "kind": "message",
            "inp": inp,
            "cw1": 0,
            "cw5": cw5,
            "cr": cr,
            "out_tok": out_t,
            "think_tok": think,
            "ttl": 300,
            "shape": None,
            "fast": 0,
        })
        seq += 1

    # Emit any trailing compaction recorded after the final Codex call
    carry_comp.extend(tur_pending_comp if tur_records else tc_pending_comp)
    for pre_tok, trig in carry_comp:
        comps_out.append((chain, seq, pre_tok, trig))

    startup_obj = {"parts": startup_parts, "deferred_tools": 0} if startup_parts else None
    return {
        "source": "codex",
        "skipped": 0,
        "bad_lines": bad_lines,
        "session_id": session_id,
        "project": project,
        "first_prompt": first_prompt,
        "startup": startup_obj,
        "cost_state": None,
        "calls": calls_out,
        "adds": adds_out,
        "compactions": comps_out,
        "quota_samples": quota_samples,
    }


def sync_cache(conn: sqlite3.Connection, source: str = "all") -> dict:
    roots: list[tuple[str, Path]] = []
    if source in ("all", "claude"):
        roots.append(("claude", claude_root()))
    if source in ("all", "codex"):
        roots.append(("codex", codex_root()))

    discovered: dict[str, tuple[str, Path, int, int]] = {}
    for src, root in roots:
        if not root.exists():
            continue
        for p in root.rglob("*.jsonl"):
            try:
                st = p.stat()
            except OSError:
                continue
            discovered[str(p)] = (src, p, st.st_size, st.st_mtime_ns)

    existing = {
        row[0]: (row[1], row[2], row[3])
        for row in conn.execute("SELECT path, source, size, mtime_ns FROM files")
    }

    # Remove vanished files (only for sources we scanned)
    scanned_sources = {s for s, _ in roots}
    removed = 0
    for fpath, (fsrc, _, _) in existing.items():
        if fsrc in scanned_sources and fpath not in discovered:
            _delete_file_rows(conn, fpath)
            removed += 1

    parsed_count = 0
    for fpath, (src, p, sz, mtime) in sorted(discovered.items()):
        prev = existing.get(fpath)
        if prev and prev[1] == sz and prev[2] == mtime:
            continue
        _delete_file_rows(conn, fpath)
        res = parse_claude_file(p) if src == "claude" else parse_codex_file(p)
        conn.execute(
            "INSERT INTO files(path, source, size, mtime_ns, skipped, bad_lines, session_id, project, first_prompt, startup_json, cost_state_json) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                fpath,
                res["source"],
                sz,
                mtime,
                res["skipped"],
                res["bad_lines"],
                res["session_id"],
                res["project"],
                res["first_prompt"],
                json.dumps(res["startup"], ensure_ascii=False) if res["startup"] else None,
                json.dumps(res["cost_state"], ensure_ascii=False) if res["cost_state"] else None,
            ),
        )
        if res["calls"]:
            conn.executemany(
                "INSERT INTO calls(file_path, source, call_key, msg_id, iter_idx, chain, is_subagent, session_id, project, seq, "
                "t_req, t_end, ts_inferred, model, kind, inp, cw1, cw5, cr, out_tok, think_tok, ttl, shape, fast) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [
                    (
                        c["file_path"], c["source"], c["call_key"], c["msg_id"], c["iter_idx"], c["chain"],
                        c["is_subagent"], c["session_id"], c["project"], c["seq"], c["t_req"], c["t_end"],
                        c["ts_inferred"], c["model"], c["kind"], c["inp"], c["cw1"], c["cw5"], c["cr"],
                        c["out_tok"], c["think_tok"], c["ttl"], c["shape"], c["fast"],
                    )
                    for c in res["calls"]
                ],
            )
        if res["adds"]:
            conn.executemany(
                "INSERT INTO adds(file_path, chain, before_seq, kind, name, label, chars) VALUES (?,?,?,?,?,?,?)",
                [(fpath, ch, bseq, k, nm, lbl, chs) for (ch, bseq, k, nm, lbl, chs) in res["adds"]],
            )
        if res["compactions"]:
            conn.executemany(
                "INSERT INTO compactions(file_path, chain, before_seq, pre_tokens, trigger) VALUES (?,?,?,?,?)",
                [(fpath, ch, bseq, pt, trig) for (ch, bseq, pt, trig) in res["compactions"]],
            )
        if res["quota_samples"]:
            conn.executemany(
                "INSERT INTO quota_samples(file_path, session_id, ts, limit_id, used_percent, window_minutes, resets_at) VALUES (?,?,?,?,?,?,?)",
                [(fpath, sid, ts, lid, pct, wm, ra) for (sid, ts, lid, pct, wm, ra) in res["quota_samples"]],
            )
        parsed_count += 1

    conn.commit()
    return {"parsed": parsed_count, "removed": removed, "total_files": len(discovered)}


def _delete_file_rows(conn: sqlite3.Connection, fpath: str) -> None:
    conn.execute("DELETE FROM files WHERE path = ?", (fpath,))
    conn.execute("DELETE FROM calls WHERE file_path = ?", (fpath,))
    conn.execute("DELETE FROM adds WHERE file_path = ?", (fpath,))
    conn.execute("DELETE FROM compactions WHERE file_path = ?", (fpath,))
    conn.execute("DELETE FROM quota_samples WHERE file_path = ?", (fpath,))


# ---------- Exact Span & Cost Engine ----------

def _clamp(v: int, lo: int, hi: int) -> int:
    return lo if v < lo else (hi if v > hi else v)


def _span_cost(a: int, b: int, cr: int, cw1: int, cw5: int, rates: tuple[int, int, int, int, int]) -> int:
    r_in, r_w5, r_w1, r_read, _ = rates
    length = b - a
    if length <= 0:
        return 0
    read = _clamp(cr - a, 0, length)
    w1 = _clamp(cr + cw1 - a, 0, length) - read
    w5 = _clamp(cr + cw1 + cw5 - a, 0, length) - read - w1
    plain = length - read - w1 - w5
    return read * r_read + w1 * r_w1 + w5 * r_w5 + plain * r_in


def _apportion_grow(grow: int, adds: list[tuple[str, str, str, int]]) -> list[tuple[str, str, str, int, str]]:
    """Split grow tokens across adds (kind, name, label, chars).
    Returns list of (category, tool_name, label, tokens, basis) summing to exact grow.
    """
    if grow <= 0:
        return []
    if not adds:
        return [("unattributed", "", "unattributed", grow, "step_growth")]
    valid = [a for a in adds if a[3] > 0]
    if not valid:
        return [("unattributed", "", "unattributed", grow, "step_growth")]

    total_chars = sum(a[3] for a in valid)
    caps = [int(a[3] * 2 // 3) for a in valid]  # floor(chars / 1.5)
    # Iterative proportional fill respecting per-add caps
    alloc = [0] * len(valid)
    rem = grow
    active = list(range(len(valid)))
    while rem > 0 and active:
        act_chars = sum(valid[i][3] for i in active)
        if act_chars <= 0:
            break
        progressed = False
        capped_now = []
        raw_shares = []
        for i in active:
            exact = rem * valid[i][3] / act_chars
            want = int(exact)
            room = caps[i] - alloc[i]
            if want >= room:
                alloc[i] += room
                rem -= room
                capped_now.append(i)
                progressed = True
            else:
                raw_shares.append((exact - want, i, want))
        if capped_now:
            active = [i for i in active if i not in capped_now]
            continue
        # Nobody hit cap on floor -> apply floors then distribute remainder by largest fraction
        for _, i, want in raw_shares:
            alloc[i] += want
            rem -= want
            if want > 0:
                progressed = True
        raw_shares.sort(key=lambda x: (-x[0], x[1]))
        for _, i, _ in raw_shares:
            if rem <= 0:
                break
            if alloc[i] < caps[i]:
                alloc[i] += 1
                rem -= 1
                progressed = True
        if not progressed:
            break
        active = [i for i in active if alloc[i] < caps[i]]

    single_add = len(valid) == 1
    out: list[tuple[str, str, str, int, str]] = []
    for i, (kind, name, label, _) in enumerate(valid):
        tok = alloc[i]
        if tok <= 0:
            continue
        cat = "tool_results" if kind == "tool_result" else "prompts"
        basis = "step_growth" if (single_add and rem == 0) else "apportioned"
        out.append((cat, name if kind == "tool_result" else "", label, tok, basis))
    if rem > 0:
        out.append(("unattributed", "", "unattributed", rem, "apportioned"))
    return out


def _disk_startup_fallback(project_cwd: str | None) -> list[dict]:
    parts: list[dict] = []
    cfg_dir = Path(os.environ["CLAUDE_CONFIG_DIR"]) if os.environ.get("CLAUDE_CONFIG_DIR") else (Path.home() / ".claude")
    candidates = [
        ("User (CLAUDE.md)", cfg_dir / "CLAUDE.md"),
    ]
    if project_cwd:
        pc = Path(project_cwd)
        candidates.append(("Project (CLAUDE.md)", pc / "CLAUDE.md"))
        candidates.append(("Project (AGENTS.md)", pc / "AGENTS.md"))
    for lbl, p in candidates:
        try:
            if p.is_file():
                sz = p.stat().st_size
                if sz > 0:
                    parts.append({"label": lbl, "chars": sz, "est_tokens": None})
        except OSError:
            pass
    # Configured MCP server names (never read secret values)
    mcp_names: set[str] = set()
    for cfg in (Path.home() / ".claude.json", Path(project_cwd) / ".mcp.json" if project_cwd else None):
        if cfg and cfg.is_file():
            try:
                j = json.loads(cfg.read_text(encoding="utf-8", errors="replace"))
                srvs = j.get("mcpServers")
                if isinstance(srvs, dict):
                    mcp_names.update(str(k) for k in srvs.keys())
            except Exception:
                pass
    if mcp_names:
        parts.append({"label": f"configured MCPs: {', '.join(sorted(mcp_names))}", "chars": 0, "est_tokens": None})
    return parts


def build_report(
    days: int = 7,
    project: str | None = None,
    source: str = "all",
    session: str | None = None,
    share: bool = False,
    rebuild: bool = False,
    verify_mode: bool = False,
    db_file: Path | None = None,
    exact_session: bool = False,
    cur_segment_bombs_only: bool = False,
) -> dict:
    now = now_epoch()
    cutoff = (now - days * 86400) if days and days > 0 else 0.0
    prices = load_prices()

    conn = connect_db(db_file, rebuild=rebuild)
    try:
        sync_cache(conn, source=source)

        # Load file metadata
        file_meta = {}
        total_bad_lines = 0
        for row in conn.execute(
            "SELECT path, source, skipped, bad_lines, session_id, project, first_prompt, startup_json, cost_state_json FROM files"
        ):
            fp, fsrc, skipped, bl, fsid, fproj, fprompt, sj, csj = row
            if source != "all" and fsrc != source:
                continue
            total_bad_lines += bl
            if skipped:
                continue
            file_meta[fp] = {
                "source": fsrc,
                "session_id": fsid or "",
                "project": fproj or "",
                "first_prompt": fprompt or "",
                "startup": json.loads(sj) if sj else None,
                "cost_state": json.loads(csj) if csj else None,
            }

        # Load all calls ordered stably by file_path, chain, seq for global key dedup
        q = (
            "SELECT file_path, source, call_key, msg_id, iter_idx, chain, is_subagent, session_id, project, seq, "
            "t_req, t_end, ts_inferred, model, kind, inp, cw1, cw5, cr, out_tok, think_tok, ttl, shape, fast "
            "FROM calls"
        )
        params: list = []
        if source != "all":
            q += " WHERE source = ?"
            params.append(source)
        q += " ORDER BY file_path ASC, chain ASC, seq ASC"
        all_rows = conn.execute(q, params).fetchall()

        # Assign global dup flag cleanly in file_path order
        seen_keys: set[str] = set()
        chains: dict[str, list[dict]] = defaultdict(list)
        for row in all_rows:
            (fp, src, ckey, mid, iidx, ch, is_sub, sid, proj, seq,
             t_req, t_end, ts_inf, model, kind, inp, cw1, cw5, cr, out_t, think_t, ttl, shape, fast) = row
            is_dup = ckey in seen_keys
            if not is_dup:
                seen_keys.add(ckey)
            chains[ch].append({
                "file_path": fp, "source": src, "call_key": ckey, "msg_id": mid, "iter_idx": iidx,
                "chain": ch, "is_subagent": is_sub, "session_id": sid, "project": proj, "seq": seq,
                "t_req": t_req, "t_end": t_end, "ts_inferred": ts_inf, "model": model, "kind": kind,
                "inp": inp, "cw1": cw1, "cw5": cw5, "cr": cr, "out_tok": out_t, "think_tok": think_t,
                "ttl": ttl, "shape": shape, "fast": fast, "dup": is_dup,
            })

        def _matches_filter(c: dict) -> bool:
            if session:
                if exact_session:
                    if c["session_id"] != session:
                        return False
                elif not c["session_id"].lower().startswith(session.lower()):
                    return False
            if project and project.lower() not in (c["project"] or "").lower():
                return False
            if cutoff > 0 and not session:
                ts = c["t_req"] if c["t_req"] is not None else c["t_end"]
                if ts is None or ts < cutoff:
                    return False
            return True

        # Find chains with at least one call matching filters
        active_chains = [ch for ch, clist in chains.items() if any(_matches_filter(c) for c in clist)]

        # Load adds & compactions for active chains
        adds_by_chain: dict[str, dict[int, list[tuple[str, str, str, int]]]] = defaultdict(lambda: defaultdict(list))
        comps_by_chain: dict[str, dict[int, list[tuple[int, str]]]] = defaultdict(lambda: defaultdict(list))
        if active_chains:
            for row in conn.execute("SELECT chain, before_seq, kind, name, label, chars FROM adds"):
                ch, bseq, k, nm, lbl, chs = row
                if ch in chains:
                    adds_by_chain[ch][bseq].append((k, nm, lbl, chs))
            for row in conn.execute("SELECT chain, before_seq, pre_tokens, trigger FROM compactions"):
                ch, bseq, pt, trig = row
                if ch in chains:
                    comps_by_chain[ch][bseq].append((pt, trig))

        # Load Codex quota samples only when codex source is included
        if source in ("all", "codex"):
            quota_rows = conn.execute(
                "SELECT file_path, session_id, ts, limit_id, used_percent, window_minutes, resets_at FROM quota_samples ORDER BY ts ASC"
            ).fetchall()
        else:
            quota_rows = []
    finally:
        conn.close()

    # Run exact span & miss computation per active chain from call 0
    cat_pico: dict[str, int] = defaultdict(int)
    cat_tokens: dict[str, int] = defaultdict(int)
    tool_pico: dict[str, int] = defaultdict(int)
    tool_tokens: dict[str, int] = defaultdict(int)
    thinking_tokens_total = 0
    cache_pico: dict[str, int] = defaultdict(int)
    cache_tokens: dict[str, int] = defaultdict(int)

    unpriced_calls: dict[str, int] = Counter()
    unpriced_tokens: dict[str, int] = Counter()

    filtered_calls: list[dict] = []
    all_bombs: list[dict] = []
    all_misses: list[dict] = []
    miss_by_cause: dict[str, dict] = defaultdict(lambda: {"count": 0, "lost_tokens": 0, "excess_pico": 0})

    startup_main_tokens: list[int] = []
    startup_main_entries: list[tuple[str, int]] = []
    startup_sub_tokens: list[int] = []
    startup_main_pico = 0
    startup_sub_pico = 0
    startup_file_paths_in_filter: set[str] = set()

    high_ctx_excess_pico = 0  # sum(max(C_i - 150000, 0) * r_read)
    advisor_in_tokens: list[int] = []
    advisor_call_count = 0

    verify_rows = 0
    verify_exact = 0
    session_agg: dict[str, dict] = {}

    for ch in active_chains:
        clist = chains[ch]
        is_sub = clist[0]["is_subagent"]

        # Track segment state across message calls
        # Each span: [a, b, cat, tool_name, bomb_ref_or_None]
        spans: list[list] = []
        span_ends: list[int] = []
        # Prefix sums of tokens per category up to span index k (len = len(spans) + 1)
        pref_cats: dict[str, list[int]] = {k: [0] for k in ("startup", "carryover", "tool_results", "prompts", "own_output", "unattributed")}
        pref_tools: dict[str, list[int]] = defaultdict(lambda: [0])

        seg_idx = -1
        prev_msg: dict | None = None
        seg_bombs: list[dict] = []

        def _reset_segment(end_reason: str | None) -> None:
            nonlocal spans, span_ends, pref_cats, pref_tools, seg_bombs
            if seg_bombs and end_reason:
                for bm in seg_bombs:
                    bm["ended_by"] = end_reason
                all_bombs.extend(seg_bombs)
            spans = []
            span_ends = []
            pref_cats = {k: [0] for k in ("startup", "carryover", "tool_results", "prompts", "own_output", "unattributed")}
            pref_tools = defaultdict(lambda: [0])
            seg_bombs = []

        def _append_span(a: int, b: int, cat: str, tname: str, bomb_obj: dict | None) -> None:
            length = b - a
            if length <= 0:
                return
            spans.append([a, b, cat, tname, bomb_obj])
            span_ends.append(b)
            n = len(spans)
            for ck, arr in pref_cats.items():
                arr.append(arr[-1] + (length if ck == cat else 0))
            if tname and tname not in pref_tools:
                pref_tools[tname] = [0] * n
            for tk, arr in pref_tools.items():
                if len(arr) < n:
                    arr.extend([arr[-1]] * (n - len(arr)))
                arr.append(arr[-1] + (length if tk == tname else 0))

        def _truncate_spans_to(target_c: int) -> None:
            while spans and spans[-1][0] >= target_c:
                _, _, _, _, popped_bm = spans.pop()
                span_ends.pop()
                if popped_bm is not None:
                    popped_bm["ended_by"] = "shrink"
                    if popped_bm in seg_bombs:
                        seg_bombs.remove(popped_bm)
                    all_bombs.append(popped_bm)
                for arr in pref_cats.values():
                    arr.pop()
                for arr in pref_tools.values():
                    if len(arr) > len(spans) + 1:
                        arr.pop()
            if spans and spans[-1][1] > target_c:
                old_a, old_b, cat, tname, bm = spans[-1]
                diff = old_b - target_c
                spans[-1][1] = target_c
                span_ends[-1] = target_c
                pref_cats[cat][-1] -= diff
                if tname and tname in pref_tools:
                    pref_tools[tname][-1] -= diff

        for c in clist:
            in_flt = _matches_filter(c)
            rates = lookup_price(c["model"], c["fast"], prices)
            c_tot = c["inp"] + c["cw1"] + c["cw5"] + c["cr"]

            if c["kind"] == "advisor":
                if c["dup"]:
                    continue
                if in_flt:
                    advisor_call_count += 1
                    advisor_in_tokens.append(c_tot)
                    if rates is None:
                        unpriced_calls[c["model"]] += 1
                        unpriced_tokens[c["model"]] += c_tot + c["out_tok"]
                        _record_call_for_windows(filtered_calls, session_agg, c, 0, {}, 0, c_tot, False)
                    else:
                        r_in, r_w5, r_w1, r_read, r_out = rates
                        read_p = c["cr"] * r_read
                        write_p = c["cw1"] * r_w1 + c["cw5"] * r_w5
                        plain_p = c["inp"] * r_in
                        out_p = c["out_tok"] * r_out
                        tot_p = read_p + write_p + plain_p + out_p
                        cat_pico["advisor"] += tot_p
                        cat_tokens["advisor"] += c_tot + c["out_tok"]
                        cache_pico["read"] += read_p
                        cache_pico["written"] += write_p
                        cache_pico["uncached"] += plain_p
                        cache_pico["output"] += out_p
                        cache_tokens["read"] += c["cr"]
                        cache_tokens["written"] += c["cw1"] + c["cw5"]
                        cache_tokens["uncached"] += c["inp"]
                        cache_tokens["output"] += c["out_tok"]
                        _record_call_for_windows(filtered_calls, session_agg, c, tot_p, {"advisor": tot_p}, 0, c_tot, False)
                continue

            # Regular message call
            comp_here = bool(comps_by_chain[ch].get(c["seq"]))
            prev_c = (prev_msg["inp"] + prev_msg["cw1"] + prev_msg["cw5"] + prev_msg["cr"]) if prev_msg else 0
            trim_here = (prev_msg is not None) and (not comp_here) and (c_tot < prev_c - max(2000, int(0.1 * prev_c)))
            starts_seg = (prev_msg is None) or comp_here or trim_here

            if starts_seg:
                if prev_msg is not None:
                    _reset_segment("compaction" if comp_here else "trim")
                seg_idx += 1
                base_cat = "startup" if seg_idx == 0 else "carryover"
                _append_span(0, c_tot, base_cat, "", None)
                if seg_idx == 0 and in_flt and not c["dup"]:
                    if is_sub:
                        startup_sub_tokens.append(c_tot)
                    else:
                        startup_main_tokens.append(c_tot)
                        startup_main_entries.append((c["file_path"], c_tot))
                        startup_file_paths_in_filter.add(c["file_path"])
            else:
                # Continuing current segment
                if c_tot < prev_c:
                    _truncate_spans_to(c_tot)
                elif c_tot > prev_c:
                    d = c_tot - prev_c
                    own = min(prev_msg["out_tok"], d)
                    if own > 0:
                        _append_span(prev_c, prev_c + own, "own_output", "", None)
                    grow = d - own
                    pos = prev_c + own
                    if grow > 0:
                        if c["msg_id"] == prev_msg["msg_id"]:
                            _append_span(pos, pos + grow, "unattributed", "", None)
                        else:
                            step_adds = adds_by_chain[ch].get(c["seq"], [])
                            pieces = _apportion_grow(grow, step_adds)
                            for p_cat, p_tname, p_lbl, p_tok, p_basis in pieces:
                                bm_obj = None
                                if p_cat == "tool_results" and p_tok > 0:
                                    bm_obj = {
                                        "label": p_lbl,
                                        "tool": p_tname,
                                        "tokens": p_tok,
                                        "basis": p_basis,
                                        "entry_pico": 0,
                                        "carry_pico": 0,
                                        "rereads": 0,
                                        "ended_by": "session end",
                                        "session": c["session_id"],
                                        "project": c["project"],
                                        "at": c["t_req"] or c["t_end"] or 0.0,
                                        "in_filter_entry": in_flt and not c["dup"],
                                        "in_filter_any": False,
                                        "entry_seq": c["seq"],
                                        "is_subagent": is_sub,
                                        "segment_active": True,
                                    }
                                    # Keep top 50 largest tool-result spans per segment
                                    if len(seg_bombs) < 50:
                                        seg_bombs.append(bm_obj)
                                    else:
                                        min_i = min(range(len(seg_bombs)), key=lambda idx: seg_bombs[idx]["tokens"])
                                        if p_tok > seg_bombs[min_i]["tokens"]:
                                            seg_bombs[min_i] = bm_obj
                                        else:
                                            bm_obj = None
                                _append_span(pos, pos + p_tok, p_cat, p_tname, bm_obj)
                                pos += p_tok

            # Classify cache misses and price this call across its spans using prefix sums + bisect
            if not c["dup"]:
                cr, cw1, cw5, inp = c["cr"], c["cw1"], c["cw5"], c["inp"]
                miss_excess_pico = 0
                is_miss = False
                if prev_msg is not None and prev_c > 0:
                    hit = cr / prev_c
                    if hit < 0.9:
                        lost = max(0, min(prev_c, c_tot) - cr)
                        if comp_here:
                            cause = "compaction"
                        elif trim_here:
                            cause = "trim"
                        elif c["source"] == "codex":
                            t_prev = prev_msg["t_req"] if prev_msg["t_req"] is not None else prev_msg["t_end"]
                            t_cur = c["t_req"] if c["t_req"] is not None else c["t_end"]
                            gap_s = (t_cur - t_prev) if (t_cur is not None and t_prev is not None and not c["ts_inferred"]) else None
                            if gap_s is not None and gap_s >= prev_msg["ttl"]:
                                cause = "likely_idle_expiry"
                            else:
                                cause = "unknown"
                        elif c["model"] != prev_msg["model"]:
                            cause = "model_switch"
                        else:
                            t_prev = prev_msg["t_req"] if prev_msg["t_req"] is not None else prev_msg["t_end"]
                            t_cur = c["t_req"] if c["t_req"] is not None else c["t_end"]
                            gap_s = (t_cur - t_prev) if (t_cur is not None and t_prev is not None and not c["ts_inferred"]) else None
                            if gap_s is not None and gap_s >= prev_msg["ttl"]:
                                cause = "ttl_expired"
                            elif c["shape"] and prev_msg["shape"] and c["shape"] != prev_msg["shape"]:
                                cause = "prefix_changed"
                            else:
                                cause = "unknown"
                        if lost > 0 and rates is not None:
                            miss_excess_pico = max(0, _span_cost(cr, cr + lost, cr, cw1, cw5, rates) - lost * rates[3])
                        if in_flt:
                            is_miss = cause not in ("compaction", "trim")
                            mc = miss_by_cause[cause]
                            mc["count"] += 1
                            mc["lost_tokens"] += lost
                            mc["excess_pico"] += miss_excess_pico
                            if is_miss and (miss_excess_pico > 0 or lost > 0):
                                t_prev = prev_msg["t_req"] if prev_msg["t_req"] is not None else prev_msg["t_end"]
                                t_cur = c["t_req"] if c["t_req"] is not None else c["t_end"]
                                gap_val = round(t_cur - t_prev, 1) if (t_cur is not None and t_prev is not None) else None
                                all_misses.append({
                                    "at": c["t_req"] or c["t_end"] or 0.0,
                                    "session": c["session_id"],
                                    "project": c["project"],
                                    "source": c["source"],
                                    "cause": cause,
                                    "gap_s": gap_val,
                                    "lost_tokens": lost,
                                    "excess_pico": miss_excess_pico,
                                })

                if rates is None:
                    if in_flt:
                        for _, _, _, _, bm in spans:
                            if bm is None:
                                continue
                            bm["in_filter_any"] = True
                            if c["seq"] != bm["entry_seq"]:
                                bm["rereads"] += 1
                        unpriced_calls[c["model"]] += 1
                        unpriced_tokens[c["model"]] += c_tot + c["out_tok"]
                        _record_call_for_windows(filtered_calls, session_agg, c, 0, {}, 0, c_tot, is_miss)
                else:
                    r_in, r_w5, r_w1, r_read, r_out = rates
                    call_cat_pico: dict[str, int] = defaultdict(int)
                    call_tool_pico: dict[str, int] = defaultdict(int)

                    # Bisect to first span whose end > cr (all spans strictly before index k are 100% cache_read)
                    k = bisect.bisect_right(span_ends, cr)
                    if k > 0:
                        for ck, arr in pref_cats.items():
                            tok_below = arr[k]
                            if tok_below:
                                call_cat_pico[ck] += tok_below * r_read
                        for tk, arr in pref_tools.items():
                            tok_below = arr[k] if k < len(arr) else arr[-1]
                            if tok_below:
                                call_tool_pico[tk] += tok_below * r_read
                    # Walk remaining spans [k..end)
                    for idx_s in range(k, len(spans)):
                        a, b, s_cat, s_tname, _ = spans[idx_s]
                        sc = _span_cost(a, b, cr, cw1, cw5, rates)
                        if sc:
                            call_cat_pico[s_cat] += sc
                            if s_tname:
                                call_tool_pico[s_tname] += sc

                    # Update individual bomb accumulators & record exact per-call bomb charges
                    call_bomb_charges: list[tuple[dict, int]] = []
                    for idx_s, (a, b, _, _, bm) in enumerate(spans):
                        if bm is None:
                            continue
                        sc = (b - a) * r_read if idx_s < k else _span_cost(a, b, cr, cw1, cw5, rates)
                        if in_flt:
                            bm["in_filter_any"] = True
                            if sc > 0:
                                call_bomb_charges.append((bm, sc))
                            if c["seq"] == bm["entry_seq"]:
                                bm["entry_pico"] += sc
                            else:
                                bm["carry_pico"] += sc
                                bm["rereads"] += 1

                    expected_in_pico = cr * r_read + cw1 * r_w1 + cw5 * r_w5 + inp * r_in
                    actual_in_pico = sum(call_cat_pico.values())
                    verify_rows += 1
                    if actual_in_pico == expected_in_pico:
                        verify_exact += 1

                    if in_flt:
                        out_p = c["out_tok"] * r_out
                        call_cat_pico["output"] = out_p
                        tot_p = actual_in_pico + out_p
                        for ck, pv in call_cat_pico.items():
                            cat_pico[ck] += pv
                        # Category tokens: attribute input tokens at this call by span partition + output
                        for ck, arr in pref_cats.items():
                            cat_tokens[ck] += arr[-1]
                        cat_tokens["output"] += c["out_tok"]
                        thinking_tokens_total += c["think_tok"]
                        for tk, pv in call_tool_pico.items():
                            tool_pico[tk] += pv
                        for tk, arr in pref_tools.items():
                            tool_tokens[tk] += arr[-1]

                        if is_sub:
                            startup_sub_pico += call_cat_pico.get("startup", 0)
                        else:
                            startup_main_pico += call_cat_pico.get("startup", 0)

                        cache_pico["read"] += cr * r_read
                        cache_pico["written"] += cw1 * r_w1 + cw5 * r_w5
                        cache_pico["uncached"] += inp * r_in
                        cache_pico["output"] += out_p
                        cache_tokens["read"] += cr
                        cache_tokens["written"] += cw1 + cw5
                        cache_tokens["uncached"] += inp
                        cache_tokens["output"] += c["out_tok"]

                        if c_tot > 150_000:
                            high_ctx_excess_pico += (c_tot - 150_000) * r_read

                        _record_call_for_windows(
                            filtered_calls, session_agg, c, tot_p, dict(call_cat_pico),
                            miss_excess_pico if is_miss else 0, c_tot, is_miss,
                            bomb_charges=call_bomb_charges,
                        )

            prev_msg = c

        # Flush remaining segment bombs at session end (or compaction if a trailing boundary followed the last call)
        last_msg_seq = prev_msg["seq"] if prev_msg is not None else -1
        trailing_comp = any(bseq > last_msg_seq for bseq in comps_by_chain[ch])
        if seg_bombs:
            end_lbl = "compaction" if trailing_comp else "session end"
            for bm in seg_bombs:
                bm["ended_by"] = end_lbl
            all_bombs.extend(seg_bombs)

    # Assemble category split (exact conservation)
    total_pico = sum(cat_pico.values())
    split_list = []
    for ck, clbl in CATEGORY_ORDER:
        pv = cat_pico.get(ck, 0)
        entry = {
            "key": ck,
            "label": clbl,
            "usd": round(pv / PICO, 4),
            "pico": pv,
            "pct": round(100.0 * pv / total_pico, 1) if total_pico else 0.0,
            "tokens": cat_tokens.get(ck, 0),
        }
        if ck == "tool_results":
            by_t = sorted(tool_pico.items(), key=lambda kv: -kv[1])
            entry["by_tool"] = [
                {"tool": tk, "usd": round(tv / PICO, 4), "pico": tv, "tokens": tool_tokens.get(tk, 0)}
                for tk, tv in by_t[:12]
            ]
        if ck == "output":
            entry["thinking_tokens"] = thinking_tokens_total
        split_list.append(entry)

    cache_state_list = [
        {"key": ck, "usd": round(cache_pico.get(ck, 0) / PICO, 4), "pico": cache_pico.get(ck, 0), "tokens": cache_tokens.get(ck, 0)}
        for ck in ("read", "written", "uncached", "output")
    ]

    # Bombs: filter to those active in window, rank by entry + carry cost (or token size for session autopsy)
    if cur_segment_bombs_only:
        has_main_calls = any(not c.get("is_subagent") for c in filtered_calls)
        active_bombs = [
            b for b in all_bombs
            if b["in_filter_any"]
            and b["tokens"] > 0
            and b["ended_by"] == "session end"
            and (not has_main_calls or not b.get("is_subagent"))
        ]
        active_bombs.sort(key=lambda b: (-b["tokens"], -(b["entry_pico"] + b["carry_pico"])))
    else:
        active_bombs = [b for b in all_bombs if b["in_filter_any"] and (b["entry_pico"] + b["carry_pico"] > 0 or b["tokens"] >= 1000)]
        active_bombs.sort(key=lambda b: (-(b["entry_pico"] + b["carry_pico"]), -b["tokens"]))

    # Startup composition across main sessions in filter
    startup_parts, startup_basis, startup_mcp_share = _build_startup_summary(
        file_meta, startup_file_paths_in_filter, startup_main_entries, startup_main_tokens, project,
    )

    # 5-hour rolling windows (top 3 non-overlapping, greedy)
    windows = _compute_5h_windows(filtered_calls, active_bombs)

    # Codex quota summary
    codex_quota = _summarize_codex_quota(quota_rows, cutoff, session, project, file_meta, exact_session=exact_session)

    # Misses summary
    misses_by_cause_out = {
        cause: {
            "count": info["count"],
            "lost_tokens": info["lost_tokens"],
            "excess_usd": round(info["excess_pico"] / PICO, 4),
            "excess_pico": info["excess_pico"],
        }
        for cause, info in sorted(miss_by_cause.items(), key=lambda kv: -kv[1]["excess_pico"])
    }
    all_misses.sort(key=lambda m: (-m["excess_pico"], -m["lost_tokens"]))
    top_misses = [
        {
            "at": m["at"],
            "session": m["session"][:8],
            "cause": m["cause"],
            "gap_s": m["gap_s"],
            "lost_tokens": m["lost_tokens"],
            "excess_usd": round(m["excess_pico"] / PICO, 4),
            "excess_pico": m["excess_pico"],
        }
        for m in all_misses[:12]
    ]

    # Deterministic ranked fix recommendations (top 3), always choosing the costliest bomb across ALL active bombs
    bombs_for_fixes = (
        sorted(active_bombs, key=lambda b: (-(b["entry_pico"] + b["carry_pico"]), -b["tokens"]))
        if cur_segment_bombs_only
        else active_bombs
    )
    fixes = _compute_fixes(
        total_pico=total_pico,
        miss_by_cause=miss_by_cause,
        all_misses=all_misses,
        bombs=bombs_for_fixes,
        advisor_pico=cat_pico.get("advisor", 0),
        advisor_calls=advisor_call_count,
        advisor_in_tokens=advisor_in_tokens,
        startup_mcp_share=startup_mcp_share,
        startup_main_pico=startup_main_pico,
        startup_sub_pico=startup_sub_pico,
        startup_sub_tokens=startup_sub_tokens,
        startup_main_count=len(startup_main_tokens),
        high_ctx_excess_pico=high_ctx_excess_pico,
    )

    # Sessions table (top 20 by spend, then calls)
    sessions_sorted = sorted(session_agg.values(), key=lambda s: (-s["pico"], -s["calls"]))
    sessions_out = [
        {
            "id": s["id"],
            "project": project_leaf(s["project"]),
            "project_raw": s["project"],
            "source": s["source"],
            "start": s["start"],
            "calls": s["calls"],
            "usd": round(s["pico"] / PICO, 4),
            "pico": s["pico"],
            "peak_context": s["peak_context"],
            "current_context": s["current_context"],
            "misses": s["misses"],
        }
        for s in sessions_sorted[:20]
    ]

    # Cross-check with Claude cost-state records (scoped to active filter)
    not_in_transcript_usd, burnmap_over_usd = _compute_cost_state_surplus(
        file_meta, chains, prices, set(session_agg.keys()), verify_mode,
    )

    # Hourly buckets for SVG bar chart
    hourly = _compute_hourly_spend(filtered_calls)

    # Unpriced models list
    unpriced_list = [
        {"model": m, "calls": unpriced_calls[m], "tokens": unpriced_tokens[m]}
        for m in sorted(unpriced_calls, key=lambda k: -unpriced_tokens[k])
    ]

    notes = [
        "All $ figures are API list-price equivalent (a proxy for limit weight; subscription users do not pay list price).",
        "Bomb carry cost assumes the result stayed in context until the next compaction.",
    ]
    if any(c["source"] == "codex" for c in filtered_calls):
        notes.append("Codex idle cache misses are labelled 'likely idle expiry' because OpenAI does not log cache TTL.")

    report = {
        "meta": {
            "generated": now,
            "days": days,
            "sources": [source] if source != "all" else ["claude", "codex"],
            "sessions": len(session_agg),
            "calls": len(filtered_calls),
            "usd": round(total_pico / PICO, 4),
            "pico": total_pico,
            "unpriced": unpriced_list,
            "bad_lines": total_bad_lines,
            "notes": notes,
        },
        "split": split_list,
        "cache_state": cache_state_list,
        "fixes": fixes,
        "windows": windows,
        "bombs": [
            {
                "label": b["label"],
                "tool": b["tool"],
                "tokens": b["tokens"],
                "basis": b["basis"],
                "entry_usd": round(b["entry_pico"] / PICO, 4),
                "carry_usd": round(b["carry_pico"] / PICO, 4),
                "entry_pico": b["entry_pico"],
                "carry_pico": b["carry_pico"],
                "rereads": b["rereads"],
                "ended_by": b["ended_by"],
                "session": b["session"][:8],
                "at": b["at"],
            }
            for b in active_bombs[:20]
        ],
        "misses": {"by_cause": misses_by_cause_out, "top": top_misses},
        "startup": {
            "main": {
                "count": len(startup_main_tokens),
                "mean_tokens": int(round(sum(startup_main_tokens) / len(startup_main_tokens))) if startup_main_tokens else 0,
                "usd": round(startup_main_pico / PICO, 4),
                "pico": startup_main_pico,
            },
            "subagent": {
                "count": len(startup_sub_tokens),
                "mean_tokens": int(round(sum(startup_sub_tokens) / len(startup_sub_tokens))) if startup_sub_tokens else 0,
                "usd": round(startup_sub_pico / PICO, 4),
                "pico": startup_sub_pico,
            },
            "parts": startup_parts,
            "basis": startup_basis,
        },
        "sessions": sessions_out,
        "codex_quota": codex_quota,
        "hourly": hourly,
        "verify": {
            "rows": verify_rows,
            "exact": verify_exact,
            "not_in_transcript_usd": round(not_in_transcript_usd, 4),
            "burnmap_over_usd": round(burnmap_over_usd, 4),
        },
    }

    if share:
        report = _anonymise_report(report)
    _strip_internal_fields(report)
    return report


def _strip_internal_fields(rep: dict) -> None:
    for s in rep.get("sessions") or []:
        s.pop("project_raw", None)
    for w in rep.get("windows") or []:
        w.pop("_why_bomb", None)
    for fx in rep.get("fixes") or []:
        fx.pop("_mcp_server", None)
        fx.pop("_bomb_ref", None)
    for p in (rep.get("startup") or {}).get("parts") or []:
        p.pop("_group", None)
        p.pop("_server", None)
        p.pop("_ftype", None)
        p.pop("_bname", None)


def _record_call_for_windows(
    filtered_calls: list[dict],
    session_agg: dict[str, dict],
    c: dict,
    tot_pico: int,
    cat_split: dict[str, int],
    miss_excess_pico: int,
    c_tot: int,
    is_miss: bool,
    bomb_charges: list[tuple[dict, int]] | None = None,
) -> None:
    ts = c["t_req"] if c["t_req"] is not None else (c["t_end"] or 0.0)
    filtered_calls.append({
        "ts": ts,
        "session": c["session_id"],
        "project": c["project"],
        "source": c["source"],
        "is_subagent": c["is_subagent"],
        "pico": tot_pico,
        "cats": cat_split,
        "miss_excess": miss_excess_pico,
        "is_miss": is_miss,
        "ctx": c_tot,
        "bomb_charges": bomb_charges or [],
    })
    sid = c["session_id"]
    is_main_msg = (c["kind"] == "message" and not c["is_subagent"])
    sa = session_agg.get(sid)
    if sa is None:
        session_agg[sid] = {
            "id": sid,
            "project": c["project"],
            "source": c["source"],
            "start": ts,
            "calls": 1,
            "pico": tot_pico,
            "peak_context": c_tot,
            "current_context": c_tot,
            "_cur_is_main": is_main_msg,
            "_cur_key": (ts, c["seq"]),
            "misses": 1 if is_miss else 0,
        }
    else:
        if ts and (not sa["start"] or ts < sa["start"]):
            sa["start"] = ts
        sa["calls"] += 1
        sa["pico"] += tot_pico
        if c_tot > sa["peak_context"]:
            sa["peak_context"] = c_tot
        cur_k = (ts, c["seq"])
        if is_main_msg:
            if (not sa["_cur_is_main"]) or cur_k >= sa["_cur_key"]:
                sa["current_context"] = c_tot
                sa["_cur_is_main"] = True
                sa["_cur_key"] = cur_k
        elif (not sa["_cur_is_main"]) and c["kind"] == "message" and cur_k >= sa["_cur_key"]:
            sa["current_context"] = c_tot
            sa["_cur_key"] = cur_k
        if is_miss:
            sa["misses"] += 1


def _round_to_total(items: list[tuple[str, float]], target: int) -> dict[str, int]:
    if not items or target <= 0:
        return {k: 0 for k, _ in items}
    tot_f = sum(v for _, v in items)
    if tot_f <= 0:
        return {k: 0 for k, _ in items}
    scale = target / tot_f
    scaled = [(k, v * scale) for k, v in items]
    floors = {k: int(val) for k, val in scaled}
    rem = target - sum(floors.values())
    order = sorted(range(len(scaled)), key=lambda i: (-(scaled[i][1] - floors[scaled[i][0]]), i))
    for i in order:
        if rem <= 0:
            break
        floors[scaled[i][0]] += 1
        rem -= 1
    return floors


def _build_startup_summary(
    file_meta: dict[str, dict],
    file_paths: set[str],
    main_entries: list[tuple[str, int]],
    main_tokens: list[int],
    project_filter: str | None,
) -> tuple[list[dict], str, list[tuple[str, int, float, int]]]:
    mean_c1 = int(round(sum(main_tokens) / len(main_tokens))) if main_tokens else 0
    tok_sums: dict[str, float] = defaultdict(float)
    char_sums: dict[str, int] = defaultdict(int)
    part_meta: dict[str, dict] = {}
    mcp_tok_sums: dict[str, float] = defaultdict(float)
    mcp_sessions: dict[str, int] = defaultdict(int)
    shape_sessions = 0

    for fp, c1 in main_entries:
        fm = file_meta.get(fp) or {}
        st = fm.get("startup")
        parts = st.get("parts") if isinstance(st, dict) else None
        sess_tot_ch = sum(int(part.get("chars") or 0) for part in (parts or []))
        if not parts or sess_tot_ch <= 0:
            if c1 > 0:
                tok_sums["unlogged startup"] += float(c1)
                part_meta.setdefault("unlogged startup", {"_group": "unattributed", "_server": "", "_ftype": "", "_bname": ""})
            continue
        shape_sessions += 1
        seen_mcp_here: set[str] = set()
        for part in parts:
            lbl = part["label"]
            ch = int(part.get("chars") or 0)
            if ch <= 0:
                continue
            share_tok = c1 * (ch / sess_tot_ch)
            tok_sums[lbl] += share_tok
            char_sums[lbl] += ch
            if lbl not in part_meta:
                part_meta[lbl] = {
                    "_group": part.get("group") or "",
                    "_server": part.get("server") or "",
                    "_ftype": part.get("ftype") or "",
                    "_bname": part.get("bname") or "",
                }
            if part.get("group") in ("mcp", "mcp_instr") and part.get("server"):
                srv = part["server"]
                mcp_tok_sums[srv] += share_tok
                seen_mcp_here.add(srv)
        for srv in seen_mcp_here:
            mcp_sessions[srv] += 1

    if shape_sessions > 0 and tok_sums:
        ranked = sorted(tok_sums.items(), key=lambda kv: (-kv[1], kv[0]))
        if len(ranked) > 12:
            head = ranked[:11]
            tail = ranked[11:]
            other_tok = sum(v for _, v in tail)
            other_ch = sum(char_sums[k] for k, _ in tail)
            display_items = list(head) + [("other", other_tok)]
            char_sums_disp = {k: char_sums[k] // shape_sessions for k, _ in head}
            char_sums_disp["other"] = other_ch // shape_sessions
        else:
            display_items = list(ranked)
            char_sums_disp = {k: char_sums[k] // shape_sessions for k, _ in ranked}

        rounded = _round_to_total(display_items, mean_c1)
        mean_parts = []
        for lbl, _ in display_items:
            pm = part_meta.get(lbl) or {"_group": "other", "_server": "", "_ftype": "", "_bname": ""}
            mean_parts.append({
                "label": lbl,
                "chars": char_sums_disp.get(lbl, 0),
                "est_tokens": rounded[lbl],
                "_group": pm["_group"],
                "_server": pm["_server"],
                "_ftype": pm["_ftype"],
                "_bname": pm["_bname"],
            })

        tot_all_tok = sum(tok_sums.values())
        mcp_share = [
            (
                srv,
                int(round(mean_c1 * (st_sum / tot_all_tok))) if tot_all_tok else 0,
                (st_sum / tot_all_tok) if tot_all_tok else 0.0,
                mcp_sessions[srv],
            )
            for srv, st_sum in sorted(mcp_tok_sums.items(), key=lambda kv: -kv[1])
        ]
        return mean_parts, "transcript", mcp_share

    # Fallback to current disk state
    cwd_sample = None
    for fp in file_paths:
        if file_meta.get(fp, {}).get("project"):
            cwd_sample = file_meta[fp]["project"]
            break
    if not cwd_sample and not project_filter:
        cwd_sample = os.getcwd()
    return _disk_startup_fallback(cwd_sample), "disk", []


def _compute_5h_windows(calls: list[dict], bombs: list[dict]) -> list[dict]:
    timed = sorted([c for c in calls if c["ts"] and c["ts"] > 0], key=lambda c: c["ts"])
    if not timed:
        return []
    win_s = 5 * 3600
    n = len(timed)
    # Two-pointer rolling half-open 5h sums [t_i, t_i + 5h)
    cand: list[tuple[int, int, int]] = []
    j = 0
    running = 0
    for i in range(n):
        t_end_lim = timed[i]["ts"] + win_s
        while j < n and timed[j]["ts"] < t_end_lim:
            running += timed[j]["pico"]
            j += 1
        cand.append((running, i, j))
        running -= timed[i]["pico"]

    cand.sort(key=lambda x: (-x[0], x[1]))
    picked: list[tuple[float, float, int, int]] = []
    for tot_p, i, j in cand:
        if tot_p <= 0:
            break
        s_ts = timed[i]["ts"]
        e_ts = s_ts + win_s
        # Non-overlapping check on consistent half-open intervals [s, s + 5h)
        if any(not (e_ts <= ps or s_ts >= pe) for ps, pe, _, _ in picked):
            continue
        picked.append((s_ts, e_ts, i, j))
        if len(picked) >= 3:
            break

    out = []
    for s_ts, e_ts, i, j in picked:
        slice_c = timed[i:j]
        tot_p = sum(c["pico"] for c in slice_c)
        sess_set = {c["session"] for c in slice_c}
        # Max parallel sessions in any 10-minute bucket
        buckets: dict[int, set[str]] = defaultdict(set)
        for c in slice_c:
            buckets[int(c["ts"] // 600)].add(c["session"])
        max_par = max((len(v) for v in buckets.values()), default=0)

        w_cats: dict[str, int] = defaultdict(int)
        miss_ex = 0
        miss_cnt = 0
        bomb_in_win: dict[int, int] = defaultdict(int)
        bomb_ref: dict[int, dict] = {}
        has_call_bomb_charges = False
        for c in slice_c:
            for ck, pv in c["cats"].items():
                w_cats[ck] += pv
            miss_ex += c["miss_excess"]
            if c["is_miss"]:
                miss_cnt += 1
            if "bomb_charges" in c and c["bomb_charges"]:
                has_call_bomb_charges = True
                for bm, sc in c["bomb_charges"]:
                    bid = id(bm)
                    bomb_in_win[bid] += sc
                    bomb_ref[bid] = bm

        top_bomb: dict | None = None
        top_bomb_p = 0
        if has_call_bomb_charges:
            if bomb_in_win:
                best_bid = max(bomb_in_win, key=lambda bid: bomb_in_win[bid])
                top_bomb = bomb_ref[best_bid]
                top_bomb_p = bomb_in_win[best_bid]
        else:
            # Direct unit-test fallback: count only charges explicitly inside [s_ts, e_ts)
            for b in bombs:
                b_at = b.get("at") or 0
                if "charges" in b:
                    bp = sum(sc for ts_c, sc in b["charges"] if s_ts <= ts_c < e_ts)
                elif s_ts <= b_at < e_ts:
                    bp = int(b.get("entry_pico") or 0)
                else:
                    bp = 0
                if bp > top_bomb_p:
                    top_bomb_p = bp
                    top_bomb = b

        adv_p = w_cats.get("advisor", 0)
        out_p = w_cats.get("output", 0)
        avg_ctx = int(round(sum(c["ctx"] for c in slice_c) / len(slice_c))) if slice_c else 0
        why_bomb_meta = None

        if tot_p > 0 and miss_ex >= 0.15 * tot_p:
            why = f"cache misses added {fmt_usd(miss_ex)} ({miss_cnt} misses)"
        elif tot_p > 0 and adv_p >= 0.25 * tot_p:
            why = f"advisor calls took {100 * adv_p / tot_p:.0f}% of the stretch"
        elif max_par >= 3:
            why = f"{max_par} sessions running in parallel"
        elif tot_p > 0 and top_bomb is not None and top_bomb_p >= 0.15 * tot_p:
            pct_str = f"{100 * top_bomb_p / tot_p:.0f}"
            why = f"one large tool result ({top_bomb['label'][:36]}) took {pct_str}%"
            why_bomb_meta = {
                "tool": top_bomb.get("tool") or "",
                "label": top_bomb.get("label") or "",
                "pct": pct_str,
            }
        elif tot_p > 0 and out_p >= 0.50 * tot_p:
            why = f"heavy output generation ({100 * out_p / tot_p:.0f}% of stretch)"
        else:
            why = f"long context: average {fmt_tok(avg_ctx)} tokens re-read over {len(slice_c)} calls"

        # Top 3 sessions in window
        wsess: dict[str, int] = defaultdict(int)
        for c in slice_c:
            wsess[c["session"]] += c["pico"]
        top_sess = [{"session": sid[:8], "usd": round(p / PICO, 4)} for sid, p in sorted(wsess.items(), key=lambda kv: -kv[1])[:3]]

        w_obj = {
            "start": s_ts,
            "end": e_ts,
            "usd": round(tot_p / PICO, 4),
            "pico": tot_p,
            "calls": len(slice_c),
            "sessions": len(sess_set),
            "max_parallel": max_par,
            "misses": miss_cnt,
            "miss_excess_usd": round(miss_ex / PICO, 4),
            "top_sessions": top_sess,
            "split": [
                {"key": ck, "usd": round(w_cats.get(ck, 0) / PICO, 4), "pct": round(100 * w_cats.get(ck, 0) / tot_p, 1) if tot_p else 0.0}
                for ck, _ in CATEGORY_ORDER if w_cats.get(ck, 0) > 0
            ],
            "why": why,
        }
        if why_bomb_meta is not None:
            w_obj["_why_bomb"] = why_bomb_meta
        out.append(w_obj)
    return out


def _compute_fixes(
    total_pico: int,
    miss_by_cause: dict[str, dict],
    all_misses: list[dict],
    bombs: list[dict],
    advisor_pico: int,
    advisor_calls: int,
    advisor_in_tokens: list[int],
    startup_mcp_share: list[tuple[str, int, float, int]],
    startup_main_pico: int,
    startup_sub_pico: int,
    startup_sub_tokens: list[int],
    startup_main_count: int,
    high_ctx_excess_pico: int,
) -> list[dict]:
    cands: list[tuple[int, str, str, dict | None]] = []

    idle_excess = sum(miss_by_cause[k]["excess_pico"] for k in ("ttl_expired", "likely_idle_expiry") if k in miss_by_cause)
    idle_cnt = sum(miss_by_cause[k]["count"] for k in ("ttl_expired", "likely_idle_expiry") if k in miss_by_cause)
    idle_lost = sum(miss_by_cause[k]["lost_tokens"] for k in ("ttl_expired", "likely_idle_expiry") if k in miss_by_cause)
    if idle_excess > 0 and idle_cnt > 0:
        mean_lost = idle_lost // max(1, idle_cnt)
        cands.append((
            idle_excess,
            "ttl_expired",
            f"Compact or /clear before stepping away: {idle_cnt} idle returns rewrote ~{fmt_tok(mean_lost)} tokens each.",
            None,
        ))

    if bombs:
        top5 = bombs[:5]
        b0 = top5[0]
        b_pico = b0["entry_pico"] + b0["carry_pico"]
        if b_pico > 0:
            cands.append((
                b_pico,
                "context_bomb",
                f"Read a range or filter output: {b0['label'][:44]} added ~{fmt_tok(b0['tokens'])} tok ({b0['basis']}) re-read {b0['rereads']}x.",
                {"_bomb_ref": {"tool": b0["tool"], "label": b0["label"], "tokens": b0["tokens"], "basis": b0["basis"], "rereads": b0["rereads"]}},
            ))

    if total_pico > 0 and advisor_pico >= 0.10 * total_pico and advisor_calls > 0:
        mean_adv = int(round(sum(advisor_in_tokens) / len(advisor_in_tokens))) if advisor_in_tokens else 0
        cands.append((
            advisor_pico,
            "advisor",
            f"Trim advisor calls ({advisor_calls} calls, ~{fmt_tok(mean_adv)} mean input): each call re-reads the whole context uncached.",
            None,
        ))

    for srv, est_tok, frac, n_sess in startup_mcp_share:
        if frac >= 0.15 and startup_main_pico > 0:
            addr = int(round((startup_main_pico + startup_sub_pico) * frac))
            cands.append((
                addr,
                f"mcp_{srv}",
                f"Scope MCP '{srv}' to projects that need it: ~{fmt_tok(est_tok)} tok (apportioned) across {n_sess} sessions.",
                {"_mcp_server": srv, "_est_tok": est_tok, "_n_sess": n_sess},
            ))
            break

    if high_ctx_excess_pico > 0:
        cands.append((
            high_ctx_excess_pico,
            "long_context",
            "Compact earlier or split long tasks: context spent above 150k tokens adds steady cache-read weight.",
            None,
        ))

    if total_pico > 0 and startup_sub_pico >= 0.10 * total_pico and startup_sub_tokens:
        mean_sub = int(round(sum(startup_sub_tokens) / len(startup_sub_tokens)))
        cands.append((
            startup_sub_pico,
            "subagent_startup",
            f"Batch or trim subagent launches: {len(startup_sub_tokens)} subagents averaged {fmt_tok(mean_sub)} startup tokens.",
            None,
        ))

    other_miss_p = sum(
        miss_by_cause[k]["excess_pico"]
        for k in ("prefix_changed", "unknown")
        if k in miss_by_cause
    )
    other_miss_n = sum(
        miss_by_cause[k]["count"]
        for k in ("prefix_changed", "unknown")
        if k in miss_by_cause
    )
    if other_miss_p > 0:
        cands.append((
            other_miss_p,
            "prefix_or_unknown_miss",
            f"Stabilise mid-session tool/system prefix: {other_miss_n} prefix-changed/unknown misses.",
            None,
        ))

    cands.sort(key=lambda x: (-x[0], x[1]))
    out = []
    for p, fid, txt, meta in cands[:3]:
        item = {"id": fid, "text": txt, "usd": round(p / PICO, 4), "pico": p}
        if meta:
            if "_mcp_server" in meta:
                item["_mcp_server"] = meta["_mcp_server"]
            if "_bomb_ref" in meta:
                item["_bomb_ref"] = meta["_bomb_ref"]
        out.append(item)
    return out


def _summarize_codex_quota(
    quota_rows: list[tuple],
    cutoff: float,
    session_flt: str | None,
    project_flt: str | None,
    file_meta: dict[str, dict],
    exact_session: bool = False,
) -> list[dict]:
    by_lid: dict[str, list[tuple[float, str, float, int, float | None]]] = defaultdict(list)
    for fp, sid, ts, lid, pct, wm, ra in quota_rows:
        if cutoff > 0 and not session_flt and ts < cutoff:
            continue
        if session_flt:
            if exact_session:
                if sid != session_flt:
                    continue
            elif not sid.lower().startswith(session_flt.lower()):
                continue
        if project_flt:
            proj = (file_meta.get(fp) or {}).get("project", "")
            if project_flt.lower() not in proj.lower():
                continue
        by_lid[lid].append((ts, sid, pct, wm, ra))

    out = []
    for lid, rows in sorted(by_lid.items()):
        rows.sort(key=lambda x: x[0])
        first_pct = rows[0][2]
        last_pct = rows[-1][2]
        wm = rows[-1][3]
        resets_at = rows[-1][4]
        max_jump = 0.0
        max_jump_sid = rows[0][1]
        for a, b in zip(rows, rows[1:]):
            # Ignore resets where resets_at moved forward or used_percent dropped
            if a[4] is not None and b[4] is not None and b[4] != a[4]:
                continue
            jump = b[2] - a[2]
            if jump > max_jump:
                max_jump = jump
                max_jump_sid = b[1]
        out.append({
            "limit_id": lid,
            "window_minutes": wm,
            "first_pct": round(first_pct, 1),
            "last_pct": round(last_pct, 1),
            "max_jump_pct": round(max_jump, 1),
            "max_jump_session": max_jump_sid[:8],
            "resets_at": resets_at,
        })
    return out


def _compute_cost_state_surplus(
    file_meta: dict[str, dict],
    chains: dict[str, list[dict]],
    prices: dict[str, tuple[int, int, int, int, int]],
    matched_sessions: set[str],
    print_detail: bool = False,
) -> tuple[float, float]:
    if not matched_sessions:
        if print_detail:
            sys.stderr.write("cost-state cross-check: 0/0 model rows (no matching Claude sessions)\n")
        return 0.0, 0.0
    # Map session_id -> summed tokens/cost from parsed iterations across main + subagent files
    by_sess_model: dict[tuple[str, str], list[int]] = defaultdict(lambda: [0, 0, 0, 0, 0, 0])  # inp, cw1, cw5, cr, out, pico
    for clist in chains.values():
        for c in clist:
            if c["source"] != "claude" or c["dup"] or c["session_id"] not in matched_sessions:
                continue
            rates = lookup_price(c["model"], c["fast"], prices)
            r = by_sess_model[(c["session_id"], c["model"])]
            r[0] += c["inp"]
            r[1] += c["cw1"]
            r[2] += c["cw5"]
            r[3] += c["cr"]
            r[4] += c["out_tok"]
            if rates:
                r[5] += c["inp"] * rates[0] + c["cw5"] * rates[1] + c["cw1"] * rates[2] + c["cr"] * rates[3] + c["out_tok"] * rates[4]

    surplus = 0.0
    bm_over = 0.0
    matched_models = 0
    total_models = 0
    higher_on_cs = 0
    higher_on_bm = 0
    for fp, fm in file_meta.items():
        if fm["source"] != "claude" or not fm.get("cost_state"):
            continue
        sid = fm["session_id"]
        if sid not in matched_sessions:
            continue
        cs = fm["cost_state"]
        mu = cs.get("modelUsage") or {}
        if not isinstance(mu, dict):
            continue
        for m, u in mu.items():
            if not isinstance(u, dict):
                continue
            total_models += 1
            try:
                cs_in = _parse_tok(u.get("inputTokens"))
                cs_out = _parse_tok(u.get("outputTokens"))
                cs_cr = _parse_tok(u.get("cacheReadInputTokens"))
                cs_cc = _parse_tok(u.get("cacheCreationInputTokens"))
                raw_cost = u.get("costUSD")
                if raw_cost is None:
                    cs_cost = 0.0
                elif isinstance(raw_cost, bool):
                    continue
                else:
                    cs_cost = float(raw_cost)
                if None in (cs_in, cs_out, cs_cr, cs_cc) or not math.isfinite(cs_cost) or cs_cost < 0.0 or cs_cost > 1e12:
                    continue
            except (TypeError, ValueError, OverflowError):
                continue
            ours = by_sess_model.get((sid, m), [0, 0, 0, 0, 0, 0])
            ours_cc = ours[1] + ours[2]
            if (ours[0], ours[4], ours[3], ours_cc) == (cs_in, cs_out, cs_cr, cs_cc):
                matched_models += 1
            else:
                if (cs_in + cs_out + cs_cr + cs_cc) >= (ours[0] + ours[4] + ours[3] + ours_cc):
                    higher_on_cs += 1
                else:
                    higher_on_bm += 1
            if lookup_price(m, 0, prices) is not None:
                diff = cs_cost - (ours[5] / PICO)
                if diff > 0.0001 and math.isfinite(surplus + diff):
                    surplus += diff
                elif diff < -0.0001 and math.isfinite(bm_over - diff):
                    bm_over += -diff
    if print_detail:
        sys.stderr.write(
            f"cost-state cross-check: {matched_models}/{total_models} model rows exact token match "
            f"(higher on cost-state: {higher_on_cs}, surplus +${surplus:.2f}; "
            f"higher on burnmap: {higher_on_bm}, +${bm_over:.2f})\n"
        )
    return surplus, bm_over


def _compute_hourly_spend(calls: list[dict]) -> list[dict]:
    buckets: dict[int, int] = defaultdict(int)
    for c in calls:
        if c["ts"] and c["ts"] > 0:
            hr = int(c["ts"] // 3600) * 3600
            buckets[hr] += c["pico"]
    return [{"hour": h, "usd": round(p / PICO, 4), "pico": p} for h, p in sorted(buckets.items())]


def _anon_tool_name(tool: str, mcp_map: dict[str, str]) -> str:
    if not tool:
        return "tool"
    if tool.startswith("mcp__"):
        seg = tool.split("__")
        srv = seg[1] if len(seg) >= 2 and seg[1] else "unknown"
        alias = mcp_map.setdefault(srv, f"server {chr(65 + len(mcp_map)) if len(mcp_map) < 26 else str(len(mcp_map) + 1)}")
        return f"mcp:{alias}"
    return tool


def _anon_bomb_label(tool: str, label: str, mcp_map: dict[str, str]) -> str:
    ext = ""
    m = re.search(r"[^/\\\s](\.[A-Za-z][A-Za-z0-9]{0,7})(?=$|[\s:,'\")\]])", label or "")
    if m:
        ext = f" *{m.group(1)}"
    t_clean = _anon_tool_name(tool, mcp_map)
    return f"{t_clean}{ext}"


def _anonymise_report(rep: dict) -> dict:
    # Map projects to project A, B, C... by spend order
    proj_spend: dict[str, int] = defaultdict(int)
    for s in rep["sessions"]:
        proj_spend[s["project"]] += s["pico"]
    proj_map = {
        p: f"project {chr(65 + i) if i < 26 else str(i + 1)}"
        for i, (p, _) in enumerate(sorted(proj_spend.items(), key=lambda kv: -kv[1]))
    }

    # Build deterministic MCP server map across startup parts, fixes, bombs, and tools
    mcp_map: dict[str, str] = {}
    def _reg_srv(srv: str) -> str:
        if not srv:
            return "server A"
        if srv not in mcp_map:
            i = len(mcp_map)
            mcp_map[srv] = f"server {chr(65 + i) if i < 26 else str(i + 1)}"
        return mcp_map[srv]

    for p in rep["startup"]["parts"]:
        if p.get("_server"):
            _reg_srv(p["_server"])
        elif p["label"].startswith("mcp:"):
            _reg_srv(p["label"][4:])
        elif p["label"].startswith("mcp instructions:"):
            _reg_srv(p["label"][len("mcp instructions:"):])
    for fx in rep["fixes"]:
        if fx.get("_mcp_server"):
            _reg_srv(fx["_mcp_server"])
    for sp in rep["split"]:
        for bt in sp.get("by_tool") or []:
            if bt["tool"].startswith("mcp__"):
                seg = bt["tool"].split("__")
                if len(seg) >= 2 and seg[1]:
                    _reg_srv(seg[1])
    for b in rep["bombs"]:
        if (b.get("tool") or "").startswith("mcp__"):
            seg = b["tool"].split("__")
            if len(seg) >= 2 and seg[1]:
                _reg_srv(seg[1])

    for i, s in enumerate(rep["sessions"], 1):
        s["id"] = f"s{i}"
        s["project"] = proj_map.get(s["project"], "project")
        s.pop("project_raw", None)

    for sp in rep["split"]:
        if sp.get("by_tool"):
            merged_bt: dict[str, dict] = {}
            for bt in sp["by_tool"]:
                nt = _anon_tool_name(bt["tool"], mcp_map)
                if nt in merged_bt:
                    merged_bt[nt]["pico"] += bt["pico"]
                    merged_bt[nt]["tokens"] += bt["tokens"]
                    merged_bt[nt]["usd"] = round(merged_bt[nt]["pico"] / PICO, 4)
                else:
                    merged_bt[nt] = {"tool": nt, "usd": bt["usd"], "pico": bt["pico"], "tokens": bt["tokens"]}
            sp["by_tool"] = sorted(merged_bt.values(), key=lambda x: -x["pico"])

    for b in rep["bombs"]:
        b["session"] = ""
        b["label"] = _anon_bomb_label(b.get("tool") or "", b.get("label") or "", mcp_map)
        b["tool"] = _anon_tool_name(b.get("tool") or "", mcp_map)

    for m in rep["misses"]["top"]:
        m["session"] = ""

    for w in rep["windows"]:
        w["top_sessions"] = []
        wb = w.get("_why_bomb")
        if wb:
            anon_lbl = _anon_bomb_label(wb["tool"], wb["label"], mcp_map)
            w["why"] = f"one large tool result ({anon_lbl}) took {wb['pct']}%"

    for q in rep["codex_quota"]:
        q["max_jump_session"] = ""

    # Anonymise startup parts (MCP servers & private instruction filenames), merging identical labels
    anon_parts: list[dict] = []
    part_idx: dict[str, int] = {}
    for p in rep["startup"]["parts"]:
        grp = p.get("_group") or ""
        lbl = p["label"]
        if grp == "mcp" or lbl.startswith("mcp:"):
            srv = p.get("_server") or lbl[4:]
            new_lbl = f"mcp:{_reg_srv(srv)}"
        elif grp == "mcp_instr" or lbl.startswith("mcp instructions:"):
            srv = p.get("_server") or lbl[len("mcp instructions:"):]
            new_lbl = f"mcp instructions:{_reg_srv(srv)}"
        elif lbl.startswith("configured MCPs:"):
            n_cfg = len([x for x in lbl.split(":", 1)[1].split(",") if x.strip()])
            new_lbl = f"configured MCPs ({n_cfg})"
        elif grp == "instructions" or (re.search(r"\([^)]+\)$", lbl) and not lbl.startswith("configured MCPs")):
            if "(" in lbl and lbl.endswith(")"):
                left, right = lbl.split("(", 1)
                ftype = p.get("_ftype") or left.strip() or "instructions"
                bname = p.get("_bname") or right.rstrip(")")
            else:
                ftype = p.get("_ftype") or "instructions"
                bname = p.get("_bname") or lbl
            m_ext = re.search(r"(\.[A-Za-z][A-Za-z0-9]{0,7})$", bname)
            new_lbl = f"{ftype} (*{m_ext.group(1)})" if m_ext else ftype
        else:
            new_lbl = lbl

        if new_lbl in part_idx:
            dst = anon_parts[part_idx[new_lbl]]
            dst["chars"] += p.get("chars") or 0
            if dst.get("est_tokens") is not None and p.get("est_tokens") is not None:
                dst["est_tokens"] += p["est_tokens"]
        else:
            part_idx[new_lbl] = len(anon_parts)
            anon_parts.append({
                "label": new_lbl,
                "chars": p.get("chars") or 0,
                "est_tokens": p.get("est_tokens"),
            })
    rep["startup"]["parts"] = anon_parts

    # Scrub paths/labels and MCP server names in fixes too
    for fx in rep["fixes"]:
        if fx["id"] == "context_bomb":
            bref = fx.get("_bomb_ref")
            if bref:
                anon_lbl = _anon_bomb_label(bref.get("tool") or "", bref.get("label") or "", mcp_map)
                fx["text"] = f"Read a range or filter output: {anon_lbl} added ~{fmt_tok(bref['tokens'])} tok ({bref['basis']}) re-read {bref['rereads']}x."
            else:
                b0 = rep["bombs"][0] if rep["bombs"] else None
                if b0:
                    fx["text"] = f"Read a range or filter output: {b0['label']} added ~{fmt_tok(b0['tokens'])} tok ({b0['basis']}) re-read {b0['rereads']}x."
        elif fx.get("_mcp_server") or fx["id"].startswith("mcp_"):
            srv = fx.get("_mcp_server") or fx["id"][4:]
            alias = _reg_srv(srv)
            fx["id"] = f"mcp_{alias.replace(' ', '_')}"
            fx["text"] = fx["text"].replace(f"'{srv}'", f"'{alias}'").replace(srv, alias)
    return rep


# ---------- Session autopsy (self-inspection MCP tool + --session) ----------

def build_session_autopsy(
    session_prefix: str | None = None,
    cwd: str | None = None,
    db_file: Path | None = None,
    share: bool = False,
) -> str:
    conn = connect_db(db_file)
    try:
        sync_cache(conn, source="all")
        chosen_fp = None
        chosen_sid = None
        chosen_prompt = ""
        if session_prefix:
            esc = session_prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            rows = conn.execute(
                "SELECT path, session_id, first_prompt FROM files WHERE skipped = 0 "
                "AND session_id LIKE ? ESCAPE '\\' ORDER BY mtime_ns DESC",
                (esc + "%",),
            ).fetchall()
            if rows:
                main_row = next((r for r in rows if Path(r[0]).parent.name != "subagents"), None)
                chosen_fp, chosen_sid, chosen_prompt = main_row or rows[0]
        else:
            target_cwd = os.path.normcase(os.path.abspath(cwd or os.getcwd()))
            rows = conn.execute(
                "SELECT path, session_id, project, first_prompt FROM files WHERE skipped = 0 "
                "ORDER BY mtime_ns DESC"
            ).fetchall()
            for fp, sid, proj, fpr in rows:
                if Path(fp).parent.name == "subagents":
                    continue
                if proj:
                    try:
                        if os.path.normcase(os.path.abspath(proj)) == target_cwd:
                            chosen_fp, chosen_sid, chosen_prompt = fp, sid, fpr
                            break
                    except (OSError, ValueError):
                        continue
    finally:
        conn.close()

    if not chosen_sid:
        return "No transcripts found."

    rep = build_report(
        days=0, session=chosen_sid, share=share, db_file=db_file,
        exact_session=True, cur_segment_bombs_only=True,
    )
    s0 = rep["sessions"][0] if rep["sessions"] else None
    cur_ctx = s0.get("current_context", s0["peak_context"]) if s0 else 0
    peak_ctx = s0["peak_context"] if s0 else 0
    startup_t = rep["startup"]["main"]["mean_tokens"]
    hdr = "session s1 | (shared)" if share else f"session {chosen_sid[:8]} | {(chosen_prompt or '(no prompt)')[:60]}"
    lines = [
        hdr,
        f"calls: {rep['meta']['calls']}  est: {fmt_usd(rep['meta']['pico'])} (API equiv)  "
        f"current context: {fmt_tok(cur_ctx)} (peak {fmt_tok(peak_ctx)})  startup: {fmt_tok(startup_t)}",
    ]
    if rep["meta"]["unpriced"]:
        unp = ", ".join(f"{u['model']} ({fmt_tok(u['tokens'])})" for u in rep["meta"]["unpriced"])
        lines.append(f"unpriced (excluded from $): {unp}")

    # Only bombs still sitting in the current segment (never already-compacted or shrunk bombs)
    cur_bombs = [b for b in rep["bombs"] if b["ended_by"] == "session end"][:5]
    if cur_bombs:
        lines.append("Largest tool results still in context (carry assumes stayed until compaction):")
        for b in cur_bombs:
            lines.append(
                f"  {b['label'][:48]:48s} ~{fmt_tok(b['tokens']):>6s} ({b['basis']})  "
                f"{b['rereads']:>3d}x  up to {fmt_usd(b['entry_pico'] + b['carry_pico'])}"
            )
    miss_total = sum(v["count"] for k, v in rep["misses"]["by_cause"].items() if k not in ("compaction", "trim"))
    miss_ex = sum(v["excess_pico"] for k, v in rep["misses"]["by_cause"].items() if k not in ("compaction", "trim"))
    lines.append(f"Cache misses so far: {miss_total} (avoidable excess: {fmt_usd(miss_ex)})")
    # rep["fixes"] was computed over ALL active-segment main-chain bombs sorted by cost (and anonymised if share=True)
    if rep["fixes"]:
        lines.append(f"Top recommendation: {rep['fixes'][0]['text']} ({fmt_usd(rep['fixes'][0]['pico'])})")
    else:
        lines.append("Top recommendation: session looks clean; cache hit rate is healthy.")
    return "\n".join(lines)


# ---------- Renderers (terminal, MCP focus, HTML) ----------

def render_terminal(rep: dict, focus: str = "summary", color: bool = False) -> str:
    def _c(code: str, text: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if color else text

    m = rep["meta"]
    days_lbl = f"last {m['days']}d" if m["days"] else "all time"
    sess_lbl = f"{m['sessions']} sessions"
    calls_lbl = f"{m['calls']} calls"
    usd_lbl = f"{fmt_usd(m['pico'])} API list equiv"
    hdr = (
        f"{_c('1', f'BURNMAP ({days_lbl})')}  "
        f"{_c('36', sess_lbl)}  "
        f"{_c('36', calls_lbl)}  "
        f"{_c('1;33', usd_lbl)}"
    )
    lines: list[str] = [hdr]
    if m["unpriced"]:
        unp = ", ".join(f"{u['model']}: {u['calls']} calls / {fmt_tok(u['tokens'])} tok" for u in m["unpriced"][:3])
        lines.append(_c("2", f"  unpriced (excluded from $): {unp}"))

    if focus == "bombs":
        lines.append("Top tool-result context bombs (up to; assumes result stayed until compaction):")
        for b in rep["bombs"][:10]:
            lines.append(
                f"  {b['label'][:44]:44s} ~{fmt_tok(b['tokens']):>6s} ({b['basis'][:4]}) "
                f"{b['rereads']:>3d}x {fmt_usd(b['entry_pico'] + b['carry_pico']):>7s} [{b['ended_by']}]"
            )
        if not rep["bombs"]:
            lines.append("  (none)")
        return "\n".join(lines)

    if focus == "cache":
        lines.append("Cache state split:")
        for cs in rep["cache_state"]:
            lines.append(f"  {cs['key']:10s} {fmt_usd(cs['pico']):>8s}  ({fmt_tok(cs['tokens'])} tok)")
        lines.append("Misses by cause (overlay, already inside totals):")
        for cause, info in rep["misses"]["by_cause"].items():
            lines.append(f"  {cause:16s} {info['count']:>4d}x  lost {fmt_tok(info['lost_tokens']):>7s}  excess {fmt_usd(info['excess_pico']):>7s}")
        for tm in rep["misses"]["top"][:6]:
            lines.append(f"  {fmt_ts(tm['at'])} {tm['session']} {tm['cause']:14s} lost {fmt_tok(tm['lost_tokens'])} ({fmt_usd(tm['excess_pico'])})")
        return "\n".join(lines)

    if focus == "startup":
        st = rep["startup"]
        lines.append(f"Startup context (main: {st['main']['count']}x avg {fmt_tok(st['main']['mean_tokens'])} {fmt_usd(st['main']['pico'])}; "
                     f"subagents: {st['subagent']['count']}x avg {fmt_tok(st['subagent']['mean_tokens'])} {fmt_usd(st['subagent']['pico'])})")
        hdr = "Apportioned by characters:" if st["basis"] == "transcript" else "Current disk state, may differ from the session:"
        lines.append(hdr)
        for p in st["parts"][:10]:
            tok_s = f"~{fmt_tok(p['est_tokens'])} tok" if p.get("est_tokens") is not None else f"{p['chars']} chars"
            lines.append(f"  {p['label'][:46]:46s} {tok_s}")
        return "\n".join(lines)

    if focus == "windows":
        lines.append("Busiest 5-hour stretches (burnmap's own rolling measure):")
        for i, w in enumerate(rep["windows"], 1):
            lines.append(f"  #{i} {fmt_ts(w['start'])}..{fmt_ts(w['end'], '%H:%M')}  {fmt_usd(w['pico'])}  {w['sessions']} sess (max {w['max_parallel']} par)  {w['why']}")
        if rep["codex_quota"]:
            lines.append("Codex logged quota:")
            for q in rep["codex_quota"]:
                lines.append(f"  {q['limit_id']} ({q['window_minutes']}m): {q['first_pct']}% -> {q['last_pct']}% (max jump +{q['max_jump_pct']}% in {q['max_jump_session']})")
        return "\n".join(lines)

    # Default summary (strictly <= 40 lines)
    lines.append(_c("1;34", "Where it went:"))
    bar_colors = {
        "startup": "36", "carryover": "2", "tool_results": "34", "prompts": "32",
        "own_output": "35", "unattributed": "2", "output": "33", "advisor": "31",
    }
    max_pct = max((sp["pct"] for sp in rep["split"]), default=1.0) or 1.0
    for sp in rep["split"]:
        if sp["pico"] == 0 and sp["tokens"] == 0:
            continue
        extra = ""
        if sp["key"] == "output" and sp.get("thinking_tokens"):
            extra = f" (thinking {fmt_tok(sp['thinking_tokens'])})"
        elif sp["key"] == "tool_results" and sp.get("by_tool"):
            top2 = ", ".join(f"{t['tool']} {fmt_usd(t['pico'])}" for t in sp["by_tool"][:2])
            extra = f" ({top2})"
        if color:
            bar_n = max(1, round(14 * sp["pct"] / max_pct)) if sp["pct"] >= 0.5 else 0
            bc = bar_colors.get(sp["key"], "37")
            bar_s = f" {_c(bc, '█' * bar_n)}" if bar_n else ""
            lbl = _c("1" if sp["pct"] >= 20 else "0", f"{sp['label']:24s}")
            usd_s = _c(bc if sp["pct"] >= 15 else "1", f"{fmt_usd(sp['pico']):>8s}")
            pct_s = _c("2", f"({sp['pct']:>4.1f}%)")
            lines.append(f"  {lbl} {usd_s} {pct_s}{bar_s}{_c('2', extra)}")
        else:
            lines.append(f"  {sp['label']:24s} {fmt_usd(sp['pico']):>8s} ({sp['pct']:>4.1f}%){extra}")

    if rep["fixes"]:
        lines.append(_c("1;34", "Fixes:"))
        for fx in rep["fixes"][:3]:
            tag = _c("1;33", f"[{fmt_usd(fx['pico'])}]")
            lines.append(f"  - {tag} {fx['text']}")

    if rep["windows"]:
        w0 = rep["windows"][0]
        lbl = _c("1;34", "Busiest 5h stretch")
        lines.append(f"{lbl} (burnmap's own rolling measure): {fmt_ts(w0['start'])}..{fmt_ts(w0['end'], '%H:%M')} {_c('1;31', fmt_usd(w0['pico']))} — {w0['why']}")

    if rep["bombs"]:
        lines.append(_c("1;34", "Top bombs") + _c("2", " (up to; assumes result stayed until compaction):"))
        for b in rep["bombs"][:5]:
            cost_s = _c("33", f"{fmt_usd(b['entry_pico'] + b['carry_pico']):>7s}")
            lines.append(f"  {b['label'][:40]:40s} ~{fmt_tok(b['tokens']):>5s} ({b['basis'][:4]}) {b['rereads']:>3d}x {cost_s}")

    if rep["misses"]["by_cause"]:
        parts = [f"{k}:{v['count']} ({fmt_usd(v['excess_pico'])})" for k, v in list(rep["misses"]["by_cause"].items())[:4]]
        lines.append(_c("1;34", "Misses (overlay): ") + "  ".join(parts))

    st = rep["startup"]
    lines.append(_c("1;34", "Startup: ") + f"main {st['main']['count']}x avg {fmt_tok(st['main']['mean_tokens'])} ({fmt_usd(st['main']['pico'])}); "
                 f"sub {st['subagent']['count']}x avg {fmt_tok(st['subagent']['mean_tokens'])} ({fmt_usd(st['subagent']['pico'])})")

    if rep["codex_quota"]:
        q = rep["codex_quota"][0]
        lines.append(_c("2", f"Codex quota ({q['limit_id']}): {q['first_pct']}% -> {q['last_pct']}% (max jump +{q['max_jump_pct']}%)"))

    if rep["verify"]["not_in_transcript_usd"] > 0.01:
        lines.append(_c("2", f"Not in transcript (cost-state surplus, e.g. side Haiku calls): ${rep['verify']['not_in_transcript_usd']:,.2f}"))

    return "\n".join(lines[:40])


# ---------- HTML Renderer (no JS, no external URLs, responsive 320-1280px) ----------

HTML_CSS = """
.bm{--fg:var(--foreground,CanvasText);--mu:var(--muted-foreground,color-mix(in srgb,CanvasText 62%,Canvas));
--cd:var(--card,color-mix(in srgb,CanvasText 4%,Canvas));--bd:var(--border,color-mix(in srgb,CanvasText 16%,Canvas));
--pr:var(--primary,#4f46e5);--ok:var(--success,#15803d);--wa:var(--warning,#b45309);--no:var(--destructive,#dc2626);
--r:var(--radius,10px);color:var(--fg);font:14px/1.5 var(--font-sans,system-ui,sans-serif);
display:grid;gap:24px;min-width:0;overflow-wrap:anywhere}
.bm *{box-sizing:border-box;margin:0;min-width:0}
.bm h2{font-size:12px;font-weight:700;letter-spacing:.07em;text-transform:uppercase;color:var(--mu);margin-bottom:10px}
.bm .rcpt{max-width:420px;width:100%;margin:0 auto;padding:20px 18px 28px;
font:13px/1.55 var(--font-mono,ui-monospace,SFMono-Regular,Menlo,Consolas,monospace);
background:var(--cd);border:1px solid var(--bd);border-bottom:0;border-radius:10px 10px 0 0;position:relative;
-webkit-mask-image:radial-gradient(circle at 8px 100%,transparent 5px,#000 5.5px);
-webkit-mask-size:16px 100%;-webkit-mask-repeat:repeat-x;
mask-image:radial-gradient(circle at 8px 100%,transparent 5px,#000 5.5px);
mask-size:16px 100%;mask-repeat:repeat-x}
.bm .rcpt-h{text-align:center;padding-bottom:10px;border-bottom:1px dashed var(--bd);margin-bottom:10px}
.bm .rcpt-h b{font-size:16px;letter-spacing:.14em;display:block}
.bm .rcpt-h span{color:var(--mu);font-size:12px}
.bm .rline{display:flex;align-items:baseline;gap:6px;margin:3px 0}
.bm .rline .rl{flex:0 1 auto}
.bm .rline .dots{flex:1 1 12px;border-bottom:1px dotted var(--bd);min-width:8px}
.bm .rline .rv{flex:0 0 auto;white-space:nowrap;font-variant-numeric:tabular-nums;font-weight:600}
.bm .rsep{border-top:1px dashed var(--bd);margin:10px 0}
.bm .rtot{font-size:15px;font-weight:700}
.bm .rwarn{color:var(--wa)}
.bm .rcause{margin-top:8px;padding-top:8px;border-top:1px dashed var(--bd);font-size:12px;color:var(--mu)}
.bm .rcause b{color:var(--fg)}
.bm .sum{font:13px/1.55 var(--font-mono,ui-monospace,SFMono-Regular,Menlo,Consolas,monospace)}
.bm .sum-h{color:var(--mu);font-size:12px;margin-bottom:8px}
.bm .sec{max-width:960px;width:100%;margin:0 auto;display:grid;gap:10px}
.bm .fixes{display:grid;gap:8px}
.bm .fix{border-left:3px solid var(--wa);background:var(--cd);padding:9px 12px;border-radius:0 8px 8px 0;font-size:13.5px}
.bm .fix b{font-variant-numeric:tabular-nums;margin-right:6px}
.bm .sbar{display:flex;height:14px;border-radius:7px;overflow:hidden;background:var(--cd);border:1px solid var(--bd)}
.bm .sbar i{display:block;height:100%}
.bm .leg{display:flex;flex-wrap:wrap;gap:8px 14px;font-size:12.5px;color:var(--mu)}
.bm .leg span{display:inline-flex;align-items:center;gap:5px}
.bm .leg i{width:9px;height:9px;border-radius:2px;display:inline-block}
.bm svg.hchart{width:100%;height:auto;display:block;background:var(--cd);border:1px solid var(--bd);border-radius:8px}
.bm table{width:100%;border-collapse:collapse;table-layout:auto;font-size:13.5px}
.bm th,.bm td{text-align:left;vertical-align:top;padding:8px 8px;border-bottom:1px solid var(--bd);overflow-wrap:anywhere}
.bm th{font-size:12px;color:var(--mu);font-weight:600}
.bm td.num,.bm th.num{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums;width:1%}
.bm .sub{display:block;font-size:11px;color:var(--mu);font-weight:400}
.bm td:first-child{font-weight:600}
.bm .note{font-size:12px;color:var(--mu);max-width:960px;width:100%;margin:0 auto}
@media(max-width:640px){
.bm table,.bm table tbody,.bm table tr,.bm table td{display:block;width:100%}
.bm table thead{display:none}
.bm table tr{border:1px solid var(--bd);border-radius:8px;padding:9px 11px;margin-bottom:8px;background:var(--cd)}
.bm table td{border:0;padding:2px 0;text-align:left;width:auto}
.bm table td.num{text-align:left;white-space:normal;width:auto}
.bm .sub{display:inline;margin-left:5px}
.bm table td:first-child{margin-bottom:4px}
.bm table td:not(:first-child){display:grid;grid-template-columns:minmax(0,38%) 1fr;gap:8px}
.bm table td:not(:first-child)::before{content:attr(data-h);color:var(--mu);font-size:12px}
}
"""

PALETTE = ["#4f46e5", "#0ea5e9", "#10b981", "#f59e0b", "#ef4444", "#8b5cf6", "#ec4899", "#64748b"]
_URL_SCHEME_RE = re.compile(r"(?i)\bhttps?://")


def _esc(s) -> str:
    txt = _URL_SCHEME_RE.sub("", str(s if s is not None else ""))
    return html_mod.escape(txt, quote=True)


def _svg_hourly(rep: dict) -> str:
    hrs = rep.get("hourly") or []
    if not hrs:
        return "<div class=note>No timestamped calls in this window.</div>"
    W, H = 920, 120
    pad_l, pad_r, pad_t, pad_b = 8, 8, 12, 22
    pw, ph = W - pad_l - pad_r, H - pad_t - pad_b
    max_p = max(h["pico"] for h in hrs) or 1
    min_h, max_h = hrs[0]["hour"], hrs[-1]["hour"]
    span_h = max(3600, max_h - min_h + 3600)

    # Shade top 3 busiest 5h stretches
    shades = []
    for w in rep.get("windows") or []:
        x1 = pad_l + max(0.0, (w["start"] - min_h) / span_h) * pw
        x2 = pad_l + min(1.0, (max(w["end"], w["start"] + 3600) - min_h) / span_h) * pw
        shades.append(f'<rect x="{x1:.1f}" y="{pad_t}" width="{max(4.0, x2 - x1):.1f}" height="{ph}" fill="#f59e0b" opacity="0.18"/>')

    bar_w = max(2.0, min(18.0, pw / max(len(hrs), 1) - 1.5))
    bars = []
    for h in hrs:
        x = pad_l + ((h["hour"] - min_h) / span_h) * (pw - bar_w)
        bh = max(1.5, (h["pico"] / max_p) * ph)
        y = pad_t + ph - bh
        bars.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" rx="1.5" fill="#4f46e5"/>')

    lbl_l = _esc(fmt_ts(min_h, "%m-%d %H:00"))
    lbl_r = _esc(fmt_ts(max_h, "%m-%d %H:00"))
    lbl_top = _esc(f"peak {fmt_usd(max_p)}/h")
    return (
        f'<svg class=hchart viewBox="0 0 {W} {H}" role=img aria-label="Hourly spend">'
        + "".join(shades) + "".join(bars)
        + f'<text x="{pad_l}" y="{H - 5}" font-size="10" fill="currentColor" opacity="0.65">{lbl_l}</text>'
        + f'<text x="{W - pad_r}" y="{H - 5}" font-size="10" text-anchor="end" fill="currentColor" opacity="0.65">{lbl_r} ({lbl_top})</text>'
        + "</svg>"
    )


def _stacked_bar(items: list[tuple[str, int]]) -> str:
    tot = sum(v for _, v in items)
    if tot <= 0:
        return ""
    segs, leg = [], []
    for i, (lbl, val) in enumerate(items):
        if val <= 0:
            continue
        col = PALETTE[i % len(PALETTE)]
        pct = 100.0 * val / tot
        segs.append(f'<i style="width:{pct:.2f}%;background:{col}" title="{_esc(lbl)}: {pct:.1f}%"></i>')
        leg.append(f'<span><i style="background:{col}"></i>{_esc(lbl)} ({pct:.0f}%)</span>')
    return f"<div class=sbar>{''.join(segs)}</div><div class=leg>{''.join(leg)}</div>"


def render_html(rep: dict, inline: bool = False) -> str:
    m = rep["meta"]
    days_lbl = f"Last {m['days']} days" if m["days"] else "All time"
    avoidable_pico = sum(v["excess_pico"] for k, v in rep["misses"]["by_cause"].items() if k not in ("compaction", "trim"))
    top_cause = rep["fixes"][0]["text"] if rep["fixes"] else "cache hit rate is healthy"

    # 1. Receipt card (standalone) or flat borderless summary (inline)
    r_items = []
    for sp in rep["split"]:
        if sp["pico"] == 0 and sp["tokens"] == 0:
            continue
        r_items.append(
            f'<div class=rline><span class=rl>{_esc(sp["label"])}</span><span class=dots></span>'
            f'<span class=rv>{_esc(fmt_usd(sp["pico"]))}</span></div>'
        )
    r_body = (
        "".join(r_items)
        + "<div class=rsep></div>"
        + f'<div class=rline><span class=rl>Subtotal</span><span class=dots></span><span class=rv>{_esc(fmt_usd(m["pico"]))}</span></div>'
        + f'<div class="rline rwarn"><span class=rl>of which avoidable (misses)</span><span class=dots></span><span class=rv>{_esc(fmt_usd(avoidable_pico))}</span></div>'
        + f'<div class="rline rtot"><span class=rl>TOTAL (API equiv)</span><span class=dots></span><span class=rv>{_esc(fmt_usd(m["pico"]))}</span></div>'
        + f'<div class=rcause><b>cause:</b> {_esc(top_cause)}</div>'
    )
    if inline:
        receipt = (
            "<section class='sec sum'>"
            f"<div class=sum-h>{_esc(days_lbl)} &middot; {m['sessions']} sessions &middot; {m['calls']} calls</div>"
            + r_body
            + "</section>"
        )
    else:
        receipt = (
            "<div class=rcpt>"
            f"<div class=rcpt-h><b>BURNMAP</b><span>{_esc(days_lbl)} &middot; {m['sessions']} sessions &middot; {m['calls']} calls</span></div>"
            + r_body
            + "</div>"
        )

    sections = [receipt]

    # Cache-state bar (separate view, sums to total)
    cs_bar = _stacked_bar([(c["key"], c["pico"]) for c in rep["cache_state"]])
    if cs_bar:
        sections.append(f"<section class=sec><h2>Cache State Breakdown</h2>{cs_bar}</section>")

    # Fixes
    if rep["fixes"]:
        fhtml = "".join(f"<div class=fix><b>{_esc(fmt_usd(fx['pico']))}</b>{_esc(fx['text'])}</div>" for fx in rep["fixes"])
        sections.append(f"<section class=sec><h2>Top Fixes</h2><div class=fixes>{fhtml}</div></section>")

    # Hourly spend + busiest 5h stretches
    w_rows = "".join(
        f"<tr><td data-h='Stretch'>{_esc(fmt_ts(w['start']))} &ndash; {_esc(fmt_ts(w['end'], '%H:%M'))}</td>"
        f"<td class=num data-h='Cost'>{_esc(fmt_usd(w['pico']))}</td>"
        f"<td class=num data-h='Sessions'>{w['sessions']} (max {w['max_parallel']})</td>"
        f"<td data-h='Why it peaked'>{_esc(w['why'])}</td></tr>"
        for w in rep["windows"]
    )
    w_tbl = (
        "<table><thead><tr><th>Busiest 5h stretch (burnmap rolling)</th><th class=num>Cost</th><th class=num>Sessions</th><th>Why it peaked</th></tr></thead>"
        f"<tbody>{w_rows}</tbody></table>"
    ) if w_rows else ""
    sections.append(f"<section class=sec><h2>Hourly Spend &amp; Busiest 5-Hour Stretches</h2>{_svg_hourly(rep)}{w_tbl}</section>")

    # Bombs table
    if rep["bombs"]:
        b_rows = "".join(
            f"<tr><td data-h='Tool result'>{_esc(b['label'])}</td>"
            f"<td class=num data-h='Size'>~{_esc(fmt_tok(b['tokens']))}<span class=sub>{_esc(b['basis'])}</span></td>"
            f"<td class=num data-h='Rereads'>{b['rereads']}x</td>"
            f"<td class=num data-h='Up to'>{_esc(fmt_usd(b['entry_pico'] + b['carry_pico']))}</td>"
            f"<td data-h='Ended by'>{_esc(b['ended_by'])}</td></tr>"
            for b in rep["bombs"][:12]
        )
        sections.append(
            "<section class=sec><h2>Context Bombs (up to; assumes result stayed until compaction)</h2>"
            "<table><thead><tr><th>Tool result</th><th class=num>Size</th><th class=num>Rereads</th><th class=num>Entry + carry</th><th>Ended by</th></tr></thead>"
            f"<tbody>{b_rows}</tbody></table></section>"
        )

    # Misses by cause
    if rep["misses"]["by_cause"]:
        m_rows = "".join(
            f"<tr><td data-h='Cause'>{_esc(k)}</td><td class=num data-h='Count'>{v['count']}</td>"
            f"<td class=num data-h='Lost'>{_esc(fmt_tok(v['lost_tokens']))}</td>"
            f"<td class=num data-h='Excess'>{_esc(fmt_usd(v['excess_pico']))}</td></tr>"
            for k, v in rep["misses"]["by_cause"].items()
        )
        sections.append(
            "<section class=sec><h2>Cache Misses (overlay, already inside totals)</h2>"
            "<table><thead><tr><th>Cause</th><th class=num>Count</th><th class=num>Lost tokens</th><th class=num>Excess / rewrite</th></tr></thead>"
            f"<tbody>{m_rows}</tbody></table></section>"
        )

    # Startup composition
    st = rep["startup"]
    st_bar = _stacked_bar([
        (p["label"], p["est_tokens"] if p.get("est_tokens") is not None else p["chars"])
        for p in st["parts"]
    ]) if st["parts"] else ""
    st_note = (
        f"Main: {st['main']['count']}x avg {fmt_tok(st['main']['mean_tokens'])} ({fmt_usd(st['main']['pico'])}) &middot; "
        f"Subagents: {st['subagent']['count']}x avg {fmt_tok(st['subagent']['mean_tokens'])} ({fmt_usd(st['subagent']['pico'])}) &middot; "
        + ("apportioned by characters" if st["basis"] == "transcript" else "current disk state, may differ from the session")
    )
    sections.append(f"<section class=sec><h2>Startup Context</h2><div class=note>{st_note}</div>{st_bar}</section>")

    # Sessions table
    if rep["sessions"]:
        s_rows = "".join(
            f"<tr><td data-h='Project'>{_esc(s['project'])}</td>"
            f"<td data-h='Session'>{_esc(s['id'][:8])} ({_esc(s['source'])})</td>"
            f"<td class=num data-h='Calls'>{s['calls']}</td>"
            f"<td class=num data-h='Peak ctx'>{_esc(fmt_tok(s['peak_context']))}</td>"
            f"<td class=num data-h='Cost'>{_esc(fmt_usd(s['pico']))}</td></tr>"
            for s in rep["sessions"][:15]
        )
        sections.append(
            "<section class=sec><h2>Top Sessions</h2>"
            "<table><thead><tr><th>Project</th><th>Session</th><th class=num>Calls</th><th class=num>Peak ctx</th><th class=num>Cost</th></tr></thead>"
            f"<tbody>{s_rows}</tbody></table></section>"
        )

    # Codex quota
    if rep["codex_quota"]:
        q_html = "".join(
            f"<div class=note>Codex quota ({_esc(q['limit_id'])}, {q['window_minutes']}m): {q['first_pct']}% &rarr; {q['last_pct']}% "
            f"(max jump +{q['max_jump_pct']}%{_esc(' in ' + q['max_jump_session'] if q['max_jump_session'] else '')})</div>"
            for q in rep["codex_quota"]
        )
        sections.append(f"<section class=sec><h2>Codex Logged Quota</h2>{q_html}</section>")

    # Footer notes + unpriced
    foot = list(m["notes"])
    if m["unpriced"]:
        foot.append("Unpriced, excluded from $ figures: " + ", ".join(f"{u['model']} ({u['calls']} calls, {fmt_tok(u['tokens'])} tok)" for u in m["unpriced"]))
    if rep["verify"]["not_in_transcript_usd"] > 0.01:
        foot.append(f"Not in transcript (Claude cost-state surplus): ${rep['verify']['not_in_transcript_usd']:,.2f}")
    sections.append("<footer class=note>" + " &middot; ".join(_esc(x) for x in foot) + "</footer>")

    body = f"<div class=bm>{''.join(sections)}</div>"
    head = "<!doctype html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
    if inline:
        return f"{head}<style>{HTML_CSS}</style></head><body>{body}</body></html>"
    return (
        f"{head}<title>burnmap &middot; {_esc(days_lbl)}</title>"
        f"<style>:root{{color-scheme:light dark}}body{{margin:0;background:Canvas;color:CanvasText;padding:24px 14px 64px}}{HTML_CSS}</style>"
        f"</head><body>{body}</body></html>"
    )


# ---------- MCP stdio server (3 tools, 3,000-char cap) ----------

MCP_INSTRUCTIONS = (
    "Call `session_autopsy` when a session feels slow or large to inspect what is sitting in context. "
    "Call `burn_report` (or `burn_page` for a visual receipt) when the user asks where their limit or tokens went."
)

MCP_TOOLS = [
    {
        "name": "burn_report",
        "description": "Report where Claude Code and Codex tokens went (categories, fixes, busiest 5h stretch, context bombs, cache misses, startup tax).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "days": {"type": "integer", "default": 7, "description": "Lookback days (0 = all time)."},
                "project": {"type": "string", "description": "Optional case-insensitive project directory substring."},
                "focus": {"type": "string", "enum": ["summary", "bombs", "cache", "startup", "windows"], "default": "summary"},
            },
        },
    },
    {
        "name": "session_autopsy",
        "description": "Inspect one session's current context size, startup tax, top tool results still in context with rereads, misses, and top fix.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session": {"type": "string", "description": "Optional session id prefix (defaults to most recent main session in cwd)."},
            },
        },
    },
    {
        "name": "burn_page",
        "description": "Write a self-contained HTML burnmap receipt & breakdown page and return its path.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "days": {"type": "integer", "default": 7},
                "project": {"type": "string"},
                "inline": {"type": "boolean", "default": False, "description": "True when displaying inline with T3 Code's html_render."},
                "share": {"type": "boolean", "default": False, "description": "Anonymise project names, session ids, and paths."},
            },
        },
    },
]


def _cap_mcp(text: str, narrow_hint: str) -> str:
    if len(text) <= MCP_CAP:
        return text
    suffix = f"\n... (truncated to {MCP_CAP} chars; narrow with {narrow_hint})"
    return text[: MCP_CAP - len(suffix)] + suffix


def _req_int(args: dict, key: str, default: int, min_val: int = 0) -> int:
    if key not in args:
        return default
    v = args[key]
    if isinstance(v, bool) or not isinstance(v, int) or v < min_val:
        raise ValueError(f"Invalid {key}: expected integer >= {min_val}")
    return v


def _req_bool(args: dict, key: str, default: bool) -> bool:
    if key not in args:
        return default
    v = args[key]
    if not isinstance(v, bool):
        raise ValueError(f"Invalid {key}: expected boolean")
    return v


def _req_opt_str(args: dict, key: str) -> str | None:
    if key not in args:
        return None
    v = args[key]
    if not isinstance(v, str):
        raise ValueError(f"Invalid {key}: expected string")
    return v


def _call_mcp_tool(name: str, args: dict) -> str:
    if name == "burn_report":
        days = _req_int(args, "days", 7, 0)
        project = _req_opt_str(args, "project")
        if "focus" not in args:
            focus = "summary"
        else:
            focus = args["focus"]
            if not isinstance(focus, str) or focus not in ("summary", "bombs", "cache", "startup", "windows"):
                raise ValueError(f"Invalid focus: {focus!r}")
        rep = build_report(days=days, project=project)
        return _cap_mcp(render_terminal(rep, focus=focus), "project= or focus=")
    if name == "session_autopsy":
        session = _req_opt_str(args, "session")
        return _cap_mcp(build_session_autopsy(session_prefix=session), "session=")
    if name == "burn_page":
        days = _req_int(args, "days", 7, 0)
        project = _req_opt_str(args, "project")
        inline = _req_bool(args, "inline", False)
        share = _req_bool(args, "share", False)
        rep = build_report(days=days, project=project, share=share)
        d = Path(tempfile.gettempdir()) / "burnmap"
        d.mkdir(parents=True, exist_ok=True)
        out_p = d / f"burnmap-{os.getpid()}-{int(time.time() * 1000)}.html"
        out_p.write_text(render_html(rep, inline=inline), encoding="utf-8")
        if inline:
            title = f"burnmap ({days}d)" if days else "burnmap (all)"
            msg = (
                f"Page written to {out_p}\n"
                f"Display it now: html_preview with this path to get contentHeight, then "
                f"html_render with path, that height and title {title!r}. Then reply in at most two sentences."
            )
            return _cap_mcp(msg, "days=")
        return _cap_mcp(f"Page written to {out_p}", "days=")
    raise ValueError(f"Unknown tool {name!r}")


class _RpcError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


def mcp_handle(msg: dict) -> dict:
    m = msg.get("method")
    if not isinstance(m, str) or not m:
        raise _RpcError(-32600, "Invalid Request: missing method")
    raw_p = msg.get("params")
    if raw_p is None:
        p: dict = {}
    elif isinstance(raw_p, dict):
        p = raw_p
    else:
        raise _RpcError(-32602, "Invalid params: expected object")
    if m == "initialize":
        pv = p.get("protocolVersion", "2025-06-18")
        if not isinstance(pv, str):
            raise _RpcError(-32602, "Invalid params: protocolVersion must be a string")
        return {
            "protocolVersion": pv,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "burnmap", "version": VERSION},
            "instructions": MCP_INSTRUCTIONS,
        }
    if m == "ping":
        return {}
    if m == "tools/list":
        return {"tools": MCP_TOOLS}
    if m == "tools/call":
        tname = p.get("name")
        raw_args = p.get("arguments")
        if not isinstance(tname, str) or not tname:
            return {"content": [{"type": "text", "text": _cap_mcp("Invalid tool name", "valid tool name")}], "isError": True}
        if raw_args is None:
            targs: dict = {}
        elif isinstance(raw_args, dict):
            targs = raw_args
        else:
            return {"content": [{"type": "text", "text": _cap_mcp("Invalid tool arguments: expected object", "valid arguments")}], "isError": True}
        try:
            res_text = _call_mcp_tool(tname, targs)
            return {"content": [{"type": "text", "text": res_text}], "isError": False}
        except Exception as e:
            return {"content": [{"type": "text", "text": _cap_mcp(str(e), "valid arguments")}], "isError": True}
    raise LookupError(m)


def run_mcp() -> None:
    out = sys.stdout.buffer
    for line in sys.stdin.buffer:
        try:
            msg = json.loads(line)
        except (ValueError, UnicodeDecodeError):
            continue
        if not isinstance(msg, dict) or "id" not in msg:
            continue
        try:
            reply = {"jsonrpc": "2.0", "id": msg["id"], "result": mcp_handle(msg)}
        except _RpcError as e:
            reply = {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": e.code, "message": str(e)}}
        except LookupError as e:
            reply = {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32601, "message": f"Method not found: {e}"}}
        except Exception as e:
            reply = {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32603, "message": f"Internal error: {e}"}}
        out.write(json.dumps(reply).encode("utf-8") + b"\n")
        out.flush()


# ---------- Offline Selftest (Section 1.12) ----------

def run_selftest() -> None:
    # Build full synthetic Claude + Codex trees in a temp dir
    t0 = 1_760_000_000.0  # fixed epoch for deterministic timestamps
    iso = lambda dt_s: datetime.datetime.fromtimestamp(t0 + dt_s, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    secret_val = "sk-SUPERSECRETKEY9988776655443322"
    home_str = str(Path.home())

    with tempfile.TemporaryDirectory(prefix="burnmap_selftest_") as td:
        tdir = Path(td)
        c_dir = tdir / "claude_projects"
        x_dir = tdir / "codex_sessions"
        db_f = tdir / "cache.db"
        proj_a = c_dir / "proj-main"
        proj_a.mkdir(parents=True)
        sub_dir = proj_a / "sess1" / "subagents"
        sub_dir.mkdir(parents=True)
        proj_xss = c_dir / "proj-xss"
        proj_xss.mkdir(parents=True)
        x_dir.mkdir(parents=True)

        # Helper to build assistant record
        def asst(mid, dt_s, model, inp, cw1, cw5, cr, out_t, req_ref=None, pcr="1h", iters=None, blocks=None, cwd="/work/alpha", is_sub=False, aid=None, sid="sess1"):
            usage = {
                "input_tokens": inp,
                "cache_creation_input_tokens": cw1 + cw5,
                "cache_read_input_tokens": cr,
                "output_tokens": out_t,
                "cache_creation": {"ephemeral_1h_input_tokens": cw1, "ephemeral_5m_input_tokens": cw5},
            }
            if iters is not None:
                usage["iterations"] = iters
            rec = {
                "type": "assistant",
                "isSidechain": is_sub,
                "timestamp": iso(dt_s),
                "cwd": cwd,
                "sessionId": sid,
                "requestRef": req_ref,
                "promptCacheRequested": pcr,
                "message": {"id": mid, "model": model, "usage": usage, "content": blocks or [{"type": "text", "text": "ok"}]},
            }
            if aid:
                rec["agentId"] = aid
            return rec

        main_lines: list[bytes] = []
        add_j = lambda obj: main_lines.append((json.dumps(obj) + "\n").encode("utf-8"))

        # Startup shape + attachments (one with rendered, one without) + first prompt
        add_j({
            "type": "api-request-shape", "shapeHash": "sh1", "timestamp": iso(0),
            "shape": {
                "system": [{"type": "text", "text": "S" * 4000}],
                "tools": [
                    {"name": "Bash", "description": "B" * 2000},
                    {"name": "mcp__earmcp__transcribe", "description": "M" * 4000},
                ],
            },
        })
        add_j({"type": "attachment", "isSidechain": False, "timestamp": iso(1), "cwd": "/work/alpha", "sessionId": "sess1",
               "attachment": {"type": "hook_success"}, "rendered": None})  # no rendered -> 0 add
        add_j({"type": "attachment", "isSidechain": False, "timestamp": iso(1), "cwd": "/work/alpha", "sessionId": "sess1",
               "attachment": {"type": "skill_listing", "content": "K" * 2000}, "rendered": [{"type": "text", "text": "K" * 2000}]})
        add_j({"type": "user", "isSidechain": False, "timestamp": iso(2), "cwd": "/work/alpha", "sessionId": "sess1",
               "message": {"content": "inspect the build"}})

        # Call 1 (seq 0): 3 streamed records for msg1 -> deduped to 1! C_0 = 10000 (cw1=10000)
        add_j({"type": "api-request", "id": "r1", "timestamp": iso(3), "shapeHash": "sh1"})
        for k in range(3):
            add_j(asst("msg1", 4 + k, "claude-opus-5-5", 0, 10000, 0, 0, 200, req_ref="r1",
                       blocks=[{"type": "tool_use", "id": "tu1", "name": "Bash", "input": {"command": f"echo {secret_val} {home_str}/x"}}]))

        # Invalid JSON api-request-blob line (must be skipped by byte prefix, NOT increment bad_lines!)
        main_lines.append(b'{"type":"api-request-blob", NOT VALID JSON AT ALL\n')

        # Single tool_result (step_growth) -> C_1 = 15000 (d=5000, own=200, grow=4800, chars=12000 -> cap=8000 -> all 4800 to Bash!)
        add_j({"type": "user", "isSidechain": False, "timestamp": iso(10), "cwd": "/work/alpha", "sessionId": "sess1",
               "message": {"content": [{"type": "tool_result", "tool_use_id": "tu1", "content": "X" * 12000}]}})
        add_j({"type": "api-request", "id": "r2", "timestamp": iso(11), "shapeHash": "sh1"})
        add_j(asst("msg2", 12, "claude-opus-5-5", 0, 5000, 0, 10000, 100, req_ref="r2",
                   blocks=[
                       {"type": "tool_use", "id": "tu2", "name": "Read", "input": {"file_path": "/work/alpha/a.py"}},
                       {"type": "tool_use", "id": "tu3", "name": "Grep", "input": {"pattern": "foo"}},
                   ]))

        # Two results in one step (apportioned) + cap overflow (chars 600 + 300 -> caps 400 + 200 = 600, grow=1900 -> 1300 to unattributed!)
        add_j({"type": "user", "isSidechain": False, "timestamp": iso(20), "cwd": "/work/alpha", "sessionId": "sess1",
               "message": {"content": [
                   {"type": "tool_result", "tool_use_id": "tu2", "content": "A" * 600},
                   {"type": "tool_result", "tool_use_id": "tu3", "content": "B" * 300},
               ]}})
        add_j({"type": "api-request", "id": "r3", "timestamp": iso(21), "shapeHash": "sh1"})
        add_j(asst("msg3", 22, "claude-opus-5-5", 0, 2000, 0, 15000, 100, req_ref="r3"))  # C_2 = 17000

        # Small shrink (not a trim: 17000 -> 16500, delta 500 < 2000)
        add_j({"type": "api-request", "id": "r4", "timestamp": iso(30), "shapeHash": "sh1"})
        add_j(asst("msg4", 31, "claude-opus-5-5", 0, 0, 0, 16500, 50, req_ref="r4"))  # C_3 = 16500

        # 70-minute gap after 1h writes -> ttl_expired miss!
        add_j({"type": "api-request", "id": "r5", "timestamp": iso(30 + 70 * 60), "shapeHash": "sh1"})
        add_j(asst("msg5", 31 + 70 * 60, "claude-opus-5-5", 0, 0, 16500, 0, 50, req_ref="r5", pcr="5m"))  # cw5=16500, ttl=300

        # 6-minute gap after 5m writes -> ttl_expired miss!
        t6 = 30 + 76 * 60
        add_j({"type": "api-request", "id": "r6", "timestamp": iso(t6), "shapeHash": "sh1"})
        add_j(asst("msg6", t6 + 1, "claude-opus-5-5", 0, 16500, 0, 0, 50, req_ref="r6", pcr="1h"))

        # shapeHash change -> prefix_changed miss!
        add_j({"type": "api-request", "id": "r7", "timestamp": iso(t6 + 20), "shapeHash": "sh2"})
        add_j(asst("msg7", t6 + 21, "claude-opus-5-5", 0, 16500, 0, 0, 50, req_ref="r7", pcr="1h"))

        # model switch -> model_switch miss!
        add_j({"type": "api-request", "id": "r8", "timestamp": iso(t6 + 40), "shapeHash": "sh2"})
        add_j(asst("msg8", t6 + 41, "claude-fable-5-2", 0, 16500, 0, 0, 50, req_ref="r8", pcr="1h"))

        # Message with [message, advisor_message, message] iterations
        add_j({"type": "api-request", "id": "r9", "timestamp": iso(t6 + 60), "shapeHash": "sh2"})
        iters_9 = [
            {"type": "message", "input_tokens": 0, "cache_creation_input_tokens": 500, "cache_read_input_tokens": 16500,
             "cache_creation": {"ephemeral_1h_input_tokens": 500, "ephemeral_5m_input_tokens": 0}, "output_tokens": 50},
            {"type": "advisor_message", "model": "claude-fable-5-2", "input_tokens": 17000, "cache_creation_input_tokens": 0,
             "cache_read_input_tokens": 0, "cache_creation": {"ephemeral_1h_input_tokens": 0, "ephemeral_5m_input_tokens": 0}, "output_tokens": 500},
            {"type": "message", "input_tokens": 0, "cache_creation_input_tokens": 500, "cache_read_input_tokens": 17000,
             "cache_creation": {"ephemeral_1h_input_tokens": 500, "ephemeral_5m_input_tokens": 0}, "output_tokens": 100},
        ]
        add_j(asst("msg9", t6 + 65, "claude-fable-5-2", 0, 1000, 0, 33500, 150, req_ref="r9", iters=iters_9))

        # compact_boundary -> compaction miss + new segment!
        add_j({"type": "system", "subtype": "compact_boundary", "isSidechain": False, "timestamp": iso(t6 + 80),
               "compactMetadata": {"preTokens": 17500, "trigger": "manual"}})
        add_j({"type": "api-request", "id": "r10", "timestamp": iso(t6 + 90), "shapeHash": "sh2"})
        add_j(asst("msg10", t6 + 91, "claude-fable-5-2", 0, 6000, 0, 0, 100, req_ref="r10"))

        # Same model, same shape, within TTL, cold cache -> unknown miss!
        add_j({"type": "api-request", "id": "r11", "timestamp": iso(t6 + 93), "shapeHash": "sh2"})
        add_j(asst("msg11", t6 + 94, "claude-fable-5-2", 0, 6000, 0, 0, 50, req_ref="r11"))

        # <synthetic> record (must be skipped)
        add_j(asst("msg_syn", t6 + 95, "<synthetic>", 500, 0, 0, 0, 50))
        # Malformed usage record (negative tokens -> skipped, increments bad_lines)
        add_j(asst("msg_bad", t6 + 96, "claude-opus-5-5", -10, 0, 0, 0, 10))
        # Invalid UTF-8 line + truncated last line -> bad_lines == 3 total
        main_lines.append(b'\xff\xfe bad utf8\n')
        main_lines.append(b'{"type":"assistant","truncated":')

        (proj_a / "sess1.jsonl").write_bytes(b"".join(main_lines))

        # Subagent file
        sub_rec = asst("sub1", t6 + 100, "claude-opus-5-5", 0, 4000, 0, 0, 100, is_sub=True, aid="a1")
        (sub_dir / "agent-a1.jsonl").write_text(json.dumps(sub_rec) + "\n", encoding="utf-8")

        # Duplicate message.id in a second file + XSS project name
        dup_lines = [
            json.dumps(asst("msg1", 5, "claude-opus-5-5", 0, 10000, 0, 0, 200, cwd="/work/<script>alert(1)<script>", sid="sess2")),
            json.dumps(asst("xss1", t6 + 110, "claude-opus-5-5", 0, 3000, 0, 0, 100, cwd="/work/<script>alert(1)<script>", sid="sess2")),
        ]
        (proj_xss / "sess2.jsonl").write_text("\n".join(dup_lines) + "\n", encoding="utf-8")

        # Real Codex session with both token_usage_record AND token_count (must use token_usage_record only!)
        cx_real = [
            {"timestamp": iso(100), "type": "session_meta", "payload": {"id": "cx1", "cwd": "/work/codexapp"}},
            {"timestamp": iso(101), "type": "turn_context", "payload": {"model": "gpt-6.2-sol"}},
            {"timestamp": iso(101), "type": "world_state", "payload": {"state": {"agents_md": {"text": "codex agents"}}}},
            {"timestamp": iso(102), "type": "token_usage_record", "payload": {
                "response_id": "resp1", "usage": {"input_tokens": 5000, "cached_input_tokens": 4000, "cache_write_input_tokens": 0, "output_tokens": 200, "reasoning_output_tokens": 50}
            }},
            {"timestamp": iso(103), "type": "event_msg", "payload": {
                "type": "token_count",
                "info": {"total_token_usage": {"total_tokens": 5200}, "last_token_usage": {"input_tokens": 5000, "cached_input_tokens": 4000, "cache_write_input_tokens": 0, "output_tokens": 200}},
                "rate_limits": {"limit_id": "codex", "primary": {"used_percent": 12.5, "window_minutes": 10080, "resets_at": t0 + 86400}},
            }},
            {"timestamp": iso(120), "type": "event_msg", "payload": {
                "type": "token_count",
                "info": {"total_token_usage": {"total_tokens": 5200}, "last_token_usage": {"input_tokens": 5000, "cached_input_tokens": 4000, "cache_write_input_tokens": 0, "output_tokens": 200}},
                "rate_limits": {"limit_id": "codex", "primary": {"used_percent": 18.0, "window_minutes": 10080, "resets_at": t0 + 86400}},
            }},
        ]
        (x_dir / "real_codex.jsonl").write_text("\n".join(json.dumps(x) for x in cx_real) + "\n", encoding="utf-8")

        # Codex external import (must be skipped & bill 0)
        cx_imp = [
            {"timestamp": iso(200), "type": "session_meta", "payload": {"id": "cx_imp", "cwd": "/work/alpha"}},
            {"timestamp": iso(201), "type": "event_msg", "payload": {"type": "task_started", "turn_id": "external-import-turn-1"}},
            {"timestamp": iso(202), "type": "token_usage_record", "payload": {
                "response_id": "resp_imp", "usage": {"input_tokens": 99999, "cached_input_tokens": 0, "cache_write_input_tokens": 0, "output_tokens": 999}
            }},
        ]
        (x_dir / "imported_codex.jsonl").write_text("\n".join(json.dumps(x) for x in cx_imp) + "\n", encoding="utf-8")

        # Point env overrides at temp fixtures
        old_env = {k: os.environ.get(k) for k in ("BURNMAP_CLAUDE_DIR", "BURNMAP_CODEX_DIR", "BURNMAP_DB", "BURNMAP_NOW", "BURNMAP_PRICES")}
        os.environ["BURNMAP_CLAUDE_DIR"] = str(c_dir)
        os.environ["BURNMAP_CODEX_DIR"] = str(x_dir)
        os.environ["BURNMAP_DB"] = str(db_f)
        os.environ["BURNMAP_NOW"] = str(t0 + 10000)
        os.environ.pop("BURNMAP_PRICES", None)
        try:
            # First run parses files; second run parses 0; touching 1 file parses 1
            conn = connect_db(db_f, rebuild=True)
            s1 = sync_cache(conn)
            assert s1["parsed"] == 5, s1
            s2 = sync_cache(conn)
            assert s2["parsed"] == 0, s2
            p_touch = proj_xss / "sess2.jsonl"
            os.utime(p_touch, (time.time() + 10, time.time() + 10))
            s3 = sync_cache(conn)
            assert s3["parsed"] == 1, s3
            conn.close()

            rep = build_report(days=7, db_file=db_f)
            assert rep["meta"]["bad_lines"] == 3, rep["meta"]["bad_lines"]
            assert rep["verify"]["rows"] > 0 and rep["verify"]["rows"] == rep["verify"]["exact"], rep["verify"]

            # Exact hand-computed pico-dollar total check:
            # Opus 5.5 (4, 5, 8, 0.2, 20):
            #   msg1: cw1=10000*8e6 + out=200*20e6 = 84_000_000_000
            #   msg2: cr=10000*0.2e6 + cw1=5000*8e6 + out=100*20e6 = 44_000_000_000
            #   msg3: cr=15000*0.2e6 + cw1=2000*8e6 + out=100*20e6 = 21_000_000_000
            #   msg4: cr=16500*0.2e6 + out=50*20e6 = 4_300_000_000
            #   msg5: cw5=16500*5e6 + out=50*20e6 = 83_500_000_000
            #   msg6: cw1=16500*8e6 + out=50*20e6 = 133_000_000_000
            #   msg7: cw1=16500*8e6 + out=50*20e6 = 133_000_000_000
            #   sub1: cw1=4000*8e6 + out=100*20e6 = 34_000_000_000
            #   xss1: cw1=3000*8e6 + out=100*20e6 = 26_000_000_000 (dup msg1 bills 0!)
            # Fable 5.2 (8, 10, 16, 0.2, 40):
            #   msg8: cw1=16500*16e6 + out=50*40e6 = 266_000_000_000
            #   msg9[0]: cr=16500*0.2e6 + cw1=500*16e6 + out=50*40e6 = 13_300_000_000
            #   msg9[1] advisor: inp=17000*8e6 + out=500*40e6 = 156_000_000_000
            #   msg9[2]: cr=17000*0.2e6 + cw1=500*16e6 + out=100*40e6 = 15_400_000_000
            #   msg10: cw1=6000*16e6 + out=100*40e6 = 100_000_000_000
            #   msg11: cw1=6000*16e6 + out=50*40e6 = 98_000_000_000
            expected_pico = (
                84 + 44 + 21 + 4.3 + 83.5 + 133 + 133 + 34 + 26
                + 266 + 13.3 + 156 + 15.4 + 100 + 98
            ) * 1_000_000_000
            expected_pico = int(round(expected_pico))
            assert rep["meta"]["pico"] == expected_pico, (rep["meta"]["pico"], expected_pico)
            assert sum(s["pico"] for s in rep["split"]) == expected_pico
            assert sum(c["pico"] for c in rep["cache_state"]) == expected_pico

            # Codex real counted as unpriced (5200 tok, 1 call), external import skipped
            unp = {u["model"]: u for u in rep["meta"]["unpriced"]}
            assert "gpt-6.2-sol" in unp and unp["gpt-6.2-sol"]["calls"] == 1 and unp["gpt-6.2-sol"]["tokens"] == 5200, unp
            assert rep["codex_quota"] and rep["codex_quota"][0]["max_jump_pct"] == 5.5, rep["codex_quota"]

            # All 5 miss causes explicitly asserted
            mbc = rep["misses"]["by_cause"]
            assert mbc["ttl_expired"]["count"] == 2, mbc
            assert mbc["prefix_changed"]["count"] == 1, mbc
            assert mbc["model_switch"]["count"] == 1, mbc
            assert mbc["compaction"]["count"] == 1, mbc
            assert mbc["unknown"]["count"] == 1, mbc

            # Bomb assertions: tu1 entered at msg2 with T=4800 (step_growth), reread at msg3..msg9[2] (8 rereads), ended_by compaction
            b_bash = [b for b in rep["bombs"] if b["tool"] == "Bash"]
            assert b_bash and b_bash[0]["tokens"] == 4800 and b_bash[0]["basis"] == "step_growth", b_bash
            assert b_bash[0]["rereads"] == 8 and b_bash[0]["ended_by"] == "compaction", b_bash[0]

            # Privacy, share-mode anonymisation, secret redaction & XSS checks
            term_out = render_terminal(rep)
            json_out = json.dumps(rep)
            html_out = render_html(rep)
            for blob in (term_out, json_out, html_out):
                assert secret_val not in blob, "secret leaked!"
                assert home_str not in blob, "home path leaked!"
            assert "<script" not in html_out.lower(), "raw script tag in HTML!"
            assert "http://" not in html_out.lower() and "https://" not in html_out.lower(), "external URL in HTML!"
            assert "&lt;script&gt;" in html_out, "XSS project name not escaped!"
            # Base64 with slash (padded & unpadded without digits), structured secret arg, MCP namespace & pre-truncation checks
            assert "abCDenCDef/gh56681asflkjIJKdfl8zz=" not in redact_label("abCDenCDef/gh56681asflkjIJKdfl8zz=")
            assert ("AabB" * 3 + "/" + "CcdD" * 4 + "XYZ") not in redact_label("decode " + "AabB" * 3 + "/" + "CcdD" * 4 + "XYZ")
            assert "sk-" not in tool_label("Bash", {"command": ("x " * 28) + "sk-CLIPTEST99998888"})
            assert "fixture-val" not in tool_label("custom", {"API_TOKEN": "fixture-val"})
            assert "fixture-low-value" not in tool_label("custom", {"options": {"password": "fixture-low-value"}})
            assert tool_label("mcp__PrivateService__PrivateTool", {}).startswith("mcp__")
            # Share report hides MCP server names, session IDs, paths, AGENTS.md; inline HTML drops .rcpt and BURNMAP banner
            rep_shared = build_report(days=7, share=True, db_file=db_f)
            shared_blob = json.dumps(rep_shared)
            assert "earmcp" not in shared_blob and "sess1" not in shared_blob and "AGENTS.md" not in shared_blob, "share leak!"
            inline_html = render_html(rep_shared, inline=True)
            assert "class=rcpt" not in inline_html and "<b>BURNMAP</b>" not in inline_html
            aut_shared = build_session_autopsy(session_prefix="sess1", db_file=db_f, share=True)
            assert "sess1" not in aut_shared and "inspect the build" not in aut_shared
            assert build_session_autopsy(session_prefix="%", db_file=db_f) == "No transcripts found."

            # Subprocess MCP round-trip
            env_sub = os.environ.copy()
            proc = subprocess.Popen(
                [sys.executable, os.path.abspath(__file__), "--mcp"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_sub,
            )
            assert proc.stdin and proc.stdout
            def rpc(obj):
                proc.stdin.write(json.dumps(obj).encode() + b"\n")
                proc.stdin.flush()
                return json.loads(proc.stdout.readline().decode())

            init_r = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
            assert init_r["result"]["protocolVersion"] == "2025-06-18"
            # Notification gets no reply (send notification then ping, next line must be ping id=2)
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode() + b"\n")
            proc.stdin.flush()
            ping_r = rpc({"jsonrpc": "2.0", "id": 2, "method": "ping"})
            assert ping_r["id"] == 2 and ping_r["result"] == {}

            tl = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
            names = [t["name"] for t in tl["result"]["tools"]]
            assert names == ["burn_report", "session_autopsy", "burn_page"], names

            for rid, tname, targs in (
                (4, "burn_report", {"days": 7}),
                (5, "session_autopsy", {"session": "sess1"}),
                (6, "burn_page", {"days": 7, "inline": True, "share": True}),
            ):
                tr = rpc({"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {"name": tname, "arguments": targs}})
                assert not tr["result"]["isError"], tr
                txt = tr["result"]["content"][0]["text"]
                assert len(txt) <= MCP_CAP, len(txt)
                assert secret_val not in txt

            bad_t = rpc({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "nope", "arguments": {}}})
            assert bad_t["result"]["isError"] is True
            bad_m = rpc({"jsonrpc": "2.0", "id": 8, "method": "no/such"})
            assert bad_m["error"]["code"] == -32601
            bad_p = rpc({"jsonrpc": "2.0", "id": 9, "method": "initialize", "params": [1]})
            assert bad_p["error"]["code"] == -32602
            big_err = rpc({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "burn_report", "arguments": {"focus": "q" * 3500}}})
            assert big_err["result"]["isError"] is True and len(big_err["result"]["content"][0]["text"]) <= MCP_CAP
            bad_types = rpc({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "burn_page", "arguments": {"days": 1.5, "inline": "false", "share": "false"}}})
            assert bad_types["result"]["isError"] is True
            null_arg = rpc({"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "burn_report", "arguments": {"days": None}}})
            assert null_arg["result"]["isError"] is True
            ping2 = rpc({"jsonrpc": "2.0", "id": 11, "method": "ping"})
            assert ping2["id"] == 11 and ping2["result"] == {}

            proc.stdin.close()
            proc.wait(timeout=10)
            assert proc.returncode == 0
        finally:
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    print(f"ok: burnmap selftest passed (exact cost {fmt_usd(expected_pico)}, 5 miss types, dedup, XSS/secret hygiene, MCP round trip)")


# ---------- CLI ----------

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="burnmap", description="See what actually ate your Claude Code and Codex token budget.")
    ap.add_argument("--days", type=int, default=7, help="Lookback window in days (0 = all time).")
    ap.add_argument("--project", type=str, default=None, help="Case-insensitive substring of project directory.")
    ap.add_argument("--source", choices=("claude", "codex", "all"), default="all")
    ap.add_argument("--session", type=str, default=None, help="Autopsy of one session (id prefix).")
    ap.add_argument("--json", dest="as_json", action="store_true", help="Print report dict as JSON.")
    ap.add_argument("--html", nargs="?", const="burnmap.html", default=None, help="Write standalone HTML page.")
    ap.add_argument("--open", dest="open_page", action="store_true", help="Write HTML page to temp dir and open in browser.")
    ap.add_argument("--share", action="store_true", help="Anonymise project names, session ids, and paths.")
    ap.add_argument("--verify", action="store_true", help="Verify exact per-call span identity and compare against cost-state.")
    ap.add_argument("--rebuild", action="store_true", help="Drop and rebuild the SQLite cache first.")
    ap.add_argument("--color", action="store_true", help="Force ANSI colors and bars in terminal output.")
    ap.add_argument("--no-color", action="store_true", help="Disable ANSI colors and bars in terminal output.")
    ap.add_argument("--mcp", action="store_true", help="Run as stdio MCP server.")
    ap.add_argument("--selftest", action="store_true", help="Run offline self-test suite.")
    args = ap.parse_args(argv)

    if args.mcp:
        run_mcp()
        return 0
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    if args.selftest:
        run_selftest()
        return 0

    if args.session and not (args.as_json or args.html or args.open_page or args.verify):
        print(build_session_autopsy(session_prefix=args.session, share=args.share))
        return 0

    rep = build_report(
        days=args.days,
        project=args.project,
        source=args.source,
        session=args.session,
        share=args.share,
        rebuild=args.rebuild,
        verify_mode=args.verify,
    )

    if args.verify:
        v = rep["verify"]
        ok = v["rows"] == v["exact"]
        extra = f", higher-on-burnmap: ${v['burnmap_over_usd']:,.2f}" if v.get("burnmap_over_usd", 0) > 0.01 else ""
        print(f"verify: {v['exact']}/{v['rows']} calls exact span conservation (not-in-transcript surplus: ${v['not_in_transcript_usd']:,.2f}{extra})")
        return 0 if ok else 1

    if args.as_json:
        print(json.dumps(rep, indent=2, ensure_ascii=False, allow_nan=False))
        return 0

    if args.html or args.open_page:
        if args.open_page:
            d = Path(tempfile.gettempdir()) / "burnmap"
            d.mkdir(parents=True, exist_ok=True)
            out_p = d / f"burnmap-{int(time.time())}.html"
        else:
            out_p = Path(args.html)
        out_p.write_text(render_html(rep, inline=False), encoding="utf-8")
        print(str(out_p.resolve()))
        if args.open_page and not os.environ.get("BURNMAP_NO_OPEN"):
            webbrowser.open(out_p.resolve().as_uri())
        return 0

    use_color = (args.color or (sys.stdout.isatty() and not os.environ.get("NO_COLOR"))) and not args.no_color
    print(render_terminal(rep, color=use_color))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
