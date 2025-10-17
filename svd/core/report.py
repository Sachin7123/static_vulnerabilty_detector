from __future__ import annotations
from typing import Dict, Any, Iterable, List, Tuple
from pathlib import Path
import re, json
from markupsafe import escape

from .cfg import CFG, cfg_to_mermaid
from .utils import FindingSet

TEMPLATE_PATH = Path(__file__).resolve().parent.parent / "templates" / "premium_report.html"

# ---------- Finding helpers ----------

def _iter_issues(fset: Any) -> Iterable[Any]:
    if fset is None:
        return []
    if hasattr(fset, "by_severity"):
        try:
            return list(fset.by_severity())
        except Exception:
            pass
    issues = getattr(fset, "issues", None)
    if isinstance(issues, list):
        return issues
    try:
        return list(fset)
    except Exception:
        return []

# ---------- Source rendering ----------

_UNSAFE_FUNCS = re.compile(r"\b(strcpy|strcat|gets|scanf|system|memcpy|printf)\b")

def _render_code_with_lines(source: str) -> str:
    src = (source or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out: List[str] = []
    for i, line in enumerate(src, start=1):
        esc = escape(line)
        esc = _UNSAFE_FUNCS.sub(
            r"<mark class='px-1 rounded bg-red-700 text-white'>\1</mark>", str(esc)
        )
        out.append(
            f"<div class='line' id='L{i}'>"
            f"<span class='ln'>{i:>4}</span>"
            f"<span class='lc'>{esc}</span>"
            f"</div>"
        )
    return "\n".join(out)

# ---------- Line mapping ----------

_TOKEN_RE = re.compile(r"[A-Za-z_]\w+")

def _function_bounds(lines: List[str], fname: str) -> Tuple[int, int] | None:
    pat = re.compile(rf"\b{re.escape(fname)}\s*\(")
    start_idx = None
    for i, ln in enumerate(lines):
        if pat.search(ln):
            start_idx = i
            break
    if start_idx is None:
        return None
    depth = 0
    started = False
    for j in range(start_idx, len(lines)):
        depth += lines[j].count("{")
        if depth > 0:
            started = True
        depth -= lines[j].count("}")
        if started and depth == 0:
            return (start_idx + 1, j + 1)
    return None

def _scan_for_tokens(lines: List[str], tokens: List[str], bounds: Tuple[int,int] | None) -> int | None:
    rng = range(len(lines))
    if bounds:
        lo, hi = bounds
        rng = range(lo-1, hi)
    toks = [t for t in tokens if t]
    if not toks:
        return None
    for i in rng:
        ln = lines[i]
        if any(t in ln for t in toks):
            return i+1
    for i in range(len(lines)):
        if any(t in lines[i] for t in toks):
            return i+1
    return None

def _guess_issue_line(issue: Any, source: str, fname: str | None) -> int | None:
    ev = getattr(issue, "evidence", None) or {}
    if isinstance(ev, dict) and "line" in ev:
        try:
            ln = int(ev["line"])
            if ln > 0:
                return ln
        except Exception:
            pass
    text = (source or "").replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    bounds = _function_bounds(lines, fname) if fname else None

    tokens: List[str] = []
    if isinstance(ev, dict):
        call = ev.get("call"); expr = ev.get("expr"); reads = ev.get("reads")
        if call:
            m = re.match(r"\s*([A-Za-z_]\w*)\s*\(", call)
            tokens.append(m.group(1) if m else call[:32])
        if expr:
            tokens += _TOKEN_RE.findall(expr)
        if isinstance(reads, (list, tuple)):
            tokens += [str(x) for x in reads]
    msg = getattr(issue, "message", "") or ""
    tokens += _TOKEN_RE.findall(msg)
    for sink in ("strcpy","strcat","gets","scanf","system","memcpy","printf"):
        if sink in msg.lower():
            tokens.append(sink)

    return _scan_for_tokens(lines, tokens, bounds)

# ---------- Findings table ----------

def _sev_badge_class(sev: str) -> str:
    s = (sev or "").lower()
    if s.startswith("h"): return "sev-high"
    if s.startswith("m"): return "sev-med"
    if s.startswith("l"): return "sev-low"
    return "bg-gray-600 text-white"

def _build_rows(findings: Dict[str, FindingSet], source: str) -> tuple[str, Dict[str,int]]:
    rows: List[str] = []
    sev_counts = {"High":0, "Medium":0, "Low":0}
    for fname, fset in (findings or {}).items():
        for it in _iter_issues(fset):
            sev = getattr(it, "severity", "") or ""
            sev_counts[sev] = sev_counts.get(sev, 0) + 1
            badge = _sev_badge_class(sev)
            kind = escape(getattr(it, "kind", "") or "")
            msg  = escape(getattr(it, "message", "") or "")
            cwe  = escape(getattr(it, "cwe", "") or "") or "-"
            ev   = getattr(it, "evidence", None) or {}
            fix_btn = "<span class='text-gray-500 text-xs'>—</span>"
            if isinstance(ev, dict) and ev.get("fix"):
                fx = str(ev["fix"])
                fix_btn = f"<button class='btn text-xs copy-fix' data-fix='{escape(fx)}'>Copy Fix</button>"
            fn   = escape(fname)
            line = _guess_issue_line(it, source, fname) or 1
            rows.append(f"""
<tr class="border-b border-white/10 hover:bg-white/5 row-enter" data-line="{line}" data-sev="{escape(sev)}">
  <td class="p-2"><span class="px-2 py-0.5 rounded {badge}">{escape(sev)}</span></td>
  <td class="p-2">{kind}</td>
  <td class="p-2 msg-link underline decoration-dotted cursor-pointer">{msg}</td>
  <td class="p-2">{cwe}</td>
  <td class="p-2">{fn}</td>
  <td class="p-2">{fix_btn}</td>
</tr>""")
    tbody_html = "\n".join(rows) if rows else "<tr><td class='p-3 text-gray-400' colspan='6'>No issues found</td></tr>"
    return tbody_html, sev_counts

# ---------- Counters ----------

def _set_counter(html: str, label_text: str, value: int) -> str:
    pattern = re.compile(
        rf"(<div[^>]*class=\"[^\"]*text-xs[^\"]*\"[^>]*>\s*{re.escape(label_text)}\s*</div>\s*"
        rf"<div[^>]*class=\"[^\"]*text-2xl[^\"]*\"[^>]*data-counter=\")(\d+)(\"[^>]*>)([^<]*)(</div>)",
        re.I | re.S
    )
    def repl(m): return f"{m.group(1)}{value}{m.group(3)}{value}{m.group(5)}"
    return pattern.sub(repl, html, count=1)

# ---------- CFG payload + explanation ----------

def _explain_cfg(cfg: CFG, fname: str) -> str:
    """
    Create a short, friendly explanation of the CFG:
    - how many blocks/edges
    - how many branch points
    - how many exits
    - whether loops seem present (heuristic back-edges)
    """
    try:
        blocks = getattr(cfg, "blocks", {}) or {}
        n_blocks = len(blocks)
        n_edges = sum(len(getattr(b, "succ", []) or []) for b in blocks.values())
        n_decisions = sum(1 for b in blocks.values() if len(getattr(b, "succ", []) or []) >= 2)
        n_exits = sum(1 for b in blocks.values() if len(getattr(b, "succ", []) or []) == 0)

        # back-edge heuristic: if IDs are ints/parseable ints and a successor id < current id, call it a loop
        def _as_int(x):
            try:
                return int(x)
            except Exception:
                try:
                    # sometimes labels like "B3" → 3
                    return int(re.sub(r"\D+", "", str(x)) or "0")
                except Exception:
                    return None
        back_edges = 0
        for bid, b in blocks.items():
            bi = _as_int(bid)
            for s in getattr(b, "succ", []) or []:
                si = _as_int(s)
                if bi is not None and si is not None and si <= bi:
                    back_edges += 1
        has_loops = back_edges > 0

        parts = []
        parts.append(f"Function “{fname}” has {n_blocks} basic block{'s' if n_blocks!=1 else ''} and {n_edges} edge{'s' if n_edges!=1 else ''}.")
        if n_decisions:
            parts.append(f"It contains {n_decisions} branch point{'s' if n_decisions!=1 else ''} (conditionals).")
        if n_exits:
            parts.append(f"There {'is' if n_exits==1 else 'are'} {n_exits} exit block{'s' if n_exits!=1 else ''} (return/end).")
        if has_loops:
            parts.append("A loop is likely present (detected a back-edge).")

        if not parts:
            parts.append("Simple linear control flow.")
        return " ".join(parts)
    except Exception:
        return f"Control-flow graph for “{fname}”."

def _build_mermaid_payload(cfgs: Dict[str, CFG]) -> str:
    arr = []
    for name, cfg in (cfgs or {}).items():
        try:
            dia = cfg_to_mermaid(cfg)
        except Exception:
            dia = f"flowchart TD\nX[\"{name}\"]"
        explain = _explain_cfg(cfg, name)
        arr.append({"name": name, "diagram": dia, "explain": explain})
    return json.dumps(arr)

# ---------- Main ----------

def make_report_html(
    source: str,
    cfgs: Dict[str, CFG],
    facts,
    findings: Dict[str, FindingSet],
    filename: str | None = None,
    metrics: Dict[str, Any] | None = None,
    summaries: Dict[str, dict] | None = None,
) -> str:
    if not TEMPLATE_PATH.exists():
        body = escape("premium_report.html not found at " + str(TEMPLATE_PATH))
        return f"<!doctype html><html><body style='background:#0b1020;color:#eee;font-family:system-ui;padding:24px'>{body}</body></html>"

    html = TEMPLATE_PATH.read_text(encoding="utf-8")

    # Findings rows
    rows_html, _sev_counts = _build_rows(findings, source)
    html = re.sub(
        r'(<tbody\s+id=["\']tbody["\']\s*>)(.*?)(</tbody>)',
        rf"\1{rows_html}\3",
        html,
        flags=re.S | re.I
    )

    # Code viewer (exact injection, no left padding)
    code_html = _render_code_with_lines(source or "")
    html = re.sub(
        r'(<pre\s+id=["\']code["\'][^>]*>)(.*?)(</pre>)',
        rf"\1{code_html}\3",
        html,
        flags=re.S | re.I
    )

    # Counters
    loc = len((source or "").splitlines())
    fcount = len(cfgs or {})
    icount = sum(len(list(_iter_issues(fs))) for fs in (findings or {}).values())
    html = _set_counter(html, "LOC", loc)
    html = _set_counter(html, "Functions", fcount)
    html = _set_counter(html, "Issues", icount)

    # Embed Mermaid JSON (UNESCAPED so parse always works)
    mmd_json = _build_mermaid_payload(cfgs)
    html = html.replace(
        "</body>",
        f'<script id="cfg-mermaid" type="application/json">{mmd_json}</script>\n</body>'
    )

    return html
