#!/usr/bin/env python3
"""Compile a Wright MDE public technical monograph from Markdown.

Repo-local wrapper around the Technical Documentation System's
`compile_synthesis.py`. The skill resource is used read-only and is not
modified. This wrapper:

  1. invokes the skill compiler into a temporary file,
  2. rewrites its built-in proprietary series branding to Wright MDE public
     monograph branding,
  3. converts fenced ```mermaid blocks into Mermaid-rendered figures with an
     explicit structural validator and a readable source fallback,
  4. injects the Mermaid runtime script plus print/PDF-safe figure styling,
  5. fails closed if any proprietary template marker remains.

Usage:
  python3 scripts/compile_wright_monograph.py [INPUT.md] [OUTPUT.html]

Defaults:
  INPUT.md   docs/synthesis/wright-mde-workspace-suite-synthesis.md
  OUTPUT.html <input stem>.html
"""

from __future__ import annotations

import html
import importlib.util
import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INPUT = ROOT / "docs" / "synthesis" / "wright-mde-workspace-suite-synthesis.md"

COMPILER_CANDIDATES = [
    Path.home() / ".agents" / "skills" / "technical-documentation-system" / "resources" / "scripts" / "compile_synthesis.py",
    Path.home() / ".gemini" / "config" / "skills" / "technical-documentation-system" / "resources" / "scripts" / "compile_synthesis.py",
    Path.home() / ".gemini" / "skills" / "technical-documentation-system" / "resources" / "scripts" / "compile_synthesis.py",
]

DIAGRAM_HEADER_RE = re.compile(
    r"^(?:flowchart\s+(?:TD|TB|BT|LR|RL)|graph\s+(?:TD|TB|BT|LR|RL)|"
    r"sequenceDiagram|stateDiagram-v2|stateDiagram|erDiagram|classDiagram|"
    r"gantt|journey|mindmap|timeline|pie|gitGraph|quadrantChart|"
    r"requirementDiagram|C4Context)\b"
)
HTML_TAG_RE = re.compile(r"<[A-Za-z/][^>]*>")

MermaidBlock = tuple[int, str]


def find_compiler(explicit: str | None) -> Path:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    env = os.environ.get("WRIGHT_SYNTHESIS_COMPILER", "").strip()
    if env:
        candidates.append(Path(env).expanduser())
    candidates.extend(COMPILER_CANDIDATES)
    for path in candidates:
        if path.is_file():
            return path
    raise SystemExit(
        "compile_wright_monograph: cannot locate compile_synthesis.py; "
        "set WRIGHT_SYNTHESIS_COMPILER or use --compiler"
    )


def validate_mermaid(raw: str, index: int) -> list[str]:
    """Structural fail-closed checks for a fenced Mermaid diagram."""
    errors: list[str] = []
    lines = raw.splitlines()
    non_empty = [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("%%")]
    if not non_empty:
        return [f"block {index}: empty diagram"]
    if not DIAGRAM_HEADER_RE.match(non_empty[0]):
        errors.append(
            f"block {index}: unsupported or missing diagram header: {non_empty[0][:60]!r}"
        )
    if HTML_TAG_RE.search(raw):
        errors.append(f"block {index}: HTML tags are not allowed inside Mermaid labels")

    # Quote/bracket balance outside Mermaid string literals.
    stack: list[tuple[str, int]] = []
    pairs = {"]": "[", ")": "(", "}": "{"}
    in_quote = False
    for lineno, line in enumerate(lines, start=1):
        if line.strip().startswith("%%"):
            continue
        quote_count = 0
        for ch in line:
            if ch == '"':
                quote_count += 1
                in_quote = not in_quote
                continue
            if in_quote:
                continue
            if ch in "[({":
                stack.append((ch, lineno))
            elif ch in "])}":
                if not stack or stack[-1][0] != pairs[ch]:
                    errors.append(f"block {index} line {lineno}: unmatched {ch!r}")
                    break
                stack.pop()
        if quote_count % 2:
            errors.append(f"block {index} line {lineno}: unbalanced double quote")
    if stack:
        opener, lineno = stack[-1]
        errors.append(f"block {index} line {lineno}: unclosed {opener!r}")
    if in_quote:
        errors.append(f"block {index}: quote left open at end of diagram")
    if re.search(r"konektika|\bMPU\b|PROPRIETARY|CONFIDENTIAL", raw, re.I):
        errors.append(f"block {index}: forbidden proprietary term in diagram")
    return errors


def convert_mermaid(page: str) -> tuple[str, int]:
    pattern = re.compile(
        r'<pre class="editorial-code"><code class="language-mermaid">(.*?)</code></pre>',
        re.S,
    )
    blocks: list[MermaidBlock] = []

    def repl(match: re.Match[str]) -> str:
        raw = html.unescape(match.group(1)).strip("\n")
        idx = len(blocks) + 1
        blocks.append((idx, raw))
        escaped = html.escape(raw, quote=False)
        return (
            '<figure class="mermaid-figure">'
            '<div class="mermaid">\n'
            f"{escaped}\n"
            "</div></figure>"
        )

    out = pattern.sub(repl, page)
    if not blocks:
        raise SystemExit("compile_wright_monograph: expected at least one Mermaid diagram")
    errors: list[str] = []
    for idx, raw in blocks:
        errors.extend(validate_mermaid(raw, idx))
    if errors:
        raise SystemExit("compile_wright_monograph: Mermaid validation failed:\n  - " + "\n  - ".join(errors))
    return out, len(blocks)


def rewrite_branding(page: str, paper_no: str) -> tuple[str, int]:
    p = int(paper_no)
    replacements: list[tuple[str, str]] = [
        ("MPU SYNTHESIS SERIES", "WRIGHT MDE TECHNICAL MONOGRAPH"),
        (
            f"Paper {p:02d} &middot; Konektika SEI Research Monograph",
            "Wright MDE v4.1.0 &middot; Public Technical Monograph",
        ),
        (f"MPU-SYN-{p:02d}", f"WRIGHT-MONO-{p:02d}"),
        (f"mpu-syn-{p:02d}", "wright-mde-monograph"),
        (f"MPU Synthesis Paper {p}:", "Wright MDE Technical Monograph:"),
        ("Series:</strong> MPU Synthesis", "Series:</strong> Wright MDE Monograph"),
        (f"Paper:</strong> {p} of 7", "Edition:</strong> 2026-12-18 Public Release"),
        (f"Number:</strong> {p} of 7", "Version:</strong> Wright MDE 4.1.0"),
        (
            "PROPRIETARY &mdash; MPU<br>Not for external distribution",
            "PUBLIC RELEASE<br>Evidence-linked technical monograph",
        ),
        (
            "MPU SYNTHESIS SERIES // PROPRIETARY // CONFIDENTIAL",
            "WRIGHT MDE // TECHNICAL MONOGRAPH // PUBLIC RELEASE",
        ),
        (
            "WRIGHT MDE TECHNICAL MONOGRAPH // PROPRIETARY // CONFIDENTIAL",
            "WRIGHT MDE // TECHNICAL MONOGRAPH // PUBLIC RELEASE",
        ),
        ("Marius C. B. Chua", "Mallard Company"),
        ("Independent Researcher, Manila", "Wright MDE Project"),
        (
            "Operator M &middot; David Mallard<br>PolyARCH Workspace",
            "Wright MDE v4.1.0<br>Human-Use Public License 1.1 (Draft 1) local-first workspace suite",
        ),
        ("Paper Invariants", "Document Facts"),
        ("Formalism Telemetry", "Document Telemetry"),
    ]
    changes = 0
    for old, new in replacements:
        count = page.count(old)
        if count:
            page = page.replace(old, new)
            changes += count
    page, arxiv_subs = re.subn(
        r"<strong>arXiv:</strong> [^<]*",
        "<strong>Evidence:</strong> Public sources + repository audit",
        page,
    )
    changes += arxiv_subs
    return page, changes


def inject_mermaid_runtime(page: str) -> str:
    extra_css = """
/* Wright MDE public monograph additions */
.mermaid-figure {
  margin: 1.1rem 0 1.35rem;
  padding: 0.85rem;
  border: 1px solid var(--sheet-rule);
  border-left: 3px solid var(--sheet-accent);
  background: var(--card-bg);
  break-inside: avoid;
  overflow-x: auto;
}
.mermaid-figure .mermaid {
  font-family: var(--font-mono);
  font-size: 0.78rem;
  line-height: 1.45;
  white-space: pre-wrap;
  text-align: center;
}
.mermaid-figure .mermaid svg {
  max-width: 100%;
  height: auto;
}
@media print {
  .mermaid-figure { overflow: visible !important; }
}
"""
    if "</style>" not in page:
        raise SystemExit("compile_wright_monograph: missing </style> in compiled page")
    page = page.replace("</style>", extra_css + "  </style>", 1)

    runtime = """  <script src="https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.min.js"></script>
  <script>
    (function () {
      function renderMermaid() {
        if (!window.mermaid) return;
        window.mermaid.initialize({
          startOnLoad: false,
          securityLevel: 'strict',
          theme: 'neutral',
          themeVariables: {
            fontFamily: 'Plus Jakarta Sans, sans-serif',
            fontSize: '13px'
          }
        });
        if (typeof window.mermaid.run === 'function') {
          window.mermaid.run({ querySelector: '.mermaid' }).catch(function (err) {
            console.error('mermaid render failed; showing diagram source', err);
          });
        }
      }
      if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', renderMermaid);
      } else {
        renderMermaid();
      }
    })();
  </script>
"""
    if "</body>" not in page:
        raise SystemExit("compile_wright_monograph: missing </body> in compiled page")
    return page.replace("</body>", runtime + "</body>", 1)


def assert_public_page(page: str) -> None:
    forbidden = [
        (r"\bMPU\b", "MPU"),
        (r"MPU-SYN", "MPU-SYN"),
        (r"Konektika", "Konektika"),
        (r"PROPRIETARY", "PROPRIETARY"),
        (r"CONFIDENTIAL", "CONFIDENTIAL"),
        (r"\bof 7\b", "of 7"),
        (r"Marius C\. B\. Chua", "default author"),
        (r"Independent Researcher, Manila", "default affiliation"),
        (r"PolyARCH Workspace", "PolyARCH Workspace"),
        (r"language-mermaid", "unconverted mermaid fence"),
    ]
    hits = [label for pat, label in forbidden if re.search(pat, page, re.I if pat in ("Konektika", "PROPRIETARY", "CONFIDENTIAL") else 0)]
    if hits:
        raise SystemExit(
            "compile_wright_monograph: public-release assertion failed; remaining markers: "
            + ", ".join(hits)
        )


def main(argv: list[str]) -> int:
    explicit_compiler: str | None = None
    args: list[str] = []
    i = 1
    while i < len(argv):
        if argv[i] == "--compiler" and i + 1 < len(argv):
            explicit_compiler = argv[i + 1]
            i += 2
            continue
        args.append(argv[i])
        i += 1
    if len(args) > 2:
        raise SystemExit("Usage: compile_wright_monograph.py [INPUT.md] [OUTPUT.html] [--compiler PATH]")
    in_md = Path(args[0]).expanduser() if args else DEFAULT_INPUT
    out_html = Path(args[1]).expanduser() if len(args) > 1 else in_md.with_suffix(".html")
    if not in_md.is_file():
        raise SystemExit(f"compile_wright_monograph: input not found: {in_md}")

    compiler_path = find_compiler(explicit_compiler)
    spec = importlib.util.spec_from_file_location("wright_tds_compile_synthesis", compiler_path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"compile_wright_monograph: cannot import {compiler_path}")
    compiler = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(compiler)

    out_html.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="wright-monograph-") as td:
        tmp_html = Path(td) / "compiled.html"
        compiler.build(in_md, tmp_html, "1", "cobalt")
        page = tmp_html.read_text(encoding="utf-8")

    page, changes = rewrite_branding(page, "1")
    page, mermaid_count = convert_mermaid(page)
    page = inject_mermaid_runtime(page)
    assert_public_page(page)

    tmp_out = out_html.with_name(out_html.name + f".tmp.{os.getpid()}")
    tmp_out.write_text(page, encoding="utf-8")
    os.replace(tmp_out, out_html)
    print(
        f"[OK] Compiled Wright MDE monograph: {in_md.name} -> {out_html} "
        f"(mermaid={mermaid_count}, branding_replacements={changes}, bytes={len(page.encode('utf-8'))})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
