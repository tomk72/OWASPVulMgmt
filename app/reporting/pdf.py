"""Markdown -> PDF via WeasyPrint (Phase 3).

Imports von markdown/weasyprint sind lazy, damit Module/Tests ohne die schweren
System-Libs importierbar bleiben.
"""

from __future__ import annotations

import os

_CSS = """
@page { size: A4; margin: 2cm; @bottom-right { content: counter(page) "/" counter(pages); } }
body { font-family: 'DejaVu Sans', Arial, sans-serif; font-size: 11px; line-height: 1.45; color: #1a1a1a; }
h1 { font-size: 22px; border-bottom: 3px solid #b30000; padding-bottom: 6px; }
h2 { font-size: 16px; color: #b30000; margin-top: 22px; border-bottom: 1px solid #ddd; }
h3 { font-size: 13px; color: #333; }
table { border-collapse: collapse; width: 100%; margin: 8px 0; font-size: 10px; }
th, td { border: 1px solid #ccc; padding: 4px 6px; text-align: left; vertical-align: top; }
th { background: #f2f2f2; }
blockquote { background: #fff7e6; border-left: 4px solid #f0a500; padding: 6px 10px; margin: 8px 0; }
code { background: #f4f4f4; padding: 1px 4px; border-radius: 3px; }
"""


def markdown_to_html(md_text: str) -> str:
    import markdown as md_lib

    body = md_lib.markdown(md_text, extensions=["tables", "fenced_code", "sane_lists"])
    return f"<!DOCTYPE html><html><head><meta charset='utf-8'><style>{_CSS}</style></head><body>{body}</body></html>"


def render_pdf(md_text: str, output_path: str) -> str:
    from weasyprint import HTML

    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    html = markdown_to_html(md_text)
    HTML(string=html).write_pdf(output_path)
    return output_path
