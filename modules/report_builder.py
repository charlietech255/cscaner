#!/usr/bin/env python3
"""
CSCAN — Modern Report Builder (Structured TXT + Self-Contained Dark HTML)
Zero external dependencies; mobile-responsive and XSS-safe via html.escape().
"""

from datetime import datetime
from html import escape as _esc


def _iter_findings(obj, module_label: str = ''):
    """Recursively discover normalized vulnerability finding dicts across scan outputs."""
    if isinstance(obj, dict):
        # Active vuln / structured finding object
        if 'type' in obj and ('severity' in obj or 'confidence' in obj or 'payload' in obj):
            yield {
                'severity': str(obj.get('severity', 'INFO')).upper(),
                'title': str(obj.get('type', 'Finding')),
                'confidence': str(obj.get('confidence', '')).lower(),
                'param': obj.get('param', ''),
                'method': obj.get('method', ''),
                'url': obj.get('url', ''),
                'payload': obj.get('payload', ''),
                'evidence': obj.get('evidence', ''),
                'module': module_label,
            }
            return

        # CVE entry shape
        if 'id' in obj and str(obj.get('id', '')).upper().startswith('CVE-'):
            sev = str(obj.get('severity', 'HIGH')).upper()
            yield {
                'severity': sev,
                'title': str(obj.get('id')),
                'confidence': 'confirmed',
                'param': obj.get('software', ''),
                'method': '',
                'url': obj.get('url', ''),
                'payload': '',
                'evidence': obj.get('description', obj.get('summary', '')),
                'module': module_label,
            }
            return

        for k, v in obj.items():
            sub_label = f"{module_label} › {k}" if module_label else str(k)
            # Web exposed paths shortcut
            if k in ('exposed', 'exposed_paths') and isinstance(v, list):
                for item in v:
                    if isinstance(item, (list, tuple)) and len(item) >= 2:
                        yield {
                            'severity': 'HIGH',
                            'title': f"Exposed Path: {item[0]}",
                            'confidence': 'confirmed',
                            'param': '',
                            'method': 'GET',
                            'url': str(item[0]),
                            'payload': '',
                            'evidence': f"HTTP {item[1]}" + (f" — {item[2]}" if len(item) > 2 else ''),
                            'module': module_label or 'web',
                        }
                continue
            yield from _iter_findings(v, sub_label)
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)):
                yield from _iter_findings(item, module_label)


def extract_report_metrics(results: dict) -> dict:
    """Compute executive KPI metrics and collect highlighted findings."""
    findings = []
    seen = set()
    for f in _iter_findings(results or {}):
        key = (f['severity'], f['title'], f['param'], f['url'])
        if key not in seen:
            seen.add(key)
            findings.append(f)

    sev_rank = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
    findings.sort(key=lambda item: (sev_rank.get(item['severity'], 5), item['title']))

    counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
    for f in findings:
        sev = f['severity'] if f['severity'] in counts else 'INFO'
        counts[sev] += 1

    # Walk nested dicts to count open ports, CVEs, and pages crawled
    open_ports = 0
    cves = 0
    pages_crawled = 0

    def _walk_stats(obj, key_hint=''):
        nonlocal open_ports, cves, pages_crawled
        if isinstance(obj, dict):
            if 'pages_crawled' in obj and isinstance(obj['pages_crawled'], int):
                pages_crawled = max(pages_crawled, obj['pages_crawled'])
            if 'cves' in obj and isinstance(obj['cves'], list):
                cves += len(obj['cves'])
            if 'critical' in obj and isinstance(obj['critical'], list):
                counts['CRITICAL'] = max(counts['CRITICAL'], len(obj['critical']))
            if 'high' in obj and isinstance(obj['high'], list):
                counts['HIGH'] = max(counts['HIGH'], len(obj['high']))
            for k, v in obj.items():
                if 'port' in str(k).lower() and isinstance(v, list):
                    open_ports = max(open_ports, len(v))
                elif isinstance(v, (dict, list)):
                    _walk_stats(v, str(k))
        elif isinstance(obj, list):
            for item in obj:
                if isinstance(item, dict):
                    _walk_stats(item, key_hint)

    _walk_stats(results or {})

    if counts['CRITICAL'] > 0:
        risk = 'CRITICAL'
    elif counts['HIGH'] > 0:
        risk = 'HIGH'
    elif counts['MEDIUM'] > 0:
        risk = 'MEDIUM'
    elif counts['LOW'] > 0:
        risk = 'LOW'
    else:
        risk = 'CLEAN'

    return {
        'counts': counts,
        'total_findings': len(findings),
        'findings': findings,
        'open_ports': open_ports,
        'cves': cves,
        'pages_crawled': pages_crawled,
        'risk_level': risk,
    }


def _format_txt_value(val, lines: list, indent: int = 2, depth: int = 0):
    """Recursively format nested report structures cleanly without raw dict repr."""
    ind = " " * indent
    if depth > 6:
        lines.append(f"{ind}{val}")
        return
    if isinstance(val, dict):
        non_empty = [(k, v) for k, v in val.items() if v or v is False or v == 0]
        if not non_empty:
            lines.append(f"{ind}(none)")
            return
        for k, v in non_empty:
            label = str(k).replace('_', ' ')
            if isinstance(v, (dict, list)):
                lines.append(f"{ind}▸ {label}:")
                _format_txt_value(v, lines, indent + 3, depth + 1)
            else:
                lines.append(f"{ind}▸ {label}: {v}")
    elif isinstance(val, (list, tuple)):
        if not val:
            lines.append(f"{ind}(none)")
            return
        for idx, item in enumerate(val[:80], 1):
            if isinstance(item, (list, tuple)) and len(item) in (2, 3) and not isinstance(item[0], (dict, list)):
                if len(item) == 2:
                    lines.append(f"{ind}• {item[0]}: {item[1]}")
                else:
                    lines.append(f"{ind}• {item[0]}: {item[1]} ({item[2]})")
            elif isinstance(item, dict):
                lines.append(f"{ind}[{idx}]")
                _format_txt_value(item, lines, indent + 4, depth + 1)
            else:
                lines.append(f"{ind}• {item}")
        if len(val) > 80:
            lines.append(f"{ind}… (+{len(val) - 80} more items omitted; see JSON/HTML)")
    else:
        lines.append(f"{ind}{val}")


def render_txt_report(
    target: str,
    results: dict,
    ip: str = None,
    timestamp: str = None,
    title: str = "CSCAN SECURITY ASSESSMENT REPORT",
) -> str:
    """Build a crisp, human-readable structured plain-text security report."""
    ts = timestamp or datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    metrics = extract_report_metrics(results)
    counts = metrics['counts']
    rule = "═" * 68
    thin = "─" * 68

    lines = [
        f"╭{rule}╮",
        f"│ {title.center(66)} │",
        f"╰{rule}╯",
        "",
        f"  Target      : {target or 'N/A'}",
        f"  IP Address  : {ip or 'N/A'}",
        f"  Generated   : {ts}",
        f"  Risk Level  : {metrics['risk_level']}",
        "",
        f"◆ EXECUTIVE SUMMARY",
        thin,
        f"  Critical : {counts['CRITICAL']:<6}  High   : {counts['HIGH']:<6}  Medium : {counts['MEDIUM']}",
        f"  Low      : {counts['LOW']:<6}  Info   : {counts['INFO']:<6}  CVEs   : {metrics['cves']}",
        f"  Ports    : {metrics['open_ports']:<6}  Pages  : {metrics['pages_crawled']}",
        "",
    ]

    if metrics['findings']:
        lines.append(f"◆ HIGHLIGHTED FINDINGS ({len(metrics['findings'])})")
        lines.append(thin)
        for idx, f in enumerate(metrics['findings'], 1):
            conf = f" [{f['confidence'].upper()}]" if f['confidence'] else ""
            lines.append(f"  {idx:02d}. [{f['severity']}] {f['title']}{conf}")
            if f['param']:
                method_txt = f" ({f['method']})" if f['method'] else ""
                lines.append(f"      Param   : {f['param']}{method_txt}")
            if f['url']:
                lines.append(f"      URL     : {f['url']}")
            if f['payload']:
                lines.append(f"      Payload : {f['payload']}")
            if f['evidence']:
                lines.append(f"      Proof   : {f['evidence']}")
            lines.append("")

    lines.append("◆ DETAILED MODULE OUTPUT")
    lines.append(thin)
    for module, data in (results or {}).items():
        mod_title = str(module).upper().replace('_', ' ')
        lines.append(f"\n[{mod_title}]")
        if not data and data is not False and data != 0:
            lines.append("  • No findings (clean / empty)")
        else:
            _format_txt_value(data, lines, indent=2)

    lines.extend([
        "",
        thin,
        "  Generated by CSCAN  ·  Tool made by Charlie",
        "",
    ])
    return "\n".join(lines)


def _render_html_value(val, depth: int = 0) -> str:
    """Safely render nested dicts/lists as clean HTML structures."""
    if depth > 5:
        return f"<code>{_esc(str(val))}</code>"
    if isinstance(val, dict):
        items = [(k, v) for k, v in val.items() if v or v is False or v == 0]
        if not items:
            return '<span class="muted">None</span>'
        rows = []
        for k, v in items[:60]:
            label = _esc(str(k).replace('_', ' '))
            rows.append(
                f"<tr><th>{label}</th><td>{_render_html_value(v, depth + 1)}</td></tr>"
            )
        if len(items) > 60:
            rows.append(
                f'<tr><td colspan="2" class="muted">+{len(items) - 60} more entries in JSON</td></tr>'
            )
        return f'<table class="kv-table"><tbody>{"".join(rows)}</tbody></table>'
    if isinstance(val, (list, tuple)):
        if not val:
            return '<span class="muted">None</span>'
        lis = []
        for item in val[:60]:
            if isinstance(item, (list, tuple)) and len(item) in (2, 3) and not isinstance(item[0], (dict, list)):
                joined = f"<strong>{_esc(str(item[0]))}</strong>: {_esc(str(item[1]))}"
                if len(item) == 3:
                    joined += f' <span class="muted">({_esc(str(item[2]))})</span>'
                lis.append(f"<li>{joined}</li>")
            else:
                lis.append(f"<li>{_render_html_value(item, depth + 1)}</li>")
        if len(val) > 60:
            lis.append(f'<li class="muted">+{len(val) - 60} more items in JSON</li>')
        return f'<ul class="clean-list">{"".join(lis)}</ul>'
    return f"<span>{_esc(str(val))}</span>"


def render_html_report(
    target: str,
    results: dict,
    ip: str = None,
    timestamp: str = None,
    title: str = "CSCAN Security Assessment Report",
) -> str:
    """Build a self-contained, mobile-responsive dark-mode HTML report."""
    ts = timestamp or datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    metrics = extract_report_metrics(results)
    counts = metrics['counts']
    risk = metrics['risk_level']

    risk_cls = {
        'CRITICAL': 'sev-critical',
        'HIGH': 'sev-high',
        'MEDIUM': 'sev-medium',
        'LOW': 'sev-low',
        'CLEAN': 'sev-clean',
    }.get(risk, 'sev-info')

    # Build finding cards HTML
    if metrics['findings']:
        finding_blocks = []
        for f in metrics['findings']:
            sev = f['severity']
            sev_c = {
                'CRITICAL': 'sev-critical',
                'HIGH': 'sev-high',
                'MEDIUM': 'sev-medium',
                'LOW': 'sev-low',
            }.get(sev, 'sev-info')
            conf_html = ''
            if f['confidence']:
                conf_cls = 'conf-ok' if f['confidence'] == 'confirmed' else 'conf-cand'
                conf_lbl = 'CONFIRMED' if f['confidence'] == 'confirmed' else 'CANDIDATE'
                conf_html = f'<span class="pill {conf_cls}">{conf_lbl}</span>'

            meta_rows = []
            if f['param']:
                m_str = f" ({_esc(f['method'])})" if f['method'] else ''
                meta_rows.append(f"<div><span class=\"lbl\">Param</span><code>{_esc(str(f['param']))}{m_str}</code></div>")
            if f['url']:
                meta_rows.append(f"<div><span class=\"lbl\">URL</span><code>{_esc(str(f['url']))}</code></div>")
            if f['payload']:
                meta_rows.append(f"<div><span class=\"lbl\">Payload</span><code>{_esc(str(f['payload']))}</code></div>")
            if f['evidence']:
                meta_rows.append(f"<div><span class=\"lbl\">Evidence</span><span class=\"proof\">{_esc(str(f['evidence']))}</span></div>")

            finding_blocks.append(
                f'<article class="finding-card {sev_c}-border">'
                f'<div class="finding-head">'
                f'<div class="finding-title"><span class="pill {sev_c}">{_esc(sev)}</span>'
                f'<h3>{_esc(f["title"])}</h3></div>{conf_html}</div>'
                f'<div class="finding-body">{"".join(meta_rows)}</div>'
                f'</article>'
            )
        findings_html = f'<section class="section"><h2>Highlighted Findings ({len(metrics["findings"])})</h2><div class="finding-list">{"".join(finding_blocks)}</div></section>'
    else:
        findings_html = (
            '<section class="section"><h2>Highlighted Findings</h2>'
            '<div class="empty-card">No high-signal vulnerability indicators recorded in this scan scope.</div>'
            '</section>'
        )

    # Build collapsible module sections
    mod_blocks = []
    for module, data in (results or {}).items():
        mod_name = _esc(str(module).replace('_', ' ').title())
        is_empty = not data and data is not False and data != 0
        status_tag = '<span class="pill sev-clean">Empty</span>' if is_empty else '<span class="pill sev-info">Captured</span>'
        body = '<p class="muted">No data recorded for this module.</p>' if is_empty else _render_html_value(data)
        open_attr = '' if is_empty else ' open'
        mod_blocks.append(
            f'<details class="mod-card"{open_attr}>'
            f'<summary><span>{mod_name}</span>{status_tag}</summary>'
            f'<div class="mod-body">{body}</div>'
            f'</details>'
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(title)} — {_esc(target or 'Target')}</title>
<style>
  :root {{
    --bg: #070b14;
    --surface: #0f1624;
    --surface-2: #151f32;
    --border: #23314d;
    --text: #e6edf7;
    --muted: #8b9bb8;
    --cyan: #22d3ee;
    --green: #34d399;
    --yellow: #fbbf24;
    --orange: #fb923c;
    --red: #f87171;
    --crit: #ef4444;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 24px 16px 48px;
    background: radial-gradient(circle at top right, #11223d 0%, var(--bg) 52%);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    line-height: 1.5;
  }}
  .wrap {{ max-width: 980px; margin: 0 auto; }}
  .hero {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 20px 22px;
    margin-bottom: 18px;
    display: flex; flex-wrap: wrap; justify-content: space-between; gap: 14px; align-items: center;
  }}
  .brand {{ font-size: 12px; letter-spacing: 0.14em; color: var(--cyan); font-weight: 700; text-transform: uppercase; }}
  .hero h1 {{ margin: 4px 0 8px; font-size: 22px; font-weight: 700; }}
  .meta {{ display: flex; flex-wrap: wrap; gap: 8px 18px; font-size: 13px; color: var(--muted); }}
  .meta strong {{ color: var(--text); font-weight: 600; }}
  .kpi-grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(135px, 1fr));
    gap: 12px; margin-bottom: 22px;
  }}
  .kpi {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 14px;
    padding: 14px 16px;
  }}
  .kpi .k-lbl {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }}
  .kpi .k-val {{ font-size: 26px; font-weight: 700; margin-top: 4px; }}
  .section {{ margin-bottom: 24px; }}
  .section h2 {{ font-size: 15px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--cyan); margin: 0 0 12px; }}
  .finding-list {{ display: grid; gap: 12px; }}
  .finding-card {{
    background: var(--surface); border: 1px solid var(--border); border-left-width: 4px;
    border-radius: 12px; padding: 14px 16px;
  }}
  .finding-head {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 10px; }}
  .finding-title {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
  .finding-title h3 {{ margin: 0; font-size: 15px; font-weight: 600; }}
  .finding-body {{ display: grid; gap: 6px; font-size: 13px; }}
  .finding-body .lbl {{ display: inline-block; min-width: 72px; color: var(--muted); font-weight: 600; }}
  code {{
    background: var(--surface-2); border: 1px solid var(--border); border-radius: 6px;
    padding: 2px 6px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12px; color: #c7e8ff; word-break: break-all;
  }}
  .proof {{ color: var(--text); word-break: break-word; }}
  .pill {{
    display: inline-block; padding: 2px 9px; border-radius: 999px;
    font-size: 11px; font-weight: 700; letter-spacing: 0.06em; text-transform: uppercase;
  }}
  .sev-critical {{ background: rgba(239,68,68,.18); color: #fca5a5; border: 1px solid rgba(239,68,68,.5); }}
  .sev-high {{ background: rgba(251,146,60,.16); color: #fdba74; border: 1px solid rgba(251,146,60,.45); }}
  .sev-medium {{ background: rgba(251,191,36,.15); color: #fde68a; border: 1px solid rgba(251,191,36,.45); }}
  .sev-low {{ background: rgba(34,211,238,.14); color: #a5f3fc; border: 1px solid rgba(34,211,238,.4); }}
  .sev-info {{ background: rgba(139,155,184,.14); color: #cbd5e1; border: 1px solid rgba(139,155,184,.35); }}
  .sev-clean {{ background: rgba(52,211,153,.14); color: #6ee7b7; border: 1px solid rgba(52,211,153,.4); }}
  .conf-ok {{ background: rgba(52,211,153,.15); color: #6ee7b7; border: 1px solid rgba(52,211,153,.4); }}
  .conf-cand {{ background: rgba(251,191,36,.14); color: #fde68a; border: 1px solid rgba(251,191,36,.4); }}
  .sev-critical-border {{ border-left-color: var(--crit); }}
  .sev-high-border {{ border-left-color: var(--orange); }}
  .sev-medium-border {{ border-left-color: var(--yellow); }}
  .sev-low-border, .sev-info-border {{ border-left-color: var(--cyan); }}
  .mod-card {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
    margin-bottom: 10px; overflow: hidden;
  }}
  .mod-card summary {{
    cursor: pointer; list-style: none; padding: 13px 16px;
    display: flex; justify-content: space-between; align-items: center;
    font-weight: 600; font-size: 14px; background: rgba(255,255,255,0.02);
  }}
  .mod-card summary::-webkit-details-marker {{ display: none; }}
  .mod-body {{ padding: 12px 16px 16px; border-top: 1px solid var(--border); overflow-x: auto; }}
  .kv-table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  .kv-table th, .kv-table td {{
    text-align: left; vertical-align: top; padding: 6px 8px;
    border-bottom: 1px solid rgba(35,49,77,0.65); word-break: break-word;
  }}
  .kv-table th {{ width: 170px; color: var(--muted); font-weight: 600; }}
  .clean-list {{ margin: 4px 0; padding-left: 18px; }}
  .clean-list li {{ margin: 3px 0; word-break: break-word; }}
  .empty-card {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
    padding: 16px; color: var(--green); font-size: 14px;
  }}
  .muted {{ color: var(--muted); }}
  footer {{ text-align: center; margin-top: 28px; font-size: 12px; color: var(--muted); }}
  @media (max-width: 600px) {{
    body {{ padding: 14px 10px 36px; }}
    .kv-table th {{ width: 110px; }}
    .hero h1 {{ font-size: 18px; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <header class="hero">
    <div>
      <div class="brand">CSCAN Security Toolkit</div>
      <h1>{_esc(title)}</h1>
      <div class="meta">
        <span>Target: <strong>{_esc(target or 'N/A')}</strong></span>
        <span>IP: <strong>{_esc(ip or 'N/A')}</strong></span>
        <span>Generated: <strong>{_esc(ts)}</strong></span>
      </div>
    </div>
    <div><span class="pill {risk_cls}">Risk: {_esc(risk)}</span></div>
  </header>

  <section class="kpi-grid">
    <div class="kpi"><div class="k-lbl">Critical</div><div class="k-val" style="color:var(--crit)">{counts['CRITICAL']}</div></div>
    <div class="kpi"><div class="k-lbl">High</div><div class="k-val" style="color:var(--orange)">{counts['HIGH']}</div></div>
    <div class="kpi"><div class="k-lbl">Medium</div><div class="k-val" style="color:var(--yellow)">{counts['MEDIUM']}</div></div>
    <div class="kpi"><div class="k-lbl">Low / Info</div><div class="k-val" style="color:var(--cyan)">{counts['LOW'] + counts['INFO']}</div></div>
    <div class="kpi"><div class="k-lbl">Open Ports</div><div class="k-val">{metrics['open_ports']}</div></div>
    <div class="kpi"><div class="k-lbl">Pages Crawled</div><div class="k-val">{metrics['pages_crawled']}</div></div>
  </section>

  {findings_html}

  <section class="section">
    <h2>Module Details</h2>
    {"".join(mod_blocks) if mod_blocks else '<div class="empty-card">No module data recorded.</div>'}
  </section>

  <footer>Generated by CSCAN &middot; Tool made by Charlie</footer>
</div>
</body>
</html>
"""
