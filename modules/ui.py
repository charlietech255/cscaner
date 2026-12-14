#!/usr/bin/env python3
"""
CSCAN — UI: Responsive Terminal Layout, Cards, Tables, & Animated Progress
Pure Python + colorama (Termux-first, zero extra dependencies).
"""

import re
import shutil
import sys
import textwrap
import threading
import time
import unicodedata

from modules.lang import T

try:
    import colorama
    from colorama import Fore, Back, Style
    colorama.init(autoreset=True)
    HAS_COLOR = True
except ImportError:
    HAS_COLOR = False


# ── Fallback no-op colour objects ─────────────────────────────────────────────
class _Null:
    def __getattr__(self, _):
        return ''


if not HAS_COLOR:
    Fore = Back = Style = _Null()

# ── Colour aliases ─────────────────────────────────────────────────────────────
R  = Fore.RED
Y  = Fore.YELLOW
G  = Fore.GREEN
C  = Fore.CYAN
M  = Fore.MAGENTA
W  = Fore.WHITE
B  = Fore.BLUE
BR = Style.BRIGHT
DM = Style.DIM
RS = Style.RESET_ALL

_ANSI_RE = re.compile(r'\x1b\[[0-9;]*[A-Za-z]')
_SPINNER_FRAMES = ('⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏')


# ── Terminal width & ANSI-safe text helpers ───────────────────────────────────
def term_width(default: int = 80, min_w: int = 38, max_w: int = 104) -> int:
    """Return a safe display width adapted to the current terminal."""
    try:
        cols = shutil.get_terminal_size(fallback=(default, 24)).columns
    except Exception:
        cols = default
    if cols <= 0:
        cols = default
    return max(min_w, min(cols, max_w))


def _wide(s: str) -> int:
    """Count extra terminal cells taken by wide chars (each = +1 extra cell)."""
    return sum(1 for ch in s if unicodedata.east_asian_width(ch) in ('W', 'F'))


def strip_ansi(s: str) -> str:
    return _ANSI_RE.sub('', str(s))


def vis_len(s: str) -> int:
    plain = strip_ansi(s)
    return len(plain) + _wide(plain)


def truncate_plain(text: str, max_len: int, ellipsis: str = '…') -> str:
    """Truncate plain text to at most max_len visible terminal cells."""
    s = str(text)
    if max_len <= 0:
        return ''
    if vis_len(s) <= max_len:
        return s
    ell_w = vis_len(ellipsis)
    if max_len <= ell_w:
        return ellipsis[:max_len]
    target = max_len - ell_w
    out = []
    used = 0
    for ch in s:
        ch_w = 2 if unicodedata.east_asian_width(ch) in ('W', 'F') else 1
        if used + ch_w > target:
            break
        out.append(ch)
        used += ch_w
    return ''.join(out) + ellipsis


def truncate_ansi(text: str, max_len: int, ellipsis: str = '…') -> str:
    """Truncate ANSI-styled text cleanly without breaking escape sequences."""
    s = str(text)
    if max_len <= 0:
        return ''
    if vis_len(s) <= max_len:
        return s
    ell_w = vis_len(ellipsis)
    target = max(0, max_len - ell_w)
    out = []
    used = 0
    i = 0
    n = len(s)
    saw_ansi = False
    while i < n:
        if s[i] == '\x1b':
            m = _ANSI_RE.match(s, i)
            if m:
                out.append(m.group(0))
                saw_ansi = True
                i = m.end()
                continue
        ch = s[i]
        ch_w = 2 if unicodedata.east_asian_width(ch) in ('W', 'F') else 1
        if used + ch_w > target:
            break
        out.append(ch)
        used += ch_w
        i += 1
    out.append(ellipsis)
    if saw_ansi:
        out.append(RS)
    return ''.join(out)


def pad_ansi(text: str, width: int) -> str:
    """Right-pad ANSI-styled text to an exact visible cell width."""
    trimmed = truncate_ansi(text, width)
    pad = max(0, width - vis_len(trimmed))
    return trimmed + (' ' * pad)


def _format_elapsed(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f}s" if seconds < 10 else f"{int(seconds)}s"
    mins, secs = divmod(int(seconds), 60)
    if mins < 60:
        return f"{mins}m{secs:02d}s"
    hrs, mins = divmod(mins, 60)
    return f"{hrs}h{mins:02d}m"


# ── Status & severity badges ──────────────────────────────────────────────────
def severity_badge(severity: str) -> str:
    sev = str(severity or 'INFO').upper()
    if sev == 'CRITICAL':
        return f"{BR}{Back.RED}{W} CRIT {RS}"
    if sev == 'HIGH':
        return f"{BR}{R}[HIGH]{RS}"
    if sev == 'MEDIUM':
        return f"{BR}{Y}[MED]{RS}"
    if sev == 'LOW':
        return f"{BR}{C}[LOW]{RS}"
    return f"{DM}[INFO]{RS}"


def confidence_badge(confidence: str) -> str:
    conf = str(confidence or '').lower()
    if conf == 'confirmed':
        return f"{BR}{G}CONFIRMED{RS}"
    if conf in ('suspected', 'candidate', 'likely'):
        return f"{BR}{Y}CANDIDATE{RS}"
    return f"{DM}{conf.upper()}{RS}" if conf else ''


# ── Print helpers ──────────────────────────────────────────────────────────────
def ok(msg):
    print(f"  {BR}{G}✓{RS} {msg}")


def warn(msg):
    print(f"  {BR}{Y}!{RS} {msg}")


def alert(msg):
    print(f"  {BR}{R}✗{RS} {msg}")


def info(msg):
    print(f"  {BR}{C}▸{RS} {msg}")


def critical(msg):
    print(f"\n  {BR}{Back.RED}{W} CRIT {RS} {BR}{R}{msg}{RS}")


def bold(msg):
    print(f"  {BR}{W}{msg}{RS}")


def status_progress(msg: str):
    print(f"  {BR}{C}◌{RS} {msg}")


def status_success(msg: str):
    print(f"  {BR}{G}✓{RS} {msg}")


def status_failure(msg: str):
    print(f"  {BR}{R}✗{RS} {msg}")


def status_retry(msg: str):
    print(f"  {BR}{Y}↻{RS} {msg}")


# ── Section headers, dividers & responsive cards ──────────────────────────────
def section(title: str, subtitle: str = ''):
    w = term_width()
    inner = max(24, w - 4)
    clean_title = truncate_plain(str(title).strip(), inner - 2)
    top_border = f"{BR}{C}╭{'─' * (inner + 2)}╮{RS}"
    bot_border = f"{BR}{C}╰{'─' * (inner + 2)}╯{RS}"
    title_line = pad_ansi(f"{BR}{M}◆ {W}{clean_title}{RS}", inner)
    print(f"\n{top_border}")
    print(f"{BR}{C}│{RS} {title_line} {BR}{C}│{RS}")
    if subtitle:
        sub_line = pad_ansi(f"{DM}{truncate_plain(subtitle, inner)}{RS}", inner)
        print(f"{BR}{C}│{RS} {sub_line} {BR}{C}│{RS}")
    print(bot_border)


def sub_header(title: str, badge: str = ''):
    suffix = f" {DM}({badge}){RS}" if badge else ''
    print(f"\n  {BR}{M}◆{RS} {BR}{W}{title}{RS}{suffix}")


def divider():
    w = max(24, term_width() - 4)
    print(f"  {DM}{C}{'─' * w}{RS}")


def kv_card(title: str, items: list, right_tag: str = '', accent: str = C, compact_pairs: bool = False):
    """
    Render a responsive rounded card containing (label, value) pairs.
    Automatically stacks on narrow Termux screens and pairs on wider displays
    (or when compact_pairs=True for short numeric metrics).
    Supports multi-line values when value is a list/tuple of strings.
    """
    w = term_width()
    inner = max(26, w - 4)

    # Build top border: ╭─ TITLE ──── TAG ─╮
    title_str = truncate_plain(str(title).strip(), max(8, inner - 10))
    left_part = f"─ {title_str} "
    right_part = f" {truncate_plain(right_tag, 16)} ─" if right_tag else ""
    fill_len = max(1, (inner + 2) - vis_len(left_part) - vis_len(right_part))
    if right_part:
        top = (
            f"{BR}{accent}╭─ {W}{title_str} "
            f"{DM}{accent}{'─' * fill_len}"
            f"{DM}{W} {truncate_plain(right_tag, 16)} {BR}{accent}─╮{RS}"
        )
    else:
        top = (
            f"{BR}{accent}╭─ {W}{title_str} "
            f"{DM}{accent}{'─' * fill_len}{BR}{accent}╮{RS}"
        )

    lines = [top]

    # Decide if 2-column pairing fits cleanly
    can_pair = compact_pairs and inner >= 36
    if can_pair:
        col_w = (inner - 3) // 2
        right_w = inner - col_w - 3
        idx = 0
        while idx < len(items):
            k1, v1 = items[idx]
            cell1 = _fmt_kv_cell(k1, v1, col_w)
            if idx + 1 < len(items):
                k2, v2 = items[idx + 1]
                cell2 = _fmt_kv_cell(k2, v2, right_w)
                row_txt = f"{cell1} {DM}{accent}│{RS} {cell2}"
                idx += 2
            else:
                row_txt = pad_ansi(cell1, inner)
                idx += 1
            lines.append(f"{BR}{accent}│{RS} {pad_ansi(row_txt, inner)} {BR}{accent}│{RS}")
    else:
        max_k = min(11, max((vis_len(str(k)) for k, _ in items), default=6))
        val_w = max(12, inner - max_k - 2)
        for k, v in items:
            values = list(v) if isinstance(v, (list, tuple)) else [v]
            if not values:
                continue
            k_str = f"{DM}{pad_ansi(truncate_ansi(str(k), max_k), max_k)}{RS}"
            blank_k = ' ' * max_k
            for row_i, val_item in enumerate(values):
                lbl_part = k_str if row_i == 0 else blank_k
                v_str = truncate_ansi(str(val_item), val_w)
                row_txt = f"{lbl_part}  {v_str}"
                lines.append(f"{BR}{accent}│{RS} {pad_ansi(row_txt, inner)} {BR}{accent}│{RS}")

    lines.append(f"{BR}{accent}╰{'─' * (inner + 2)}╯{RS}")
    print("\n".join(lines))


def _fmt_kv_cell(label: str, value: str, width: int) -> str:
    val_s = str(value)
    val_len = vis_len(val_s)
    lbl_budget = max(4, width - val_len - 1)
    lbl_raw = str(label)
    if '\x1b[' in lbl_raw:
        lbl_s = truncate_ansi(lbl_raw, lbl_budget)
    else:
        lbl_s = f"{DM}{truncate_plain(lbl_raw, lbl_budget)}{RS}"
    gap = max(1, width - vis_len(lbl_s) - val_len)
    return pad_ansi(f"{lbl_s}{' ' * gap}{val_s}", width)


def finding_card(severity: str, title: str, fields: list, confidence: str = None):
    """
    Render a sleek left-accented vulnerability finding card that wraps cleanly
    on mobile Termux and desktop terminals.
    """
    sev = str(severity or 'INFO').upper()
    bar_col = R if sev == 'CRITICAL' else (R if sev == 'HIGH' else (Y if sev == 'MEDIUM' else C))
    bar = f"{BR}{bar_col}┃{RS}"
    w = term_width()
    content_w = max(24, w - 5)

    badge = severity_badge(sev)
    conf = confidence_badge(confidence) if confidence else ''
    header = f"{badge} {BR}{W}{title}{RS}"
    if conf:
        if vis_len(header) + vis_len(conf) + 2 <= content_w:
            gap = max(2, content_w - vis_len(header) - vis_len(conf))
            header = f"{header}{' ' * gap}{conf}"
        else:
            header = f"{header}  {conf}"
    print(f"  {bar} {truncate_ansi(header, content_w)}")

    label_w = min(9, max((len(str(k)) for k, _ in fields), default=7))
    val_w = max(14, content_w - label_w - 2)
    for key, val in fields:
        if val is None or val == '':
            continue
        raw = str(val)
        wrapped = textwrap.wrap(raw, width=val_w, break_long_words=True, break_on_hyphens=False) or [raw]
        first = wrapped[0]
        print(f"  {bar} {DM}{str(key):<{label_w}}{RS}  {W}{first}{RS}")
        for extra in wrapped[1:3]:
            print(f"  {bar} {' ' * label_w}  {W}{extra}{RS}")
        if len(wrapped) > 3:
            print(f"  {bar} {' ' * label_w}  {DM}…{RS}")
    print()


def pill_grid(items: list, max_items: int = 24):
    """
    Render compact inline tokens wrapped cleanly across terminal width.
    items: list of (name, count_or_none) tuples or plain strings.
    """
    if not items:
        return
    w = term_width()
    line_limit = max(26, w - 4)
    shown = items[:max_items]
    overflow = len(items) - len(shown)

    tokens = []
    for entry in shown:
        if isinstance(entry, tuple):
            name, cnt = entry
            tokens.append(f"{W}{name}{DM}({cnt}){RS}")
        else:
            tokens.append(f"{W}{entry}{RS}")
    if overflow > 0:
        tokens.append(f"{C}+{overflow} more{RS}")

    cur_line = []
    cur_len = 0
    for tok in tokens:
        tlen = vis_len(tok)
        sep = 2 if cur_line else 0
        if cur_line and cur_len + sep + tlen > line_limit:
            print("  " + "  ".join(cur_line))
            cur_line = [tok]
            cur_len = tlen
        else:
            cur_line.append(tok)
            cur_len += sep + tlen
    if cur_line:
        print("  " + "  ".join(cur_line))


def show_footer():
    print(f"\n  {DM}Tool made by Charlie{RS}")


# ── Responsive ASCII Banner ───────────────────────────────────────────────────
def _build_banner() -> str:
    subtitle = T("banner_subtitle")
    w = term_width()
    inner = max(28, w - 4)
    title_l = "CSCAN"
    tag_r = "by Charlie"
    fill = max(1, inner - len(title_l) - len(tag_r))
    line1 = f"{BR}{C}{title_l}{RS}{' ' * fill}{DM}{tag_r}{RS}"
    line2 = f"{BR}{W}{truncate_plain(subtitle, inner)}{RS}"
    return (
        f"\n{BR}{C}╭{'─' * (inner + 2)}╮{RS}\n"
        f"{BR}{C}│{RS} {pad_ansi(line1, inner)} {BR}{C}│{RS}\n"
        f"{BR}{C}│{RS} {pad_ansi(line2, inner)} {BR}{C}│{RS}\n"
        f"{BR}{C}╰{'─' * (inner + 2)}╯{RS}"
    )


# ── Responsive Menu Layout ────────────────────────────────────────────────────
def _menu_groups() -> list:
    return [
        ("RECONNAISSANCE & NETWORK", G, [
            ("01", T("sm1")),  ("06", T("sm6")),
            ("02", T("sm2")),  ("07", T("sm7")),
            ("03", T("sm3")),  ("08", T("sm8")),
            ("04", T("sm4")),  ("09", T("sm9")),
            ("05", T("sm5")),  ("48", T("sm48")),
            ("49", T("sm49")),
        ]),
        ("WEB & EXPLOITATION", Y, [
            ("10", T("sm10")), ("14", T("sm14")),
            ("11", T("sm11")), ("15", T("sm15")),
            ("12", T("sm12")), ("16", T("sm16")),
            ("13", T("sm13")),
        ]),
        ("AUTOMATION & AI", M, [
            ("17", T("sm17")), ("20", T("sm20")),
            ("18", T("sm18")), ("21", T("sm21")),
            ("19", T("sm19")), ("22", T("sm22")),
            ("23", T("sm23")),
        ]),
        ("REQUEST PROFILES & WAF", B, [
            ("24", T("sm24")), ("26", "CF WAF Bypass (solve)"),
            ("25", T("sm25")), ("27", "CF Bypass + Inject Session"),
        ]),
        ("BROWSER ENGINE", C, [
            ("28", "JS-Rendered Page"),  ("32", "Browser Fingerprint"),
            ("29", "Network Traffic"),   ("33", "Cookie Harvester"),
            ("30", "Form Login Tester"), ("34", "JS Secret Scanner"),
            ("31", "Screenshot Recon"),
        ]),
        ("ACTIVE VERIFICATION", R, [
            ("35", "Active Vuln (XSS/SQLi/SSRF)"), ("38", "UDP Scanner (SNMP/NTP)"),
            ("36", "Live CVE Map (NVD API)"),      ("39", "Deep SSL/TLS Audit"),
            ("37", "NVD Manual CVE Lookup"),       ("40", "OSINT Passive Recon"),
            ("41", "Service Brute (DB/RDP)"),
        ]),
        ("CRAWLER & AUTH", M, [
            ("42", "Web Crawler (Discovery)"), ("43", "Auth / Session Config"),
            ("44", "Path/API Enumerator"),     ("45", "Mobile API Enumerator"),
        ]),
    ]


def _build_menu() -> str:
    w = term_width()
    two_col = w >= 74
    out = [""]

    for title, col, items in _menu_groups():
        rule_len = max(4, min(w - len(title) - 6, 48))
        out.append(f"  {BR}{col}◆ {title} {DM}{'─' * rule_len}{RS}")
        if two_col:
            col_w = max(28, (w - 6) // 2)
            half = (len(items) + 1) // 2
            left_items = items[:half]
            right_items = items[half:]
            for idx in range(half):
                num_l, lbl_l = left_items[idx]
                cell_l = pad_ansi(
                    f"  {BR}{col}[{num_l}]{RS} {W}{truncate_plain(lbl_l, col_w - 8)}{RS}",
                    col_w,
                )
                if idx < len(right_items):
                    num_r, lbl_r = right_items[idx]
                    cell_r = f"{BR}{col}[{num_r}]{RS} {W}{truncate_plain(lbl_r, col_w - 6)}{RS}"
                    out.append(f"{cell_l} {cell_r}")
                else:
                    out.append(cell_l)
        else:
            lbl_max = max(18, w - 10)
            for num, lbl in items:
                out.append(f"    {BR}{col}[{num}]{RS} {W}{truncate_plain(lbl, lbl_max)}{RS}")
        out.append("")

    rule = '─' * max(20, w - 4)
    out.append(f"  {DM}{rule}{RS}")
    out.append(f"    {BR}{R}[00]{RS} {W}{T('menu_exit')}{RS}")
    return "\n".join(out)


def show_banner():
    print(_build_banner())


def show_menu():
    print(_build_menu())


# ── Prompts ───────────────────────────────────────────────────────────────────
def prompt_target(label: str = None) -> str:
    if label is None:
        label = T("prompt_target")
    print()
    target = input(f"  {BR}{C}❯{RS} {BR}{W}{label}: {RS}").strip()
    if not target:
        warn(T("no_target"))
        return None
    return target


def prompt_choice(label: str = None) -> str:
    if label is None:
        label = T("prompt_select")
    print()
    return input(f"  {BR}{M}❯{RS} {BR}{W}{label}: {RS}").strip()


def prompt_yes(question: str) -> bool:
    ans = input(f"  {BR}{Y}?{RS} {question} {DM}(y/N){RS} ").strip().lower()
    return ans == 'y'


# ── Animated Spinner & Single-Line Fluid Progress Engine ──────────────────────
_PB_STATE = {
    'frame': 0,
    'start': None,
    'last_total': None,
    'active': False,
}
_PB_LOCK = threading.Lock()


def _clear_prefix() -> str:
    try:
        if sys.stdout.isatty():
            return '\033[2K\r'
    except Exception:
        pass
    return '\r'


def _render_bar_segment(ratio: float, bar_len: int, frame: int, indeterminate: bool = False) -> str:
    """
    Render a smooth Unicode progress bar with animated shimmer pulse
    (or KITT-style radar sweep when indeterminate).
    """
    if bar_len <= 0:
        return ''

    if indeterminate:
        # Smooth bouncing scanner beam across track
        span = max(1, bar_len - 2)
        cycle = max(1, span * 2)
        pos = frame % cycle
        if pos > span:
            pos = cycle - pos
        chars = []
        for idx in range(bar_len):
            dist = abs(idx - pos)
            if dist == 0:
                chars.append(f"{BR}{C}━{RS}")
            elif dist == 1:
                chars.append(f"{C}╸{RS}")
            else:
                chars.append(f"{DM}─{RS}")
        return ''.join(chars)

    ratio = max(0.0, min(1.0, ratio))
    exact = ratio * bar_len
    filled = int(exact)
    frac = exact - filled
    has_tip = (filled < bar_len) and (frac >= 0.30 or (ratio > 0 and filled == 0))
    empty = max(0, bar_len - filled - (1 if has_tip else 0))

    if ratio >= 1.0:
        return f"{BR}{G}{'━' * bar_len}{RS}"

    # Traveling highlight shimmer across filled cells for fluid live motion
    pulse_pos = (frame % max(1, filled + 4)) - 2
    parts = []
    for idx in range(filled):
        if idx == pulse_pos:
            parts.append(f"{BR}{W}━{RS}")
        elif idx == pulse_pos - 1 or idx == pulse_pos + 1:
            parts.append(f"{BR}{C}━{RS}")
        else:
            parts.append(f"{G}━{RS}")

    if has_tip:
        tip_char = '╸' if (frame % 2 == 0) else '━'
        parts.append(f"{BR}{C}{tip_char}{RS}")
    if empty:
        parts.append(f"{DM}{'─' * empty}{RS}")

    return ''.join(parts)


def _format_progress_line(current: int, total: int, label: str, frame: int, elapsed: float) -> str:
    """Build a guaranteed single-line progress string clamped to terminal width - 1."""
    max_cols = max(32, term_width() - 1)
    indeterminate = total <= 0

    if indeterminate:
        safe_cur = max(0, current)
        ratio = 0.0
        pct_str = "···"
        cnt_str = f"{safe_cur}" if safe_cur else ""
    else:
        safe_cur = max(0, min(current, total))
        ratio = safe_cur / total
        pct_str = f"{int(round(ratio * 100)):3d}%"
        cnt_str = f"{safe_cur}/{total}"

    spin = _SPINNER_FRAMES[frame % len(_SPINNER_FRAMES)]
    lead_icon = f"{BR}{G}✓{RS}" if (not indeterminate and safe_cur >= total) else f"{BR}{C}{spin}{RS}"
    time_str = _format_elapsed(elapsed) if elapsed >= 0.4 else ""

    # Responsive bar length based on terminal width
    if max_cols <= 48:
        bar_len = 12
    elif max_cols <= 64:
        bar_len = 16
    else:
        bar_len = 22

    bar_str = _render_bar_segment(ratio, bar_len, frame, indeterminate=indeterminate)

    meta_parts = [f"{BR}{W}{pct_str}{RS}"]
    if cnt_str:
        meta_parts.append(f"{DM}{cnt_str}{RS}")
    if time_str:
        meta_parts.append(f"{DM}{time_str}{RS}")
    meta = " ".join(meta_parts)

    prefix = f"  {lead_icon} {bar_str} {meta}"
    remaining = max_cols - vis_len(prefix)

    clean_label = str(label or '').replace('\n', ' ').strip()
    if clean_label and remaining >= 6:
        lbl_budget = remaining - 3
        lbl_txt = truncate_plain(clean_label, lbl_budget)
        return f"{prefix} {DM}· {lbl_txt}{RS}"

    # If still tight on ultra-narrow screens, clamp cleanly
    return truncate_ansi(prefix, max_cols, ellipsis='')


def spinner(message: str, secs: float = 0.0):
    """Smooth Braille spinner clamped to a single terminal line."""
    end_time = time.time() + secs
    start = time.time()
    i = 0
    max_cols = max(32, term_width() - 1)
    prefix = _clear_prefix()
    while time.time() < end_time:
        spin = _SPINNER_FRAMES[i % len(_SPINNER_FRAMES)]
        elapsed = _format_elapsed(time.time() - start)
        line = truncate_ansi(f"  {BR}{C}{spin}{RS} {W}{message}{RS} {DM}{elapsed}{RS}", max_cols)
        sys.stdout.write(prefix + line)
        sys.stdout.flush()
        time.sleep(0.085)
        i += 1
    sys.stdout.write(prefix)
    sys.stdout.flush()


def progress_bar(current: int, total: int, label: str = ''):
    """
    Single-line animated progress bar with Braille spinner, shimmer wave,
    percentage, elapsed time, and strict terminal-width clamping.
    """
    now = time.monotonic()
    with _PB_LOCK:
        if (
            not _PB_STATE['active']
            or _PB_STATE['start'] is None
            or (current <= 1 and _PB_STATE['frame'] > 1)
            or _PB_STATE['last_total'] != total
        ):
            _PB_STATE['start'] = now
            _PB_STATE['last_total'] = total
            _PB_STATE['active'] = True

        frame = _PB_STATE['frame']
        _PB_STATE['frame'] = frame + 1
        elapsed = now - _PB_STATE['start']

        line = _format_progress_line(current, total, label, frame, elapsed)
        sys.stdout.write(_clear_prefix() + line)
        sys.stdout.flush()


def progress_done(summary: str = None):
    """Clear the active progress bar line and optionally print a completion line."""
    with _PB_LOCK:
        _PB_STATE['active'] = False
        _PB_STATE['start'] = None
        _PB_STATE['last_total'] = None
        _PB_STATE['frame'] = 0
        sys.stdout.write(_clear_prefix())
        sys.stdout.flush()
    if summary:
        ok(summary)


class LiveProgress:
    """
    Smooth continuous-motion progress bar context manager.
    Animates the spinner, bar pulse shimmer, and elapsed timer in a lightweight
    daemon thread (only on interactive TTYs) so progress stays visibly alive
    even while slow network requests are in flight. Always stops cleanly on exit.
    """

    def __init__(self, total: int = 0, label: str = '', fps: float = 11.0):
        self.total = total
        self.current = 0
        self.label = label
        self.interval = 1.0 / max(2.0, fps)
        self._start = time.monotonic()
        self._frame = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self._finished_msg = None
        self._isatty = False
        try:
            self._isatty = bool(sys.stdout.isatty())
        except Exception:
            self._isatty = False

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self._start

    def __enter__(self):
        self._start = time.monotonic()
        self._render_once()
        if self._isatty:
            self._thread = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()
        return self

    def _loop(self):
        while not self._stop.wait(self.interval):
            self._render_once()

    def _render_once(self):
        with self._lock:
            if self._stop.is_set():
                return
            frame = self._frame
            self._frame += 1
            elapsed = time.monotonic() - self._start
            line = _format_progress_line(self.current, self.total, self.label, frame, elapsed)
            sys.stdout.write(_clear_prefix() + line)
            sys.stdout.flush()

    def update(self, current: int = None, total: int = None, label: str = None):
        with self._lock:
            if current is not None:
                self.current = current
            if total is not None:
                self.total = total
            if label is not None:
                self.label = label
        if not self._isatty:
            self._render_once()

    def log(self, printer, msg: str):
        """Safely print a log line above the active progress bar without garbling."""
        with self._lock:
            sys.stdout.write(_clear_prefix())
            sys.stdout.flush()
            printer(msg)
        self._render_once()

    def finish(self, summary: str = None):
        self._finished_msg = summary

    def __exit__(self, exc_type, exc_val, exc_tb):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=0.5)
            self._thread = None
        with self._lock:
            sys.stdout.write(_clear_prefix())
            sys.stdout.flush()
        if self._finished_msg and exc_type is None:
            ok(self._finished_msg)
        return False


# ── Responsive Table Renderer ─────────────────────────────────────────────────
def print_table(headers: list, rows: list):
    if not rows:
        warn(T("no_results"))
        return

    column_count = max(len(headers), *(len(row) for row in rows))
    normalized_headers = [str(h) for h in headers] + [''] * (column_count - len(headers))
    normalized_rows = [list(row) + [''] * (column_count - len(row)) for row in rows]

    col_w = [max(1, vis_len(h)) for h in normalized_headers]
    for row in normalized_rows:
        for i, cell in enumerate(row):
            col_w[i] = max(col_w[i], vis_len(str(cell)))

    # Clamp total table width to terminal width so borders never wrap
    # Total width = 1 (left border) + sum(w + 3 for w in col_w)
    avail = max(24, term_width() - 1 - (3 * column_count))
    total_w = sum(col_w)
    if total_w > avail:
        min_col = 4
        while sum(col_w) > avail:
            widest = max(range(column_count), key=lambda idx: col_w[idx])
            if col_w[widest] <= min_col:
                break
            col_w[widest] -= 1

    top = f"{C}╭" + "┬".join("─" * (w + 2) for w in col_w) + f"╮{RS}"
    mid = f"{C}├" + "┼".join("─" * (w + 2) for w in col_w) + f"┤{RS}"
    bot = f"{C}╰" + "┴".join("─" * (w + 2) for w in col_w) + f"╯{RS}"

    hdr_cells = [
        f" {BR}{W}{pad_ansi(truncate_plain(h, col_w[i]), col_w[i])}{RS} "
        for i, h in enumerate(normalized_headers)
    ]
    print(top)
    print(f"{C}│" + f"{C}│".join(hdr_cells) + f"{C}│{RS}")
    print(mid)

    for row in normalized_rows:
        cells = []
        for i, cell in enumerate(row):
            s = str(cell)
            trimmed = truncate_ansi(s, col_w[i])
            if '\x1b[' in s:
                cells.append(f" {pad_ansi(trimmed, col_w[i])}{RS} ")
            else:
                upper = s.upper()
                colour = (
                    G if ('OPEN' in upper or '+' in s or '✓' in s)
                    else (R if ('VULN' in upper or 'CRIT' in upper or 'FAIL' in upper) else W)
                )
                cells.append(f" {colour}{pad_ansi(trimmed, col_w[i])}{RS} ")
        print(f"{C}│" + f"{C}│".join(cells) + f"{C}│{RS}")
    print(bot)


def pause():
    # Non-interactive runs (pipelines, CI, subprocess, test suite) must not
    # block forever waiting on input() — just continue silently.
    if not sys.stdin.isatty():
        return
    input(f"\n  {DM}{T('press_enter')}{RS}")
