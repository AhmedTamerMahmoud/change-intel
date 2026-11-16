"""Server-side SVG charts (no JavaScript chart library). All text is escaped."""

from __future__ import annotations

from html import escape

F = 'font-family="Plus Jakarta Sans,Arial,sans-serif"'
GREY, YELLOW, INK = "#E4E4E4", "#FFCD57", "#0A0A0A"
RISK_COLORS = ["#E5E5E5", "#A3A3A3", "#FBAE30", "#E8590C", "#D92D20"]  # none..critical


def flow(total: int, rows: list[tuple[str, int, float, float]], baseline_n: int, w: int = 900, h: int = 320) -> str:
    """Sankey-like split of all changes into fast path / targeted tests / tests + reviewer."""
    meta = {"fast": ("Fast path", "baseline scans only", GREY),
            "targeted": ("Targeted tests", "baseline + tests the change needs", YELLOW),
            "review": ("Tests + reviewer", "high or critical risk", INK)}
    H = 236.0
    sx, tx, bw = 150, 440, 12
    hs = [max(8.0, (n / total) * H) if total else 8.0 for _, n, _, _ in rows]
    ys, y = [], 12.0
    for i, hh in enumerate(hs):  # stack the target nodes with room for their two-line labels
        ys.append(y)
        y += max(hh, 44) + 30
    src_top = 40.0
    o = [f'<svg class="chart" width="100%" viewBox="0 0 {w} {max(h, int(y))}" role="img" aria-label="Where every change went">']
    s_h = sum(hs)
    o.append(f'<rect x="{sx}" y="{src_top}" width="{bw}" height="{s_h:.1f}" rx="3" fill="{INK}"/>')
    o.append(f'<text x="{sx-16}" y="{src_top+s_h/2-6:.1f}" text-anchor="end" {F} font-size="34" font-weight="800" fill="{INK}">{total:,}</text>')
    o.append(f'<text x="{sx-16}" y="{src_top+s_h/2+16:.1f}" text-anchor="end" {F} font-size="13" fill="#8A8A8A">changes</text>')
    sy = src_top
    for (key, n, avg_t, avg_m), y0, hh in zip(rows, ys, hs):
        name, desc, col = meta[key]
        x0, x1, cx = sx + bw, tx, (sx + bw + tx) / 2
        band = "#EEEEEE" if col == GREY else col
        op = "1" if col == GREY else ".85"
        o.append(f'<path d="M{x0},{sy:.1f} C{cx},{sy:.1f} {cx},{y0:.1f} {x1},{y0:.1f} L{x1},{y0+hh:.1f} '
                 f'C{cx},{y0+hh:.1f} {cx},{sy+hh:.1f} {x0},{sy+hh:.1f} Z" fill="{band}" fill-opacity="{op}"/>')
        o.append(f'<rect x="{tx}" y="{y0:.1f}" width="{bw}" height="{hh:.1f}" rx="3" fill="{"#BDBDBD" if col == GREY else col}"/>')
        ly, lx = y0 + hh / 2, tx + 36
        o.append(f'<text x="{lx}" y="{ly-8:.1f}" {F} font-size="15" font-weight="700" fill="{INK}">{name}</text>')
        o.append(f'<text x="{lx}" y="{ly+12:.1f}" {F} font-size="12.5" fill="#8A8A8A">{desc}</text>')
        qx = lx + 230
        squares = round(avg_t) if n else 0
        for i in range(min(squares, 12)):
            o.append(f'<rect x="{qx + i*13}" y="{ly-11:.1f}" width="10" height="10" rx="2" fill="{"#DADADA" if i < baseline_n else YELLOW}"/>')
        tm = f"≈ {avg_m:.0f} min · {avg_t:.1f} tests" if n else "none yet"
        o.append(f'<text x="{qx}" y="{ly+12:.1f}" {F} font-size="12.5" fill="#525252">{tm}</text>')
        pct = 100 * n / total if total else 0
        o.append(f'<text x="{w-4}" y="{ly-2:.1f}" text-anchor="end" {F} font-size="24" font-weight="700" fill="{INK}">{n:,}</text>')
        o.append(f'<text x="{w-4}" y="{ly+16:.1f}" text-anchor="end" {F} font-size="12.5" fill="#8A8A8A">{pct:.1f}%</text>')
        sy += hh
    o.append("</svg>")
    return "".join(o)


def risk_bars(by_day: list[dict], w: int = 880, h: int = 220) -> str:
    left, bottom, top = 36, 26, 10
    ph, pw = h - bottom - top, w - left
    mx = max([sum(d["counts"]) for d in by_day] + [4])
    step = max(1, -(-mx // 4))
    mx = step * 4
    o = [f'<svg class="chart" width="100%" viewBox="0 0 {w} {h}" {F} font-size="11" fill="#A3A3A3" role="img" aria-label="Risk per day">']
    for v in range(0, mx + 1, step):
        y = top + ph - v / mx * ph
        dash = "" if v == 0 else ' stroke-dasharray="3 4"'
        o.append(f'<line x1="{left}" x2="{w}" y1="{y:.1f}" y2="{y:.1f}" stroke="#F0F0F0"{dash}/><text x="{left-10}" y="{y+4:.1f}" text-anchor="end">{v}</text>')
    slot = pw / len(by_day)
    bw = slot * 0.46
    for i, d in enumerate(by_day):
        x, y = left + i * slot + (slot - bw) / 2, top + ph
        segs = [(k, c) for k, c in enumerate(d["counts"]) if c]
        for j, (k, c) in enumerate(segs):
            hh = c / mx * ph
            y -= hh
            o.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bw:.1f}" height="{max(hh - (1.5 if j < len(segs)-1 else 0), 1):.1f}" '
                     f'rx="{3 if j == len(segs)-1 else 0}" fill="{RISK_COLORS[k]}"><title>{escape(d["label"])}: {c}</title></rect>')
        if i % 2 == 0:
            o.append(f'<text x="{x+bw/2:.1f}" y="{h-6}" text-anchor="middle">{escape(d["label"])}</text>')
    o.append("</svg>")
    return "".join(o)


def dumbbell(rows: list[tuple[str, float, float, float]], w: int = 880) -> str:
    """rows: (label, rules-only %, model %, target %)."""
    lo, hi = 50, 100
    lx, rx = 230, w - 40
    X = lambda v: lx + (max(lo, min(hi, v)) - lo) / (hi - lo) * (rx - lx)  # noqa: E731
    rh = 64
    h = 40 + rh * len(rows)
    o = [f'<svg class="chart" width="100%" viewBox="0 0 {w} {h}" {F} role="img" aria-label="Rules only versus rules plus model">']
    for v in range(lo, hi + 1, 10):
        o.append(f'<line x1="{X(v):.1f}" x2="{X(v):.1f}" y1="8" y2="{h-24}" stroke="#F0F0F0"/>'
                 f'<text x="{X(v):.1f}" y="{h-6}" text-anchor="middle" font-size="11.5" fill="#A3A3A3">{v}%</text>')
    for i, (lab, a, b, t) in enumerate(rows):
        y = 30 + i * rh
        o.append(f'<text x="0" y="{y+5}" font-size="14" font-weight="600" fill="{INK}">{escape(lab)}</text>')
        o.append(f'<line x1="{X(t):.1f}" x2="{X(t):.1f}" y1="{y-16}" y2="{y+16}" stroke="{INK}" stroke-width="2" stroke-dasharray="3 3"/>')
        o.append(f'<line x1="{X(a):.1f}" x2="{X(b):.1f}" y1="{y}" y2="{y}" stroke="{YELLOW}" stroke-width="6" stroke-linecap="round" stroke-opacity=".45"/>')
        o.append(f'<circle cx="{X(a):.1f}" cy="{y}" r="7" fill="#fff" stroke="#BDBDBD" stroke-width="3"/>')
        o.append(f'<circle cx="{X(b):.1f}" cy="{y}" r="8" fill="{YELLOW}" stroke="{INK}" stroke-width="2"/>')
        o.append(f'<text x="{X(a):.1f}" y="{y+26}" text-anchor="middle" font-size="12" fill="#8A8A8A">{a}</text>')
        o.append(f'<text x="{X(b):.1f}" y="{y+26}" text-anchor="middle" font-size="13" font-weight="700" fill="{INK}">{b}</text>')
    o.append("</svg>")
    return "".join(o)
