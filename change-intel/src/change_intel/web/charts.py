"""Server-side SVG chart (no JavaScript chart library). All text is escaped."""

from __future__ import annotations

from html import escape

F = 'font-family="Plus Jakarta Sans,Arial,sans-serif"'


def dumbbell(rows: list[tuple[str, float, float, float]], w: int = 880) -> str:
    """rows: (label, rules-only %, rules + model %, target %). One row per metric, scale 50–100%."""
    lo, hi, lx, rx, rh = 50, 100, 230, w - 40, 64
    X = lambda v: lx + (max(lo, min(hi, v)) - lo) / (hi - lo) * (rx - lx)  # noqa: E731
    h = 40 + rh * len(rows)
    o = [f'<svg class="chart" width="100%" viewBox="0 0 {w} {h}" {F} role="img" aria-label="Rules only versus rules plus model">']
    for v in range(lo, hi + 1, 10):
        o.append(f'<line x1="{X(v):.1f}" x2="{X(v):.1f}" y1="8" y2="{h-24}" stroke="#F0F0F0"/>'
                 f'<text x="{X(v):.1f}" y="{h-6}" text-anchor="middle" font-size="11.5" fill="#A3A3A3">{v}%</text>')
    for i, (lab, a, b, t) in enumerate(rows):
        y = 30 + i * rh
        o.append(f'<text x="0" y="{y+5}" font-size="14" font-weight="600" fill="#0A0A0A">{escape(lab)}</text>')
        o.append(f'<line x1="{X(t):.1f}" x2="{X(t):.1f}" y1="{y-16}" y2="{y+16}" stroke="#0A0A0A" stroke-width="2" stroke-dasharray="3 3"/>')
        o.append(f'<line x1="{X(a):.1f}" x2="{X(b):.1f}" y1="{y}" y2="{y}" stroke="#FFCD57" stroke-width="6" stroke-linecap="round" stroke-opacity=".45"/>')
        o.append(f'<circle cx="{X(a):.1f}" cy="{y}" r="7" fill="#fff" stroke="#BDBDBD" stroke-width="3"/>')
        o.append(f'<circle cx="{X(b):.1f}" cy="{y}" r="8" fill="#FFCD57" stroke="#0A0A0A" stroke-width="2"/>')
        o.append(f'<text x="{X(a):.1f}" y="{y+26}" text-anchor="middle" font-size="12" fill="#8A8A8A">{a}</text>')
        o.append(f'<text x="{X(b):.1f}" y="{y+26}" text-anchor="middle" font-size="13" font-weight="700" fill="#0A0A0A">{b}</text>')
    o.append("</svg>")
    return "".join(o)
