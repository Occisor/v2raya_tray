#!/usr/bin/env python3
"""Build the tray icons for every state from the master icon (standard library only).

    python3 tools/make_icons.py

Reads  icons/v2raya-icon.svg           (the master artwork, edit this one)
Writes icons/v2raya-tray-<state>.svg   (what the tray loads)

    on      the master icon, unchanged
    off     the master icon in gray
    paused  the master icon + an amber pause badge
    error   the master icon in gray + a red "!" badge

Only plain shapes and gradients are used (no filters or masks), so every panel can render them.
"""
import re
import sys
from pathlib import Path

ICONS = Path(__file__).resolve().parent.parent / "icons"
MASTER = ICONS / "v2raya-icon.svg"

GRAY = ("#8b949e", "#6e7781")   # gradient stops of the gray circle
AMBER, RED = "#d29922", "#cf222e"

# Badge in the lower right corner of the 512x512 canvas; the white ring separates it from the circle.
PAUSE = ('<rect x="344" y="340" width="28" height="88" rx="8" fill="#fff"/>'
         '<rect x="396" y="340" width="28" height="88" rx="8" fill="#fff"/>')
BANG = ('<rect x="370" y="326" width="28" height="64" rx="14" fill="#fff"/>'
        '<circle cx="384" cy="420" r="16" fill="#fff"/>')


def recolor(svg, start, end):
    """Replace the two stops of the background gradient."""
    svg, n0 = re.subn(r'(<stop offset="0" stop-color=")[^"]*(")', rf"\g<1>{start}\g<2>", svg)
    svg, n1 = re.subn(r'(<stop offset="1" stop-color=")[^"]*(")', rf"\g<1>{end}\g<2>", svg)
    if n0 != 1 or n1 != 1:
        sys.exit("master icon: expected a gradient with exactly two <stop> elements (offset 0 and 1)")
    return svg


def badge(svg, fill, glyph):
    group = (f'  <g id="status-badge">\n'
             f'    <circle cx="378" cy="378" r="124" fill="{fill}" stroke="#fff" stroke-width="14"/>\n'
             f'    <g transform="translate(378 378) scale(1.12) translate(-384 -384)">{glyph}</g>\n  </g>\n')
    return svg.replace("</svg>", group + "</svg>")


def retitle(svg, text):
    return re.sub(r'(<title id="title">)[^<]*(</title>)', rf"\g<1>{text}\g<2>", svg)


def main():
    if not MASTER.exists():
        sys.exit(f"missing {MASTER}")
    master = MASTER.read_text(encoding="utf-8")
    gray = recolor(master, *GRAY)
    variants = {
        "on": ("V2RayA tray: active", master),
        "off": ("V2RayA tray: off", gray),
        "paused": ("V2RayA tray: paused", badge(master, AMBER, PAUSE)),
        "error": ("V2RayA tray: error", badge(gray, RED, BANG)),
    }
    for state, (title, svg) in variants.items():
        out = ICONS / f"v2raya-tray-{state}.svg"
        out.write_text(retitle(svg, title), encoding="utf-8")
        print("wrote", out.relative_to(ICONS.parent))


if __name__ == "__main__":
    main()
