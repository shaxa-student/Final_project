"""Generate apps/web/app/theme-dark.css from apps/web/app/globals.css.

The light stylesheet hard-codes ~190 colours. Instead of hand-maintaining a parallel
dark stylesheet, every rule that sets a colour is re-emitted under
``:root[data-theme=dark]`` with each colour converted according to its *role*:

- surface (background, gradients, shadows): light tints -> dark slate with the same hue;
  saturated accent fills (buttons) are kept;
- line (borders, outlines): light -> low-contrast dark lines;
- text (color, fill, stroke): dark text -> light text with the same hue; text that is
  already light (white on accent buttons) is kept.

Re-run after changing globals.css:  python scripts/build_dark_theme.py
"""

import colorsys
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "apps/web/app/globals.css"
TARGET = ROOT / "apps/web/app/theme-dark.css"
SCOPE = ":root[data-theme=dark]"
HEX = re.compile(r"#([0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{4}|[0-9a-fA-F]{3})\b")
TEXT_PROPS = {"color", "fill", "stroke", "caret-color", "text-decoration-color", "-webkit-text-fill-color"}
LINE_PROPS = ("border", "outline", "column-rule")
SKIP_PROPS = ("mask", "-webkit-mask")
PAINT_PROPS = ("background", "border", "outline", "color", "box-shadow", "fill", "stroke")
# Root design tokens: role by name.
TOKEN_ROLES = {
    "--text": "text",
    "--muted": "text",
    "--orange": "text",
    "--accent": "accent",
    "--line": "line",
    "--graph-line": "line",
    "--phase-off": "text",
    "--step-on": "text",
}
SLATE_HUE = 222 / 360
INK = "#0b0f14"  # logo black: text on lime buttons, kept dark in both themes
LIME = "#c8f135"  # logo lime: the accent on dark backgrounds


def parse_hex(value):
    v = value[1:]
    if len(v) in (3, 4):
        v = "".join(c * 2 for c in v)
    r, g, b = (int(v[i : i + 2], 16) / 255 for i in (0, 2, 4))
    alpha = v[6:8] if len(v) == 8 else ""
    return r, g, b, alpha


def to_hex(h, light, s, alpha):
    r, g, b = colorsys.hls_to_rgb(h, max(0.0, min(1.0, light)), max(0.0, min(1.0, s)))
    return "#" + "".join(f"{round(c * 255):02x}" for c in (r, g, b)) + alpha


def convert(value, role):
    r, g, b, alpha = parse_hex(value)
    h, light, s = colorsys.rgb_to_hls(r, g, b)
    neutral = s < 0.12 or light > 0.97
    if role == "text":
        if value.lower()[:7] == INK:
            return value
        if light >= 0.6:
            return value  # already light (e.g. white text on an accent button)
        return to_hex(h, 0.95 - light * 0.55, min(s, 0.75), alpha)
    if role == "accent":
        if 60 / 360 <= h <= 100 / 360:
            return LIME + alpha  # the logo green becomes the logo lime on dark backgrounds
        return to_hex(h, min(0.72, light + 0.1), s, alpha)
    if light < 0.6 and not neutral:
        return value  # saturated fills such as primary buttons keep their colour
    if s > 0.5 and light < 0.8:
        return value  # mid-tone accents (focus rings, chart dots) stay recognisable
    if light < 0.3:
        return value  # dark masks/shadows stay dark
    hue, sat = (SLATE_HUE, 0.3) if neutral else (h, min(s, 0.4))
    if 50 / 360 <= h <= 100 / 360:
        sat = min(s, 0.14)  # lime tints darken to near-black with a hint of green, not olive
    if role == "line":
        return to_hex(hue, 0.17 + (1 - light) * 0.9, sat, alpha)
    return to_hex(hue, 0.115 + (1 - light) * 0.85, sat, alpha)  # surface: white panels -> raised dark slate


def role_for(prop):
    prop = prop.strip().lower()
    if prop.startswith("--"):
        return TOKEN_ROLES.get(prop, "surface")
    if prop in TEXT_PROPS:
        return "text"
    if prop.startswith(LINE_PROPS):
        return "line"
    return "surface"


def dark_declarations(body):
    out = []
    for decl in body.split(";"):
        if decl.strip().startswith("--bg:"):
            out.append("--bg:#0b0f14")  # page background sits below the raised panels
            continue
        if ":" not in decl:
            continue
        prop, value = decl.split(":", 1)
        name = prop.strip().lower()
        if name.startswith(SKIP_PROPS):
            continue
        # Re-emit every colour-related declaration, converted or not (e.g. `.link{border:0}`
        # or a kept accent gradient), so the dark layer preserves the light cascade order.
        if not HEX.search(value) and not name.startswith(PAINT_PROPS):
            continue
        role = role_for(prop)
        converted = HEX.sub(lambda m: convert(m.group(0), role), value)
        out.append(f"{prop.strip()}:{converted.strip()}")
    return out


def scoped(selector):
    parts = []
    for sel in selector.split(","):
        sel = sel.strip()
        if sel.startswith(":root"):
            parts.append(SCOPE + sel[len(":root") :])
        elif sel.startswith("html"):
            parts.append("html[data-theme=dark]" + sel[len("html") :])
        else:
            parts.append(f"{SCOPE} {sel}")
    return ",".join(parts)


def blocks(css):
    """Yield (prelude, body) for top-level blocks, honouring nested braces."""
    i, n = 0, len(css)
    while i < n:
        start = css.find("{", i)
        if start < 0:
            return
        prelude = css[i:start].strip()
        depth, j = 1, start + 1
        while depth and j < n:
            depth += {"{": 1, "}": -1}.get(css[j], 0)
            j += 1
        yield prelude, css[start + 1 : j - 1]
        i = j


def convert_rules(css):
    out = []
    for prelude, body in blocks(css):
        prelude = re.sub(r"^@import[^;]*;", "", prelude).strip()
        if prelude.startswith("@keyframes"):
            continue
        if prelude.startswith("@media"):
            inner = convert_rules(body)
            if inner:
                out.append(f"{prelude}{{{''.join(inner)}}}")
            continue
        decls = dark_declarations(body)
        if decls and prelude:
            out.append(f"{scoped(prelude)}{{{';'.join(decls)}}}")
    return out


def main():
    css = re.sub(r"/\*.*?\*/", "", SOURCE.read_text(), flags=re.S)
    rules = convert_rules(css)
    TARGET.write_text(
        "/* GENERATED by scripts/build_dark_theme.py from globals.css — do not edit by hand. */\n"
        f"{SCOPE}{{color-scheme:dark}}\n" + "\n".join(rules) + "\n"
    )
    print(f"wrote {TARGET}: {len(rules)} rules")


if __name__ == "__main__":
    main()
