"""Renders docs/demo.gif: an illustration of the preview -> approve -> execute flow.

All names and IDs are fictitious ("Acme"). Run:  python docs/make_demo.py [path/to/monospace.ttf]
"""

import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

W, H, PAD, LINE = 1000, 600, 28, 24
BG, FG, DIM = (24, 26, 33), (220, 223, 228), (120, 126, 140)
USER, TOOL, OK, WARN, ACCENT = (125, 207, 255), (198, 160, 246), (152, 217, 130), (255, 200, 105), (255, 150, 120)


def load_font(size: int) -> ImageFont.FreeTypeFont:
    candidates = sys.argv[1:] + ["C:/Windows/Fonts/CascadiaMono.ttf", "C:/Windows/Fonts/consola.ttf",
                                 "/System/Library/Fonts/Menlo.ttc", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"]
    for c in candidates:
        if Path(c).exists():
            return ImageFont.truetype(c, size)
    return ImageFont.load_default()


FONT = load_font(17)
SMALL = load_font(14)

# (kind, text, color). kind: "type" = typed char by char, "line" = appears at once, "pause" = hold (text = seconds)
SCRIPT = [
    ("line", "Claude Code  ·  MCP server: google-ads-guardrails", DIM),
    ("line", "", FG),
    ("type", "> Pause 'Brand | Test' in Acme Search and cut its budget to 50/day", USER),
    ("pause", "0.6", None),
    ("line", "", FG),
    ("line", "● google-ads-guardrails · preview_mutate (Acme Search)", TOOL),
    ("line", "  ✓ validated by Google (validate_only) · nothing changed yet", OK),
    ("line", "", FG),
    ("line", "  change                      before        after", DIM),
    ("line", "  campaign 'Brand | Test'     ENABLED   →   PAUSED", FG),
    ("line", "  budget  amount/day          120.00    →   50.00", FG),
    ("line", "", FG),
    ("line", "  change_id chg_Q2x9fLp4 · expires in 30 min", DIM),
    ("pause", "1.2", None),
    ("line", "", FG),
    ("type", "> yes, apply it", USER),
    ("pause", "0.5", None),
    ("line", "", FG),
    ("line", "  Allow google-ads-guardrails · execute_change(chg_Q2x9fLp4)?  [y/N]  y", WARN),
    ("pause", "0.7", None),
    ("line", "● google-ads-guardrails · execute_change", TOOL),
    ("line", "  ✓ applied to live account · audit logged (user, before, result)", OK),
    ("pause", "1.4", None),
    ("line", "", FG),
    ("type", "> Now raise the Shopping budget from 100 to 400/day", USER),
    ("pause", "0.5", None),
    ("line", "● google-ads-guardrails · preview_mutate (Acme Shopping)", TOOL),
    ("line", "  × blocked: budget would rise 300%; MAX_BUDGET_INCREASE_PCT is 50%", ACCENT),
    ("pause", "3.0", None),
]


def render(lines: list[tuple[str, tuple]]) -> Image.Image:
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    for i, color in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse((PAD + i * 22, 14, PAD + i * 22 + 12, 26), fill=color)
    d.text((W - PAD, 13), "illustration · fictitious data", font=SMALL, fill=DIM, anchor="ra")
    visible = lines[-((H - 60) // LINE):]
    for i, (text, color) in enumerate(visible):
        d.text((PAD, 44 + i * LINE), text, font=FONT, fill=color)
    return img


def main() -> None:
    frames, durations, lines = [], [], []

    def snap(ms: int) -> None:
        frames.append(render(lines))
        durations.append(ms)

    for kind, text, color in SCRIPT:
        if kind == "pause":
            durations[-1] += int(float(text) * 1000)
        elif kind == "line":
            lines.append((text, color))
            snap(90)
        else:
            lines.append(("", color))
            for n in range(2, len(text) + 1, 2):
                lines[-1] = (text[:n], color)
                snap(35)
            lines[-1] = (text, color)
            snap(120)

    out = Path(__file__).with_name("demo.gif")
    pal = [f.convert("P", palette=Image.Palette.ADAPTIVE, colors=32) for f in frames]
    pal[0].save(out, save_all=True, append_images=pal[1:], duration=durations, loop=0, optimize=True)
    print(f"{out} · {len(frames)} frames · {out.stat().st_size // 1024} KB")


if __name__ == "__main__":
    main()
