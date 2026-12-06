#!/usr/bin/env python3
"""Generate docs/demo.gif: a fake terminal drawn with Pillow from REAL Silent
output recorded in docs/demo_*.ansi (no screen capture, no metadata in the
GIF). Target is a local, fully fabricated demo site + fake TCP listeners —
never a real external host.

Re-record (against the bundled local demo server only):
    python3 docs/demo_server.py 18820 &
    cd docs
    script -qec "stty cols 110; python3 ../silent.py http://127.0.0.1:18820/ --ignore-robots --delay 0.15 --sleep 3" /dev/null | tr -d '\\r' > demo_1.ansi

Usage: python3 docs/make_demo.py   (needs Pillow)
"""
import re
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
FONT = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 13)
CW, CH = 8, 17
COLS, ROWS = 126, 22
W, H = COLS * CW + 20, ROWS * CH + 44
BG, FG, BAR = (14, 20, 14), (215, 208, 198), (24, 38, 24)
LIGHT = (170, 255, 190)  # orange-tinted cursor/typed-text, matches the tool's palette
ANSI = re.compile(r"\x1b\[([0-9;]*)m")


def xterm256(n):
    """xterm 256-color index -> RGB."""
    if n < 16:
        base = [(0, 0, 0), (205, 49, 49), (13, 188, 121), (229, 229, 16), (36, 114, 200),
                (188, 63, 188), (17, 168, 205), (229, 229, 229)]
        return base[n % 8]
    if n >= 232:
        v = 8 + (n - 232) * 10
        return (v, v, v)
    n -= 16
    lv = [0, 95, 135, 175, 215, 255]
    return (lv[n // 36], lv[(n // 6) % 6], lv[n % 6])


def parse(text):
    """ANSI text -> list of lines, each a list of (char, color)."""
    lines, cur, col, pos = [], [], FG, 0

    def put(chunk):
        nonlocal cur
        for ch in chunk:
            if ch == "\n":
                lines.append(cur)
                cur = []
            else:
                cur.append((ch, col))

    for m in ANSI.finditer(text):
        put(text[pos:m.start()])
        pos = m.end()
        p = m.group(1)
        if p in ("0", ""):
            col = FG
        elif p.startswith("38;5;"):
            col = xterm256(int(p.split(";")[2]))
    put(text[pos:])
    if cur:
        lines.append(cur)
    wrapped = []
    for ln in lines:
        if not ln:
            wrapped.append(ln)
            continue
        for i in range(0, len(ln), COLS):
            wrapped.append(ln[i:i + COLS])
    return wrapped


def render(lines, cursor=True):
    im = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(im)
    d.rectangle([0, 0, W, 24], fill=BAR)
    for i, c in enumerate([(200, 70, 60), (210, 180, 60), (120, 90, 200)]):
        d.ellipse([10 + i * 18, 7, 20 + i * 18, 17], fill=c)
    d.text((W // 2 - 55, 5), "silent - demo", font=FONT, fill=(205, 160, 120))
    lines = lines[-ROWS:]
    for y, line in enumerate(lines):
        for x, (ch, col) in enumerate(line[:COLS]):
            d.text((10 + x * CW, 32 + y * CH), ch, font=FONT, fill=col)
    if cursor and lines:
        x0 = 10 + min(len(lines[-1]), COLS) * CW
        y0 = 32 + (len(lines) - 1) * CH
        d.rectangle([x0, y0, x0 + CW - 2, y0 + CH - 3], fill=(90, 220, 120))
    return im


frames, durs = [], []


def add(lines, ms, cursor=True):
    frames.append(render(lines, cursor))
    durs.append(ms)


def typed(lines, text, ms=45):
    for i in range(1, len(text) + 1):
        add(lines[:-1] + [lines[-1] + [(c, LIGHT) for c in text[:i]]], ms)
    lines[-1] = lines[-1] + [(c, LIGHT) for c in text]


def scene(cmd, ansi_file, line_ms=(110, 230), hold=2600, note=None):
    screen = [[(c, (190, 150, 110)) for c in "$ "]]
    add(screen, 500)
    typed(screen, cmd)
    add(screen, 500, False)
    out = [ln for ln in parse((HERE / ansi_file).read_text())]
    banner_rows = 6
    for i, ln in enumerate(out):
        screen.append(ln)
        add(screen, line_ms[0] if i < banner_rows else line_ms[1], False)
    if note:
        screen += [[], [(c, (150, 125, 100)) for c in note]]
        add(screen, 300, False)
    add(screen, hold, False)


scene("silent.py http://127.0.0.1:18820/", "demo_1.ansi", hold=3400,
      note="# bundled local demo server only, never a real host")

frames[0].save(HERE / "demo.gif", save_all=True, append_images=frames[1:], duration=durs,
               loop=0, optimize=True)
print(f"{len(frames)} frames -> docs/demo.gif")
