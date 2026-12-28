#!/usr/bin/env python3
"""Render assets/demo.gif, assets/social-preview.png and .claude-plugin/icon.png.

The demo runs the real scripts (provenance.py needs `gh` logged in and network)
and draws their actual output; nothing in the GIF is typed by hand.
Needs Pillow: pip install pillow
"""
import math
import os
import subprocess
import sys
import tempfile
import textwrap

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "skills", "star-tools-curator", "scripts")
sys.path.insert(0, os.path.join(ROOT, "tests"))
from fixture_files import materialize  # noqa: E402
BG, PANEL, FG, DIM = (13, 17, 23), (22, 27, 34), (230, 237, 243), (125, 133, 144)
GREEN, YELLOW, RED, BLUE = (63, 185, 80), (210, 153, 34), (248, 81, 73), (88, 166, 255)


def font(size, bold=False):
    candidates = (["consolab.ttf", "DejaVuSansMono-Bold.ttf", "Menlo.ttc"] if bold
                  else ["consola.ttf", "DejaVuSansMono.ttf", "Menlo.ttc"])
    for name in candidates:
        for folder in ("C:/Windows/Fonts", "/usr/share/fonts/truetype/dejavu", "/System/Library/Fonts"):
            path = os.path.join(folder, name)
            if os.path.exists(path):
                return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def capture(args, cwd=ROOT):
    proc = subprocess.run([sys.executable, "-I", *args], capture_output=True, text=True, encoding="utf-8", cwd=cwd)
    return proc.stdout


def provenance_lines():
    import json
    report = json.loads(capture([os.path.join(SCRIPTS, "provenance.py"), "microsoft/markitdown", "--pypi", "markitdown"]))
    lines = [
        f"repo:           {report['repo']['full_name']} (created {report['repo']['created_at'][:10]})",
        f"owner:          {report['owner']['login']} ({report['owner']['type']}, since {report['owner']['created_at'][:10]})",
        f"latest release: {report.get('latest_release')}",
        f"PyPI links to:  {', '.join(report.get('pypi', {}).get('linked_repos', []))}",
    ]
    if report["signals"]:
        for signal in report["signals"]:
            wrapped = textwrap.wrap(signal.split(". If the repo")[0], 84)
            lines += [("! " if i == 0 else "  ") + part for i, part in enumerate(wrapped)]
    else:
        lines.append("signals:        none")
    return lines


def scan_lines():
    with tempfile.TemporaryDirectory() as temp_dir:
        materialize("evil-plugin", temp_dir)
        out = capture([os.path.join(SCRIPTS, "scan.py"), "evil-plugin"], cwd=temp_dir).splitlines()
    keep = [l for l in out if l.startswith(("Files scanned", "- Plugins", "  - hook", "  - MCP", "- **high**"))]
    lines = []
    for line in keep:
        line = line.replace("**", "").replace("`", "")
        lines += textwrap.wrap(line, 88, subsequent_indent="    ")
    return lines


def color_for(line):
    if line.startswith("! ") or "high" in line[:8]:
        return RED
    if line.startswith(("  - hook", "  - MCP")) or "medium" in line[:10]:
        return YELLOW
    if line.startswith("signals:        none"):
        return GREEN
    if line.startswith(("Files scanned", "- Plugins", "repo:", "owner:", "latest release:", "PyPI links")):
        return BLUE
    return FG


def demo_gif(path):
    width, height, pad, line_h = 1000, 560, 28, 22
    mono, mono_b, title_f = font(17), font(17, True), font(15, True)
    scenes = [
        ("python3 -I scripts/provenance.py microsoft/markitdown --pypi markitdown", provenance_lines()),
        ("python3 -I scripts/scan.py evil-plugin", scan_lines()),
    ]
    frames, durations = [], []

    def frame(history, typing=None):
        image = Image.new("RGB", (width, height), BG)
        draw = ImageDraw.Draw(image)
        draw.rounded_rectangle((12, 12, width - 12, height - 12), 12, fill=PANEL)
        for i, c in enumerate((RED, YELLOW, GREEN)):
            draw.ellipse((30 + i * 22, 28, 44 + i * 22, 42), fill=c)
        draw.text((110, 26), "star-tools-curator · audit your GitHub stars before your agent installs them",
                  font=title_f, fill=DIM)
        y = 62
        rows = history + ([("$ " + typing, GREEN)] if typing is not None else [])
        rows = rows[-((height - 90) // line_h):]
        for text, colour in rows:
            draw.text((pad + 8, y), text, font=mono_b if text.startswith("$") else mono, fill=colour)
            y += line_h
        return image

    history = []
    for command, output in scenes:
        for i in range(0, len(command) + 1, 3):
            frames.append(frame(history, command[:i] + "_"))
            durations.append(45)
        history.append(("$ " + command, GREEN))
        frames.append(frame(history)); durations.append(500)
        for line in output:
            history.append((line, color_for(line)))
            frames.append(frame(history)); durations.append(140)
        durations[-1] = 2600
        history.append(("", FG))
    frames[0].save(path, save_all=True, append_images=frames[1:], duration=durations, loop=0, optimize=True)


def star_points(cx, cy, outer, inner, n=5):
    points = []
    for i in range(n * 2):
        r = outer if i % 2 == 0 else inner
        angle = math.pi / n * i - math.pi / 2
        points.append((cx + r * math.cos(angle), cy + r * math.sin(angle)))
    return points


def icon(path, size=512):
    image = Image.new("RGB", (size, size), BG)
    draw = ImageDraw.Draw(image)
    s = size / 512
    shield = [(256 * s, 40 * s), (440 * s, 110 * s), (420 * s, 300 * s), (256 * s, 470 * s),
              (92 * s, 300 * s), (72 * s, 110 * s)]
    draw.polygon(shield, fill=(31, 111, 235))
    draw.polygon(star_points(256 * s, 245 * s, 130 * s, 55 * s), fill=(255, 214, 10))
    image.save(path)


def social(path):
    width, height = 1280, 640
    image = Image.new("RGB", (width, height), BG)
    draw = ImageDraw.Draw(image)
    logo = Image.new("RGB", (200, 200), BG)
    icon_path = os.path.join(ROOT, ".claude-plugin", "icon.png")
    logo = Image.open(icon_path).resize((200, 200))
    image.paste(logo, (90, 90))
    draw.text((330, 105), "star-tools-curator", font=font(64, True), fill=FG)
    draw.text((330, 190), "Audit your GitHub stars before your agent installs them.", font=font(30), fill=DIM)
    rows = [
        ("clean", GREEN, "design skill · no hooks", "install in one project"),
        ("review", YELLOW, "plugin hooks every tool call", "do not install"),
        ("review", YELLOW, "repo moved to a 77-day-old account", "do not use"),
        ("review", YELLOW, "PyPI name owned by someone else", "do not record"),
    ]
    y = 340
    for verdict, colour, finding, action in rows:
        draw.rounded_rectangle((90, y, 1190, y + 52), 10, fill=PANEL)
        draw.text((115, y + 12), verdict.upper(), font=font(24, True), fill=colour)
        draw.text((280, y + 12), finding, font=font(24), fill=FG)
        draw.text((880, y + 12), action, font=font(24), fill=DIM)
        y += 64
    image.save(path)


def main():
    os.makedirs(os.path.join(ROOT, "assets"), exist_ok=True)
    icon(os.path.join(ROOT, ".claude-plugin", "icon.png"))
    icon(os.path.join(ROOT, "assets", "icon.png"))
    social(os.path.join(ROOT, "assets", "social-preview.png"))
    demo_gif(os.path.join(ROOT, "assets", "demo.gif"))
    for name in ("assets/demo.gif", "assets/social-preview.png", ".claude-plugin/icon.png"):
        print(name, os.path.getsize(os.path.join(ROOT, name)) // 1024, "KB")


if __name__ == "__main__":
    main()
