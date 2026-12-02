#!/usr/bin/env python3
"""Regenerate the Doctor text mascot (development only; requires Pillow)."""

from pathlib import Path
import argparse

from PIL import Image

ROOT = Path(__file__).resolve().parent
# Increasing ink density on a dark terminal; all characters are plain ASCII.
RAMP = " .,:;clodxkO0KXNMW"


def convert(width: int) -> str:
    with Image.open(ROOT / "doctor-source.png") as source:
        height = round(source.height / source.width * width * 0.5)
        image = source.convert("L").resize((width, height), Image.Resampling.LANCZOS)
        rows = []
        for y in range(height):
            row = []
            for x in range(width):
                level = image.getpixel((x, y))
                # Suppress near-black noise; brighten mask detail for text glyphs.
                brightness = 0 if level < 10 else (level / 255) ** 0.65
                row.append(RAMP[round(brightness * (len(RAMP) - 1))])
            rows.append("".join(row).rstrip())
        return "\n".join(rows).strip("\n") + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--width", type=int, help="custom width in terminal columns")
    parser.add_argument("--output", type=Path, help="custom output file (requires --width)")
    args = parser.parse_args()
    if args.width is not None:
        if not 8 <= args.width <= 240:
            parser.error("--width must be between 8 and 240")
        destination = args.output or ROOT / f"doctor-{args.width}.txt"
        destination.write_text(convert(args.width), encoding="ascii")
    elif args.output is not None:
        parser.error("--output requires --width")
    else:
        for name, width in (("small", 38), ("medium", 52), ("default", 68), ("large", 76)):
            (ROOT / f"doctor-{name}.txt").write_text(convert(width), encoding="ascii")
