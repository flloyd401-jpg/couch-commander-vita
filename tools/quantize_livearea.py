#!/usr/bin/env python3
"""Convert Vita LiveArea PNGs to non-interlaced 8-bit indexed (256-color).

VitaShell/LiveArea rejects 24-bit RGB PNGs with error 0x8010113D.
All assets are flattened opaque (no alpha/tRNS) before quantization.
"""
from pathlib import Path
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
ASSETS = {
    ROOT / "sce_sys/icon0.png": (128, 128),
    ROOT / "sce_sys/pic0.png": (960, 544),
    ROOT / "sce_sys/livearea/contents/bg.png": (840, 500),
    ROOT / "sce_sys/livearea/contents/startup.png": (280, 158),
}

for path, expected in ASSETS.items():
    with Image.open(path) as im:
        if im.size != expected:
            raise SystemExit(f"{path}: size {im.size}, expected {expected}")
        if im.mode == "P" and "transparency" not in im.info:
            print(f"already indexed {path.relative_to(ROOT)} {expected[0]}x{expected[1]}")
            continue
        # Flatten any alpha onto black, then quantize to 256-color palette.
        rgb = im.convert("RGBA")
        background = Image.new("RGBA", rgb.size, (0, 0, 0, 255))
        background.alpha_composite(rgb)
        quantized = background.convert("RGB").quantize(
            colors=256, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.FLOYDSTEINBERG
        )
        # Ensure no transparency metadata is written.
        quantized.info.pop("transparency", None)
        quantized.save(path, format="PNG", optimize=True, interlace=0)
    print(f"quantized {path.relative_to(ROOT)} {expected[0]}x{expected[1]}")
