#!/usr/bin/env python3
"""Generate IcyNG launcher icon assets: blue+black orbit identity with bold
readable "Icy" text. No icy/frost motifs. Original artwork."""
import math, os
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.join(os.path.dirname(__file__), "..", "app", "src", "main", "res")
FONT = os.environ.get("ICYNG_ICON_FONT", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf")  # Pillow pinned in docs/DEPENDENCIES.md
S = 1024

def gradient_bg(size):
    img = Image.new("RGB", (size, size))
    px = img.load()
    cx, cy = size * 0.5, size * 0.42
    maxd = math.hypot(size, size) * 0.62
    inner = (16, 32, 66)    # deep navy blue
    outer = (5, 7, 13)      # near black
    for y in range(size):
        for x in range(size):
            t = min(1.0, math.hypot(x - cx, y - cy) / maxd)
            px[x, y] = tuple(int(inner[i] + (outer[i] - inner[i]) * t) for i in range(3))
    return img

def draw_foreground(size, safe=0.66):
    """Transparent foreground: orbit ring + amber node + 'Icy' + teal route.
    Content fits inside the adaptive-icon safe zone (center `safe` fraction)."""
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    c = size / 2
    r = size * safe / 2 * 0.94
    lw = max(4, int(size * 0.055))
    # orbit ring (electric blue) with teal arc segment
    d.ellipse([c - r, c - r, c + r, c + r], outline=(47, 107, 255, 255), width=lw)
    d.arc([c - r, c - r, c + r, c + r], start=18, end=118, fill=(0, 194, 168, 255), width=lw)
    # amber orbit node at top of ring
    nr = size * 0.038
    d.ellipse([c - nr, c - r - nr, c + nr, c - r + nr], fill=(245, 165, 36, 255))
    # bold readable text "Icy"
    font = ImageFont.truetype(FONT, int(size * 0.34))
    d.text((c, c - size * 0.055), "Icy", font=font, fill=(242, 246, 255, 255), anchor="mm")
    # teal route line with station dots under the text
    y = c + size * 0.145
    x0, x1 = c - r * 0.55, c + r * 0.55
    d.line([x0, y, x1, y], fill=(0, 194, 168, 255), width=max(3, int(size * 0.018)))
    for fx in (0.0, 0.5, 1.0):
        x = x0 + (x1 - x0) * fx
        dr = size * 0.020
        d.ellipse([x - dr, y - dr, x + dr, y + dr], fill=(245, 165, 36, 255) if fx == 0.5 else (110, 168, 255, 255))
    return img

def full_icon(size, round_mask=False):
    img = gradient_bg(size).convert("RGBA")
    fg = draw_foreground(size, safe=0.80)
    img.alpha_composite(fg)
    if round_mask:
        mask = Image.new("L", (size, size), 0)
        ImageDraw.Draw(mask).ellipse([0, 0, size, size], fill=255)
        out = Image.new("RGBA", (size, size), (0, 0, 0, 0))
        out.paste(img, (0, 0), mask)
        return out
    return img

def save(img, *parts):
    path = os.path.join(ROOT, *parts)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    img.save(path)
    print(path, img.size)

# Adaptive icon layers (xxxhdpi 108dp = 432px); aapt scales for other densities
save(gradient_bg(432).convert("RGBA"), "mipmap-xxxhdpi", "ic_launcher_background.png")
save(draw_foreground(432), "mipmap-xxxhdpi", "ic_launcher_foreground.png")
# Legacy launcher icons, all densities
for folder, px in [("mipmap-mdpi", 48), ("mipmap-hdpi", 72), ("mipmap-xhdpi", 96),
                   ("mipmap-xxhdpi", 144), ("mipmap-xxxhdpi", 192)]:
    save(full_icon(px), folder, "ic_launcher.png")
    save(full_icon(px, round_mask=True), folder, "ic_launcher_round.png")
# Preview for Ali (squircle presentation)
prev = full_icon(512)
mask = Image.new("L", (512, 512), 0)
ImageDraw.Draw(mask).rounded_rectangle([0, 0, 512, 512], radius=110, fill=255)
out = Image.new("RGBA", (512, 512), (0, 0, 0, 0))
out.paste(prev, (0, 0), mask)
preview_path = os.environ.get("ICYNG_ICON_PREVIEW", "/tmp/IcyNG-icon.png")
out.save(preview_path)
print(preview_path, out.size)

# ---- Icon variants (changeable launcher icons, all with readable "Icy") ----
VARIANTS = {
    # id: (bg_inner, bg_outer, ring, arc, node, text, route)
    "blue":   ((16,32,66),(5,7,13),(47,107,255),(0,194,168),(245,165,36),(242,246,255),(0,194,168)),
    "light":  ((255,255,255),(226,234,248),(29,78,216),(14,116,144),(217,119,6),(10,20,45),(14,116,144)),
    "teal":   ((7,42,37),(3,16,14),(45,212,191),(56,189,248),(245,165,36),(236,253,249),(56,189,248)),
    "violet": ((42,22,84),(13,7,24),(167,139,250),(34,211,238),(245,165,36),(245,240,255),(34,211,238)),
    "amber":  ((52,40,18),(18,16,11),(245,158,11),(45,212,191),(245,158,11),(255,248,236),(45,212,191)),
    "mono":   ((38,38,42),(0,0,0),(255,255,255),(160,160,168),(255,255,255),(255,255,255),(160,160,168)),
}

def gradient_bg_c(size, inner, outer):
    img = Image.new("RGB", (size, size)); px = img.load()
    cx, cy = size * 0.5, size * 0.42
    maxd = math.hypot(size, size) * 0.62
    for y in range(size):
        for x in range(size):
            t = min(1.0, math.hypot(x - cx, y - cy) / maxd)
            px[x, y] = tuple(int(inner[i] + (outer[i] - inner[i]) * t) for i in range(3))
    return img

def foreground_c(size, colors, safe=0.66):
    _, _, ring_c, arc_c, node_c, text_c, route_c = colors
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img); c = size / 2
    r = size * safe / 2 * 0.94; lw = max(4, int(size * 0.055))
    d.ellipse([c-r, c-r, c+r, c+r], outline=ring_c + (255,), width=lw)
    d.arc([c-r, c-r, c+r, c+r], start=18, end=118, fill=arc_c + (255,), width=lw)
    nr = size * 0.038
    d.ellipse([c-nr, c-r-nr, c+nr, c-r+nr], fill=node_c + (255,))
    font = ImageFont.truetype(FONT, int(size * 0.34))
    d.text((c, c - size * 0.055), "Icy", font=font, fill=text_c + (255,), anchor="mm")
    y = c + size * 0.145; x0, x1 = c - r * 0.55, c + r * 0.55
    d.line([x0, y, x1, y], fill=route_c + (255,), width=max(3, int(size * 0.018)))
    for fx in (0.0, 0.5, 1.0):
        x = x0 + (x1 - x0) * fx; dr = size * 0.020
        d.ellipse([x-dr, y-dr, x+dr, y+dr], fill=(node_c if fx == 0.5 else ring_c) + (255,))
    return img

def full_c(size, colors, round_mask=False):
    img = gradient_bg_c(size, colors[0], colors[1]).convert("RGBA")
    img.alpha_composite(foreground_c(size, colors, safe=0.80))
    if round_mask:
        mask = Image.new("L", (size, size), 0)
        ImageDraw.Draw(mask).ellipse([0, 0, size, size], fill=255)
        out = Image.new("RGBA", (size, size), (0, 0, 0, 0))
        out.paste(img, (0, 0), mask); return out
    return img

for vid, colors in VARIANTS.items():
    save(gradient_bg_c(432, colors[0], colors[1]).convert("RGBA"),
         "mipmap-xxxhdpi", f"ic_{vid}_background.png")
    save(foreground_c(432, colors), "mipmap-xxxhdpi", f"ic_{vid}_foreground.png")
    for folder, px in [("mipmap-mdpi",48),("mipmap-hdpi",72),("mipmap-xhdpi",96),
                       ("mipmap-xxhdpi",144),("mipmap-xxxhdpi",192)]:
        save(full_c(px, colors), folder, f"ic_{vid}.png")
        save(full_c(px, colors, round_mask=True), folder, f"ic_{vid}_round.png")
    for suffix in ("", "_round"):
        xml = ('<?xml version="1.0" encoding="utf-8"?>\n'
               '<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">\n'
               f'    <background android:drawable="@mipmap/ic_{vid}_background" />\n'
               f'    <foreground android:drawable="@mipmap/ic_{vid}_foreground" />\n'
               '    <monochrome android:drawable="@drawable/ic_launcher_monochrome" />\n'
               '</adaptive-icon>\n')
        path = os.path.join(ROOT, "mipmap-anydpi-v26", f"ic_{vid}{suffix}.xml")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "w").write(xml); print(path)

# Preview sheet of all icons (3x2)
sheet = Image.new("RGBA", (3 * 340, 2 * 340), (20, 24, 36, 255))
for i, (vid, colors) in enumerate(VARIANTS.items()):
    icon = full_c(300, colors)
    mask = Image.new("L", (300, 300), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, 300, 300], radius=64, fill=255)
    cell = Image.new("RGBA", (300, 300), (0, 0, 0, 0)); cell.paste(icon, (0, 0), mask)
    sheet.alpha_composite(cell, ((i % 3) * 340 + 20, (i // 3) * 340 + 20))
sheet_path = os.environ.get("ICYNG_ICON_SHEET", "/tmp/IcyNG-icons.png")
sheet.save(sheet_path); print(sheet_path, sheet.size)
