# Step 2: python -I scripts/logo-sizes.py <cutout.png> assets
import sys
from PIL import Image
src, out = sys.argv[1], sys.argv[2]
im = Image.open(src).convert("RGBA")
x0, y0, size = 26, -14, 350          # wide enough that neither pigtail is cut off
canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
canvas.alpha_composite(im.crop((x0, max(y0, 0), x0 + size, y0 + size)), (0, max(-y0, 0)))
canvas.resize((192, 192), Image.LANCZOS).save(f"{out}/logo-192.png", optimize=True)
for px in (32, 64):
    canvas.resize((px, px), Image.LANCZOS).save(f"{out}/favicon-{px}.png", optimize=True)
# iOS paints transparency black, so the home-screen icon gets the site's panel colour behind her.
tile = Image.new("RGBA", (180, 180), (34, 33, 30, 255))
tile.alpha_composite(canvas.resize((180, 180), Image.LANCZOS))
tile.convert("RGB").save(f"{out}/apple-touch-icon.png", optimize=True)
