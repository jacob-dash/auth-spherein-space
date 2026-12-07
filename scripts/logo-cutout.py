# Step 1: python -I scripts/logo-cutout.py <source.jpg> <cutout.png>
# Cuts the white backdrop out of the portrait: white connected to the image border
# becomes transparent; the line-art edge gets a soft alpha with the white "un-mixed".
import sys
import numpy as np
from PIL import Image
from scipy import ndimage as nd

src, out = sys.argv[1], sys.argv[2]
rgb = np.asarray(Image.open(src).convert("RGB")).astype(np.float32)
mn, mx = rgb.min(2), rgb.max(2)
whiteish = (mn > 226) & (mx - mn < 26)
lab, _ = nd.label(whiteish)
edge = np.unique(np.concatenate([lab[0], lab[-1], lab[:, 0], lab[:, -1]]))
# Backdrop the hair encloses (beside her face, between the right pigtail strands):
cent = nd.center_of_mass(whiteish, lab, range(1, lab.max() + 1))
want = ((139, 91), (162, 274), (144, 353))          # (y, x) centres of those regions
pockets = [i + 1 for i, c in enumerate(cent) if any(abs(c[0] - y) < 6 and abs(c[1] - x) < 6 for y, x in want)]
print("pockets:", pockets)
bg = np.isin(lab, np.concatenate([edge[edge > 0], pockets]))
# A ring just outside the cut: blend by how white each pixel is.
ring = nd.binary_dilation(bg, iterations=2) & ~bg
alpha = np.ones(mn.shape, np.float32)
alpha[bg] = 0
a = np.clip((255 - mn) / (255 - 170), 0, 1)
alpha[ring] = a[ring]
# Remove the white each partly transparent pixel was mixed with.
m = (alpha > 0) & (alpha < 1)
for c in range(3):
    ch = rgb[..., c]
    ch[m] = np.clip((ch[m] - 255 * (1 - alpha[m])) / alpha[m], 0, 255)
img = Image.fromarray(np.dstack([rgb, alpha[..., None] * 255]).astype(np.uint8), "RGBA")
img.save(out)
print("transparent px:", int(bg.sum()), "of", bg.size)
