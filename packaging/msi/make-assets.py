# Generates the MSI dialog/banner bitmaps and the icon from the official
# ENFORIX artwork (logo and shield placed unmodified: scaled only).
import os, sys
from PIL import Image, ImageDraw, ImageFont
root = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'assets')
NAVY, TEAL, WHITE = (16, 42, 67), (36, 199, 173), (255, 255, 255)
logo = Image.open(os.path.join(root, 'assets/brand/ENFORIX_Logo.png')).convert('RGBA')
shield = Image.open(os.path.join(root, 'assets/brand/ENFORIX_Shield.png')).convert('RGBA')
font = lambda size, w='SemiBold': ImageFont.truetype(f'/usr/share/fonts/opentype/inter/Inter-{w}.otf', size)

def fit(im, h):
    return im.resize((round(im.width * h / im.height), h), Image.LANCZOS)

def paste(bg, im, xy):
    bg.alpha_composite(im, xy)

# Dialog bitmap 493x312 (Welcome / Finish): the MSI draws text from x~180.
S = 2  # draw at 2x then downsample for clean edges
W, H = 493 * S, 312 * S
d = Image.new('RGBA', (W, H), WHITE)
g = ImageDraw.Draw(d)
P = 164 * S
g.rectangle([0, 0, P, H], fill=NAVY)
g.rectangle([P, 0, P + 3 * S, H], fill=TEAL)
card = (14 * S, 22 * S, P - 14 * S, 196 * S)
g.rounded_rectangle(card, radius=10 * S, fill=WHITE)
lg = fit(logo, card[3] - card[1] - 24 * S)
paste(d, lg, (card[0] + (card[2] - card[0] - lg.width) // 2, card[1] + 12 * S))
for i, line in enumerate(['Enforce.', 'Protect.', 'Comply.']):
    g.text((18 * S, (214 + i * 19) * S), line, font=font(15 * S), fill=TEAL if i == 1 else WHITE)
g.text((18 * S, 286 * S), 'enforix.in', font=font(10 * S, 'Medium'), fill=(170, 190, 205))
d.resize((493, 312), Image.LANCZOS).convert('RGB').save(os.path.join(out, 'dialog.bmp'))

# Banner 493x58 (inner pages): title text sits on the left, shield on the right.
W, H = 493 * S, 58 * S
b = Image.new('RGBA', (W, H), WHITE)
g = ImageDraw.Draw(b)
g.rectangle([W - 70 * S, 0, W, H], fill=NAVY)
g.polygon([(W - 70 * S, 0), (W - 82 * S, 0), (W - 70 * S, H)], fill=NAVY)
sh = fit(shield, 40 * S)
# white plate so the navy shield reads on the navy block
g.rounded_rectangle([W - 58 * S, 6 * S, W - 12 * S, H - 6 * S], radius=8 * S, fill=WHITE)
paste(b, sh, (W - 35 * S - sh.width // 2, 9 * S))
g.rectangle([0, H - 3 * S, W, H], fill=TEAL)
b.resize((493, 58), Image.LANCZOS).convert('RGB').save(os.path.join(out, 'banner.bmp'))

# Icon (Add/Remove Programs, shortcuts): shield centred on a transparent square.
sq = Image.new('RGBA', (256, 256), (0, 0, 0, 0))
s2 = fit(shield, 240)
sq.alpha_composite(s2, ((256 - s2.width) // 2, 8))
sq.save(os.path.join(out, 'enforix.ico'), sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
