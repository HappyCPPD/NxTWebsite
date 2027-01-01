# The Last Groove

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** misc
**Flag:** `0xV01D{th3_gr00v3_r3m3mb3rs_th1s_s0ng}`

---

An old record turned up in a silent room, and the message on it "was never meant for ears". The handout is `record.png`, a 2000x2000 picture of the disc, and `liner_notes.txt`, which gives the exact geometry of the spiral and says the groove's sideways wobble `d(i)` is the signal.

![The Last Groove, record](../images/writeups/0xv01d-final-exploit-2026-the-last-groove-1.webp "900x900")

*The disc as shipped. The groove is one spiral, 150 turns from the rim to the label.*

## Groove to audio

The liner notes do most of the work here. There are 800 marks per turn and 120000 marks in all, played back at 12000 samples per second, so each mark is one audio sample and the song is 10 seconds long.

For each mark I sampled the picture on a short line across the groove and took the brightness centroid. How far that sits from the ideal spiral is `d(i)`. Part of the wobble repeats on every turn, so I subtracted the median turn to get rid of it.

## Audio to picture

All the energy sits between about 2500 and 2900 Hz, from 1.5 to 8.5 seconds, as short bursts on a 72.9 ms grid. I lost a lot of time treating those bursts as a modem and trying Morse, FSK and DTMF. My early spectrograms looked like noise too, and I wrongly ruled out text because of them.

What gave it away was the empty slots, which kept landing 5 apart, like gaps between letters. The text is only about 350 Hz tall, so on a normal 0-6 kHz plot it is squashed flat. Cropped to 2500-2930 Hz and stretched, it reads as text.

![The Last Groove, spectrogram](../images/writeups/0xv01d-final-exploit-2026-the-last-groove-2.webp "1560x360")

*Top is the groove, bottom is my reading typed out in DejaVu Sans Mono Bold. The letters line up all the way across.*

There are only 96 columns for 38 characters, so some thin strokes fall between columns. The left stem of each `h` is missing, which makes it look exactly like an `n`, and I read those as `h` because the words are `th3` and `th1s`. To check the rest I rendered the text in that font and compared it with the measured bursts. It correlates at 0.905, while the same line ending in `th1s_d4wn` gets 0.863 and a row of `q` gets 0.564.

The script makes the picture above. The last step is reading it by eye, so the text in `READ` is what I typed in, not something the script decodes.

```python
#!/usr/bin/env python3
"""record.png -> groove displacement -> audio -> zoomed spectrogram (the flag is drawn in it)."""
import numpy as np
from PIL import Image, ImageDraw, ImageFont
from scipy.ndimage import map_coordinates
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

N, M, R0, R1, FS = 150, 800, 920, 220, 12000
im = np.asarray(Image.open("extracted/record.png").convert("L")).astype(float)
i = np.arange(N * M)
th = 2 * np.pi * i / M
rb = R0 - (R0 - R1) * i / (N * M)

# d(i): brightness centroid across the groove, minus what repeats on every turn
off = np.linspace(-2.3, 2.3, 47)
px = np.stack([map_coordinates(im, [1000 + (rb + o) * np.sin(th), 1000 + (rb + o) * np.cos(th)], order=1) for o in off])
w = np.clip(px - 60, 0, None)
d = ((w * off[:, None]).sum(0) / np.maximum(w.sum(0), 1e-9)).reshape(N, M)
d = (d - np.median(d, 0)).ravel()

# only 2500-2930 Hz matters; product of two window lengths sharpens time and pitch
F = np.arange(2500, 2930, 4.0)
def stft(s):
    k = np.arange(-int(4 * s * FS), int(4 * s * FS) + 1) / FS
    g = np.exp(-k**2 / 2 / s**2)
    a = np.array([np.abs(np.convolve(d, g * np.exp(2j * np.pi * f * k), "same"))[::30] for f in F])
    return a / a.max()
X = np.sqrt(stft(.009) * stft(.015))

# same picture made from the text I read, for comparison
READ = "0xV01D{th3_gr00v3_r3m3mb3rs_th1s_s0ng}"
font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 64)
ref = Image.new("L", (int(font.getlength(READ)) + 20, 120))
ImageDraw.Draw(ref).text((10, 20), READ, font=font, fill=255)
ref = ref.crop(ref.getbbox())

fig, ax = plt.subplots(2, 1, figsize=(26, 6))
ax[0].imshow(X, origin="lower", aspect="auto", extent=(0, 10, F[0], F[-1]), cmap="gray_r", vmax=np.percentile(X, 99.5))
ax[0].set_xlim(1.5295, 1.5295 + 95.2 * .072867); ax[0].set_ylabel("Hz"); ax[0].set_title("groove spectrogram")
ax[1].imshow(255 - np.asarray(ref), cmap="gray", aspect="auto"); ax[1].set_title("my reading, rendered in DejaVu Sans Mono Bold")
ax[1].axis("off")
plt.tight_layout(); plt.savefig("poc/02-spectrogram.png", dpi=60)
print("wrote poc/02-spectrogram.png")
print("read by eye from the spectrogram:", READ)
```

```
wrote poc/02-spectrogram.png
read by eye from the spectrogram: 0xV01D{th3_gr00v3_r3m3mb3rs_th1s_s0ng}
```

```
0xV01D{th3_gr00v3_r3m3mb3rs_th1s_s0ng}
```
