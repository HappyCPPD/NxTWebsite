# The Hunter

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** osint
**Flag:** `0xV01D{f34r_th3_0ld_bl00d_duke.chest.asks}`

---

A man was filmed in an old graveyard, tapping on a gravestone, with a strange sound in the background of the footage. We get his account name, `m.hun1`, and are told that following it may show where he turns up next. The zip has `profile-picture.webp`, `tapcode-reel.mp4` and `tapcode.wav`. The flag format is `0xV01D{part1_part2_word1.word2.word3}`, and three words joined by dots looks a lot like a what3words address.

## The picture

There is small white text in the top left corner of the profile picture: `f34r_th3`. I took that for the whole `part1_part2` at first, which turned out to be wrong.

![The Hunter, profile picture text](../images/writeups/0xv01d-final-exploit-2026-the-hunter-1.webp "1190x1190")

`m.hun1` is on Instagram with the same picture, the bio "naif" and one reel, captioned "its not that hard if u are smart enough right?". I found no other flag text there.

![The Hunter, instagram profile](../images/writeups/0xv01d-final-exploit-2026-the-hunter-2.webp "1400x900")

## The tapping

The file name says tap code, so each letter is two groups of taps: row, then column in a 5x5 grid. The gaps in `tapcode.wav` are very regular. About 0.31s separates taps in a group, 0.66s splits row from column, 0.86s starts a new letter and 1.86s starts a new word. The reel's audio decodes to the same thing.

My first grid dropped K, which gave `DUJE CHEST ASJS`. CHEST was obviously right, so only the cell at row 2, column 5 was off. In a grid where I and J share a cell, that spot is K, and the text becomes `DUKE CHEST ASKS`.

![The Hunter, reel quote](../images/writeups/0xv01d-final-exploit-2026-the-hunter-3.webp "670x1190")

`solve.py` reads the wav straight from the zip. The picture text and the rest of the quote (explained below) are typed in by hand.

```python
#!/usr/bin/env python3
"""The Hunter - decode the tap code in tapcode.wav straight out of the zip."""
import io
import sys
import zipfile

import numpy as np
from scipy.io import wavfile

# I and J share a cell, so K keeps its own spot at row 2, column 5.
GRID = ["ABCDE", "FGHIK", "LMNOP", "QRSTU", "VWXYZ"]
# Read by eye from the top left corner of profile-picture.webp.
PICTURE_TEXT = "f34r_th3"
# Not in the files: the rest of the Bloodborne line "Fear the old blood", same leetspeak.
QUOTE_REST = "0ld_bl00d"

path = sys.argv[1] if len(sys.argv) > 1 else "The Hunter.zip"
rate, pcm = wavfile.read(io.BytesIO(zipfile.ZipFile(path).read("tapcode.wav")))
pcm = pcm / np.abs(pcm).max()

# 5 ms loudness envelope, a tap starts where it crosses 0.1
hop = rate // 200
rms = [0.0] + [float(np.sqrt((pcm[i:i + hop] ** 2).mean()))
               for i in range(0, len(pcm) - hop, hop)]
taps = []
for i in range(1, len(rms)):
    t = (i - 1) * hop / rate
    if rms[i] > 0.1 >= rms[i - 1] and (not taps or t - taps[-1] > 0.15):
        taps.append(t)

# ~0.31s = same group, ~0.66s = row|column, ~0.86s = next letter, ~1.86s = next word
counts, gaps = [1], []
for a, b in zip(taps, taps[1:]):
    if b - a < 0.45:
        counts[-1] += 1
    else:
        gaps.append(b - a)
        counts.append(1)

words = [""]
for i in range(0, len(counts), 2):
    row, col = counts[i], counts[i + 1]
    words[-1] += GRID[row - 1][col - 1].lower()
    if i + 1 < len(gaps) and gaps[i + 1] > 1.4:
        words.append("")

print("taps  :", len(taps))
print("pairs :", " ".join(f"{counts[i]}{counts[i+1]}" for i in range(0, len(counts), 2)))
print("words :", ".".join(words))
print("flag  : 0xV01D{%s_%s_%s}" % (PICTURE_TEXT, QUOTE_REST, ".".join(words)))
```

```
$ python3 solve.py
taps  : 80
pairs : 14 45 25 15 13 23 15 43 44 11 43 25 43
words : duke.chest.asks
flag  : 0xV01D{f34r_th3_0ld_bl00d_duke.chest.asks}
```

## Checking the address

[///duke.chest.asks](https://what3words.com/duke.chest.asks) is a square on Greyfriars Kirk in Edinburgh, in the middle of Greyfriars Kirkyard, which fits the old graveyard in the description. `duje.chest.asjs` is not an address: the site ignores it and shows its default square instead.

![The Hunter, tap code](../images/writeups/0xv01d-final-exploit-2026-the-hunter-4.webp "1600x950")

## The missing half

`0xV01D{f34r_th3_duke.chest.asks}` was rejected, and so was the version with `duje.chest.asjs`. The address had already checked out on the map, so the problem had to be in front of it: `f34r_th3` is only part 1.

The reel has "...Beasts all over the shop..." written across the top, which is Father Gascoigne's line in Bloodborne. The drawing is him too.

![The Hunter, what3words greyfriars](../images/writeups/0xv01d-final-exploit-2026-the-hunter-5.webp "1400x900")

![The Hunter, father gascoigne](../images/writeups/0xv01d-final-exploit-2026-the-hunter-6.webp "1400x900")

The game's best known line is "Fear the old blood", so part 2 is the rest of it in the same leetspeak, `0ld_bl00d`. I never found that text in the files or on the account. I worked it out from the quote, and the flag was right.

![The Hunter, fear the old blood](../images/writeups/0xv01d-final-exploit-2026-the-hunter-7.webp "1400x900")

![The Hunter, solver flag](../images/writeups/0xv01d-final-exploit-2026-the-hunter-8.webp "1600x948")

```
0xV01D{f34r_th3_0ld_bl00d_duke.chest.asks}
```
