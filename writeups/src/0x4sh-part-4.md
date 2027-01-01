# 0x4sh - Part IV

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** osint
**Flag:** `0xV01D{mani_kifhom}`

---

One lyric again, "Ana 9albi fikom ay ay", and the format `0xV01D{song_name}`. No handout.

Part II was an ElGrandeToto song and Part III was Baby Gang, so from the three artists in Part I that left Samara, the Tunisian rapper. In Arabic script the line is انا قلبي فيكم, "my heart is with you all", where the 9 stands for ق.

Searching the line did not work this time. Genius, Anghami and LRCLIB had nothing with "9albi" and "fikom" together, and the near misses I sent were rejected. Galbi Taaba has "Ana guelbi t3ab / Chkoun li fikom 7ab", and Vélo has "ana 9albi" and "fikom ay" two lines apart. A lot of Samara's songs have no written lyrics on those sites, so the answer could be sitting in one of them.

What those songs do have is a 30 second preview on Apple Music. I ran the previews through Whisper and looked for قلبي فيكم in the output. It turned up in Mani Kifhom (Demo), about 14 seconds in, and the Deezer preview, which is a different cut of the song, has the same line.

![0x4sh - Part IV, apple mani kifhom](../images/writeups/0xv01d-final-exploit-2026-0x4sh-part-4-1.webp "1280x800")
*The single on Apple Music, with the preview the line comes from.*

I never found a page with the lyrics written out, so if the intended path was a lyrics site, this is not it. The flag leaves out the "(Demo)" from the title.

The script goes through Samara's songs newest first and stops at the first preview with the line:

```python
#!/usr/bin/env python3
"""0x4sh - Part IV: transcribe Samara's previews, newest first, until one has the line.

needs ffmpeg and: pip install faster-whisper
"""
import json
import re
import subprocess
import urllib.request

import numpy as np
from faster_whisper import WhisperModel

LINE = "قلبي فيكم"      # "9albi fikom" from the clue
SAMARA = 1323201345     # Apple Music artist id

def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    return urllib.request.urlopen(req, timeout=30).read()

url = f"https://itunes.apple.com/lookup?id={SAMARA}&entity=song&sort=recent&limit=60"
songs = [s for s in json.loads(get(url))["results"] if s.get("previewUrl")]
model = WhisperModel("large-v3-turbo", device="cpu", compute_type="int8", cpu_threads=5)

for s in songs:
    pcm = subprocess.run(["ffmpeg", "-v", "error", "-i", "-", "-ac", "1", "-ar", "16000", "-f", "f32le", "-"],
                         input=get(s["previewUrl"]), capture_output=True, check=True).stdout
    segs, _ = model.transcribe(np.frombuffer(pcm, np.float32), language="ar", beam_size=5, no_speech_threshold=None,
                               condition_on_previous_text=False, temperature=[0, 0.2, 0.4])
    text = " ".join(x.text.strip() for x in segs)
    hit = re.search(rf"\S+ {LINE} \S+", text)
    print("HIT " if hit else "no  ", s["artistName"], "-", s["trackName"], flush=True)
    if hit:
        print(hit.group())
        name = re.sub(r"\s*\(.*?\)", "", s["trackName"])
        print("0xV01D{" + name.lower().replace(" ", "_") + "}")
        break
else:
    raise SystemExit("no preview has that line")
```

```
$ python3 solve.py
no   NVST & Samara - no m3lich
no   Samara - Ghyabek
no   Blingos & Samara - Ya Hbiba
no   Melly & Samara - La Camorra
no   Samara - 4 You
no   Samara - Maktoub (Demo)
no   Samara - Lili Wala Sbe7 (Demo)
HIT  Samara - Mani Kifhom (Demo)
انا قلبي فيكم اياي
0xV01D{mani_kifhom}
```

```
0xV01D{mani_kifhom}
```
