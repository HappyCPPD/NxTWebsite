# Eternal Stud

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** osint
**Flag:** `0xV01D{covington_united_states_georgia_newton_county_tvd}`

---

The author forgot where a place is but knows it from "something famous". The flag wants the city, three flags associated with it, and the famous thing's abbreviation. The handout is `challenge.txt`, 2283 lines of base64.

## The place

The text starts with `/9j/4AAQ`, which is a JPEG header in base64. `base64 -d challenge.txt > challenge.jpg` gives 20 shuffled tiles cut from Google Street View: a building marked ANTIQUES, a dark green pickup, a silver sedan, a path through a park.

![Eternal Stud, decoded tiles](../images/writeups/0xv01d-final-exploit-2026-eternal-stud-1.webp "1448x578")

The title sounded like Damon Salvatore from The Vampire Diaries, and it is one of his lines: "I like being the eternal stud."

![Eternal Stud, quote](../images/writeups/0xv01d-final-exploit-2026-eternal-stud-2.webp "1500x950")

So the abbreviation is `tvd`. Its town, Mystic Falls, was filmed in Covington, Georgia, and the tiles look like a small American town square.

I pulled every Street View date around Covington square. The 2008 set had the wrong light. In May 2013 the car on the north side of the square caught the same green Ram pickup, the silver sedan next to it and the cream building across the road.

![Eternal Stud, square 2013](../images/writeups/0xv01d-final-exploit-2026-eternal-stud-3.webp "1500x950")

## The three flags

I looked around the square in the same May 2013 imagery. The pole in front of the old courthouse has three flags on it. From the top: United States, Georgia state, and a green one with a seal.

![Eternal Stud, flags 2013](../images/writeups/0xv01d-final-exploit-2026-eternal-stud-4.webp "1500x950")

The green one is the [Newton County flag](https://www.crwflags.com/fotw/flags/us-ga-ne.html). Covington is the county seat.

![Eternal Stud, pole 2026](../images/writeups/0xv01d-final-exploit-2026-eternal-stud-5.webp "1500x950")

The date matters. In the January 2026 imagery the same pole only has the US flag, so opening the square in Maps today does not show the answer.

![Eternal Stud, newton flag](../images/writeups/0xv01d-final-exploit-2026-eternal-stud-6.webp "1500x950")

## Checking it

The script decodes the handout and matches each tile against the May 2013 panorama, with two other dates from the same square as controls. The flag names are read by eye. It needs `streetlevel`, `opencv-python` and `numpy`.

```python
#!/usr/bin/env python3
"""Eternal Stud: decode the tiles, prove which Street View panorama they came from, build the flag."""
import base64
from concurrent.futures import ProcessPoolExecutor

import cv2
import numpy as np
from streetlevel import streetview

PANOS = {
    "T9bXJjsGCVcEotm1G6WYDA": "Covington square, 2013-05",
    "GEGNqlJ9v41T1CGeC3gzhw": "same square, 2016-08 (control)",
    "0QoffZ9GtNkyJRkvr1A8dg": "same square, 2017-12 (control)",
}
COLS = [(8, 263), (271, 561), (569, 829), (837, 1147), (1155, 1440)]
ROWS = [(8, 133), (141, 291), (299, 429), (437, 570)]

def count(pano_id):
    raw = base64.b64decode(open("handout/challenge.txt").read())
    img = cv2.imdecode(np.frombuffer(raw, np.uint8), 0)
    pano = streetview.get_panorama(streetview.find_panorama_by_id(pano_id), zoom=4)
    pano = cv2.cvtColor(np.asarray(pano.convert("RGB")), cv2.COLOR_RGB2GRAY)
    pano = cv2.resize(pano, (6656, 3328))[900:2300]
    sift = cv2.SIFT_create(contrastThreshold=0.02)
    kp, dp = sift.detectAndCompute(pano, None)
    flann = cv2.FlannBasedMatcher(dict(algorithm=1, trees=4), dict(checks=64))
    hits = 0
    for a, b in ROWS:
        for c, d in COLS:
            k, t = sift.detectAndCompute(img[a:b, c:d], None)
            if t is None or len(k) < 8:
                continue
            good = [m[0] for m in flann.knnMatch(t, dp, k=2)
                    if len(m) == 2 and m[0].distance < 0.75 * m[1].distance]
            if len(good) < 4:
                continue
            src = np.float32([k[m.queryIdx].pt for m in good])
            dst = np.float32([kp[m.trainIdx].pt for m in good])
            _, inliers = cv2.estimateAffine2D(src, dst, ransacReprojThreshold=5)
            hits += inliers is not None and int(inliers.sum()) >= 8
    return hits

if __name__ == "__main__":
    with ProcessPoolExecutor(3) as ex:
        for (pid, name), n in zip(PANOS.items(), ex.map(count, PANOS)):
            print(f"{n:2}/20 tiles match {pid}  {name}")
    # read by eye off the courthouse pole in panorama XhvtGXw_ReSYwPrK4J7YwQ, top to bottom
    flags = ["united_states", "georgia", "newton_county"]
    print("0xV01D{" + "_".join(["covington", *flags, "tvd"]) + "}")
```

```
$ python3 solve.py
16/20 tiles match T9bXJjsGCVcEotm1G6WYDA  Covington square, 2013-05
 0/20 tiles match GEGNqlJ9v41T1CGeC3gzhw  same square, 2016-08 (control)
 0/20 tiles match 0QoffZ9GtNkyJRkvr1A8dg  same square, 2017-12 (control)
0xV01D{covington_united_states_georgia_newton_county_tvd}
```

The challenge does not say how to spell the flag names, so `usa` against `united_states` and `newton` against `newton_county` were guesses. The site accepted this one.

## Flag

```
0xV01D{covington_united_states_georgia_newton_county_tvd}
```
