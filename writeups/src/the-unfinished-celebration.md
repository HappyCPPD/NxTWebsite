# The Unfinished Celebration

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** osint
**Flag:** `0xV01D{jadal_el_makina_ali_saadi_david_scott_rund_al_dwaik_30062014}`

---

The handout is a still of a birthday party with every face blurred. The challenge wants the song it belongs to, then six values from three sources: the official video, a review from January 2013, and a designer's portfolio page.

## The video

The image has no useful metadata. It looked like an Arabic indie music video, and with the CTF being Jordanian and the review dated January 2013, my first guess was Jadal's "Ana Bakhaf Min El Commitment" (I'm afraid of commitment). The [official video](https://www.youtube.com/watch?v=nkeLYw18xPk) has the same party at about 1:31, with the same cake, balloons and red hat.

![The Unfinished Celebration, official video](../images/writeups/0xv01d-final-exploit-2026-the-unfinished-celebration-1.webp "985x590")

The description links the album, El Makina, and credits Ali Saadi as director of photography.

![The Unfinished Celebration, video credits](../images/writeups/0xv01d-final-exploit-2026-the-unfinished-celebration-2.webp "985x712")

## The review

Dr. Ramzi Salti reviewed the album on his Arabology blog on [January 14, 2013](https://www.arabology.org/2013/01/my-cd-review-jadal-el-makina.html). The credits in the post say "Mixing Engineer: David Scott", and track 2 is "Ana Bakhaf Min El Commitment (4:20)". The video description names the same engineer.

![The Unfinished Celebration, review](../images/writeups/0xv01d-final-exploit-2026-the-unfinished-celebration-3.webp "815x857")

## The portfolio page

The "sequence of signs" is a lyric video made only of symbols, by Rund Al Dwaik. There is a YouTube copy uploaded on 2 June 2014, which is the mirror the challenge warns about. The original is on [Behance](https://www.behance.net/gallery/17998285/Ana-Bakhaf-Min-El-Commitment-Symbol-Lyric-Video-Jadal), tagged Jadal and "Signs and Symbols".

![The Unfinished Celebration, behance date](../images/writeups/0xv01d-final-exploit-2026-the-unfinished-celebration-4.webp "1400x857")

The date needs some care. The page shows "Published: June 30th 2014", but the HTML behind it is `<time datetime="June 29th 2014">June 30th 2014</time>`. The page source has `"publishedOn":1404075720`, which is 21:02 UTC on 29 June and 00:02 on 30 June in Amman. I went with the date the page displays.

```python
#!/usr/bin/env python3
"""The Unfinished Celebration: turn the six sourced values into the flag."""
from datetime import datetime, timedelta, timezone

band = "Jadal"                  # youtube.com/watch?v=nkeLYw18xPk
album = "El Makina"             # same video description, and the review title
dop = "Ali Saadi"               # same video description
mixer = "David Scott"           # arabology.org review, January 14, 2013
creator = "Rund Al Dwaik"       # behance.net/gallery/17998285
published = 1404075720          # "publishedOn" in the Behance page source

amman = timezone(timedelta(hours=3))  # Jordan was on UTC+3 in June 2014
day = datetime.fromtimestamp(published, amman).strftime("%d%m%Y")
names = [v.lower().replace(" ", "_") for v in (band, album, dop, mixer, creator)]
print("0xV01D{" + "_".join(names + [day]) + "}")
```

```
$ python3 solve.py
0xV01D{jadal_el_makina_ali_saadi_david_scott_rund_al_dwaik_30062014}
```

## Flag

```
0xV01D{jadal_el_makina_ali_saadi_david_scott_rund_al_dwaik_30062014}
```
