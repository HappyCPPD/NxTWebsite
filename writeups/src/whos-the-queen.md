# Who's the Queen

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** osint
**Flag:** `0xV01D{the_theatre_of_living_arts_dexter_15042020_bell_works_1300_rico_revenuecat_shipaton_2026}`

---

A photo of a singer on stage, and a story about a second celebrity whose name the crowd was chanting two days after her debut album came out. The flag wants seven facts about him: the venue, his original name, the date of the photo that started it, where and when he first met fans, the playable character in his game, and the hackathon the game was entered in.

## Finding the celebrity

The singer is Violent Vira. Her debut album, Lover of a Ghost, came out on 14 November 2025. WHIP Radio [reviewed her Philadelphia show](https://whipradiotu.com/review-and-interview-violent-vira-theater-of-living-arts/) on 16 November, "just two days after", and describes fans "moshing, surfing and chanting for Larry (if you know, you know)".

Larry is Evil Larry, the black cat meme. So the wrong celebrity in the last line of the challenge is the singer, and everything after part I is about the cat.

## The seven facts

His owner told the [Two River Times](https://tworivertimes.com/long-fanged-feline-evil-larry-a-social-media-favorite-will-return-to-holmdel-next-month/) that Evil Larry is his stage name, "but at home, he's still Dexter".

The famous blurry picture is in a slideshow on her Instagram, [@hobbikats](https://www.instagram.com/p/B_ANwyFgFly/). The timestamp in the page is `2020-04-15T13:34:21.000Z`, and the caption talks about "this morning".

![Who's the Queen, convention schedule](../images/writeups/0xv01d-final-exploit-2026-whos-the-queen-1.webp "1385x2035")

The [ticket page](https://www.tickettailor.com/events/catsburyparkcatconvention/2258706) for the Catsbury Park Cat Convention at Bell Works says he is there for "his first ever meet and greet appearance on Sunday Oct 11 at 1PM". The convention schedule has a second session at 3 PM, but the first is the one that counts.

![Who's the Queen, instagram original post](../images/writeups/0xv01d-final-exploit-2026-whos-the-queen-2.webp "1400x857")

The game is Evil Larry Escape. The App Store only calls the runner Orange Cat. Its [Devpost page](https://devpost.com/software/evil-larry-escape) gives him a name: "You play an orange cat (we'll call him Rico with the blessing of RevenueCat's legal team)". The same page lists it as submitted to RevenueCat Shipaton 2026.

## The part that took all the time

I had all seven facts early and the flag still bounced, 28 times by my count. The venue was right but its name wasn't. WHIP spells it "Theater of the Living Arts" in the text and "Theater of Living Arts" in the headline, Wikipedia has "Theatre of Living Arts", and a tour listing has "Theatre Of The Living Arts". I tried all four, then spent a lot of guesses swapping `rico` for `orange_cat` and trimming the hackathon name.

Going back over the facts one at a time, I noticed that [setlist.fm](https://www.setlist.fm/setlist/violent-vira/2025/the-theatre-of-living-arts-philadelphia-pa-4b4f674e.html) lists the show at "The Theatre of Living Arts". None of my attempts had started with "the". That one was accepted.

This builds the flag from the names as the sources write them:

```python
#!/usr/bin/env python3
"""Who's the Queen: turn each name, as its source writes it, into the flag."""
import re
from datetime import datetime

venue = "The Theatre of Living Arts"           # setlist.fm, 16 Nov 2025
name = "Dexter"                                # Two River Times
posted = "2020-04-15T13:34:21.000Z"            # instagram.com/p/B_ANwyFgFly
meet = "Bell Works"                            # Ticket Tailor
start = "1PM"                                  # Ticket Tailor
runner = "Rico"                                # Devpost
hackathon = "RevenueCat Shipaton 2026"         # Devpost, "Submitted to"

def norm(s):
    return re.sub(r"[^a-z0-9 ]", "", s.lower()).replace(" ", "_")

day = datetime.fromisoformat(posted.replace("Z", "+00:00")).strftime("%d%m%Y")
hour = datetime.strptime(start, "%I%p").strftime("%H%M")
print("0xV01D{" + "_".join([norm(venue), norm(name), day, norm(meet), hour,
                            norm(runner), norm(hackathon)]) + "}")
```

```
$ python3 solve.py
0xV01D{the_theatre_of_living_arts_dexter_15042020_bell_works_1300_rico_revenuecat_shipaton_2026}
```

## Flag

```
0xV01D{the_theatre_of_living_arts_dexter_15042020_bell_works_1300_rico_revenuecat_shipaton_2026}
```
