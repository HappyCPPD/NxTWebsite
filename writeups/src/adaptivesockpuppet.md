# AdaptiveSockpuppet

**Event:** L3m0n CTF 2026
**Category:** osint
**Flag:** `L3m0n{4865e80961443b02983141afd10f77be}`

---

Nothing shipped with this one - a live instance only, a fake Twitter
clone called "Chirp" for a fictional stretch of coast that most people
left. Nine accounts, a timeline, an about page, a messages page.
`robots.txt` disallows `/messages` and adds that the autoresponder
"will not answer a crawler" - a fair description of what was about to
happen to it anyway.

One account is tagged: `@tide_lantern` (Odette Perrot) carries a small
`auto` pill on every post, and the sidebar explains it - she stopped
reading DMs and left an autoresponder behind, "one that only recognises
people it actually met."

::: spoiler Hint
The brief says the answers aren't on the starting profile. If the
obvious account isn't where the answers live, which account is it?
:::

## Reading it wrong first

Seven photos ship with the posts, six of them neon signs, each tied to a
different handle:

```
ASHCOVE PIER      @tide_lantern   "eight years of that sign buzzing over my head"
MARROWMOUTH LOCK  @grey_archive   "sign #211"
BRINEHAVEN PIER   @paper_compass  "the night everything was still fine"
MISTWICK LANDING  @hollow_atlas   "caught the letters just before the rain"
HOLLOWWICK LOCK   @low_atlas      "night bus"
MARROWHAVEN WHARF @wire_signal    "a whole box of prints from the old landing"
```

::: pitfall
Six candidate signs for a question that hadn't even been asked yet - a
reliable sign of reading the puzzle wrong. The avatars were also a dead
end (120x120, flat-color placeholders, under 800 bytes each, nothing
hidden), and a full API sweep (`/api`, `/api/hints`, `/openapi.json`,
`/flag`, `/admin`) came back uniform 404 across the board. The whole
real surface is pages plus one POST endpoint.
:::

## Finding the sockpuppet

Every profile page repeats the same nudge: "same wording? People reuse
phrases. Search a line you have seen before and see who else says it."
The brief adds that the owner ran more than one account, and that
people change handles but not habits of speech.

::: insight
Odette signs two posts with `- still tallying shutters`. Searching that
exact phrase returns **two** accounts, not one: `@tide_lantern` and
`@paper_compass` ("spare account. the old pictures live here. same me,
quieter."). `@paper_compass` is Ruben Loewen - also the account posting
"two accounts, one person, don't make it weird" and "nobody follows this
account and that's the point." That's the sockpuppet, and it's where the
real answers live, not on the tagged profile.
:::

::: pitfall
A second shared phrase, `never stopped counting buoys`, turns up on
`@amber_tram` and `@hollow_atlas` - neither of which carries the
autoresponder. That pair is a decoy aimed squarely at the
phrase-matching technique itself, there to catch anyone who stops at the
first repeated phrase they find instead of checking whether it actually
connects to the tagged account.
:::

## Answering the autoresponder

The messages page is a stage-gated chat against `@tide_lantern`,
scriptable as `POST /message {"to", "message", "sid"}` - keep the `sid`
(or the cookies) across messages or the thread forgets progress and
resets.

::: steps
### Q1: "Where did we meet? Not the town. The name on the sign."
The sockpuppet's pinned post is the one it claims it never posted
anywhere else: "the night everything was still fine," with a photo of a
green neon sign shot through rain. **Brinehaven Pier.**

![Two of the profile photos: the tagged account's ASHCOVE PIER sign on the left, the sockpuppet's green BRINEHAVEN PIER sign on the right](../images/writeups/l3m0n-adaptivesockpuppet-1.jpg "1570x451")

*Left: @tide_lantern's sign (the decoy). Right: @paper_compass's pinned photo, the answer to Q1.*

### Q2: "Which summer? Four digits."
The same account, dated 2025-06-18: "every June i mark it. nine summers
since that night, and i still don't walk down there." Nine summers back
from 2025 is **2016**. (`@low_atlas`'s "2019 was the last good summer"
is a different person's memory entirely, and not the night in
question.)

### Q3: "How did I always sign off? Word for word."
The exact phrase that led here in the first place: **still tallying
shutters.**
:::

```
L3m0n{4865e80961443b02983141afd10f77be}
```

::: note
Re-ran the whole chain afterward in a fresh session with a new cookie
jar and no carried-over `sid` - the identical flag came back, confirming
the answer isn't session-dependent. The whole puzzle in one line: the
`auto` pill points at the tagged account, the "same wording" nudge
points at a search, the search points at the real account, and every
answer lives there - the starting profile only ever supplies the phrase
you search with.
:::
