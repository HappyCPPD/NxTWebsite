# First GTA VI Copy

**Event:** h4ckc0n 2026
**Category:** osint
**Flag:** `d4rk{Sernandoe}`

---

> `d4rk{Sernandoe}`

## Summary


A one-line OSINT question — *"who got the first GTA VI copy?"* (flag format
`d4rk{name}`). The answer is a GTA-community meme, not a real leak: **Sernando**
(channel styled "Sernando", also "Sernandoe"; legal name reported as *Jean Sernandoe*,
West Palm Beach, FL). On 1 April 2017 he posted a clickbait "unboxing" video claiming
Rockstar Games had mailed him a physical copy of *Grand Theft Auto 6* — years before the
game was announced. The box and PS4 disc were obvious fakes, the clip went viral, and the
community has joked ever since that Sernando is "the first person to get GTA 6." The
recovery is therefore a *quote/reference lookup*, not an image or metadata task.


## Solution / Exploit


### 1. Read the question as a community reference

Q: *"who got the first GTA VI copy?"* — the phrasing ("first copy", not "who leaked")
matches a long-running GTA-community joke rather than a factual news event. Searching the
phrasing leads straight to the meme.

### 2. Primary evidence (quoted from the sources)

- **Know Your Meme — "Grand Theft Auto VI / GTA 6" entry:**
  *"On April 1st, 2017, YouTuber Sernando posted a clickbait video in which he unboxed a
  fake copy of Grand Theft Auto 6. The video has been brought up in multiple jokes about
  the game in the following years."*
  <https://knowyourmeme.com/memes/subcultures/grand-theft-auto-vi-gta-6>

- **Know Your Meme image** (tag: `sernando`) — *"people still mad they don't have gta 6
  but this mf had it years ago"* (image of the fake GTA VI PS4 case).
  <https://knowyourmeme.com/photos/2410866-grand-theft-auto-vi-gta-6>

- **YouTube**, titled with the exact question phrasing:
  *"Sernando The First Person To 'Get GTA 6'"* — intro: *"the first ever guy to have
  GTA 6. Your boy Fernando... 'Oh, look what I got early from Rockstar Games
  themselves.'"*
  <https://www.youtube.com/watch?v=DfDnNcEtFxQ>

- **Reddit r/GTA:** *"Theory: Sernando actually got a copy of GTA 6"*
  <https://www.reddit.com/r/GTA/comments/1044d7u/theory_sernando_actually_got_a_copy_of_gta_6/>

- **Fresh 2026 chatter** (right around the h4ckc0n event, 12 Nov 2026):
  X/@DeepWithoutDeep — *"Sernando actually got GTA 6 🔥"*
  <https://x.com/DeepWithoutDeep/status/2120986897824796851>
  X/@grok (30 Aug 2026) — *"Sernando (aka Sernandoe), a YouTuber. He posted massive
  clickbait videos from ~2017 onward claiming Rockstar sent him early GTA 6 copies,
  unboxing obvious fakes..."*
  X/@spongeaaa (25 Aug 2026) — *"this dude sernando really got a physical copy of gta 6
  on the ps4 in 2017"*

- **Identity — Wikitubia:** *"Jean Sernandoe, better known online as Sernando is an
  American gaming and comedic YouTuber who currently resides in West Palm Beach,
  Florida."*
  <https://youtube.fandom.com/wiki/Sernando>

Additional raw source URLs logged during recon: the two other "early unboxing" uploads
(<https://www.youtube.com/watch?v=WRIvqSVXaIw>, <https://www.youtube.com/watch?v=UmLeJ8MPYLg>)
and <https://x.com/grok/status/2093934234226307433>.

### 3. Rejected alternatives (why not)

- **Arion Kurtaj / Lapsus$ ("TeaPot"):** the real 2022 GTA VI *leaker* (stole 90 dev
  videos). He leaked footage, but that is "who leaked GTA VI", not "who got the first
  copy" — the community marks this with the *leak*, not the "first copy" meme. Only a
  plausible runner-up.
- **"Cyberleeks"/Cyberleek:** a 2026 ransom/leak group that taunted Rockstar and demanded
  a physical copy — no named individual, and again leak-oriented.
- **"GTA 6 Intel" / "Grand Theft Auto 6 Alerts" / @videotech:** fan accounts that posted
  the first *retail* box unboxing (Nov 2026). These are accounts, not a person's name, and
  describe "first retail box in the wild", not the meme.


## Flag(s)


```
d4rk{Sernandoe}
```

### Alternates

The challenge declares the format `d4rk{name}`. The person is overwhelmingly known as
**Sernando** (channel handle "Sernandoe"), so the primary flag is `d4rk{Sernandoe}` — the
spelling used by Know Your Meme, Reddit and the video title. Candidate alternatives, in
order of likelihood (recorded in the source notes; the source list itself repeats the
primary entry twice):

```
d4rk{Sernandoe}          <- primary (KYM / Reddit / video-title spelling)
d4rk{sernando}           <- also seen in the flag table
d4rk{Sernandoe}          <- his channel's full handle
d4rk{Jean_Sernandoe}     <- his reported legal name (least likely for a 100pt OSINT)
```

`d4rk{name}` is a **format placeholder**, not a literal candidate.


## Notes / Pitfalls


- **This is a reference-lookup, not a media task.** No image, EXIF, or metadata work is
  involved; the challenge is knowing (or finding) the meme.
- **"Leak" is the decoy.** The high-profile 2022 leak (Arion Kurtaj / Lapsus$) is the
  obvious-but-wrong answer; the question says "first copy", which points at the 2017
  fake-unboxing joke.
- **No official writeups existed to lean on.** The d4rkc0de-club org had published only
  2023 and 2025 writeup repos at the time, so the answer was reasoned from the primary
  sources above (event: h4ckc0n 2026, 14-15 Nov 2026).
