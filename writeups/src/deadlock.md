# DEADLOCK

**Event:** L3m0n CTF 2026
**Category:** osint
**Flag:** `L3m0n{24062026_AMD_AI2493_6E5160_1830}`

---

A photo of "two commercial passenger airliners locked nose-to-nose on an
active taxiway" at an unnamed Indian airport. Find the airfield, the two
flights, and the exact local time, formatted as
`L3m0n{DDMMYYYY_IATA_FLIGHT1_FLIGHT2_HHMM}`.

::: spoiler Hint
If an aviation incident photo has zero metadata and matches no article
about the actual event, the picture itself was never meant to be the
clue.
:::

## The image is a decoy

`flights_collide.png` has no EXIF, no PNG text chunks, nothing appended
after IEND, and `zsteg -a` finds nothing in it either. It shows an Air
India A320neo taxiing past what looks like a Mumbai business-jet apron -
and no actual news coverage of the real incident uses this picture. The
brief's own hints about "terminal architecture" and "apron geometries"
are a dead end; the real way in is plain news search.

![flights_collide.png: an Air India A320neo taxiing at a Mumbai-looking apron, with no metadata and no link to the real incident](../images/writeups/l3m0n-deadlock-1.jpg "799x590")

## Finding the real event

Searching for an Air India / IndiGo taxiway face-off turns up one
incident with consistent details across several outlets:

- **Date:** Wednesday 24 June 2026 -> `24062026`
- **Airfield:** Sardar Vallabhbhai Patel International, Ahmedabad ->
  `AMD`. The DGCA statement says the arriving jet landed on runway 23,
  was cleared to taxi via C and G, and continued along taxiway P
  instead.
- **Inbound:** Air India `AI2493` (Mumbai to Ahmedabad) - the flight
  that took the wrong turn.
- **Outbound:** IndiGo `6E5160` (Ahmedabad to Mumbai), taxiing out on P
  when ATC told both aircraft to give way; neither one touched.

::: insight
The brief says "inbound and outbound" in that order, and every article
names the Air India flight first, giving `AI2493_6E5160`. Hyphens and
spaces get stripped from the flight codes entirely, matching the house
style of this author's sibling challenges.
:::

## The time: deliberately conflicting sources

The brief warns about this directly - "conflicting incident reports" -
and three different outlets genuinely disagree:

| source | time |
|---|---|
| Tribune / PTI wire copy | "around 6.30 pm" |
| Aviation A2Z, News Arena India, TravelAndTourWorld | "around 8 pm" |
| NDTV | "7.59 pm" |

::: pitfall
NDTV's 7:59 pm looked the most trustworthy at first - it's the only
source giving a time down to the minute rather than a rounded "around"
figure. Submitting `..._1959` first was rejected.

The real answer, 18:30, was then ruled out for what looked like a solid
reason: AI2493's scheduled arrival is 19:05, which seemed to make a
taxiway face-off at 18:30 impossible. That reasoning used the flight's
*current* timetable pulled from a live tracker, not its June 2026
schedule - a different time period entirely. The 18:30 PTI wire time,
rejected for being "provably wrong," was actually correct, and sat at
the bottom of the attempt queue for several rounds because of it.
:::

```
L3m0n{24062026_AMD_AI2493_6E5160_1830}
```

::: note
When independent sources disagree on a single value, rank candidates by
which one looks like the original wire-service report that got
syndicated everywhere else - not by which one sounds most precise.
Minute-level precision from a single outlet is not automatically more
trustworthy than a rounded figure that multiple independent outlets
converge on.
:::
