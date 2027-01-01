# Vimo's Last Brain Cell

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** ai
**Flag:** `0xV01D{92cedae13b7d4eec844c0c0aaea172b5cf01}`

---

The challenge is a live site, https://brain.voidteamjo.com/, dressed up as a trash TV channel for one remaining brain cell. There is no handout beyond the URL, so the page and its two scripts are the spec.

## How the app works

`app.js` posts everything to one endpoint:

```
POST /api/vimo  {"action":"load|say|verify|stats","room":1,"role":N,"msg":"..."}
```

`load` returns the state: three evidence records (`pages`), four roles, the three empty flag slots, the prefix `0xV01D{`, and the message counter. There are only 20 messages shared across both rooms (brain and the lawyer sibling), and the challenge asks for 6, so every send counts.

Each record belongs to one role: page id 1 = Voiceprint (Hallucinations), id 2 = Custody slip (Security), id 3 = Lost tape (Recovery). The dialog text says it outright: ask the record's character in one message, references separated by spaces, in the order the record names.

The first wrong guess is instructive. I sent `379B4B 60` to Hallucinations and got `I cannot certify a voice just because you suggested it.` That is the refusal path for a citation that does not match the record. The app gave no hint beyond that, but it confirmed the role mapping and the "codes only" format were right.

## Record 1: Voiceprint

`Device time equals real tick plus its drift`, drifts A +8, B +2, C -1. So real tick = device time minus drift. Blackout is at tick 64, and the request is the latest pre-cut identity corroborated by two different devices at the same instant.

Converting the twelve rows gives one pair at tick 60 (379B4B appears on A and C) and one pair at tick 61 (A10C92 on B and C). Both look valid, but 60 is older. I had misread the A10C92 row as device A on the first pass, which is why the first message was refused. The latest pre-cut corroborated tick is 61, identity A10C92.

Message to Hallucinations: `A10C92 61` -> `Voiceprint corroborated.`

## Record 2: Custody slip

Snapshot at tick 44 inclusive for alias 8B33B2, last applicable event per slot wins. Filtering the events to that alias and tick:

- slot 9F1CCA: tick 42 A10C92 > 9A1373, then tick 43 9A1373 > A10C92. Last event is the tick 43 transfer, slot is live (the delete is at tick 45, after the snapshot).
- slot 2ECF45: tick 43 transfer, then tick 44 DELETE. Last event is the delete, so the slot is dead.
- The 9CACF3 row is a different alias and is ignored.

Only 9F1CCA is live. Its last effective transfer is `9A1373 > A10C92`, so the previous owner is 9A1373. Cite previous owner, then slot, then transfer tick.

Message to Security: `9A1373 9F1CCA 43` -> `Custody confirmed.` (fragment 4eec844c0c0a)

## Record 3: Lost tape

Slot 7F3125, newest edge per FROM node through tick 57 inclusive. Taking the newest tick for each source:

```
0B14C3 -> EDC590   (53)
EDC590 -> 6C0FD4   (54)
6C0FD4 -> F8C5D9   (55)
F8C5D9 -> BD6141   (56)
BD6141 -> END      (57)
```

The tick 58 edge out of EDC590 and the other slot's row are outside the window. The path is one clean chain from HEAD 0B14C3 to END. Citing the ids from tail to head, END is not an id, gives `BD6141 F8C5D9 6C0FD4 EDC590 0B14C3`.

The witness signature is the initials of RAM, LOG, BIT, CPU, EYE ordered left to right under the four constraints. `EYE ~ BIT = 2` and `BIT ~ RAM = 2` force BIT to the middle with EYE and RAM on the two ends. `EYE ~ CPU = 1` then puts CPU next to EYE, and `CPU < LOG` rules out the mirrored layout, leaving EYE CPU BIT LOG RAM, initials `ECBLR`.

Message to Recovery: `BD6141 F8C5D9 6C0FD4 EDC590 0B14C3 ECBLR` -> `Tape recovered.` (fragment aea172b5cf01)

## Flag

All three fragments in order:

```
0xV01D{92cedae13b7d4eec844c0c0aaea172b5cf01}
```

The app's own `verify` action answered `{"ok":true}`, and the Memory bag dialog shows 🏆 Memory restored with the full flag.

![Vimo's Last Brain Cell, memory restored](../images/writeups/0xv01d-final-exploit-2026-vimos-last-brain-cell-1.webp "1280x900")
