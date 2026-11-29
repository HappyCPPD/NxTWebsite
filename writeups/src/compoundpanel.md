# CompoundPanel

**Event:** L3m0n CTF 2026
**Category:** osint
**Flag:** `L3m0n{7885e3ecc9fd0f848b1f6a10a0998ea3}`

---

> A mysterious terminal holds more than meets the eye. Explore the displayed feeds, observe the
> unusual patterns, and uncover the hidden clues within the panel.

The instance is a single CRT-styled "TERMINAL LEAK" dashboard, and its typewriter intro gives
away the whole task if you actually wait for it to finish:

> One of these feeds is live. Identify the active feed, read the flagged row, OSINT the terminal
> address, and disengage the interlock to decrypt.

::: spoiler Hint 1
Five of the six feeds are dead. Look for one tiny glyph that only one board has.
:::

::: spoiler Hint 2
The form's placeholder for the station code is `PEN`. That's less of an example than it looks.
:::

## The panel

Three moving parts:

1. **Interlock switch**: starts ENGAGED ("TRACE SENSOR [ON]") and "locks the decryption bus".
2. **Six feeds, A to F**: photos of an industrial panel, each with a split-flap departure board,
   a gauge, and a green screen showing a street address.
3. **Decryption form**: posts to `/api/validate` with an 8-digit board sequence, a 1-digit gauge
   reading, a 3-letter station code and the switch state. All validation is server-side.

No EXIF, no strings, no stego in the feed images. The clues are purely visual.

## OSINT the addresses

| Feed | Screen address | Terminal |
|------|----------------|----------|
| A | `EUSTON RD N1 9AL` | King's Cross, London |
| B | `50 MASSACHUSETTS AVE` | Union Station, Washington DC |
| **C** | `7TH AVE & W 32ND ST` | **Penn Station, NYC** |
| D | `89 E 42ND ST` | Grand Central, NYC |
| E | `7TH AVE & W 32ND ST` | Penn Station, NYC |
| F | `89 E 42ND ST` | Grand Central, NYC |

::: pitfall
The addresses repeat: two Penn Stations, two Grand Centrals. The address alone can't tell you
which feed is live, and that's on purpose.
:::

::: insight
Only **Feed C** has a small green `>>` cursor to the left of its top row. That's the "active
feed", and the row it points at is the "flagged row". Everything else comes from that one image.
:::

::: steps
### Board
The flagged top row of Feed C's split-flap board reads `9 1 2 5 4 8 2 5`, so
**board = `91254825`**.

### Station
Feed C is Penn Station, so the first 3 letters give **`PEN`**, which matches the form's own hint.

### Gauge
The needle sits on the centre tick, and by eye that could be 4 or 5. It's one digit checked
server-side, so I tested all ten values instead of squinting harder.

### Interlock
Send `switch=off`. With the trace sensor on, even the right answer won't decrypt.
:::

```bash
for g in 0 1 2 3 4 5 6 7 8 9; do
  curl -sk "https://<id>.l3m0nctf.xyz/api/validate?board=91254825&gauge=$g&station=PEN&switch=off"
done
```

`gauge=5` wins:

```json
{"correct": true, "flag": "L3m0n{7885e3ecc9fd0f848b1f6a10a0998ea3}", "message": "Correct! ..."}
```

::: note
Read the briefing before digging. The whole puzzle is restated in plain English in the page
intro, and the one genuinely ambiguous reading (the gauge) has a keyspace of ten.
:::

## Flag

```
L3m0n{7885e3ecc9fd0f848b1f6a10a0998ea3}
```
