# Orbital Privacy Screwer

**Event:** GlacierCTF 2026
**Category:** misc
**Flag:** `gctf{0blivtdr3s7t}`

---

> You better hide well, and you do it fast, because otherwise we will find you,
> and if we have to go to orbit for it, we will.
>
> Flagformat: gctf<something something>
> nc challs.glacierctf.com 13381

## Summary

A Python dashboard streams Server-Sent Events while it "acquires" a target, and the flag is
carried as Morse in the pauses between frames rather than in the frames themselves. The JSON
on the wire holds no symbol data, and the one field that would have leaked it in the shipped
source has been flattened in the deployed build. After the timing decode there is a second
step: the deployed encoder drops the wrapper, and Morse cannot carry case.

## What the service is

`server.py` is the whole challenge. It reads `flag.txt`, converts the flag to Morse with a
custom table, and turns that into a flat list of events, one per dot, per dash, and one
between letters. Each event carries a duration.

```python
DOT_DURATION_MS = 67
DASH_DURATION_MS = 133
SEPARATOR_DURATION_MS = 200
```

The SSE handler walks that list, writes a `step` frame for each event, then sleeps for that
event's duration:

```python
self.send_sse_message(payload)
precise_sleep(event_data["duration_ms"] / 1000.0)
```

The symbol is not in the frame. The symbol is the wait before the next frame. The flavour
text about hiding well and doing it fast is the hint.

## Two false starts

The `step` frame does carry a `pct`, and in the shipped source it is duration-weighted:

```python
pct = round((accumulated / total_duration) * 100, 2)
```

The difference between two consecutive values would then be exactly one symbol's duration,
and the flag would fall straight out of the JSON with no timing involved. On the live service
that does not happen. All 67 deltas were the same number, 1.492537, which is 100/67. The
deployed build reports flat progress, so the field is worthless. The bundled file and the
running one are not the same file, and that is worth checking early instead of assuming.

The second false start was timing a single connection. The gaps came back anywhere from 41 ms
to 234 ms:

```
143.3 119.5  60.8 217.6 148.0  65.3 117.9  85.6 171.8 143.4 ...
```

`precise_sleep` is exact on the server side, so all of that spread is transport and proxy
scheduling noise. A dot lands at 85 and a dash at 108, the classes overlap, and thresholding
that decodes garbage. The stream is deterministic though, the same 67 events in the same
order every time, so fetching it a few times and taking the per-position median cancels the
jitter:

```
133.3 134.1  66.0 201.6 133.9  65.0 134.4  65.8 201.7 ...
```

Dots then sit in 61 to 70, dashes in 132 to 138, separators in 196 to 203, and the
classification is unambiguous.

One detail that costs an afternoon if you miss it: the gap between two `step` frames is the
duration of the earlier event, so 67 steps give only 66 gaps. The last symbol is the gap from
the final `step` to the `complete` frame.

## Decoding

Splitting on the separators:

```
--. -.-. - ..-. ----- -... .-.. .. ...- - -.. .-. ...-- ... --... -
 G   C   T  F    0    B    L   I   V  T  D   R   3   S   7    T
```

Two things say this is right and not merely plausible. The counts match the constants the
server prints on boot: 30 dots, 22 dashes, 15 separators, 67 events, 7936 ms. And the
`carrier` boolean on each frame, which only distinguishes dot/dash from separator, marks the
same 15 separator positions that the timing does.

## The wrapper and the case

That decode gives `gctf0BLIVTDR3S7T`, which is not the flag. Two pieces of the flag are
simply absent from the wire, and both of them bit.

The braces are dropped. A braced 18-character flag costs 81 events with the bundled table;
the service transmits 67, which is 16 characters. The deployed encoder is not encoding the
braces at all, so what comes out is the flag with the wrapper quietly removed. Any other
character the deployed table does not know would disappear the same way, which is worth
knowing before you trust the length.

The case is not there either. The server does `flag_str.strip().upper()` before encoding, and
Morse has no case, so nothing transmitted distinguishes `0BLIVTDR3S7T` from `0blivtdr3s7t`. I
sent the uppercase form first and it was rejected. The hint for the right one is in the
bundle: the placeholder `flag.txt` shipped with the challenge is `gctffakefakefake`,
lowercase and unbraced, the same 16-character shape as the real flag.

```text
gctf{0blivtdr3s7t}
```

## Why the decode is trustworthy

The classifier is the weak link, so I ran the shipped `server.py` locally with a known dummy
in `flag.txt` and put the same script against it. `gctffakefakefake` came back as
`GCTFFAKEFAKEFAKE`, counts 24/18/15. Same thresholds, same decode path, and the answer was
known in advance.

## Flag

```text
gctf{0blivtdr3s7t}
```
