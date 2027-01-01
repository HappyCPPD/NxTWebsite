# The Last Night Bus

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** misc
**Flag:** `0xV01D{1fcd6efb707b35d1e292868d8dfed73a}`

---

The city timetable is a single `trips.json` with 2573 trips over 54 stops
(P00..P12, N00..N39 and EXIT). Each trip row is
`[id, from, to, departure, arrival, fare, stamp]`. Start at minute 0 on P00,
board a trip only when its departure is at least the minute you arrived,
pay its fare cumulatively, collect its stamp on arrival, finish at EXIT with
stamps ABCDEF and total fare at most 116. Ties break on earliest arrival, then
minimum fare, then the lexicographically smallest tuple of trip IDs.

## Handout

![The Last Night Bus, handout](../images/writeups/0xv01d-final-exploit-2026-the-last-night-bus-1.webp "1600x948")

The README is the whole specification. Nothing is hidden in the zip beyond
`trips.json` and `README.md`.

## Timetable recon

`jq` on the timetable: 2573 trips, and each stamp A..F appears on exactly one
trip. That collapses the search: a valid route has to include all six of these
trips, no choice about which ones.

![The Last Night Bus, timetable](../images/writeups/0xv01d-final-exploit-2026-the-last-night-bus-2.webp "1600x948")

| stamp | trip id | leg | departure | fare |
|---|---|---|---|---|
| A | 53e747a7d9fd | P00 -> P01 | 1 | 5 |
| B | 79642fc31965 | P02 -> P03 | 41 | 5 |
| C | 2fc9b1dfb790 | P04 -> P05 | 81 | 5 |
| D | 0776b2b11bbd | P06 -> P07 | 121 | 5 |
| E | 80798ae5ee75 | P08 -> P09 | 161 | 5 |
| F | 0e0b377e35fd | P10 -> P11 | 201 | 5 |

They sit on every second leg of the P-line at 40 minute spacing, which hints
that the intended route rides the P chain and catches the final P12 -> EXIT
connection.

## The dead end

First attempt reads "choose the earliest arrival" as a greedy rule: at each
stop take whichever boardable trip arrives soonest. It does reach EXIT, at
minute 228, but never touches a single stamp trip and costs 314, nearly three
times the cap.

![The Last Night Bus, stuck](../images/writeups/0xv01d-final-exploit-2026-the-last-night-bus-3.webp "1600x948")

`try.py`:

```python
#!/usr/bin/env python3
"""First attempt: greedy earliest-arrival walk.

The task says "choose the earliest arrival", so the obvious reading is to keep
taking whichever departure next reaches a stop soonest. It does reach EXIT,
but it never chases the one-off stamp trips and it blows the fare cap.
"""
import json

trips = json.load(open("trips.json"))["trips"]
by_from = {}
for t in trips:
    by_from.setdefault(t[1], []).append(t)

node, minute, fare, stamps, route = "P00", 0, 0, [], []
for _ in range(40):
    if node == "EXIT":
        break
    options = [t for t in by_from.get(node, []) if t[3] >= minute]
    if not options:
        break
    # earliest arrival, then earliest departure, then id
    t = min(options, key=lambda t: (t[4], t[3], t[0]))
    route.append(t[0])
    minute, fare, node = t[4], fare + t[5], t[2]
    if t[6]:
        stamps.append(t[6])

print(f"stops taken : {len(route)}")
print(f"arrived     : {node} at minute {minute}")
print(f"fare paid   : {fare} (cap 116)")
print(f"stamps      : {''.join(sorted(stamps)) or '(none)'}")
print("verdict     : EXIT reached with 0 of 6 stamps and over the fare cap")
```

The greedy mistake is mixing two objectives: earliest arrival at any stop is
not the same as earliest arrival at EXIT with all six stamps inside a fare
budget, and the cheap 5-fare P-line hops are not the earliest option at most
stops.

## Finding the optimal route

State is `(stop, stamp mask, fare)`. Since waiting is free, for a fixed state
an earlier arrival can replicate anything a later one can, so for each state
we keep the non-dominated `(arrival, route tuple)` pairs: a pair is dropped
when another reaches the same state no later and with a lexicographically no
larger tuple. Trips are relaxed in arrival order with a heap, boarding is
`departure >= arrival`, fare is capped at 116, and the mask is a 6-bit field
built from `BIT = {c: 1 << i}`.

The first EXIT state with mask 63 gives the earliest arrival, 249. Among the
rows at arrival 249 the smallest fare is 79, and there is exactly one route
with that `(249, 79)` pair, so the lexicographic tie-break never binds. As an
independent check a plain relaxation DP (minimal arrival per `(stop, mask,
fare)`) produced the same frontier of terminal states:

    249 / 79,  249 / 92,  251 / 63,  251 / 76,
    258 / 82,  258 / 95,  269 / 81,  269 / 94

All eight feasible finishes under the cap, earliest arrival 249, minimum fare
at 249 is 79.

![The Last Night Bus, solve](../images/writeups/0xv01d-final-exploit-2026-the-last-night-bus-4.webp "1600x948")

## solve.py

```python
#!/usr/bin/env python3
"""The Last Night Bus - earliest arrival under the fare cap with six stamps.

Model: trips.json is a timetable of (id, from, to, departure, arrival, fare,
stamp). A trip is boardable when departure >= minute you are at the stop, so
waiting is free. The six stamps A..F each exist on exactly one trip, so a valid
route must include all six of those trips and end at EXIT with total fare
<= 116. Ties break on earliest arrival, then minimum fare, then the
lexicographically smallest tuple of trip IDs.

Search: Pareto DP keyed by (stop, stamp mask, fare). For each key we keep the
non-dominated (arrival, route-tuple) pairs; a pair dominates another when it is
no later and no larger lexicographically. Trips are relaxed in arrival order.
The first EXIT row with mask 63 gives the optimal arrival, and the row with the
smallest fare at that arrival gives the unique route.
"""
import hashlib
import heapq
import json

CAP = 116
FULL = 63
STAMPS = "ABCDEF"
BIT = {c: 1 << i for i, c in enumerate(STAMPS)}

trips = json.load(open("trips.json"))["trips"]
by_from = {}
for t in trips:
    by_from.setdefault(t[1], []).append(t)

# best[(stop, mask, fare)] = list of (arrival, tuple-of-trip-ids)
best = {}

def push(stop, mask, fare, arrival, route, heap):
    key = (stop, mask, fare)
    front = best.setdefault(key, [])
    for a, r in front:                       # already beaten or tied?
        if a <= arrival and r <= route:
            return
    front[:] = [(a, r) for a, r in front if not (arrival <= a and route <= r)]
    front.append((arrival, route))
    heapq.heappush(heap, (arrival, fare, route, stop, mask))

heap = []
push("P00", 0, 0, 0, (), heap)
finished = []

while heap:
    arrival, fare, route, stop, mask = heapq.heappop(heap)
    if (arrival, route) not in best.get((stop, mask, fare), []):
        continue
    if stop == "EXIT" and mask == FULL:
        finished.append((arrival, fare, route))
        break
    for tid, src, dst, dep, arr, cost, stamp in by_from.get(stop, []):
        if dep < arrival or fare + cost > CAP:
            continue
        newmask = mask | BIT.get(stamp, 0)
        push(dst, newmask, fare + cost, arr, route + (tid,), heap)

arrival, fare, route = min(finished)
rows = []
node, minute = "P00", 0
for tid in route:
    _, src, dst, dep, arr, cost, stamp = next(t for t in trips if t[0] == tid)
    assert src == node and dep >= minute
    rows.append((dep, arr, src, dst, cost, stamp, tid))
    node, minute = dst, arr

print(f"{'dep':>4} {'arr':>4}  {'leg':<10} {'fare':>4}  stamp  trip id")
for dep, arr, src, dst, cost, stamp, tid in rows:
    print(f"{dep:>4} {arr:>4}  {src}->{dst:<6} {cost:>4}  {stamp or '-':<5}  {tid}")
print()
print(f"trips      : {len(route)}")
print(f"arrival    : minute {arrival}")
print(f"fare       : {fare} (cap {CAP})")
print(f"stamps     : {''.join(sorted(r[5] for r in rows if r[5]))}")
print(f"join       : {':'.join(route)}")
digest = hashlib.sha256(":".join(route).encode()).hexdigest()
print(f"sha256     : {digest}")
print(f"flag       : 0xV01D{{{digest[:32]}}}")
```

Actual output:

```
 dep  arr  leg        fare  stamp  trip id
   1   12  P00->P01       5  A      53e747a7d9fd
  21   32  P01->P02       5  -      bc34e2f598db
  41   52  P02->P03       5  B      79642fc31965
  61   72  P03->P04       5  -      5da1cf5ea77e
  81   92  P04->P05       5  C      2fc9b1dfb790
 101  112  P05->P06       5  -      b6a97941c6f9
 121  132  P06->P07       5  D      0776b2b11bbd
 141  152  P07->P08       5  -      050cf2dfc502
 161  172  P08->P09       5  E      80798ae5ee75
 181  192  P09->P10       5  -      ad4ef2b3ece5
 201  212  P10->P11       5  F      0e0b377e35fd
 221  232  P11->P12       5  -      b2640edec483
 243  249  P12->EXIT     19  -      ccd03e183eda

trips      : 13
arrival    : minute 249
fare       : 79 (cap 116)
stamps     : ABCDEF
join       : 53e747a7d9fd:bc34e2f598db:79642fc31965:5da1cf5ea77e:2fc9b1dfb790:b6a97941c6f9:0776b2b11bbd:050cf2dfc502:80798ae5ee75:ad4ef2b3ece5:0e0b377e35fd:b2640edec483:ccd03e183eda
sha256     : 1fcd6efb707b35d1e292868d8dfed73a068b7c301b63c09a1969116c8c9d62be
flag       : 0xV01D{1fcd6efb707b35d1e292868d8dfed73a}
```

## Hash

Join the 13 trip IDs with colons, SHA-256 the exact string and take the first
32 lowercase hex digits. `sha256sum` on the joined string gives the same full
digest, whose prefix is the flag body.

![The Last Night Bus, hash](../images/writeups/0xv01d-final-exploit-2026-the-last-night-bus-5.webp "1600x948")

    sha256 : 1fcd6efb707b35d1e292868d8dfed73a068b7c301b63c09a1969116c8c9d62be
    flag   : 0xV01D{1fcd6efb707b35d1e292868d8dfed73a}
