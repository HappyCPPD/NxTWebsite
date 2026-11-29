# Broken Boundaries

**Event:** RedReaper Qualification 2026
**Category:** pwn
**Flag:** `RxR{fcb1e8e4-487e-474a-a0ac-30ee8d5f9bc3}`

---

A socket console modelling a relay station's address bookkeeping. Two maps lay out the same five
lane names over different ranges, and each manifest packs two batches into a lane from an
unsigned start. A CRT preview reports the last byte of the manifest - but a shipment can be
cancelled, so the ledger only packs the committed batches, and the byte that actually got filed
can sit well before the previewed one.

## Reading the console

```
journal              order of map changes and filed receipts
map <AMBER|TEAL>      lanes as [start, end), end excluded
index                archived job tickets
log <ticket>          dispatch manifest and its CRT preview
receipt <id>          committed batches for a manifest
report <ticket> <AMBER|TEAL> <full-end-hex> <signed-only-ticket>
```

Five lanes per map name: INTAKE, MONITOR and JOURNAL are small consecutive low-memory windows,
MIRROR straddles `0x80000000`, UPLINK is the last 4 KiB of the 32-bit space. All redrawn on every
connect.

::: insight
AMBER's MONITOR ends exactly where TEAL's INTAKE keeps going. That overlap is the whole
challenge.
:::

## Working out "preview-signed"

`log DUNE` prints `start=0xfffff340 a=132x32 b=134x32 preview-signed=5247`. `a`/`b` are records
times bytes-per-record (4224 and 4288 bytes). The preview counts **both** batches: last byte at
`0xfffff340 + 8512 - 1 = 0x10000147f`, low 32 bits `0x147f`, read as signed int32 = 5247. So the
preview is a 64-bit address truncated to 32 bits and read as `int32`.

::: pitfall
I did this addition on paper once and invented a carry that wasn't there, which sent me looking
for a third hidden batch for a while. Doing the same arithmetic in a script settled it instantly.
:::

## The ledger packs only committed batches

`receipt R24` answers `committed=A`, `B`, or `AB` - that set, not the manifest, decides how many
bytes were actually filed:

```
committed last byte = start + bytes_of_committed_batches - 1
```

A manifest with `committed=A` whose preview included both batches reports a carry the ledger
never recorded - that's the cancelled shipment.

## Two predicates, one report line

::: steps
### Question 1: the MONITOR carry
The committed last byte carries past `0x100000000`, and with the carry dropped, the resulting
address falls inside MONITOR of the map active when the receipt was filed. In the solving
session, DUNE (AMBER, both batches committed, 8384 bytes from `0xfffff340`) lands its last byte
at `0x1000013ff` -> dropped carry `0x13ff`, exactly the last byte of AMBER MONITOR
`[0x13a0,0x1400)`. COVE had the identical arithmetic but was filed under TEAL, where `0x13ff`
falls in INTAKE instead - same math, different alarm, which is exactly the pair the question is
asking about.

### Question 2: the MIRROR sign-bit cross
The committed last byte crosses `0x80000000` from a start below it, *while the whole span*
`[start, end)` *stays inside the manifest's own lane* as drawn in the filing map. Both halves
matter - a manifest that starts near the top can cross the sign bit and still poke its span out
past the lane. In the solving session this was REED (TEAL, start `0x7fffffe0`, 128 committed
bytes, last byte `0x8000005f`, span ending at `0x80000060` - inside MIRROR).
:::

::: pitfall
PINE looked like a near-miss for Q1: same AMBER map, same start, also carries - but with both
batches totalling 8512 bytes it lands on `0x147f`, AMBER's JOURNAL, not MONITOR. Carrying isn't
sufficient on its own, and landing in MONITOR without carrying isn't either (true for the small
INTAKE/MONITOR manifests that never leave low memory).
:::

## The state regenerates per connection

My first pass dumped everything, computed offline, and reported - by the time I asked, none of
it was still true. The ticket-to-receipt assignment, the journal order, the starts: all redrawn
on connect. The script has to read, compute and report inside one session, and only sends
anything once each question has exactly one candidate.

```session
report DUNE AMBER 0x100001400 REED
Report accepted.
RxR{fcb1e8e4-487e-474a-a0ac-30ee8d5f9bc3}
```

(The full exclusive end is the untruncated value, `0x100001400`, not `0x1400`.)

::: note
The console sprinkles margin notes like "the monkey stamped the ledger rxr{monkey_laugh_at_you}"
into `journal` and `receipt` output - noise, consistent with this event's other planted bait. The
only string that mattered came after `Report accepted.`
:::

::: spoiler Show the full solve script
```python title="solve.py"
#!/usr/bin/env python3
"""Broken Boundaries: one-connection dump -> compute -> report."""
import socket, re, sys

HOST, PORT = "80.241.212.197", 10903

class C:
    def __init__(self):
        self.s = socket.create_connection((HOST, PORT), timeout=10)
        self.s.settimeout(4.0)
        self.buf = b""
    def read_prompt(self):
        while not self.buf.endswith(b"bb> "):
            try:
                d = self.s.recv(65536)
            except socket.timeout:
                break
            if not d:
                self.buf += b"<EOF>"
                break
            self.buf += d
        out, self.buf = self.buf, b""
        return out.decode("utf-8", "replace")
    def cmd(self, line):
        self.s.sendall(line.encode() + b"\n")
        return self.read_prompt()

def parse_map(text):
    m = {}
    for ln in text.splitlines():
        g = re.match(r"(INTAKE|MONITOR|JOURNAL|MIRROR|UPLINK) "
                     r"\[(0x[0-9a-fA-F]+), (0x[0-9a-fA-F]+)\)", ln.strip())
        if g:
            m[g.group(1)] = (int(g.group(2), 16), int(g.group(3), 16))
    return m

def main():
    live = "--live" in sys.argv
    c = C()
    if "Jungle relay" not in c.read_prompt():
        print("UNEXPECTED BANNER"); return

    journal = c.cmd("journal")
    maps = {n: parse_map(c.cmd("map " + n)) for n in ("AMBER", "TEAL")}
    tickets = re.search(r"Tickets:\s*(.*)", c.cmd("index")).group(1).split()

    filing, active = {}, None
    for ln in journal.splitlines():
        g = re.match(r"map (AMBER|TEAL)", ln.strip())
        if g:
            active = g.group(1)
        g = re.match(r"file (R\d+)", ln.strip())
        if g:
            filing[g.group(1)] = active

    jobs = {}
    for t in tickets:
        g = re.search(r"receipt=(R\d+) lane=(\w+) start=(0x[0-9a-fA-F]+) "
                      r"a=(\d+)x(\d+) b=(\d+)x(\d+) preview-signed=(-?\d+)",
                      c.cmd("log " + t))
        jobs[t] = dict(receipt=g.group(1), lane=g.group(2), start=int(g.group(3), 16),
                       a=int(g.group(4)) * int(g.group(5)),
                       b=int(g.group(6)) * int(g.group(7)),
                       preview=int(g.group(8)))

    committed = {}
    for r in sorted({j["receipt"] for j in jobs.values()}):
        g = re.search(r"committed=(\w*)", c.cmd("receipt " + r))
        committed[r] = g.group(1) if g else ""

    q1, q2 = [], []
    for t, j in jobs.items():
        fmap = filing[j["receipt"]]
        cm = committed[j["receipt"]]
        total = (j["a"] if "A" in cm else 0) + (j["b"] if "B" in cm else 0)
        last, end = j["start"] + total - 1, j["start"] + total
        low = last & 0xFFFFFFFF
        lane = maps[fmap][j["lane"]]
        mon = maps[fmap]["MONITOR"]
        if last >= 1 << 32 and mon[0] <= low < mon[1]:
            q1.append((t, fmap, end))
        if j["start"] < 0x80000000 <= last and j["start"] >= lane[0] and end <= lane[1]:
            q2.append((t, fmap))

    if len(q1) != 1 or len(q2) != 1:
        print("ambiguous, not reporting"); return
    t, fmap, end = q1[0]
    print(c.cmd("report %s %s 0x%x %s" % (t, fmap, end, q2[0][0])))

main()
```
:::

## Flag

```
RxR{fcb1e8e4-487e-474a-a0ac-30ee8d5f9bc3}
```
