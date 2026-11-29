# PRESSURE COOKER

**Event:** L3m0n CTF 2026
**Category:** misc
**Flag:** `L3m0n{53bdc987084ccf0ec7747fc9edee1b12}`

---

One archive, containing one archive, containing one archive - a hundred
stages deep. Every stage wears the same disguise: a 25-file telemetry
tree full of backups, cache blobs, logs, and CSVs. Only one file per
stage actually matters: the child `.zip`.

::: spoiler Hint
`unzip -z` on the handout shows an archive comment,
`X-Pressure-Chain: active`. That's the author telling you a chain exists
before you've even opened anything.
:::

## Separating payload from decoration

Every stage's manifest and status JSON name a `stage_NNN` counter, and
the logs/CSVs/telemetry rows are plausible filler. The obvious first
pull - `.dat` and `.bin` blobs - is a dead end: `cache/blob_01.dat`,
`backups/backup.dat`, `misc/fragment.dat`, and friends are all random
bytes with no real header. One, `telemetry/node.dat`, even gets
misidentified by `file(1)` as "OpenPGP Public Key," which it plainly
isn't - pure padding dressed up to look worth investigating.

::: insight
Strip the decoration away and the structure is trivial: each archive
holds exactly one `.zip`, and that zip is the next stage. The stage
counter embedded in the JSON is the only state that actually carries
downstream (`stage_001`, `stage_002`, ...) - everything else resets each
level.
:::

## Walking the chain without touching disk

::: pitfall
The challenge's own description warns against unpacking blindly, and
it's right to: a hundred nested archives written to disk is pointless
I/O at best, and a hostile version of this exact setup is literally a
zip bomb. Nothing here needs real disk writes - read each child archive
straight into a `BytesIO` and descend in memory instead.
:::

```python
import io, re, zipfile

def stage_number(zf):
    for name in zf.namelist():
        if name.endswith((".json", ".log", ".txt")):
            m = re.search(rb"stage_(\d+)", zf.read(name))
            if m:
                return int(m.group(1))

def child(zf):
    zips = [n for n in zf.namelist() if n.endswith(".zip")]
    return zips[0] if zips else None

with zipfile.ZipFile("pressure.zip") as outer:
    current = io.BytesIO(outer.read(outer.namelist()[0]))

depth = 0
while True:
    with zipfile.ZipFile(current) as zf:
        names = zf.namelist()
        if "final/flag.txt" in names:
            print(zf.read("final/flag.txt").decode().strip())
            break
        current = io.BytesIO(zf.read(child(zf)))
    depth += 1
```

```
depth  97  stage  98  25 files  ->  logs/container_sync_2895.zip
depth  98  stage  99  25 files  ->  exports/container_sync_0fbf.zip
depth  99  stage 100  final stage, flag found:
L3m0n{53bdc987084ccf0ec7747fc9edee1b12}
```

The stage marker runs cleanly from 1 to 100, and the final stage is the
only one anywhere in the chain with a `final/` directory.

```
L3m0n{53bdc987084ccf0ec7747fc9edee1b12}
```

::: note
Scanning every stage along the way for the `L3m0n{...}` wrapper turns up
exactly one hit, in `final/flag.txt` - no decoy flag was planted earlier
in the chain to catch an impatient `grep -r`.
:::
