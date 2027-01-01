# The Glass Relay

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{3c3f7e9d0e4997aae888e2384ef8f451}`

---

The handout is a mirror of an observatory dispatch log (`dispatch.json`, 459
records), the raw 32-byte Ed25519 public key in `root.txt`, and a 51-character
commissioning schedule in `schedule.txt`. The README is explicit about the
rules: verify each record's signature over canonical JSON of `message` only
(sorted keys, compact separators, ASCII escapes), start from the record whose
`previous` is `ORIGIN` at step 0, and at step `i` follow the record whose
`previous` is the last chosen id, whose `step` is `i`, and whose `lane` is
`schedule[i]`. The answer is the chosen ids joined with colons, hashed with
SHA-256, first 32 hex digits wrapped in the flag format.

## What the mirror contains

459 records is 51 steps times 9 records per step. Splitting them by signature
gives a neat picture:

- 51 records (exactly one per step) fail Ed25519 verification. Those are the
  unsigned rumors.
- 408 records verify, 8 per step. Of those 8, only one has the lane named by the
  schedule at that step. The other 7 are signed but never commissioned.

So a filter on (step, lane) alone already leaves 51 records, one per step. The
predecessor chain then fixes the order and confirms it: walking from `ORIGIN`,
each step has exactly one verified record whose `previous` matches the id just
picked. Zero ambiguity at any step, and the walk lands on 51 records, one for
every schedule character.

## The canonicalization detail

The signature is over the `message` object only, not the enclosing record. The
byte string has to match the signer's: `json.dumps(message, sort_keys=True,
separators=(',', ':'), ensure_ascii=True)`. Key order is `id`, `lane`,
`previous`, `step` after sorting, and there is no whitespace. Typos here show up
as all 459 signatures failing, not as a partial pass, which makes it easy to
rule out. The public key is the raw 32 bytes from `root.txt`, fed straight into
a standard Ed25519 verifier.

## Solve

`solve.py`, start to flag. It reads everything from `handout/`.

```python
#!/usr/bin/env python3
import json, hashlib
from nacl.signing import VerifyKey
from nacl.exceptions import BadSignatureError

pk = VerifyKey(bytes.fromhex(open('handout/root.txt').read().strip()))
records = json.load(open('handout/dispatch.json'))
sched = open('handout/schedule.txt').read().strip()

def canon(msg):
    return json.dumps(msg, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()

valid = []
for r in records:
    try:
        pk.verify(canon(r['message']), bytes.fromhex(r['signature']))
        valid.append(r['message'])
    except (BadSignatureError, ValueError):
        pass

by = {}
for m in valid:
    by.setdefault((m['previous'], m['step'], m['lane']), []).append(m)

prev = 'ORIGIN'
chosen = []
for i, lane in enumerate(sched):
    cands = by.get((prev, i, lane), [])
    assert len(cands) == 1, (i, lane, len(cands))
    prev = cands[0]['id']
    chosen.append(prev)

joined = ':'.join(chosen)
h = hashlib.sha256(joined.encode()).hexdigest()
print('chain len', len(chosen), 'expected', len(sched))
print('FLAG 0xV01D{%s}' % h[:32])
```

Output:

```
chain len 51 expected 51
FLAG 0xV01D{3c3f7e9d0e4997aae888e2384ef8f451}
```

The full script on disk also prints the candidate count at every step; all 51
steps report exactly 1. The SHA-256 of the joined id string is
`3c3f7e9d0e4997aae888e2384ef8f4510fade8e7e8cd143d5f152f3f3c8c9a2c`.

## Notes

- The whole corpus splits cleanly: 1 forged record per step, 7 signed decoys per
  step, 1 commissioned record per step. Nothing is left over, which is a good
  sign the filters are the intended ones and no record was misread.
- The chain is unique without any tie-breaking, so the hash is not a guess
  between candidate routes.

## Screenshots

![The Glass Relay, handout](../images/writeups/0xv01d-final-exploit-2026-the-glass-relay-1.webp "1600x948")

![The Glass Relay, schedule](../images/writeups/0xv01d-final-exploit-2026-the-glass-relay-2.webp "1600x948")

![The Glass Relay, solve](../images/writeups/0xv01d-final-exploit-2026-the-glass-relay-3.webp "1600x948")
