# Layer Cake

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** crypto
**Flag:** `0xV01D{w31gh_th3_cr0wn}`

---

The night clerk wrapped the closing note in five kitchen moves, used each one once, and forgot the order. What survived is `manifest.txt`: the scale rule plus one weighing per layer, and `cake.txt` with the finished cake.

![Layer Cake, handout](../images/writeups/0xv01d-final-exploit-2026-layer-cake-1.webp "1600x948")

The scale is a checksum. For a string it reports `L:A:W` with `L` the length, `A` the sum of character codes mod 99991, and `W` the same sum weighted by 1-based position, also mod 99991. Layer 0 is the note before any wrapping and layer 5 is the cake as shipped, so the last line should agree with the file. The moves are reverse, swap adjacent pairs, rotate left by some nonzero count, shift letters forward by some count from 1 to 25, and weave the two halves.

## Searching backwards

Forward there are 5 orders, 95 rotation counts and 25 shift counts to try, which is wasteful. Backwards it prunes hard: only the inverse of an unused move can be the previous layer, and its weight has to equal the recorded reading exactly. That turns the two readings into a filter at every step.

```python
import itertools, sys

cake = open('cake.txt').read().strip('\n')
N = len(cake)
MOD = 99991
readings = [
    (96, 6977, 46886),
    (96, 6977, 37928),
    (96, 6977, 32023),
    (96, 6977, 32390),
    (96, 7119, 42095),
    (96, 7119, 48502),
]

def weigh(s):
    L = len(s)
    A = sum(map(ord, s)) % MOD
    W = sum((i+1)*ord(c) for i, c in enumerate(s)) % MOD
    return (L, A, W)

assert weigh(cake) == readings[5], (weigh(cake), readings[5])

def rev(s):
    return s[::-1]

def swappairs(s):
    a = list(s)
    for i in range(0, len(a)-1, 2):
        a[i], a[i+1] = a[i+1], a[i]
    return ''.join(a)

def rotleft(s, k):
    k %= len(s)
    return s[k:] + s[:k]

def rotright(s, k):
    k %= len(s)
    return s[-k:] + s[:-k] if k else s

def shift_fwd(s, k):
    out = []
    for c in s:
        if 'a' <= c <= 'z':
            out.append(chr((ord(c)-97+k) % 26 + 97))
        elif 'A' <= c <= 'Z':
            out.append(chr((ord(c)-65+k) % 26 + 65))
        else:
            out.append(c)
    return ''.join(out)

def shift_back(s, k):
    return shift_fwd(s, -k)

def weave(s):
    # forward: split halves, interleave first-half-first
    n = len(s)
    h = (n + 1) // 2
    a, b = s[:h], s[h:]
    out = []
    for i in range(h):
        out.append(a[i])
        if i < len(b):
            out.append(b[i])
    return ''.join(out)

def unweave(s):
    # inverse of weave: even indices -> first half, odd -> second
    return s[0::2] + s[1::2]

assert weave(unweave(cake)) == cake
assert unweave(weave(cake)) == cake

# backward ops: (name, func, params)
def backward_ops(s):
    yield ('reverse', rev(s))
    yield ('swap', swappairs(s))
    for k in range(1, N):
        yield ('rotright%d' % k, rotright(s, k))
    for k in range(1, 26):
        yield ('shiftback%d' % k, shift_back(s, k))
    yield ('unweave', unweave(s))

results = []
used_all = {'reverse', 'swap', 'rotate', 'shift', 'weave'}

def kind(name):
    if name.startswith('rot'): return 'rotate'
    if name.startswith('shift'): return 'shift'
    return name

def dfs(state, layer, used):
    # state is at layer `layer`; must match readings[layer]
    if weigh(state) != readings[layer]:
        return
    if layer == 0:
        results.append((state, tuple(used)))
        return
    for name, prev in backward_ops(state):
        k = kind(name)
        if k in used:
            continue
        # quick length check
        if len(prev) != readings[layer-1][0]:
            continue
        if weigh(prev) == readings[layer-1]:
            used.append(name)
            dfs(prev, layer-1, used)
            used.pop()

dfs(cake, 5, [])
print('solutions:', len(results))
for s, used in results:
    print(list(reversed(used)))
    print(repr(s))
```

Running it:

```
$ python3 solve.py
solutions: 1
['unweave', 'rotright17', 'swap', 'shiftback11', 'reverse']
'CONGRATULATIONS BAKER THE COUNTER IS CLEAN AND THE FLAG IS 0xV01D{w31gh_th3_cr0wn} SERVE IT WARM'
```

![Layer Cake, solve](../images/writeups/0xv01d-final-exploit-2026-layer-cake-2.webp "1600x948")

There is exactly one chain of moves consistent with the six readings, and the unwrapped note reads cleanly. The list printed by the script is the order the inverses were applied walking back from the cake. Going forward from the note, the wrapping was: weave halves, rotate left 17, swap adjacent pairs, shift letters forward 11, then reverse, which re-encodes to `cake.txt` exactly. The shape of the note only falls into place at layer 0, the reading the scale recorded for it.

## Flag

```
0xV01D{w31gh_th3_cr0wn}
```
