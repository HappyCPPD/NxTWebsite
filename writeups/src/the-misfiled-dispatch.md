# The Misfiled Dispatch

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** misc
**Flag:** `0xV01D{ff6295b2fe3eef9c6715a2697769044e}`

---

72 ids in trays.json, \~188 \[a,b\] = a before b, 46 \[a,b,k\] = pos\[b\] == pos\[a\]+k. if that fix one order -&gt; join with colon, sha256, first 32, sound easy.

i try blocks first: union find on the spacings, offset each group, drop groups in the free order. it blow up on the gaps, gave up after like 40 min. then z3.

```
p=[Int(f'p{i}') for i in range(72)]
s.add(Distinct(p))
s.add([And(p[i] >= 0, p[i] < 72) for i in range(72)])
for a,b in edges: s.add(p[ia] < p[ib])
for a,b,k in span: s.add(p[ib] == p[ia] + k)
```

^ the whole thing. sat in under a second. i ask for a second model to make sure, unsat. ok unique then.

```
d2331e42b24c:ac8870344c70:22fb9f12a674:5d9ca83e4e1a:13ae746fcb34:a2220c6c601a:...
```

`0xV01D{ff6295b2fe3eef9c6715a2697769044e}`
