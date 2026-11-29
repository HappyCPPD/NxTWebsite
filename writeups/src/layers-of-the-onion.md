# Layers of the Onion

**Event:** L3m0n CTF 2026
**Category:** crypto
**Flag:** `L3m0n{022a9be46872055f0d6617b210e3aa88}`

---

A 75-point lesson: "encoded, then encoded again, then encoded again.
Peel it layer by layer." The mission hands you one blob and two hints:
the outer layer only contains `0-9a-f`, and there are exactly three
layers to peel.

```
536c4661567a4a4e5245395154566c4552553155516b6847556b644c546b4a58
5345457a5645564e516c5a48566c5245515670435630645a5756525057564a54
52305a5230744e4d304a4e525452455554644a50513d3d
```

::: insight
The lesson's own cheat sheet is the whole method: identify an alphabet,
peel one layer, re-identify, repeat. All-lowercase `0-9a-f` with even
length is hex. What decodes from hex is pure `A-Z a-z 0-9 +/=` -
Base64. What decodes from *that* is all uppercase `A-Z 2-7` with `=`
padding - Base32. No guessing required at any step; each layer's
alphabet announces what it is before you decode it.
:::

```python
import base64

step1 = bytes.fromhex("536c4661...")          # hex  -> base64 text
step2 = base64.b64decode(step1)               # base64 -> base32 text
step3 = base64.b32decode(step2)               # base32 -> flag
print(step3.decode())
```

```
L3m0n{022a9be46872055f0d6617b210e3aa88}
```

::: note
The lesson's own "big idea" callout is worth repeating outside the
lesson too: encoding is not encryption. Base16, Base32, and Base64 are
all fully reversible with no key whatsoever - stacking three of them
makes something look more obfuscated without making it any harder to
reverse once you recognize each alphabet in turn.
:::
