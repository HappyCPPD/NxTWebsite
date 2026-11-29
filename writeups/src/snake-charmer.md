# Snake Charmer

**Event:** L3m0n CTF 2026
**Category:** rev
**Flag:** `L3m0n{2242060639c0e971ff0ffe2ad1917ff5}`

---

A 75-point lesson: a short Python checker hides the password behind
three chained transforms. Nothing cryptographic - just run the steps
backwards, in reverse order.

The checker, `charm()`, does this to the input: reverse the string, add 3
to every character code, then XOR each code with `0x21`, and compare the
resulting list against a hard-coded `SECRET` array.

::: insight
Undoing a chain of transforms means undoing the *last* step first. XOR is
its own inverse (`x ^ k ^ k == x`), so step 3 undoes trivially; step 2
just needs the matching subtraction; and step 1's reversal needs to be
applied last, since it was applied first going forward.
:::

```python
SECRET = [161, 25, 72, 72, 27, 21, 29, 21, 70, 69, 20, 73, 72, 72, 18, 72, 72,
          21, 27, 29, 73, 18, 71, 29, 23, 24, 18, 24, 18, 20, 22, 20, 20, 95,
          80, 18, 81, 23, 110]

undo3 = [n ^ 0x21 for n in SECRET]              # undo the XOR
undo2 = [n - 3 for n in undo3]                  # undo the +3
flag  = "".join(chr(n) for n in undo2)[::-1]    # undo the reverse, last
print(flag)
```

```
L3m0n{2242060639c0e971ff0ffe2ad1917ff5}
```

::: note
The lesson's solver skeleton ships with the XOR line already filled in
and two `???` blanks to fill - they're exactly the `3` and the `[::-1]`.
The one thing worth keeping straight while filling them in: the order of
operations reverses, not just each individual step.
:::
