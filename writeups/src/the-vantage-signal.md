# The Vantage Signal

**Event:** L3m0n CTF 2026
**Category:** crypto
**Flag:** `L3m0n{544a32937e725883092952efe86ba8b9}`

---

`challenge.txt` is a fake transmission log: six ciphertext "voices," a
metadata block holding keys, and a closing hint about a seventh voice you
get "by noticing what this report already told you about itself." Every
voice uses the same 36-symbol alphabet, `a-z` then `0-9` (a=0 ... z=25,
0=26 ... 9=35).

::: pitfall
There's also a base64 "integrity tag" sitting right there in the log that
decodes to `CTF{NOT_THE_REAL_FLAG_KEEP_LOOKING}`. It's a decoy, and the
wrong flag format is the first tell - this event uses `L3m0n{...}`.
:::

## Decoding the six voices

| # | Ciphertext | Cipher | Key (where it's hidden) | Plaintext |
|---|---|---|---|---|
| 1 | `66 88 65 99 77 65 15` | 6x6 Polybius, (row, col), 1-indexed | none | `988e` |
| 2 | `LNEFU` | Vigenere mod 36 | `orbit` | `76d7b` |
| 3 | `18DA77CF6` | Atbash over all 36 symbols (x -> 35-x) | none | `ib69cc74d` |
| 4 | `1c4e13` | XOR hex bytes | noise floor `0x2A` | `6d9` |
| 5 | `HBR6OIGIF1CJFNOIB9MC0O2A` | null cipher, every 4th symbol | "start counting at four" | `6ijica` |
| 6 | `72S7X` | affine E(x)=5x+8 mod 36 | a=5, b=8, 5^-1 = 29 (mod 36) | `fecfd` |

::: insight
Each voice's key is hidden in the flavor text rather than handed to you
directly:
- **Voice 1:** a 6x6 Polybius grid leaves exactly three pairs (88, 99, 77)
  off-grid, matching the analyst's own note about static - confirms the
  grid size rather than needing a brute force.
- **Voice 2:** the metadata block's "seed" doesn't decode anything. The
  real key is a grammatically broken sentence in the log body - "as
  though it were orbit a key" doesn't parse as English, which is the
  point: the odd word *is* the Vigenere key, `orbit`.
- **Voice 5:** "start counting at four" means positions 4, 8, 12... (1-
  indexed), giving exactly 6 symbols. The 0-indexed reading (positions
  4, 8, ...) gives only 5 and gets ruled out by the length check later.
:::

Joined in order, no separator (per the log's own assembly note):

```
988e76d7bib69cc74d6d96ijicafecfd    (32 characters)
```

## The seventh voice is an instruction, not more ciphertext

"Read it again, from the top, and count only what stands at the front of
the room." The first letters of the log's four paragraphs spell
**V**antage, **O**fficers, **I**nstruments, **D**eep -> `VOID`.

::: pitfall
The natural first move is to append `VOID` to the joined string in every
combination - `...VOID`, `_VOID`, `void`, prefix, suffix. All of them get
rejected, because `VOID` isn't text to add to the flag at all. The word
to pay attention to is **count**: its *length*, 4, is the actual payload
- a shift amount, not a string.
:::

Confirming evidence, before committing to the shift:

- The joined string is exactly 32 characters - the same length as an MD5
  hex digest, matching this event's flag format and this author's sibling
  challenges.
- It only uses the symbols `a-j` and `4-9` - a contiguous 16-symbol window
  of the 36-symbol alphabet, with no `0-3` and nothing from `k-z`. That's
  exactly what hex digits look like after a forward shift of 4.
- Shifting back by 4 is the *only* single shift that turns all 32
  characters into valid hex, and the alternate (0-indexed) reading of
  voice 5 can't be made hex by any shift at all - which also rules that
  reading out retroactively.

```
988e76d7bib69cc74d6d96ijicafecfd  - 4 (mod 36)
= 544a32937e725883092952efe86ba8b9
```

`L3m0n{544a32937e725883092952efe86ba8b9}`

::: note
What nearly went wrong: trying to "fix" individual voices to look more
like hex (reading `i` as `1`, `o` as `0`) instead of trusting that they'd
already decoded correctly. The real signal was in the joined string's
*character distribution* - a 16-symbol-wide slice of the alphabet is a
strong hint that the whole thing is shifted hex, well before you know the
shift amount.
:::
