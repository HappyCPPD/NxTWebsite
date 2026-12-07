# The Waiting Game

**Event:** bi0sCTF 2026
**Category:** Misc
**Flag:** `bi0s{wFdXtXg2drAJt9XHg0vw5A==}`

---

## Setup
`/check` takes a user regex, runs `re.match(pattern, secret + "xxxxxx")` in a worker
and returns the worker's **CPU time** (`time.process_time`) as `elapsed_ms`. The
secret is 18 random hex chars (`0-9a-f`). `/submit` checks the full guess.
Budget: 300 `/check` calls per session; patterns ≤300 chars; worker has a 4s CPU
rlimit and the parent a 3s wall timeout (both surface as ~3000 ms).

## Oracle
A regex anchored at `^` fails instantly if a literal prefix mismatches. Gate a
catastrophic-backtracking group behind a lookahead that checks a candidate prefix:

    ^(?=<known><charclass>)([0-9a-fx]+)+@

- If `secret` starts with `known`+(a char in `charclass`), the lookahead succeeds
  and the `([0-9a-fx]+)+@` group backtracks catastrophically over the whole
  24-char string (the trailing `@` never matches) → hundreds of ms / timeout.
- Otherwise the lookahead fails at position 0 → ~0.1 ms.

So `elapsed_ms` is a clean boolean oracle: "does the next secret char fall in this
set?" The lookahead keeps the expensive part running on the *full* string
regardless of position, so timing is position-independent.

## Recovery
Binary-search the 16-char alphabet per position: 4 queries × 18 positions = 72
queries (well under the 300 budget). Threshold ~50 ms. Then POST the recovered
secret to `/submit`.

Verified end-to-end against a local instance of the handout (recovered the secret
and received the flag). Run: `python3 work/solve.py http://<host>:<port>`

## Status
Exploit complete and verified locally. Live flag not captured: the platform login
expired and spawning the instance (chal id 42) requires re-authenticating to
ctf.bi0s.in behind Cloudflare. Once a live `host:port` is available, run solve.py.
