# frostyy

**Event:** bi0sCTF 2026
**Category:** Crypto
**Flag:** `bi0sCTF{frost2_ts_uf_3_a_malicious_leader_can_turn_one_honest_partial_sign_and_compromised_shares_into_a_full_forgery}`

---

## Summary

The service is FROST2 threshold Schnorr over a 2048-bit safe-prime group (n = 4,
threshold = 3, trusted-dealer keys). You play the malicious leader: two of the four parties
are compromised and you know their shares, and you get to talk to one honest signer. The
service fixes the signing set to two honest parties plus one corrupt party, hands you two
nonce-commitment tokens at most, allows exactly one partial-signature request (always on the
first honest party) and then takes a free-form `(R, z)` signature to verify.

The bug is that FROST2 uses a **single** binding factor `d = H1(vk, request_bytes)` shared
by every signer in the request, and the pre-processing tokens are not authenticated — you
get to choose the corrupt party's `(R_c, S_c)` freely. With a shared exponent, one party's
nonce contribution can be made to cancel another's exactly. That alone is not a forgery: it
collapses the group commitment to a single honest nonce and leaves you needing the honest
party's secret. The step that finishes it is to stop trying to recover that secret. Choose
the *final* signer set to be the honest signer plus **both** compromised parties, so the
unknown honest share appears only once, in the honest partial you are handed, scaled by a
ratio `rho` you pick. Multiply the partial by `rho`, add the two known corrupt shares with
their Lagrange coefficients, and you land on `z* = dlog(R) + c*sk`. This is the TS-UF-3
forgery of Bellare et al. against FROST-without-token-authentication; no discrete log, no
lattice, a handful of modular multiplications.

## Recon

`src/frost2.py` is the scheme and `src/challenge.py` is the service loop. It prints the
group public key, a fixed 20-byte message, which two parties are honest, which two are
compromised, the two compromised shares `x_c` in hex, and the fixed signing set:

```python
frost = FROST2(n=4, threshold=3)
honest  = secrets.SystemRandom().sample(range(1, 5), 2)
corrupt = [i for i in range(1, 5) if i not in honest]
h0, h1 = honest
c0, c1 = corrupt
signers = tuple(sorted((h0, h1, c0)))     # two honest + one corrupt, fixed
```

So the signing set has exactly one compromised member, and the other compromised share is
outside it. Both are handed to you.

The interaction limits are what make it a puzzle. From the menu loop:

- **PPO** (`1`) issues a nonce token for an honest party, but `ppo_used` means each honest
  party can be asked exactly once, so you can hold at most two tokens — necessarily `T_h0`
  and `T_h1`, the two honest parties' tokens.
- **PSignO** (`2`) is gated by `signing_used`, so it runs **once** in total, and it always
  signs `h0`: `partial = frost.PSignO(h0, request)`.
- **Submit** (`3`) is free-form: you supply `(R, z)` and it is accepted if `verify` passes
  **and** the attempt is not "trivial".

The trivial check decides whether a failed attempt is even worth anything:

```python
S2 = {h0}
S3 = {i for i in honest if i in signers and request["tokens"][i] in issued[i]}
...
trivial = old_message == message and len(S2) >= h and S2 == S3
```

`S3` is the set of honest parties whose *real* token you actually used. So to be
non-trivial you need both real honest tokens in the request — i.e. `S3 = {h0, h1}` while
`S2 = {h0}`. That rules out any "just ask for one token and forge around it" shortcut and
tells you the intended path uses both honest tokens.

The signing core:

```python
def _signing_parameters(self, request):
    vk = self.public_key.to_bytes(self.ELEMENT_BYTES, "big")
    d = self._hash_to_scalar(b"FROST2-H1-v1", vk, self._request_bytes(request))
    R = 1
    for i in request["signers"]:
        R_i, S_i = request["tokens"][i]
        R = R * R_i * pow(S_i, d, self.MODULUS) % self.MODULUS
    c = self._hash_to_scalar(b"FROST2-H2-v1", vk, request["message"], R.to_bytes(self.ELEMENT_BYTES, "big"))
    return d, R, c

def PSignO(self, party, request):
    ...
    d, R, c = self._signing_parameters(request)
    r, s = nonce
    lam = self._lagrange(party, request["signers"])
    z_i = (r + d*s + c*lam*self._shares[party]) % self.ORDER
    return R, z_i
```

and verification is the plain Schnorr check `g^z == R * pk^c`. The single `d`, applied to
every signer's `S_i`, is the weak spot. Real FROST (RFC 9591) binds each signer with its own
`rho_i = H(i, ...)`, precisely so that no signer's contribution can be manipulated by any
other. FROST2 here uses one shared `d`, and the challenge never proves knowledge of the
nonces behind the tokens.

## The vulnerability

Signers are `S = {h0, h1, c0}`, threshold 3. Write `R_i = g^{r_i}`, `S_i = g^{s_i}` for a
token, `Delta_{i,S}` for the Lagrange coefficient of `i` over the set `S`, and `x_i` for the
share. Then

```
R = prod_{i in S} R_i * S_i^d        c = H2(vk, msg, R)
z_i = (r_i + d*s_i) + c * Delta_{i,S} * x_i
z   = sum_i z_i        and        g^z = R * pk^c   with   pk = g^sk.
```

Two things go wrong.

**Not authenticated.** `make_request` only checks that each token is a pair of nonzero
subgroup elements (`_is_element`). It never asks the caller to prove it knows `(r_i, s_i)`
behind `(R_i, S_i)`. The leader controls the corrupt party's token completely.

**One shared `d`.** Because the same `d` multiplies every `S_i`, powers of one party's token
can be inverted by another's:

```
R_a * S_a^d  =  (R_b * S_b^d)^{-1}     is exactly solvable for (R_a, S_a) given (R_b, S_b),
```

which is what lets the leader erase a chosen signer's contribution to the group commitment.

The naive version of this — set `c0`'s token to the exact inverse of `h1`'s, so that `R`
equals `R_h0 * S_h0^d` (only `h0`'s nonce) — is the first thing to try and it dead-ends.
It forces

```
z* = dlog(R) + c*sk = z_h0 + c * (Delta_{h1,S} * x_h1 + Delta_{c0,S} * x_c0).
```

You know `z_h0` (you are handed it), `x_c0` (given), the `Delta`s and `c`, but `x_h1` is a
Shamir share you never learn: the leader holds only two of the degree-2 polynomial's values
(`x_c0, x_c1`), so `x_h1` is one free parameter short of determined. That is a genuine wall.

## The exploit

The way through is to change which signer set the *final* signature uses. Instead of combining
`h1`'s share, use `h1` only as a cancellation partner and take the final Lagrange set to be

```
S' = {h0, c0, c1}          # the honest signer you get a partial from + BOTH compromised parties
```

Now the honest share appears exactly once, in the partial you are given, and the two unknown-
free corrupt shares supply the rest of `sk = Delta_{h0,S'} x_h0 + Delta_{c0,S'} x_c0 +
Delta_{c1,S'} x_c1`. The full attack is `work/solve_frostyy.py`.

**Step 1 — take both honest tokens.** Ask PPO for `h0` and for `h1`. Both calls consume the
one-per-party budget and both tokens are real, which is what makes the final attempt
non-trivial (`S3 = {h0, h1} != S2 = {h0}`).

**Step 2 — craft the corrupt token to fold `h1` away and rescale `h0`.** With
`rho = Delta_{h0,S'} / Delta_{h0,S}`:

```python
rho = lag(h0, Sp) * inv(lag(h0, S)) % q      # Sp = (h0, c_in, c_out), S = signers
e   = (rho - 1) % q
Rc  = pow(Rh0, e, P) * pow(Rh1, -1, P) % P   # R_c0 = R_h0^{rho-1} * R_h1^{-1}
Sc  = pow(Sh0, e, P) * pow(Sh1, -1, P) % P   # S_c0 = S_h0^{rho-1} * S_h1^{-1}
```

Substituting, `h1`'s contribution cancels and `h0`'s is scaled:

```
R_h0 * R_h1 * Rc = R_h0^rho
R = R_h0^rho * (S_h0^rho)^d = (R_h0 * S_h0^d)^rho = R~.
```

The forced commitment `R~` is a single honest nonce raised to `rho` — a value the server will
happily commit to, because it only sees group elements.

**Step 3 — one PSignO, then algebra.** Submit the request with the real `T_h0`, the real
`T_h1` and the crafted corrupt token; the server returns the honest partial `z_h0`:

```
z_h0 = (r_h0 + d*s_h0) + c * Delta_{h0,S} * x_h0
```

Multiply by `rho` and add the corrupt shares:

```python
c  = h2x(b"FROST2-H2-v1", pk.to_bytes(EB, "big"), message, Rtil.to_bytes(EB, "big"))
zprime = (rho * z_h0
          + c * lag(c_in,  Sp) * shares[c_in]
          + c * lag(c_out, Sp) * shares[c_out]) % q
```

The arithmetic lands exactly on the honest signer's leakage plus the two known shares:

```
rho * z_h0 = rho*(r_h0 + d*s_h0) + c * Delta_{h0,S'} * x_h0
           = dlog(R~)            + c * Delta_{h0,S'} * x_h0
```

so

```
z* = dlog(R~) + c * ( Delta_{h0,S'} x_h0 + Delta_{c0,S'} x_c0 + Delta_{c1,S'} x_c1 )
   = dlog(R~) + c * sk
=>  g^{z*} = R~ * pk^c.
```

The check runs locally before anything is submitted:

```python
ok = pow(G, zprime, P) == Rtil * pow(pk, c, P) % P      # -> True
```

**Step 4 — submit.** `(R~, z*)` verifies, and the request used both real honest tokens, so
`S3 = {h0, h1} != S2 = {h0}` and the attempt is non-trivial. The service prints the flag.

## Flag(s)

```
bi0sCTF{frost2_ts_uf_3_a_malicious_leader_can_turn_one_honest_partial_sign_and_compromised_shares_into_a_full_forgery}
```

## Notes / Pitfalls

- **The cancellation is real but not sufficient — this is the trap.** Setting the corrupt
  token to the inverse of `h1`'s token exactly zeroes `h1`'s contribution to `R`, and it is
  satisfying to watch `R == R_h0 * S_h0^d` come out true. But it lands you at
  `z* = z_h0 + c*(Delta_{h1} x_h1 + Delta_{c0} x_c0)` with `x_h1` unknown, and `x_h1` is not
  recoverable: two points of a degree-2 polynomial do not determine the third. I spent a
  while here, including a numerical check that the cancellation holds for arbitrary `d`,
  before realising the fix is not to recover `x_h1` at all but to *not need it* — pick the
  final signer set `S' = {h0, c0, c1}` so `h1`'s share never enters the sum.
- **`rho` is the whole trick, and it is what distinguishes this from the naive inverse.**
  The naive `c0 = h1^{-1}` is the special case `rho = 1` restricted to `h0`; choosing
  `rho = Delta_{h0,S'}/Delta_{h0,S}` is what folds `h0`'s unknown share into the partial you
  already hold.
- **Reusing a presignature is not needed, and not available.** Related FROST attacks (the
  extended ROS work) need one presignature across two or more messages; here PSignO is
  one-shot, so there is only ever one partial to work with. The attack has to work from a
  single honest partial, and it does.
- **The real blocker on the live service was reading the socket, not the crypto.** My first
  script used a fixed one-second idle timeout between reads. The deployed service pauses
  several seconds between printing the `JSON:` prompt and emitting the partial (measured
  ~3.4 s), so the timeout fired first, the script saw only the prompt, and it concluded the
  request had been rejected. Switching to a marker-aware reader — read until the menu prompt
  `"> "` or the flag appears, with a generous ceiling — fixed it. The partial was there all
  along; the client had simply stopped listening too early.

## Artifacts in this folder

| Path | What |
|---|---|
| `work/solve_frostyy.py` | Full attack (PPO, malicious token, single PSignO, forge, submit) |
| `work/src/frost2.py` | FROST2 scheme (single shared `d`; unauthenticated tokens) |
| `work/src/challenge.py` | Service loop (token budget, one PSignO, non-trivial gate) |
| `work/check_cancel.py` | Numerical proof of the single-`d` cancellation |
| `work/check_span.py` | Rules out the public-key-share span attack |
| `work/probe_oracles.py` | Confirms the <=2 PPO / single PSignO / free-form limits |
| `work/flag.live.txt` | Flag bytes exactly as received from the live service |
| `work/frostyy_live.log` | Live run (g^z == R~*pk^c verified, flag printed) |
| `challenge.json` | Platform metadata |
| `chall.zip` | Original handout |
