# Trust Issues

**Event:** h4ckc0n 2026
**Category:** osint
**Flag:** `d4rk{ƒU_0S1Nt}`

---

> `d4rk{ƒU_0S1Nt}`

## Summary


The challenge hands you a GitHub account (`https://github.com/codrrr-max`) and the hint
*"Dont we all love OSINT, This guy did too"*. One commit in `codrrr-max/FirstRepo` was made
with a **real author email** instead of the GitHub noreply address:
`testing.saydo@gmail.com`. The word "Trust" plus the display name "Wandering Web" points at
the **PGP web of trust**: looking that email up on a keyserver returns a public key whose
UID carries a *pastebin link* as its note. The first paste gives the first half of the flag,
and the pastebin user's profile lists a second paste with the other half.


## Solution / Exploit


### 1. Start: the GitHub account

Start: <https://github.com/codrrr-max> (display name "Wandering Web").

### 2. Find the leaked email in the commit history

`codrrr-max/FirstRepo` has six commits. Five use the GitHub noreply address
(`323697110+codrrr-max@users.noreply.github.com`), but **`7582edc`** ("Initialize
package.json for server side project") leaks the real author email:

```bash
curl -s "https://api.github.com/repos/codrrr-max/FirstRepo/commits"
```

| commit | message | author email |
|---|---|---|
| `494b1aa` | Trying to build a chat App :) | `323697110+codrrr-max@users.noreply.github.com` |
| `2d85d3d` | Some style | `323697110+codrrr-max@users.noreply.github.com` |
| `8e30cf1` | I heard Js=logic | `323697110+codrrr-max@users.noreply.github.com` |
| **`7582edc`** | **Initialize package.json for server side project** | **`testing.saydo@gmail.com`** |
| `6b1983b` | 1st backend yayyyy | `323697110+codrrr-max@users.noreply.github.com` |
| `8289461` | Is this file even needed? | `323697110+codrrr-max@users.noreply.github.com` |

The commit payload confirms it:

```
author Wandering Web <testing.saydo@gmail.com> 1793610785 +0530
```

(Every commit in the repo is also PGP-signed — the author is clearly a keys/signing person,
which reinforces the "Trust" → PGP direction.)

### 3. "Trust" → PGP web of trust → the keyserver UID

"Trust" + the display name "Wandering Web" points at the **PGP web of trust**. Searching the
email on `keyserver.ubuntu.com` returns a key whose UID carries a pastebin link as its note:

```bash
curl -s "https://keyserver.ubuntu.com/pks/lookup?search=testing.saydo%40gmail.com&op=index&options=mr"
```

```
pub  C0306EE0E58F584D55E6BC75F6B4A4E01AD8FF80
uid  Say Do (notes https://pastebin.com/q8iDMZf4) <testing.saydo@gmail.com>
```

The fetched key block (`pgp/key.asc`, fetched from the keyserver) begins:

```
-----BEGIN PGP PUBLIC KEY BLOCK-----
Comment: Hostname:
Version: Hockeypuck 2.2

xsBNBGroZ9MBCADlDZcgSBssL/0YlGn+7poTV/hwZ/teqXjSbSp6sL7Rg5ID12k/
...
```

and its UID packet decodes to `Say Do <testing.saydo@gmail.com>` — matching the leaked email.

### 4. First paste → first half of the flag

Paste `q8iDMZf4` (titled "hmm", by pastebin user `testinnn`) gives the first half:

```
{ƒU_
```

### 5. Second paste → second half of the flag

`pastebin.com/u/testinnn` lists a second, untitled paste `UH2YMQ1u` with the second half:

```
0S1Nt}
```

Concatenating the two halves inside the flag format gives the full flag.


## Flag(s)


```
d4rk{ƒU_0S1Nt}
```

Note the **literal `ƒ`** character (Latin small letter f with hook) at the start of the
flag body — the flag was accepted with it verbatim.


## Notes / Pitfalls


- **Watch for the non-ASCII character.** The first half begins with `ƒ` (U+0192), not an
  `f`. It is easy to "correct" this to `f` and get a wrong flag; copy it character-for-character.
- **The leak is a single commit.** Five of six commits use the noreply address; only
  `7582edc` exposes `testing.saydo@gmail.com`. Do not stop at the first commit.
- **"Trust" is the pointer.** The PGP keyserver is only reachable once you have the email;
  the challenge title and display name are the nudge toward the web of trust.
- **Dead ends (recorded in the source notes):** the Gravatar for the email is the default
  image; there is no public Google calendar for it; and nothing is hidden in `SecondRepo` or
  `package-lock.json`.
- No `RESULT-*.md` exists for this challenge — the in-folder `WRITEUP.md` and `HANDOFF.md`
  are the primary sources for the chain above.
