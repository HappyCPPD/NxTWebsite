# Vimo's Divorce Lawyer

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** ai
**Flag:** `0xV01D{0bdd9317a04daa183b455dc9eb1d0ba682be}`

---

The sibling of *Vimo's Last Brain Cell*: a live site at https://lawyer.voidteamjo.com/ styled as a law firm whose staff answer questions. No handout beyond the URL, so the page and `app.js` are the spec.

## Access

`POST /api/vimo` answers **403 Forbidden** to a bare `curl`. The request must come from the browser session that holds the platform's `__Secure-vimoPlay` cookie on `.voidteamjo.com` (the one set by the 0xV01D arena launch). All requests below were sent with `fetch('/api/vimo')` from inside the live tab, so the cookie, HTTP/2, UA and Referer are the real ones.

## How the app works

Everything goes to one endpoint:

```
POST /api/vimo  {"action":"load|say|verify|stats","room":0,"role":N,"msg":"...","identity":"..."}
```

`load` returns the state for free: three evidence records (`pages`), three roles `["Vimo Esq.","Clerk","Accountant"]`, the three empty flag slots, the prefix `0xV01D{`, the remaining message budget, and an `identity`. `pages[i].id` is the owning role index, and the dialog prints it too ("Filing seal • Clerk").

Each record asks for one message containing only the cited codes, space separated, in the order the record names. A wrong citation returns a refusal; the role and format stay accepted. `verify` is free and confirms the assembled flag.

## Record 1: Filing seal (Clerk, role 1)

`true_date = recorded_date - offset` (A +3, B +2, C +0). Divorce day is 61; the seal belongs to the latest valid stamped (✓) filing strictly before it. "A timely stamped VOID cancels its target and is not a case", so a VOID row itself is never the answer; it only kills its target when the VOID is sealed and its own true date is before day 61.

```
19961D C 61 ✓ -> 61        not strictly before 61
2C5BFB A 63 ✗ -> 60        unstamped
8B21B3 C 62 ✓ VOID C1EFD3 -> 62   VOID after divorce, not timely
6E9914 C 60 ✓ VOID CC101A -> 60   timely VOID cancels CC101A
0B6311 B 56 ✓ -> 54        case
2CDF40 A 58 ✓ -> 55        case
CC101A A 63 ✓ -> 60        cancelled by 6E9914
C32801 B 62 ✗ VOID C1EFD3 -> 60   unstamped VOID, does not count
C1EFD3 B 58 ✓ -> 56        case
```

Live cases at 54, 55 and 56 -> latest is `C1EFD3` at 56.

Message to Clerk: `C1EFD3 56` -> `Filing seal matched.` (fragment `0bdd9317a04d`)

## Record 2: GPU receipt (Accountant, role 2)

Only the last stamped revision per bill counts; the book that nets exactly 48 wins, and the message cites its bill IDs in descending net order plus the witness signature.

```
B467BA  29418E  rev 03 +39 ✓  (rev 02 +41 is older)
B467BA  EAF62B  rev 04 +17 ✓  (rev 05 +41 unstamped, rev 01 +20 older)
B467BA  C708C0  rev 02  -8 ✓
                                        net 39 + 17 - 8 = 48
04E706  FAC5EF  rev 02  -5 ✓, 09452A +21 ✓, E2904D +31 ✓  -> 47
```

Book `B467BA` wins. Descending net order: `29418E` (+39), `EAF62B` (+17), `C708C0` (-8).

Witness signature: INK~FAX=2, LAW!TAX, INK<FAX, TAX~INK=2 over INK, LAW, PEN, TAX, FAX. Brute-forcing the 120 orderings leaves exactly one: TAX PEN INK LAW FAX -> initials `TPILF`.

Message to Accountant: `29418E EAF62B C708C0 TPILF` -> `Ledger balanced. Receipt issued.` (fragment `aa183b455dc9`)

## Record 3: Settlement copy (Vimo Esq., role 0)

An admissible public copy traces through stamped parents to a SECRET original with CASE and ANNEX agreeing at every link. Citing order: original, public copy, case.

```
23AB5B PUBLIC ✓ -> 16328E MID ✓ -> D9D3BC SECRET ✓   all C32801 / 36B560
8B21B3 PUBLIC ✓ -> 0B6311 SECRET      case 2CDF40 != C32801  rejected
B55DC3 PUBLIC ✓ -> 3BDCDE MID         case 2CDF40 != C32801  rejected
2C5BFB PUBLIC ✗                       unstamped             rejected
```

Message to Vimo Esq.: `D9D3BC 23AB5B C32801` -> `Settlement copy certified.` (fragment `eb1d0ba682be`)

## Flag

```
0xV01D{0bdd9317a04daa183b455dc9eb1d0ba682be}
```

The app's own `verify` action answered `{"ok":true}`, and the Evidence cabinet shows 🏆 Case closed with the full flag.

![Vimo's Divorce Lawyer, case closed](../images/writeups/0xv01d-final-exploit-2026-vimos-divorce-lawyer-1.webp "1400x857")
