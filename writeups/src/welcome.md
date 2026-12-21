# Welcome

**Event:** BackdoorCTF 2026
**Category:** misc
**Flag:** `flag{w3lc0me_t0_b4ckd0or_ctf_2026!!}`

---

The challenge card was literally just a welcome message:

> Welcome to BackdoorCTF 2026!

plus a Discord invite link. No file, no service, no hint of an attack. The whole
challenge is: find the flag the organisers already gave us somewhere.

## First attempt

I clicked the invite link on the card. Discord said "Invite is expired". So the
card link was dead — the live invite was in the footer of the CTFd page
(`discord.gg/TFJRFCuE83`).

## The actual path

1. Join the BackdoorCTF Discord server.
2. In `#rules` you have to react to the message to get the participant role —
   without it most of the server, including the announcements channel, stays
   hidden (so the "rules" screen is as far as an unverified member gets).
3. Scroll the announcements channel. The opening announcement from the organiser
   (`d3let3`, 2026-12-19 20:00) is the CTF-started post and it ends with:

   > Here is your welcome flag: `flag{w3lc0me_t0_b4ckd0or_ctf_2026!!}`

That is the entire challenge. No crypto, no web, just the announcement channel.

## Flag

```
flag{w3lc0me_t0_b4ckd0or_ctf_2026!!}
```

## Notes

- Solving Welcome is what makes the rest of the board visible, so this is a
  prerequisite gate: before the solve `GET /api/v1/challenges?view=all` returned
  only id 33, and every other challenge id answered `403 Forbidden`.
- PoC: `shots/welcome_flag_terminal.png`, `shots/welcome_hexdump.png`,
  `shots/welcome_submit.png`.

## Screenshots

![Welcome PoC 1: welcome_flag_terminal](../images/writeups/backdoorctf-2026-welcome-1.png)

![Welcome PoC 2: welcome_hexdump](../images/writeups/backdoorctf-2026-welcome-2.png)
