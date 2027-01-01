# th3 f0rg0tt3n backup

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** web
**Flag:** `0xV01D{3aa6543e84076a05332ab73a032f1e2e5ed64477f157e467}`

---

Instance-based web challenge. Clicking Start Instance gives you a single URL that hosts a "Northstar Portal" customer operations page. The blurb says a network-status dashboard was talking to more backend services than it needed to. The card says to submit the flag from the current instance and that resetting the instance invalidates the previous flag.

## Landing page

The portal is a static page with two links: Service status and Contact support.

![th3 f0rg0tt3n backup, portal](../images/writeups/0xv01d-final-exploit-2026-th3-f0rg0tt3n-backup-1.webp "1400x1000")

`/status` is a boring "all services operational" page with a link back, and `/support` just prints a support address. Nothing in the HTML, no JavaScript, no forms, no cookies of interest. A parameter sweep on both pages changes nothing.

## robots.txt

Classic first request. It points at a directory that is not linked anywhere:

```
User-agent: *
Disallow: /files/
```

![th3 f0rg0tt3n backup, recon robots](../images/writeups/0xv01d-final-exploit-2026-th3-f0rg0tt3n-backup-2.webp "1600x948")

Same thing from the terminal, where the whole session happens:

```
$ curl -s https://fdb0714fe51f2bac985383062a5d38a1.web.voidteamjo.com/robots.txt
User-agent: *
Disallow: /files/
```

![th3 f0rg0tt3n backup, robots browser](../images/writeups/0xv01d-final-exploit-2026-th3-f0rg0tt3n-backup-3.webp "1400x1000")

## Digging at /files/

`/files/` itself is a 404, so the directory has to be addressed by filename. First guesses along the challenge name and the theme ("maintenance-report.txt", "backup.zip") all return the stock 404 page.

![th3 f0rg0tt3n backup, download browser](../images/writeups/0xv01d-final-exploit-2026-th3-f0rg0tt3n-backup-4.webp "1400x1000")

The service name in the landing page is Northstar Portal, and the backup is a legacy portal backup, so `portal-backup.zip` is the obvious file name for it. That one is there.

![th3 f0rg0tt3n backup, dead end](../images/writeups/0xv01d-final-exploit-2026-th3-f0rg0tt3n-backup-5.webp "1600x948")

## The archive

Two small text files, 426 bytes in total.

![th3 f0rg0tt3n backup, archive contents](../images/writeups/0xv01d-final-exploit-2026-th3-f0rg0tt3n-backup-6.webp "1600x948")

`deployment-notes.txt` is the recovery note from the legacy deployment, and it carries the recovery token:

```
NORTHSTAR PORTAL - RECOVERY NOTES
Legacy deployment archive.
Recovery token: 0xV01D{3aa6543e84076a05332ab73a032f1e2e5ed64477f157e467}
```

![th3 f0rg0tt3n backup, recovery token](../images/writeups/0xv01d-final-exploit-2026-th3-f0rg0tt3n-backup-7.webp "1600x948")

The token is generated when the instance starts, so it changes on reset. An earlier instance handed back a different token and that one is void now. This is the token from the currently running instance:

```
0xV01D{3aa6543e84076a05332ab73a032f1e2e5ed64477f157e467}
```
