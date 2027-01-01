# th3 f0rg0tt3n backup

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** web
**Flag:** `0xV01D{3aa6543e84076a05332ab73a032f1e2e5ed64477f157e467}`

---

two link page, /status and /support. i curl both, /status say all services operational, /support print a email. i try param id, file, debug, nothing. view-source no js no form.

robots was the thing:

```
User-agent: *
Disallow: /files/
```

/files/ give 404. i try some name from the theme: maintenance-report.txt no, backup.zip no, portal.zip no. i dont remeber why i try portal-backup.zip after, but the page header say Northstar Portal and the blurb talk about legacy portal, so. it download.

```
$ unzip -l portal-backup.zip
      134  2026-12-30 10:18   deployment-notes.txt
       63  2026-12-30 10:18   README.txt
```

cat deployment-notes.txt:

```
NORTHSTAR PORTAL - RECOVERY NOTES
Legacy deployment archive.
Recovery token: 0xV01D{3aa6543e84076a05332ab73a032f1e2e5ed64477f157e467}
```

i reset once before this so the first token i copy is void, this one is from the live instance. i did not relise the token is the flag itself until i read the format again lol

## Screenshots

![th3 f0rg0tt3n backup, portal](../images/writeups/0xv01d-final-exploit-2026-th3-f0rg0tt3n-backup-1.webp "1400x1000")

![th3 f0rg0tt3n backup, recon robots](../images/writeups/0xv01d-final-exploit-2026-th3-f0rg0tt3n-backup-2.webp "1600x948")

![th3 f0rg0tt3n backup, robots browser](../images/writeups/0xv01d-final-exploit-2026-th3-f0rg0tt3n-backup-3.webp "1400x1000")

![th3 f0rg0tt3n backup, download browser](../images/writeups/0xv01d-final-exploit-2026-th3-f0rg0tt3n-backup-4.webp "1400x1000")

![th3 f0rg0tt3n backup, dead end](../images/writeups/0xv01d-final-exploit-2026-th3-f0rg0tt3n-backup-5.webp "1600x948")

![th3 f0rg0tt3n backup, archive contents](../images/writeups/0xv01d-final-exploit-2026-th3-f0rg0tt3n-backup-6.webp "1600x948")

![th3 f0rg0tt3n backup, recovery token](../images/writeups/0xv01d-final-exploit-2026-th3-f0rg0tt3n-backup-7.webp "1600x948")
