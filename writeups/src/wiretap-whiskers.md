# Wiretap Whiskers

**Event:** L3m0n CTF 2026
**Category:** forensics
**Flag:** `L3m0n{1708b56cb516b2c88abafc4d9b3b37e5}`

---

A 100-point gimme: Detective Whiskers' capture is plain HTTP, so the
login form is readable in the clear, in order of least to most precise
tool.

```bash
strings -a wiretap.pcap | grep -E 'username=.*password='
```

```
username=detective_whiskers&password=L3m0n{1708b56cb516b2c88abafc4d9b3b37e5}
```

::: note
`tshark` gets the identical answer and is more precise about where it
came from - only one conversation in the whole capture is an actual form
submission:

```bash
tshark -r wiretap.pcap -Y 'http.request.method == "POST"' -T fields -e http.file_data
```

The `GET`s to `/` and `/login` are just the browser warming up and
fetching the login page; the one `POST` is the only request with a body,
and because the site never negotiates TLS, that body goes out
unencrypted. The password field is the flag.
:::
