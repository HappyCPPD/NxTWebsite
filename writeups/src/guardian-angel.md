# Guardian Angel

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** android
**Flag:** `0xV01D{p136ao7nikvprrt615socjoofe}`

---

family locator apk. ask sms/loc/audio/contacts/calllog, and SyncServce with BootReceiver. yeah.

no jadx, so apktool + smali. in SyncServce.beacon() there is two hardcoded 16byte array, k1 = them xor. cfg.dat (160 byte, first 16 iv) AES-CBC with k1 -&gt; json. path /api/v1/sync, aid GA-7749, k2. hardcoded C2 in smali was 203.0.113.47:8080, i try it first and ofc nothing, it is just placeholder until instance.

json even have "auth":"HMAC\_SHA256(k1, aid) ...". ok so auth = hmac.new(k1, aid, sha256).hexdigest() in X-Agent-Auth, X-Agent-Id = aid. body: sms 3, loc "0.0000,0.0000". responce base64 then AESGCM(k2), nonce 12 byte.

got flag. to check auth really matter i send wrong token and no token: both 403 {"status":"unregistered device"}.

```
k1=7508513ff681191d1d8eb7f30bb6d9ca  aid=GA-7749
0xV01D{p136ao7nikvprrt615socjoofe}
```

there is INSTANCE\_KEY\_SUFFIX \_9e341d69 on the page and personal format say append it. but c2 plaintext already have full 0xV01D{...} so i submit that. still dont know if i was suppose to append.

## Screenshots

![Guardian Angel, apk recon](../images/writeups/0xv01d-final-exploit-2026-guardian-angel-1.webp "1600x948")

![Guardian Angel, c2 logic](../images/writeups/0xv01d-final-exploit-2026-guardian-angel-2.webp "1600x948")

![Guardian Angel, solve flag](../images/writeups/0xv01d-final-exploit-2026-guardian-angel-3.webp "1600x948")
