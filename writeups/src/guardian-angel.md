# Guardian Angel

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** android
**Flag:** `0xV01D{p136ao7nikvprrt615socjoofe}`

---

A "Family Locator" app that asks for every permission under the sun and keeps phoning home. The handout is a single `GuardianAngel.apk`, and the challenge spins up a personal C2 endpoint (`http://HOST:PORT`) when you press Start Instance. The job: figure out how the app talks to its C2, make the request the way the app makes it, and read whatever the server hands back.

## Reading the app

No jadx on this box, so I used apktool and read the smali. The manifest already tells the story: `READ_SMS`, `RECEIVE_SMS`, `ACCESS_FINE_LOCATION`, `ACCESS_BACKGROUND_LOCATION`, `RECORD_AUDIO`, `READ_CONTACTS`, `READ_CALL_LOG`, plus a `SyncService` and a `BootReceiver` that restarts it on boot. Stalkerware pretending to be a guardian.

The APK ships two assets: `assets/cfg.dat` (160 bytes of ciphertext) and `assets/sample_sms.json` (three fake messages). The real logic is in `SyncService.beacon()`.

![Guardian Angel, apk recon](../images/writeups/0xv01d-final-exploit-2026-guardian-angel-1.webp "1600x948")
*The handout: cfg.dat is a 160-byte blob, sample_sms.json is filler.*

`SyncService` has a hardcoded C2 of `http://203.0.113.47:8080`, which is a documentation-range address (TEST-NET-3), so that is just a placeholder the live instance replaces. The interesting part is how it builds the request:

- Two hardcoded 16-byte arrays `P1` and `P2`. `k1()` XORs them byte by byte to get a 16-byte AES key.
- It reads `cfg.dat` and AES-CBC-decrypts it with `k1` (IV is the first 16 bytes). That gives a small JSON config with `path`, `aid`, and `k2`.
- The auth header is `HMAC-SHA256(k1, aid)` as hex, sent as `X-Agent-Auth`, with `aid` in `X-Agent-Id`.
- It POSTs a JSON beacon to `BASE + path`. On a 200 it base64-decodes the body and AES-GCM-decrypts it with `k2` (12-byte nonce prefix, 128-bit tag). That plaintext is the loot.

![Guardian Angel, c2 logic](../images/writeups/0xv01d-final-exploit-2026-guardian-angel-2.webp "1600x948")
*C2_BASE, the cfg fields, the AES-CBC/GCM + HMAC primitives, and the k1 XOR loop.*

So every secret I need is in the APK. Deriving `k1` from the XOR, decrypting `cfg.dat` gave me the config straight away:

```
{"path":"/api/v1/sync","aid":"GA-7749","k2":"d088e829069838a8f690a8b7a4bf10bc","auth":"HMAC_SHA256(k1, aid) hex, sent as X-Agent-Auth"}
```

The author even left an `auth` note in the config spelling out the header. The beacon body the app sends is `{"aid":..., "sms": <count>, "loc": "0.0000,0.0000", "ts": <millis>}`, where the SMS count comes from `sample_sms.json` (3) and the location is a stub.

## Pulling the loot

One script that starts from the APK, derives the keys, talks to the instance, and decrypts the response:

```python
import sys, json, time, base64, hmac, hashlib, zipfile, urllib.request
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

APK, BASE = sys.argv[1], sys.argv[2].rstrip("/")

P1 = [0x1b,-0x47,-0x1f,0x7e,0x4c,0x6a,0x6f,0x27,-0x45,0x42,0x3a,0x0a,0x70,-0x1f,0x19,0x0e]
P2 = [0x6e,-0x4f,-0x50,0x41,-0x46,-0x15,0x76,0x3a,-0x5a,-0x34,-0x73,-0x07,0x7b,0x57,-0x40,-0x3c]
k1 = bytes((a & 0xff) ^ (b & 0xff) for a, b in zip(P1, P2))

blob = zipfile.ZipFile(APK).read("assets/cfg.dat")
iv, ct = blob[:16], blob[16:]
d = Cipher(algorithms.AES(k1), modes.CBC(iv)).decryptor()
pt = d.update(ct) + d.finalize()
cfg = json.loads(pt[:-pt[-1]])
path, aid, k2 = cfg["path"], cfg["aid"], bytes.fromhex(cfg["k2"])

auth = hmac.new(k1, aid.encode(), hashlib.sha256).hexdigest()
body = json.dumps({"aid": aid, "sms": 3, "loc": "0.0000,0.0000",
                   "ts": int(time.time()*1000)}).encode()
req = urllib.request.Request(BASE + path, data=body, method="POST", headers={
    "Content-Type": "application/json", "X-Agent-Id": aid,
    "X-Agent-Auth": auth, "User-Agent": "GuardianAngel/1.0"})
raw = base64.b64decode(urllib.request.urlopen(req, timeout=15).read())
print(AESGCM(k2).decrypt(raw[:12], raw[12:], None).decode())
```

Run it against the instance:

```
$ python3 -I solve.py extracted/GuardianAngel.apk http://5.63.19.105:31159
k1=7508513ff681191d1d8eb7f30bb6d9ca  aid=GA-7749  path=/api/v1/sync
auth=d6a462264361560c2db50035fd2d476e14d3d500378add3d6e01167205f2a488
flag: 0xV01D{p136ao7nikvprrt615socjoofe}
```

![Guardian Angel, solve flag](../images/writeups/0xv01d-final-exploit-2026-guardian-angel-3.webp "1600x948")
*The full chain: k1 from XOR, cfg decrypted, HMAC auth, GCM response decrypted to the flag.*

The flag is authenticated plaintext, since the GCM tag over the response verified. To confirm the server actually gates on the derived HMAC and I was not just reading something it hands anyone, I replayed the same beacon with a wrong auth token and with no token at all. Both get bounced:

```
WRONG auth:    HTTP 403 body=b'{"status":"unregistered device"}'
NO auth header: HTTP 403 body=b'{"status":"unregistered device"}'
```

*Only the correct HMAC(k1, aid) unlocks the loot. Everything else is "unregistered device".*

One thing to watch at submit time: the platform showed a per-team note (`INSTANCE_KEY_SUFFIX: _9e341d69`, `PERSONAL_SUBMIT_FORMAT: 0xV01D{<recovered_key>_9e341d69}`). The C2 handed back a complete `0xV01D{...}` already, so try that as-is first, and if it bounces, submit `0xV01D{<recovered_key>_9e341d69}`.

```
0xV01D{p136ao7nikvprrt615socjoofe}
```
