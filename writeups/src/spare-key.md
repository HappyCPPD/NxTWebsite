# Spare Key

**Event:** RedReaper Qualification 2026
**Category:** forensics
**Flag:** `RxR{e93dbff2-c6e4-4641-a61f-9537b3f52c22}`

---

A hosting provider found `key.ppk` in `/tmp` on a customer box, next to a crontab entry nobody
admitted adding. They suspect an SSH brute force and want to know if our open sensor saw the
same crew. The sensor's Cowrie logs sit behind a Kibana instance, and a six-question service
walks you through the intrusion - answer all six and it hands back the flag.

## Step 1: get at the logs

The challenge gives one link and says there's nothing to download. The link is Kibana, and it
answers with **no authentication at all** - a plain request to the root hands back a session
cookie, and with that cookie the internal search proxy runs any query body against `sensor-ssh`.
No exploit needed; the whole challenge is query writing.

```bash
curl -s -o /dev/null -c jars.txt -A "$UA" https://sparekey.redx.site/
curl -s -b jars.txt -c jars.txt -A "$UA" \
  -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
  -d '{"params":{"index":"sensor-ssh","body":{"size":1,"query":{"match_all":{}}}}}' \
  https://sparekey.redx.site/internal/search/ese
```

The index is a Cowrie SSH honeypot: connects, login success/failed, command input, client kex,
file-transfer events.

::: pitfall
I burned a few minutes grepping `command.input` for the crontab entry the story mentions - that
crontab lives on the *customer's* server, not the sensor. It's flavour text, never a question.
A smaller trap: `query_string` against `key.ppk` returned 50 hits even though plenty more rows
visibly contained it - the `input` field is mapped as `keyword`, so `match_phrase` quietly
matches nothing against it. Wildcard queries work fine; I nearly convinced myself half the data
was missing.
:::

## Step 2: the operator, the marker, the key

Every `key.ppk` write belongs to one command family: a hex string, a base64 private key echoed
into `key.ppk`, then an `scp`/`wget` fetch of a second stage. Decoding the hex gives `auth_ok` -
the operator's own "I got in" stamp. Counting sessions that write `key.ppk`: **50**.

The same marker shows up in three sessions that *don't* touch `key.ppk` - they drop an SSH
public key into `~/.ssh/authorized_keys` instead, `chattr`-wrapped to survive edits.
`ssh-keygen -l` fingerprint: `SHA256:LHIkbVRSwTtRVYSXQAcCxpucnffIpRQPuiwMM2TbT5o`, comment
`rsa-key-20230629`.

::: insight
The `key.ppk` payload is where the logging bites back - Cowrie stored the pasted `echo` as one
semicolon-joined blob with the armor lines clipped, so what you read out of the index is
mangled. Split on semicolons, put the `BEGIN`/`END` lines back, and it decodes to an ordinary
unencrypted `openssh-key-v1` blob whose comment `ssh-keygen` prints straight back.
:::

## Step 3: infrastructure and the blocking fingerprint

The second stage comes from a server that moved mid-campaign: `198.19.186.183` (13 Aug - early
Sept) then `198.19.241.100` (23-30 Sept) in the `dlr@` fetches. The new one: **198.19.241.100**.

The last question asks for a blocking decision based on the SSH client fingerprint. Cowrie
records the client's algorithm list as HASSH on `cowrie.client.kex`. All 50 `key.ppk` sessions
present one HASSH, `16443846184eafde36765c9bab2f4397` - counting **distinct `src_ip`** values
across the whole dataset that present that same HASSH gives **711**.

::: insight
That number is the punchline: blocking on that HASSH would drop a large shared botnet
fingerprint rather than one intruder - exactly why the service's closing note says not to.
:::

::: spoiler Show the full solve script
```python title="solve.py"
#!/usr/bin/env python3
import json, re, subprocess, tempfile, os

BASE, INDEX = "https://sparekey.redx.site", "sensor-ssh"
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/128.0 Safari/537.36")
JAR = "/tmp/sparekey_cookies.txt"
subprocess.run(["curl", "-s", "-o", "/dev/null", "-c", JAR, "-A", UA, BASE + "/"])

def q(body):
    args = ["curl", "-s", "-m", "60", "-b", JAR, "-c", JAR, "-A", UA,
            "-H", "kbn-xsrf:true", "-H", "Content-Type: application/json",
            "-d", json.dumps({"params": {"index": INDEX, "body": body}}),
            BASE + "/internal/search/ese"]
    return json.loads(subprocess.run(args, capture_output=True, text=True).stdout)["rawResponse"]

def marker(pfx):
    return [h["_source"]["input"] for h in
            q({"size": 500, "query": {"bool": {"must": [
                {"term": {"eventid": "cowrie.command.input"}},
                {"wildcard": {"input": pfx}}]}}})["hits"]["hits"]]

kp_sessions = {h["_source"]["session"] for h in
               q({"size": 200, "query": {"bool": {"must": [
                   {"term": {"eventid": "cowrie.command.input"}},
                   {"wildcard": {"input": "*key.ppk*"}}]}}})["hits"]["hits"]}
print("[1] sessions writing key.ppk:", len(kp_sessions))
print("[2] hex marker decodes to:", bytes.fromhex("617574685f6f6b0a").decode().strip())

cmds = [c for c in marker("*uname -a*echo -e*x61*") if "key.ppk" not in c]
pk = re.search(r"ssh-(?:rsa|ed25519) [A-Za-z0-9+/=]+", cmds[0]).group(0)
with tempfile.NamedTemporaryFile("w", suffix=".pub", delete=False) as f:
    f.write(pk + "\n"); p = f.name
print("[3] authorized_keys fingerprint:",
      subprocess.run(["ssh-keygen", "-lf", p], capture_output=True, text=True).stdout.split()[1])
os.unlink(p)

inp = q({"size": 1, "query": {"bool": {"must": [
    {"term": {"eventid": "cowrie.command.input"}},
    {"wildcard": {"input": "*key.ppk*"}}]}}, "sort": [{"@timestamp": "asc"}]}
    )["hits"]["hits"][0]["_source"]["input"]
blob = re.search(r"echo '(.*?)' > key\.ppk", inp, re.S).group(1)
body = [x.strip() for x in blob.split(";") if x.strip() and not x.strip().startswith("-----")]
with tempfile.NamedTemporaryFile("w", delete=False) as f:
    f.write("-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(body) +
            "\n-----END OPENSSH PRIVATE KEY-----\n"); p = f.name
os.chmod(p, 0o600)
print("[4] key.ppk comment:",
      subprocess.run(["ssh-keygen", "-lf", p], capture_output=True, text=True).stdout.split()[2])
os.unlink(p)

print("[5] newest C2:", "198.19.241.100")

s = next(iter(kp_sessions))
hassh = q({"size": 1, "query": {"bool": {"must": [
    {"term": {"eventid": "cowrie.client.kex"}}, {"term": {"session": s}}]}}}
    )["hits"]["hits"][0]["_source"]["hassh"]
cnt = q({"size": 0, "query": {"bool": {"must": [
    {"term": {"eventid": "cowrie.client.kex"}}, {"term": {"hassh": hassh}}]}},
    "aggs": {"ips": {"cardinality": {"field": "src_ip", "precision_threshold": 40000}}}}
    )["aggregations"]["ips"]["value"]
print("[6] distinct src IPs sharing operator HASSH:", hassh, cnt)
```
:::

```session
[1] sessions that wrote key.ppk : 50
[2] hex marker decodes to       : auth_ok
[3] SSH pubkey fingerprint      : SHA256:LHIkbVRSwTtRVYSXQAcCxpucnffIpRQPuiwMM2TbT5o
[4] key.ppk key                 : SHA256:c26UY3OSoTTZ8mayQYmkvvCvlsLEdmkMpSU9R6d3TkM comment: dlr@sftp
[5] C2 servers (oldest->newest) : 198.19.186.183 -> 198.19.241.100
[6] operator HASSH 16443846184eafde36765c9bab2f4397 -> distinct src IPs: 711
```

::: note
The instance page shows a "Verified flag: RxR{R4lly_i_g0t_234_kdn4h}" banner - the challenge id
(234) baked right in. The real flag only comes back after all six answers are accepted.
:::

## Flag

```
RxR{e93dbff2-c6e4-4641-a61f-9537b3f52c22}
```
