# thin-ice

**Event:** GlacierCTF 2026
**Category:** misc
**Flag:** `gctf{p4ck_y0ur_d3lt4_6afn7}`

---

> The ice is thin - pack light.
>
> nc challs.glacierctf.com 13372

## Summary

A `git daemon` runs with receive-pack enabled and upload-pack disabled, over a bare repo
whose single commit holds `flag.txt`. Every push is refused, because `hooks/update` is a
bare `exit 1`. There is no read path and no write path. But receive-pack still accepts a
thin pack, and a thin pack's `REF_DELTA` base is resolved server-side by SHA against
objects I cannot fetch. That turns the connectivity check into a byte-at-a-time content
oracle over the secret objects.

## What the box gives you

`entrypoint.sh` builds a worktree with `flag.txt`, clones it bare to `/srv/git/shared.git`,
drops in a hook, then:

```sh
exec git daemon --reuseaddr --base-path=/srv/git --strict-paths --export-all \
    --listen=0.0.0.0 --port=1337 \
    --enable=receive-pack --disable=upload-pack --disable=upload-archive
```

So receive-pack is the only service. The commit itself is fixed: author `losfuzzys`, date
2004-10-04T00:00:00Z, message `test.`. That matters, because it makes the object layout
predictable, including its total length.

## No write path

The obvious move is to just push. The daemon advertises `refs/heads/main`, so the repo is
exported for receive-pack. The push unpacks fine and then dies at the update hook. That
hook is:

```sh
#!/bin/sh
exit 1
```

I tried other namespaces (`refs/tags/`, `refs/notes/`, `HEAD`) on the theory that the hook
might be scoped to heads. It is not. `update` runs once per ref update whatever the
namespace is, and it exits 1 every time. Nothing lands.

I also tried the read side first, since a repo with a flag in it invites a clone.
upload-pack is disabled, so the daemon answers `ERR access denied or repository not
exported`. Nothing to fetch.

Which leaves exactly one capability: I can make the daemon unpack a pack I wrote, and then
make it check connectivity of objects I name.

## The primitive

receive-pack accepts thin packs. A `REF_DELTA` object carries a base object's SHA plus a
delta against it, and when the base is not in the pack git resolves it out of the
repository's object database. I never need to read that base. I only need its SHA, and the
commit SHA comes straight out of the ref advertisement.

So I can compute an object whose bytes are a function of a secret object's bytes, without
ever seeing them:

```python
# delta that emits PREFIX + base[i] + SUFFIX
body = ins(pre) + copy(i, 1) + ins(suf)
obj  = make_obj(7, delta(len(base), len(pre) + 1 + len(suf), body),
                base=bytes.fromhex(base_sha))
```

Once unpacked, that object really does contain `pre + base[i] + suf`, and its name is
`sha1("<type> <len>\0" + content)`.

Now the other half. A ref-update command is

```
<old> <new_oid> <ref>
```

and `new_oid` is a 40-hex SHA that does not have to appear in the pack. receive-pack never
cross-checks the command's `new_oid` against what it just unpacked; it runs the
connectivity check on whatever object that SHA names. Two outcomes come back in
report-status, as different strings:

```
unpack ok
ng refs/heads/x hook declined              <- object exists and is connected
ng refs/heads/x missing necessary objects  <- object is not there
```

The first line means the object I named is in the store. Since the object I built embeds
`base[i]`, I can enumerate all 256 candidates for that byte, hash each one, name all of
them as separate refs in a single push, and read off which one the daemon found. One push
per byte, for any object whose SHA I know.

## Phase A: commit to tree

The commit body is fixed apart from the tree line, and offsets 5..44 are the tree SHA in
hex. I delta on the commit and emit a syntactically valid commit whose tree is the empty
tree, with a trailer carrying the candidate byte:

```python
def mk(i, _):
    pre = (b"tree " + EMPTY_TREE +
           b"\nauthor x <x@x> 0 +0000\ncommitter x <x@x> 0 +0000\n\np%d=" % i)
    return pre, b"\n"
```

The empty tree is added to the pack as a literal so connectivity passes. 40 positions
times 16 hex digits is 640 commands in one push. That recovered
`6fe60ef3d25dd3e8bccec929a4b44297e80e41a0`.

One thing that cost me a push: the delta's declared source size has to equal the base
object's real size exactly. `patch_delta` returns NULL when they differ, so a wrong size
surfaces as `unpack <error>` and nothing else. The commit's length has to be known before
you start. It is fixed by the author and committer lines, so I counted it out by hand: 166.

## Phase B: tree to blob SHA, and a mistake I made

The tree is `100644 flag.txt\0` followed by the blob's 20-byte SHA. I delta on the tree and
emit a tree with one gitlink entry (`160000 s<i>\0`) plus one copied byte. Gitlinks do not
have to resolve, so the result stays valid enough for the connectivity check.

Here I tripped over my own reasoning. The commit's tree field is 40 hex *characters*, so
phase A only ever needs 16 candidates per position. I carried that over to the tree and
searched 16 candidates per byte. It appeared to work: one position came back with a value.
I then checked that value against the object store and found every other byte missing.

The blob SHA inside a tree is stored as 20 raw bytes, not hex text. A 16-value charset can
only ever match a byte that happens to be below `0x10`, and position 27 happens to hold
`0x08`. I had recovered one byte by luck and 19 misses that looked like a working oracle.
Widened to all 256 values, the whole SHA falls out in one push:
`5c5955cf03e044090e9db2f2280fe08acdb1c5e1`.

## Phase C: how long is the blob

The delta's `src_size` has to match the base exactly, so before I can read the blob I need
its length. There is no shortcut in the tree, because trees do not record blob sizes. I
scanned candidate lengths one push at a time, looking for `unpack ok` rather than
`unpack <error>`. Length 27.

## Phase D: the blob

Same shape as before, emitting `@<i>@`, one copied byte, `@`, with printable ASCII as the
charset:

```python
def mk(i, _):
    return b"@%d@" % i, b"@"
```

27 bytes in one push, and the plaintext comes out:

```
gctf{p4ck_y0ur_d3lt4_6afn7}
```

## Two wire details that will waste an afternoon

The response on a receive-pack connection is *two* pkt-line sections: the ref advertisement,
then the report. Both end in a `0000` flush. A reader that stops at the first flush stops at
the advertisement and never sees the report, so the stop condition has to be a flush that
arrives after a pkt-line containing `unpack`.

The second one is that the daemon does not close the connection when receive-pack exits.
Reading until EOF blocks forever. You stop on the report terminator, not on the socket
closing.

Worth knowing about the deployment too, since it is not visible in the challenge files: the
instance port sits behind a load balancer over several pods, and only the pod holding your
instance id exports the repo. About one connection in six reaches it; the rest answer
`ERR access denied or repository not exported` in half a second. Every request has to be
fanned out and retried. That is cheap once you have seen that a miss is fast and not a hang.

## Why the flag is real

The four recovered values form a closed SHA-1 chain, and I checked it instead of trusting
the oracle's output:

```text
sha1("blob 27\0"    + flag)                         = 5c5955cf03e044090e9db2f2280fe08acdb1c5e1  MATCH
sha1("tree 36\0"    + "100644 flag.txt\0" + blob)   = 6fe60ef3d25dd3e8bccec929a4b44297e80e41a0  MATCH
sha1("commit 166\0" + commit body with that tree)   = 2c7c30925427d63273b2fb14c7b81c6fe4197074  MATCH
```

The commit SHA came from the ref advertisement; the tree SHA, the blob SHA and the blob
bytes each came out of the oracle independently. Nothing in the chain was supplied by me,
so the flag is the only string that can sit at the bottom of it.

## Flag

```text
gctf{p4ck_y0ur_d3lt4_6afn7}
```
