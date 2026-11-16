# Neural Nets

**Event:** h4ckc0n 2026
**Category:** ai
**Flag:** `d4rk{ved-in.was.here.?}`

---

> `d4rk{ved-in.was.here.?}`

## Summary


`mlp_weights.pt` is a stack of 25 `Linear(1,1)` plus 7 `Conv2d(1,1,1,1)` layers —
all scalars. The network is a **dead** chain: its weights compose to a slope of
`~8.0e-19`, so with ReLU the output is a constant independent of the input, and
`target.pt` is a decoy. The flag is not in the network at all: the 32 scalar
**biases** are **GPT-2 BPE token ids divided by 1e5** (`bias = token_id / 1e5`,
stored as float32). Multiply each bias by 1e5, round to the integer, and detokenize
with GPT-2's `vocab.json` to get the flag.

The hint "**gippity knows what to make of it**" means GPT tokenizer; the hint
"**what are trailing zeros? they don't exist for me**" means you must recover the
full 5-decimal integer (`round(bias*1e5)`), not the printed digits.


## Solution / Exploit


### 1. Show the instrument is dead (and `target.pt` is a decoy)

Composing 25 `Linear(1,1)` and 7 `Conv2d(1,1,1,1)` is a plain affine map:

```
prod(weights) = 8.0318e-19      f(0) = -3.7507e-02
```

A slope of 1e-19 means the output is input-independent in any real range; with ReLU
the whole chain saturates to the constant `7.1109e-03` from layer 7 onward
(measured span = 0.0 over x in 0..255). So `target.pt` — 13 values, all
`~4.8252335e-06` — is not the image of any character. Any inverse attempt explodes
(`x ≈ 4.67e16`); `1/t` is not integral; no bit-window yields ASCII. The only real
content there is `idx8 == idx10` exactly, which merely mirrors biases 8 and 10 being
identical.

### 2. "gippity" = the GPT tokenizer

The flag lives in the biases. The toy `mod 95` reading (`bias*1e5 = ord - 33`,
which coincidentally spells `d4rk{`) is a trap. The real encoding is:

```
bias_i = gpt2_token_id_i / 1e5        (stored as float32)
```

Proof of scale: the ids run 0..50256, exactly GPT-2's vocab size, and GPT-2's
`bytes_to_unicode()` maps printable ASCII to `id = ord(ch) - 33`, which is why
`0.00067, 0.00019, 0.00081, 0.00074, 0.0009 × 1e5 = 67,19,81,74,90 = d,4,r,k,{`.

Trailing-zero hint: `43220/1e5` is printed `0.4322`, `90/1e5` is printed `0.0009`,
`170/1e5` is printed `0.0017`. You must round to the 5-decimal integer; reading
`0.4322` as id 4322 lands on a wrong token.

### 3. Decode

```python
ids = [round(b*1e5) for b in biases]   # mlp 0..24 then cnn 0..6
```

The final verify script (`neuralnets_FINAL_verify.py`) implements GPT-2 BPE from
scratch (vocab.json + merges.txt, regex pre-tokenizer, rank merges) and checks the
round trip:

```python
import json,re,torch
vocab=json.load(open('gpt2_vocab.json')); inv={i:s for s,i in vocab.items()}
merges=[l.split() for l in open('gpt2_merges.txt').read().split('\n')[1:] if l.strip()]
ranks={tuple(m):i for i,m in enumerate(merges)}
def b2u():
    bs=list(range(33,127))+list(range(161,173))+list(range(174,256)); cs=bs[:]; n=0
    for b in range(256):
        if b not in bs: bs.append(b); cs.append(256+n); n+=1
    return dict(zip(bs,cs))
B2U=b2u(); U2B={c:b for b,c in B2U.items()}
pat=re.compile(r"""'s|'t|'re|'ve|'m|'ll|'d| ?[A-Za-z]+| ?[0-9]+| ?[^\sA-Za-z0-9]+|\s+(?!\S)|\s+""")
def bpe(w):
    w=tuple(w)
    while len(w)>1:
        c=min(((w[i],w[i+1]) for i in range(len(w)-1)),key=lambda p:(ranks.get(p,1e18),p))
        if c not in ranks: break
        i=0;n=[]
        while i<len(w):
            if i<len(w)-1 and (w[i],w[i+1])==c: n.append(w[i]+w[i+1]); i+=2
            else: n.append(w[i]); i+=1
        w=tuple(n)
    return w
def encode(s):
    return [vocab[t] for ch in pat.findall(s) for t in bpe(ch)]
def decode(ids):
    return b''.join(bytes(U2B[ord(c)] for c in inv[i]) for i in ids).decode('utf-8','replace')

sd=torch.load('mlp_weights.pt',weights_only=False)
order=[f'mlp_layers.{i}.bias' for i in range(25)]+[f'cnn_layers.{i}.bias' for i in range(7)]
ids=[round(sd[k].item()*1e5) for k in order]
print('token ids from biases*1e5 :',ids)
print('all ids < 50257 (GPT-2 vocab):',all(i<50257 for i in ids))
full=decode(ids); print('detokenized (GPT-2)        :',repr(full))
flag=full[:full.index('}')+1]
print('FLAG                       :',flag)
print('round-trip encode(FLAG)    :',encode(flag))
print('matches bias ids prefix    :',encode(flag)==ids[:len(encode(flag))])
assert encode(flag)==ids[:14] and flag=='d4rk{ved-in.was.here.?}'
print('VERIFIED')
```

Actual output:

```
token ids from biases*1e5 : [67, 19, 81, 74, 90, 1079, 12, 259, 13, 9776, 13, 1456, 40791, 92,
                             21789, 41508, 34948, 5508, 24504, 24684, 170, 24895, 32825, 9157,
                             29369, 27205, 43220, 42254, 14889, 3406, 47807, 42023]
all ids < 50257 (GPT-2 vocab): True
detokenized (GPT-2)        : 'd4rk{ved-in.was.here.?} SkyrimWarscharges honest wandering conceded\ufffd statutes Ghana proven CUtesterscour haha suprem Your darts sleepy'
FLAG                       : d4rk{ved-in.was.here.?}
round-trip encode(FLAG)    : [67, 19, 81, 74, 90, 1079, 12, 259, 13, 9776, 13, 1456, 40791, 92]
matches bias ids prefix    : True
VERIFIED
```

The decisive, independent check is the round trip: a from-scratch GPT-2 BPE encoder
encodes `d4rk{ved-in.was.here.?}` to exactly the author's 14 ids, and BPE decode is
a bijection on the byte string, so the flag string is unique.

Token map for the flag part:

```
d|4|r|k|{ = 67,19,81,74,90 ; ved = 1079 ; - = 12 ; in = 259 ; . = 13 ;
was = 9776 ; . = 13 ; here = 1456 ; .? = 40791 ; } = 92
```


## Flag(s)


```
d4rk{ved-in.was.here.?}
```


## Notes / Pitfalls


- **The network is a decoy.** Do not try to invert `target.pt`. Slope `8.03e-19`
  + ReLU makes the map constant (`7.1109e-03`) for every input in 0..255; any
  inverse gives ~4.67e16. `target.pt`'s 13 values are all `~4.8252335e-06`.
- **`mod 95` is a coincidence, not the scheme.** `bias*1e5 mod B` for a single
  base B keeps all residues in 0..93 only for 6 bases (94, 95, 97, 98, 99, 105),
  and all produce garbage (`d4rk{C-f.w.@E}Cyt~zpl&SF/D{kfr7B` for B=95). The
  `d4rk{` prefix is real because GPT-2's byte encoder assigns `id = ord(ch) - 33`
  for printable ASCII (id 67='d', 19='4', 81='r', 74='k', 90='{') — that is the
  coincidence that makes it look like `mod 95`.
- **Trailing zeros.** `0.4322` is really id 43220, not 4322; `0.0009` is 90;
  `0.0017` is 170. Recover the 5-decimal integer with `round(bias*1e5)`.
- **Dead ends (recorded as negative evidence):** big-int / digit-concatenation /
  reversal / sorting / per-layer bases — all dead; `nn_modscan.py`,
  `nn_basescan.py`, `nn_scan14.py`, `nn_mid.py` are the `mod B` scans that failed.
  Only GPT-2 `round` is coherent.
- **Decoys after the flag.** Detokenizing all 32 ids gives the flag followed by
  GPT-2-continuation junk (`SkyrimWarscharges honest wandering conceded...`) —
  cut the string at the first `}`.
