# Scoop Shift - After Hours

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** rev
**Flag:** `0xV01D{LAST_ORDER_243311342214}`

---

The description says the register spooled out a ticket for three cones and shuffled every scoop before printing. The handout is a single self-contained HTML page: a little ice-cream game where you enter twelve flavors (four per cone, bottom to top) and press Serve.

## The game

Opened in Chrome it looks like this. Three empty cones, four flavor buttons, and a counter at 0 / 12.

![Scoop Shift - After Hours, game](../images/writeups/0xv01d-final-exploit-2026-scoop-shift-after-hours-1.webp "1400x857")

The page text says "Recover it from the game file", and there is a hidden hint in the markup that spells out the setup a bit more directly: find `spool` and `slip` in the game file, think of the three cones as rows, the printer moves the scoops before comparing them.

## Reading the script in DevTools

I opened DevTools and went to Sources. The first time I clicked the file in the tree the editor said "Content unavailable. Resource was not cached", because the page had been loaded before DevTools was attached, so I reloaded with the panel open and widened the docked pane until the lines fit.

![Scoop Shift - After Hours, devtools printtray](../images/writeups/0xv01d-final-exploit-2026-scoop-shift-after-hours-2.webp "1600x1200")

Two arrays and one function matter (lines 44-60):

```js
const spool=[17,34,48,32,18,64,35,16,49,33,18,32];
const slip=[3,1,4,2,2,4,1,3,1,2,3,4];
function printTray(input){
 const tray=input.slice();
 function cycle(ids){let v=tray[ids.at(-1)];for(let j=ids.length-1;j>0;j--)tray[ids[j]]=tray[ids[j-1]];tray[ids[0]]=v}
 for(const instruction of spool){
  const p=instruction%16,i=4*p;
  switch(Math.floor(instruction/16)){
   case 1:cycle([i,i+1,i+2,i+3]);break;
   case 2:cycle([p,p+4,p+8]);break;
   case 3:cycle([i,i+3]);cycle([i+1,i+2]);break;
   case 4:for(let k=0;k<4;k++)cycle([k,8+k]);break;
  }
 }
 return tray;
}
function correct(input){return input.length===12 && printTray(input).every((v,i)=>v===slip[i])}
```

`slip` is the ticket the register printed. `spool` is twelve instructions, and each one decodes as two numbers: `instruction % 16` picks a row or column index, `instruction >> 4` picks the move.

- 1 = rotate the four scoops of row `p` one step right
- 2 = rotate the three cells `p, p+4, p+8` one step down
- 3 = swap the outer pair and the inner pair of row `p`
- 4 = rotate each column pair `(k, k+8)` for k = 0..3

The moves are just index shuffles. They never look at a flavor value, so the twelve instructions always produce the same permutation of the twelve slots. The input that was fed in is the "original order" the story asks for; `correct()` shuffles it and compares the result to the ticket.

The page also builds the flag text at line 74 from the tray the player entered, not from the slip:

```js
$('flag').textContent=won?'0xV01D{LAST_ORDER_'+tray.join('')+'}':'';
```

So the answer is the order I type in, and it has to be the pre-shuffle order.

## Inverting the printer

There are only twelve slots, so I tracked where each input slot ends up by running the same cycles over the index list `0..11`. That gives the permutation the printer applies (`final[k] = input[perm[k]]`), and the inverse fills in the order:

```python
#!/usr/bin/env python3
"""Invert printTray() from the Scoop Shift page and recover the original order."""
import re, json, pathlib

HERE = pathlib.Path(__file__).resolve().parent
HTML = HERE.parent / "Scoop Shift — After Hours.html"
src = HTML.read_text()

spool = json.loads(re.search(r"const spool=(\[[^\]]+\])", src).group(1))
slip  = json.loads(re.search(r"const slip=(\[[^\]]+\])", src).group(1))

def print_tray(tray):
    tray = list(tray)
    def cycle(ids):
        v = tray[ids[-1]]
        for j in range(len(ids) - 1, 0, -1):
            tray[ids[j]] = tray[ids[j - 1]]
        tray[ids[0]] = v
    for ins in spool:
        p = ins % 16
        i = 4 * p
        op = ins // 16
        if op == 1:
            cycle([i, i + 1, i + 2, i + 3])
        elif op == 2:
            cycle([p, p + 4, p + 8])
        elif op == 3:
            cycle([i, i + 3]); cycle([i + 1, i + 2])
        elif op == 4:
            for k in range(4):
                cycle([k, 8 + k])
    return tray

# Track where each input slot ends up: apply the same printer moves to [0..11].
perm = print_tray(range(12))           # final tray[k] == input[perm[k]]

order = [None] * 12
for k in range(12):
    order[perm[k]] = slip[k]

print("permutation (final slot <- input slot):", perm)
print("spool ops:", [(ins // 16, ins % 16) for ins in spool])
print("slip     :", slip)
print("original order:", order, "->", "".join(map(str, order)))
print("re-printed   :", print_tray(order))
assert print_tray(order) == slip
print("flag: 0xV01D{LAST_ORDER_%s}" % "".join(map(str, order)))
```

Running it, plus a second check that feeds the answer through the page's own script pulled out of the HTML and run in node with a stubbed DOM:

```
$ python3 solve.py
permutation (final slot <- input slot): [6, 10, 7, 9, 0, 11, 4, 3, 5, 8, 2, 1]
spool ops: [(1, 1), (2, 2), (3, 0), (2, 0), (1, 2), (4, 0), (2, 3), (1, 0), (3, 1), (2, 1), (1, 2), (2, 0)]
slip     : [3, 1, 4, 2, 2, 4, 1, 3, 1, 2, 3, 4]
original order: [2, 4, 3, 3, 1, 1, 3, 4, 2, 2, 1, 4] -> 243311342214
re-printed   : [3, 1, 4, 2, 2, 4, 1, 3, 1, 2, 3, 4]
flag: 0xV01D{LAST_ORDER_243311342214}

$ node oracle.js 243311342214
candidate            : 243311342214
page correct()       : true
page flag element    : 0xV01D{LAST_ORDER_243311342214}

$ node oracle.js 111111111111
candidate            : 111111111111
page correct()       : false
page flag element    :
```

![Scoop Shift - After Hours, solver](../images/writeups/0xv01d-final-exploit-2026-scoop-shift-after-hours-3.webp "1600x1200")

## Typing it into the game

The order is three cones of four, bottom to top:

- cone 1: 2, 4, 3, 3
- cone 2: 1, 1, 3, 4
- cone 3: 2, 2, 1, 4

![Scoop Shift - After Hours, two cones](../images/writeups/0xv01d-final-exploit-2026-scoop-shift-after-hours-4.webp "1400x857")

After the last four clicks I hit Serve.

![Scoop Shift - After Hours, flag](../images/writeups/0xv01d-final-exploit-2026-scoop-shift-after-hours-5.webp "1400x857")

The message changes to "The water is still. The cat left you a receipt." and the green bar reads the flag. The cones still show what I entered, which is the same string the page put in the flag.

The whole thing is one permutation. Once the 12 moves are read as switches, the shuffled ticket is a reordering of the input and the inverse is a loop of at most twelve steps.

## Flag

```
0xV01D{LAST_ORDER_243311342214}
```
