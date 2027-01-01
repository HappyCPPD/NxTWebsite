# cats ;)

**Event:** 0xV01D CTF: The Final Exploit 2026
**Category:** misc
**Flag:** `0xV01D{de45ad14d494a0556c1058cd042fcd8f}`

---

The cat shelter's breakfast relay rang at the wrong time, and Kitten has six questions about it. The handout is a small offline web page with a fake terminal: eight evidence files to `cat`, and an `answer` command that takes the six answers in order.

![cats ;), terminal](../images/writeups/0xv01d-final-exploit-2026-cats-0xv01d-1.webp "1400x1000")
*Kitten's terminal, with the evidence files on the right.*

## How answers are checked

`ui.js` hashes `kitten-check:` plus every answer so far joined with `:`, and compares it to a SHA-256 list in `case.js`. The flag is the first 32 hex digits of SHA-256 over the six answers joined the same way, so it isn't stored anywhere in the files. All the evidence is in there in plain text though, so I just worked the case.

## Working the case

The event happened at shelter time 07:20. `clocks.txt` gives local minus shelter, so the offset has to be subtracted from each camera's local time:

```
loft-1    07:27 - 7  = 07:20  DIRTY
hall-2    07:16 + 4  = 07:20  CLEAN
pantry-3  07:24 - 2  = 07:22  CLEAN
step-4    07:30 - 11 = 07:19  CLEAN
```

![cats ;), clocks cameras](../images/writeups/0xv01d-final-exploit-2026-cats-0xv01d-2.webp "1400x1000")
*The offsets and the camera records.*

Two cameras land on 07:20, but only `hall-2` is CLEAN. I tried `loft-1` as well to see that the checker really turns it down, and it does.

![cats ;), camera paws](../images/writeups/0xv01d-final-exploit-2026-cats-0xv01d-3.webp "1400x1000")
*`loft-1` is refused, `hall-2` passes check 1. The paw records are below.*

`hall-2` has two paw records. The STAFF one is the glove tray, so the ANIMAL one counts: `:3 <3 ^_ .:` reads m, o, t, h. In `dispatch.txt` there are two `moth` rows and one is canceled, which leaves `loft -> steps -> sink`.

![cats ;), callsign dispatch](../images/writeups/0xv01d-final-exploit-2026-cats-0xv01d-4.webp "1400x1000")
*`moth` passes check 2, and only one of its two routes is verified.*

The blankets are listed in timestamp order, not route order. Taking the `:match` labels as loft, steps, sink gives `k`, `4`, `q`, so the token is `k4q`. Reading them backwards gives `q4k`, which is sitting in `bowls.txt` as bait on `b91`.

![cats ;), route blankets](../images/writeups/0xv01d-final-exploit-2026-cats-0xv01d-5.webp "1400x1000")
*The route passes check 3. The three match labels hold q, 4 and k.*

Two bowls carry `k4q`. `b17` is a return, and its 07:28 on the loft-1 clock is 07:21 anyway. `b84` is checked, and 07:22 on pantry-3 is 07:20 shelter time.

![cats ;), token bowl](../images/writeups/0xv01d-final-exploit-2026-cats-0xv01d-6.webp "1400x1000")
*`b84` passes check 5.*

`rescued.txt` has `b84` twice: `buttons` is WAITING and `pipsqueak` is SAFE. `buttons` gets refused, `pipsqueak` closes the case and the page prints the flag.

![cats ;), flag](../images/writeups/0xv01d-final-exploit-2026-cats-0xv01d-7.webp "1400x1000")
*6/6 checks complete, flag under the terminal.*

## Script

The same steps in Node, reading the evidence from `case.js` and using the challenge's own `engine.js` for the hashes. It expects the zip unpacked into `extracted/`.

```js
// node solve.js  - derives the six answers from extracted/case.js and checks them with the shipped engine
const path = require("path"), fs = require("fs"), dir = path.join(__dirname, "extracted");
global.window = {};
eval(fs.readFileSync(path.join(dir, "case.js"), "utf8"));
const Arcade = require(path.join(dir, "engine.js"));
const { data: { evidence: ev }, checks } = window.CASE;
const lines = f => ev[f].trim().split("\n").map(l => l.trim().split(/\s+/));
const rows = f => lines(f).slice(1); // drop the header line
const mins = t => { const [h, m] = t.split(":").map(Number); return h * 60 + m; };

const offset = Object.fromEntries(rows("clocks.txt").map(([c, o]) => [c, Number(o)]));
const shelter = (cam, local) => mins(local) - offset[cam];
const T = mins("07:20");

const camera = rows("cameras.txt").find(([c, t, s]) => s === "CLEAN" && shelter(c, t) === T)[0];
const alpha = Object.fromEntries(rows("alphabet.txt").flat().map(p => [p.slice(0, -2), p.slice(-1)]));
const callsign = lines("paws.txt").find(([c, k]) => c === camera && k === "ANIMAL").slice(2).map(s => alpha[s]).join("");
const route = rows("dispatch.txt").find(([c, s]) => c === callsign && s === "verified").slice(2).filter(w => w !== "->");
const token = route.map(w => rows("blankets.txt").find(r => r[0] === w + ":match").pop()[1]).join("");
const bowl = rows("bowls.txt").find(([, c, t, k, n]) => k === token && n === "checked" && shelter(c, t) === T)[0];
const kitten = rows("rescued.txt").find(([b, s]) => b === bowl && s === "SAFE")[2];

const answers = [camera, callsign, route.join("-"), token, bowl, kitten];
const check = async (a, i) => (await Arcade.proof("kitten-check:" + a.slice(0, i + 1).join(":"))) === checks[i];
(async () => {
  for (let i = 0; i < 6; i++) {
    const ok = await check(answers, i);
    console.log(`${i + 1}. ${answers[i].padEnd(16)} ${ok ? "ok" : "REJECTED"}`);
    if (!ok) process.exit(1);
  }
  console.log(await Arcade.flag(answers.join(":")));
})();
```

```
$ node solve.js
1. hall-2           ok
2. moth             ok
3. loft-steps-sink  ok
4. k4q              ok
5. b84              ok
6. pipsqueak        ok
0xV01D{de45ad14d494a0556c1058cd042fcd8f}
```

```
0xV01D{de45ad14d494a0556c1058cd042fcd8f}
```
