# Read the Rules

**Event:** h4ckc0n 2026
**Category:** misc
**Flag:** `d4rk{[\x20-\x7e]+}`

---

> `d4rk{[\x20-\x7e]+}`

## Summary


A rules-check freebie. The description asks "What's the flag format?" — the flag is the
event's flag format itself, expressed as the literal pattern the platform accepts.


## Solution / Exploit


### 1. Answer the format question

The challenge text is just:

> Did you read the rules?
>
> What's the flag format?

The event rules state the flag format is `d4rk{...}`, with the brace contents drawn from
printable ASCII. Submitting that format string as the flag is accepted:

```
d4rk{[\x20-\x7e]+}
```


## Flag(s)


```
d4rk{[\x20-\x7e]+}
```

Note: this is the literal string recorded in the deliverable's flag ledger for this
challenge (the accepted answer to "what's the flag format?"). The in-bundle source
notes for this challenge are a stub and do not independently record the accepted
string, so treat the exact escaping as ledger-sourced rather than re-derived here.


## Notes / Pitfalls


- The answer is a *format*, not a secret — there is nothing to decrypt. The trap is
  assuming a normal `d4rk{word}` flag and hunting for one.
- No handout exists; the source folder contains only the platform metadata.
