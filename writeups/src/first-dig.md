# First Dig

**Event:** RedReaper Qualification 2026
**Category:** misc
**Flag:** `RxR{r34d_th3_rul3s_b3f0r3_y0u_d1g}`

---

The event's own tutorial challenge: "Every reaper starts the night the same way: by reading the
rules of the graveyard. Your first flag is waiting in the Rules page."

::: spoiler Hint
It really is just the rules page. Read every bullet, not just the headings.
:::

No handout and no mechanic. Open `/rules` on the platform and read it properly. The flag isn't
hidden in a comment or a zero-width span; it sits in plain text inside the bullet about AI tools:

```html
<li>The <b>Welcome</b> RxR{r34d_th3_rul3s_b3f0r3_y0u_d1g}</li>
```

::: insight
Ten points for proving you read the rules. Given how many challenge pages in this event carried
fake `RxR{R4lly_i_g0t_..._kdn4h}` banners, "read the actual page carefully" turned out to be the
most useful lesson of the night.
:::

## Flag

```
RxR{r34d_th3_rul3s_b3f0r3_y0u_d1g}
```
