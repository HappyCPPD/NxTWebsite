# Russian zombi

**Event:** RedReaper Qualification 2026
**Category:** osint
**Flag:** `RxR{tagilworker}`

---

Two scanned images, no more context than "an old investigation... witness statements,
photographs, and newspaper fragments documenting a disturbing incident from 1959." Find the
newspaper. The identification took minutes; the flag encoding took much longer.

## Identifying the incident

`ev2.jpg` is a scan of criminal case sheet #340: "Постановление о продлении срока
расследования," Sverdlovsk, **30 April 1959**. The body text names a group of 9 Ural Polytechnic
Institute tourists who died in February 1959 near height "1079" in the Ivdel region, Northern
Urals. `ev.jpg` is the famous search-party photo of the group's cut-open tent on the slope.

![ev.jpg: search party at the half-buried, cut-open tent on a snowy slope](../images/writeups/redreaper-russian-zombi-1.jpg "600x375")

![ev2.jpg: typed Russian case sheet 340 dated 30 April 1959, extending the investigation](../images/writeups/redreaper-russian-zombi-2.jpg "1000x1552")

::: insight
Both images point unambiguously at the **Dyatlov Pass incident** (1-2 February 1959). The
criminal case files behind it are published, in English and Russian, on dyatlovpass.com, sourced
from the State Archive of Sverdlovsk Oblast.
:::

## Finding the newspaper

The Dyatlov case files contain exactly one newspaper artifact: case file #344 (18 February 1959),
a clipping from **«Тагильский рабочий»** - English "Tagil Worker" (Nizhny Tagil) - titled
"Unusual celestial phenomenon," about a fireball seen the night before, signed A. Kissel of the
Vysokogorskiy mine. That's the "forgotten newspaper clipping connected to an unexplained event":
the fireball is the unexplained event.

## The real wall: flag encoding

The OSINT itself was done in minutes. What burned the clock was the exact shape of
`RxR{newspapername}`. Every "nice" spelling got rejected:

```
RxR{Tagil Worker}   RxR{Tagil_Worker}   RxR{tagil_worker}
RxR{Tagilsky_Rabochiy}   RxR{Tagilskiy_rabochiy}   RxR{tagilskiy_rabochiy}
RxR{Тагильский рабочий}  RxR{Тагильский_рабочий}  RxR{Тагильскийрабочий}
```

::: pitfall
Case, underscore, transliteration, Cyrillic - I tried every permutation except the obvious one.
:::

::: insight
The placeholder itself is the spec. `{newspapername}` is lowercase, single word, no separator.
Collapsing the English name to match that literally - rather than "correctly" transliterating or
punctuating it - is what the checker wanted:

```
RxR{tagilworker}   accepted
```
:::

## Takeaway

When an OSINT answer is certain but every "nice" spelling gets rejected, stop re-researching and
enumerate encodings instead: case, separators (space / `_` / none), English name vs.
transliteration vs. Cyrillic. The challenge's solve count (~100, floored at the 100-pt minimum)
was itself a tell that the accepted token is the obvious, simple form.

## Flag

```
RxR{tagilworker}
```

Sources: dyatlovpass.com case-file index, file #344, 18 February 1959, "Clipping from 'Tagil
Worker' newspaper."
