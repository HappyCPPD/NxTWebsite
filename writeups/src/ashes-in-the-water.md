# Ashes in the Water

**Event:** RedReaper Qualification 2026
**Category:** osint
**Flag:** `RxR{Exeter_Edwin_17031892}`

---

No files, no service - three historical facts, filed names included. Town, the first name of
the brother who drank the ashes, and the exact date the bodies were dug up, packed as
`RxR{Town_FirstName_DDMMYYYY}`.

::: insight
The description is a real case with the names filed off: New England, 1892, "consumption"
picking off a farming family in order, and a girl dug up two months later found with blood still
in her heart. That's the last major case of the New England vampire panic - the Brown family of
Exeter, Rhode Island.
:::

The order of deaths matches the family exactly: Mary Eliza Brown (mother, 1883), Mary Olive
Brown (eldest daughter, 1884), Mercy Lena Brown (19, died 17 January 1892, mid-winter), Edwin
Brown (only surviving son, now coughing blood). Town: **Exeter**, Rhode Island - family plot at
Chestnut Hill Baptist Church cemetery, off Route 102.

## The exhumation

In early 1892 the neighbours decided one of the dead was feeding on Edwin. On the morning of
**17 March 1892** the village men opened the graves. Mary Eliza and Mary Olive were skeletons, as
expected. Mercy, buried only about nine weeks, was startlingly intact - the attending doctor,
Harold Metcalf, found blood still in her heart and liver. The heart was cut out, burned on a
rock near the grave, the ashes stirred into water, and **Edwin** was made to drink it.

It didn't work - Edwin Brown died 2 May 1892. The Providence Journal ran the story on 19 March
1892, two days after the dig, which is why this case is unusually well documented compared with
the rest of the panic.

## Answer

- Town: Exeter
- Brother: Edwin
- Date dug up: 17 March 1892 -> `17031892` (DDMMYYYY)

```
RxR{Exeter_Edwin_17031892}
```

Nothing in the (empty) handout pointed anywhere - this was entirely a matter of recognising the
incident from its stripped-down retelling and pinning the exhumation date, which the
contemporary newspaper report nails exactly.

Sources: Wikipedia, "Mercy Brown vampire incident"; Rhode Island Historical Society, "Have
Mercy," reproducing the Providence Journal items of 19 March and 7 May 1892.
