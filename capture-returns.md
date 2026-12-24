# TryHackMe — Capture Returns

> The sequel to [Capture!](capture.md). The developers replaced the text math captcha with **image** captchas, require **3 solved in a row**, track failures by real IP (so `X-Forwarded-For` spoofing is useless), and removed the username enumeration oracle. The captchas are still machine-readable, so the "fix" only slows a brute force down.

## Overview

The room provides two wordlists (`usernames.txt`, `passwords.txt`) and a login form at `/login` (`username`, `password`, and `captcha` once the gate is active). The goal is to log in and read the flag.

---

## Stage 1 — Mapping the defences

A few recon scripts established how the new login works:

| Probe | Result |
|---|---|
| Rotate `X-Forwarded-For` per request | Captcha still shown. Failures are counted by the real source IP |
| Cookies / hidden fields | None. All state is server-side, per IP |
| Wrong pass for a real user vs. a fake user | Identical `Error:` page. **No enumeration oracle** |
| Captcha gate | Appears after failed attempts: *"Detected 3 incorrect login attempts! You need to successfully solve 3 captchas in a row"* |

## Stage 2 — The captchas are still readable

Harvesting 20 captchas showed only **two kinds** of image:

1. **Shapes**: a circle, square or triangle. Each is the *exact same PNG every time*, so the md5 of the image identifies it and the answer is the shape name.
2. **Arithmetic**: e.g. `709 * 72 = ?`, rendered in a clean, fixed font with no distortion or noise.

Because the font never changes, there's no need for an OCR engine. A simple template matcher does the job:

- Binarize the image and split it into glyphs on empty pixel columns.
- Drop the trailing `=` and `?`.
- Identify the operator by glyph height: `-` is about 1–2 px tall, `*` about 7 px, digits about 16–17 px (and `+` is the full-height glyph that matches no digit).
- Match each digit against templates cut from known samples (nearest Hamming distance on a 16×24 bitmap), then compute the result.

Checked against 10 labelled samples: **10/10 correct**. Since the decoder never gives a wrong answer, it never breaks the "3 in a row" streak.

## Stage 3 — Understanding the real login cycle (and a false positive)

My first solver treated the **302 redirect** as a successful login and reported `rachel:football`. A verbatim per-request trace showed why that was wrong:

```
captcha solved -> "Correct! | Captchas solved: 1/3"
captcha solved -> "Correct! | Captchas solved: 2/3"
captcha solved -> 302 -> /login            <- gate cleared, NOT a login
creds POST     -> "Error:"                 <- this is the real verdict
creds POST     -> "Error:"
creds POST     -> captcha gate re-armed
```

The 302 only means "rate limiter cleared". The credentials are judged on the **clean-form POST** that comes after it, and `Error:` means wrong. You get **2 judged guesses per 3 captchas**.

**Lesson:** check what your success condition really means before trusting it. A redirect isn't a login.

## Stage 4 — Combo brute force

With no enumeration oracle, the only option was the full username × password combo list: 29 × 108 = 3,132 pairs. The final loop:

1. If a captcha is showing, solve captchas until the 302 reopens the clean form.
2. POST the next `username:password` with no captcha.
3. Page shows `Error:` and no captcha → pair tested and wrong, move to the next one.
4. Page shows the captcha gate instead → the pair wasn't judged, so retry it after clearing the gate.
5. Page shows neither → **success**.

```
[*] 29 users x 108 passwords = 3132 pairs
    [500/3132] last=bertie:redsox  captchas=750  1.0 pairs/s
[+++] LOGIN SUCCESS => bertie : farmer   (pair #505)
[+++] FLAG: THM{7af71c3b1658eb524cc856d9c9aaf852}
```

## Answer

| Question | Answer |
|---|---|
| Flag | `THM{7af71c3b1658eb524cc856d9c9aaf852}` |

---

## Takeaways

1. **A captcha a machine can solve is only a rate limiter.** Fixed-font arithmetic and a three-image shape pool fall to template matching and an md5 lookup table.
2. **Image hashes leak.** If the same answer always produces the same image bytes, the md5 is the answer.
3. **Removing the oracle cost the attacker time, not success.** Without username enumeration it's a combo brute instead of user-then-password, but with small wordlists that's only a few thousand requests.
4. **Validate your success signal.** The first "hit" was the gate-clear redirect. A known-wrong control pair and a raw trace caught it.
5. **Proper fixes:** per-account lockout with backoff, a captcha that resists automation, MFA, and rate limits that don't refill this cheaply.

---

**Platform:** TryHackMe — [S0uls](https://tryhackme.com/p/S0uls)
**Lab:** Authorized training environment only.
