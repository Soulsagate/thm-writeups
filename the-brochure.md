# TryHackMe — The Brochure

> A hotel brochure with nothing hidden in the file. The clues are printed right on the poster, and they point to a social media account whose posts split the flag into three base64 pieces.

## The challenge

We get one image, `thebrochure.png`: a polished promo poster for **Byte Lotus Resorts**. The brief says the image "carries an unmistakable AI fingerprint" and that "the account behind it leads somewhere the hotel never intended."

## Step 1 — Rule out the file itself

Check for hidden data before chasing anything on social media:

| Check | Result |
|---|---|
| PNG chunks (`tEXt` / `iTXt` / `zTXt`) | None: only `IHDR`, `sRGB`, `gAMA`, `pHYs`, `IDAT`, `IEND` |
| EXIF / XMP / C2PA credentials | Stripped |
| LSB stego (R, G, B, interleaved) | Random noise, no readable text |
| Alpha channel | Fully opaque (all 255) |
| Corner and edge zoom | No visible watermark or signature |

The file is clean. Whatever we need is in the **visible content**.

## Step 2 — Read the poster as a set of clues

The poster spells out the trail:

- **"Some things aren't posted. Some clues are. Find us on Instagram or not."** The platform is Instagram.
- **"CONCIERGE — VERA can assist you with further information."** That's a name, which suggests a handle.
- **"MON JUL 27"** is a date to keep in mind.
- **"Some stays leave a signal."**

## Step 3 — Pivot from the resort to its concierge

Searching Instagram for the brand turns up the resort's official account, **`@thebytelotusresort`** ("The Byte Lotus Resort"). The account itself isn't the answer, but its **following list** is. One of the accounts the resort follows is **`@veratheconcierge`**, the VERA from the poster, with the room's hooded avatar.

Brand → official account → who it follows → staff member is a standard OSINT move. Organisations often follow their own employees, and those personal accounts are usually far less careful than the official one.

`@veratheconcierge` has three posts titled **Part 1**, **Part 2** and **Part 3**, and each one shows a chunk of text:

```
Part 1: VEhNe1YzckBzX2FD
Part 2: QzB1bnRfaDRzX2Iz
Part 3: M25fZjB1bmQhfQ==
```

The `==` padding on the last piece gives it away: these are three slices of **one base64 string**.

## Step 4 — Join the pieces and decode

```bash
echo -n 'VEhNe1YzckBzX2FDQzB1bnRfaDRzX2IzM25fZjB1bmQhfQ==' | base64 -d
```

```
THM{V3r@s_aCC0unt_h4s_b33n_f0und!}
```

## Answer

| Question | Answer |
|---|---|
| Flag | `THM{V3r@s_aCC0unt_h4s_b33n_f0und!}` |

## Takeaways

1. **Rule out the file before you pivot.** It takes a minute to check metadata, chunks, LSBs and alpha, and it tells you whether the clue is inside the file or out in the world.
2. **Marketing copy is reconnaissance material.** Staff names, platform mentions and dates on a public brochure are exactly what OSINT investigators collect.
3. **Follow the follows.** An organisation's following list maps out its people. The careful official account led straight to a much less careful staff account.
4. **Look for split secrets.** A series of posts named "Part 1/2/3" usually means one value split up, and base64 padding (`=`) marks the last piece.
5. **Verify you've found the challenge's account, not a real person.** Handles that look similar to a character in the story can belong to real, unrelated people. CTF accounts are new, have few followers, and clearly tie back to the scenario. Leave real people's profiles alone.

---

**Platform:** TryHackMe — [S0uls](https://tryhackme.com/p/S0uls)
**Lab:** Authorized training environment only.
