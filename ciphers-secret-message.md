# TryHackMe — Cipher's Secret Message

> A Caesar cipher where the shift isn't fixed: it's the character's position in the string. Once you see that, decrypting is a one-line reversal.

## The challenge

The room gives us an encrypted message and the script that produced it:

```
a_up4qr_kaiaf0_bujktaz_qm_su4ux_cpbq_ETZ_rhrudm
```

```python
from secret import FLAG

def enc(plaintext):
    return "".join(
        chr((ord(c) - (base := ord('A') if c.isupper() else ord('a')) + i) % 26 + base)
        if c.isalpha() else c
        for i, c in enumerate(plaintext)
    )

with open("message.txt", "w") as f:
    f.write(enc(FLAG))
```

## Reading the algorithm

For each character `c` at index `i`:

- **Letters** are shifted forward by `i`, wrapping within the alphabet (`% 26`). Upper and lower case are handled separately (`base` is `'A'` or `'a'`), so case is preserved.
- **Everything else** (`_`, digits) is copied unchanged, **but it still takes up an index**. `enumerate` counts every character, so the shift keeps growing across the underscores and digits.

So it's a Caesar cipher with a running key: position 0 is shifted by 0, position 1 by 1, position 2 by 2, and so on. That's also why the first character, `a`, survives unchanged.

## Decrypting

Reverse the shift: subtract `i` instead of adding it.

```python
m = "a_up4qr_kaiaf0_bujktaz_qm_su4ux_cpbq_ETZ_rhrudm"

def dec(s):
    out = ""
    for i, c in enumerate(s):
        if c.isalpha():
            b = ord("A") if c.isupper() else ord("a")
            out += chr((ord(c) - b - i) % 26 + b)
        else:
            out += c
    return out

print(dec(m))
```

```
a_sm4ll_crypt0_message_to_st4rt_with_THM_cracks
```

**Check:** feeding the result back into the room's own `enc()` reproduces the original ciphertext exactly, so the decryption is correct.

A quick sanity check by hand: the ciphertext's `u` at index 2 goes back 2 to `s`, and the `p` at index 3 goes back 3 to `m`, giving `a_sm...`.

## Answer

| Question | Answer |
|---|---|
| Flag | `THM{a_sm4ll_crypt0_message_to_st4rt_with_THM_cracks}` |

## Takeaways

1. **With the algorithm in hand, invert it.** Every step here (`+ i`, `% 26`, passing non-letters through) can be undone, so there's nothing to brute-force.
2. **Watch what the counter counts.** The trap is assuming the index only advances on letters. `enumerate` counts every character, and getting that wrong turns the output into garbage.
3. **A position-based shift is still weak.** The key is fully determined by the length of the text, so knowing the algorithm is enough to break it. Real ciphers depend on a secret key, not on keeping the method secret (Kerckhoffs's principle).

---

**Platform:** TryHackMe — [S0uls](https://tryhackme.com/p/S0uls)
**Lab:** Authorized training environment only.
