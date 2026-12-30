# TryHackMe — Cryptosystem

> RSA with a fatal key-generation shortcut: `q` is just the next prime after `p`. When the primes are that close, `n` sits right next to a perfect square, and Fermat's method factors it at once.

## The challenge

We get the generation script and the public values (`n`, `e = 65537`, `c`):

```python
def primo(n):
    n += 2 if n & 1 else 1
    while not isPrime(n):
        n += 2
    return n

p = getPrime(1024)
q = primo(p)          # <- the next prime after p
n = p * q
e = 0x10001
c = pow(bytes_to_long(FLAG.encode()), e, n)
```

`p` is a proper random 1024-bit prime, but `q` is found by counting upwards from `p`. Primes near 2^1024 are only a few hundred apart on average, so `q - p` is tiny compared with the size of the numbers.

## Why that breaks RSA: Fermat factorization

Any odd `n = p·q` can be written as a difference of two squares:

```
n = a² − b²  =  (a − b)(a + b)     with  a = (p+q)/2,  b = (q−p)/2
```

When `p` and `q` are close, `b` is small, so `a` is barely bigger than `√n`. Fermat's method starts at `a = ⌈√n⌉` and steps up until `a² − n` is a perfect square `b²`. Then `p = a − b` and `q = a + b`.

Here it succeeded on the **first guess**: `q − p = 170`, so `⌈√n⌉` was already exactly `(p+q)/2`.

## Solve

```python
from math import isqrt

a = isqrt(n)
if a * a < n:
    a += 1
while True:
    b2 = a * a - n
    b = isqrt(b2)
    if b * b == b2:
        break
    a += 1

p, q = a - b, a + b
assert p * q == n

d = pow(e, -1, (p - 1) * (q - 1))   # private exponent
m = pow(c, d, n)                     # decrypt
print(m.to_bytes((m.bit_length() + 7) // 8, "big").decode())
```

```
factored after 0 steps; q-p = 170
THM{Just_s0m3_small_amount_of_RSA!}
```

## Answer

| Question | Answer |
|---|---|
| Flag | `THM{Just_s0m3_small_amount_of_RSA!}` |

## Takeaways

1. **RSA is only as strong as its key generation.** A 2048-bit modulus means nothing if `p` and `q` can be found without searching for them.
2. **Close primes mean Fermat's method.** Any time `|p − q|` is small compared with `n^(1/4)`, `⌈√n⌉` lands at or near `(p+q)/2`. Real implementations make sure the primes are independent and far apart (FIPS 186 requires that `|p − q|` not be too small).
3. **Spot it from the source.** Watch for `nextprime(p)`, `p + 2`, or `q` built from `p` in some other way. Tools like RsaCtfTool try Fermat automatically, but it's worth seeing why it works.

---

**Platform:** TryHackMe — [S0uls](https://tryhackme.com/p/S0uls)
**Lab:** Authorized training environment only.
