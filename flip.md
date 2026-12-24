# TryHackMe — Flip

> Log in as the admin without ever typing the admin's credentials: an AES-CBC bit-flipping attack against a leaked ciphertext.

## Overview

The room gives the source of a TCP service on port 1337 and one instruction: log in as the admin. No web app, no shell, no privilege escalation. The flag is returned over the socket once the server is convinced.

```bash
nc <target-ip> 1337
Welcome! Please login as the admin!
username:
```

---

## Reading the source

The server builds a query-string-like message from your input:

```python
message = 'access_username=' + username + '&password=' + password
```

Then two checks:

1. **Before encrypting**, it refuses the plaintext if it contains the admin credentials:
   ```python
   if "admin&password=sUp3rPaSs1" in message:
       send_message(server, 'Not that easy :)\nGoodbye!\n')
   ```
2. **Otherwise** it encrypts the message with AES-CBC (random key and IV per connection), sends you the ciphertext as a "leak", and asks for a ciphertext back. If your ciphertext *decrypts* to something containing the admin credentials, you get the flag:
   ```python
   if b'admin&password=sUp3rPaSs1' in unpad(paddedParams, 16, style='pkcs7'):
       return 1
   ```

So the credentials are known (`admin` / `sUp3rPaSs1`). The problem is that you're not allowed to submit them in plaintext, and you never see the key. You need a ciphertext that decrypts to them anyway.

---

## Why CBC is malleable

In CBC mode, each plaintext block is the decryption of its ciphertext block XORed with the *previous* ciphertext block:

```
P[i] = Decrypt(C[i]) XOR C[i-1]        (C[-1] is the IV)
```

That means flipping a bit in `C[i-1]` flips **exactly the same bit** in `P[i]`. The cost is that `P[i-1]` decrypts to garbage, since `C[i-1]` itself was changed. CBC gives confidentiality, not integrity: without a MAC, nobody notices.

---

## Lining up the blocks

AES blocks are 16 bytes. The fixed prefix `access_username=` is exactly 16 bytes, so it fills block 0 on its own, and whatever username you send starts block 1:

```
block 0: access_username=
block 1: bdmin&password=s
block 2: Up3rPaSs1 + padding
```

Log in as `bdmin` (one character off) with password `sUp3rPaSs1`. The plaintext check passes because `bdmin&password=...` isn't the forbidden string. The server leaks the ciphertext of that message.

Now change the first byte of block 1 from `b` to `a`. That byte is controlled by the first byte of `C[0]`:

```
new C[0][0] = C[0][0] XOR ord('b') XOR ord('a')     # XOR with 0x03
```

After decryption:

- **Block 0** becomes 16 bytes of garbage.
- **Block 1** starts with `admin&password=s`.
- **Block 2** is untouched, so the PKCS#7 padding is still valid and `unpad` doesn't throw.

The final check is a substring search, so the garbage in block 0 doesn't matter. `admin&password=sUp3rPaSs1` is in there.

Why not flip the IV instead and keep block 0 clean? The IV is stored on the server and never sent or accepted, so `C[0]` is the only thing in front of block 1 that you control.

---

## Exploit

```python
import socket, re, sys

s = socket.create_connection((sys.argv[1], 1337))

def until(m):
    d = b''
    while m not in d:
        c = s.recv(4096)
        if not c: break
        d += c
    return d

until(b'username: '); s.send(b'bdmin\n')
until(b'password: '); s.send(b'sUp3rPaSs1\n')

d = until(b'enter ciphertext: ').decode()
ct = bytearray.fromhex(re.search(r'Leaked ciphertext: ([0-9a-f]+)', d).group(1))

ct[0] ^= ord('b') ^ ord('a')      # flip block 1, byte 0: 'b' -> 'a'

s.send(ct.hex().encode() + b'\n')
print(until(b'}').decode(errors='replace'))
```

The script waits for each prompt before sending, so the username and password don't arrive in the same `recv` and get merged.

```bash
python3 flip.py <target-ip>
No way! You got it!
A nice flag for you: THM{FliP_DaT_B1t_oR_G3t_Fl1pP3d}
```

---

## Answers

| Question | Answer |
|---|---|
| Flag | `THM{FliP_DaT_B1t_oR_G3t_Fl1pP3d}` |

---

## Takeaways

1. **Encryption is not authentication.** The server trusted a ciphertext because only it could have produced one, but CBC lets anyone who holds a ciphertext make predictable edits to it. The fix is an authenticated mode (AES-GCM) or encrypt-then-MAC (HMAC over IV + ciphertext, checked before decrypting).
2. **Filtering plaintext doesn't protect what's decrypted later.** The `Not that easy :)` check only ever saw the input, never the bytes that ended up being checked.
3. **Block alignment decides everything.** A 16-byte prefix put the username at the start of block 1, which put its first byte under the control of `C[0][0]`. With a different prefix length you'd pad the username until the byte you want to change sits at a known offset.
4. **Substring checks tolerate garbage.** A strict parse of `access_username=...&password=...` would have rejected the corrupted block 0. Checking `in` made the attack's one side effect harmless.

---

**Platform:** TryHackMe — [S0uls](https://tryhackme.com/p/S0uls)
**Lab:** Authorized training environment only.
