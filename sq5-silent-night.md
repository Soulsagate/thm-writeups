# SQ5: Silent Night

**Difficulty:** Hard &nbsp;|&nbsp; **Category:** Forensics &nbsp;|&nbsp; **Series:** TryHackMe Sidequests 2026

Five winters of snow have settled over Cypher Creek. The user *clara.frost* ran a small
"depot utility" on her workstation, and later that night it reached out to a server nobody
in town could account for. Two artifacts are provided — a full memory image (`memory.mem`)
and a packet capture (`capture.pcapng`). The task: find the program that doesn't belong,
find the server it contacted, and claim the *provision* it was sent.

**Objectives**
1. Find the program on the workstation that does not belong.
2. Find the server it contacted that night.
3. Put the pieces together and claim the provision (flag).

> Everything below is reconstructed from the two provided artifacts only. Host IPs are shown
> as `<server-ip>` (the host behind SNI `silent-night.thm`) and `<client-ip>` (the workstation).

---

## Tooling

- **Volatility 3** — memory triage and carving
- **tshark / Wireshark** — capture analysis
- **Python** (`cryptography`, `hashlib`) — factoring, TLS key derivation, RC4

---

## 1. Triage the memory image

Profile the image and list processes:

```bash
vol -f memory.mem windows.info
vol -f memory.mem windows.pstree
vol -f memory.mem windows.cmdline
```

Almost everything is ordinary Windows/Edge/Office activity. One process stands out:
`DepotView.exe` running from a user-writable path rather than `Program Files`:

```
C:\Users\clara.frost\AppData\Local\CypherCreek\DepotView\DepotView.exe   (PID 8844)
```

Its loaded modules give the game away:

```bash
vol -f memory.mem windows.dlllist --pid 8844
```

Sitting next to `DepotView.exe` in its **own folder** is a `version.dll`. A process loading
`version.dll` from its application directory instead of `System32` is textbook **DLL
sideloading** — the benign-looking `DepotView.exe` is the loader, and `version.dll` is the
implant.

**Objective 1: `DepotView.exe`, which sideloads a malicious `version.dll`.**

---

## 2. Carve and read the implant

Dump the process's mapped regions and pull out the implant image:

```bash
mkdir -p mods
vol -f memory.mem -o mods windows.vadinfo --pid 8844 --dump
# the version.dll mapped at the CypherCreek path is the implant
strings -n 4 mods/pid.8844.vad.<version.dll-range>.dmp
```

The implant's strings and imports tell a tight story:

- `GetEnvironmentVariableA` + the literal `DEPOT_SESSION` → it reads an environment variable.
- `GetFileVersionInfoW` / `VerQueryValueW` + the custom resource path
  `\StringFileInfo\040904b0\DepotToken` → it reads a hidden **DepotToken**.
- `VirtualLock` → it pins a secret in RAM.
- Immediately after the `DEPOT_SESSION` literal sits a **23-byte embedded blob**.

Pull the two pieces out of the memory image:

- The process environment block gives the session value:
  ```
  DEPOT_SESSION = CC7F-4E2A-91D3
  ```
- The embedded 23-byte blob (hex):
  ```
  170b7a3d795c766d0f1c5e59306c0b0344196a042b011e
  ```

The token is generated with a repeating-key XOR of the two:

```python
token[i] = blob[i] ^ session[i % len(session)]
```

```python
blob = bytes.fromhex("170b7a3d795c766d0f1c5e59306c0b0344196a042b011e")
sess = b"CC7F-4E2A-91D3"
token = bytes(blob[i] ^ sess[i % len(sess)] for i in range(len(blob)))
print(token)   # b'THM{Th3_N1ght_H@s_G0n3_'
```

The **DepotToken** is `THM{Th3_N1ght_H@s_G0n3_`. It looks like the first half of a flag — and
it is — but it is *also* the RC4 key used later. Hold onto it.

---

## 3. Find the server

Hunt the capture for the one endpoint that isn't Microsoft/Google background noise, using SNI
and the TLS certificate:

```bash
tshark -r capture.pcapng -Y 'tls.handshake.type==1' -T fields -e tls.handshake.extensions_server_name | sort -u
tshark -r capture.pcapng -Y 'ip.addr==<server-ip> && tls.handshake.type==11' -V | grep -iE 'commonName|organizationName|Public-Key|Signature'
```

- SNI: `silent-night.thm`
- Certificate subject: `O=Cypher Creek Supply Depot, CN=silent-night.thm`
- Cipher suite: `TLS_RSA_WITH_AES_128_GCM_SHA256` (**static RSA key exchange — no forward secrecy**)
- Public key: **RSA 1024-bit**

**Objective 2: `silent-night.thm`.**

---

## Dead ends worth recording

I burned real time here before finding the intended path, so:

- **Trying to lift the TLS master secret from RAM.** The session FIN's immediately after the
  server responds, so Schannel tore it down and zeroed its keys before the snapshot. I built a
  GCM known-answer oracle (validated against a PRF test vector) and brute-forced the master
  across the whole image, lsass, and every process VAD — it genuinely is not resident.
- **Looking for the provision in memory.** It is not in RAM as plaintext or as gzip/base64/XOR,
  because the server's response is RC4-sealed and only exists inside the encrypted capture.
- **Writing off "RSA-1024" as unbreakable.** That was the mistake. The challenge uses two
  **adjacent primes**, which makes the modulus trivially factorable.

The lesson: when a non-PFS RSA suite is deliberately chosen in a forensics room, suspect the
key material itself before burning hours in memory.

---

## 4. Break the TLS — Fermat factorization

Extract the certificate and read its modulus `n` and exponent `e` (65537). Because the two
primes are extremely close, **Fermat factorization** finds them in **zero iterations**:

```python
from math import isqrt
a = isqrt(n)
if a*a < n: a += 1
while True:
    b2 = a*a - n; b = isqrt(b2)
    if b*b == b2: break      # p, q = a-b, a+b
    a += 1
d = pow(e, -1, (p-1)*(q-1))  # private exponent
```

`p` and `q` come back differing only in their lowest digits — confirmation the primes were
chosen adjacent. Rebuild the PEM private key (`cryptography.RSAPrivateNumbers`). Because the
suite is static RSA, this private key is enough to decrypt the whole captured session.

---

## 5. Decrypt the session

Wireshark's RSA keys list can do this, but tshark's UAT wouldn't engage on my build, so I
decrypted in pure Python:

1. RSA-decrypt the `ClientKeyExchange` encrypted pre-master (PKCS#1 v1.5) → 48-byte pre-master
   (starts `0303`, the TLS 1.2 version — a good sanity check).
2. Derive the master secret. **This handshake negotiated `extended_master_secret`**, so the
   master is `PRF(pre_master, "extended master secret", session_hash)` where
   `session_hash = SHA256(ClientHello || ServerHello || Certificate || ServerHelloDone || ClientKeyExchange)`
   — not the usual client/server randoms. (Getting this wrong, and accidentally mixing in other
   `:443` sessions when building the transcript, was my last bug.)
3. Derive the key block and AES-128-GCM decrypt the server's application-data records.

The decrypted response:

```
GET /manifest/latest  ->  HTTP/1.1 200 OK
Content-Type: application/json

{"depot": "Cypher Creek Supply Depot", "manifest": "2.3", "cipher": "rc4",
 "key": "depot token", "encoding": "hex",
 "sealed": "dc1d91063867819b6ed4940a6eba2dede7b7a87c35058190"}
```

TLS was only the outer layer — the manifest has its own **RC4** seal, and the key is literally
labelled `"depot token"`.

---

## 6. Unseal — RC4 with the DepotToken

RC4-decrypt the `sealed` hex with the DepotToken recovered in step 2:

```python
# key = b'THM{Th3_N1ght_H@s_G0n3_'   (the DepotToken)
rc4(token, bytes.fromhex("dc1d91063867819b6ed4940a6eba2dede7b7a87c35058190"))
# -> b'S1l3nt_Th1s_TiMe_Ar0unD}'
```

The DepotToken was both the start of the flag and the RC4 key; the sealed value RC4-decrypts
to the remainder. Concatenated:

## Flag

```
THM{Th3_N1ght_H@s_G0n3_S1l3nt_Th1s_TiMe_Ar0unD}
```

The word lengths match the room's hint exactly: `Th3 · N1ght · H@s · G0n3 · S1l3nt · Th1s · TiMe · Ar0unD`.

---

## Takeaways

- **DLL sideloading**: a benign host EXE loading a malicious `version.dll` from its own folder.
- **Split secrets**: the key was spread across the binary's embedded data and the process
  environment, recombined with repeating-key XOR — and the same value doubled as the RC4 key.
- **"RSA-1024" is not safe with close primes** — Fermat factorization is instant.
- **Static-RSA (non-PFS) TLS** is decryptable with the server key alone; watch for
  `extended_master_secret`, which changes how the master secret is derived.
- **Layered crypto**: TLS on the outside, an app-layer RC4 seal on the inside — decrypting the
  transport is only half the job.
