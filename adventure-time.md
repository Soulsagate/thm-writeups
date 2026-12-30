# TryHackMe — Adventure Time

> A long puzzle chain through the Land of Ooo. A TLS certificate leaks a second vhost. A hidden web path hides Morse code and an AES-encrypted comment. A "magic word" service hands out usernames. Then the box hops user to user: local mail, a Vigenère helper binary, a Spoon-esolang note, a steghide image with a zip inside, and a half-blurred password to brute-force. Root comes from SUID Exim 4.90 (CVE-2019-10149, "The Return of the WIZard").

## Recon

Recon ran with my own tool, [soul-toolkit](https://github.com/Soulsagate/soul-toolkit) (`toolkit recon <target-ip> --room "Adventure Time"`).

| Port | Service |
|---|---|
| 21/tcp | vsftpd 3.0.3, anonymous login allowed |
| 22/tcp | OpenSSH 7.6p1 (Ubuntu) |
| 80/tcp | Apache 2.4.29, 404 on `/` |
| 443/tcp | Apache 2.4.29 (TLS), "You found Finn" |
| 31337/tcp | custom service: "Hello Princess Bubblegum. What is the magic word?" |

The searchsploit hits for vsftpd, OpenSSH and Apache were all version-range noise.

**Anonymous FTP** has six JPGs. Their EXIF XP comments are binary, which decodes to "you really like to puzzle don't ya". That's a troll, and they hold nothing else useful.

**The TLS certificate** is the real lead. Its subject is `adventure-time.com`, and the contact email is `bubblegum@land-of-ooo.com`. That gives two vhosts for `/etc/hosts`:

```
<target-ip> adventure-time.com land-of-ooo.com
```

## Foothold: the web puzzle chain

Running content discovery on `https://land-of-ooo.com/` finds a path of three pages, each one leading to the next.

**1. `/yellowdog/`:** Jake says the Banana Guards' password is hidden further down. Bruteforcing again from here finds the next directory.

**2. `/yellowdog/bananastock/`:** An HTML comment holds Morse code, and the page image `bg-1.png` holds the same Morse:

```
THE BANANAS ARE THE BEST!!!
```

This is the Banana Guards' password, but there's no username to go with it yet.

**3. `/yellowdog/bananastock/princess/`:** Another HTML comment holds an AES-CBC challenge: a hex ciphertext, the key `my cool password`, and an IV of `abcdefghijklmanopqrstuvwxyz`. The IV and key are both the wrong length for AES-128. Truncating the IV to its first 16 bytes and zero-padding the key to 16 bytes makes it decrypt:

```
the magic safe is accessibel at port 31337. the magic word is: ricardio
```

**Port 31337:**

```bash
echo ricardio | nc <target-ip> 31337
# The new username is: apple-guards
```

Logging in over SSH as `apple-guards` with the Morse password works, and `flag1` is in the home folder.

## apple-guards → marceline: the mail and the helper

`~/mbox` holds a mail from Marceline. Princess B revoked the guards' access, and she "hid a file" to help them. Searching for everything she owns finds it:

```bash
find / -user marceline -type f 2>/dev/null
# /etc/fonts/helper
```

`helper` is a small quiz binary:

```
The key to solve this puzzle is gone
And you need the key to get this readable: Gpnhkse
```

The key is literally the word `gone`. Decoding `Gpnhkse` with Vigenère and that key gives **`Abadeer`**, which is Marceline's surname. Answer `yes`, then `Abadeer`, and it prints:

```
My password is 'My friend Finn'
```

`su marceline` → `flag2`.

## marceline → peppermint-butler: Spoon

`~/I-got-a-secret.txt` is a note to Finn with a long string of 1s and 0s. That's **Spoon**, an esoteric language that is Brainfuck with each instruction replaced by a binary code (`1` = `+`, `000` = `-`, `010` = `>`, `011` = `<`, `00100` = `[`, `0011` = `]`, `001010` = `.`). A short interpreter, or dCode's Spoon decoder, runs it:

```
The magic word you are looking for is ApplePie
```

Port 31337 takes the new magic word:

```bash
echo ApplePie | nc <target-ip> 31337
# The password of peppermint-butler is: That Black Magic
```

`su peppermint-butler` → `flag3`.

## peppermint-butler → gunter: steghide + zip

The home folder holds `butler-1.jpg`, which only peppermint-butler can read. The same owner search finds two passphrase notes:

```bash
find / -user peppermint-butler -type f 2>/dev/null
# /usr/share/xml/steg.txt  -> 'ToKeepASecretSafe'
# /etc/php/zip.txt         -> 'ThisIsReallySave'
```

There's no steghide on the box, and peppermint-butler can't log in over SSH, so `scp` as that user fails. The workaround is to copy the image to `/tmp` with world-readable permissions as peppermint-butler, then pull it out as `apple-guards`:

```bash
# on the target, as peppermint-butler
cp ~/butler-1.jpg /tmp/b.jpg && chmod 644 /tmp/b.jpg
# on the attack box
scp apple-guards@<target-ip>:/tmp/b.jpg .
```

steghide wasn't in my pacman repos, so I used **stegseek** with a one-line wordlist holding the known passphrase:

```bash
echo 'ToKeepASecretSafe' > pw.txt
stegseek b.jpg pw.txt out.bin        # original filename: secrets.zip
unzip -P 'ThisIsReallySave' out.bin
cat secrets.txt
```

Peppermint Butler saw Gunter hacking the secret laptop and caught part of his password:

```
It was unclear, but it was something like 'The Ice King s????'.
The last 4 letters where a blur.
```

That leaves a small keyspace. You can brute-force it with every 5-letter rockyou word starting with `s`, prefixed with `The Ice King `, through hydra or a `su` loop, but the obvious guess comes first: **`The Ice King sucks`**. `su gunter` → `flag4`.

## Privesc: Exim 4.90 (CVE-2019-10149)

The privesc module (`toolkit privesc --ssh apple-guards@<target-ip>`) had flagged two unusual SUID binaries, `/usr/sbin/exim4` and `/usr/bin/arping`, along with PwnKit and Baron Samedit. Those two CVEs matched on version only and would have skipped the user chain, so I left them. As gunter, things fit together:

```
uid=1007(gunter) ... groups=1007(gunter),1012(gcc)
-rwsr-xr-x 1 root 1011 ... /usr/sbin/exim4
Exim version 4.90_1
LISTEN 127.0.0.1:60000
```

- **Exim 4.90_1** is inside the vulnerable range (4.87–4.91) for **CVE-2019-10149**. Exim mishandles recipient addresses in `deliver_message()`, so a crafted local recipient gets executed as root during delivery.
- Exim listens only on **localhost:60000**, not 25.
- Gunter is in the **`gcc` group**, which points at the PoC's setuid method, since that method compiles a helper.

I used the public raptor PoC (`searchsploit -m 46996`). The only change was the hardcoded port:

```bash
sed -i 's#/dev/tcp/localhost/25#/dev/tcp/localhost/60000#' 46996.sh
```

I pushed it to the target with `scp` as apple-guards. A python HTTP server didn't work here, because `$SSH_CLIENT` showed a NAT address the box couldn't reach back to. Running it with `-m setuid` gave a root shell. The `-m netcat` mode would have bound port 31337, which the magic-word service already uses.

As root, `find /home/bubblegum -type f` turns up `Secrets/bmo.txt` with BMO's reset code. Afterwards I deleted the SUID helper and the other files I'd left in `/tmp`.

## Answers

| Question | Answer |
|---|---|
| flag1 | `tryhackme{Th1s1sJustTh3St4rt}` |
| flag2 | `tryhackme{N1c30n3Sp0rt}` |
| flag3 | `tryhackme{N0Bl4ckM4g1cH3r3}` |
| flag4 | `tryhackme{P1ngu1nsRul3!}` |
| BMO's reset code | `tryhackme{Th1s1s4c0d3F0rBM0}` |

## Takeaways

1. **Read the certificate.** The TLS cert's email address gave away the vhost that every web clue lives on.
2. **`find / -user <name>` is the move on a puzzle box.** Marceline's helper and Peppermint Butler's passphrase notes were both hidden in odd system folders, and both turned up with a single owner search.
3. **Know your esoteric encodings.** Morse, Vigenère, AES with deliberately bad key/IV lengths, and Spoon all showed up. Each looks like noise until you recognise it.
4. **Work around tooling and access gaps.** No steghide on the target, no SSH for the user who owns the file, an unreachable HTTP callback. Staging files in `/tmp` and using `scp` as a user who *can* log in solved all three, and stegseek can stand in for steghide when you already know the passphrase.
5. **Pick the intended privesc, then confirm it.** PwnKit and Baron Samedit were version guesses that skipped four flags. Exim was confirmed by version, a SUID bit, a local-only port, and a group hint (`gcc`) that matched the PoC's compile step.

---

**Platform:** TryHackMe — [S0uls](https://tryhackme.com/p/S0uls)
**Lab:** Authorized training environment only.
