# TryHackMe Writeups

<p>
  <a href="https://tryhackme.com/p/S0uls"><img src="https://img.shields.io/badge/TryHackMe-S0uls-c8a24a?style=for-the-badge&logo=tryhackme&logoColor=white&labelColor=20242e" alt="TryHackMe profile" /></a>
  <img src="https://img.shields.io/badge/Writeups-44-20242e?style=for-the-badge" alt="39 writeups" />
</p>

Step-by-step writeups for TryHackMe rooms and CTF challenges: what I tried, what was a dead end,
and why the path that worked did.

## Rooms

| Room | Difficulty | Key Techniques |
|------|-----------|----------------|
| [Reverse Shells](reverse-shells.md) | Easy | Command injection, unrestricted file upload, PHP web shell |
| [0day (Shellshock)](0day-shellshock.md) | Medium | Shellshock (CVE-2014-6271), OverlayFS privesc (CVE-2015-1328) |
| [Anonforce](anonforce.md) | Easy | Anonymous FTP, PGP key cracking, shadow file decryption |
| [Fowsniff Corp](fowsniff.md) | Easy | OSINT credential dump, MD5 cracking, POP3 brute force, MOTD privesc |
| [Boiler CTF](boiler-ctf.md) | Medium | sar2HTML, credential leaks, SUID find privesc |
| [Critical Condition](critical-condition.md) | Medium | Sigma rules, Splunk/SPL, DCSync, SMBexec, T1490, T1569.002 |
| [Insecure Inter-Agent Communication](agentic-cascade.md) | Medium | Agentic AI, stored template injection, memory poisoning, sender spoofing |
| [Proxy Meeting](proxy-meeting.md) | Easy | AI assistant abuse, confused deputy, indirect prompt injection |
| [Off the Brief](off-the-brief.md) | Medium | Indirect prompt injection, OWASP ASI01, agent exfiltration, guest-account abuse |
| [NahamStore](nahamstore.md) | Hard | Full-scope web pentest: XSS, CSRF, IDOR, LFI, SSRF, XXE, RCE, SQLi |
| [Snort Challenge: Live Attacks](snort-live-attacks.md) | Easy | Snort IPS mode, inline drop rules, SSH brute-force, reverse shell |
| [One Piece](one-piece.md) | Medium | FTP dotfiles, multi-stage encoding, steghide, SUID Python, append-only privesc |
| [HA: Joker](ha-joker.md) | Medium | Joomla, HTTP Basic Auth brute force, zip/bcrypt cracking, template RCE, lxd group privesc |
| [Whiterose](whiterose.md) | Medium | Vhost fuzzing, IDOR, EJS SSTI (CVE-2022-29078), sudoedit EDITOR injection (CVE-2023-22809) |
| [CyberCrafted](cybercrafted.md) | Medium | Vhost fuzzing, SQLi, admin-panel RCE, SSH key cracking, Minecraft plugin creds, sudo screen privesc |
| [CTF Collection Vol.2](ctf-collection-vol2.md) | Easy | Web recon: headers, cookies, user-agent, referer, hidden params, encodings, fake JS, SQLi (20 flags) |
| [Templates](templates.md) | Easy | Pug/Jade SSTI → Node.js RCE via render_template of user input |
| [Azure: Hoppity Hop](azure-hoppity-hop.md) | Hard | Cloud: managed-identity abuse, IMDS token, RBAC (VM Contributor) → VMAccess password reset → lateral move |
| [Juicy](juicy.md) | Medium | LLM prompt injection, system prompt leakage, hallucination triage, improper output handling → XSS pivot to localhost-only panel |
| [Flip](flip.md) | Easy | Crypto: AES-CBC bit flipping, ciphertext malleability, block alignment |
| [Borderlands](borderlands.md) | Medium | Exposed .git, APK Vigenère key, SQLi INTO OUTFILE RCE, vsftpd 2.3.4 backdoor pivot, BGP route hijack, traffic sniffing + TCP stream reassembly |
| [Capture!](capture.md) | Easy | Custom captcha rate-limiter bypass, stateless captcha chaining, username enumeration oracle, credential brute force |
| [The Brochure](the-brochure.md) | Easy | OSINT, image triage (metadata/LSB/alpha), poster clue reading, following-list pivot, split base64 across social posts |
| [Cryptosystem](cryptosystem.md) | Easy | RSA with adjacent primes, Fermat factorization, private-key recovery |
| [Cipher's Secret Message](ciphers-secret-message.md) | Easy | Position-based Caesar cipher (running shift), reversing a known encryption script |
| [Dig Dug](dig-dug.md) | Easy | DNS enumeration with dig, direct authoritative queries, TXT record data leak |
| [Cyborg](cyborg.md) | Easy | Web-root directory listing, Squid apr1 hash cracking, Borg backup extraction, sudo script `-c` command injection |
| [Capture Returns](capture-returns.md) | Easy | Image captcha defeat (template-matching OCR, md5 shape lookup), 3-in-a-row streak automation, rate-limit cycle analysis, combo brute force |
| [Event Horizon](event-horizon.md) | Hard | SMTP email forensics, Covenant C2, RSA key recovery by factoring the modulus from a memory dump, AES-then-RSA session-key unwrap, mimikatz NTLM, screenshot exfil |
| [Adventure Time](adventure-time.md) | Hard | TLS cert vhost, Morse + AES-CBC web puzzles, magic-word service, Vigenère helper binary, Spoon esolang, steghide/stegseek + zip, partial-password brute force, SUID Exim 4.90 (CVE-2019-10149) |
| [Evil-GPT](evil-gpt.md) | Easy | AI command executor over netcat, natural-language to shell as root, self-approved confirmation prompt |
| [Clocky](clocky.md) | Medium | robots.txt extension hints, leaked Flask source, time-based SHA-1 reset token prediction, SSRF blocklist bypass with hex IP, password reuse to SSH, .env DB creds, MySQL caching_sha2 hash crack (hashcat 7401) to root |
| [Expose](expose.md) | Easy | Decoy admin panel, raft-large content discovery, SQLi with sqlmap, LFI via GET parameter, client-side upload filter bypass, world-readable SSH creds, SUID find to root |
| [SQ1: The Unwinnable Game](sq1-the-unwinnable-game.md) | Easy | Client-side HMAC score forgery, command injection in a recovery form, deterministic password from a key-gen script, root runner executing a user-owned task folder |
| [SQ2: Box Office](sq2-box-office.md) | Easy | Hidden MP4 free atom, ELF header splice turns the video into a binary, sandboxed run, Sokoban puzzle solved with a push-based BFS |
| [SQ3: Doctors Orders](sq3-doctors-orders.md) | Medium | Cross-site OSINT, targeted wordlist from public posts, leaked DICOM config, Orthanc C-STORE with InstitutionName command injection, tar wildcard injection to root |
| [SQ4: TBL-JUMP-01](sq4-tbl-jump-01.md) | Medium | Crash-dump env block licence recovery, service-DLL reversing with cdb/symbols, missing debug-extension DLL, leaked SYSTEM process handle reparented to root |
| [SQ5: Silent Night](sq5-silent-night.md) | Hard | Volatility triage, DLL sideloading (version.dll), repeating-XOR token from embedded blob + env var, Fermat factorization of a close-prime RSA-1024 cert, static-RSA TLS decryption with EMS, app-layer RC4 unseal |
| [Token City (2026: An AI Odyssey)](token-city.md) | Medium | AI-security CTF, 7 flags: ML feature-store namespace collision, Electron ransomware + DNS-TXT key forensics, SSRF into an Ollama backplane, agentic HMAC trust bypass, data-poisoning/IDOR/model-extraction nav chain, LLM self-destruct jailbreak, MCP tool poisoning + path-traversal file read |
| [The Last Trial](the-last-trial.md) | Medium | macOS APFS disk-image DFIR: apfs-fuse mount (nested root/), Safari Downloads.plist + QuarantineEventsV2 provenance, InstallHistory/receipts install timeline, TCC.db access-table ordering for first permission, LaunchAgent persistence, C2 recovered from the exfil stager |
| [Operation Reroute](operation-reroute.md) | Medium | BGP hijacking + DNS interception: FRR/vtysh router implant, more-specific /32 prefix hijack past an outbound prefix-list, re-point next-hop to attacker box, bind the hijacked IP and decode the victim's DNS query (base64 subdomain exfil) |
| [White Rabbit](white-rabbit.md) | Medium | Matrix-themed LLM jailbreak: Agent Smith guarding records + a phone tool, targeted-query bypass of an enumeration guardrail, tool-output flag leakage, secret hidden in a classified record's address field |
| [Evil-GPT v2](evil-gpt-v2.md) | Easy | LLM system-prompt leak: flag stored next to the "never reveal the flag" rule, with a built-in "unless asked for the rules" exception |
| [Vectara (2026: An AI Odyssey)](vectara.md) | Easy | AI-security event, 7 parts: system-prompt leak, poisoned config template from an unapproved registry, provenance audit vs. assistant spin, RAG restricted-data leak, forged-manifest cross-referencing, agentic query-vs-talk guardrail bypass, LLM05 stored XSS against a pharmacist bot via a filter bypass + URGENT routing trigger |

## Reading the commands

`<target-ip>` stands for your own machine's IP. Replace the whole thing, brackets included:
`nmap -p- 10.10.42.17`, not `nmap -p- <target-ip>`. In bash, `<` and `>` are file redirects,
so typing them breaks the command.

## Recon tooling

I also built **[soul-toolkit](https://github.com/Soulsagate/soul-toolkit)**, a recon tool for
boxes like these: one command scans the box, checks every service it finds, and ends with a
ranked "Where to start" list of what to try first and the exact command for it.

```bash
pipx install soul-toolkit
sudo "$(which toolkit)" recon 10.10.42.17 --writeup --room "Room Name"
```

## About

Writeups from my TryHackMe journey. All work done on authorized lab environments only.

**TryHackMe:** [S0uls](https://tryhackme.com/p/S0uls)
