# TryHackMe — Dig Dug

> The target is also a DNS server, but it only answers queries for one specific domain. Ask for that name and the server hands the flag back in a `TXT` record.

## Overview

The room says the machine runs a DNS server that "only responds to a special type of request" for the domain `givemetheflag.com`. No web app, no login, just DNS enumeration.

## Querying the server

Point `dig` straight at the target (`@<target-ip>`) instead of your normal resolver and ask about the domain:

```bash
dig @<target-ip> givemetheflag.com
```

```
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 43330
;; flags: qr aa; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 0

;; QUESTION SECTION:
;givemetheflag.com.             IN      A

;; ANSWER SECTION:
givemetheflag.com.      0       IN      TXT     "flag{0767ccd06e79853318f25aeb08ff83e2}"
```

Some details worth noticing:

- **`aa` (authoritative answer):** the target isn't forwarding the query anywhere. It's the authoritative server for this name.
- **Wrong record type, answered anyway:** `dig` asked for an `A` record (the default), but the answer came back as a `TXT` record. Normal DNS wouldn't do that. This server was built to answer that one question no matter what type you ask for.
- **TTL of 0:** nothing gets cached, so every query goes back to the box.

## Gotcha: "connection refused"

My first query came back with:

```
;; communications error to <target-ip>#53: connection refused
```

That means nothing was listening on UDP 53 yet. The machine showed as "On" before its DNS service had started. A minute later the same query worked. If it doesn't come back, check the port with `nmap -sU -sT -p53 <target-ip>` and try `dig ... +tcp`, in case the server only listens over TCP.

## Answer

| Question | Answer |
|---|---|
| Flag | `flag{0767ccd06e79853318f25aeb08ff83e2}` |

## Takeaways

1. **Query the server directly.** `dig @server name` asks that server, not whatever your system resolver forwards to. That's how you find records that only exist on internal or misconfigured nameservers.
2. **TXT records hold arbitrary data.** They're used for SPF, DKIM and domain verification, and also for leaking secrets or carrying C2 traffic. Check them during DNS recon.
3. **Look at the flags and record type in the answer, not just its content.** `aa` and a type mismatch both tell you something about the server.
4. **"Connection refused" doesn't always mean "closed forever".** Lab services can start after the machine shows as up.

---

**Platform:** TryHackMe — [S0uls](https://tryhackme.com/p/S0uls)
**Lab:** Authorized training environment only.
