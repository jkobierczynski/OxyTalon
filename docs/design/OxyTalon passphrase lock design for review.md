# OxyTalon passphrase lock: design for review

Dec 26, 2026 · @Jurgen Kobierczynski

A passphrase only you know would stop an AI with its own shell from approving its own actions or acting as you through OxyTalon. It is a strong lock on the front door, not a wall: a shell on your account can still change OxyTalon’s files. For a wall, the AI needs its own account.

## What it stops

Today OxyTalon trusts any program on your account that does not call itself an agent. An AI that can run commands can therefore type `oxytalon approvals approve 7`, or skip approvals altogether with `oxytalon replay send`.

| An AI with a shell tries to | Today | With the lock | With its own account |
| --- | --- | --- | --- |
| Approve its own action | Works | Refused | Refused |
| Send as you with the CLI | Works | Waits for approval | Refused |
| Change scope or the agent policy | Works | Refused | Refused |
| Edit the project’s files or remove the lock | Works | Works | Refused |
| Replace the `oxytalon` program to catch your passphrase | Works | Works | Refused |
| Attack a host with `curl`, outside OxyTalon | Works | Works | Works |

The last row matters: OxyTalon’s scope covers what goes through OxyTalon. Only a firewall on the AI’s side limits its other programs.

## How the lock works

**Every call without your passphrase counts as an agent.** Locking only approvals would not help, because the CLI can send without asking for one. So with the lock on, an unproven call can read, its sends and changes follow the agent policy, and everything only a person may do is refused.

- **Setting it:** `oxytalon lock set`, or a button in the desktop app. The passphrase has at least 12 characters. It covers all your projects on that computer. Without it nothing changes from today.
- **Desktop app:** asks once when it connects, and again after a time without use. The unlock lives in the app’s memory, never in a file.
- **CLI:** asks at the terminal, for each command that needs it. Reading commands never ask. Scripts can pass it on standard input; an environment variable is not offered, because other programs can read it.
- **Always free:** stopping all agents and rejecting an approval. Stopping must never wait for a passphrase.
- **Wrong passphrase:** each failure makes the next try slower, and is written to the audit log.
- **Forgotten passphrase:** delete the lock file by hand. The next start says clearly that the lock is gone. An AI with a shell can do this too, which is the limit named above.
- **What is stored:** a slow hash (PBKDF2, 600,000 rounds), never the passphrase.

## The stronger option: the AI’s own account

Run the AI under a second user account, or in a container, and let it reach OxyTalon in one way only: an SSH key on your account that can start `oxytalon mcp` and nothing else. SSH has this built in (a forced command in `authorized_keys`).

The AI then has the MCP tools, and no access to your files, your CLI or your desktop app. OxyTalon probably needs no new code for this. That is not tested yet, and Windows needs its own check, because SSH and file rights work differently there.

## Decisions

| Question | Recommendation | Why |
| --- | --- | --- |
| Build the lock, the separate account guide, or both? | Both | The lock is one minute of work for you; the account is the real boundary |
| What does the lock cover? | Every unproven call | Covering only approvals, policy and scope leaves sending as you open |
| On by default? | No | It asks for your passphrase at the CLI, which only pays off when an AI has a shell |
| When does the desktop app ask again? | After 60 minutes without use | Short enough for a lunch break, and long enough for a working day |
| May the core use `ring` directly for the hash? | Yes | It is already part of OxyTalon through its TLS library, so nothing new is downloaded |

## Pull requests

1. **Separate account guide:** the steps for Linux, macOS and Windows, with a test that a key limited to MCP cannot run anything else.
2. **The lock:** in the core, API and CLI, with tests that try to approve, send and change scope without the passphrase.
3. **Desktop app:** set, unlock, lock now, and a notice when the lock is gone.
