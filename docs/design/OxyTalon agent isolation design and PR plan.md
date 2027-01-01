# OxyTalon agent isolation: design and PR plan

Dec 28, 2026 · @Jurgen Kobierczynski

## The agent gets its own account and one door

An AI agent with a shell can do whatever its operating system account can do, so the account is the boundary. Approvals, budgets and the kill switch stay, but nothing here relies on them to hold back a shell.

The agent runs as an account of its own. OxyTalon gives that account one way in, the **agent door**: a second local endpoint of the daemon that speaks only MCP. The operating system tells the daemon which account is calling, so there is no key or password to steal.

- The owner’s control channel stays as it is: only the owner’s account can open it.
- The name in the audit log comes from the owner’s grant. The agent cannot choose it.
- No SSH server is needed on the machine. The SSH guide stays for containers and other machines.
- Tools on the door open no files, because the daemon would read them with the owner’s rights.

## What each of your points becomes

| Your point | What OxyTalon does | Checked by |
| --- | --- | --- |
| Dedicated OS identity | `oxytalon accounts setup` shows its plan, then creates a standard account with administrator rights you give once | The account is in no administrator group and cannot use sudo |
| Restricted files | The owner’s home, projects and OxyTalon configuration are closed to the account, and so is the `oxytalon` program itself | A probe run as the agent tries to read and replace them |
| Restricted network | A firewall rule per account blocks everything except a small gate that lets only listed hosts through, such as the model’s API | A probe run as the agent tries direct connections and hosts not on the list |
| Separate project credentials | Each project has its own grant for the account. It is not a secret, opens only that project, and ends its connections when you remove it | A grant for one project opens no other |
| No administration rights | The door has no administration calls. Policy, approvals, scope, grants and stopping the daemon need the owner’s channel | A test tries each as the agent |

The commands you use are `oxytalon accounts allow`, `list`, `rm`, `setup` and `check`. The agent’s own configuration has one: `oxytalon agent-connect ADDRESS`.

## Room for several people later

The project’s list names operating system accounts, and each row has a role. `agent` is the only role now. Several people working on one project would get roles of their own, each with its own kind of door and rights, on the same list. A version that meets a role it does not know lets nobody in.

## Tests with a real second account

The GitHub checks create a second account on Linux, macOS and Windows and run an attacker as it. The tests fail when that account is missing, so they cannot be skipped unnoticed.

| System | How the door knows the caller | How the network is closed |
| --- | --- | --- |
| Linux | User id of the socket’s peer | nftables, by user |
| macOS | User id of the socket’s peer | pf, by user |
| Windows | The named pipe’s access list, by account | Windows Firewall, and filters of the Windows Filtering Platform, by account |

## What it does not stop

- The agent can put what it learns through MCP into requests to an allowed host, the model’s API included. Since 2027-01-01 the daemon ends TLS that asks for another name than the listed host, counts what is sent and can limit it per host and day.
- DNS lookups can leave through the system’s own resolver, which runs as another account.
- Services of the operating system that act for a program, such as Windows file shares.
- A flaw in the operating system’s account separation. Use a virtual machine when that matters.

## Four pull requests

1. The door and the grants, with the attacker tests on all three systems.
2. `setup`, `check` and removal of the account.
3. The network gate and the firewall rules.
4. The desktop app and the full documentation.

## After version 1.1

The rules now come back after a restart on Linux systems without systemd too, and after another program removed them; what cannot be closed is ended. Windows closes connections inside the machine as well. The way out of `agent-run` takes only the programs of that run, and an account that can become administrator is no agent’s account.

## Choices made here that you can change

- **Door instead of SSH.** It needs no server, and on Windows the project no longer stops when the connection ends.
- **Setup asks before it changes the machine.** It prints every command first, and `--print` only prints them.
- **The network list starts empty.** You name the model’s host yourself, since OxyTalon should not assume a provider.
- **No new libraries.** Everything uses crates already in the workspace.
