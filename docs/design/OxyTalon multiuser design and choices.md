# OxyTalon multiuser: design and choices

Dec 28, 2026 · @Jurgen Kobierczynski

## Five choices before any code

Multiuser can be added now, because the entrances built for AI agents already let the daemon know which account is calling. This design reads multiuser as **a small team sharing one OxyTalon server**: one daemon, one engagement, several people connected at once. Keeping copies of a project in step between several servers is a different feature and is not covered.

|  | Choice | Recommended | Alternative |
| --- | --- | --- | --- |
| 1 | How people sign in | Their own account on the server, over SSH | OxyTalon’s own tokens over a TLS port |
| 2 | Roles | Viewer, tester and lead | One role for everybody |
| 3 | What the team sees | Everything in the project is shared | Private Replay sessions and traffic per person |
| 4 | Browser traffic | Each person has their own proxy listener and Intercept queue | One shared listener and queue |
| 5 | Where the server runs first | Linux, with clients on any system | Linux, macOS and Windows servers at once |

Choice 1 is the hardest to change later. The recommendation departs from `docs/design.md`, which says remote access needs a token over TLS. SSH is suggested instead because it adds no network port, no password store and no certificates to look after, and removing a person’s account also removes their access. The price is that everybody needs an account on the server.

## What the code has and what is missing

OxyTalon records who did something, but it cannot yet tell one person from another. I checked this in the code on main (28 December 2026).

| Part | Today | Missing |
| --- | --- | --- |
| Sign-in | An entrance per listed account, checked by the operating system. Agents only | Entrances for people |
| Names | Every person is recorded under the name of the account that runs the daemon, also over SSH | The name of the person who connected |
| Rights | Two kinds of caller: a person, who may do everything, and an agent | Roles between people |
| Read access | About 170 of the 362 API calls never look at who is calling | One check that covers every call |
| Browser traffic | Recorded as “proxy”, without a person | The person it belongs to |
| Intercept | One switch and one queue for the project | A queue per person, or one tester holds up everybody |
| Editing together | Notes refuse to overwrite a newer version | The same for Replay sessions, rules and other lists, where the last save wins today |
| Stored secrets | Each secret already has an owner field, so nothing needs encrypting again | Nothing for the first version |

## How it would work

### Sign-in

The lead adds an account with a name and a role. The person then opens the project from their own computer over SSH, signed in as themselves. The daemon asks the operating system which account connected and takes the name and role from the lead’s list. Nothing the client says about itself counts.

Removing somebody ends their connections at once.

### Roles

|  | Viewer | Tester | Lead |
| --- | --- | --- | --- |
| Read traffic, findings, notes and reports | Yes | Yes | Yes |
| Send requests, run scans, edit findings and notes | No | Yes | Yes |
| Use a stored login in a scan or Replay | No | Yes | Yes |
| Approve an agent’s action | No | Their own agents | All agents |
| Change scope, people, network settings, the CA or stored secrets | No | No | Yes |
| Run commands on the server, or install extensions | No | No | Yes |

Commands belong to the lead because they run with the daemon’s own rights. A tester who could run one would effectively be the owner.

One table gives the lowest role for each API call, and the check happens before the call runs. A call that is not in the table is refused, and a test fails until somebody adds it.

### Who did what

The audit log, jobs, findings, notes and Replay sessions carry the person’s name. Browser traffic gets the name of the person whose listener it came through. History and the Dashboard can filter on a person.

An AI agent belongs to the person who started it and is recorded as such, for example “agent claude of Anna”. It never gets more rights than that person.

### Working at the same time

- Each person has their own Intercept switch and queue, so holding a request stops nobody else.
- Saving over a newer version is refused. The app shows what changed and who changed it.
- Changes by others appear live, and an open item shows who else has it open.
- A resource pool already limits several jobs together. The lead can make one the default for the team, so three testers do not send three times the agreed rate. Browser and Replay requests stay outside that limit.

## What it does not protect against

- **Whoever controls the daemon’s account or is administrator of the server** can read and change everything, the audit log included. On a shared server the daemon should run under an account that nobody uses for daily work.
- **A viewer sees credentials in recorded traffic.** Stored secrets stay hidden, but a captured request still contains its cookie or token.
- **Names on browser traffic are weaker than names on actions.** Every account on the server can reach a local proxy port, so somebody could send traffic through a colleague’s listener.
- **It separates people within one project.** Two clients’ work belongs in two projects.

## Seven pull requests

A project without added people keeps working exactly as it does now.

1. People and roles: the list, the check on every API call, and names in the audit log. Tested with real second accounts, as the agent entrances are.
2. Opening a team project over SSH from the command line and the desktop app.
3. A proxy listener per person, and the person’s name on browser traffic.
4. An Intercept switch and queue per person.
5. Refusing to overwrite newer versions, live changes, and who has what open.
6. Agents that belong to a person, with approvals by that person or the lead.
7. A Team section in the desktop app, and the documentation.

The first two already give a usable team server, with one shared Intercept queue. No new libraries are expected. Private logins per person and servers on macOS and Windows can follow later.
