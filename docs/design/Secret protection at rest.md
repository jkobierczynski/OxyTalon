# Secret protection at rest

Dec 28, 2026 · @Jurgen Kobierczynski

OxyTalon will encrypt every secret it stores in a project with a key that is not in the project. The key is kept in the operating system’s keychain of the account the daemon runs as. A copied, backed-up or shared project then holds only ciphertext.

## Decisions

Decided on 28 December 2026: all four as recommended.

1. **Dependencies**: use `ring` for encryption, `security-framework` on macOS and `zbus` in the Linux daemon. *Recommended: yes.*
2. **No keychain**: use an owner-only key file by itself, or refuse to store secrets until a passphrase is set. *Recommended: the key file, and say so in the status.*
3. **How much is encrypted**: also the CA key, cookies, variables and macros, or only what a person typed. *Recommended: all of it.*
4. **Existing projects**: moved when first opened, or on request. *Recommended: when first opened. An older OxyTalon can’t open the project afterwards, as with every database change.*

## What is stored today

All of these are readable by whoever can read the project directory, which is limited to its owner by file permissions.

| Secret | Where | Written by |
| --- | --- | --- |
| Upstream proxy passwords | `settings` table | A person |
| Client TLS private keys | `settings` table | A person |
| Session profile secrets (API keys, passwords, signing keys) | `profile_secrets` table | A person |
| Access and refresh tokens | `profile_secrets` table | Traffic |
| Cookie jar and variables of a session profile | `session_profiles` table | Traffic |
| Login requests in session macros | `session_profiles` table | A person |
| OAST server token | `oast_config` table | A person |
| Secret extension settings | `extension_settings` table | A person |
| CA private key and leaf key | `ca/` files | OxyTalon |

Three more facts matter. SQLite does not overwrite deleted rows by default, so a replaced password stays in the file. No client can list which secrets a project holds, or how old they are. `docs/design.md` already promises the keychain, and the code does not do it yet.

## What this protects against, and what it does not

| Situation | After this work |
| --- | --- |
| The project is copied, backed up, synced or sent to a colleague | Stored secrets are protected: the key stays behind. Captured traffic is not (below) |
| Another account on the computer reads the files | Protected, as today by file permissions, and now also by encryption |
| A disk or backup is stolen | Protected when the key is in a keychain (as strong as the login password) or held by a passphrase. Not when a key file was in the same backup |
| A report, export or log is shared | Credentials are hidden unless you choose to include them |
| An AI agent asks over MCP | It never gets a stored password, key or token, as today. Cookies and variables of a session profile are still shown (see Agents) |
| An AI agent has a shell on **your own** account | **Not protected.** It can ask the keychain too, or read the daemon’s memory |
| Root or an administrator | Not protected |

The agent with a shell needs an account of its own, which is the agent isolation work. On Linux, any program that reaches the session bus can read an unlocked keyring; [the keyring’s makers call that by design](https://ubuntu.com/security/CVE-2018-19358). A key held by a passphrase is stronger, because nothing on disk opens it, but a program that can read the daemon’s memory still gets through.

**Credentials inside captured traffic are not encrypted.** A token or password that OxyTalon sent to a target is also in the recorded request, unless that request was masked. Proxy passwords, client keys, signing keys and the CA key are never in the history. History has to stay searchable, and the filters and the full-text index work on the text. Disk encryption is the answer there, and exports get redaction (below).

## Keys

1. **User key**: 32 random bytes, one per account, on the computer where the daemon runs. It is kept in a key holder (next section) and never in a project.
2. **Project key**: 32 random bytes, one per project, stored in the project encrypted with the user key.
3. **Secrets**: each encrypted with the project key, AES-256-GCM, a fresh random nonce each time. The kind, owner and name are authenticated with it, so one stored secret cannot be swapped for another.

One user key means one keychain entry and at most one question from the system. Changing the key holder encrypts the project keys again, not every secret.

## Key holders

| Holder | When | Notes |
| --- | --- | --- |
| OS keychain | Default when it answers | macOS Keychain, Windows Credential Manager, Secret Service on Linux (GNOME Keyring, KWallet) |
| Key file | When there is no keychain | Owner-only from the moment it is made, in the user’s OxyTalon configuration directory, outside every project |
| Passphrase | By choice | The daemon starts locked. Requests that need a secret fail with a clear message until a person unlocks it |

OxyTalon never falls back to unencrypted storage, and never switches holder silently: `status`, the desktop and the MCP `status` tool name the one in use. If a keychain that was in use does not answer, the store is **locked**. It does not make a new key, because that would lose the secrets.

**Windows.** Credential Manager is limited to [2,560 bytes per entry](https://learn.microsoft.com/en-us/windows/win32/api/wincred/ns-wincred-credentialw), which is why it holds a key and not the secrets. [Network logons have no credentials at all](https://learn.microsoft.com/en-us/windows/win32/api/wincred/nf-wincred-credreadw). I expect an ssh login with a key to count as one, so a daemon started that way would find its store locked; that is to be tried. The entry is saved for this computer only, so it does not roam.

**macOS.** The keychain decides [by the program’s signature](https://developer.apple.com/forums/thread/732869). OxyTalon’s builds have no Apple developer signature, so I expect macOS to ask again after each update. This is to be tried on a real Mac.

**Linux.** Servers and containers usually have no Secret Service, so they get the key file.

## Remote daemons

The keychain is the one of the remote host, never yours: your computer sends no key over ssh. Most remote hosts are headless, or reached by a login that cannot open the keychain, and use the key file or a passphrase. The passphrase is typed on your side and goes through the ssh connection.

## Agents

- No call returns a stored password, key or token, to people either. The one exception is exporting the CA with its key, which is for people only. Setting, forgetting and unlocking are for people only.
- Cookies and variables of a session profile stay visible, to agents too, as they are today. An agent that reads the captured traffic sees the same values there, so hiding them in one place would protect nothing.
- The agent isolation work gives an agent’s account no secret at all: the operating system says which account calls. Nothing has to be stored for it here.
- Agents can see which secrets exist, by kind and name.
- The engine can say whether a text is a stored secret, without showing it. The check on what agents send uses that, and refuses while the store is locked.

## Lifecycle

| Step | What happens |
| --- | --- |
| Set | Audited by name. The old value is overwritten in the database file |
| Use | The time of last use is kept |
| Age | The list shows when each was set and last used. Tokens show their expiry |
| Rotate | A new value replaces the old one; `rotate-key` makes new keys and encrypts everything again |
| Forget | One secret, one kind, or all of a project’s, for the end of an engagement |

## Deletion and backups

- SQLite’s `secure_delete` is switched on, so deleted values are overwritten with zeros. In the write-ahead log mode OxyTalon uses, [the old text can stay in the log file](https://antonz.org/sqlite-secure-delete/) until it is cut, so OxyTalon cuts it after each change of a secret.
- When a project is moved to encrypted storage, the file is rebuilt once so that no old text is left in it.
- On an SSD, and in backups and snapshots made earlier, old copies can survive. OxyTalon can’t reach those. The advice after the move is to change passwords that were in a backup.
- A backup restored on the same account works. To take the secrets to another computer, put the project under a passphrase first (`secrets key passphrase`), copy it, and unlock it there. Without that they have to be typed again.

## Accidental exports

- Reports already hide credentials. Project search, notes export, `flows` output, copied curl commands and finding attachments get the same choice: credentials hidden, with one switch to include them.
- CA export with the key stays person-only, and asks for a second confirmation in every client.
- A test plants a known value in every kind of secret and then looks for it in every export, reply, log and audit entry.

## Several people on one project

Multiuser comes later and is not built here. It means a small team sharing one engagement through one daemon, so the daemon decrypts for everybody and one key held by its account keeps working. Three choices leave room for it:

- **The wrapped project key is a list with a row per holder**, not a single value. A person or a second computer can be added without encrypting the secrets again.
- **Every secret has an owner**, which is part of what is authenticated. For now it is always the project. A secret of one person can be added later, under a key that is available only while that person is connected.
- **Removing a holder makes a new project key** and encrypts the secrets again, because the person removed may have kept the old one.

## Dependencies

| What | For | State |
| --- | --- | --- |
| `ring` for AES-256-GCM | Encryption | In use for the passphrase lock; this widens its approval |
| `windows-sys`, credentials feature | Windows | In use, in `crates/winsec` |
| `security-framework` (MIT or Apache-2.0) | macOS | Already in the daemon through another crate |
| `zbus` (MIT) | Linux | Already in the desktop; new in the command line and daemon |

I left out the `keyring` crate, because it chooses the holder itself, and OxyTalon has to know and say which one is in use.

## Pull requests

| PR | Content | Needs a decision |
| --- | --- | --- |
| S1 | A list of every stored secret, forgetting them, overwriting on deletion, the lookup for agents’ sends | No |
| S2 | Encrypted storage with the key file; existing projects moved | Yes |
| S3 | Keychains on Windows, macOS and Linux, tested on each in CI where the runner allows | Yes |
| S4 | CA and leaf keys, cookies, variables and macros | Yes |
| S5 | Passphrase holder, key rotation, taking secrets to another computer | Yes |
| S6 | Export protection in every client, with the planted-value test | No |
