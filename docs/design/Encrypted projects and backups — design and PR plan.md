# Encrypted projects and backups: design and PR plan

Jan 1, 2027 · @Jurgen Kobierczynski

The whole project becomes unreadable without its key: recorded traffic, notes, Replay sessions, findings and every backup of them. Filters and search keep working, because the database is encrypted page by page rather than field by field.

## Decisions

Jurgen approved all four recommendations on 1 January 2027, and added AEGIS as an option beside ChaCha20-Poly1305. Nothing in the first pull request changes an existing project.

| Choice | Recommendation | Why |
| --- | --- | --- |
| Library | Add `sqlite3mc-src` (SQLite3 Multiple Ciphers) in the place of the SQLite that `rusqlite` bundles | It encrypts the whole database, search index included, with no OpenSSL and no `unsafe` of ours |
| New projects | Encrypted by default, once moving, recovery and backups work | A protection that has to be asked for is missing when it matters |
| Existing projects | Moved when a person says so; the app asks once | Versions before this one cannot open a project after it has moved |
| Losing the key | A recovery key, and a warning until a project has one | With everything encrypted, a lost key is a lost engagement |

## What is readable today

Whoever gets a copy of a project folder can read nearly all of it. Since 1.0.0 the secrets OxyTalon stores itself (profile passwords, tokens, proxy passwords, client keys, the CA key) are encrypted. The rest is not:

- **The database:** request and response heads with their cookies and tokens, notes, Replay sessions, findings, job settings, the audit log, and the index that makes text search fast.
- **The blobs:** every recorded body, screenshots and DOM snapshots, compressed and named by the hash of their content.
- **Copies made earlier:** a backup from before 1.0.0 also holds the stored secrets in readable form, and encrypting the project now does nothing for that copy.

Encryption at rest stops somebody who has the files and not the key: a lost or sold disk, a backup server, a synced folder, a project sent by mistake, another account that can read the disk. It does not stop a program that runs as you while the project is open.

## How it works

Each project gets a data key of its own, and everything in the folder is encrypted with keys derived from it.

One key outside the folder opens everything inside it:

- **Your key**, outside the project folder: in the system keychain, in a key file, or made from a passphrase.
- **Recovery key**, outside it too: shown once; you keep it in a password manager or on paper.
- **`project.db`**, a small readable file: tells older versions to stop, and holds the data key, itself encrypted with your key and the recovery key.
- **`data.db`**, encrypted: requests, headers, notes, Replay sessions, findings, jobs, settings, audit log, and the search index.
- **`blobs/`**, encrypted: bodies and screenshots, one file each, with names that tell nothing about what is inside.

- **The whole database is encrypted, page by page.** Filters, sorting, project search and the text index therefore work as before, for the desktop, the command line and agents alike. Encrypting single columns would have broken all of them.
- **Every page and every blob is authenticated.** Changed bytes are an error and never wrong data.
- **The data key is never stored readable.** It is stored encrypted with your key, which is where it is today for stored secrets: the keychain, the key file or a passphrase. Moving it stays one command.
- **Stored secrets keep their own layer** inside the encrypted database.
- **A team shares the daemon, not the key.** The daemon decrypts for everybody it lets in, with the roles as they are. The data key can be held by more than one holder, so a key per person can come later without encrypting everything again.

## Which library, and what it costs

SQLite3 Multiple Ciphers with ChaCha20-Poly1305 is the best fit: recording a flow gets about 40% slower, or 0.15 ms, which nobody will notice beside a network request.

Measured with 4,000 flows, each in a transaction of its own, with the text index on:

|  | Write all | Text search | Read all | Size |
| --- | --- | --- | --- | --- |
| Not encrypted | 1.3 s | 1.2 ms | 22 ms | 21 MB |
| **ChaCha20-Poly1305** | 1.9 s | 2.0 ms | 30 ms | 22 MB |
| AEGIS | 1.5 s | 1.4 ms | 23 ms | 22 MB |
| SQLCipher’s format | 3.4 s | 3.8 ms | 49 ms | 22 MB |

AEGIS-256 ([RFC 10032](https://www.rfc-editor.org/rfc/rfc10032.html)) is offered as an option and ChaCha20-Poly1305 stays the default: AEGIS is faster where the processor has AES instructions, 5 times slower to write and 9 times to read where it has none, and newer and less studied. The cost of encrypting blobs, and builds on Windows and with musl, are not measured yet.

In the same trial, text planted in the database was in none of its files, the write-ahead log included. A wrong key opened nothing, and one changed bit or two swapped pages gave an error.

**What comes with it.** `sqlite3mc-src` holds the same SQLite version we ship today (3.54.1), is MIT with public domain parts, has no build script and no dependencies. It is a small project with one maintainer, so we pin the exact version and hold its files to known hashes. `cc` compiles it, as it compiles SQLite today. `deny.toml` has to allow the licence CC0-1.0.

**Not chosen:**

- **SQLCipher** is the best known. It brings OpenSSL into every build, and writes took 2.6 times as long.
- **Encryption of our own under SQLite** needs `unsafe` code and a page format nobody has reviewed.
- **Advising disk encryption** is still good advice. It does nothing for a copy or a backup.

## Keys, and losing one

Today a lost key costs the stored secrets, which can be typed in again. With everything encrypted it costs the engagement, so a second way in is part of the design.

- **Recovery key.** A person asks for it, sees it once and keeps it elsewhere. It opens the project on any computer. Making a new one ends the old one for the project, though not for copies made before.
- **A warning stays** in the desktop and in `status` until a project has a recovery key or a passphrase.
- **Passphrase.** Such a project starts locked: until somebody unlocks it, the daemon answers only what its state is, and records nothing.
- **Changing the data key** re-encrypts the whole project. It is a separate command, for when somebody may have had the key.
- **Agents** never see, move or make a key.

## Existing projects, older versions and backups

Nothing is moved unasked, and a project that is not encrypted keeps working in every later 1.x version.

**Moving a project.** The daemon writes the encrypted files beside the old ones, reads all of them back, switches over in one step and then overwrites and removes the old ones. A stop at any moment leaves a project that opens. It needs free space for a second copy.

**Older versions.** They find a readable `project.db` that tells them the project needs a newer OxyTalon, so they refuse it with that message instead of calling it damaged.

**New backups.** `oxytalon backup` writes one encrypted file while the daemon runs, and `oxytalon restore` checks it whole before it writes anything. It opens with the recovery key or with a passphrase of its own, so it is not tied to the computer it came from.

**Old backups.** OxyTalon cannot find the copies you made, but it can do two things about them:

1. Encrypt an old copy you point it at, by the same steps as moving a project.
2. List by name the stored secrets that are older than the encryption. Those may be readable in an old backup, and changing them at the target is the only sure remedy.

## What it does not protect

These limits go in the documentation as they stand here:

- **A program of your own account**, or an administrator, while the project is open: it can read the key file, the daemon’s memory or the screen.
- **Old bytes on an SSD.** Overwriting a file does not reach the blocks the drive has set aside. Only encryption of the disk covers those.
- **Putting back older files.** Changed data is noticed; a whole folder replaced by an earlier copy of itself is not.
- **Sizes and numbers.** How many bodies there are, how large they are and when they were written stays visible.
- **What you export.** Reports, exports and copied requests are readable files, with credentials hidden unless asked for.

## Pull requests, in order

Five, each useful by itself. Encryption becomes the default only in the last one, when a lost key can be recovered.

|  | What it adds | What its tests try |
| --- | --- | --- |
| E1 | The library, the encrypted store and blobs, the choice of cipher, `init --encrypt`, the state in `status` | Find planted text in any file of the project; open it without the key, with a wrong key, and with 1.1.0 |
| E2 | Moving an existing project; passphrases with a locked start | Stop the move at every step; find old text afterwards; use a locked project |
| E3 | Recovery key, encrypted backup and restore | Restore on a computer without the key; restore a damaged file |
| E4 | Old copies: encrypting one, and the list of secrets to change | Find a secret in a copy after it was treated |
| E5 | Leftovers outside the store (daemon log, files for external tools), the desktop’s screens, documentation, on by default | Find planted text in the log and in `run/` |
