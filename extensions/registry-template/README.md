# OxyTalon extensions

A registry of extensions for [OxyTalon](https://github.com/jkobierczynski/oxytalon).

## Add it to a project

In the desktop app: **Marketplace > Registries**. Or on the command line:

```sh
oxytalon ext registry add public https://raw.githubusercontent.com/OWNER/REPO/main --key REGISTRY_KEY
```

The key of this registry is `REGISTRY_KEY`. Compare it with the one in
OxyTalon's own documentation before you accept it.

## What being listed means

A listed bundle is signed by its publisher, matches its manifest and has not
changed since it was listed. It does **not** mean that somebody audited the
extension. You decide whether to trust its publisher, and which of the
permissions it asks for you grant. OxyTalon enforces those permissions; an
extension never gets more than you granted.

Ratings are opinions. Each extension has a discussion under
**Discussions > Extensions**: react with 👍 or 👎, and write a comment as your
review. OxyTalon shows the counts of the last index.

## Report a problem

An extension that does something it should not: open an issue, or use
**Security > Report a vulnerability** when others could be harmed. A withdrawn
version stops in the projects that have it, at their next check.

To list an extension, see [CONTRIBUTING.md](CONTRIBUTING.md). Notes for the
person who keeps this registry are in [KEEPING.md](KEEPING.md).
