# OxyTalon extension marketplace: design and PR plan

Dec 22, 2026 · @Jurgen Kobierczynski

The marketplace is a signed catalogue that the daemon downloads and checks. It decides which extensions you can find and who made them. It never decides what an extension may do: that stays with the sandbox and the permissions you grant.

## Security rules

Every extension runs in today’s sandbox, wherever it came from. These rules hold for every PR:

- **A signature proves who made it, not that it is safe.** A signed or popular extension gets no extra permission.
- **Nothing is granted silently.** The install request names the exact file hash and the exact permissions you were shown. If either differs, the daemon refuses.
- **An update never gains a permission by itself.** If a new version asks for more, it is switched off until you grant the new permission.
- **Only a person** installs, updates, grants, trusts a publisher or adds a registry. Agents can search and read.
- **Nothing installs or updates automatically.** Updates are only announced.
- **No background contact by default.** The daemon contacts a registry only after you add one, and sends nothing about you or your project.
- **The registry is not a target.** Its downloads use a separate client that can reach only the registries you configured, and extensions cannot use it.

## Trust: signatures and publishers

A publisher signs each bundle with an Ed25519 key. The signature covers the extension’s id, its version, and the SHA-256 of both the manifest and the component. It ships next to them as `oxytalon-extension.sig`. Signing and checking use the `ring`-backed code already in OxyTalon, so no new dependency is needed.

Each project keeps a list of trusted publishers. The daemon checks the signature at install and again every time the extension loads.

| Bundle | Installs and loads? |
| --- | --- |
| Signed by a trusted publisher | Yes, once its permissions are granted |
| Signed by an unknown publisher | Only if the project allows unsigned bundles; shown as “unknown publisher” |
| Unsigned | Only if the project allows unsigned bundles |
| Signature does not match | Never |

Two extra checks protect updates:

- An update must be signed with the same key as the installed version, unless you explicitly accept the change.
- A signed extension cannot go to an older version unless you explicitly ask for it.

When you stop trusting a publisher, their running extensions stop. Their data is kept.

## The registry

The registry is a set of static files: one signed index plus the bundles. It needs no server, so it can live in a public GitHub repository, on an internal web server, or in a folder for offline work. A project can use several.

The index lists publishers and their keys, and for each extension its categories, versions, hashes, permissions, dependencies and withdrawn versions. It has a serial number and an expiry date, so nobody can replay an old index to hide a withdrawal.

Installing works like this:

1. The daemon downloads the index and checks it against the registry key you accepted.
2. You pick an extension. The review screen shows the publisher, the version, each permission in plain words, and the same for every dependency.
3. You confirm. The daemon downloads the files and checks hashes, signature and publisher.
4. The host checks that the component imports only what its manifest declares, as it does today.
5. The extension is stored with the permissions you granted. The audit log records the source, publisher, hash and permissions.

## Features

| Feature | How it works | PR |
| --- | --- | --- |
| Publisher and signature verification | Signed bundles and a trusted-publisher list per project | X1 |
| Marketplace, search, categories | Signed index, searched in the daemon, so the desktop, CLI and MCP give the same answers | X2 |
| Install from the desktop | Review screen, then install | X3, X4 |
| Permissions before installation | Plain-language permissions and the hosts, hooks and commands behind them; an update shows only what changed | X3, X4 |
| Version management | Pick a version, pin it, or go back to the previous one, which is kept in the project | X3 |
| Dependencies | An extension may require other extensions, built-in modules or a minimum OxyTalon version. Each dependency is reviewed on its own and never shares its permissions | X3 |
| Update notifications | An opt-in daily check and a badge in the desktop. A withdrawn version is stopped and explained | X5 |
| Configuration GUI | The manifest declares typed settings; the desktop draws the form and the extension reads its own values. Extensions can already draw their own settings page | X6 |
| Ratings and reviews | Depends on the hosting decision below | X7 |

## PR plan

Each PR works on its own and is useful without the next one.

1. **X1 Signed bundles.** Key generation, signing and checking; trusted publishers; the load and update rules above; API, CLI, MCP (read-only) and desktop.
2. **X2 Registry.** Index format, checks, download client, adding registries, search and categories.
3. **X3 Install from a registry.** Review, install, update, pin, roll back, dependencies.
4. **X4 Desktop Marketplace view.** Search, details, review screen, installed list.
5. **X5 Updates and withdrawals.** Opt-in check, badge, stopping withdrawn versions.
6. **X6 Extension settings.** Typed settings in the manifest and the generated form.
7. **X7 Public registry.** The repository, its index builder and submission checks, and ratings.

## Decisions for Jurgen

None of these block X1 to X6.

- [ ] **Where does the public registry live, and how do ratings work?** Recommended: a public GitHub repository, with ratings taken from reactions and comments on one GitHub Discussion per extension. It costs nothing to run and people sign in with GitHub. A service of our own would allow richer reviews but needs hosting, accounts and moderation. Leaving ratings out is also possible.
- [ ] **Who holds the registry’s signing key?** Recommended: you, offline. Signing in GitHub Actions is easier, but anyone who takes over the repository could then sign a false index.
