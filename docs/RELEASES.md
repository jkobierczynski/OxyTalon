# Releases: what they contain, how to check them, how they are made

- [Check a download](#check-a-download)
- [Reproduce a build](#reproduce-a-build)
- [What watches the dependencies](#what-watches-the-dependencies)
- [Compatibility](#compatibility)
- [Make a release](#make-a-release) (maintainer)
- [Switch on code signing](#switch-on-code-signing) (maintainer)

## What is in a release

| File | What it is |
| --- | --- |
| `oxytalon-VERSION-PLATFORM.tar.gz` / `.zip` | The programs for one platform |
| `oxytalon-VERSION-PLATFORM.cdx.json` | Its SBOM (software bill of materials) in CycloneDX 1.6: every crate that is linked in, with version, licence and hash, SQLite and Rust's standard library |
| `BUILDINFO.json` | What each platform was built from and with: the commit, the tools, and the SHA-256 of the programs and of the archive **before** code signing |
| `SHA256SUMS` | The checksums of all of these |

Releases up to 0.9.1 have the archives and `SHA256SUMS` only.

## Check a download

GitHub signs, for every file, a statement that says which workflow built it, on which machine, and from which commit (a [provenance attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations)). For one archive, with the [GitHub CLI](https://cli.github.com):

```
gh attestation verify oxytalon-VERSION-linux-x86_64.tar.gz --repo jkobierczynski/OxyTalon \
  --signer-workflow jkobierczynski/OxyTalon/.github/workflows/release.yml --source-ref refs/tags/vVERSION
```

For a whole release, the script in this repository checks the checksums, the provenance of each file (this repository's release workflow, on GitHub's own machines, from exactly the commit of the tag), and that each SBOM was attested for its archive:

```
gh release download vVERSION --repo jkobierczynski/OxyTalon --dir release
scripts/release/verify.sh vVERSION release
```

An SBOM can be read by the usual scanners, for example to ask later whether a release has a vulnerable crate: `osv-scanner scan -L oxytalon-VERSION-linux-x86_64.cdx.json`, or `grype sbom:FILE`.

**This also happens without you.** The release workflow runs the same script before it creates the release, so nothing is offered whose attestations do not hold. `.github/workflows/verify-release.yml` downloads the release again when it is published and every week after, and builds the tag a second time when it is published. A failure opens an issue with the label `release-verification`.

## Reproduce a build

The same commit built with the same tools gives the same bytes, wherever the sources are. So anybody can check that the programs come from the sources in this repository, without having to trust GitHub's machines or the maintainer. In a clean clone:

```
git clone https://github.com/jkobierczynski/OxyTalon && cd OxyTalon && git checkout vVERSION
scripts/release/build.sh x86_64-unknown-linux-musl x86_64-unknown-linux-gnu
sha256sum target/x86_64-unknown-linux-musl/release/oxytalon \
          target/x86_64-unknown-linux-gnu/release/oxytalon-desktop
```

Compare with `binaries` in `BUILDINFO.json`. The targets of the other platforms are in `.github/workflows/release-build.yml`. What must be the same is under `tools` in `BUILDINFO.json`: rustup takes care of the compiler (`rust-toolchain.toml`), but the C compiler and linker are those of the system, so use the same one (for Linux, a container of Ubuntu 22.04 with `build-essential` and `musl-tools`). Other versions of those can give other bytes; that is no sign of tampering, and `scripts/release/buildinfo.py compare` says which tools differ.

A code signature holds a time and can only be made by the owner of the certificate. The hashes in `BUILDINFO.json` are therefore those of the unsigned programs. To compare a signed Windows program, take the signature off a copy first (`java -jar jsign.jar remove FILE`, or `osslsigncode remove-signature`).

What makes it work: `build.sh` takes the directories out of the binaries and gives the Windows linker a hash instead of the time, `Cargo.lock` fixes every crate, and `archive.py` packs with fixed times, owners, modes and order.

## What watches the dependencies

- `.github/workflows/audit.yml` compares `Cargo.lock` with the [RustSec advisory database](https://rustsec.org) every day, and on every pull request that touches the dependencies: known vulnerabilities, withdrawn (yanked) crates, licences that are not on the list, and sources other than crates.io. The rules are in `deny.toml`. A problem that appears by itself opens an issue with the label `dependency-audit`, which closes itself once the problem is gone.
- Dependabot proposes updates of the GitHub Actions once a week. Every action is pinned by commit, because a tag can be moved to other code.
- For pull requests that update a vulnerable crate, switch on **Dependabot security updates** in the repository's settings (Settings > Advanced Security). Ordinary crate updates are not proposed: `.github/dependabot.yml` keeps those off.

To run the check yourself: `cargo install cargo-deny --locked`, then `cargo deny --config deny.toml check advisories licenses sources`.

An advisory that does not affect OxyTalon goes in `ignore` in `deny.toml`, with the reason.

## Compatibility

What you can count on from 1.0.0 on, for as long as the version starts with the same number:

- **Your projects open.** Every later version opens the projects of every earlier one, those from before 1.0.0 too, with everything in them. So do the desktop app's settings, the defaults for new projects, the passphrase lock and installed extensions.
- **Your scripts and agents keep working.** No command, option, API call, MCP tool, query field, workflow step or extension interface goes away, and nothing that was optional becomes required. Something that is replaced stays beside what replaces it until the next major version.
- **Versions work together.** The desktop app, the command line and the MCP server work with a running server of another version. What the older of the two does not have yet is refused with a message that says so. To get the newest everywhere, stop the server after an update (`oxytalon stop`): the next command starts the new one.
- **You can go back, mostly.** From the first release after 1.0.0 on, an older version opens a project that a newer one used when the newer one only added to it, and keeps what it does not know. When that would do harm, it refuses and changes nothing. 1.0.0 and older refuse every project that a newer version changed, and 1.1.0 and older refuse an encrypted project. So keep a copy of a project directory before you open it with a new version if you may want to go back.

Not promised: the exact text meant for people, that JSON output gets no new fields, names and files inside the project directory, what the scanners find, and the crates of this repository as libraries.

How it is kept, for who works on OxyTalon:

| What | Checked by |
| --- | --- |
| Projects | `crates/core/tests/compat.rs` opens the projects in `compat/projects/`, one made by each release with its own command line |
| Going back | `crates/store/src/compat.rs`, and `OLDEST_READER` in `crates/store/src/lib.rs`, which a migration raises when an older version would misread the project |
| Settings files | `compat/desktop/` (the app), `compat/user/` (lock and defaults) |
| API, commands, MCP tools, names, extension interface | `crates/oxytalon/src/contract.rs` against the lists in `compat/contract/`. A break that must be goes in `compat/allowed-breaks.txt` with its reason |
| Mixed versions | `scripts/compat/released.sh` in CI: released programs with today's server, and the other way round |

Two things no test sees, so a review has to: a field that disappears from a **JSON reply**, and a **default** that changes.

## Make a release

1. Set the version in `Cargo.toml` (`[workspace.package]`) and run `cargo update --workspace`. Then run `scripts/compat/release.sh` and commit what it writes in `compat/`: later versions are held to it. Merge.
2. Push a tag `vVERSION` on `main`. It must equal `v` plus the version, or the workflow stops.
3. `.github/workflows/release.yml` builds and smoke-tests every platform, signs where that is switched on, writes the SBOMs, `BUILDINFO.json` and `SHA256SUMS`, attests all of them, verifies that, and creates a **draft** release.
4. Review the draft and publish it. The verification of the published release then starts by itself.

You can also publish a release for a new tag on GitHub's Releases page, which creates the tag: the workflow then adds the files to that release. They appear once everything is built.

To test without a release: Actions > Release > Run workflow, on any branch. **rebuild** builds everything twice, in different directories, and compares; **sign** uses the certificates. The files are kept as workflow artifacts.

## Switch on code signing

Both steps are in the release workflow and off until you set them up. They run apart from the builds: no crate is compiled where a signing secret can be read.

First create the environment `release-signing` (Settings > Environments > New environment), and in it:

- under **Deployment branches and tags**, choose **Selected branches and tags** and add the tag rule `v*` (and `main`, to test);
- add yourself under **Required reviewers**: GitHub then asks you before each use of the certificate.

Secrets go in that environment, variables in the repository (Settings > Secrets and variables > Actions > Variables). A step is on when its first variable is set.

### Windows with SimplySign (Certum)

This needs a **code signing** certificate in SimplySign. One for documents or e-mail does not work for programs.

| | Name | Value |
| --- | --- | --- |
| Variable | `WINDOWS_SIGN_STORETYPE` | `CERTUMCLOUD` |
| Variable | `WINDOWS_SIGN_ALIAS` | Only if you have several certificates: the name (CN) or the SHA-1 thumbprint of the one to use |
| Secret | `WINDOWS_SIGN_STOREPASS` | Your SimplySign e-mail address, a `\|`, and the token's seed: `you@example.com\|SEED` |

The seed is the `secret=` part of the QR code that activates the SimplySign mobile app (its text starts with `otpauth://`). If the app is already active and you did not keep that code, you need a new one from your Certum account or Certum's support; read its text with an offline QR reader before you scan it with the app. **Who has the seed and the address can sign in your name**: that is why the environment should ask you first.

The workflow signs with [jsign](https://ebourg.github.io/jsign/), which talks to SimplySign itself, so SimplySign Desktop is not needed. It adds a timestamp by Certum, which keeps the signature valid after the certificate has expired. A Windows machine then checks the signatures and starts the programs.

SmartScreen can still warn about a signed program until enough people have run it; the warning then shows your name.

### Windows with another provider

`WINDOWS_SIGN_STORETYPE` takes any type jsign knows:

| Provider | `STORETYPE` | `KEYSTORE` (variable) | `ALIAS` (variable) | `STOREPASS` (secret) | `KEYPASS` (secret) |
| --- | --- | --- | --- | --- | --- |
| Azure Artifact Signing | `TRUSTEDSIGNING` | The endpoint, such as `weu.codesigning.azure.net` | `ACCOUNT/PROFILE` | `TENANT\|CLIENT\|SECRET` | |
| SSL.com eSigner | `ESIGNER` | | The credential id | `USER\|PASSWORD` | The TOTP secret |

All names start with `WINDOWS_SIGN_`. Set `WINDOWS_SIGN_TSAURL` to the provider's own timestamp server.

### macOS

This needs a membership of the [Apple Developer Program](https://developer.apple.com/programs/). Without it the app has an ad-hoc signature, and macOS asks people to allow it at the first launch.

1. Create a **Developer ID Application** certificate, and export it from Keychain Access with its key as a `.p12` file with a password.
2. In App Store Connect, under Users and Access > Integrations, create a team API key with the role Developer, and download its `.p8` file.

| | Name | Value |
| --- | --- | --- |
| Variable | `MACOS_SIGN_IDENTITY` | The certificate's name: `Developer ID Application: NAME (TEAMID)` |
| Variable | `MACOS_NOTARY_KEY_ID` | The API key's id |
| Variable | `MACOS_NOTARY_ISSUER_ID` | The issuer id above the list of keys |
| Secret | `MACOS_SIGN_CERTIFICATE` | The `.p12` in base64: `base64 -i certificate.p12` |
| Secret | `MACOS_SIGN_CERTIFICATE_PASSWORD` | Its password |
| Secret | `MACOS_NOTARY_KEY` | The text of the `.p8` file |

The workflow signs the app and the client, has Apple notarize them and attaches Apple's ticket to the app. The client is a bare program, which cannot carry a ticket: macOS asks Apple for it at the first start.

### Test it

Run the release workflow by hand on `main` with **sign** ticked. When a step is on but a secret is missing, the workflow fails instead of releasing unsigned programs.
