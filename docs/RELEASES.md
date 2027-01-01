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
| `BUILDINFO.json` | What each platform was built from and with: the commit, the tools, and the SHA-256 of the programs and of the archive **before** code signing, and of each file in it without its signature |
| `SHA256SUMS` | The checksums of all of these |

Releases up to 0.9.1 have the archives and `SHA256SUMS` only.

## Check a download

Three questions, and what answers each. The first is the one that matters: it does not depend on the page or the mirror you downloaded from.

| Question | Check | If it fails |
| --- | --- | --- |
| Did this project build it, from the published source? | [Provenance](#1-where-it-comes-from) | Do not run it |
| Did the download arrive whole? | [Checksum](#2-whether-it-is-complete) | Download it again |
| Does my system accept it, and who signed it? | [Code signature](#3-the-code-signature) | Do not run a program that should be signed and is not |

### 1. Where it comes from

GitHub signs, for every file, a statement that says which workflow built it, on which machine, and from which commit (a [provenance attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations)). Install the [GitHub CLI](https://cli.github.com), sign in once with `gh auth login`, and run this on one line, on any system, with the name of your file and its version:

```
gh attestation verify oxytalon-VERSION-windows-x86_64.zip --repo jkobierczynski/OxyTalon --signer-workflow jkobierczynski/OxyTalon/.github/workflows/release.yml --source-ref refs/tags/vVERSION
```

It must end without an error and name the file's digest and this repository. `--signer-workflow` and `--source-ref` matter: without them, a file that another workflow of this repository made, or another version, passes too.

### 2. Whether it is complete

Download `SHA256SUMS` from the same release, into the same directory.

```
sha256sum -c SHA256SUMS --ignore-missing        # Linux
shasum -a 256 -c SHA256SUMS --ignore-missing    # macOS
```

In PowerShell on Windows, which prints `True` when it is right:

```
$file = "oxytalon-VERSION-windows-x86_64.zip"
(Select-String -Path SHA256SUMS -SimpleMatch $file).Line.StartsWith((Get-FileHash $file).Hash.ToLower())
```

Who can replace the download can replace `SHA256SUMS` too, so this says nothing about where the file comes from.

### 3. The code signature

[`scripts/release/signers.json`](../scripts/release/signers.json) says who signs the programs for Windows and macOS, and from which version on. `null` means that they are not signed yet: the system then warns at the first launch, and provenance is how you check them. `README.txt` in the archive says the same for that version.

For a signed version, unpack the archive first.

| System | Command | What must be there |
| --- | --- | --- |
| Windows (PowerShell) | `Get-AuthenticodeSignature .\oxytalon.exe, .\oxytalon-desktop.exe \| Format-List Status, SignerCertificate` | `Status : Valid` twice, and the name from `signers.json` after `CN=` |
| macOS | `codesign --verify --strict --deep OxyTalon.app && spctl --assess -vv OxyTalon.app` | `accepted`, `source=Notarized Developer ID`, and the name from `signers.json` as `origin` |
| macOS, the client | `codesign --verify --strict oxytalon && codesign -dvv oxytalon` | The same name as the first `Authority` |

Linux has no such signature: provenance is the check there.

### The whole release

The script in this repository checks everything at once: the checksums, the provenance of each file (this repository's release workflow, on GitHub's own machines, from exactly the commit of the tag), that each SBOM was attested for its archive, and that the programs in the archives are the ones that were built, also where a code signature was added afterwards:

```
git clone https://github.com/jkobierczynski/OxyTalon && cd OxyTalon
gh release download vVERSION --repo jkobierczynski/OxyTalon --dir release
scripts/release/verify.sh vVERSION release
```

An SBOM can be read by the usual scanners, for example to ask later whether a release has a vulnerable crate: `osv-scanner scan -L oxytalon-VERSION-linux-x86_64.cdx.json`, or `grype sbom:FILE`.

**This also happens without you.** The release workflow runs the same script before it creates the release, so nothing is offered whose attestations do not hold. `.github/workflows/verify-release.yml` downloads the release again when it is published and every week after, has Windows and macOS check the signatures of a signed version, and builds the tag a second time when it is published. A failure opens an issue with the label `release-verification`.

## Reproduce a build

The same commit built with the same tools gives the same bytes, wherever the sources are. So anybody can check that the programs come from the sources in this repository, without having to trust GitHub's machines or the maintainer. In a clean clone:

```
git clone https://github.com/jkobierczynski/OxyTalon && cd OxyTalon && git checkout vVERSION
scripts/release/build.sh x86_64-unknown-linux-musl x86_64-unknown-linux-gnu
sha256sum target/x86_64-unknown-linux-musl/release/oxytalon \
          target/x86_64-unknown-linux-gnu/release/oxytalon-desktop
```

Compare with `binaries` in `BUILDINFO.json`. The targets of the other platforms are in `.github/workflows/release-build.yml`. What must be the same is under `tools` in `BUILDINFO.json`: rustup takes care of the compiler (`rust-toolchain.toml`), but the C compiler and linker are those of the system, so use the same one (for Linux, a container of Ubuntu 22.04 with `build-essential` and `musl-tools`). Other versions of those can give other bytes; that is no sign of tampering, and `scripts/release/buildinfo.py compare` says which tools differ.

A code signature holds a time and can only be made by the owner of the certificate. The hashes under `binaries` are therefore those of the programs before signing, and `contents` has the hash of every file in the archive, for a program without its signature. `scripts/release/programs.py hash FILE` gives that hash for any Windows or macOS program, signed or not, and `programs.py check BUILDINFO.json DIRECTORY` compares whole archives (`contents` is there from the first release after 1.1.0 on).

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
4. When the draft's title says **Windows not signed yet**, [sign the Windows programs](#sign-the-windows-programs). GitHub checks them and takes those words out of the title.
5. Review the draft and publish it. The verification of the published release then starts by itself.

You can also publish a release for a new tag on GitHub's Releases page, which creates the tag: the workflow then adds the files to that release. They appear once everything is built. This does not work with immutable releases, below, and not when the Windows programs are signed on a PC: those have to be signed before anybody can download them.

**Immutable releases** (Settings > General > Releases > **Enable release immutability**) lock the files and the tag of a release once it is published, so that nobody can exchange a download later, not even with your account. Recommended: the steps above already fit, because the files are in the draft before you publish it. The title, the notes and whether it is a pre-release can still be changed. A mistake in the files then needs a new version, also when you delete the release: its tag name cannot be used again.

To test without a release: Actions > Release > Run workflow, on any branch. **rebuild** builds everything twice, in different directories, and compares; **sign** uses the certificates. The files are kept as workflow artifacts.

## Sign the Windows programs

Certum's SimplySign asks a person to log in, so this step happens on the maintainer's own Windows PC, once per release. Nothing that can sign is stored on GitHub.

**Once:** install the [GitHub CLI](https://cli.github.com) and sign in with `gh auth login`; install **Windows SDK Signing Tools for Desktop Apps** with the [Windows SDK](https://developer.microsoft.com/windows/downloads/windows-sdk/) installer (the rest of the SDK is not needed). The certificate must be a **code signing** one.

**Try it**, in a clone of this repository, while you are logged in to SimplySign Desktop. This signs a copy of the latest release's programs, shows what came out and sends nothing:

```
powershell -ExecutionPolicy Bypass -File scripts\release\sign-on-pc.ps1 -Try
```

**For a release**, when the Release workflow is done and the draft is there:

```
powershell -ExecutionPolicy Bypass -File scripts\release\sign-on-pc.ps1 -Version 1.2.0
```

What happens then:

1. The script downloads the Windows archive of the draft and verifies its attestation, so that you only sign what the release workflow built from the tag.
2. Windows' `signtool` signs both programs with your certificate and adds a timestamp by Certum, which keeps the signature valid after the certificate has expired.
3. The script adds the signed programs to the draft and starts the Release workflow at the tag with **finish**.
4. GitHub verifies the draft's files again and compares the programs with the build: **nothing but a signature may have been added**. A Windows machine checks the signature and who made it, and starts the programs. Then the signed archive replaces the unsigned one, and everything is listed, attested and verified anew.

When a step fails, the draft keeps its title and you can run the command again. SmartScreen can still warn about a signed program until enough people have run it; the warning then shows your name.

A draft waits for this from the version on that `signers.json` names under `windows` ([Afterwards](#afterwards)). Before that, the script works too, for a draft that you choose to sign.

## Switch on code signing

Signing on GitHub's machines, for macOS and for providers that let a machine sign. Both steps are in the release workflow and off until you set them up. They run apart from the builds: no crate is compiled where a signing secret can be read.

First create the environment `release-signing` (Settings > Environments > New environment), and in it:

- under **Deployment branches and tags**, choose **Selected branches and tags** and add the tag rule `v*` (and `main`, to test);
- add yourself under **Required reviewers**: GitHub then asks you before each use of the certificate.

Secrets go in that environment, variables in the repository (Settings > Secrets and variables > Actions > Variables). A step is on when its first variable is set.

### Windows

For a certificate that a machine may use without a person; with SimplySign, [sign on your PC](#sign-the-windows-programs) and leave these variables out. The workflow signs with [jsign](https://ebourg.github.io/jsign/), and `WINDOWS_SIGN_STORETYPE` takes any type it knows:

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

`.github/workflows/rehearse-signing.yml` tries the signing scripts without any of this: it signs the programs of the latest release with certificates that it makes and throws away, has Windows and macOS check them, and compares the programs with the unsigned ones. It also runs `sign-on-pc.ps1` on a Windows machine, and takes its programs back as the release workflow does. It runs for every pull request that changes `scripts/release/`, or by hand. What it cannot try is SimplySign itself and Apple's notarization.

With the real certificates: `sign-on-pc.ps1 -Try` for SimplySign. For those on GitHub, run the release workflow by hand on `main` with **sign** ticked. When a step is on but a secret is missing, the workflow fails instead of releasing unsigned programs.

### Afterwards

Once a test was good, put who signs, and the first version that will be signed, in `scripts/release/signers.json`, with the name exactly as the test shows it:

```
{
  "macos": { "name": "Developer ID Application: NAME (TEAMID)", "since": "1.2.0" },
  "windows": { "name": "NAME", "since": "1.2.0" }
}
```

From then on a release of that version or later that is not signed, or is signed by somebody else, fails in the release workflow and in the weekly check (only a draft may wait for its Windows signature), and everybody who verifies a download can see which name to expect. Before you switch to a certificate with another name, change it here.
