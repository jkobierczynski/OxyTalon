<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="oxytalon-logo-dark.svg">
    <img src="oxytalon-logo.svg" alt="OxyTalon" width="300">
  </picture>
</p>

# OxyTalon features

Everything OxyTalon does, grouped by area, with the commands to use it. The [README](../README.md) has the overview and installation; the [documentation site](https://jkobierczynski.github.io/OxyTalon/) walks through each feature against a lab; [CHECKS.md](CHECKS.md) lists every passive check and active rule.

Every feature is available from the CLI, the desktop app and (where it makes sense for an agent) the MCP server, because they are all clients of one API. Examples use the CLI.

## Contents

1. [Getting started](#getting-started)
   [First steps](#first-steps) · [Scope](#scope) · [Managed browser](#managed-browser) · [Remote daemon (Hostinger/VPS)](#remote-daemon-hostingervps) · [Windows notes](#windows-notes)
2. [Proxy and traffic](#proxy-and-traffic)
   [Flows](#flows) · [Query language](#query-language) · [Hook pipeline](#hook-pipeline) · [Decoded views](#decoded-views) · [Match and replace](#match-and-replace) · [Intercept](#intercept) · [Proxy settings](#proxy-settings) · [WebSockets](#websockets) · [Site map](#site-map) · [Project search](#project-search)
3. [Manual testing](#manual-testing)
   [Replay](#replay) · [Decoder](#decoder) · [Transform tags](#transform-tags) · [Comparer (response differential analysis)](#comparer-response-differential-analysis) · [Sequencer (token randomness)](#sequencer-token-randomness) · [Session handling (CSRF tokens, cookie jar, macros)](#session-handling-csrf-tokens-cookie-jar-macros) · [Auth workbench (JWT, OAuth 2.0, OIDC, SAML)](#auth-workbench-jwt-oauth-20-oidc-saml)
4. [Scanning and attacks](#scanning-and-attacks)
   [Fuzzer and race mode](#fuzzer-and-race-mode) · [Active scanning](#active-scanning) · [Templates (Nuclei format)](#templates-nuclei-format) · [Request smuggling](#request-smuggling) · [Upload scanner](#upload-scanner) · [DOM security](#dom-security) · [Access-control comparison](#access-control-comparison) · [Out-of-band testing (OAST)](#out-of-band-testing-oast) · [Collaborator Everywhere](#collaborator-everywhere)
5. [Discovery and attack surface](#discovery-and-attack-surface)
   [Crawler](#crawler) · [Content discovery](#content-discovery) · [Param Miner (hidden inputs)](#param-miner-hidden-inputs) · [API import (OpenAPI, Swagger, HAR, Postman, GraphQL)](#api-import-openapi-swagger-har-postman-graphql) · [API security workbench](#api-security-workbench) · [JS Miner](#js-miner) · [Components and CVEs](#components-and-cves)
6. [Findings and evidence](#findings-and-evidence)
   [Passive checks, findings and reports](#passive-checks-findings-and-reports) · [Verification, suppression and retest](#verification-suppression-and-retest) · [Highlighter & Extractor](#highlighter--extractor) · [Organizer (structured investigation)](#organizer-structured-investigation) · [Notes](#notes) · [Logger (traffic observability)](#logger-traffic-observability)
7. [AI agents](#ai-agents)
   [AI agents (MCP)](#ai-agents-mcp) · [Approvals and agent policy](#approvals-and-agent-policy)
8. [Modules, workflows and extensions](#modules-workflows-and-extensions)
   [Modules](#modules) · [Workflows](#workflows) · [Playbooks](#playbooks) · [Extensions (WebAssembly)](#extensions-webassembly)
9. [Desktop app](#desktop-app)
10. [Architecture](#architecture)

## Getting started

A project is a directory; one daemon per project owns all state; the CLI, the desktop app and the MCP server are its clients. A computer runs one daemon at a time ([One server per computer](#one-server-per-computer)).

### First steps

```
export OXYTALON_PROJECT=~/engagements/acme      # or pass --project
oxytalon init                                   # a project is a directory
oxytalon status                                 # starts the daemon if none is running
oxytalon engagement new --name acme --allow '*.acme.test' --deny admin.acme.test
oxytalon scope check https://www.acme.test/login   # per resolved address: allow or deny, and why
oxytalon scope set-working --allow api.acme.test   # narrow focus; can never widen the engagement
oxytalon browser --url https://www.acme.test/   # a managed browser: throwaway profile, proxy and certificates set up
oxytalon proxy start                            # or run the proxy yourself: HTTP proxy, CONNECT and SOCKS5 on 127.0.0.1:8080
oxytalon ca export --out ca.pem                 # trust this CA in the client you test with
curl -x http://127.0.0.1:8080 --cacert ca.pem https://www.acme.test/
oxytalon events tail                            # live events, one JSON object per line
oxytalon flows query 'status>=500'              # captured flows (see Flows below)
oxytalon audit --verify                         # the engagement record, hash chain checked
oxytalon stop
```

### One server per computer

Only one OxyTalon server (the daemon) runs on a computer at a time, whoever starts it: you, the desktop app, or an AI agent through MCP or a shell. So the desktop app and an agent cannot end up at different servers without anybody noticing.

- **A second project is refused** while a server runs. The error names the project it is for. Use that one, or stop it first with `oxytalon --project DIR stop`.
- **A command that names no project**, outside a project's directory, reaches the server that runs and says so on stderr. `stop`, `init` and `daemon` never do that.
- **The desktop app** opens the project whose server runs, and otherwise the one that was open last. The window's title and the status name the project. When another project's server runs, it offers to open that one, or to stop it and open yours.
- A server that crashed or was killed blocks nothing. `--oneshot` commands are not servers and always work.
- **Several servers on purpose**, for example a team's: set `OXYTALON_SEVERAL_SERVERS=1` in the environment of the servers and of the clients on that computer.
- Servers of older versions are not noticed. Stop them once after an update, and let agents start the new version. Versions with the same first number work together meanwhile ([Compatibility](RELEASES.md#compatibility)).


### Scope

Three layers; a target must pass every layer that is present.

1. **System:** `/etc/oxytalon/scope.json`, owned by an administrator. No flag, environment variable or API call can move or override it. Present but unreadable means all traffic is refused.
   The daemon re-reads this file every 2 seconds, so an administrator's change applies without a restart.
2. **Engagement:** set when an engagement opens, then locked (SQLite triggers refuse edits). Widening it means opening a new engagement, which is logged.
3. **Working:** the tester's day-to-day focus inside the engagement. Freely editable.

Inside a layer, deny beats allow and anything not allowed is refused. Loopback, private, link-local (cloud metadata), CGNAT and similar ranges are refused unless an allow rule names them by `cidr`, so a host name that resolves (or rebinds) to `127.0.0.1` or `169.254.169.254` is refused. IPv4-mapped, NAT64 and 6to4 forms are judged by the IPv4 address inside.

A proxied request that scope refuses is recorded as a flow with its request line only (for HTTP/2, the pseudo-headers): its other headers and its body are never stored. Traffic that reaches the proxy by accident, such as a local program that talks to the port the proxy listens on, often carries that program's own credentials.

Scope file format (`--scope-file`, `-` for stdin):

```json
{
  "allow": [
    { "host": "*.acme.test" },
    { "cidr": "10.20.0.0/16", "ports": ["443", "8000-8100"] }
  ],
  "deny": [
    { "host": "admin.acme.test" },
    { "host": "www.acme.test", "path": "/logout" }
  ]
}
```

**In the desktop app.** The Project view shows the three layers. The working scope is edited in place (allow and deny rules with host pattern, cidr, ports and path; each row's error is shown as you type, as the daemon would report it) and set with **Apply** or removed with **Clear**; it can only narrow the engagement. **New engagement…** opens a dialog with a name and rules, prefilled from the current engagement, and lists the change before **Open engagement**. **Check a URL** shows the decision for each resolved address and which layer decided. In History and the Site map, a flow's or host's context menu, and the detail of a flow that scope refused, offer what fits: **Add host to working scope** when the engagement allows the host, otherwise **New engagement with this host added…** (the same dialog, prefilled; nothing changes until you confirm). Scope is never widened without that confirmation. Screenshots: `docs/screenshots/desktop/project-scope.png`, `history-scope-menu.png`, `scope-new-engagement.png`.

#### Scope for lab platforms

Training platforms such as the PortSwigger Web Security Academy give every lab its own random host (`0ac5004f03a1d2e8.web-security-academy.net`). Open one engagement for the platform once, then narrow the working scope to each lab:

```
oxytalon engagement new --name academy --allow '*.web-security-academy.net' --allow '*.exploit-server.net'
oxytalon scope set-working --allow 0ac5004f03a1d2e8.web-security-academy.net   # per lab
```

In the desktop app, right-click the lab's first flow and choose **Add host to working scope**. A host outside the engagement (a CDN the lab loads, say) is refused and recorded; **New engagement with this host added…** (or with `*.parent` added) widens only after you confirm, and the new engagement is in the audit log.

### Managed browser

`oxytalon browser` (or **Open browser** on the desktop app's Project view) starts a Chromium-family browser that is ready to test with: its traffic goes through the project's proxy and the proxy's certificates are accepted, with no setup and nothing changed on your machine outside one temporary directory.

> **Not a hardened everyday browser.** The managed browser is made to be quiet and to show you everything a target does. For that, Safe Browsing, component updates and other background services are off, and the certificates of your project are accepted. A throwaway profile keeps your own passwords and history out of it, but a page that breaks out of Chromium's sandbox runs as you, with all your files. Use it for targets only, keep the browser itself up to date, and use [the isolated browser](#isolated-browser) for targets that may attack you.

```
oxytalon browser                                  # returns once the browser runs
oxytalon browser --url https://www.acme.test/ --wait   # waits, then deletes the profile
oxytalon browser --browser "/opt/thorium/thorium"     # or OXYTALON_BROWSER=...
oxytalon browser --browser-arg=--auto-open-devtools-for-tabs
oxytalon browser --no-link                        # no DevTools link (see Link below)
oxytalon browser --isolated                       # for a hostile target (Linux; see Isolated browser)
oxytalon browser --flow 1234                      # send a recorded request again, live in the browser
oxytalon browser --flow 1234 --response           # show the recorded response; nothing is sent
oxytalon browser --replay login --browser-session # a Replay request, with the browser's own cookies
```

- **Browser.** Google Chrome, Chromium, Microsoft Edge or Brave, in that order, from their standard locations: `/Applications/*.app` and `~/Applications` on macOS; `%ProgramFiles%`, `%ProgramFiles(x86)%` and `%LOCALAPPDATA%` on Windows; `PATH`, `/usr/bin`, `/opt/google/chrome`, `/opt/microsoft/msedge`, `/opt/brave.com/brave` and `/snap/bin` on Linux. `--browser PATH` (or a name on `PATH`) and `$OXYTALON_BROWSER` override it. If none is found, the error lists every place it looked.
- **Proxy.** If the project's proxy is running, the browser uses it. If not, it is started on a free loopback port (`127.0.0.1:0`; never 8080, which other local software may use). The browser gets `--proxy-server` and `--proxy-bypass-list=<-loopback>`, so `localhost` and `127.0.0.1` go through the proxy too, and scope applies to everything it sends. QUIC is off and WebRTC may not send UDP around the proxy. The address comes from the daemon (`ProxyStatus`/`StartProxy`); a proxy that is not on this machine's loopback is refused. The browser runs where the client runs, so with a remote daemon (`--remote`) the reported address is the remote host's: the browser then forwards a local loopback port to it over ssh itself and uses only that forward's local end (see [Remote daemon](#remote-daemon-hostingervps)).
- **Profile.** Every launch gets a fresh `--user-data-dir` in the system temp directory (`oxytalon-browser-*`, owner-only on Unix; for a snap browser `~/snap/<name>/common/oxytalon`, since snaps have a private `/tmp`). It is deleted when the browser exits. What a crash or a `--no-link` launch without `--wait` leaves behind, the next `oxytalon browser` deletes, once the browser has exited (judged by Chromium's own profile lock). Only directories with OxyTalon's marker file are ever deleted. Your own profiles, browser settings, system proxy settings and trust stores (Windows, macOS Keychain, NSS) are never touched.
- **Certificates.** The browser is started with `--ignore-certificate-errors-spki-list=<hash>`, where the hash is the SHA-256 of the public key that every leaf certificate of this project carries (`CaCertificate.leaf_spki_sha256`; the key is created with the project CA and encrypted in the project as the CA's own key is). Chromium then accepts a certificate only if the server presents one with that key, and the TLS handshake proves the server holds its private key, which exists only in the project. Nothing else is trusted more than before: other sites get normal certificate checks, and nothing is installed anywhere. The browser shows its own bar, "You are using an unsupported command-line flag: --ignore-certificate-errors-spki-list", so the exception stays visible. The CA's key is deliberately not used: Chromium compares the list with every certificate the server sends, and the CA certificate is public, so any server could append it to its chain and pass (checked with Chromium 156 and in `crates/oxytalon/tests/browser.rs`).
- **Quiet.** First-run pages, default-browser checks, sync, sign-in, component and extension updates, Safe Browsing, metrics and crash uploads, translate, search suggestions, password leak checks, network-time queries, network prediction and similar background traffic are turned off by switches and by preferences written into the new profile. Each is listed with its reason in `crates/browser/src/args.rs` (`QUIET_FLAGS`) and `crates/browser/src/profile.rs` (`PREFERENCES`).
- **Link.** OxyTalon keeps a DevTools connection to the browser, so that it can tell which of the browser's requests a captured flow is. It is a private pipe between two processes, never a TCP port, so nothing else on the machine can connect to it; the browser's own developer tools (F12) work at the same time. Over the link every http and https request gets a label, a header (`X-OxyTalon-Page`) that the project's proxy takes out as the request arrives: no target sees it, and it is not in History. Requests to hosts under TLS pass-through, which the proxy does not read, get no label. Two things differ from an unlinked browser: labelled requests go out with their headers in another order than Chrome's own, which a site that fingerprints browsers can notice, and each request takes about a millisecond longer. `--no-link` starts the browser without the link.
- **Which code sent it.** Over the link the browser also tells what in the page made each request, and OxyTalon keeps it with the flow: the JavaScript function with its file, line and the calls that led to it (also from before an `await` or a timer), or the line of HTML, or the browser itself; the page's address; and the number of the tab. A redirect, a CORS preflight and a WebSocket name the code behind them. `oxytalon flows show ID` prints it, and flows can be searched by it: `oxytalon flows query 'sent_by~sign AND tab=2'`, `page:https://shop.example.test/*`. MCP's `flows_query` and `flow_get` give it to agents, and the Logger has columns for it. A page chooses its own function and file names, so read them as something the target says. Long texts are cut, and what is kept with a flow is never replaced. Requests the browser answers from its cache are no flows.
- **The code itself.** In the desktop, History has the columns **Sent by** and **Tab** (right-click the header to show them), which fill in while you browse, and a flow of a linked browser has **Sent by** beside **Response**: the calls that led to the request and, for the call you pick, the script around it with the place of the call marked. Minified script is laid out in lines, as in Pretty; **As served** shows it as it came. **Open flow** goes to the answer the script is from, **Show in JS Miner** to what was found in it. `oxytalon flows source ID [--frame N] [--lines N] [--as-served]` prints the same, MCP has it as `flow_source_code`. The code is read from the recorded traffic and nothing is fetched for it: a script the browser had in its cache, or one out of scope, is said to be missing. Of several answers with one address it takes the last before the request.
- **Risky page code, live.** While you browse, the browser tells when a page takes text from outside it (a parameter, the fragment, `window.name`, the referrer, a web message, storage) and makes markup, code or an address of it: `innerHTML`, `document.write`, `eval`, a link, `location` and the like. The desktop's **Browser** view lists each place once, the newest first, with the text, the calls behind it and the script around the call. These are leads, not findings: nothing was planted or tried. **DOM scan this page…** opens a [DOM scan](#dom-security) with the page filled in, which confirms it or not. Text from storage is never kept, only its key, because storage holds sessions and tokens. `oxytalon dom leads [--source S] [--sink S] [--text T] [--tab N]` lists the same, `dom lead-code ID` prints the script, `dom clear-leads` forgets them all; MCP has `dom_leads_list`, and project search finds them (kind `lead`). At most 10,000 are kept. Values shorter than two characters, cookies, and text a page changed before using it are not recognised.

![History with the code that sent a request](screenshots/desktop/history-sent-by.png)

![Leads from the pages visited, with the script behind one](screenshots/desktop/browser-leads.png)

- **What an open page holds.** **Page state** in the **Browser** view shows the page you have open in the managed browser as it is now: its `localStorage` and `sessionStorage`, its cookies with what protects them (`HttpOnly`, `Secure`, `SameSite`), and its console. Values are hidden until you click one, and then you can copy it or send it to the Decoder. Of the console you see what matters for a security test: secrets that were logged (hidden themselves), internal and test addresses, what CSP, CORS or mixed-content rules blocked, errors, and signs of a development build. The same message is listed once with a count, and **Show every message** lists the rest. Nothing of this is kept: no value, message or cookie goes into the project, its log or its audit log. `oxytalon dom page-state [--tab N] [--all-console]` lists it, `dom page-value NAME` prints one value; MCP has `dom_page_state`, which never gives a value. At most 1,000 entries and the last 300 console messages are shown. A browser opened with `--no-link` cannot be read, and IndexedDB is not.

![A page's storage and cookies with their values hidden, and its console](screenshots/desktop/browser-page-state.png)

- **Pause before a request.** **Pauses** in the **Browser** view stops a page of the managed browser just before its script sends a request with a text you choose in its address. Nothing is sent until you press **Continue** (or the resume button Chrome shows in the page). Meanwhile you read what each call holds: the body before it is signed or encrypted, the key, the token. To stop earlier, choose a call further down beside **Sent by** in History and press **Pause here next time**. A pause works once, unless you press **Each time**, and is gone when the browser closes. It works for `fetch` and XHR; for a worker, pause at a place in its code. Values may be keys and logins, so they are not saved in the project, its log or its audit log. `oxytalon dom pause --request /api/orders`, `--at URL:LINE:COLUMN` or `--flow ID [--frame N]`, then `dom pauses`, `dom paused-values` and `dom continue`. Agents see where pages stop (`dom_pauses_list`); they can't pause or continue one, or read its values.

![A page paused before a request, with the values its code holds](screenshots/desktop/browser-pauses.png)

- **Open a message live.** The Render tab is a picture; this opens the real page. In the desktop, right-click a flow in History and choose **Open in browser**, or press **Browser** above a Replay request. **Send this request** sends its method, headers and body as they are and shows the answer as a page, so its scripts run and you can click on; **with the browser's cookies** uses the cookies the browser holds for that site instead of the request's. **Show this response** shows the recorded answer without sending the request. Either way, what the page itself loads goes to the target through the proxy, under scope, as in any browsing. **Copy link** gives the address (`--print-link` on the command line) for a browser that uses the project's proxy: it is good for ten minutes. The request is sent through the proxy, so it is checked against scope and recorded. Opening messages is for people; agents have no tool for it.

![The menu that opens a Replay request or its response in the browser](screenshots/desktop/replay-open-in-browser.png)

- **Who holds the link.** A browser on such a pipe closes when the pipe does. Without `--wait`, and in the desktop app, a small background process (`oxytalon browser --hold`) therefore keeps it, so the browser stays open when the command returns or the app closes. That process deletes the profile and ends when the browser exits; ending it closes the browser.
- **Audit.** Every launch is written to the audit log as `browser.launch` (browser, proxy, profile, URL, process id, whether it is linked, what isolates it), through the `RecordBrowserLaunch` call. The daemon cannot see a browser on the client's machine, so this records what the client reports. If the record cannot be written, the browser is closed. A proxy started for the browser is audited as `proxy.start` as usual.
- `--browser-arg` adds a switch after OxyTalon's (for example `--headless=new`). Switches for the profile, the proxy, certificates or the link (`--user-data-dir`, `--proxy-*`, `--no-proxy-server`, `--ignore-certificate-errors*`, `--remote-debugging-pipe`) are refused.

Output (JSON envelope) names the browser, its process id, the profile directory, the proxy address, whether the proxy was started for it and whether the browser is linked; with `--wait`, also the exit code and whether the profile was deleted.

Known gaps: a few background requests still reach the proxy and are refused by scope (and stored without headers, like any refused request): with Chromium 156, `accounts.google.com` account checks and an `update.googleapis.com` component check at start-up. Edge and Brave may have background services of their own that these switches do not cover (not measured). Browsers are found only in standard locations (no registry or Launch Services lookup; use `--browser`). Firefox is not supported yet (it would need the CA in the throwaway profile's own certificate database, which trusts the CA rather than one key). With `--no-link` and without `--wait`, a profile stays in the temp directory until the next launch.

### Isolated browser

For a target you expect to attack your browser (malware, a phishing kit, a compromised site), open the managed browser isolated:

```
oxytalon browser --isolated
oxytalon browser --isolated --url https://hostile.example.test/
```

In the desktop app, tick **Isolated, for hostile targets** beside **Open browser** on the Project view; it stays ticked until you change it, and also counts for **Open in browser**. Linux only, for now.

Chromium keeps its own sandbox, and the operating system puts a second wall around the whole browser. A page then has to break through both, and even one that has taken over the browser completely finds this:

| | Managed browser | Isolated browser |
| --- | --- | --- |
| Your files and home directory, SSH keys, this project | readable and writable to the browser | not there |
| The file system | as you see it | the system's programs, read-only; its own profile and an empty `/tmp`, both gone when it closes |
| Network | everything your machine reaches, once a page is out of Chromium's sandbox | the project's proxy and nothing else, so scope holds for the whole browser |
| Services on your machine (`127.0.0.1`, the desktop's own bus) | reachable | reachable through the proxy only, so only when they are in scope |
| Your other programs | visible | not visible |
| Environment variables (tokens in your shell) | inherited | not passed on |

**It fails closed.** Where the second wall cannot be built, no browser starts, and the message says what is missing. Switches that weaken Chromium's own sandbox (`--no-sandbox`, `--single-process` and the like) are refused, and so is running as root. The launch is audited with `isolation: bubblewrap`, and the desktop's list of running browsers says **isolated**.

**What you need.** The package `bubblewrap` (`apt install bubblewrap`; dnf, pacman and zypper use the same name) and a Chromium-family browser from an ordinary package. A browser from Snap, which is what Ubuntu installs as Chromium, cannot run inside: install Google Chrome, Edge or Brave as a `.deb`.

On **Ubuntu 23.10 and later**, AppArmor does not let the browser inside build its own sandbox, so it does not start. This profile allows it:

```
sudo tee /etc/apparmor.d/bwrap >/dev/null <<'EOF'
abi <abi/4.0>,
include <tunables/global>
profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
}
EOF
sudo apparmor_parser -r /etc/apparmor.d/bwrap
```

It has a price: any program can then use `bwrap` to get the user namespaces that Ubuntu restricts, which attacks on the kernel often need. To undo it, run `sudo apparmor_parser -R /etc/apparmor.d/bwrap` and delete the file.

**What differs in use.** Downloads work but are gone when the browser closes, because the browser has nowhere else to put them; the response is in History. Pages cannot open or upload your files. Drawing is done without the graphics card, so heavy pages are slower. `--isolated` with `--flow` or `--replay` always opens a new browser, never one that is already open. The browser is either linked or waited for: `--no-link` needs `--wait`.

**What it does not stop.**

- A flaw in the Linux kernel. Both walls are the kernel's, so for a target worth such an exploit use a virtual machine.
- On **X11**, every program that draws on your screen can read the keys you type and take pictures of other windows, an isolated browser included. OxyTalon says so when it opens one. Wayland does not have this problem, and is used when your session has it.
- What you do with a page: text you copy out of it, or a password you type into it.
- The target seeing you. The proxy sends from your address; isolation is not anonymity.
- Everything else that reads the target's answers. The daemon and the desktop app parse hostile responses outside this wall, and the Render tab, the crawler and the DOM scan run headless browsers with Chromium's own sandbox only.

**Windows and macOS.** `--isolated` is refused there, because a wall that only looks like one is worse than none.

- On Windows, a browser at low integrity runs, but still reads all your files; it only cannot change them. Everything tried that does hide them (a restricted token, the limits of a job object) stopped Chrome from starting or from loading pages. Running it under a separate Windows account was not tested.
- On macOS nothing has been tested yet.

There, and whenever you want more than two walls, use a virtual machine that you can throw away: run OxyTalon and its browser in it, with no shared folders and no shared clipboard. On Windows Pro and Enterprise, Windows Sandbox is such a machine. A [remote project](#remote-daemon-hostingervps) on a separate host keeps the project away from you, but its browser still runs on your own machine.

### Remote daemon (Hostinger/VPS)

The daemon can run on a VPS (a Hostinger KVM VPS, any Linux server you can ssh into) and be driven from a Windows, Linux or macOS laptop. Traffic to targets then leaves from the VPS's address. Nothing new listens on the VPS: the client runs your ssh client and speaks the API over it, to the daemon's Unix socket.

```
oxytalon --remote ssh://me@vps.example.com/home/me/acme init     # creates the project on the VPS
export OXYTALON_REMOTE=ssh://me@vps.example.com/home/me/acme     # or pass --remote every time
oxytalon status                                  # starts the daemon on the VPS (over ssh) if none runs
oxytalon engagement new --name acme --allow '*.acme.test'
oxytalon proxy forward                           # local port -> the proxy on the VPS (Ctrl-C ends it)
oxytalon browser --url https://www.acme.test/    # a managed browser here, through its own forward
oxytalon flows query 'status>=500'
oxytalon --remote ssh://me@vps.example.com/home/me/acme mcp --agent-name claude   # MCP works the same
```

**On the VPS.** Install the `oxytalon` binary (build it with `cargo build --release`, there or on a machine with the same OS and architecture, and copy `target/release/oxytalon`), for example to `/usr/local/bin`. If it is somewhere that non-interactive ssh sessions do not have on their `PATH` (`~/.cargo/bin` usually is not, since `.bashrc` stops early for them), pass `--remote-bin /home/me/.cargo/bin/oxytalon` (or `OXYTALON_REMOTE_BIN`). Create the project with `--remote ... init` as above or with `oxytalon --project ~/acme init` on the VPS. The standard OpenSSH server settings work: `AllowStreamLocalForwarding` (for the API) and `AllowTcpForwarding` (for the proxy forward) are on by default; `DisableForwarding yes` turns both off. The daemon keeps running after the ssh session ends; on a system where logind is set to kill a user's processes at logout (`KillUserProcesses=yes`, not the default on Debian or Ubuntu), run `loginctl enable-linger me` once. The system scope file is the VPS's (`/etc/oxytalon/scope.json`), and so are the daemon log (`run/daemon.log` in the project) and all project files.

**Keys.** OxyTalon runs ssh with `BatchMode=yes`: it never asks for a password, a key passphrase or a host key confirmation, inside the CLI or the desktop app. So:

- Use a key: `ssh-keygen -t ed25519`, then `ssh-copy-id me@vps.example.com` (Windows: append `~\.ssh\id_ed25519.pub` to `~/.ssh/authorized_keys` on the VPS). A key with a passphrase must be loaded into an agent (`ssh-add`; on Windows start the `ssh-agent` service once: `Get-Service ssh-agent | Set-Service -StartupType Automatic; Start-Service ssh-agent`).
- Accept the host key once yourself: `ssh me@vps.example.com` in a terminal, check the fingerprint (the VPS console shows it with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`), answer yes. Until then OxyTalon refuses the host ("not in known_hosts yet"), and a changed key is refused with a warning.
- Everything else comes from your `~/.ssh/config`, so a host alias works:

  ```
  Host oxy-vps
    HostName 203.0.113.10
    User me
    IdentityFile ~/.ssh/id_ed25519
  ```

  and then `--remote ssh://oxy-vps/home/me/acme`.

**The URL** is `ssh://[user@]host[:port]/absolute/project/path`. User and port given in the URL are passed to ssh (`-l`, `-p`); left out, your ssh config decides. Spaces in the path can be written as `%20` (the canonical form) or as is. A path with `:` is refused (ssh cannot forward to such a socket). Passwords in the URL are refused. `--remote` and `--project` exclude each other (on the command line either one wins over the other's environment variable).

**Commands.** Every command works with `--remote`, including `mcp`, `events tail`, `flows tail` and the `--raw` forms, except: `daemon` (it runs only on the machine that holds the project; any other command starts it over ssh, `--no-start` refuses), `--oneshot` (the engine would run on this machine), and `bridge` (internal). `init` and the daemon start run `oxytalon --json --project P init|status` on the VPS over ssh. Files you name in commands (`--scope-file`, `--raw FILE`, `ca export --out`, `report --out`) are on your machine. Errors say what failed: ssh missing, authentication, unknown or changed host key, cannot reach the server, remote binary not found, project missing, no daemon.

**ssh client.** `ssh` (`ssh.exe` on Windows) on `PATH`, or `--ssh PATH` / `OXYTALON_SSH`. With OpenSSH 9.4 or newer (for example Ubuntu 24.04's 9.6, or the 9.5 measured on GitHub's Windows runner) the control channel is `ssh -W /home/me/acme/run/daemon.sock host`. Older clients (Ubuntu 22.04's 8.9, Debian 12's 9.2) accept `-W` with a socket path but silently forward nothing, so for them OxyTalon runs `oxytalon --project P bridge` on the VPS instead, which joins ssh's standard input and output to the same socket (it needs the remote binary, like the daemon start). `--ssh-mode stdio-forward|bridge` (`OXYTALON_SSH_MODE`) overrides the choice. Each command opens one ssh connection, so connection sharing (`ControlMaster auto`, `ControlPersist 5m` in your ssh config; not on Windows) makes commands faster.

**Desktop app.** `oxytalon-desktop --remote ssh://oxy-vps/home/me/acme [--remote-bin PATH]`, `OXYTALON_REMOTE`, or the Project view's **Remote (ssh)** field with **Open remote project** (and an optional "oxytalon there" path; recent remote projects are listed and the last one opened is reopened on start). The app starts the daemon over ssh like the CLI, reconnects every 3 seconds when the connection drops, and stops retrying (until **Retry**) when ssh refuses the login or the host key, so it does not hammer the server. It never touches files on the VPS: everything, the CA certificate included, comes over the API. `OXYTALON_SSH` and `OXYTALON_SSH_MODE` apply as for the CLI.

**Proxy.** The proxy runs on the VPS, normally on its loopback. `oxytalon proxy forward` starts it there if needed (on `127.0.0.1:0`), runs `ssh -N -L 127.0.0.1:<free local port>:<remote proxy> host`, prints the local address and keeps the forward open until Ctrl-C (or SIGTERM). `--listen 127.0.0.1:18080` picks the local port; only loopback is accepted. Point any client at it:

```
oxytalon ca export --out ca.pem
curl -x http://127.0.0.1:18080 --cacert ca.pem https://www.acme.test/
```

The manual equivalent: `oxytalon proxy status` shows the proxy's address on the VPS, for example `127.0.0.1:41234`, then `ssh -N -L 127.0.0.1:18080:127.0.0.1:41234 me@vps.example.com`. Do not start the proxy with `--allow-remote` on a VPS to reach it directly: anyone on the internet could then send traffic through it.

**Browser.** `oxytalon --remote URL browser` (and **Open browser** in the desktop app) does the forward itself: it forwards a free local loopback port to the remote proxy, points the managed browser at that local end, and closes the forward when the browser exits. The CLI therefore waits for the browser (`--wait` is implied). The browser trusts only the project's leaf key, as for a local daemon. A proxy address the daemon reports is never used directly.

**What is trusted.**

- **Access control is the remote socket's permission.** `run/daemon.sock` is mode 0600 in a 0700 directory, so only the Unix user that runs the daemon (and root) can open it. Over ssh that means: **anyone who can log in over ssh as that user is the project owner**, with every right a local user has (scope within the system scope, sending traffic from the VPS, the CA key's use, approvals). Protect that account like the project: keys only, no shared logins; use one Unix user per tester or per project when several people share a VPS.
- **The VPS and whoever administers it** can read everything: the project database with all captured traffic, the CA and leaf keys. That includes root on the VPS and the hosting provider. Keep engagements whose data must not leave your control off rented machines.
- **Host verification is ssh's**: OxyTalon never sets `StrictHostKeyChecking=no` and never accepts a key itself. If your ssh config turns checking off for the host, that is honoured, so do not.
- **Attribution.** Calls that arrive over ssh are recorded as `user:NAME@remote` (agents: `agent:NAME@remote`), NAME being the daemon's user. The client declares it (in its gRPC user agent), so like the agent name it is attribution for the record, not a security boundary.
- **The forwarded proxy port** is a loopback TCP port on your machine; any local user there can use it while the forward runs, exactly as with a local proxy on `127.0.0.1`. The API itself has no local port: it runs over ssh's standard input and output.
- ssh is run directly with an argument list, never through a shell on your machine; the remote commands (`init`, `status`, `bridge`) are quoted for the remote shell.

Known gaps: one ssh login per CLI command (use `ControlMaster`); a client killed with SIGKILL (or a crashed desktop app) leaves its `ssh -L` forward running until ssh notices; on the bridge path the daemon is reached through one more process per connection; Windows CI checks only argument building and a failed connection (no sshd there); the VPS's binary must match its OS (no installer, no version check between client and daemon).

### Windows notes

The commands are the same; use `$env:OXYTALON_PROJECT = "$HOME\engagements\acme"` (PowerShell) or `--project`. Differences:

- The control channel is a named pipe, `\\.\pipe\oxytalon-<hash>`, one per project (16 hex digits of the SHA-256 of the canonical project path). Remote (SMB) clients are rejected, and a daemon refuses to start if another process already holds the name.
- `oxytalon status` (or any command) starts the daemon detached: no console, no window, and closing the terminal does not stop it. Stop it with `oxytalon stop`. A daemon run in the foreground (`oxytalon daemon`) stops on Ctrl-C, Ctrl-Break or when its console closes. The daemon inherits only its log file, never the command's output, so piping or capturing the command that starts it (`oxytalon status | findstr pid`, `$s = oxytalon status`, an agent reading the output) returns as soon as the command is done.
- **Who can reach the daemon.** Every instance of the pipe is created with an explicit security descriptor: owned by the user who started the daemon, with a protected DACL that grants that user and SYSTEM full access and nobody else anything (`O:<your SID>D:P(A;;FA;;;<your SID>)(A;;FA;;;SY)`). Other local users cannot open it at all, not even read-only (Windows' default pipe security let Everyone open it for reading and hold instances open). Administrators are not listed. (On Unix root can connect; on Windows an administrator can still take ownership of the pipe or debug the daemon, but gets no access by default.) You yourself, elevated or not, always can.
- **Pipe squatting.** If another local user creates the project's pipe name before your daemon starts, the daemon refuses to start, and the CLI, the desktop app and the MCP server refuse to talk to that pipe: on every connection the client checks that the pipe is owned by you and, where Windows lets it read the server process's token, that the server process runs as you. Otherwise it fails with `permission_denied` (exit code 1) and a message naming the squatting risk, and it does not try to start a daemon.
- **Project files.** On Unix the project directory and `run/` are mode 0700. On Windows the project directory and `run/` get a protected owner-only DACL (you and SYSTEM, inherited by everything inside: the database, blobs, the daemon log) when they are created, wherever the project lives. A project created by an earlier version, or whose ACL was widened, is tightened when its daemon (or a `--oneshot` command) starts; `run/daemon.log` records each change with the old and new ACL. The project should be on a file system with ACLs (NTFS or ReFS).
- The system scope file is `C:\ProgramData\OxyTalon\scope.json`.

## Proxy and traffic

Capture, search, intercept and rewrite traffic.

### Flows

Every captured request and its response is a *flow*. Heads and metadata live in `project.db`; bodies live in `blobs/`, named by SHA-256, LZ4-compressed, stored once however often they occur, and checked against their name on every read. In an [encrypted project](#encrypted-projects) the heads and metadata are in `data.db`, and the names of the bodies say nothing about what they hold.

```
oxytalon flows query 'host:api.acme.test AND status>=500 AND resp.body~"stack trace"'
oxytalon flows query --limit 20 --after 1234     # page on: newest first, ids below 1234
oxytalon flows show 1234                          # metadata, heads and bodies, each cut at 64 KiB
oxytalon flows show 1234 --raw response | file -    # exactly the captured bytes
oxytalon flows source 1234               # the code that sent it (managed browser)
oxytalon flows grep password --filter 'host:app.test' -C 1   # matches in stored flows, with context
oxytalon flows grep -E 'name="csrf" value="([^"]+)"' -g 1 --id 1234   # pull out a capture group
oxytalon flows reflections 1234                   # where the request's values come back in the response
oxytalon flows tail 'status>=500'                 # matching new flows, one JSON object per line
oxytalon flows mark 41 42 --highlight red --comment "IDOR?"   # --highlight none / --comment "" clears
oxytalon flows query --header X-Powered-By --header req:Authorization   # header values per flow (up to 8)
oxytalon flows query --sort length 'host:app.test'   # largest first, over all traffic; --ascending for smallest first
```

**Highlights and comments.** `flows mark` (MCP `flows_mark`, API `MarkFlows`, History's right-click menu) colours flows (red, orange, yellow, green, cyan, blue, pink, magenta, gray or `#rrggbb`) and puts a comment on them. Both are stored in the project, audited as `flows.mark`, shown in History and found with `highlight:red` or `comment~csrf`.

**In the desktop History.** Click a column's header to sort by it, over all recorded traffic and not only the rows on screen: text from A and numbers from the largest, a second click reverses the order, a third goes back to newest first (extension columns cannot be sorted). Right-click the header to choose columns: besides the defaults (id, method, host, path, status, length, title, comment, time, ms, origin, version) there are MIME type, extension, query parameter count, TTFB, what sent it, identity, test case, job, request type and length, the response's `Server` and `Location`, the cookies it sets, IP and TLS. Page titles are kept for flows recorded from this version on. New flows show as they arrive only while the list is at its live end (top when newest first, bottom when oldest first); scrolled elsewhere, the view stays put and **↑ N new** jumps to them. A row's right-click menu adds **Copy URL**, **Copy as curl command (bash)**, **Copy as** (Python `requests`, PowerShell 7, raw request or response), **Save raw to file…** (request, response or both, as captured), **Filter** (only or hide this host or path), **Highlight** (nine colours or any colour) and **Add comment…**. Ctrl+click and Shift+click (Ctrl+A for all loaded rows, Esc to clear) select several flows; their menu sends them to Replay or Comparer, copies them (up to 50) and highlights or comments them together. The header menu also adds **header columns** (`X-Powered-By`, `req:Authorization`; up to 8; ✕ removes one) and stays open while you tick columns or type; a click outside or Esc closes it. **Marked only** shows just the flows with a highlight or comment. Screenshots: `docs/screenshots/desktop/history-marks.png`, `history-bulk-menu.png`, `history-marked-only.png`.

Requests that scope refused are recorded too, with the reason, so nothing is lost. In the desktop History, **Hide out of scope** leaves them out. That covers things like a browser's background traffic before an engagement is open. The setting is remembered, and it is the same as adding `NOT error~"out of scope"` to the filter.

**Grep with context.** `flows grep` (MCP `flows_grep`, API `SearchFlowBodies`) finds a literal (case-insensitive unless `-s`, like `~`) or a regex (`-E`, Rust syntax on bytes, like `~~`) in the heads and bodies of flows named with `--id` or the newest ones a `--filter` selects (20 by default, at most 200), and returns each match with its part, byte offset, line and column and the bytes around it: `-b` bytes of context on each side (80 by default), `-C` whole lines (within the byte cap), `-g N` a capture group, so a token or a base64 blob deep in a large response comes back whole without paging by offset. Bodies are searched decoded (chunked, gzip, deflate, br, zstd undone) unless `--raw`; offsets are in the bytes searched, so `flows show --decoded` (MCP `flow_get` with `decoded` and `offset`) reads on from a match. `--part` narrows it (`request.head`, `response.body`, `bodies`, `heads`, ...). Up to 500 matches per call, counted up to 10 000, paged with `--skip`. Nothing is sent, stored or audited. In the desktop, every message editor's Find bar searches the flow on screen.

**Reflections.** `flows reflections ID` (MCP `flow_reflections`, API `FlowReflections`) finds where values of a request come back in its response: parameters, cookies, path values and headers, as sent, decoded, or escaped for HTML, a URL or JavaScript. Each place says which special characters (`<`, `"` and the like) came back as they were sent, which is where markup injection starts. Values under three characters (four for numbers) are left out, and so are headers every browser sends. At most 300 values and 1,000 places per flow, in the first 4 MiB of the decoded body. It only reads; nothing is sent. Replay marks them in the response ([Replay](#replay)).

**Named filters.** **Saved ▾** beside the filter field keeps the filter in use under a name; choose it there later, or write it in a filter: `#logins AND status=200`. These are the [Logger's saved views](#logger-traffic-observability), so both show the same list, and `flows query`, `tail` and `grep`, the site map and MCP's `flows_query` take the names too. A name that does not exist is an error. Interception and match-and-replace rules take no names. Saving and deleting are for people.

![Saving the filter in use under a name](screenshots/desktop/history-saved-filters.png)

`flows show` never returns unbounded output: each head and body is cut at `--max-bytes` (default 64 KiB) and says how many bytes it has and whether it was cut. `--raw` is the exception: it writes the whole message, as captured, and nothing else.

### Query language

The same filter language is used by the CLI, the API (`QueryFlows`, `Subscribe`), the desktop app and agents.

| Field | Meaning | Operators |
| --- | --- | --- |
| `id`, `port`, `status` | integers | `:` `=` `!=` `>` `>=` `<` `<=` |
| `host`, `scheme`, `content_type` | text, compared case-insensitively; `content_type` is the response media type (`application/json`) | `:` `=` `!=` `~` `!~` |
| `method`, `path`, `target`, `origin`, `ip`, `error` | text; `path` is the target before `?`; `origin` is `user:NAME`, `agent:NAME` or `system` | `:` `=` `!=` `~` `!~` |
| `component` | text, case-insensitive: what sent the flow (`proxy`, `replay`, `fuzz`, `race`, `active`, `template`, `crawl`, `discover`, `sequencer`, `access`, `compare`, `websocket`, `macro`, `import`) | `:` `=` `!=` `~` `!~` |
| `job` | integer: the job that sent it | `:` `=` `!=` `>` `>=` `<` `<=` |
| `identity`, `test` | text: the session profile or user it was sent as; its test case (`#7 1'`, a replay session, `login step 1`). See the [Logger](#logger-traffic-observability) | `:` `=` `!=` `~` `!~` |
| `highlight` | text, case-insensitive: the colour set with `flows mark` (`red` … `gray`, `#rrggbb`) | `:` `=` `!=` `~` `!~` |
| `comment`, `title` | text: the flow's comment; the `<title>` of an HTML response | `:` `=` `!=` `~` `!~` |
| `req.head`, `resp.head`, `req.body`, `resp.body` | bytes; bodies decoded (below) | `~` `!~` |
| `req.trailers`, `resp.trailers` | text, case-insensitive: HTTP/2 trailers, one `name: value` line each (`resp.trailers~"grpc-status: 7"`) | `:` `=` `!=` `~` `!~` |

- `:` is equality where `*` matches anything (`host:*.acme.test`); `=` is exact equality.
- `~` is "contains", case-insensitive (`path~admin`); `!~` and `!=` are the negations of `~` and `=`.
- Integer fields (`id`, `port`, `status`, `job`) take a list of values and inclusive ranges with `:`, `=` or `!=`: `id=4161-4164,4170,4200..4300` instead of a long chain of `id=… OR id=…`, `status!=300-399`. At most 1000 items in one list. The desktop's **Show in History** buttons write their filters this way.
- A missing value (no status, no response, no error) fails every comparison, so `status!=200` includes flows with no response.
- Combine with `AND`, `OR`, `NOT` and parentheses. `AND` binds tighter than `OR`; terms next to each other are ANDed. Keywords are upper case.
- Quote values with spaces or special characters: `resp.body~"stack trace"`, `target~"a \"quoted\" word"`.
- A bare word or quoted string is a full-text search over host, target, error, heads and text bodies (text-like content type, up to 1 MiB once decoded): `password`, `"internal server error"`. Use `req.body~` or `resp.body~` to search any body, binary included.
- Body and head searches use an SQLite FTS5 trigram index to narrow and then check the stored bytes, so results are exact.
- Bodies are searched **decoded**: chunked framing, then the `Content-Encoding` chain (`gzip`, `x-gzip`, `deflate`, `br`, `zstd`, `identity`), are undone, so `resp.body~password` finds the word in a gzip or brotli response. A coding that cannot be undone (unknown, or corrupt data) leaves the body searched as captured. Decoding is bounded: 10 MiB of output per step, at most 4 codings undone per message (a longer chain is left in place and noted), 40 MiB of decoding work per message. The raw bytes stay what is stored, shown and sent.
- Flows recorded before this existed are searched as captured until `oxytalon flows reindex` decodes them (in batches; safe to interrupt and run again).
- `component`, `job`, `identity` and `test` are set when a flow is stored. Intercept and rule filters see a request before that, so there only `component:proxy` (for proxied traffic) and `person` are known.
- A syntax error names its position: `invalid query at position 16: unknown field "hots"`.

### Hook pipeline

Every proxied request passes, before it is sent, and every response, before it reaches the client, through ordered stages: **match-and-replace**, then **intercept**. Scope is checked before the stages run and again on what they produce, as it is at that moment: no rule or edit can send a request to an out-of-scope host (a changed `Host` header, `:authority` or absolute-form target is refused with a 403 and recorded).

Stages see HTTP/1.x messages as the exact bytes (bodies as on the wire, chunked framing and content coding in place) and HTTP/2 messages as a rendered header block (`:method: GET` lines, pseudo-headers first) plus the DATA payload; an edited HTTP/2 head is parsed back into headers. Bodies a stage needs are buffered up to 10 MiB; a larger body is forwarded unmodified and the flow notes that it was not processed. When a stage changes a message, the flow keeps both: `flows show` lists the hooks that ran, and `--raw original-request` / `--raw original-response` give the message as received.

### Decoded views

`oxytalon flows show 12 --decoded` shows each body with chunked framing and content codings undone, and says what was undone (or left in place, and why: an unknown coding, corrupt data, a body cut at the capture limit, the 10 MiB decode limit). `flows show 12 --raw response --decoded > resp.txt` writes the original head followed by the decoded body. Nothing is decoded by default, and the stored bytes never change. The desktop app's flow view has a **Decoded** toggle next to Sent/Original.

### Match and replace

Rules are stored in the project and apply in order to every message of their direction:

```
oxytalon rules add --name ua --part header --header User-Agent --regex --match '^.*$' --replace 'oxytalon'
oxytalon rules add --name unhide --direction response --part body --match 'display:none' --replace '' \
    --update-content-length --filter 'host:*.acme.test'
oxytalon rules add --name drop-csp --direction response --part header-line --regex --match '(?i)^content-security-policy:.*' --replace ''
oxytalon rules list
oxytalon rules edit 2 --replace 'display:block'      # options not given keep their value
oxytalon rules disable 2 / enable 2 / move 3 1 / rm 3
```

**Encoded bodies.** A `body` rule on a message with chunked framing or a content coding (`gzip`, `deflate`, `br`, `zstd`) matches against the decoded body. When it changes it, the message is sent decoded: `Content-Encoding` (and on HTTP/1.x `Transfer-Encoding`) is removed and `Content-Length` set, and the flow's hook note says so (`body decoded (gzip) to apply rules, ...`). A message no rule changes is forwarded exactly as received. If the body cannot be fully decoded (unknown coding, corrupt or cut data), rules see the raw bytes as before and the note says why.

Parts: `start-line` (HTTP/2: each pseudo-header line), `header` (the value of `--header`), `header-line` (each `Name: value` line; replaced by nothing it is removed), `head` (the head without its final empty line; `--regex --match '$' --replace '\r\nX-Added: 1'` adds a header) and `body`. Patterns are literal unless `--regex` (`regex` crate syntax, linear time; `$1` and `${name}` in the replacement). `--filter` takes a flow query, evaluated on the message in flight. `--update-content-length` sets `Content-Length` to the new body length after a change.

**Decode, edit, encode again.** Instead of text, a rule can put its match through a chain of [transform tags](TRANSFORM.md) (`--transform`, repeated; `--group N` for one capture group). With `--restore` it is a round trip for applications that encode their API requests: the rules after it, extension hooks and Intercept see the plain text, and it is encoded again before the message is sent.

```
oxytalon rules add --name open --part param-value --regex --match '^eyJ[A-Za-z0-9+/]+={0,2}$' --transform d_base64 --restore
oxytalon rules add --name own --part body --regex --match '"d":"([^"]+)"' --group 1 \
    --transform 'workflow(app-open)' --restore --back 'workflow(app-close)'     # the application's own scheme
oxytalon rules test 1 --flow 42                       # what a rule does to a stored flow; nothing is sent
```

Intercept shows a decoded value inside the tags that encode it (`<@base64>{"role":"user"}</@base64>`). A value nobody changed goes out with the bytes it came with; a changed one is encoded, and `Content-Length` follows. What cannot be decoded is left alone with a note; an edited value that cannot be encoded again drops the message with the reason. `--back` names the encoding steps where the opposite is not known, as for `workflow(NAME)`, which runs a saved workflow that neither sends nor runs commands. WebSocket rules take no transform, and rules do not run on Replay sends (write the tags there). In the desktop app: **Transform** and **Test** in the rule dialog.

### Intercept

Off when the daemon starts. When on, matching requests (and with `--responses`, responses) wait in a queue until someone forwards or drops them, from the CLI, the desktop app or an agent; every client sees the queue live through `InterceptHeld` and `InterceptReleased` events. Holding one message never blocks other connections or other HTTP/2 streams.

```
oxytalon intercept on 'host:api.acme.test AND method:POST' [--responses] [--websockets]
oxytalon intercept list                               # held messages, oldest first
oxytalon intercept show 7 --raw > req.txt             # exactly the bytes that would be sent
oxytalon intercept forward 7                          # unchanged
oxytalon intercept forward 7 --raw req.txt --update-content-length   # edited (`-` reads stdin)
oxytalon intercept show 7 --raw --decoded > resp.txt  # head as held, body decoded (gzip, br, ... undone)
oxytalon intercept forward 7 --raw resp.txt --decoded # sent without Content-Encoding, Content-Length set
oxytalon intercept forward 7 --hold-response          # and hold the response to this one request
oxytalon intercept drop 7                             # the proxy answers the client with a 403
oxytalon intercept forward 7 9 12                     # several, unchanged; or --all (drop takes the same)
oxytalon intercept rules skip --host cdn.acme.test    # stop holding this host (or --ext pdf)
oxytalon intercept off
```

Turning intercept off forwards everything held, unchanged; so does stopping the daemon (it waits up to 5 s for those exchanges to finish). A held HTTP/2 stream that its client resets leaves the queue; an HTTP/1.1 client that disconnects is noticed when its message is released. An edited forward changes what was sent, so it is recorded on the flow (original and sent request) and in the audit log as `intercept.forward_edited` with the actor and the flow id; plain forwards and drops are audited as `intercept.forward` and `intercept.drop`. Every daemon starts with intercept off, unless `intercept rules on-start restore` is set.

In a project shared with [people of a team](#people-of-a-team), each person has a switch and queue of their own.

In the desktop app, **Forward all** and **Drop all** act on the messages listed, or on those marked with Ctrl+click and Shift+click. Right-click a held message for **Don't intercept** its host (exactly) or its file type, which adds a row to the interception rules.

**Forward, hold response** (`--hold-response`, MCP `intercept_forward` `hold_response`) forwards one held request and holds its response, whatever the filter, the rules and the **Hold responses** switch say. Your edits go out with it. Other responses pass as before.

![A held request with Forward, hold response](screenshots/desktop/intercept-hold-response.png)

To work on a held request in Replay without releasing it, use **Send to Replay** (Ctrl+R; **Send to Intruder** is Ctrl+I) in the desktop app's Intercept view: it creates a replay session from the bytes in the editor, your edits included, while the request stays held. From the CLI: `oxytalon intercept show 7 --raw > req.txt`, then `oxytalon replay new --target https://host --raw req.txt`.

### Proxy settings

The desktop's **Proxy > Settings** tab (and the same calls from the CLI and the API) holds everything that shapes how the proxy behaves. All of it is person-only and audited; agents can read it through MCP.

| Setting | CLI | What it does |
| --- | --- | --- |
| Interception rules | `oxytalon intercept rules list\|add\|skip\|edit\|rm\|move\|reset\|on-start\|edits` | Two ordered tables (requests, responses) of `{field, condition, and/or, negate}` rows decide what intercept holds. Defaults skip static files and hold a response only when its request was held. `on-start restore` brings intercept back as it was last set. Edited messages get their `Content-Length` and head ending fixed unless switched off. |
| Proxy listeners | `oxytalon proxy listeners list\|add\|edit\|rm\|start\|stop` | Up to 16 named listeners, each with its own address, remote access, HTTP/1.1-only switch and CA page; saved rows start with the daemon. With `--person` it belongs to one person of the [team](#people-of-a-team), and its traffic is recorded under their name. |
| CA certificate | `oxytalon ca show\|export [--key-out FILE --yes]\|import\|regenerate --yes` | Export the project CA with its key, bring your own CA, or make a new one; a running proxy signs with the new CA at once. Local browsers can fetch the certificate from `http://oxytalon/`. |
| History logging | `oxytalon proxy logging show\|set\|pause\|resume\|reset` | Pause recording, drop out-of-scope flows, store only heads (or nothing) for static assets, and set the capture limit. `Proxy-Connection` and `Proxy-Authorization` never leave the proxy. |
| Response modification | `oxytalon proxy response-mods list\|enable\|disable\|filter\|reset` | Unhide hidden fields, enable disabled ones, remove `maxlength`, client-side validation, CSS or objects; the risky ones (remove JavaScript, strip `Secure` from cookies) need confirming. The original response stays on the flow. |
| HTTP version and connections | `oxytalon proxy connection show\|set\|reset` | Force HTTP/1.0 or `Connection: close` towards the server or the client. |
| Match-and-replace presets | `oxytalon rules presets`, `rules preset ID` | Starter rules: no conditional requests, mobile user agent, no `Accept-Encoding`, `X-Forwarded-For: 127.0.0.1`, strip CSP, strip HSTS, decode base64 JSON in parameters, decode base64 JSON in JSON bodies. Rules can also match parameter names and values (query and form, decoded). |
| Network | `oxytalon network hosts\|upstream\|passthrough\|certs` | Hostname overrides, upstream HTTP or SOCKS5 proxies, TLS pass-through by host (also matched on the ClientHello's server name) and client TLS certificates. None of them can widen scope. (Moved here from the Project view in 0.7.0.) |
| PwnFox containers | `oxytalon proxy pwnfox show\|on\|off` | Requests from the PwnFox Firefox extension's container tabs carry `X-PwnFox-Color`; the proxy strips it (the target never sees it) and colours the flow in History, so several accounts can be told apart side by side. On by default. |
| Defaults for new projects | `oxytalon proxy defaults show\|save\|clear`, `init --no-defaults` | Save this project's proxy settings (and suppression rules) as the starting point of every new project. |

### WebSockets

When a request through the proxy is upgraded to a WebSocket (`101 Switching Protocols` with `Upgrade: websocket`), the proxy records the handshake as a flow and then **captures every message** while relaying the bytes unchanged, both ways at once. Frames are decoded as they pass: fragments are joined, client masking is undone, and messages sent with `permessage-deflate` are decompressed (with or without context takeover). Each message is stored under its handshake flow with its sequence number, direction, kind (text, binary, close, ping, pong), length and time. Payloads are kept up to 1 MiB each, and the full length is always recorded. Capture never holds up the connection. Storage happens off the relay's path, and a frame the decoder does not understand stops capture for that connection, not the connection itself.

```sh
oxytalon ws list                                   # connections: handshake flow id, URL, messages each way
oxytalon ws show 42                                # the messages of flow 42's connection, in order
oxytalon ws show 42 --direction to_server --grep '"action"'   # only what the client sent, containing some text
oxytalon ws show 42 --follow                       # tail a live connection
oxytalon flows show 42                             # the handshake itself
```

The desktop app's **WebSockets** view lists the connections and, for the selected one, every message with its direction, kind and a one-line preview. You can filter by direction or text, and the list follows a live connection. The payload pane shows text, pretty-printed JSON or hex, and a link opens the handshake in History.

![WebSockets view: a live chat's messages, decompressed, with a JSON payload](screenshots/desktop/websockets.png)

Agents read the same through the MCP tools `ws_connections` and `ws_messages`.

**Intercepting messages.** With `oxytalon intercept on --websockets` (or **Hold WebSockets** in the desktop Intercept view), text and binary messages to the server wait in the intercept queue next to HTTP messages. Messages to the client are held too when you add `--responses`. The intercept filter matches the connection's handshake flow, so `oxytalon intercept on --websockets 'path:/chat'` holds only that socket's messages. A held message shows its payload, decompressed. Forward it as it came, forward an edited payload, or drop it:

```sh
oxytalon intercept list                          # DIR "ws ->" or "ws <-", METHOD the opcode
oxytalon intercept show 9 --raw > msg.json       # the payload
oxytalon intercept forward 9 --raw msg.json      # sent with the same opcode, as one uncompressed frame
oxytalon intercept drop 9                        # never sent
```

Control frames (ping, pong, close) are never held. A held message does stall its own direction, pings included, until you decide it; the other direction keeps flowing. If the relay fails meanwhile, the item leaves the queue; a peer that simply disconnects is noticed when the message is released, as with HTTP/1.1. A message larger than 16 MiB passes through without being held, and so does everything on a connection that negotiated an extension other than `permessage-deflate`. With `permessage-deflate` and context takeover, an edited or dropped compressed message would leave the receiver's compression state out of step. From then on the relay sends that direction's compressed messages decompressed, which the extension allows. Each decision is stored on the message: `ws show` prints it, along with the original payload of an edited message (the desktop has an **Original** toggle). Decisions are audited as `intercept.forward`, `intercept.forward_edited` and `intercept.drop`. Agents use the same `intercept_*` MCP tools, with the same approvals.

**Replaying a connection.** `oxytalon ws send` opens a *new* connection with a captured handshake and sends messages on it, in order. After each message it waits until the server has been quiet for the settle time (default 1 s). It answers pings, closes with code 1000 at the end, and prints every message both ways. The new connection is recorded like a captured one, with you as its origin, so `ws list` and the desktop view show it. It is audited as `ws.replay`. The handshake goes through the same scope-checked connector as Replay. Your messages go out as uncompressed frames, and compressed replies are decoded.

```sh
oxytalon ws send 42 '{"action":"subscribe","room":"admin"}'          # one text message on a new connection
oxytalon ws send 42 '{"auth":"..."}' '{"action":"history"}' --settle-ms 500
oxytalon ws send 42 --file payload.bin --binary                       # binary, from a file
oxytalon flows show 42 --raw request > hs.txt                         # edit the handshake, e.g. its Origin
oxytalon ws send 42 --handshake hs.txt 'hello'                        # cross-site WebSocket hijacking check
oxytalon ws send 42 --session-profile alice 'whoami'                  # handshake under a session profile
```

A handshake the target refuses, such as a 403 to a foreign `Origin`, is recorded and reported, not treated as an error. In the desktop app, **Send…** above a connection's messages, or **Resend…** on a message the client sent, opens a composer. It can first resend the client's earlier messages, such as a login or subscribe, so the server is in the same state. The new connection opens in the view, marked with who opened it.

![Resending a captured chat message with the room changed: the new connection returns another room's history](screenshots/desktop/websockets-resend.png)

Agents use the MCP tool `ws_send`; under the ask policy a person approves it first and sees the handshake and messages.

**Fuzzing a message.** `oxytalon fuzz start --ws --from-flow 42 ...` fuzzes a WebSocket message with the usual payload sets and attack types. The template is the connection's last client message (or `--ws-message FILE`), with the insertion points marked as for HTTP. Every payload goes out on a *new* connection, after the client's earlier messages so the server is in the same state; the server's replies within `--ws-settle` seconds of quiet (default 1) are the result, with grep and length as for HTTP. Each connection is recorded like a captured one.

```sh
echo '{"action":"history","room":"§general§"}' > msg.json                   # the message, with its insertion point marked
oxytalon fuzz start --ws --from-flow 42 --ws-message msg.json --payloads list:admin,staff,ops --dry-run
oxytalon fuzz start --ws --from-flow 42 --ws-message msg.json --payloads file:rooms.txt --ws-settle 2
```

WebSockets over HTTP/2 (RFC 8441) are not captured yet. Browsers open them over HTTP/1.1 through the proxy.

### Site map

The site map is a tree of hosts, then path segments, built from recorded flows. Each node has its flow count, methods, status classes (1xx to 5xx, no response), scope refusals, errors, ports and schemes, and the query that selects its flows. The daemon computes it in SQL (`SiteMap`), one level at a time, bounded: at most `--limit` nodes in all (default 200, at most 2000), over the newest 100 000 flows by default (`window_limited` says when older flows were left out), with `next_after` to page the first level on.

```
oxytalon sitemap                                  # hosts, two levels deep
oxytalon sitemap --host shop.acme.test --under /api --depth 3
oxytalon sitemap --filter 'status>=500'           # only flows matching a field filter (no head or body search)
```

Agents get the same through the read-only MCP tool `sitemap`. In the desktop app's **Site map** view (Ctrl+Shift+T), hosts are coloured by scope (green in scope, amber refused by the working scope, red refused by the engagement or the system scope); clicking a node lists its flows beside the tree (**Open in History** filters History to it, **Active scan…** and **Run templates…** scan that subtree), and the tree refreshes as flows are recorded. Screenshot: `docs/screenshots/desktop/sitemap.png`.

### Project search

`oxytalon search` and the desktop's **Search** view (Ctrl+Shift+F) look for one thing everywhere the project keeps anything: URLs, headers, parameters, cookies and tokens, request and response bodies (decoded), WebSocket messages, JavaScript assets and what JS Miner found in them, extracted secrets, components and their CVEs, findings with their evidence, comments, notes, workflow definitions, jobs and their results, Organizer items and their notes, and Replay sessions. Comments in code, scripts and links are read out of the captured HTML, JavaScript, CSS and XML when you name those kinds.

```
oxytalon search find acme-staging                      # everywhere
oxytalon search find -E 'sk_(live|test)_\w+' -k secret,js,response
oxytalon search find -x 'de ad ?? ef'                  # bytes in hex, ?? is any byte
oxytalon search find admin --host api. --filter 'status:200'
oxytalon search find -k code_comment -g                # list every comment in code, without a text
oxytalon search find -k parameter -g --in-scope        # every parameter, with the places it was seen in
oxytalon search find -u app.example.com/admin          # what links to /admin and below
oxytalon search find -v csrf_token -k response         # responses without the text
oxytalon search find -w acme-staging                   # go on with what comes in, Ctrl-C stops
oxytalon search export -k link -g --out links.csv      # a spreadsheet; --messages adds the messages
oxytalon search history                                # past searches
oxytalon search save "staging tenant" acme-staging --alert
oxytalon search saved                                  # list; run ID, alert ID, rm ID
oxytalon search alerts --unseen                        # what came in since
```

- **Exact.** Text (any case unless `-s`), a regular expression over bytes, or a hex pattern. Bodies are searched decoded, in full, without an index, so binary data and partial words are found too. Small tables answer first, then the traffic, newest first; results show while the search goes on, and it can be stopped.
- **Grouped.** Results come by kind, 200 per kind (`-m`, at most 5000). The same thing seen again, such as a cookie in every request, is one result with a count.
- **List all of a kind** by naming it and leaving the text out. This works for every kind but request bodies, response bodies and WebSocket messages.
- **Comments, scripts and links** (`code_comment`, `script`, `link`) are searched only when named, because a word in a comment is already found in its response. Scripts are inline scripts and the files that `<script src>` loads; links are every address a response points to, resolved against its page.
- **Links to** (`-u`): what points at a host, a folder or a page, given as the beginning of a URL. Without a scheme it matches http and https, and `*.example.com` stands for any subdomain.
- **Without the text** (`-v`): the messages that do not have the text in the parts named (`url`, `header`, `request`, `response`), such as responses without a security header.
- **Group** (`-g`): one result for each different value, with the number of places and hosts it was seen in and up to 100 of the places. **In scope** (`--in-scope`) leaves out what was captured from targets that are not in scope now.
- **Watch** (`-w`): the search goes on after its end and adds what is stored later, for as long as it is open. A saved search with an alert does that in the background.
- **Export** writes up to 50,000 results per kind as CSV on the client's machine, with `--messages` the whole request and response too, in Base64. A cell a spreadsheet would run as a formula is written as text.
- **Saved searches** keep a search under a name. With `--alert` the daemon looks for new matches every few seconds and keeps them as alerts until you mark them seen or delete them. Alerts cover what is stored from then on, not later edits to things that were there already.
- **What is not searched**: the credentials the project keeps for its own use (session profile secrets, proxy passwords, client keys) and settings. Tokens and secrets in captured traffic are shown in full.
- **Agents** search with the read-only MCP tool `project_search` and read `saved_searches_list` and `search_alerts_list`. Saving, alerts and clearing are for a person and are audited; agents' searches stay out of your history.

In the desktop view, pick a kind on the left, move with the arrow keys and press Enter or double-click: the result opens where it lives (History, Replay, WebSockets, Findings, JS Miner, Workflows, Notes, the Organizer...), with the same text in the message's Find bar and its first match selected. A grouped result lists its places, and each opens. Every search has a tab of its own, so several stay open side by side; **Watch**, **Group** and **Export…** are beside the search field, and **Narrow** has the scope and the messages without the text. **Find references** in the Site map's menu, and **Find links to flow** in the Command Palette, open what links to a URL. The Search view's item in the menu shows how many alerts are new.

## Manual testing

Tools for working on one request at a time.

### Replay

A replay session holds a target (scheme, host, port, optional SNI override, HTTP version) and a request as raw bytes, plus the history of its sends. With `normalize_line_endings` and `update_content_length` off, HTTP/1.x requests are sent byte for byte: malformed requests, bare LF, duplicate headers and odd spacing reach the target as written. Every send goes through the scope-checked connector (the path, the `Host` header and an SNI override are checked too), is stored as a flow with you as its origin, and is written to the audit log as `replay.send`. An out-of-scope send is refused, recorded and audited, and exits with code 4.

```
oxytalon replay new --from-flow 1234 --name login     # copy a flow's target and request bytes
oxytalon flows show 1234 --raw request | oxytalon replay new --target https://api.acme.test --raw -
oxytalon replay new --from-text curl.txt              # a URL or a curl command (only read, never run)
oxytalon replay show login --raw > req.txt            # edit the bytes in any editor ...
oxytalon replay edit login --raw req.txt              # ... and load them back
oxytalon replay edit login --target https://staging.acme.test:8443 --sni api.acme.test
oxytalon replay send login                            # status, timing and the response
oxytalon replay send login --update-content-length --timeout 10
oxytalon replay send login --raw > resp.bin           # exactly the response bytes
oxytalon replay settings login --set follow_redirects=in_scope --set http1_reuse=true
oxytalon replay settings --defaults                   # the options sessions follow by default
oxytalon replay send login --set normalize_line_endings=true   # this send only
oxytalon replay list
oxytalon replay show login                            # target, request and send history
oxytalon replay rm login                              # the sent flows stay in history
oxytalon replay closed                                # deleted sessions; --forget ID or --forget-all
oxytalon replay reopen                                # the last one deleted; or name it
oxytalon diff 1234 1240                               # responses of any two flows, line by line
oxytalon diff 1234 1240 --request
```

**Collections** group the sessions of one piece of work. A collection is a name that sessions carry: it exists while a session is in it. A session can also hold a **note** of its own, on what it is for and what came out.

```
oxytalon replay new --from-flow 1234 --name login --collection auth
oxytalon replay move login 7 9 --to auth                  # by name or id
oxytalon replay move --from auth --to "auth v2"           # rename a collection; --to "" ungroups it
oxytalon replay edit login --note "needs a fresh CSRF token"
```

In the desktop's Replay view the collections fold in the session list. Drag a session onto one, or right-click it (or the marked ones): **Move to**. Right-click a collection to rename it, ungroup it or delete its sessions. The session's note is under its name. Screenshot: `docs/screenshots/desktop/replay-collections.png`.

**Closed sessions.** The newest 50 sessions you delete are kept and can be reopened with their request, options, note and list of sends, under the same id. In the desktop, **Closed ▾** above the session list has them, and the Command Palette has **Reopen**. If the name is in use again, the reopened session gets `-2` after it. **Delete for good** removes them. Agents can list them (`replay_list` with `closed`) and reopen one (`replay_reopen`, under the policy); only people delete them for good.

![The list of closed Replay sessions](screenshots/desktop/replay-closed.png)

**Reflections in the response.** After a send, Replay marks where the request's values come back: red where characters that can end markup or a string came through, blue where they were escaped or there were none. The buttons above the response name each value with the characters that came through; a click goes to its next place. The **Reflections** switch turns it off and is remembered.

![Values of the request marked in the response](screenshots/desktop/replay-reflections.png)

- `--update-content-length` rewrites only the value of existing `Content-Length` headers to the body length; it adds nothing.
- **Request options** (Burp Repeater's per-tab settings) are kept per session, with project defaults for sessions without their own. The keys are `update_content_length`, `unpack_compressed`, `follow_redirects` (`never`, `on_site`, `in_scope`), `redirect_cookies`, `enforce_protocol`, `normalize_line_endings`, `http1_reuse`, `http2_reuse`, `strip_http2_connection`, `http2_alpn_override` and `stream_timeout_ms`. The defaults are Burp Repeater's: `update_content_length`, `unpack_compressed`, `normalize_line_endings`, `http2_reuse` and `strip_http2_connection` on, the rest off. Turn off `update_content_length` and `normalize_line_endings` for byte-exact sends. Each redirect hop is a scope-checked, recorded and audited send, up to 10 hops. A reused connection is checked against the live scope again for every request. In the desktop app they are under **⚙ Options** next to Send.
- A send that fails on the wire (connection refused, invalid response, `--timeout`, default 30 s) is recorded with its error and exits with code 1; the message names the flow.
- HTTP/2 sessions (from HTTP/2 flows, or `--http-version 2`) hold the request in the capture format, `:method: POST` lines with pseudo-headers first, then a blank line and the body, and are sent with an HTTP/2 client. Header names are lower-cased and repeated names grouped, so HTTP/2 sends are not byte-exact.
- `diff` compares heads and bodies line by line (Myers), with 3 lines of context per hunk. Bodies are decoded first (chunked framing and content codings undone, each body on its own, listed in the output); `--raw` compares the captured bytes. Binary bodies get a byte-level summary. `--json` gives hunks of `keep`, `add` and `remove` lines for other tools.

In the desktop app's **Replay** view the request you are editing (the **Draft**, on top of the **Sends** list) is kept apart from what was sent before. Click a send, or use the arrow keys, to see the request that went out with its response; an amber bar says that it is read-only, and Send and Save are off. **◀ Back to draft** brings back your unsent edits, **Edit a copy** opens the sent request as a new version tab named after its flow, and **As sent** / **As written** switch between the bytes on the wire and the request before transform tags or a session profile changed it. The session you sent or changed last is on top of the session list (also in `replay list`). Screenshot: `docs/screenshots/desktop/replay-past-send.png`.

In the desktop app's **Replay** view a session can hold several **versions** of its request, shown as tabs: try a variant without losing the original, and switch back. Each version has its own edit history (undo and redo). Versions live as long as the window does; every send is recorded as a flow whatever version it came from. Delete a version with **✕**, a right-click or a middle-click on its tab (the last one stays; numbers are not reused). In the session list, Ctrl+click and Shift+click mark several sessions; **Delete**, the Del key or a right-click deletes them after a confirmation (the flows they sent stay in History).

### Decoder

`oxytalon decode` and `oxytalon encode` run a chain of steps on bytes, on your machine, without a daemon:

```
oxytalon decode url base64 url -t 'cSUzRCUzQ3NjcmlwdCUzRQ%3D%3D'   # q=<script>
oxytalon decode --smart --in cookie.txt           # guess each next step until nothing fits
oxytalon decode base64 gzip --in body.b64 --raw > body.bin
oxytalon encode url-full base64 -t 'https://acme.test/?q=a b'
oxytalon encode sha256 --in file.bin
```

Codecs: `url` (component) and `url-full`, `base64` and `base64url` (decoding accepts either alphabet and missing padding, and says so), `hex`, `html` (entities), `js` (`\uXXXX`, `\u{...}`, `\xNN`, `\n`...; `unicode` and `js-hex` encode every character), `gzip`, `deflate`, `br` and `zstd` (decode only, at most 16 MiB out), `js-beautify` (decode only: JavaScript with a statement per line and indented blocks; only white space changes), `jwt` (decode only: header and payload as JSON, with alg, `iat`/`nbf`/`exp` as dates and whether it has expired; the signature is never verified), and the hashes `sha224`, `sha256`, `sha384`, `sha512` (encode only; MD5 and SHA-1 are not available yet). An invalid input fails with the step and the byte position. The output is JSON with each step's length and notes, and the result as text or hex; `--raw` writes only the result's bytes.

The desktop app's **Decoder** view (Ctrl+9) does the same: Decode, Encode and Hash menus add steps, **Smart decode** guesses the next one, and each step's output is shown in the exact-bytes editor with its hex. **→ Decoder** in History, Intercept and Replay sends the selected bytes (or the whole message); for a held request or a replay request, **Write back** puts the result in place of the selection. Screenshot: `docs/screenshots/desktop/decoder.png`.

### Transform tags

Hackvertor-style tags you write inside a request, expanded when it is sent: `<@base64><@urlencode>admin'--</@urlencode></@base64>` nests encodings inside-out. 70 tags in eight groups: encode, decode, convert, string, hash (SHA-2 and HMAC), compress, generate (random values, timestamps) and variables; `<@grpc(type)>` and `<@protobuf(type)>` turn JSON into a message of a stored gRPC schema. The full table is in [TRANSFORM.md](TRANSFORM.md).

```
oxytalon transform tags --category encode              # the catalogue
oxytalon transform expand '<@hex><@sha256>x</@sha256></@hex>'
oxytalon transform expand --in req.txt --request       # a whole request, Content-Length kept right
oxytalon replay send login --transform                 # also: fuzz start --transform, race --transform
```

Expansion is opt-in per send. Scope is judged on the expanded bytes, the flow keeps the tagged request as its original, and in the Fuzzer payloads go inside the tags. A tag error names the byte and nothing is sent. The desktop has a **Transform** view (live preview, the catalogue, a click wraps the selection) and a **Tags ▾** menu in the Replay and Fuzzer editors.

### Comparer (response differential analysis)

The Comparer tells you how two or more responses differ, and whether the difference means anything. It is the tool behind IDOR, BOLA and privilege-escalation checks (does bob get alice's data?), username enumeration (does a valid user get a different reply?) and blind injection (does the true condition answer differently from the false one?).

Each response is compared with the first (the baseline) on every level:

- **Status, headers and timing:** status codes, added, removed and changed headers, and the time each took (with `--repeat`, the median; a difference of at least 1 second and 1.5 times is notable).
- **Bytes:** identical or not, common prefix and suffix, the first differing byte and what surrounds it.
- **Words:** a minimal word diff (Myers) and the share of words both bodies have.
- **Structure:** JSON bodies flattened to paths (`$.order.owner`, `$.items[2].id`), XML and HTML bodies to element paths (`/html[1]/body[1]/div[2]/@class`); paths added or removed, values changed, types changed.

Dynamic values are ignored, so two responses that differ only in them compare as **equivalent** rather than different: timestamps and dates, UUIDs, JWTs, Unix times, long hex ids and opaque tokens, CSRF tokens and nonces (in forms, meta tags, JSON and parameters), values under keys such as `requestId`, `timestamp`, `nonce` or `csrf_token`, and headers such as `Date`, `Age`, `ETag`, `X-Request-Id`, `CF-Ray` and CDN timing headers. Add your own with `--ignore REGEX`, `--ignore-key KEY` (a name or a JSON path) and `--ignore-header NAME`, or switch the built-ins off with `--strict`. Each comparison ends in a verdict, **identical** (byte for byte), **equivalent** (only ignored values differ) or **different**, with the aspects that differ (status, headers, body, structure, timing) and a one-line summary.

```sh
oxytalon compare flows 41 42 43                       # 42 and 43 against 41; sends nothing
oxytalon compare flows 41 42 --detail                 # every header, path, word and byte difference
oxytalon compare identities --from-flow 41 --identity bob --identity guest --unauthenticated
oxytalon compare identities --from-flow 57 --baseline-profile admin --identity user --repeat 5
oxytalon compare files a.http b.http --ignore-key '$.meta.version'   # two raw responses; no project needed
```

`compare identities` sends the request as captured (or under `--baseline-profile`) and as each identity (session profiles; `--unauthenticated` strips the session, `Cookie` and `Authorization`), `--repeat` times each, records every exchange, and compares each identity's response with the baseline's. An identity whose reply is equivalent to the owner's has the owner's data; a different status or structure means the check was enforced. Over the API: `CompareFlows` and `CompareIdentities`; for agents, the MCP tools `compare_flows` (read-only) and `compare_identities` (one approval; the budget counts every send).

In the desktop app, right-click flows in History and choose **Send to Comparer**, or add them in the **Comparer** tab by number (**Add**) or from History's selection (**Add selected**). The first is the baseline; ⬆ makes another one the baseline. Under **Identities** it sends the request as the session profiles you tick and as unauthenticated. **What to ignore** holds the strict switch, extra regexes, keys and headers, and the timing threshold. The report lists each response with its status, length, time, verdict, similarity and what differs; pick one to see the overview, the word diff (inline or side by side), the structure paths, the headers (ignored ones greyed out) and the bytes.

![The Comparer: two stored responses that differ only in one header, with date, age and x-timer ignored](screenshots/desktop/comparer.png)

### Sequencer (token randomness)

The sequencer tests how random the tokens an application issues are: session identifiers, password-reset tokens, CSRF tokens, API keys, anything that must not be guessed. Like Burp Sequencer, it captures many samples and runs statistical tests over them:

- **Character level:** per position, the distinct characters, their Shannon entropy and a chi-square test against an even spread over the token's alphabet (hex, base64, base64url, decimal, base36, base62 or what was observed).
- **Bit level:** each token becomes bits (4 per hex character, 6 per base64 character; other alphabets are read as one number). Per bit: a monobit test, a transition test between consecutive samples (catches counters and clocks) and a correlation test with the next bit, at the 1% significance level. The bits that pass all three are the **effective entropy**, the headline figure, rated predictable, very poor (< 32 bits), poor (< 64, the OWASP minimum for session ids), reasonable, good or excellent (≥ 112).
- **Whole sample:** duplicates, values that grow from one sample to the next (counters, with the step), Unix timestamps (also behind a prefix), fixed prefixes and suffixes, the FIPS 140-2 monobit, poker, runs and long-run tests (from 20,000 bits), and how well the bits compress.

A capture is a job like the fuzzer: it sends one request (a flow, a replay session or a raw request) many times through the scope-checked connector and reads the token from a cookie the response sets, a response header, or the body through a regex. By default the request's `Cookie` header is removed so each response issues a new session. Each token is a job result, in the order sent; only the first exchange (and a few without a token, to see why) are kept as flows. When the capture ends the tokens are analysed, and a weak result raises a finding (source `sequencer`, CWE-330) on the endpoint.

```sh
oxytalon sequencer capture --from-flow 42 --cookie SESSIONID --dry-run     # plan; nothing sent
oxytalon sequencer capture --from-flow 42 --cookie SESSIONID --samples 1000
oxytalon sequencer capture --from-flow 57 --header Location --regex 'token=([^&]+)'
oxytalon sequencer capture --from-flow 63 --body --regex '"csrf":"([^"]+)"' --session-profile lab
oxytalon sequencer analyze --job 9 --detail          # full report: every position and bit
oxytalon sequencer tokens 9 > tokens.txt
oxytalon sequencer analyze tokens.txt                # any tokens, one per line; no project needed
```

Options: `--samples` (20 to 20,000; default 200 — more samples find subtler patterns), `--rate`, `--concurrency` (tokens keep the order sent), `--keep-cookies`, `--record-all`, `--max-duration`. Over the API: `StartSequencerCapture` and `AnalyzeTokens`; for agents, the MCP tools `sequencer_capture` (one approval; the budget counts every sample) and `sequencer_analyze` (read-only).

In the desktop app, right-click a flow in History and choose **Send to Sequencer**: the **Sequencer** tab opens with that request, lists the cookies its response sets so you can pick the token (or choose a header, or the body with a regex), and **Preview** or **Start capture**. The capture's progress and tokens show as they arrive; when it ends the report appears: the rating and effective bits on a meter, the issues found, a chart per character position and per bit (hover for the figures), the FIPS 140-2 results, compression and ordering. **Analyse tokens** takes pasted tokens instead. **Tokens** lists every sample, **Analyse again** re-runs the analysis and **Capture again…** refills the form.

![The Sequencer: a cookie capture rated excellent, with its issues, character and bit charts and FIPS 140-2 results](screenshots/desktop/sequencer.png)

Statistics find patterns, not secrets: a counter run through a keyed hash looks perfectly random. Read a good result as "no pattern found in these samples", and a bad one as a real weakness.

### Session handling (CSRF tokens, cookie jar, macros)

Many targets need a fresh CSRF token per request, a current session cookie, or a login first. A **session profile** holds a cookie jar, variables, extraction and injection rules and macros; `replay send`, `fuzz start` and `race` use one with `--session-profile NAME` (alias `--profile`; `--session` on `fuzz`/`race` still names the replay session the request comes from).

```
oxytalon session new lab
oxytalon session macro add lab fetch-csrf --step replay:account-page --extract csrf=form:csrf   # before every request
oxytalon session rule add lab --inject csrf=body:csrf
oxytalon replay send change-email --session-profile lab          # GET the page, take the token, POST with it
oxytalon fuzz start --session change-email --session-profile lab --payloads file:emails.txt
oxytalon session macro add lab relogin --step flow:12 --step flow:13 --trigger on-status:401,403
oxytalon session macro run lab fetch-csrf                        # run it now; shows what it extracted
oxytalon session show lab        # rules, macros, variables, cookies
oxytalon session jar show|clear|seed --from-flow ID|enable|disable lab
oxytalon session var set lab csrf VALUE ; oxytalon session track lab '*.acme.test'
oxytalon session flows FLOW_ID   # the macro flows sent for a request
```

- **Preparing a request**, in order: `{{name}}` placeholders are replaced by the variable (`{{name|url}}` percent-encodes; unknown names stay as written; `{{ }}` never clashes with the fuzzer's `§`). The jar's cookies for the request's host and path are **merged** into `Cookie`: a cookie the request already has gets the jar's value in place, the others are appended to the first `Cookie` header (or a new one at the end of the head); cookies the jar does not hold stay as written. Then injection rules: `query:NAME`, `body:NAME` (form-urlencoded, JSON keys at any depth, multipart parts), `param:NAME` (both), `header:NAME` (added when missing), `cookie:NAME`. Query and form values are percent-encoded unless the rule is `--raw`. Every edit replaces only the value's bytes; existing `Content-Length` values are set when the body changed (none is added; chunked bodies are never edited). Values with CR or LF never go into a header.
- **Learning from a response**: `Set-Cookie` updates the jar after RFC 6265 (cookie-date parsing, `Max-Age` before `Expires`, host-only and `Domain` cookies, default path, path matching, `Secure` only over HTTPS, a `Secure` cookie from plain HTTP ignored, no public-suffix list: a dotless `Domain` is refused). Extraction rules then set variables: `regex:PATTERN` (group 1 when it has one, `--group N`), `form:NAME` (an `<input>`'s value), `meta:NAME`, `json:PATH` (`data.items[0].token`, `$.a`, `["a.b"]`), `header:NAME`, `cookie:NAME`. Bodies are decoded first. A rule that finds nothing leaves the variable as it was.
- **Macros** are requests copied from flows or replay sessions when added, with their own extraction rules (applied to every step's response after the profile's). Triggers: `before` (every request), `every:N` (requests 1, N+1, ...), `on-status:403[,401]` or `on-match:REGEX` (after a matching response: record that attempt, run the macro, send once more, never more than once), `manual`. Steps go through the scope-checked connector, are prepared and learnt from like the main request, and are recorded as flows with the caller as origin, a `session` hook note and a link to the main request (`session_flows`). A step that scope refuses ends the send with `out_of_scope`; one that fails on the wire is noted and the send goes on. The main flow keeps the bytes before the profile changed them as its original request.
- **Concurrency**: values a request's own macros extract are used for that request, so 20 concurrent fuzz requests each carry the token their own `before` macro fetched; the jar is shared. A race runs its `before` macros once and every copy gets the same values (what a single-use-token race needs).
- **Track browser cookies**: `session track lab HOST|*.DOMAIN` makes proxied traffic to those hosts update the jar (cookies the browser sends and `Set-Cookie` it receives). `jar seed --from-flow ID` takes one flow's cookies.
- **Storage and audit**: profiles live in the project (migration 9: `session_profiles`, `session_flows`). Definition changes are audited (`session.create`, `session.delete`, `session.rule.add|remove`, `session.macro.add|remove`, `session.jar.clear|seed|use`, `session.var.set` without the value, `session.track.set`, `session.macro.run`); the jar and variables change with traffic and are not audited, like flows. `replay.send` audit entries name the profile and the macro flows.
- **Agents**: `sessions_list`, `session_get` and `session_flows` are read-only MCP tools; `session_macro_test` runs a macro (a send). `replay_send`, `fuzz_start` and `race_start` take `session_profile`. A send with a profile is **one approval** showing the main request and every macro request (`extra_requests`); the approved send runs the profile definition the person saw, and the budget counts the macro requests too (at most: an on-match macro and its retry are counted for every request). Changing a profile goes through the approval queue as a state change.

#### Credentials and request signing

A profile can also authenticate and sign every request it prepares, which is what most APIs need instead of cookies:

```
oxytalon session credential bearer api                             # secret `token` in Authorization: Bearer
oxytalon session credential api-key api X-Api-Key --in header      # or query, cookie (secret `api_key`)
oxytalon session credential basic api alice                        # secret `password`
oxytalon session credential oauth2 api --token-url https://idp/token --client-id cli --scope read
oxytalon session secret set api client_secret --from-env CLIENT_SECRET   # or --stdin; never on the command line
oxytalon session token fetch api                                   # test the OAuth 2 credential now
oxytalon session signer hmac api --parts method,path,query,timestamp,body_sha256 --timestamp-header X-Ts
oxytalon session signer aws-sigv4 api --access-key-id AKIA... --region eu-west-1 --service execute-api
oxytalon session signer resign api api.acme.test                   # also re-sign proxied requests to this host
```

- **OAuth 2** (client credentials, password or refresh-token grant): one access token is shared by every concurrent request, renewed before it expires and once when a response is refused (`--refresh-on`, default 401), with a rotated refresh token kept. Token requests are recorded **masked** by default (secrets and issued tokens replaced; `--record as-sent|none`).
- **Signers** sign last, after the credential: an **HMAC** (SHA-256 or SHA-512) over a canonical string you describe, or **AWS Signature Version 4** (checked against the AWS test suite, session tokens included). The proxy can sign browser requests to listed hosts again after match-and-replace and Intercept edits, so a signed API stays testable by hand.
- **Secrets** (`token`, `api_key`, `password`, `client_secret`, `refresh_token`, `signing_key`, `aws_secret_key`, `aws_session_token`) live in their own table. Only a person sets them; they are never shown, returned to an agent or written to the audit log (which records the name only).

#### Stored secrets

```
oxytalon secrets list                                    # every secret the project stores, by name
oxytalon secrets forget session-profile/3/token          # as the list names it
oxytalon secrets forget --kind upstream-proxy            # every one of a kind
oxytalon secrets forget --all --dry-run                  # then --yes to do it
```

The list covers proxy passwords, client certificate keys, session credentials, tokens, cookies and variables, the OAST server's token, extension secrets and the CA's keys, with when each was set, when it was last used and when it expires, where that is known (no last use for proxy passwords, client certificate keys and the CA's keys, which stay loaded). It never shows a value; the desktop has it in the Project view (**Stored secrets**) and agents can read it (`secrets_list`), but only a person can forget one. What uses a forgotten secret stays and needs a new one; a client certificate goes with its key. The CA's keys are replaced with `oxytalon ca regenerate`, and requests copied into a login macro go when the macro is removed. When a profile or the CA can't be decrypted, its unreadable parts are listed and can be forgotten too.

A secret that is replaced or forgotten is overwritten in the project's files. That does not reach copies made earlier: backups, snapshots of the disk, and what an SSD keeps of old blocks. Change the password or token at its source when a copy may have it. Traffic in History that carried a secret stays as it was recorded. `oxytalon secrets list --old-copies` names the ones to change.

**Encryption.** Proxy passwords, client certificate keys, the CA's keys, session credentials and issued tokens, session profiles with their cookies, variables and login macros, the OAST token and extension secrets are encrypted (AES-256-GCM) with a key of the project's own. That key is itself encrypted with a key of your account, which is never in the project. It is kept in one of two places on the computer where the daemon runs, or comes from a passphrase that is kept nowhere:

| Place | Used for |
| --- | --- |
| **The keychain**: Windows Credential Manager, the macOS login keychain, or the keyring of a Linux desktop (GNOME Keyring, KWallet) | New projects, wherever the system has one |
| **The key file**: `secret.key` in `~/.config/oxytalon` (Linux), `~/Library/Application Support/oxytalon` (macOS) or `%APPDATA%\oxytalon` (Windows), readable by your account only | New projects on systems without a keychain, such as most servers and containers, and projects that already use it |
| **A passphrase** of at least 12 characters that you type | Only projects that you put under one: to take one to another computer, or because nothing on this one should open it |

```
oxytalon secrets key                # where this project's key is, and whether it can be used
oxytalon secrets key keychain       # keep it in the keychain from now on
oxytalon secrets key key-file       # or in the key file
oxytalon secrets key passphrase     # or under a passphrase, or another one
oxytalon secrets unlock             # give the passphrase, or let the system ask for your password
oxytalon secrets rotate-key         # a new key for this project; everything is encrypted again
```

`oxytalon status` and the Project view say the same, and the Project view has buttons for these changes. A project stays with its place until you change it. `OXYTALON_KEY_HOLDER=keychain` or `key-file`, set for the daemon, decides it for new projects, and `OXYTALON_KEY_FILE` names another key file.

- **A copy of a project no longer gives these secrets away**, unless the key file goes with it.
- **Back up what opens them.** Keep a copy of the key file apart from your projects. A key in the keychain is no file that you can copy: make a [backup](#backups) with a passphrase, or put the project under one, before you set this computer up anew.
- **To take a project with its secrets to another computer**, run `oxytalon secrets key passphrase`, stop the daemon (`oxytalon stop`) and copy the project's directory. There, run `oxytalon secrets unlock`, then `oxytalon secrets key keychain` or `key-file` to go on without the passphrase.
- **A project under a passphrase starts locked.** Each time its daemon starts, somebody has to unlock it before anything that needs a secret works. The passphrase is asked for in the terminal or the desktop app, never taken from an argument or an environment variable; a script gives it on standard input with `--passphrase-stdin`. When the passphrase lock is on as well, that one's passphrase is the first line. **Nobody can bring back a forgotten passphrase.**
- **Every change of place, and `secrets rotate-key`, makes a new key** and encrypts every secret again, so the old key no longer opens this project. Copies made before still open with what opened them then, so change the passwords and tokens themselves when somebody may have both.
- **Without its key a project's secrets can't be read by anyone, you included.** The project still opens (an [encrypted project](#encrypted-projects) does not) and the rest works, but what needs a secret is refused with the reason, and no new secret can be stored. OxyTalon never makes a new key for a project that has secrets, never stores one unencrypted instead, and never changes to the other place by itself. When the key is there again it works again; if it is gone for good, `oxytalon secrets forget --all --yes` removes the unreadable secrets and you can fill them in again.
- **A locked keychain** makes the project wait in the same way. OxyTalon does not make the system ask for your password by itself: click **Unlock…** in the Project view or run `oxytalon secrets unlock`. The question appears on the screen of the computer where the daemon runs. macOS may ask again after an update of OxyTalon.
- **Over ssh** the keychain is often out of reach, on Windows in particular. Use the key file for a project whose daemon is started that way, or a passphrase: with `--remote` you type it on your own computer and it goes through the ssh connection.
- **A session profile that can't be read is not used.** It stays in the list without its parts, and a send with it is refused instead of going out without its login.
- **The CA is never replaced by itself.** While its keys can't be read, HTTPS interception does not start. `oxytalon ca regenerate --yes` makes a new one, which browsers and devices then have to trust again.
- **Not encrypted, unless the whole project is:** recorded traffic, and what you copy into notes or Replay sessions. A copy of such a project still gives away the credentials that its traffic carried. See [Encrypted projects](#encrypted-projects).
- **Not protected against programs of your own account**: they can read the key file or ask the keychain as you can. A passphrase keeps the key from them only while the project is locked. Give an AI agent with a shell an account of its own.
- **Projects from before** are moved when you first open them, and their database is rebuilt once so that no old text stays in it. An older OxyTalon can't open the project afterwards. The CA stays the same one: its key files in `ca/` are overwritten and removed. Backups you made before, and old blocks of an SSD, can still hold the secrets as they were; `oxytalon secrets list --old-copies` names those to change.

#### Encrypted projects

```
oxytalon init                                # a new project is encrypted
oxytalon init --cipher aegis-256             # with AEGIS-256 instead of ChaCha20-Poly1305
oxytalon init --no-encrypt                   # leave it readable
oxytalon encrypt                             # encrypt a project that exists (stop its daemon first)
oxytalon encrypt passphrase                  # the same, and its key under a passphrase
oxytalon encrypt --again                     # encrypt an encrypted project again, with a new key
oxytalon secrets recovery-key                # a second way in, to write down
oxytalon status                              # says whether the project is encrypted, and where its key is
```

An encrypted project has its traffic, notes, pictures, Replay sessions, findings, settings and audit log encrypted on disk, the search index included. A copy of it, in a backup or on a lost disk, gives nothing away without its key. In use it is the same as any other project: search, queries, a team, agents and exports work as before.

New projects are encrypted unless you say `--no-encrypt`. Projects that you have stay as they are until you run `oxytalon encrypt`. **If you lose the key, or forget the passphrase, only a recovery key still opens the project.** Without one it is gone, so make one when you start a project.

**In the desktop app**, **Stored secrets** in the Project view says whether the project is encrypted, makes a recovery key and writes a backup. A project that waits for its passphrase or recovery key asks for it when you open it. Encrypting a project that exists, and restoring a backup, are done on the command line.

![The recovery key, shown once](screenshots/desktop/project-recovery-key.png)

![A project under a passphrase, waiting to be unlocked](screenshots/desktop/project-unlock.png)

**A recovery key** is made with `oxytalon secrets recovery-key`. It is shown once and stored nowhere: write it down and keep it apart from the project, because whoever has both can read everything. It opens the project on any computer. Give it to `oxytalon secrets unlock` (with `--recovery-key` where a keychain would otherwise be asked), then choose with `oxytalon secrets key` who keeps the key from now on. `--replace` ends the old one and makes another, and `oxytalon encrypt --again` ends it too. Until there is one, `oxytalon status` reminds you, unless the key is under a passphrase.

**A project that exists** is encrypted with `oxytalon encrypt`, on the computer that holds it. Its daemon has to be stopped (`oxytalon stop`), since every file is written again: the copy is read back and compared before it takes the place of the old files, which are then written over and removed. That needs free space for a second copy of the project. When it is stopped halfway, by you or by a power cut, the project is the old one or the new one the next time it is opened, never half of each. A recorded body that is damaged stops it, unless you leave those out with `--skip-damaged`; the result names them. While the passphrase lock (`oxytalon lock`) is on, it asks for that passphrase first. Agents can't do it.

**Old copies** of the project, such as backups of its directory, stay as they were: OxyTalon can't find them. Two things help:

- **Encrypt the ones you keep.** Run `oxytalon encrypt` in the copy, as in any other project. It takes projects of every earlier version, also when stored secrets were not encrypted yet then. What lies in its directory and is no part of the project is not encrypted; the result names those files.
- **Change what the others may give away.** `oxytalon secrets list --old-copies` lists the stored secrets, by name, that somebody with an older copy may have, and from before when. Either the secret was stored unencrypted then, or the recorded traffic was, and may have it in the requests it was sent with. The Project view marks them under **Older copies**. Change them where they are valid and then in OxyTalon, and they leave the list. It lists what the project still stores, so a login that is only in its traffic or notes is not on it.

**What it can't reach:** copies and snapshots that you don't have, or can't write to. An SSD, and a file system that keeps old versions, can hold the old files in places that no program can write over. Where that matters, encrypt the whole disk too, and remove the old backups.

**The key** is the project's own and is itself encrypted with the key of your account: the one in the keychain, or the key file where there is none (see the table above). Back that up as described there. `oxytalon secrets key keychain`, `key-file` and `passphrase` move it, and change the passphrase, at once and while the daemon runs. The data stays encrypted with the same key then. `oxytalon encrypt --again` gives it a new one, for when somebody may have had the old one.

**Under a passphrase** the daemon starts without the project: it says that it waits, and answers nothing else until a person runs `oxytalon secrets unlock`. No traffic is recorded and no agent gets in before that. The same happens when the keychain wants to ask you something first. The passphrase is stored nowhere, so this comes back after every stop of the daemon. A program that was connected goes on by itself once the project is open.

**The cipher** is for the database. Both are authenticated, so a changed file is noticed and not read.

| | |
| --- | --- |
| `chacha20-poly1305`, the default | The same speed on every processor, and in wide use for years |
| `aegis-256` | Newer ([RFC 10032](https://www.rfc-editor.org/rfc/rfc10032.html), 2026) and faster where the processor has AES instructions, as nearly every PC and Mac has. **Without them it is much slower**: in our measurement 5 times slower to write and 9 times to read than ChaCha20-Poly1305. That is for old or very small computers, some ARM boards, and virtual machines that hide the instructions. It works there all the same |

Request and response bodies, in files of their own, are encrypted with AES-256-GCM whichever you choose, as stored secrets are.

What to know:

- **Without its key an encrypted project does not open**, for you neither. OxyTalon says so, changes nothing, and never makes a new key in its place.
- **`project.db` is only the door.** It says that the project is encrypted and holds its encrypted key. The data is in `data.db` and `blobs/`. Copy the whole directory, with the daemon stopped; when one of the two files is missing, or belongs to another project, OxyTalon refuses to go on.
- **Older versions refuse it.** 1.1.0 and older say that the project is from a newer OxyTalon.
- **What still shows:** the size of the database, how many bodies there are and how large each is, and the dates of the files. The daemon's log, `run/daemon.log`, says only when something happened and where in OxyTalon's code. Its text, which can name hosts, is in the [Logger](#logger-traffic-observability).
- **What is readable while it is used:** an external tool that asks for a file (`{file}`) gets a readable one for as long as it runs. On Linux that file is in memory; elsewhere it is in `run/` and is written over afterwards. The managed browser keeps its profile in the system's directory for temporary files, outside the project, and removes it when it exits.
- **Moving the key, or changing the passphrase, does not reach earlier copies.** Somebody with an old copy of `project.db` and what opened it then has the key of the data as it is now too. After `oxytalon encrypt --again` they can read only what they copied.
- **Exports, reports and screenshots are ordinary files**, encrypted only if you do that.
- **Not protected against programs of your own account** while you can open the project, as above.

#### Backups

```
oxytalon backup acme.oxybackup               # a backup of the project, in one new file
oxytalon backup acme.oxybackup --passphrase  # the same, with a passphrase of its own
oxytalon restore acme.oxybackup ~/acme       # make a project of it, in a new directory
```

A backup holds the whole project, its stored secrets and the CA included, and is always encrypted, also when the project is not. You can go on working while it is made. What is recorded after it began is not in it.

**What opens it** is the project's recovery key, its passphrase if it has one, and the passphrase you give with `--passphrase`, each of them alone. A project that has none of these needs `--passphrase`. The keychain or key file of your computer is not enough, since it would be gone with the computer. A backup goes on opening with what opened it when it was made, whatever you change in the project later.

**Restoring** asks for one of them, reads the whole file and only then writes. A file that was cut off or changed is refused and leaves nothing behind. The directory must be new or empty. The restored project is always encrypted. Its key goes where a new project's would, or stays under the project's passphrase when you opened the backup with that; `--key` and `--cipher` choose otherwise. If you opened it with the recovery key, that key opens the restored project too, otherwise make a new one.

Only the owner of a project, or a lead of its team, can make a backup, and it is in the audit log. Agents can't. With `--remote` or `--entrance` the file is written on your own computer, encrypted before it leaves the server. Restoring works on the computer that will hold the project.

#### Credentials in exports

What OxyTalon writes for use elsewhere has its credentials hidden: `password=[redacted, 12 chars]`. One switch includes them, `--include-credentials` on the command line and **Include credentials** in the desktop app, where it is off again after an export and whenever the app starts. Afterwards you are told how many were hidden.

| Hidden unless you include them | |
| --- | --- |
| Exports | `search export`, `notes export`, `organizer export`, `logger export` and their windows in the desktop app |
| Flows on the command line | `flows query`, `flows show`, `flows grep` |
| Copying and saving a flow in the desktop app | **Copy as curl command**, **Copy as**, **Save raw to file…** |
| Findings | `findings proof`, `findings attachment`, **How to reproduce** |
| Agents | `finding_proof`, `organizer_export` (`include_credentials`) |

Reports always hide them. A credential is recognised because the project stores it (also URL-encoded, in Base64, JSON or HTML), because a name says so (`Cookie`, `Authorization`, `X-Api-Key`, `password=`, `"access_token":`), or because it looks like one (a JWT, a cloud key, a private key).

- **This prevents accidents, it is no guarantee.** A credential that the project doesn't store, under an ordinary name, that looks like ordinary text is not found. Stored ones shorter than 8 characters are only found by their name. Read what you share.
- **Pictures** can't be searched, so exports with pictures and screenshots of findings say that you have to look at them.
- **`flows show --raw`** gives exactly the captured bytes, credentials included.
- A compressed body (gzip) that has a credential in it is written decoded, because nothing can be hidden in it otherwise.
- While the project's secrets can't be read, stored ones are only hidden when their name or form gives them away; you are told so.
- **The CA's private key** leaves the project only with a second confirmation: `ca export --key-out FILE --yes`, or a second click.
- The screens of the desktop app, `flows tail`, `search find` and what agents read of flows show credentials as they are: they are there to work with.

#### Session check and re-login

A **session check** is a request that tells whether the profile is still logged in, and the macro that logs in again when it is not:

```
oxytalon session check set lab --request flow:31 --logged-in --status 200 --match 'Sign out' --every 50 --login login
oxytalon session check run lab --relogin       # check now; log in again if it says logged out
oxytalon session check rm lab
```

It runs before every Nth request the profile prepares (`--every`; 0 only on demand), and the [browser crawler](#browser-crawler-javascript-applications) runs it between actions and after an answer that looks logged out. Check and login requests are recorded and counted against budgets. Agents test it with `session_check_test`.

The Sessions view has **Credential**, **Request signer**, **Secrets** (masked fields) and **Session check** sections.

The desktop app's **Sessions** view (Ctrl+0) lists profiles and shows their rules, macros (steps added from the History selection or the open replay session), variables with where they came from, and the cookie jar; **Test macro** runs a macro and shows each step's status and the values extracted. Replay and the Fuzzer have a session picker. Screenshots: `docs/screenshots/desktop/sessions-*.png`.

### Auth workbench (JWT, OAuth 2.0, OIDC, SAML)

One place for the authentication protocols, from the CLI, MCP and the desktop's **Auth** view. Everything but the redirect scan is a local computation: nothing is sent.

```
oxytalon auth token inspect "$TOKEN" --verify-key s3cr3t   # claims review, verification, the attacks that apply
oxytalon auth token mint alg-none --token "$TOKEN"          # also strip, confusion (RS -> HS) and sign
oxytalon auth oauth --authorize 'https://idp/authorize?...' # state, PKCE, implicit flow, nonce, tokens in URLs
oxytalon auth pkce VERIFIER --challenge CHALLENGE
oxytalon auth saml inspect - < response.b64                 # POST or Redirect binding, assertions, signature coverage
oxytalon auth saml verify - < response.b64                  # real XML-DSig with exclusive c14n
oxytalon auth saml replay - < response.b64                  # XML Signature Wrapping variants to replay
oxytalon auth redirect https://app/callback evil.example    # redirect_uri bypass candidates
oxytalon auth redirect-scan 'https://idp/authorize?...' evil.example --dry-run   # send them (a job)
```

The **redirect scan** sends each `redirect_uri` bypass candidate (other hosts, suffix and subdomain confusion, userinfo, backslashes, encodings, scheme tricks) to the authorization endpoint and raises a finding when the server redirects to the attacker host. Redirects are never followed, so nothing reaches that host. History and Site map menus send a flow to the workbench. ES256 and EdDSA tokens are shown but not yet signed or verified.

## Scanning and attacks

Jobs that send: every request goes through the scope-checked connector, with rate limits, budgets and cancel.

### Fuzzer and race mode

The desktop calls this tool the **Intruder**; the CLI and the API keep the name `fuzz`. A fuzz job takes a base request (a replay session, a flow, or a raw request with a target), finds its insertion points, and sends one request per combination of payloads. Points are marked in the bytes (`§value§`; `--marker` changes the markers, `--marker '{{,}}'` for a pair) or found automatically (`--auto`: query, form and JSON values and cookies; `--auto=query,header` to choose, headers included). The marked value is the point's default. HTTP/1.x requests are sent byte for byte with only the payload changed (`--update-content-length` is opt-in); HTTP/2 requests go through the replay HTTP/2 path.

| Attack | Payload sets | Requests |
| --- | --- | --- |
| `sniper` | 1 | each point in turn, the others keep their default: points x payloads |
| `battering_ram` | 1 | the same payload in every point |
| `pitchfork` | 1 per point (or 1 for all) | sets in step: the shortest set |
| `cluster_bomb` | 1 per point (or 1 for all) | every combination (the last point changes fastest) |

```
oxytalon replay show login --raw > req.txt                         # mark points: user=§admin§
oxytalon fuzz start --session login --payloads file:users.txt --dry-run   # points, count, limits; nothing sent
oxytalon fuzz start --session login --payloads file:users.txt --process url --baseline --grep error
oxytalon fuzz start --from-flow 1234 --auto --payloads "list:',\",<x>" --attack battering_ram
oxytalon fuzz start --target https://api.acme.test --raw req.txt --attack pitchfork \
    --payloads file:users.txt --payloads range:1000:1999 --rate 5 --stop-on-status 429 --wait
oxytalon fuzz list                                                  # every job, races included
oxytalon fuzz status 3 --wait
oxytalon fuzz results 3 --sort length --desc --limit 50
oxytalon fuzz results 3 --filter 'status>=500 OR resp.body~"syntax error"' --anomalies
oxytalon fuzz clusters 3                                            # kinds of response, the odd ones out, slow ones
oxytalon fuzz clusters 3 --similarity 0.75 --ignore-key session_id  # merge pages that reflect long payloads
oxytalon fuzz pause 3 ; oxytalon fuzz resume 3 ; oxytalon fuzz cancel 3
oxytalon fuzz rm 3 ; oxytalon fuzz rm --all                         # remove finished jobs (flows stay)
oxytalon race --session redeem -n 20                                # 20 copies, arriving together
oxytalon race --session redeem --payloads list:A1,B2,C3             # one variant per payload
```

- **Payloads**: `file:PATH` (one per line, read by the client), `list:a,b,c`, `range:FROM:TO[:STEP[:WIDTH]]`, `hex:...`, `-` for stdin; generated: `dates:FROM:TO[:STEP[d|w|m|y]][:FORMAT]`, `brute:CHARSET:MIN:MAX`, `null:COUNT[:VALUE]`, and variants of a base list: `subst[a=4,s=$]:BASE` (character substitution), `case[upper,lower,...]:BASE`, `flip[0,7]:BASE` (bit flips), `users:BASE` (usernames from full names); `copy:POINT` copies another point's payload; from the payload library: `lib:GROUP` (a built-in group such as `lib:xss`, `lib:sqli`; `oxytalon payloads list` names them all) and `ext:ID[/NAME][:JSON]` (a loaded extension's payload group); join sources with `+`. **Processors**, in order, for all sets (`--process`) or one (`--set-process N:PROC`): `url`, `url_all`, `url_chars:CHARS`, `url_decode`, `base64`, `base64url`, `base64_decode`, `hex`, `html`, `html_decode`, `upper`, `lower`, `capitalize`, `first_upper`, `title`, `swap_case`, `reverse`, `prefix:TEXT`, `suffix:TEXT`, `hash:sha224|256|384|512`, `replace:/REGEX/REPL/` and `skip:REGEX` (a skipped payload is recorded as not sent); `--payload-workflow NAME` runs a [workflow](#workflows) last.
- **Grep payloads** (`--grep-payloads`) flags a response that reflects the request's payload. **Recursive grep** (`--recursive-grep REGEX`, `--recursive-literal`, `--recursive-seed`) extracts a value from each response and places it in the next request's single point, one request at a time. **Redirects** are followed on request (`--follow-redirects on-site|in-scope`, `--redirect-cookies`); the final response is graded and each hop recorded.
- **Rate limits**: a 429, a 503 with `Retry-After` or rate-limit words, or a WAF block page is *throttling*, never a result: the request is waited out (`Retry-After`, else backoff) and sent again up to `--retries` times, and concurrency and rate are lowered while it lasts (`--no-adaptive` keeps them). Every result has an outcome: `tested`, `failed` (sent, no answer), `throttled` or `unreachable` (never tested), `not_sent` or `refused`. `fuzz results --untested` lists what still has to be sent, and `fuzz continue ID` sends only that, never a request that was already tested.
- **Payload library**: a built-in catalogue of attack payloads (XSS, SQLi, NoSQL, traversal, command injection, SSTI, SSRF, LFI, XXE, CRLF, open redirect, LDAP, XPath and a general fuzz list) plus the payload groups every loaded extension provides. `oxytalon payloads list` names the groups and `oxytalon payloads show GROUP` prints one; use a group as a payload source with `lib:GROUP` or `ext:ID[/NAME]`. In the desktop app the request editors in Replay and Intercept have an **Insert payload ▸** menu (grouped by type, including an extension's custom list), and an Intruder payload set can be a **Library** group.
- **Resource pools**: `oxytalon pools list|add|edit|rm` defines named budgets (concurrent requests, requests per second) that several jobs share; `--pool NAME` puts a fuzz, active, template, mining or smuggling job in one. With `--default` (`pools add`, or `pools edit NAME --default on|off`) one pool is what every job uses that names none, access checks and the requests of workflows included. Races, single sends by hand and the macros and token requests of session profiles do not draw from it.
- **Safety**: every request goes through the scope-checked connector. A payload that would take a request out of scope (in the `Host` header, the path's authority, an SNI) is refused and counted (`refused`), never sent, and gets no flow. Defaults are conservative: 4 requests in flight, 10 per second, at most 10 000 requests per job (`--max-requests`, up to 1 000 000), 15 s per request. Stop conditions: `--stop-on-status`, `--stop-error-rate` (after 20 requests), `--stop-time-ms`. Cancel stops at once: requests in flight are aborted. The agent kill switch stops agent jobs.
- **Results** keep metadata only, linked to each request's flow (no copied bytes): payloads, status, body length, time, words, lines, grep matches (`--grep` is a case-insensitive literal; `--grep-regex` extracts its first group) and anomaly hints (`status`, `length`) against the `--baseline`. Sort on `seq`, `status`, `length`, `time`, `words` or `lines`; `--filter` takes the [query language](#query-language) and applies it to each result's flow.
- **Clusters** (`fuzz clusters`) group a fuzz or race job's responses by kind, which works better than the length hint when payloads are reflected: same status, and at least `--similarity` (default 0.9) of their words in common once dynamic values are ignored (timestamps, ids, CSRF tokens, as in the [Comparer](#comparer-response-differential-analysis); `--ignore`, `--ignore-key`, `--ignore-header`, `--strict`). The most common kind comes first; each other kind is compared with the baseline (result 0), or with the most common kind, and says what differs (status, headers, body, structure) with a summary and example payloads. Slow responses (3 times the median and `--timing-ms`, default 1000, above it) are listed apart, for time-based injection. Reads the stored flows and sends nothing; at most the first 2 000 results and 32 KiB of each body. Over the API: `ClusterJobResults`; MCP: `job_clusters` (read-only); desktop: **Group by kind** above the results table, where clicking an example shows its request and response.
- **Race**: HTTP/1.x targets get last-byte sync (N connections, all but the last byte sent, then the last bytes back to back); HTTP/2 targets get single-packet sync (N streams on one connection, every stream's final DATA frame released in one TCP write). The report gives the release spread, the number of writes the final frames took, and per request the release offset, time to first byte and completion, in microseconds. On loopback, measured in the tests: HTTP/2 10 streams released in 1 write, 85 µs between the first and last stream reaching the origin; HTTP/1.1 10 connections (10 variants) released within 68 µs, arriving within about 260 µs. Run `cargo test -p oxytalon-core --test jobs -- --nocapture race` to measure on your machine.
- **Jobs** have a state: `queued`, `running`, `paused`, `done`, `cancelled`, `failed`, or `interrupted` (the daemon stopped or restarted while the job ran; it is not resumed). Every change is a `JobUpdated` event (`oxytalon events`), throttled to about four a second while running. Flows carry the job's actor as their origin. Audit: `fuzz.start`, `race.start`, `job.pause`, `job.resume`, `job.cancel`, `job.finish`, `job.interrupted`.

The desktop app's **Intruder** view (Ctrl+Shift+I) holds one tab per attack (renamable; **+** adds one). Each attack has the sub-tabs **Positions** (the base request with renamable versions and Back/Forward history, **Mark §…§** and **Clear markers** on the attack-type line, **Start attack** and **Preview**), **Payloads** (one set per point, its source and its own processors), **Settings** (limits, grep, **Define extract…** which builds an extract rule from text you select in a sample response, redirects, retries, resource pool) and **Results**. Send requests to it with **Send to Intruder** from History, the Site map, Replay or the Organizer. The results table updates live; the table is virtualised, sorted by the daemon when you click a sortable header, filtered with the query language, and selecting a row shows its request and response. **Group by kind** lists the kinds of response with how each differs from the baseline, and the slow responses. Race jobs show their timing. Screenshots: `docs/screenshots/desktop/fuzzer-*.png`.

The **Dashboard** view lists everything OxyTalon itself sends, whoever asked for it: every tool's jobs (fuzz, race, active, template, crawl, mining, smuggling, DOM and the rest), and between them what is sent outside a job (Replay, WebSocket replays, access checks, compared identities, extension commands, session macros and checks). Such **single sends** share a line when one sender used one tool on one host without a pause of ten minutes; **Show in History** opens their requests. What runs comes first, then the latest. Filters: jobs or single sends, kind, state, who started it (people, agents, or one of them), period, and text in the name or host. Jobs have Open in Intruder or Results, Findings, Pause, Resume, Cancel, Continue and Remove. Browser traffic through the proxy is in History, not here. On the command line, `oxytalon fuzz list` has the jobs and `oxytalon logger sends` the rest. Above the list, cards show running jobs, requests in the last hour, new findings today and approvals waiting, a breakdown of findings by severity and by status, and each resource pool's use. Pools are defined in the Project view.

**Agents** start jobs with the MCP tools `fuzz_start` and `race_start`. Under policy `ask` the whole job is one approval showing the base request with its points marked, the payload counts, the planned request count and the limits; the budget counts the planned requests, so a job larger than what is left of the budget is refused. `jobs_list`, `job_status` (with `wait_s`), `job_results` (20 rows by default, at most 100, with `next_offset`) and `job_cancel` follow it; reading needs no approval, and an agent may pause or cancel its own jobs without asking (it cannot touch other jobs).

#### Scripted attacks

`oxytalon script` runs an attack written as a short JavaScript program, like Turbo Intruder's Python scripts. The script queues requests, judges every answer and may queue more because of it.

```js
engine({ concurrency: 10, rate: 50, maxRequests: 5000 });
for (let i = 1; i <= 500; i++) queue(String(i));      // fills the §…§ points of the base request

function handleResponse(req, resp) {
  if (resp.status === 200 && resp.body.includes("invoice")) return "invoice";   // interesting, with a mark
  return false;
}
```

```
oxytalon script --script ids.js --from-flow 42 --dry-run   # reads the settings; nothing sent
oxytalon script --script ids.js --from-flow 42             # or --session S, or --target URL --raw FILE
oxytalon fuzz results 7 --anomalies                        # what the script called interesting
```

- `engine({...})`: `concurrency` (10, at most 256), `rate`, `maxRequests` (10,000, at most 1,000,000), `requestsPerConnection`, `pool`, `fixContentLength`, `gate`.
- `queue(a, b, ...)` or `queue({ payloads, raw, label, gate })`, also from `handleResponse(req, resp)`; `log(text)` writes to the job's log.
- **Races**: `gate: "single_packet"` (HTTP/2) or `"last_byte"` (HTTP/1.x) releases the requests queued under one `gate` label together, at most 100 at a time. Rate and concurrency do not apply inside a race.
- **Sandbox**: no network, files or timers. Every queued request goes through the scope check. A script is at most 64 KiB; its top-level code gets 2 seconds. Throttled answers go to the script and are not sent again.

The desktop has **Script** beside Fuzz and Race in Intruder, with starters. Agents use `script_start`, one approval at a cost of `maxRequests`.

### Active scanning

The active scanner sends attack variants of requests you recorded and reports what the responses give away. **69 rules** ship, most ported from ZAP's active scan rules: SQL injection (error, boolean and time-based for MySQL, PostgreSQL, MSSQL, Oracle, SQLite and HSQLDB), NoSQL (MongoDB), LDAP, XPath, HQL, XSLT and SOAP injection; OS command injection (output- and time-based), code and expression-language injection, SSTI (in-band and blind); reflected, stored and out-of-band XSS; path traversal, remote file include, XXE (in-band and out-of-band) and SSRF (out-of-band); CRLF, host-header, open redirect, parameter pollution and tampering; CORS, JWT, GraphQL, padding oracle, 403 bypass, cross-domain policy and web cache deception; exposure checks (backup and hidden files, `.env`, `.git`/`.svn`, `WEB-INF/web.xml`, Spring Actuator, cloud metadata, ELMAH, `trace.axd`); and out-of-band CVE checks for Log4Shell, Text4Shell and httpoxy, plus Shellshock and Spring4Shell. A payload-free **Backslash Powered Scanner**-style rule (`active/backslash`) finds injection by differential probing: it sends harmless character pairs that a parser treats differently and reports a point whose answers split consistently. [docs/CHECKS.md](CHECKS.md#active-scan-rules) lists what each one sends and when it reports.

```sh
oxytalon active rules                                         # the rules and whether the default policy runs them
oxytalon active scan --from-flow 42 --dry-run                 # the plan: targets, rules, insertion points, request estimate
oxytalon active scan --from-flow 42 --from-flow 43            # scan recorded requests and wait for the end
oxytalon active scan --subtree app.test/api --no-wait          # every recorded route under a site-map subtree
oxytalon active scan --target https://app.test --raw req.txt --rule active/sql-injection --strength high
oxytalon active status 7 [--wait] | results | cancel 7
oxytalon active policy show | set --strength low --disable-rule active/command-injection
oxytalon findings list --source active
```

A scan is an `active_scan` job. It varies one insertion point at a time: query, form, JSON (nested, typed), GraphQL variables and inline argument literals (JSON bodies, batches and `application/graphql`; labels `graphql:var:<path>` and `graphql:arg:<field.arg>`), the string and number fields of gRPC, gRPC-Web and `application/x-protobuf` bodies (read without a schema; labels by field number such as `protobuf:3.1`, `protobuf[1]:2` for a later message; lengths and frame prefixes rewritten), multipart and XML values by default, and on request path segments (`--points path`), cookies, chosen headers (`--header User-Agent`, `--header default`) and parameter names. Each value is re-encoded for where it sits and `Content-Length` is fixed. The **policy** sets the strength (how many payloads: low, medium, high, insane), the threshold (the confidence a finding needs: low, medium, high) and which rules and categories run. The project keeps a default policy (`active policy set`, people only, audited). The request count is estimated up front, and limits apply: 4 in flight, 10 requests/s and at most 5,000 requests by default, plus an optional per-host cap and time limit. Scans can run through a session profile (`--session-profile`) to stay logged in.

Findings land in the same findings store, with source `active`, the rule, ZAP alert, CWE and WASC, the insertion point (`query:id`), the payload and the flows that prove it. One finding per rule, host, path and insertion point; scanning again adds occurrences, not duplicates. Evidence and payloads are redacted like passive findings, and reports (Markdown, HTML, JSON, SARIF) include them. Only the probes that back a finding are stored as flows (tagged with the job), unless you pass `--record-all`.

**Verification.** Before a finding is recorded the scanner tries to prove it again with fresh values (`--verify off|standard|thorough`; standard, the default, verifies Medium and higher): a new canary must come back unescaped, an error must follow the payload and not a harmless value of the same length, true and false conditions must keep answering differently, a delay must scale with what was asked, a file must not also be served under a made-up name. Part of `--max-requests` is set aside for it. The result is the finding's tier (see [Verification, suppression and retest](#verification-suppression-and-retest)); a refuted finding stays listed, greyed out. `--found-inputs` also attacks hidden inputs that Param Miner found on the same route.

**Behind a WAF.** An answer from something in front of the target (a WAF's block page, a browser challenge or captcha, a rate limit) is never read as the application's own, so it raises no finding and does not count as tested. A rate limited probe is sent again up to 3 times, after `Retry-After` or a growing pause, and the scan slows down and speeds up again by itself. A bare 403 that names no WAF is told apart from the application's own with two control requests, an attack and a harmless word in a parameter the application does not know. When even the ordinary request no longer gets through, or a rate limit never lifts, the scan stops and says so. `active status` (also the job in the desktop app and `job_status` over MCP) then shows a **waf** part: which product, how many probes were blocked, challenged or rate limited, and the checks that were not, or only partly, tested. A scan that met nothing of the kind has no such part. A retest works the same way: a finding whose check is blocked is *inconclusive*, never "not reproduced". Template scans and Param Miner work the same way (`templates status`, `mine status`): a block page is no match and no input found, a name that a WAF refuses is listed as not tested instead of taking its whole batch with it, and nothing more is sent to a target that blocks its ordinary request. Templates tagged `waf` do see block pages, since those are what they look for. OxyTalon does not try to get around a WAF; to test what is behind it, have your address allowed.

**Safety.** Every probe goes through the scope-checked connector, so scope is checked after DNS and an out-of-scope request is refused, counted and never sent. Redirects are never followed. Rules that change state or load the target heavily are marked intrusive and are off unless the policy opts in (`--intrusive`); 16 of the 69 are. The default payloads only read: the command-injection rule runs `cat /etc/passwd`, `type win.ini` or `get-help`, never anything that writes. Still, an active scan sends hundreds of unusual requests: run it only against systems you are authorised to test, and expect logs and alerts on the other side. Agents (MCP `active_scan_start`, with `dry_run` for the plan, and `active_rules_list`) need one approval that shows the targets, policy, request estimate and any intrusive opt-in first. Their budget counts the estimate, and the kill switch cancels their scans.

The desktop app has **Active scan…** on a flow in History (button and context menu) and on every host and folder in the Site map. It opens a dialog for the rules, strength, threshold, insertion points and limits, with **Preview** and **Start scan**. The scan shows on the Dashboard with its progress and a cancel button, and its findings in Findings, with source, tier and payload.

### Templates (Nuclei format)

OxyTalon runs Nuclei-format HTTP templates natively, in Rust. It never runs the nuclei binary and never downloads anything: get the community templates yourself and point OxyTalon at them.

```
git clone https://github.com/projectdiscovery/nuclei-templates ~/nuclei-templates
git -C ~/nuclei-templates checkout <commit>          # optional: pin a commit for repeatable scans
oxytalon templates check ~/nuclei-templates/http     # what loads, what is skipped (by reason), errors with file:line
oxytalon templates dirs --set ~/nuclei-templates/http   # the project's default directories (person-only, audited)
oxytalon templates list --tags cve --severity high,critical
oxytalon templates run --url https://app.test/ --tags exposure,misconfig --dry-run   # the plan: templates, skipped, request estimate
oxytalon templates run --url https://app.test/ --tags exposure,misconfig --wait
oxytalon templates run --sitemap --host '*.app.test' --severity medium,high,critical
oxytalon templates status 7 [--wait] | results 7 [--requests] | cancel 7
oxytalon findings list --source template
```

Templates come from `--templates PATH` (repeatable), the project's default directories and `<project>/checks/` (project-local checks). A scan is a `template_scan` job: it estimates its requests up front, runs with conservative limits (4 in flight, 4 per host, 10 requests/s, at most 10,000 requests, all adjustable), and can be paused and cancelled. Matches become findings with source `template` that carry the template id, tags, CVE/CWE/CVSS and the matched flow as evidence. They are de-duplicated, redacted, and included in every report.

The supported subset covers HTTP requests (path and raw), payloads with batteringram, pitchfork and clusterbomb attacks, word, regex, status, size, binary and DSL matchers, regex, kval, JSON and DSL extractors, multi-request templates with extractor values and `req-condition`, redirects, variables and most DSL helpers. Anything outside it is **skipped with a reason, never half-run**: other protocols, headless, code, JavaScript, `flow`, workflows, interactsh/OAST, unknown DSL functions (MD5 and SHA-1 among them) and templates that need `-var` inputs. With the full library, about 8,800 of 14,655 files load. [docs/TEMPLATES.md](TEMPLATES.md) lists every feature and skip reason.

**Safety.** Every template request goes through the same scope-checked connector as everything else. A redirect that leaves scope is refused and not followed, and nothing is sent to a host outside scope. Templates tagged `dos`, `intrusive`, `fuzz` or `bruteforce` are left out unless you opt in with `--include-tags`. Plans and approvals show any opt-in first. Agents (MCP `templates_list`, `template_scan_start` with `dry_run`) use only the project's template directories. They can set those with `templates_dirs_set` (read them with `templates_dirs`); that is a change under the agent policy, so with policy `ask` a person approves the paths first, and their scans need one approval that shows the targets, filters, opt-ins, template count and request estimate. Their budget counts the estimate. Template files are code you choose to run against a target: read what you opt in to.

The desktop app's Site map has **Run templates…** on every host and folder (context menu, or the button above the flow list). It opens a dialog for template directories, filters, opt-ins and limits, with **Preview** (the plan) and **Start scan**. The scan shows on the Dashboard, and its findings in Findings. With `--verify` (standard by default) a High or Critical match is run again and against a made-up path under the target: matching again with a quiet control confirms it, matching the made-up path too refutes it as a catch-all.

### Request smuggling

Detection of HTTP desync between front-end and back-end servers, off by default (`oxytalon modules enable smuggler`) because it is intrusive. 25 techniques:

- **HTTP/1.x**: CL.TE, TE.CL, 16 TE.TE header obfuscations, CL.0, 0.CL, client-side desync and connection-state reuse.
- **HTTP/2 downgrade**: H2.CL, H2.TE and CRLF injection (request splitting), sent over a hand-built HTTP/2 layer because a normal client refuses to emit them.

```
oxytalon smuggle techniques
oxytalon smuggle scan --from-flow 12 --dry-run      # or --subtree, or --target with --raw
oxytalon smuggle scan --from-flow 12 --technique cl.te --technique h2.cl
oxytalon smuggle results
```

Each technique first sends a safe timing probe, then smuggles a harmless prefix and reads it back on the scanner's own follow-up request, never another user's. A finding is confirmed only when the server accepted the attack request and the follow-up came back different, in every verification round; some rounds give a possible finding and timing alone a tentative candidate, each saying so in its title. Findings carry the proof request (CWE-444). The desktop has a **Smuggler** view and **Smuggle scan…** on History flows and Site map nodes.

### Upload scanner

What a server does with an uploaded file. The module `upload` is off by default (`oxytalon modules enable upload`), because it leaves files on the target. It sends a captured upload again with files of its own in the file field.

| Technique | What it tries | Judged by |
| --- | --- | --- |
| `served-active` | an HTML or SVG marker served back so that a browser would run it | the response |
| `filename-traversal` | `../` in the file name, reachable outside the upload folder | the response |
| `extension-bypass` | `.phtml`, double extensions, a trailing dot, a null byte | OAST callback |
| `content-type-bypass` | an image's content type or magic bytes over server code | OAST callback |
| `xxe-upload` | an external entity in SVG, XML, DOCX or XLSX | OAST callback |
| `ssrf-url` | a field that takes the address of a file to fetch | OAST callback |

```
oxytalon upload techniques
oxytalon upload scan --from-flow 57 --dry-run        # or --subtree host/path, --api ID, --target with --raw
oxytalon upload scan --from-flow 57 --field avatar --technique served-active --strength high --rate 5
oxytalon upload results
```

A file that merely lands is tentative; one served back active, or reached outside its folder, is likely; execution, XXE and SSRF are confirmed only by a callback with the id of that very upload. Without OAST the techniques that need it are left out. The files only show a marker or call back. The desktop has the **Upload** view and **Upload scan…** on History flows and Site map nodes; agents use `upload_scan_start` (approval) and `upload_techniques_list`.

### DOM security

A DOM scanner in the spirit of DOM Invader, off by default (`oxytalon modules enable dom`; it needs the browser crawler). It loads each page in the daemon's headless Chromium behind a private proxy listener, so every request is scope-checked and counted, and watches what the page's own scripts do with what you control:

| Finding | CWE | What it means |
| --- | --- | --- |
| `dom/xss` | 79 | A source (fragment, query, path, `document.referrer`, `window.name`, storage, cookies, a web message) reaches an HTML or code sink (`innerHTML`, `document.write`, `eval`, ...). |
| `dom/open-redirect` | 601 | A source decides where a navigation sink (`location`, a link, a frame) goes. |
| `dom/prototype-pollution` | 1321 | A query or fragment like `__proto__[x]=y` adds a property to `Object.prototype`. |
| `dom/postmessage-origin` | 346 | A `message` handler never checks the sender's origin. |

Each page is first loaded with an opaque tracer in every source (a segment added to the path gets a load of its own, since most servers answer it with another page); the instrumentation reports which tracer reaches which sink. For each reach a second load checks which break-out characters survive, and a third plants a harmless marker (a custom element that never runs, or a navigation to an unregistrable `.invalid` host that is refused) to confirm it. Confirmed findings are tier confirmed, a break-out without a marker likely, a reach alone tentative. No exploit payload is sent.

```
oxytalon dom scan https://app.test/ https://app.test/search --dry-run
oxytalon dom scan https://app.test/ --max-pages 50 --per-page 64 --max-requests 2000
oxytalon dom status 9 --wait | results 9 | cancel 9
oxytalon dom shapes 9            # page structures: pages built from one template grouped
oxytalon dom pages 9 --shape HASH ; oxytalon dom snapshot 4 --dom
```

The scan also keeps each page's DOM after scripts ran and groups pages with the same structure. The desktop has a **DOM** view (scan form and the captured structures as a tree) and **DOM scan…** on History flows and Site map nodes; what pages do while you browse them yourself is listed live, without a scan, in the **Browser** view ([Managed browser](#managed-browser)); agents use `dom_scan_start` (one approval, costed at the request budget) and the read tools `dom_shapes_list`, `dom_snapshots_list`, `dom_snapshot_get`.

### Access-control comparison

Broken access control is about *who* is served a resource, not what a request contains, so it is found by replaying the same request as a different identity and seeing whether the resource still comes back. Browse the app as a privileged user so its requests are recorded, then run an access scan naming one or more **test profiles** — a lower-privilege user, or an unauthenticated one (a [session profile](#session-handling-csrf-tokens-cookie-jar-macros) each). For every selected flow OxyTalon replays the request to establish a baseline (as-is, the identity it was captured with, or under `--baseline-profile`), then once per test profile, and compares each reply to the baseline:

```sh
oxytalon access run --flow 42 --flow 43 --profile user-b --profile anon   # replay two flows as two identities
oxytalon access run --flow 42 --profile anon --baseline-profile admin      # baseline under a named profile
oxytalon access run --flow 42 --profile user-b --similarity 0.95           # stricter "same resource" bar
```

A test identity served an **equivalent** reply (same status class, and a 2xx body at least `--similarity` similar to the baseline's, default 0.90) means access control is not enforced for that request: a **Broken access control** finding (CWE-285), recorded under the `access` source (`oxytalon findings --source access`) with the numbers for a person to confirm. A match alone cannot tell a page the identity must not see from one every identity may see (a shared page, or users of the same role), so its severity depends on what you tell the scan: with `--expect-denied` (the test identities should be denied: lower privilege or anonymous) it is **High**, Medium confidence; without it **Low**, low confidence, titled *(unconfirmed)*. Running the scan again with `--expect-denied` raises the same finding to High. This is the rule the API authorization matrix follows without a saved policy. A deny or a login redirect (401, 403, 3xx) is reported as *enforced*; same status but different content (each identity's own data) is *different* and not flagged. The replays go through the scope-checked connector like any other send, so an out-of-scope target is refused and never reached, and the scan is one audited action (`access.scan`) that counts against an agent's budget. This fits the Web Security Academy's large access-control topic.

`unauthenticated` is a built-in identity: no session profile, with the `Cookie` and `Authorization` headers removed. Two more checks go beyond replaying a request as is:

- **Horizontal IDOR** (`access horizontal`): OxyTalon finds the request's object-id slots (path segments, query parameters and JSON fields shaped like ids). `--swap PROFILE=FLOW[,FLOW...]` names each other identity and flows it recorded; the ids in those flows' requests are put into the matching slots, one at a time, and the request is replayed under that identity. A reply equivalent to the original user's baseline is flagged (`access/horizontal-idor`). A request with no id-shaped slot is refused with a message.
- **Vertical privilege** (`access vertical`): an admin (or other higher-privilege) request replayed as each lower identity, as captured and with each other method (`--methods`, default GET, POST, PUT, PATCH, DELETE; the request's own method is skipped), to find functions that only hide their link from lower roles. An equivalent reply is flagged (`access/vertical-escalation`), High with `--expect-denied` and Low (unconfirmed) without, as for `access run`.

```sh
oxytalon access horizontal --flow 42 --swap user-b=51 --swap user-c=60,61   # alice's order, as bob and carol with their own ids
oxytalon access vertical --flow 77 --profile user-b --profile unauthenticated
oxytalon access vertical --flow 77 --profile user-b --methods GET,DELETE --expect-denied
```

Both use the same verdicts and similarity bar as `access run`, record findings under the `access` source, and are one audited, budgeted action each. Agents use the MCP tools `access_run`, `access_horizontal` and `access_vertical` (held for approval under `ask`). In the desktop app, **Access check…** on a History flow opens the **Access control** view with the flow filled in; it runs all three checks, keeps each run as a matrix of identities against requests with each verdict, and lists the stored access findings.

### Out-of-band testing (OAST)

Blind vulnerabilities (SSRF, blind XXE, out-of-band command, SQL or template injection) show up as a callback: the payload makes the target contact a URL we watch. OAST is **off** for every project until you choose a provider. The core (callback URLs, polling, `oast` commands), the [Collaborator](#collaborator) and the active-scan wiring are in place: a rule mints a probe, sends it, the scan sweeps for callbacks that land after the rule finishes, and the Collaborator keeps watching after the scan ends. The first out-of-band rule, `active/ssrf`, ships; more rules and the Nuclei templates that need interactsh come next.

```sh
oxytalon oast configure --provider interactsh                        # ProjectDiscovery's public servers (oast.fun, oast.pro, ...)
oxytalon oast configure --provider interactsh --server oast.example.com --token ...   # your own interactsh server
oxytalon oast configure --provider self-hosted --public-url http://203.0.113.7:8099 \
    --listen 0.0.0.0:8099 --allow-remote                             # a listener the daemon runs, e.g. on your VPS
oxytalon oast configure --provider off
oxytalon oast status                                                 # provider, server, listener, a sample callback URL
oxytalon oast test                                                   # prints a URL; curl it and see the callback land
```

- **interactsh.** A client of an [interactsh](https://github.com/projectdiscovery/interactsh) server, public or your own: callbacks over HTTP, DNS, SMTP and more. The daemon registers an RSA-2048 key; the server encrypts every interaction to it (RSA-OAEP and AES-256-CFB), so only the daemon can read them. Still, a public server sees that a callback happened, from where, when and what was sent, and `oast status` says so: *with a public interactsh server, callback data passes through a third-party server; a self-hosted listener is preferable for client engagements.* That is a note, not a gate: choose what fits the engagement. A token (`--token` or `OXYTALON_OAST_TOKEN`) is stored in the project and never printed or audited. Servers are reached over HTTPS, verified against the operating system's trust store (the Windows certificate store, the macOS keychain, the Linux and BSD bundles), or against the PEM file in `SSL_CERT_FILE` when it is set.
- **self-hosted.** An HTTP listener in the daemon, for example on the [VPS](#remote-daemon-hostingervps) that runs it. `--public-url` is the address payloads carry and must reach `--listen`. With only an IP, the callback id goes in the path (`http://203.0.113.7:8099/{id}`). With a wildcard DNS record (`*.oast.example.com` to the VPS) and `--wildcard`, it goes in the host name (`http://{id}.oast.example.com`), which also catches payloads that only control a host. The listener binds loopback unless `--allow-remote`; it only receives, and answers every request with the same empty `200`. DNS callbacks need a DNS listener, which is not built yet; use interactsh for DNS-only payloads.
- **Scope.** Traffic to an interactsh server does not go through the scope-checked connector: the OAST server is infrastructure you chose, not a target. Everything sent to targets still does.
- The backend starts on first use and stops when you reconfigure or the daemon stops (an interactsh registration is removed). `oast.configure` is audited (people only).

#### Collaborator

OAST is also a tool of its own, not only something the scanner uses. Mint a payload, put it anywhere (a profile field for blind XSS, a webhook or avatar URL for SSRF, an e-mail field, a DNS name in an XXE entity), and every callback it causes is recorded with what it belongs to:

```sh
oxytalon oast new --label "blind XSS: support form" --flow 812      # url, dns name and (interactsh) e-mail address
oxytalon oast interactions --follow                                  # callbacks as they arrive: kind, caller, delay, payload, job, rule
oxytalon oast interactions --job 14 --full                           # one scan's callbacks with the raw DNS question, HTTP request or SMTP conversation
oxytalon oast payloads --hit                                         # payloads that got a callback (minted by hand and by active scans); `oast list` is the same
oxytalon oast show ID                                                # one payload: its forms, associations and every callback in full
```

- **Payloads.** Each is a unique id under the backend's domain, in up to three forms: a URL, a bare DNS name (when the host carries the id) and an e-mail address (interactsh, which receives SMTP). A payload can be tied to a flow, a job or a finding (they must exist) and carries a label and a note. Minting sends nothing to any target; it is audited as `oast.payload`.
- **Watched, and stored.** A watcher in the daemon polls every watched payload every 2 s, stores each callback (kind, caller, time, the raw request, capped) and publishes it as an event: the desktop's **Collaborator** tab and `--follow` show it at once. Payloads and callbacks live in the project, so they stay after a restart. A self-hosted listener with the same public URL takes its payloads back when it starts again; an interactsh registration ends with its session, so its payloads stop receiving then (say so in a report rather than assume silence).
- **Active scans.** Every payload an out-of-band rule mints is stored with the job, the rule, the request (`GET https://shop.example/avatar?url=…`) and the insertion point that carried it, and linked to the finding its callback confirmed. A check still waiting when the scan's end-of-scan sweep (about 6 s) is over is handed to the watcher: a callback that arrives minutes or days later is recorded as **late**, with its delay, and raises the finding then, backed by the attack request that carried the payload.
- **API, MCP, desktop.** `OastNewPayload`, `OastGetPayload`, `OastListPayloads`, `OastListInteractions` and an `oast_interaction` event; MCP `oast_new_payload` (no approval: it sends nothing) and the read-only `oast_payloads` and `oast_interactions` (raw text marked untrusted). The desktop's **Collaborator** tab sets the provider, mints payloads (copy URL, DNS name, e-mail), lists payloads and callbacks live with the raw text, and **OAST payload for #N…** in History ties one to a request. The callback's raw text is what the caller sent: it is shown as plain text and never interpreted.

### Collaborator Everywhere

A module (`collaborator-everywhere`, **off** by default, needs OAST) that automates the OAST payload: as in-scope proxied traffic passes, it injects a unique callback payload into the request's **trust headers** — the ones a reverse proxy, load balancer or framework might act on — and ties any callback back to the exact flow and header. It catches blind SSRF and header-driven injection you would never think to test by hand, in the background, while you browse.

- **Which headers.** By default `X-Forwarded-For`, `X-Forwarded-Host`, `Referer`, `True-Client-IP`, `X-Real-IP`, `Forwarded`, `X-Forwarded-Server`, `X-Host`, `Client-IP` and `CF-Connecting-IP`. Each carries the payload in the form that header expects: the full callback URL (`Referer`), a bare callback host, or `host=…` for `Forwarded`.
- **Where.** Only in-scope requests, limited to the host globs you set (empty = every in-scope host). The payload is added to the request the proxy forwards; History keeps the request as received.
- **What you get.** A DNS, HTTP or SMTP callback is correlated to the flow and header that carried it and raised as a `collaborator-everywhere/out-of-band-header` finding, with the request as evidence.

```sh
oxytalon modules enable collaborator-everywhere     # needs OAST configured first
oxytalon proxy collab-everywhere show                     # the headers injected and host filters
oxytalon proxy collab-everywhere set --host '*.acme.test' # limit to one host; --header to choose headers, --reset-headers, --clear-hosts
```

Only a person changes the settings (MCP `collab_everywhere_show` is read-only). The callbacks arrive and are shown exactly as the OAST Collaborator's are.

## Discovery and attack surface

Find what the application exposes beyond what the browser showed.

### Crawler

A crawl walks a site from one or more seed URLs, following links and GET forms, reading `robots.txt` and the `Sitemap:` URLs it names. It is a job like the fuzzer and active scanner: progress, pause and cancel, a request estimate on `--dry-run`, and every request goes through the scope-checked connector — a page outside the engagement is refused, counted and listed, never fetched. URLs are canonicalised and de-duplicated so each resource is visited once. Each page becomes a seed flow (stored, with its response); replay, the fuzzer, active scans and access scans start from them by flow id, exactly as with an import.

```
oxytalon crawl start https://acme.test/ --dry-run                  # plan: seeds, limits; nothing sent
oxytalon crawl start https://acme.test/ --max-depth 4 --max-pages 300
oxytalon crawl start https://acme.test/ --session-profile lab      # authenticated crawl
oxytalon crawl start https://acme.test/ --submit-forms --ignore-robots --rate 5
oxytalon crawl status 7 --wait
oxytalon crawl results 7                                           # each page: status, depth, how it was found, URL
oxytalon crawl cancel 7
```

By default a crawl stays on the seed hosts (`--cross-host` and `--host NAME` widen it, always inside scope), follows GET forms but not POST (`--submit-forms` opts in, since a POST can change state), obeys `robots.txt` (`--ignore-robots` turns it off), and stops at depth 3, 500 pages or `--max-duration` ms. Limits: `--max-depth`, `--max-pages`, `--per-host`, `--rate`. Over the API: `StartCrawl`.

In the desktop app, the **Crawler** tab does the same: type seed URLs (or use **Crawl from here…** on a Site map node), set the limits, session profile and options, then **Preview** the plan or **Start crawl**. The crawl's pages appear as they are fetched, with their status, depth and how each was found (seed, link, form, sitemap); click one to open it in History. **Pause**, **Resume** and **Cancel** control a running crawl, **Active scan…** scans every page it fetched (you review the plan first), **Show in History** filters History to them, and **Crawl again…** puts a crawl's settings back in the form.

The link crawler has no MCP tool: agents work with the pages it recorded through `flows_query` and the other flow tools, or run the browser crawler below.

#### Browser crawler (JavaScript applications)

The link crawler sees only what the HTML links to. Single-page applications build their screens with JavaScript, so their routes, views and API calls appear only when something clicks. The **browser crawler** drives a headless Chromium-family browser on the daemon's machine over the DevTools Protocol (a pipe, never a debugging port) and explores the application the way a person would: it follows links and client-side routes, clicks buttons, menus and tabs, fills and submits GET forms, and records every request the browser makes.

```
oxytalon modules enable crawl.browser                               # off by default; also enables crawl
oxytalon crawl browser https://app.acme.test/ --dry-run             # plan: the browser found, limits; nothing sent
oxytalon crawl browser https://app.acme.test/ --max-states 200 --max-requests 3000 --session-profile alice
oxytalon crawl browser https://app.acme.test/ --form-value email=test@acme.test --js-seeds
oxytalon crawl states 14                                            # each screen with the actions that reach it
oxytalon crawl endpoints 14 --dynamic                               # API calls only scripts made
oxytalon crawl do-not-click show|add WORD|rm WORD|reset             # words the crawler never clicks
```

- **One action at a time.** Each action replays its whole path from a blank page, waits until the network is quiet, then reads the page. So every request belongs to the action that caused it (the job's results name it), and every screen can be reached again from its recorded path.
- **Screens, not URLs.** A state is the route (ids collapsed) plus the shape of the page, so the same screen with other text counts once and a click that changes the page on the same URL counts as a new screen.
- **Scope, budget and rate.** The browser's only way out is a private proxy listener of the job, so scope is checked on every resolved address, and the request budget (`--max-requests`, default 2000) and rate apply to every request, scripts' included. Images, fonts and media are blocked unless `--load-assets`.
- **What it leaves alone.** A project-wide **do-not-click list** (logout, delete, remove, checkout, pay, buy, subscribe, send, publish and similar words, matched as whole words in text, id, name and link) keeps it off destructive controls; what it skipped is listed. POST forms are submitted only with `--submit-posts`, and forms needing a password or file upload without a value you gave are skipped.
- **Logged in, and staying logged in.** `--session-profile` prepares every request with the profile (cookies, tokens, signers). When a response looks logged out, or the profile's [session check](#session-check-and-re-login) says so, the crawler runs the login macro and repeats the interrupted action (at most 20 re-logins per crawl, counted against the budget).
- **JS Miner seeds.** With `--js-seeds`, when the crawler runs out of actions it visits the endpoints JS Miner found in the crawled scripts (GET only, on the crawl's hosts).
- **Endpoints.** Every request the browser made, grouped by method and route with its parameters; **dynamic** ones were requested only by scripts, never by a link or form, and are the usual blind spots of a link crawler.

In the desktop app, the Crawler view's **Browser (JavaScript)** mode has the same form, the do-not-click list editor, and tabs for the requests, the screens with their action paths, the endpoints (dynamic ones highlighted) and what was left alone. Agents use `browser_crawl_start` (a send action, approved once with `max_requests` as its cost) and `browser_crawl_settings` (read-only; only a person changes the do-not-click list).

![Browser crawl: the screens reached and the action path of each](screenshots/desktop/crawler-browser-screens.png)

### Content discovery

The crawler finds what is linked; content discovery finds what is not: forgotten directories and pages, backups (`index.php.bak`, `index.php~`, `.index.php.swp`), configuration files and exposed artifacts (`.env`, `.git/HEAD`, `web.config`, `WEB-INF/web.xml`, dumps, logs), API descriptions and framework endpoints (`swagger.json`, `openapi.json`, `actuator/env`, `graphql`), routes quoted in JavaScript, JSON and HTML, and the parameters an endpoint reads. It is the counterpart of Burp's Content discovery, and most useful on older or poorly documented applications.

```
oxytalon discover start https://acme.test/ --dry-run                     # plan; nothing sent
oxytalon discover start https://acme.test/ --exclude /logout
oxytalon discover start https://acme.test/app/ --list config --list backups --wordlist words.txt --ext php
oxytalon discover status 9 --wait
oxytalon discover results 9                                              # status, class, kind, URL
oxytalon discover results 9 --all                                        # likely false positives too
oxytalon discover cancel 9
```

- **Wordlists.** Five built-in lists (`dirs`, `files`, `config`, `api`, `backups`; all by default), your own words (`--word`, `--wordlist FILE`), file names tried bare and with each extension (`--ext`; default php, asp, aspx, jsp, html, js, json, txt), and names already recorded on the host (directories, files and parameters from its flows; `--no-observed` turns that off).
- **Not-found fingerprints.** Before the first name of a kind in a directory (a bare name, `name/`, `name.php`, `.name`, `name~`…) a random name of that kind is requested there. A candidate is reported only if it answers differently: another status, another redirect target, or a body less than 90% alike once dynamic values and the requested name are masked. So a catch-all `200`, a redirect to login or a custom error page reports nothing; a directory that answers 200 names alike with no hit is left as a catch-all.
- **Follow-ups first.** Backups of every file found, routes quoted in what was found, and the directories found (searched in turn up to `--max-depth`, default 3) go before the rest of the wordlists.
- **Parameters.** Up to 20 endpoints that answer HTML, JSON or text are probed, taking turns with the wordlists: two controls check the endpoint is stable, then names go in batches of 40 with random values. An echoed value names its parameter; a batch that changes the response is halved until one name is left.
- **Lookalike clustering.** When the run ends, hits are clustered by status and body; a large group of identical successful answers is flagged as likely false positives (`summary.likely_false_positives`), hidden in `results` and the desktop unless asked for.
- **Scope and rate.** GET only, through the scope-checked connector: out-of-scope requests are refused and counted, routes to other hosts ignored. `--rate` (default 20/s), `--max-requests` (default 5000, at most 100,000), `--max-duration` and `--exclude PREFIX` bound the run; `429` and `503` are waited out (honouring `Retry-After`, at most 60 s) and halve the rate.

Every request is a flow with component `discover`; the job's results are the hits, each with a class (`found`, `directory`, `redirect`, `auth`, `forbidden`, `method`, `server_error`, `reflected`, `changes_response`) and the reason. Over the API: `StartDiscovery`; for agents: the `discover_start` MCP tool (a send action: one approval under policy ask, the budget counts `max_requests`).

In the desktop app, the **Discovery** view holds the form (URLs, lists, your words or a wordlist file, extensions, limits, excluded paths, session profile, options) with **Preview** and **Start discovery**, and the hits as they are found, coloured by class; hover one for the reason, click it to open its flow. **Hide likely false positives** is on by default; **Active scan…**, **Show in History** and **Discover again…** work as in the Crawler.

![The Discovery view](screenshots/desktop/discovery.png)

### Param Miner (hidden inputs)

Param Miner finds the inputs an endpoint reads but nothing advertises: hidden query parameters, form and JSON keys (in every object of the body), headers and cookies. Debug switches, legacy flags, internal overrides (`X-Original-URL`, `X-Forwarded-Host`) and role fields are the usual catch; they are rarely tested, so they are worth an active scan.

```
oxytalon mine start --from-flow 812 --dry-run                           # plan; nothing sent
oxytalon mine start --from-flow 812 --from-flow 815
oxytalon mine start --subtree acme.test/api --locations query,json,header
oxytalon mine start --target https://acme.test --raw req.txt --params-file names.txt --seclists small
oxytalon mine status 12 --wait
oxytalon mine results 12                                                # place, name, signal, endpoint
oxytalon mine inputs --host acme.test                                   # every input found so far
oxytalon mine words --kind header                                       # names learned from traffic
```

- **How.** Per endpoint and place, a baseline and two controls (random names) tell what changes by itself; then names go in batches with random values. A value that comes back names its input at once; a batch that changes the status, the response headers or the body is halved until one name is left, then confirmed twice. Names not found with random values get a pass with fixed values (`--value`, default `1`). Endpoints that echo every name are compared with the echoes left out.
- **Names, in order.** Those you give (`--param`, `--header`, `--cookie`, `--params-file`, `--headers-file`), names learned from the engagement's own traffic on that host (`--no-learned` to skip; see `mine words`), SecLists when you pass `--seclists small|medium|large` (found where it is installed, never downloaded; `oxytalon wordlists show`), then the built-in lists (`--no-builtin` to skip). Names the request already carries are left out.
- **Targets.** Recorded flows (`--from-flow`), the newest flow per route under a site-map subtree (`--subtree host/path`), or a raw request (`--target URL --raw FILE`). `--session-profile` mines logged in.
- **Limits.** `--per-endpoint` (default 300, at most 20,000), `--max-requests` for the job (default 5000, at most 100,000), `--rate` (default 10/s), `--max-duration`. Requests go one at a time through the scope-checked connector; `429` and `503` are waited out, halve the rate and are asked again, so throttling is never mistaken for a hidden input.

Every probe is a flow with component `miner`. Each input found is a job result, a row of the inventory (`mine inputs`, the API's `ListMinerInputs`) and an informational finding (`findings list --source miner`). Param Miner is part of the `discover` module. Over the API: `StartMine`; for agents: the `mine_start` MCP tool (a send action: one approval under policy ask, the budget counts the planned requests), `miner_inputs_list` and `miner_words_list`.

**Automatic mining** (off by default; only a person can switch it on): while on, every new endpoint seen in proxied in-scope traffic is queued once per route and mined by a `param_mine` job the daemon starts itself, gently, within a daily request cap.

```
oxytalon mine auto on                                                   # GET pages and data, 5/s, 20,000 requests a day
oxytalon mine auto set --rate 2 --daily-cap 5000 --seclists small --remine-days 14
oxytalon mine auto show                                                 # settings, queue, today's requests, the job mining now
oxytalon mine queue                                                     # endpoints waiting, running and mined
oxytalon mine queue --clear                                             # forget the endpoints waiting
oxytalon mine auto off                                                  # cancels the job mining now; the queue stays
```

Only GET is queued by default (`--methods` adds more; mining sends hundreds of requests, and a POST may change state on each). Static files, errors (404) and redirects are skipped; an endpoint is mined again only after `--remine-days` (default 7). What the jobs find goes to the same inventory and findings. API: `GetMinerAuto`, `SetMinerAuto`, `ListMinerQueue`, `ClearMinerQueue`; MCP `miner_auto_show` (read-only).

### API import (OpenAPI, Swagger, HAR, Postman, GraphQL)

`oxytalon import add FILE` records an API description or a capture as flows, so you can replay and scan an API before any browser traffic exists.

- **OpenAPI 3.x and Swagger 2.0, JSON or YAML.** Each operation becomes one request with example values: the schema's `example`, `default` or `enum` when it has one, otherwise a value built from its type and format. `$ref`s are followed and `allOf` is merged. Path, query, header and cookie parameters are all filled in. A JSON, form, multipart or XML body is built, and `readOnly` properties are left out.
- **HAR 1.2** (browser developer tools, other proxies). Each entry becomes the request it recorded, with its response when the capture has one. Recorded responses go through the passive checks like proxied traffic.

The requests are stored but never sent ("seed flows"): no status, and a hook note naming the file and operation (`pets.yaml: getPet: GET /pets/{petId}`). Seed flows appear in History and the site map. Replay, the fuzzer, active scans and access scans start from them by flow id. Importing sends nothing, needs no approval, and is audited as `import.create`.

```
oxytalon import add openapi.yaml --dry-run                                  # preview: requests, left out, hosts outside scope
oxytalon import add openapi.yaml --base-url https://LAB.web-security-academy.net
oxytalon import add swagger.json --base-url http://127.0.0.1:8000/api      # the path replaces the API's base path
oxytalon import add session.har --base-url https://NEW-LAB.web-security-academy.net   # point a capture at a new lab
oxytalon import add openapi.yaml --include-unsafe                           # also PUT, PATCH and DELETE
oxytalon import list
oxytalon import show 3                                                      # each request with its flow id
oxytalon active scan --from-flow 41 --from-flow 42
```

- **Unsafe methods.** PUT, PATCH and DELETE operations are left out unless `--include-unsafe`, so a scan over an import does not change or delete data by accident. HAR entries were already sent, so they are all kept.
- **Base URL.** `--base-url` replaces the file's scheme, host and port. A path in it replaces the API's base path. You need it when the description names no server or a relative one (`/api/v3`).
- **Scope.** Hosts outside scope are listed. Their requests are still recorded, but sending them is refused.
![Imports tab: the Swagger Petstore imported against a local lab, each request with its flow id and operation](screenshots/desktop/imports.png)

- **Desktop.** The **Imports** tab does the same. Type the file's path or drop the file on the window, optionally set a base URL, then press **Preview** or **Import**. The file is read on your machine, so this works with a remote daemon too. Each import lists its requests: click one to open it in History. **Show in History** filters History to the import's requests, and **Active scan…** plans a scan over all of them. You review the plan before anything is sent.
- **Agents.** Agents use the MCP tool `api_import`, giving the file as `path` or `content`, plus `imports_list` and `import_get`. All five formats work there too. An agent's import waits for approval, except of files inside the folder a person opened for agents (`oxytalon agent policy set --import-dir DIR`) or of text it gives as `content`.

- **Postman collections (v2.x).** Each request in the collection, folders included, becomes a stored request. `{{variables}}` are filled from the collection's `variable` entries, and `--env FILE` (a Postman environment export) overrides them with its enabled values. Auth settings and bodies (raw, URL-encoded, form-data) are kept.
- **GraphQL introspection.** Save the JSON an introspection query returns (`data.__schema` or a bare `__schema`) and import it with `--base-url` set to the endpoint (`/graphql` when the URL has no path). Each query root field becomes a `POST` with a generated document that selects scalar and enum fields a few levels deep, with example arguments built from the schema. Mutations are left out unless `--include-unsafe`; subscriptions are not imported.

```
oxytalon import add collection.postman_collection.json --env staging.postman_environment.json
oxytalon import add introspection.json --base-url https://api.example.test/graphql --include-unsafe
```

- **GraphQL SDL and gRPC.** A GraphQL schema in SDL text and gRPC `.proto` files or descriptor sets are imported too (`oxytalon grpc schema add` reads a `.proto` file with its imports). These, OpenAPI and Swagger imports also store an **API model**: see the [API security workbench](#api-security-workbench).

The file's kind is recognised from its content (`log`, `openapi`, `swagger`, `item` or `__schema` at the top, GraphQL SDL keywords, `.proto` syntax).

### API security workbench

An imported description is more than a list of requests to seed: the module `api` (on by default) keeps it as a **stored API model** (operations, parameters, schemas, security) and measures, probes and tests the API against it. The models come from imports (OpenAPI, Swagger, GraphQL introspection or SDL, gRPC `.proto` files or descriptor sets, gRPC server reflection) or, with no specification, from traffic.

```
oxytalon import add openapi.yaml --base-url https://api.acme.test   # stores the model with its seed requests
oxytalon api infer --host api.acme.test                             # no spec: a model from captured traffic
oxytalon api list ; oxytalon api show 3 --tag pets                  # operations: key, auth, tags, seed flow
oxytalon api coverage 3 --untested                                  # what nothing has reached yet
oxytalon api unmatched 3                                            # routes on the API's host no operation documents
oxytalon api flow 812                                               # which operation a flow called
oxytalon api export-coverage 3 --out coverage.csv
oxytalon active scan --api 3 --tag pets                             # scans take a model as their target
```

- **Models.** Each operation has a key such as `GET /pets/{petId}`, its parameters and schemas, whether it is safe and whether it needs authentication. `api infer` groups captured in-scope request lines by server and route, collapsing ids (`/users/42` and `/users/9` become `GET /users/{id}`), and sends nothing. Only answered requests count: a 404, 405, 410 or 501, the tools' own probes and content discovery's guesses that found nothing are left out (the reply's `left_out` counts them). A model can be the target of an active scan, a template scan, Param Miner and the smuggler (`--api ID`, narrowed with `--operation`, `--tag` and `--api-path`; operations that change data only with `--include-unsafe`).
- **Coverage and conformance.** Every flow is matched to the operation it called, whoever sent it. `api coverage` shows per operation the hits, statuses, which tools and identities sent them, and which documented parameters were seen and which were attacked. Responses are checked against their schemas: undocumented statuses, schema violations, and properties the schema does not declare. A 2xx response with undeclared properties raises `api/undocumented-response-field`; a successful request on the API's host that no operation documents raises `api/undocumented-endpoint` (Medium when its documented neighbours need authentication and the request carried none). Reports gain an **API coverage** section.
- **Undocumented endpoints.** `oxytalon api undocumented ID` probes for what the model leaves out: other methods on documented paths, neighbouring versions (`v0`, `beta`, `internal`, `admin`), common actions on the description's nouns (`export`, `search`, `count`, `bulk`, `me`, `debug`), `.json`/`.xml` suffixes and old description documents. It learns the host's not-found answers first, so catch-all pages report nothing; redirects are listed and not followed. Unsafe methods are sent only with `--include-unsafe`.

```
oxytalon api undocumented 3 --dry-run                     # the candidates; nothing sent
oxytalon api undocumented 3 --include-unsafe
```

#### Authorization matrix

Send every operation as every identity and compare what happened with what should happen. Identities are session profiles plus the built-in `unauthenticated`.

```
oxytalon api authz policy show 3                         # expected cells and where each expectation comes from
oxytalon api authz policy set 3 --file policy.json       # identities, roles and rules
oxytalon api authz policy mark 3 'DELETE /users/{id}' alice deny
oxytalon api authz run 3 --identity alice --identity bob --identity admin
oxytalon api authz matrix 21                             # operations × identities: expected, actual, status
oxytalon api authz policy learn 3 --job 21               # turn a run's results into marks
```

The expectation of a cell comes from a mark, a policy rule, the operation's `x-roles`, or the model's security. Objects are probed too: when two identities each captured their own request, one is sent with the other's object ids. Findings: `api/authz/missing-authentication` (CWE-306), `api/authz/bfla` (function level, CWE-285) and `api/authz/bola` (object level, CWE-639). A violation of a saved policy is High; without a saved policy a match is Low, because identities of equal privilege may see the same page. Unsafe operations are probed only when asked, and then with ids that cannot exist.

#### GraphQL

GraphQL schemas come from an introspection result or SDL text (`import add schema.graphql --base-url https://api.acme.test/graphql`). Coverage counts root fields and their arguments, even in batches.

```
oxytalon api graphql-scan --endpoint https://api.acme.test/graphql --dry-run
oxytalon api graphql-scan 4 --recover                    # introspection off: recover the schema from error suggestions
oxytalon api graphql-scan 4 --mutation-authz --identity unauthenticated --identity alice
```

The `graphql_scan` job takes the stored schema, else asks for it by introspection, else (with `--recover`) rebuilds it from the server's "Did you mean" suggestions; every recovery probe selects a field that cannot exist, so nothing is executed. A fetched or recovered schema is stored as a model. It then checks depth, alias, duplication and directive limits, introspection over GET and leaked error details. The opt-in `--mutation-authz` probe sends each mutation that takes an id, with an id that cannot exist, as identities that should be denied, and reports those that were not. The active scanner attacks GraphQL variables and inline argument literals as insertion points.

#### gRPC and Protocol Buffers

HTTP/2 trailers are captured, so gRPC's `grpc-status` and `grpc-message` are kept and can be queried (`resp.trailers~"grpc-status: 7"`).

```
oxytalon grpc schema add shop.proto --base-url https://grpc.acme.test   # with its imports (-I DIR)
oxytalon grpc reflect https://grpc.acme.test                              # schemas by server reflection
oxytalon grpc schema list ; oxytalon grpc schema show 5 --message shop.Order
oxytalon grpc decode --flow 640                                           # messages as JSON, or raw fields without a schema
```

Each method becomes an operation with an HTTP/2 seed request. The `<@grpc(type)>` and `<@protobuf(type)>` [transform tags](#transform-tags) turn JSON into wire bytes with the stored schemas, so Replay and the Fuzzer can send messages written as JSON, and the desktop edits gRPC messages as JSON in Replay and Intercept. The active scanner attacks protobuf string and number fields (`protobuf:<field path>`, no schema needed), rewriting every length prefix.

#### In the desktop app and for agents

The **API** view lists the stored models with tabs **Operations** (coverage per operation, untested ones in red, **Scan untested…**), **Undocumented** (routes seen and the probe), **Schema**, **Authorization** (the editable matrix: click a cell to mark it, run, learn from a run), **GraphQL** (the schema as a tree with coverage, **GraphQL scan…**) and **gRPC** (services, methods and example messages, **gRPC reflection…**). History's **Show operation** says which operation a flow called. Agents use `api_list`, `api_get`, `api_coverage`, `api_unmatched`, `api_flow`, `api_authz_policy`, `api_authz_matrix`, `grpc_decode` and `grpc_schemas` (read-only), `api_infer`, `api_delete` and `api_authz_policy_set` (changes), and the jobs `api_undocumented_start`, `api_authz_start`, `graphql_scan_start` and `grpc_reflect_start`, each approved once with its request count as cost. Findings have the source `api` (`findings list --source api`).

### JS Miner

Every in-scope script, inline `<script>` block and source map the proxy sees is analysed once (by its SHA-256) for what it gives away:

- **Endpoints and parameters**: `fetch`, axios, `$.ajax`, `XMLHttpRequest`, WebSockets and literal paths, with request bodies and query names. Learned parameter names feed Param Miner's wordlists.
- **Hosts**: internal names and private addresses, staging hosts, cloud storage buckets.
- **Secrets**: Sentry DSNs, Mapbox, Twilio, SendGrid, Slack and Discord webhooks, npm tokens, hard-coded bearer and basic credentials, Firebase configs.
- **Weaknesses**: DOM XSS and open redirects where a source reaches a sink in the same statement, `message` handlers without an origin check, tokens in web storage, prototype pollution writes.
- **GraphQL operations** and **source maps**, whose application sources are analysed in turn.
- **Scripts loaded later**: bundlers (webpack, rspack, Vite, Rollup, Next.js, module federation) split a site into files that load only when a page needs them. The captured scripts name them all, those of an admin page you never opened included. `fetch-chunks` gets the missing ones and analyses them like captured scripts.

```
oxytalon js assets --host app.acme.test
oxytalon js items --kind endpoint --values > endpoints.txt   # a wordlist
oxytalon js analyze --flow 42                                 # or --file bundle.js
oxytalon js beautify --flow 42 --out bundle.js                # or --file bundle.min.js: laid out for reading
oxytalon js unpack --flow 42                                  # or --file: a bundle's modules, obfuscated strings decoded
oxytalon js unpack --flow 42 --contains /api/admin            # which module calls it; --module ID prints one
oxytalon js unpack --flow 42 --out modules/                   # every module in a file of its own
oxytalon js fetch-maps --guess --dry-run                      # sends: fetch referenced source maps
oxytalon js fetch-chunks --dry-run                            # sends: fetch the scripts no page loaded yet
```

`fetch-chunks` sends one GET per script through the scope check, 5 a second and at most 300 by default, and goes on with the scripts that the fetched ones name (`--no-follow` stops that). A URL that was answered before is not asked again unless you pass `--retry`. What it cannot know: Next.js app-router pages are not named in any script, so they stay hidden.

Values are kept whole in the project and redacted in findings and reports. The desktop's **JS Miner** view lists assets and items; **Show in JS Miner** on a flow analyses it on demand.

**Beautifier.** Minified JavaScript is laid out for reading: a statement per line, blocks indented, long expressions broken at their operators. Only white space changes, so the code still does the same, and the stored flow keeps its bytes. In the desktop app, **Pretty** does this by itself for a minified script response (**Raw** has it as sent), Replay and Intercept have a **Beautified** tab beside **Message**, the Decoder has it as a step and any selection under **Convert selection**. On the command line it is `oxytalon js beautify`, or `oxytalon decode js-beautify --in FILE` without a project. Agents read long scripts a page at a time with `js_beautify`. Inline scripts in an HTML page are shown as they are.

![A minified script beautified in Pretty](screenshots/desktop/history-js-beautified.png)

**Unpacker.** Beautified code can still be one file of ten thousand lines with its strings hidden. The unpacker takes it apart:

- **Bundles are split into modules**: webpack (chunks and development builds too), rspack, Browserify, Parcel, esbuild and similar formats. Each module is listed with what it requires and exports, its source file name where the bundle has it, and its licence line. The bundler's short parameter names are written as `module`, `exports` and `require` again.
- **Obfuscated strings are decoded and written in place**: the shuffled string tables of obfuscator.io and its relatives (plain, base64 and RC4, with wrapper functions), `\x41` escapes, strings put together from pieces, and `atob` or `String.fromCharCode` on fixed values. `obj["name"]` becomes `obj.name`.
- **Code kept in strings is written out**: `eval("...")` and packers that hand their code to `eval`, layer by layer.

Nothing of the script runs. OxyTalon works the values out from the text, and what depends on something it cannot know stays as it was. The result is for reading: the names and lines are not those of the served file, and the stored flow keeps its bytes.

In the desktop app it is **Unpack JavaScript** on a flow in History (its toolbar, right-click menu and the Command Palette) or **Unpack** on a script in the JS Miner view. The modules are on the left, with a search over their names and code; the chosen module is on the right, with the usual find bar; **Decoded strings** lists every decoded string. On the command line it is `oxytalon js unpack`, and agents use `js_unpack`.

JS Miner does this by itself as well: when a captured script has obfuscated strings, their decoded text is analysed as an asset of its own, named `<script URL>#unpacked`, so hidden endpoints and keys show up in the results. Scripts analysed before this version are not looked at again.

What it does not do: minified Rollup and Vite output has no borders between modules, so it stays one part. JSFuck, JJencode and AAencode are not decoded, and shuffled control flow is not put in order again.

![A webpack bundle split into modules](screenshots/desktop/js-unpack.png)

### Components and CVEs

The module `vuln` (on by default, nothing is sent) recognises JavaScript libraries, frameworks and server software in every in-scope response, from file contents, headers, cookies, URLs, lock files and source maps, and compares each version with the advisories that ship with OxyTalon: every npm and Composer package and the PyPI, Maven, RubyGems and NuGet packages it can recognise (GitHub's and PyPA's advisories), and server products (Bitnami's), all through OSV.dev, plus Retire.js and the Apache, nginx and PHP lists.

**A vulnerable version is not a confirmed vulnerability.** A component with known advisories gives one finding per host, not one per CVE, of Low severity (Informational when only part of the version is shown, or when it is a distribution's build that may hold the fixes) and never of the tier confirmed. Only when everything an advisory needs was seen on the host is it Medium. The CVSS scores (from the advisory, or else from its NVD record) are listed and do not set the severity. A version that cannot be compared is counted as undecided, never as affected. Components without advisories are only listed.

**What an advisory needs besides the version.** Many CVEs apply only to some installations: Apache on Windows, nginx with HTTP/3 on, PHP under FPM behind nginx. OxyTalon has rules for 125 CVEs of server software and frameworks, and answers each need *seen*, *not seen* (the traffic shows the opposite) or *unknown*, with the text and the flow that showed it. Most needs, such as a certain `mod_rewrite` rule, cannot be seen from outside: they are listed for you to check and stay unknown. *Conditions seen* still means that nothing was tried. The answers are per host and port and come from your traffic; a sign once seen is kept, and signs that contradict each other give unknown.

**Exploited vulnerabilities.** An advisory on CISA's Known Exploited Vulnerabilities list is marked with the day it was listed and comes first. It says that somebody was attacked through it somewhere, not that this target is vulnerable, so it does not change the severity.

```
oxytalon vuln components --affected            # also --host, --contains, --cve
oxytalon vuln show 3                           # the text that showed it, each advisory, and what it needs
oxytalon vuln lookup jquery 1.8.1              # what the data says about any product
oxytalon findings list --source vuln
```

**Confirming a CVE.** `vuln confirm` runs the active rules and templates that test for a CVE against the host, through the usual scope check, budget and verification. When one fires the advisory becomes *confirmed* and points to the finding; when they stay quiet it says *not reproduced*; a CVE without a check stays at the level of a version. Built-in rules cover CVE-2012-1823, Log4Shell, Text4Shell, Spring4Shell, Shellshock and httpoxy, and your own templates cover the CVEs they name.

```
oxytalon vuln confirm --host shop.example --dry-run        # which checks, how many requests
oxytalon vuln confirm --component 3 --cve CVE-2021-44228   # --dir for a template folder, --verify thorough
```

The desktop's **Components** view lists the components with their advisories and states, looks up any product, and has **Confirm CVEs…**. Agents use `vuln_confirm_start` and `version_probe_start`, with approval.

**Asking a host for its version.** The passive side names only what your traffic already shows. The optional **version probe** asks a host for a short list of files that commonly give a version away: the home page, a path that does not exist (whose error page often carries the server's version footer), `/CHANGELOG.txt`, `/readme.html`, and lock files sometimes left in the web root such as `/composer.lock` or `/package-lock.json`. Each request goes through the scope-checked connector and each answer through the same fingerprint engine as your proxied traffic, so a version it pins down is recorded as a component and compared with the data. A version match is Low at most and never confirmed; `oxytalon vuln confirm` is what demonstrates a CVE. Agents need approval (one request per probe counts against the budget).

```
oxytalon vuln probe shop.example                 # the built-in list; --port, --scheme to pin them
oxytalon vuln probe shop.example --path /VERSION # add paths; --only-given for just yours
oxytalon vuln probe shop.example --dry-run       # the plan, sends nothing
```

Reports list these findings in a section of their own, **Components with known advisories**, outside the severity totals. Project search has the kind `component`, which also finds a CVE id. While the module is on, the passive check `server-version-vulnerable` is skipped and `vulnerable-js-library` reports only libraries without an npm package; `oxytalon modules disable vuln` brings both back. The data is as old as the release, unless you add a feed.

**Newer data from a signed feed.** A feed brings newer advisories, fingerprint rules and condition rules without a new release. There is none by default and OxyTalon fetches nothing until you add one, by its address or folder and the public key its keeper gives you. Without `--key` nothing is added, and you are shown the key the feed claims, to compare. The daily update is a switch of its own, off by default.

```
oxytalon vuln feed add https://feed.example/oxytalon --key ed25519:...
oxytalon vuln feed updates on        # look once a day; or: oxytalon vuln feed refresh
oxytalon vuln feed status            # which data is in use, how old it is, and any problem
oxytalon vuln feed rm                # back to the data that shipped
```

A feed is taken whole or not at all: it must be signed under the key you accepted, unexpired, no older than the one you have, and readable to the last record. If not, the data you have stays and the status says why. Fetching tells the server nothing about your projects. New data has stored components compared again; new fingerprint and condition rules see older traffic after `oxytalon scan passive --rescan --restart`. The feed is kept once for all your projects. Agents can read its status and change nothing. To keep a feed of your own, see `extensions/vuln-feed-template`.

## Findings and evidence

What the tools found, and the record of how.

### Passive checks, findings and reports

Every recorded flow is checked by the passive scanner after it is stored, off the proxy's path: the flow's id goes on a bounded queue (4096) and one worker thread runs the checks. A full queue never slows the proxy; the flow is not scanned, a `dropped` counter goes up and a warning is logged (`oxytalon scan passive` and the desktop show it), and `oxytalon scan passive --rescan --restart` catches up. Only flows with a response (refused flows have none) whose resolved address the current scope allows are checked. Checks see the decoded body (chunked framing and content codings undone, first 1 MiB) of the response the target sent (before match-and-replace or intercept edits).

71 built-in checks (`oxytalon checks list` shows each with its ZAP rule, `oxytalon checks show ID` what it looks at; the full list is [docs/CHECKS.md](CHECKS.md)). 58 of them are ports of 59 ZAP passive scan rules (`csp` runs two): all of the `pscanrules` add-on except two, five of the six `pscanrulesBeta` rules (the three not ported are listed with the reason in CHECKS.md) and the `retire` add-on's vulnerable JavaScript library check, with ZAP's data files (application errors, debug messages, sensitive URL parameter names, dangerous JavaScript functions, the Retire.js database, PHP/Apache/nginx advisories) embedded. They cover security headers (HSTS, CSP, X-Content-Type-Options, clickjacking, Permissions-Policy, site isolation), cookie flags and scope, version banners and known-vulnerable server versions, error and debug pages, source code, comments, PII, hashes and timestamps in responses, ViewState and Java serialisation, charsets and content types, cross-domain and unpinned scripts, polyfill.io, vulnerable libraries, reverse tabnabbing, mixed content and insecure forms, missing CSRF tokens, parameters reflected into attributes, events, charsets, cookies and redirects, sensitive data in URLs and Referer headers, session ids in URLs, oversized redirects and CORS. Their findings keep ZAP's alert id (`10035-1`), CWE, WASC and references, shown by `findings show`, the desktop, MCP's `finding_get` and every report format (SARIF as `external/cwe/cwe-N` tags). OxyTalon's own checks are `referrer-policy`, `stack-trace` (Java, .NET, Python, PHP, Node.js, Ruby, Go), `debug-page`, `secret-in-response` (private keys; AWS, GitHub, GitLab, Slack, Stripe, Google, Anthropic and OpenAI key formats), `jwt-in-response` and `cacheable-credentials`. Where an OxyTalon check existed before the port for the same thing, the two were merged into one check with the old id and the ZAP rule, so nothing is reported twice. [docs/RULE_UPDATES.md](RULE_UPDATES.md) explains how upstream ZAP changes are tracked (`zap-sync.json`, `scripts/zap_drift.py`, a weekly drift issue).

**Findings** are de-duplicated: one per check and host for host-wide problems (a missing header), one per check, host and path (and parameter, such as the cookie name or secret kind) for the rest, with every flow that showed it counted and linked (evidence is kept for the first 20). Evidence is the flow id, the part and byte range, and an excerpt of at most 512 bytes; secrets, cookie values, URL tokens, session ids, password hashes and card numbers appear only as a short prefix and their length (`AKIA...[redacted, 20 chars]`), in the excerpt of any check. Status is `open`, `confirmed`, `false_positive` or `fixed`, with who changed it, when and a note; each change is audited (`finding.set_status`). A finding marked fixed is reopened (audited `finding.reopen`) when a flow recorded after that shows it again.

```
oxytalon findings list [--severity high,critical | --min-severity medium] [--status open] [--host '*.acme.test'] [--check cors]
oxytalon findings show 12                              # description, evidence, remediation, the flows
oxytalon findings add --flow 812 --title "Invoices of other customers can be read" --severity high --evidence '"customer":"Globex"'   # one you found yourself
oxytalon findings edit 57 --severity critical          # only findings written by hand
oxytalon findings set-status 12 false-positive --note "test key, revoked"   # open|confirmed|false-positive|fixed
oxytalon checks list | show ID | enable ID | disable ID   # per project, audited
oxytalon scan passive                                  # scanner counters since the daemon started
oxytalon scan passive --rescan [--restart] [--batch 500]   # run the enabled checks over stored flows
oxytalon findings diff --was 14 --now 22 [--min-severity medium]   # scan-to-scan: new, still present, not seen again, reopened
oxytalon report --format html --out report.html [filters as for findings list]
oxytalon report --format sarif --out oxytalon.sarif --min-severity low
```

A rescan works through stored flows in batches from a cursor kept in the project, so an interrupted rescan resumes where it stopped (`--restart` starts from the first flow). It is idempotent: a flow already counted for a finding is not counted again.

**Reports** cover the findings matching the filters, most severe first, with the engagement name and dates, the scope (system, engagement and working layers), the filters, who generated it, the audit-log verification result, and each finding's description, remediation, evidence excerpt (redacted again on output) and flows. Formats: `md` (Markdown; target-controlled text is escaped or fenced), `html` (one self-contained file with inline styles only, a Content-Security-Policy that forbids scripts and remote loads, and every value escaped), `json`, and `sarif` (SARIF 2.1.0 for code-scanning tools; false positives are marked as suppressed). Generating a report is audited (`report.generate`).

The desktop app's **Findings** view (Ctrl+6) lists findings with severity checkboxes, counts and a status filter; the detail shows the evidence with **Open flow in History**, every flow it was seen in, and Confirm, False positive, Fixed and Reopen with a note. It shows the scanner's counters (and a red warning if flows were dropped) and a **Rescan flows** button. Screenshots: `docs/screenshots/desktop/findings-*.png`.

A **scan-to-scan diff** compares the findings two finished scans (active, template or access jobs) saw: *new* in the later one, *still present*, *not seen again* (fixed or not reached) and *reopened* (marked fixed but seen again). Use it to retest after a fix or to see what changed between releases.

Agents read findings with `findings_list`, `findings_diff` and `finding_get`; `finding_set_status` is a change, held for approval under `ask`.

**Findings written by hand** stand in the same list and reports, with source `manual`. In the desktop, select the proof in a message and choose **Record finding…**; on the command line it is `findings add`, for agents `finding_add` (with approval, and at most `likely`). They can be edited later; a scanner's finding cannot.

### Verification, suppression and retest

Every finding has a **tier**, the machine's evidence for it, kept apart from the status a person sets: `confirmed` (proved again with fresh values, or by its own callback), `likely`, `tentative` (one signal, not proved) and `refuted` (the proof failed, for example a catch-all page). New findings start from their source's confidence; the active scanner, templates, Param Miner, the smuggler, OAST, access-control and API scans then raise or lower it, and each step is kept in the finding's verification history. Refuted findings stay listed, greyed out (`--hide-refuted` leaves them out).

```
oxytalon findings list --tier confirmed,likely | --hide-refuted
oxytalon findings show 12                            # tier, why, and every verification
oxytalon findings proof 12 [--format curl] [--include-credentials]   # how to reproduce it by hand
oxytalon findings suppress similar 12 --save         # a rule for findings like this one
oxytalon findings suppress add ID --check 'passive/*' --host cdn.acme.test --action hide
oxytalon findings suppress list | test | disable ID | export | import FILE
oxytalon findings retest 12 13 | --source active --tier likely [--mark-fixed] [--dry-run]
oxytalon report --format html --out report.html --min-tier likely   # the default
```

- **Suppression rules** (check, host, path, parameter and source globs, an evidence regex) either hide matching findings (they become refuted, still listed) or cap them at tentative. They apply at once to stored findings and to every new one, and removing a rule gives findings their tier back. When one check reports the same evidence on more than 20 paths of a host, those findings are downgraded as a storm.
- **Retest** is a job that checks stored findings again: with their proof when they have one, else — for an active finding with no proof, such as a NoSQL or LDAP boolean match — by re-running the rule that found it from the request it started from, else by sending the request again and running the passive check or looking for the evidence (a match that tolerates white space and HTML entities; an excerpt no longer in the stored response is skipped, not called not reproduced). Each gets *still present*, *not reproduced* or *inconclusive*; a fixed finding that is still present is reopened, and `--mark-fixed` marks the not reproduced ones fixed. Requests that are not GET, HEAD or OPTIONS are sent again only with `--allow-unsafe`.
- **Proofs and reports**: `findings proof` gives the request (as text or curl), what the response must show and the control; reports put findings at or above `--min-tier` (default `likely`) in the body with a *How to reproduce* block and list the rest in an appendix.

The desktop's Findings view shows the tier, filters by it, and has a **Verification** section per finding (history, how to reproduce, **Retest…**, **Suppress similar…**) and a **Suppression rules** editor. Agents use `retest_start`, `finding_proof` and the `suppress_rules_*` tools.

### Highlighter & Extractor

Regex rules run over every scanned flow (in the spirit of Burp's HaE): a match colours the row in History and keeps the value it matched. 22 default rules cover private keys, cloud and API keys, JWTs, credentials in URLs and bodies, emails, internal IPs, cloud storage URLs, debug parameters and server versions.

```
oxytalon highlight list
oxytalon highlight add ticket --name "Ticket id" --part response --regex 'TCK-[0-9]{6}' --color cyan
oxytalon highlight test --flow 12
oxytalon highlight apply                        # run changed rules over older flows
oxytalon extracts --rule jwt                    # every value found, with its flows
oxytalon flows query 'extract~",jwt,"'
```

Rules can be limited with a flow query and can raise informational findings. The desktop shows the rule colour under your own highlight, an **Extracted** column and Inspector section, and a **Highlighter** view with the rule editor and the board of values found.

### Organizer (structured investigation)

A test produces a lot of interesting but disconnected evidence. The Organizer turns it into a structured investigation: save a flow (a request and its response), a finding or a job result (one fuzz or scan test case) as an **item**; sort items into **collections**; give each **tags**, a **status** (`new`, `in_progress`, `done`, `postponed`, `ignored`), a **highlight** colour and a log of **notes**; and **link** it to the endpoint, identities, findings and vulnerabilities (a class, check id, CWE or CVE) it is evidence for. Items point at what they saved and never copy it; deleting an item or a collection leaves the flows, findings and other items alone.

```
oxytalon organizer save --flow 1432 --collection orders --tag idor --identity bob --vuln CWE-639 --note "bob reads alice's order"
oxytalon organizer save --finding 17 --collection orders          # the finding and its check are linked as well
oxytalon organizer save --job 12 --seq 37 --highlight red         # one fuzz result
oxytalon organizer list [--collection C] [--tag T] [--status S] [--kind flow|finding|result] [--endpoint TEXT] [--identity NAME] [--finding ID] [--vuln NAME] [--text TEXT]
oxytalon organizer show 4 | edit 4 --status done | tag 4 confirmed | note 4 "retest Monday" | link 4 --identity admin | rm 4
oxytalon organizer collection new|list|edit|add|remove|rm ...
oxytalon organizer overview                                       # collections, tags and linked values with counts
oxytalon organizer compare 4 5 [--detail]                         # the Comparer on items: the first is the baseline
oxytalon organizer export orders -o orders.md                     # or --format json; --no-exchanges; --max-body N
```

Saving the same flow, finding or result again adds to its item instead of making another. Every item that shows a flow is linked to its endpoint (`scheme://host[:port]/path`). Exports hold each item's metadata, links, tags, notes and (unless `--no-exchanges`) its request and response, bodies decoded and cut at 16 KiB by default; Markdown fences and escapes target text. Credentials are hidden unless you add `--include-credentials` ([what that covers](#credentials-in-exports)).

Saving and annotating send nothing and are audited (`organizer.save`, `organizer.update`, `organizer.collection.*`; a note's text is not copied into the audit log). Agents use nine MCP tools; their deletes are held for approval under `ask`.

The desktop app's **Organizer** view lists collections (create, rename, delete, add the marked items), tags, identities, vulnerabilities and endpoints with their counts on the left; the items they select in the middle, filtered by status, kind and text; and the selected item on the right, where you edit its title, status, highlight, tags, collections, links and notes, open its flow, trace it in the Logger or send it to Replay. Mark items with their checkbox and **Compare marked** opens the Comparer (the first marked is the baseline). **Export** writes what the filters select as Markdown or JSON. **Save to Organizer…** in History's right-click menu, a finding's detail, a Fuzzer result and a Logger trace files the flow, finding or result with a collection, tags, a highlight and a note. Deleting asks first. Screenshot: `docs/screenshots/desktop/organizer.png`.

### Notes

The Organizer files evidence; **Notes** is where you think. A project has one notebook: Markdown notes, in folders if you like (`acme/login`), that refer to what they are about. `[[flow:12]]`, `[[replay:3]]`, `[[finding:7]]` and `[[note:4]]` in a text are links, and `[[flow:12|the login]]` gives one a label. The link works both ways: a request, a Replay session, a finding or a note shows which notes mention it.

```
oxytalon notes add "Login" --folder acme --text "The token is not checked in [[flow:1432]]"
oxytalon notes append 1 --text "Same on the mobile API" --on flow:1507      # adds the reference as a line
oxytalon notes list [--folder acme] [--find token] [--on flow:1432]         # --on: the notes about this request
oxytalon notes show 1 [--raw]                                               # with what it refers to and who refers to it
oxytalon notes append 1 --picture login.png                                 # shows a PNG in the note
oxytalon notes picture 4 --out login.png                                    # gives one back
oxytalon notes edit 1 [--title T] [--folder F] [--text T | --file F] [--revision N]
oxytalon notes rm 1
oxytalon notes export --out notes.md [--folder acme]                        # one Markdown file, its pictures in notes-pictures beside it
```

Every note has a revision, so two writers never overwrite each other unseen: a new text based on an older revision is refused. Notes are saved, changed and deleted with an audit entry (`note.create`, `note.append`, `note.update`, `note.delete`) that never holds the text. Agents read notes, write new ones and add to existing ones freely; changing or deleting one goes through the agent policy, so under `ask` a person approves it.

In the desktop app:

- The **Notes** view lists the notes by folder, with **Read** (formatted, with links to click) and **Write**. A note saves itself when you pause, go elsewhere or press Ctrl+S. When an agent or the CLI adds to the note you are writing, both texts are kept; when both changed the same part, you choose.
- **Paste a screenshot** with Ctrl+V and it is in the note: `[[picture:4]]` in the text, the picture when you read. Click it for its full size. **Paste a piece of a request, a response, JSON or HTML** and it becomes a code block with its colours and line breaks; other text stays as it is. Ctrl+Shift+V makes a code block of any text, and **Paste ▾** has each choice as a menu item. Undo takes a paste back. **Add to note…** takes pictures too.
- **Every request, Replay session and finding has a line of its own** with the notes that mention it and **Add to note…**. For a request it also shows and edits its comment and highlight. **Add to note…** is in the message's right-click menu too, where it can take the selected text along as a quote, and in History's row menu and the Command Palette.
- **Export…** writes all notes, or one folder, to a Markdown file.

Screenshot: `docs/screenshots/desktop/notes.png`. Limits: 10,000 notes, 256 KiB each; 2,000 pictures, PNG, 8 MiB each. A picture that no note shows any more is deleted: with its last note, or a day after it was taken out of a text. Agents can look at pictures (`note_picture_get`) but not add them.

### Logger (traffic observability)

Everything that talks to a target goes through the daemon, so the daemon can say who sent what. Every flow records the **component** that sent it (`proxy`, `replay`, `fuzz`, `race`, `active`, `template`, `crawl`, `discover`, `sequencer`, `access`, `compare`, `websocket`, `macro`, `import`), its **job**, the **identity** (session profile or user) it was sent as and its **test** case (`#7 1'` for a job result, the replay session, `login step 1`, the imported operation). Flows from older versions are filled in when the project is opened, from the job results, replay sends, macros and imports that link them. The four are query-language fields: `component:fuzz AND job=12 AND status>=500`.

The Logger reads one **timeline** of everything that happens in the project, newest first: requests, findings, OAST callbacks, jobs, audited actions (every change by a person, an agent or the system), **every call an agent makes** through MCP (what it only reads, what was refused or failed, and when it connects and disconnects), and **the server's own log** (starting and stopping, people and clients that come and go, warnings and errors). Everybody on the project sees all of it live, viewers too. What people only read is not listed. Credentials in an agent's calls and in the log are hidden, long texts are cut, and the newest 20,000 calls and 10,000 log lines are kept.

```
oxytalon logger timeline [--kind request|finding|callback|job|action|call|server]... [--origin proxy|system|user|agent|agent:NAME]
                         [--component C] [--identity NAME] [--test TEXT] [--job ID] [--endpoint TEXT]
                         [--result 5xx|refused|error|high|running|late|...] [--since 2h] [--until WHEN] [--limit N] [--cursor C]
oxytalon logger tail [filters] [--last 20] [--interval-ms 1000]   # follow: past entries, then new ones; --json for one entry per line
oxytalon logger trace 812                                          # a flow from request to finding
oxytalon logger trace --finding 31                                 # a finding, its flows, the trace of the flow that raised it
oxytalon logger table [QUERY] [--view NAME] [--column FIELD|req:NAME|resp:NAME]... [--extract TITLE=PART:REGEX]...
                      [--oldest-first] [--limit N] [--after ID]    # every request, in the columns you pick
oxytalon logger export [QUERY] [same selection] --out FILE|- [--format csv|jsonl] [--max N]
oxytalon logger views list | save NAME [QUERY] [--column ...] | rm NAME | reset --yes
oxytalon logger sends [--origin user|agent|agent:NAME] [--kind TOOL]... [--host TEXT] [--since 2h] [--until 1h]
                                                                   # what was sent outside jobs, grouped
oxytalon logger columns                                            # the fields a column can show
```

Every filter given must match; a filter a kind does not have leaves that kind out (`--identity` shows requests and jobs). A **trace** lists time-ordered steps: *request* (component, origin, job and result number, replay session, import, identity, test), *session* (macro flows sent first), *pipeline* (each hook that changed it), *response*, *analysis* (a job result's anomalies, OAST payloads it carried and their callbacks), *finding* (each finding it raised or showed again), *evidence* (Organizer items) and *action* (audited actions naming it). Agents use `logger_timeline`, `logger_trace`, `logger_sends`, `logger_table` and `logger_views_list` (read-only, never held). It sends nothing.

The **request table** is OxyTalon's Logger++: every request of every tool, filtered with the flow query language, in columns you choose. A column is one of 32 fields, a request or response header, or what a regex captures from a message (bodies decoded first), such as a CSRF token. A filter with its columns is saved as a **view** (a new project has `traffic`, `tools`, `errors` and `auth`), and a filter can name views as words: `#auth AND NOT #errors`. The table exports as CSV (formulas from targets defused) or JSON lines, up to 100,000 rows. People change views, audited `logger.views.set`; agents only read them.

The desktop app's **Logger** view has the same timeline, live: kind toggles, a time range and filter fields (origin, component, identity, test, job, endpoint, result) that apply as you type, and **Follow** to add new entries as they come. Selecting an entry shows its trace beside the list: who sent the request (click the job or identity to filter by it), each step, the job result's payloads and the findings on the flow, with **Open in History**, **Send to Replay**, **Open** (in Findings) and **Trace** (a finding with every flow that showed it). **Trace in Logger** in History's right-click menu and in a finding's detail opens it there. **Table** shows the request table instead, with the view, filter, column editor, Follow and Export. Screenshots: `docs/screenshots/desktop/logger.png`, `docs/screenshots/desktop/logger-table.png`.

## AI agents

Agents are clients like any other, under the same scope and a policy a person controls.

### AI agents (MCP)

`oxytalon mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server on stdin/stdout. Like the CLI and the desktop app it is only a client of the daemon's API (it starts the daemon if none runs; `--no-start` to refuse), so an agent gets the same capabilities and the same limits as a person: scope is enforced on every send, and everything it sends is recorded and audited under its name.

Claude Code:

```
claude mcp add oxytalon -- oxytalon --project ~/engagements/acme mcp
claude mcp add oxytalon -- oxytalon --project ~/engagements/acme mcp --agent-name recon-1   # a fixed name
```

Hermes Agent (`~/.hermes/config.yaml`; Hermes passes a filtered environment to MCP servers, so a project is given as an argument, and allow for approvals in `timeout`):

```yaml
mcp_servers:
  oxytalon:
    command: oxytalon
    args: ["mcp", "--agent-name", "hermes"]
    timeout: 180
```

Any other MCP client (Claude Desktop, Cursor, Codex, ...), in the usual `mcpServers` form:

```json
{ "mcpServers": { "oxytalon": { "command": "oxytalon", "args": ["mcp"] } } }
```

**Without `--project` the agent joins the server that runs on the computer**, so it works in the project you have open and you see its traffic. When none runs, it says so: open the project first. With `--project DIR` before `mcp` the agent works in that project only, and is refused while the server of another one runs.

**An AI that can also run commands** on your own account can do what you can, approving its own actions included. Give it an account of its own on the computer, and let that account in:

```sh
oxytalon accounts setup oxyagent                  # makes the account, lets it in, checks it; shows its steps and asks first
oxytalon accounts check oxyagent                  # tries, as that account, what it must not be able to do
oxytalon accounts delete oxyagent                 # removes what setup made; its home directory stays
oxytalon accounts hosts oxyagent --add api.example.com   # what it may reach: its model, a package registry
oxytalon accounts hosts oxyagent --limit api.example.com=50M   # the most it may send there in a day

oxytalon accounts allow oxyagent --name sandbox   # prints the address for the agent's MCP configuration
oxytalon accounts list
oxytalon accounts rm oxyagent                     # ends its connections too
```

Setup also closes that account's network with the system's own firewall (nftables, pf or Windows Firewall; `--open-network` leaves it open). What the agent needs is reached through the project's entrance, to the hosts on its list only, by programs started with `oxytalon agent-run ADDRESS -- PROGRAM`. The list starts empty and is not the scope: targets are reached over MCP. A TLS connection that asks for another name than the listed host it was let through for is ended before anything leaves, what is sent is counted per host and day, and a host can have a daily limit. An allowed host can still receive data up to that limit. The network stays closed after a restart (systemd, OpenRC, runit and `init.d` on Linux) and when something else throws the rules away, connections inside the computer included, and `agent-run` ends the agent when its network opens. Accounts that can become administrator are refused as agents.

In the desktop app, the Project view has the same list under **Accounts for AI agents**: allow and remove accounts, edit their hosts and daily limits, and copy the start command and the MCP configuration. `setup`, `check` and `delete` are for the terminal.

That account then gets one entrance to this project, which speaks MCP and nothing else. The operating system tells the daemon which account calls, so what the agent says about itself does not count, and it holds no key or password that could leak. For an agent in a container or on another computer there is the SSH key limited to the MCP server.

The steps for Linux, macOS and Windows, and what this does not stop, are in [the documentation](https://jkobierczynski.github.io/OxyTalon/agents.html#agent-account). For Windows it has [a full example](https://jkobierczynski.github.io/OxyTalon/agents.html#agent-windows): starting an AI tool with `runas`, testing that it runs as the other account, and filling in its MCP settings.

### People of a team

A small team can share one project on one computer, usually a Linux server. Each person has an account of their own there, and the project's lead lets that account in with a role:

```sh
oxytalon accounts allow bob --role tester         # prints the address for bob
oxytalon accounts allow vera --role viewer --name "vera"
oxytalon accounts list
oxytalon accounts rm bob                          # ends bob's connections too

oxytalon --entrance ADDRESS flows query           # what bob runs there, from that account
oxytalon --remote ssh://bob@SERVER/ADDRESS status # what bob runs on another computer
```

| Role | What it may do |
| --- | --- |
| `viewer` | Read everything in the project, the logins in recorded traffic and the cookies of session profiles included. |
| `tester` | Also send requests, run scans, and edit findings, notes and Replay sessions. Stored passwords, keys and tokens can be used, not read. |
| `lead` | Also decide on scope, people, network settings, the CA, stored secrets, extensions, agents and their approvals, and what runs on the computer itself. |

In the desktop app, **Team** in the Project view does the same: a lead adds people, picks their role, copies the address for them and removes them. Everybody sees who is in the project and what they are themselves, and AI agents are listed below, with the person each works for.

![The Team section in the Project view](screenshots/desktop/team.png)

The account that runs the daemon needs no entry and may do everything. The operating system says which account calls, so the role and the name in the audit log come from this list and not from what somebody's program says. Every call is checked against the role before it runs.

- A changed role or a removed account ends the connections that were open.
- `--entrance` is refused for what needs the project's own files or account: `init`, `daemon`, `stop`, `browser`, `lock`, `proxy forward` and `accounts setup|check|delete`.
- **From another computer** a person opens `ssh://ACCOUNT@SERVER/tmp/oxytalon-.../....sock`: `accounts allow` prints it (with `SERVER` to fill in, or complete when the lead runs it with `--remote`), and **Copy ssh address** in the desktop app copies it. It goes where the address of any remote project goes: `--remote`, `OXYTALON_REMOTE`, or **Remote (ssh)** in the desktop app. The person needs an ssh key for their own account on the server, and `oxytalon` has to be installed there ([Remote daemon](#remote-daemon-hostingervps) has the rest). `browser` and `proxy forward` work this way too.
- **Browser traffic under your name.** A tester or lead has a proxy listener of their own, beside the shared one of the daemon's account: `oxytalon --entrance ADDRESS proxy start` (a free port when none is given), or `browser`, which starts it when needed. What comes through it is recorded under that person's name: the column **Person** in History, `flows query "person:bob"`, and `person` as a column of the Logger's table. A lead can save one with a fixed port (`oxytalon proxy listeners add bobs --listen 127.0.0.1:8090 --person bob`), which bob then starts and stops, and can stop anybody's (`oxytalon proxy stop --person bob`). It stops at once when the person leaves the list or becomes a viewer. Only a lead opens one to other computers.
- **An Intercept of your own.** Each tester and lead has a switch, a filter and a queue of their own for what comes through their listener, so holding a request stops nobody else. `intercept on`, `list` and the desktop app's Intercept are always your own. Everybody can look at the queue of somebody else (`oxytalon intercept list --person bob`), but only bob and a lead switch it or decide on what it holds; the shared one, for the shared listeners, is for the daemon's account and leads (`--shared`). Whose request was dropped or let through is in the audit log. The [interception rules](#proxy-settings), which say what is never held, are the project's and hold for everybody.
- **Nobody overwrites somebody else's work unseen.** When two people edit the same thing (a Replay session, rule, finding, workflow, note, or a list in the settings), the second save is refused and stores nothing, and the message says who changed it and when. In the desktop app a bar above the editor says so as soon as it happens: **Take theirs** loads the newer version, **Keep mine** saves yours over it. In the terminal, read it again and repeat the change. Agents are held to the same. On and off switches and the status of a finding are not: there the last word counts.
- **Who has what open.** The desktop app says when somebody else has the same thing open, and `oxytalon who` lists it for everybody.
- **One agreed request rate for everybody.** A lead can make a resource pool the default (`oxytalon pools add team --concurrency 4 --rate 10 --default`). Every job that names no pool then draws from it, so three testers together stay within the rate you agreed with the client.
- What a person has held when they leave the list or become a viewer is dropped, not sent.
- The name says whose listener was used. Every account of the server can connect to a local port, so it is no proof of who sent a request.
- **An AI agent of your own.** Start its MCP server at your address: `oxytalon --entrance ADDRESS mcp`, or from another computer `oxytalon --remote ssh://ACCOUNT@SERVER/... mcp`. Everything it does is recorded as yours (`agent:bob/claude`), and it never gets more than your role: a viewer's agent only reads. What it asks for under the [agent policy](https://jkobierczynski.github.io/OxyTalon/agents.html) waits for you or a lead; other testers cannot decide on it, and the desktop app and `oxytalon approvals list` say so. It works with your Intercept, not the shared one. When you leave the list or your role no longer covers it, its open requests are rejected and its jobs stop.
- **An agent that can run commands** can do whatever the account it runs in can do, so in yours it can also act as you. Give it an account of its own on the server and let the lead tie it to you: `oxytalon accounts allow oxyagent --name claude --for bob`. It then has its MCP entrance only, your role at most, and leaves the list together with you.
- An entrance is open while the project is. A person of the team cannot start the daemon; the lead does, by opening the project.
- Whoever controls the daemon's account, or is administrator of the computer, can read and change everything.
- On Windows and macOS servers entrances work for accounts of the computer itself; over ssh only a Linux or macOS server has them.

**A passphrase for what you do yourself** (`oxytalon lock set|status|change|remove|dismiss`, off by default). With it, every call that does not give it counts as an agent: a program on your account can read, and send or change under the agent policy, but not approve, change the scope or the policy, or stop the daemon (error `locked`). Commands ask in the terminal; scripts give it on standard input with `--passphrase-stdin`. Rejecting an approval and stopping all agents never ask. It holds for all projects of your account on that computer; the file keeps only a salted hash (PBKDF2-SHA-256, 600,000 rounds). In the desktop app the Agent view sets, changes and removes it; the app asks when you open a project and when something needs it, shows *locked* or *unlocked* beside the connection status (a click changes it), and locks itself after an hour without use. It is no boundary against a program that edits the project's files or replaces `oxytalon` itself: that needs an account of its own. [More](https://jkobierczynski.github.io/OxyTalon/agents.html#agent-lock).

The server speaks MCP 2026-07-28 (stateless: each request names its protocol version in `_meta`; `server/discover`) and the earlier revisions back to 2024-11-05 (the `initialize` handshake), newline-delimited JSON-RPC 2.0. Requests run concurrently and `notifications/cancelled` stops one. Logs go to stderr.

**Tools.** 221 built in (plus one per command of each loaded extension), grouped by what they work on (all reads unless marked; *send* = puts traffic on the wire and passes the agent policy; *change* = changes project state and passes the policy):

| Area | Tools |
|---|---|
| Start here | `status` (project, engagement, scope layers, proxy, your policy, budget and pending approvals), `scope_check`, `people_open_list` (what people have open in the desktop app) |
| Traffic | `flows_query`, `flow_get`, `flows_grep` (matches with context in stored heads and bodies), `flow_reflections` (where a request's values come back in its response), `flow_source_code` (the code that sent a request of the managed browser, or that is behind a live DOM lead), `dom_leads_list` (what pages did with outside text while a person browsed), `dom_page_state` (the storage names, cookie flags and telling console messages of a page open in the managed browser; never a value), `dom_pauses_list` (where pages of the managed browser stop, and which stand still now; never a value), `flow_diff`, `sitemap`, `project_search` (everything the project holds), `saved_searches_list`, `search_alerts_list`, `audit_tail`, `flows_mark` (change: highlight and comment flows) |
| Replay | `replay_list` (also closed sessions), `replay_get`, `replay_create` (change), `replay_edit`, `replay_settings`, `replay_reopen` (changes), `replay_send` (send) |
| Message panes | `message_panes_list`, `message_panes_run` |
| Intercept and rules | `intercept_list`, `intercept_get`, `intercept_forward` (send), `intercept_release` (send), `intercept_drop`, `intercept_skip` (changes), `rules_list`, `rule_test`, `rule_add`, `rule_set_enabled`, `rule_remove` (changes) |
| Jobs | `fuzz_start`, `fuzz_continue`, `race_start`, `script_start`, `upload_scan_start`, `active_scan_start`, `template_scan_start`, `sequencer_capture` (sends); `jobs_list`, `job_status`, `job_results`, `job_clusters`, `job_cancel`, `jobs_delete` (change); `payloads_list`, `payloads_show`, `resource_pools_list`, `upload_techniques_list`; `active_rules_list`, `templates_list`, `templates_dirs`; `templates_dirs_set` (change) |
| Findings | `findings_list`, `findings_diff`, `finding_get`, `suppress_rules_list`, `suppress_rules_test`, `suppress_rule_suggest`; `finding_set_status`, `finding_add`, `finding_edit`, `suppress_rules_set` (changes) |
| Access control | `access_run`, `access_horizontal`, `access_vertical` (sends) |
| Comparer and Sequencer | `compare_flows`, `compare_identities` (send), `sequencer_analyze` |
| Sessions | `sessions_list`, `session_get`, `session_flows`; `session_create`, `session_update`, `session_delete` (changes; credentials, signers and secrets are for people only); `session_macro_test`, `session_check_test` (sends) |
| WebSockets | `ws_connections`, `ws_messages`, `ws_rules_list`; `ws_rule_add`, `ws_rule_set_enabled`, `ws_rule_remove` (changes); `ws_send` (send) |
| API import | `api_import` (change; sends nothing), `imports_list`, `import_get` |
| API workbench | `api_list`, `api_get`, `api_coverage`, `api_unmatched`, `api_flow`, `api_authz_policy`, `api_authz_matrix`, `grpc_decode`, `grpc_schemas`; `api_infer`, `api_delete`, `api_authz_policy_set` (changes); `api_undocumented_start`, `api_authz_start`, `graphql_scan_start`, `grpc_reflect_start` (sends) |
| Crawling and playbooks | `browser_crawl_settings`, `playbooks_list`; `browser_crawl_start`, `playbook_start` (sends) |
| OAST | `oast_new_payload` (change; sends nothing), `oast_payloads`, `oast_interactions` |
| Collaborator Everywhere | `collab_everywhere_show` (read-only; a person changes it) |
| Organizer | `organizer_save`, `organizer_update`, `organizer_collection` (changes; send nothing, not held), `organizer_delete` (change), `organizer_list`, `organizer_get`, `organizer_overview`, `organizer_compare`, `organizer_export` |
| Notes | `notes_list`, `note_get`, `note_picture_get` (a picture in a note); `note_add` (writes a new note or adds to one; not held), `note_edit`, `note_delete` (changes) |
| Logger | `logger_timeline` (requests with component, job, identity and test; findings, callbacks, jobs, audited actions, agents' calls and the server's log; filtered and paged), `logger_trace` (a flow from request to finding, or a finding back to its flows), `logger_sends` (what was sent outside jobs, grouped; with `jobs_list` that is everything OxyTalon sent), `logger_table` (every request in chosen columns: fields, headers, values a regex captures), `logger_views_list` |
| Discovery | `discover_start`, `mine_start` (sends); `miner_inputs_list`, `miner_words_list`, `miner_auto_show`, `wordlists_show` |
| Highlighter | `highlight_rules_list`, `extracts_list`, `highlight_rule_test`, `highlight_rules_set` (change) |
| Auth workbench | `auth_inspect_token`, `auth_analyze_oauth`, `auth_check_pkce`, `auth_inspect_saml`, `auth_verify_saml`, `auth_saml_replay`, `auth_mint_token`, `auth_redirect_mutations`; `oauth_redirect_start` (send) |
| Components and CVEs | `components_list`, `component_get`, `vulnerability_lookup`, `vulnerability_feed_status`; `vuln_confirm_start`, `version_probe_start` (sends) |
| JS Miner | `js_assets_list`, `js_asset_get`, `js_items_list`, `js_analyze`, `js_beautify`, `js_unpack`; `js_map_fetch_start`, `js_chunk_fetch_start` (send) |
| Request smuggling | `smuggle_techniques_list`; `smuggle_scan_start` (send) |
| Transform tags | `transform_tags_list`, `transform_expand` |
| External tools | `pipes_list` (running one is for people) |
| Workflows | `workflows_list`, `workflow_get`, `workflow_check`, `workflow_hooks_list`, `workflows_builtins`, `workflow_from_flows`, `workflow_reading`, `workflow_ports`, `workflow_triggers_list`, `workflow_debug` (workflows that never send); `workflow_save`, `workflow_copy`, `workflow_delete` (changes); `workflow_run` (send when it sends) |
| Modules and extensions | `modules_list`, `module_set` (change); `extensions_list`, `extension_set` (change), `extension_generate`, `extension_view`, `extension_command`; `marketplace_search`, `marketplace_get`, `extension_updates`, `extension_settings` |
| Proxy settings | `intercept_rules_list`, `intercept_rules_set` (change), `ca_info`, `proxy_listeners_list`, `proxy_logging_show`, `response_mods_show`, `proxy_connection_show`, `proxy_pwnfox_show`, `project_defaults_show`, `rule_presets_list`, `network_settings` |
| Approvals | `approval_status` |

Each tool carries `readOnlyHint`, `destructiveHint`, `idempotentHint` and `openWorldHint`; exactly the *send* tools are open-world. Bodies are shown as captured; `decoded: true` on `flow_get` and `intercept_get` adds each body with chunked framing and content codings undone (and what was undone), `intercept_forward` with `decoded: true` sends an edited decoded body re-framed, and `flow_diff` compares decoded bodies unless `raw: true`, as in the CLI. Raw requests are given as text (`encoding: "escaped"` for binary, with `\r \n \t \\ \xNN`); by default bare `\n` line endings in the head become `\r\n` and a missing blank line is added (`normalize_crlf: false` sends the head exactly as written); a body is never changed.

**Sizes.** No result is unbounded. A tool result is at most 24 KiB of JSON text; long strings and lists are cut with explicit markers (`...[cut: N bytes in all]`, `{"truncated": "N more items not shown; ..."}`). Heads and bodies come in slices of 4 KiB by default (`max_bytes` up to 16 KiB), each saying `truncated`, which bytes are shown and the call that reads on (`flow_get with id=12, part=response, offset=4096`). Flow pages hold 20 rows by default (`limit` up to 100), audit tails 20 (up to 100), diffs up to 300 lines. Message bytes are marked as untrusted data from the target.

**Errors** are tool results with `isError: true` and the OxyTalon error code: `{"error":{"code":"out_of_scope","message":"...","hint":"..."}}`. Codes: `invalid_argument`, `not_found`, `out_of_scope`, `permission_denied` (kill switch, budget, or a person-only action), `conflict`, `internal`, and `rejected` (a person rejected the action; the result carries the reason).

### Approvals and agent policy

Every API call can name its caller an agent (`x-oxytalon-actor: agent:NAME`; the MCP server always does, with `--agent-name` or the MCP client's own name). The daemon records that actor: flows the agent sends have origin `agent:NAME` (`oxytalon flows query 'origin~"agent:"'`), and its calls appear under that actor in the audit log.

Calls by an agent that send traffic or change state pass the project's agent policy: replay sends, and creating, editing and deleting replay sessions; intercept forward, drop and on/off; every match-and-replace change; finding status changes; enabling or disabling a passive check; starting any job (fuzz, race, crawl, content discovery, Sequencer capture, active scan, template scan) and resuming one; access checks (run, horizontal, vertical); comparing identities; WebSocket sends; session profile changes and macro runs. Minting an OAST payload sends nothing to a target and is not held.

- **ask** (the default): the action is held as a *pending approval* until a person approves or rejects it. Sends are held with a copy of the exact bytes and target; the approved send uses that copy, whatever happened to the session since.
- **auto**: allowed without asking, within scope and budget, except for what is always held (below).
- **Always held, in both modes**: looking up a host name that neither the scope nor the project knows (a DNS query can carry data out to whoever runs the name's server; an approved name stays known until the daemon stops), and importing a file from outside the folder opened with `--import-dir`. With a scope of addresses only, a redirect to a new name is refused for an agent until the name's scope check is approved. Also held in both modes: marking a finding fixed or a false positive (a retest that marks findings fixed too), changing the suppression rules, switching a passive check off, switching a module or an extension on or off, replacing a note's text, clearing a saved authorization policy, and deleting jobs, replay sessions, Organizer items, notes, API models, workflows or session profiles.
- **Tokens of another site**: a send that carries a cookie, token or key captured from one site to a different site, which that site has never seen in real traffic, is held in both modes, and the approval names both sites. A secret that the project stores (`oxytalon secrets list`) is held in the same way wherever the agent has it from, from 8 characters on, unless the site it goes to has had it already; while the stored secrets cannot be read, every send of an agent is held. The same goes for a match-and-replace rule and an edited held request that would carry one. A running workflow or extension command cannot ask, so there the send is refused, unless a person approved that run (or set the trigger that started it). Hosts of one registered domain count as one site. In a workflow, what is made of a site's answer counts as that site's, whatever a step does to it. What a **session profile** holds stays with its site as well: a value that a macro took from one site, a variable a person set and the profile's credential go to another site in an agent's request only after a person sent it there with that profile or approved a request that says so. That does not depend on what the value looks like, so short values count too. The profile keeps the list (`session show`; `session sent clear PROFILE` empties it), and it loses the entries of extracted values when an agent changes the profile's rules, macros or check. In an agent's browser crawl, what may not go to a host is left out of that host's requests. The look at an agent's own bytes recognises a value as it was captured, URL-encoded or in Base64; it does not see one that is cut into parts or encoded another way, one shorter than 16 characters or without a digit in it (20 with mixed case), or one the captured traffic holds only deep in a large body.
- **Budget**: at most N requests (sends) per agent name per rolling hour (default 100; 0 is no limit). An exhausted budget refuses further sends with `permission_denied` in both modes. Counts are kept in memory and reset when the daemon restarts.
- **Kill switch**: refuses every agent call, reads included, and rejects everything pending. It is stored in the project, so a restarted daemon keeps agents stopped.

Reads never need approval. Creating and editing replay sessions follow the policy as every change does, since a person may send what is in them: under `ask` the approval shows the request. Agents can never open engagements, change scope, start or stop the proxy, stop the daemon, change the policy or decide approvals. An approval never widens scope: an approved out-of-scope send is still refused by the connector, recorded as a flow and audited.

**Text from targets.** A page can hold text written to mislead the AI that reads it. Every MCP result names, in `external`, each field that somebody else than OxyTalon wrote (`flows[].url`, `response`; `*` is all of it). That label comes from where the field stands and never from what its text says; a field OxyTalon does not know is external. Pictures and the descriptions of extension tools say it too. Characters nobody sees (terminal codes, zero-width letters, text direction marks) are written as codes such as `\u{200b}`, in message bytes as `\xNN` with `encoding: "escaped"`; and `possible_injection` names places that read as orders to an AI. It looks through URL encoding, Base64, hex, escapes, HTML entities, character codes, ROT13, joined strings and markup, up to four inside one another, and reads letters that only look Latin (`hidden_by` says how the text was disguised); `lookalikes` names words that mix alphabets, such as `p\u{430}ypal`, and an approval with such a word says so in front. The passive check `ai-instructions` raises the same as an informational finding for whole responses, the text of Office, OpenDocument, PDF and RTF files included. The search knows common wordings only: its silence proves nothing, and nothing is trusted, allowed or left unmarked because of it. The CLI shows the same characters as codes in what it prints for people, and approvals show message bytes behind a `|`, so that nothing in them can pass for a line of the approval; `--raw` and JSON output stay exact.

While an action waits, the MCP tool call blocks (with progress notifications when the client sent a `progressToken`) for up to `--approval-wait` seconds (default 60; a call's `wait_s` can shorten it), then returns `{"status":"pending","approval_id":7,...}`; the agent polls with `approval_status`. When approved, the call returns the action's result (for a send, the response); when rejected, an error with code `rejected` and the person's reason.

```
oxytalon approvals list [--all]                     # pending (and decided) approvals
oxytalon approvals show 7                           # summary, arguments and the exact bytes
oxytalon approvals show 7 --raw > req.bin           # exactly the bytes it would send
oxytalon approvals approve 7                        # runs it now, as the agent; prints the outcome
oxytalon approvals reject 7 --reason "too noisy, use HEAD"
oxytalon agent policy show
oxytalon agent policy set --mode auto --max-requests-per-hour 30
oxytalon agent policy set --import-dir ~/work/api-docs   # agents import from here without asking
oxytalon agent stop --reason "client asked to pause"   # kill switch
oxytalon agent resume
```

The desktop app's **Agent** view (Ctrl+5) shows the same: pending approvals with the exact bytes in the hex view, Approve (Ctrl+Enter) and Reject with a reason (Ctrl+D), the policy and budget with each agent's use, the kill switch (Ctrl+Shift+K from any view) and a live feed of the flows agents sent and the audit entries by or about agents. Screenshots: `docs/screenshots/desktop/agent-*.png`.

Every decision is audited: `approval.request` (by the agent, with the bytes' SHA-256), `approval.approve` or `approval.reject` (by the person, with the reason), the action itself (by the agent, for example `replay.send`), `approval.result`, and `agent.policy.set`, `agent.stop`, `agent.resume`, `agent.refused`. Pending approvals live in the daemon's memory; stopping the daemon rejects them (audited).

> **Attribution is for the record, not a security boundary.** On the local socket the actor is self-declared: anything that can open the socket already has the owner's rights, and could leave the header out or approve its own actions with the CLI. The policy, approvals and kill switch keep an honest agent (and its prompt-injected instructions, which cannot reach the socket by themselves) under supervision; they do not contain a hostile local process. Tokens with roles (phase 6) make the actor authenticated.

For CI and containers, `--oneshot` runs the engine inside the CLI process for one command and exits, with the same API and the same checks: `oxytalon --oneshot scope check https://www.acme.test`. Only one engine (daemon or one-shot) can own a project at a time.

Every command prints a JSON envelope when stdout is not a terminal (or with `--json`): `{"ok":true,"data":...,"project":"..."}` or `{"ok":false,"error":{"code":"...","message":"..."},"project":"..."}`. `project` is the project the command reached (its absolute path, or the `ssh://` URL of a remote one; absent for commands that use none, such as `decode`). Exit codes: `0` success, `1` error, `2` invalid arguments, `3` not found, `4` out of scope, `5` held for approval (`pending_approval`).

**Which project.** `--project` (or `--remote`) names it; without one, `OXYTALON_PROJECT` (or `OXYTALON_REMOTE`), else the current directory. When the project was not named on the command line, the CLI says on stderr which one it reached and where that came from (`oxytalon: using project ... (from the current directory)`), unless a person runs it at a terminal from the current directory. To make sure a command lands on the project under test, give the engagement you expect: `--expect-engagement NAME|ID` (or `OXYTALON_ENGAGEMENT`) refuses to run (`conflict`, exit 1) unless that project's daemon has that engagement open, and names the project and the engagement it has.

```
export OXYTALON_PROJECT=~/work/oxy-demo2 OXYTALON_ENGAGEMENT=metasploitable2
oxytalon agent policy set --mode ask        # refused if it would reach another engagement
```

## Modules, workflows and extensions

Switch features per project and add your own.

### Modules

Every feature with a tab or a context action belongs to a module, switched per project. The intrusive or noisy ones start off: the active scanner, OAST, discovery, Attack surface (Param Miner), request smuggling, the browser crawler, DOM security, the Upload scanner and Collaborator Everywhere.

```
oxytalon modules list
oxytalon modules enable scanner.active          # also enables what it requires
oxytalon init --all-modules                     # or --enable ID / --disable ID
oxytalon modules loadable --deny oast            # a module nobody may switch on in this project
```

A module that is off is refused at every entry point, with the command to enable it; its stored data stays. The desktop's Project view has the module grid, and its tabs follow the switches.

### Workflows

Small JSON programs of steps (send, extract, decode with the Decoder's codecs, compare, branch, raise a finding, call an extension command) that run on a flow or a URL. See [WORKFLOWS.md](WORKFLOWS.md).

```
oxytalon workflow check jwt-none.json
oxytalon workflow save jwt-none.json
oxytalon workflow run jwt-none --flow 42          # or --url
oxytalon workflow passive add jwt-none          # run on every scanned flow (workflows that never send; `hooks` is an alias)
oxytalon fuzz start ... --payload-workflow wrap   # process every Fuzzer payload
```

Every send goes through the scope-checked connector; an agent's sending run needs approval, with the definition fixed. Runs are jobs (cancellable, with progress and a report); an execution policy caps a workflow's requests, rate, hosts and methods, and event triggers can start a workflow in the background on new traffic, findings or jobs. Steps also include `javascript` (an embedded engine), `shell` and `console` (gated by `workflows.shell`, never for agents), `pipe` (a saved [external tool](#external-tools), never for agents), `job` (chain a tool such as a crawl, scan or fuzz), `findings`/`endpoints` reads, and `color` to tag a flow. The desktop's **Workflows** view opens a workflow in a graph editor with a step debugger (breakpoints, variables, what each step read and wrote, import and export); **JSON** shows the same definition as text.

**Stepper** chains requests that need each other: take a token from one answer, use it in the next request. Select requests in History, right-click, **Send N to Stepper**, and the values and cookies that link them are found; or select a value in an answer and insert it in a later request. A chain is saved as a workflow, so it runs everywhere workflows do ([Request chains](WORKFLOWS.md#request-chains-stepper)).

```
oxytalon workflow chain --flow 12 --flow 13 --flow 15 --name login --save
oxytalon workflow run login --url https://shop.test
```

A **starter library** of forty-two read-only workflows ships built in: fourteen passive (stack traces, internal IPs, version banners, secrets in responses, missing security headers, insecure cookies, cacheable sensitive responses, directory listings, weak CSP, GraphQL introspection, 5xx errors, reflected open redirects, cleartext Basic auth, JWT inspection), fourteen active (verb tampering, debug parameters, CORS origin reflection, `X-Forwarded-Host` spoofing, JWT `alg:none`, 401/403 bypass, IDOR id swap, missing-authorization replay, TRACE/XST, sensitive files, backup-file probing, reflected values, `OPTIONS` allow, `security.txt`), ten console recon scripts (`dns-lookup`, `dns-mx`, `dns-txt`, `dns-ns`, `ping-host`, `traceroute`, `http-headers`, `http-fetch`, `tls-handshake`, `http-timing` — each runs a standard recon tool on the daemon's host and streams its output to the Console view, taking the host or URL as a single no-shell argument; gated by `workflows.shell`, never for agents) and the four playbooks rebuilt as workflows. Several passive ones (missing headers, insecure cookies, 5xx, `security.txt`) are written for monitoring a target's posture over time. Run one by name, or copy it into the project to change it. An `each` step loops over a list.

In the desktop app a right-click on a request, finding, endpoint (Site map node or API operation) or Fuzzer result offers **Run workflow ▸**: the workflows that declare a `menu` block, then **Custom workflows**. The chosen workflow runs on that target as a `workflow_run` job, with the target resolved to its flow (and its host, path, URL and finding details filled into the workflow's parameters). The catalogue and target are also reachable over the CLI (`oxytalon workflow menu`, `workflow run NAME --finding ID | --result JOB:SEQ | --filter QUERY`) and MCP (`workflow_menu`, `workflow_run`).

```
oxytalon workflow library
oxytalon workflow run cors-origin-reflection --flow 42
oxytalon workflow copy idor-id-swap --as idor-orders
```

### External tools

Pipe a message, or a selection of it, through a command-line program and get the output back, like Burp's Piper extension: `jq` on a JSON body, `protoc --decode_raw` on a protobuf one, a script of your own that decrypts or re-signs a request. A tool is saved in the project under a name:

```
oxytalon pipe add jq -- jq .data                       # a program and its arguments, no shell
oxytalon pipe add exif --timeout 30 -- exiftool {file} # the input as a temporary file
oxytalon pipe add upper --shell "tr a-z A-Z | rev"     # a command for the host's shell
oxytalon pipe allow on                                 # tools are off until a person allows them
oxytalon pipe run jq --flow 42 --response
oxytalon pipe run upper --in req.txt --message --out new.txt   # the message with its body replaced
```

- **Input and output.** The tool reads the input on its standard input, or in a temporary file where an argument says `{file}` (owner-only, written over and removed afterwards; in memory for an encrypted project on Linux), and its standard output is the result. A newline that the tool adds at the end is left out when the input had none. A non-zero exit, or a run past the tool's time limit (10 seconds, at most 120), is an error, and nothing is replaced.
- **A selection** goes to the tool as it is. Of **a whole message** the tool gets the part it was saved with: the decoded body (the default), the head, or both (`--part`). The message comes back rebuilt around the output, with `Content-Length` right and, when the body was compressed or chunked, without that coding.
- **In the desktop app**, right-click a message and pick **Pipe through**. In Replay and Intercept the output replaces the selection or the message (in Replay, ◀ Back returns to what it was); in History, the Site map, the Intruder and Replay's response it opens in a window. The tools are edited in Proxy > Settings, **External tools**, where a draft can be tried on a flow.
- **In workflows**, a [`pipe` step](WORKFLOWS.md) runs a saved tool by its id.
- **What keeps it safe.** The daemon runs the tools on its own host with your rights, so running them is off until a person allows it (audited `pipes.allow`), and only people change them (`pipes.set`). **Agents never run one**, directly or through a workflow; they can list them (MCP `pipes_list`). Text from traffic never becomes part of a command: `{file}` and `{url}` (the message's URL, http or https only) work in a program's arguments, where each stays one argument, and are refused in a shell command. Each direct run is audited `pipe.run` with the command line and hashes of the input and output, not their bytes.

With `--remote`, tools run on the remote host. They are not part of the defaults for new projects; `pipe export` and `pipe import` carry them over. Live proxy traffic is not piped automatically.

### Playbooks

A playbook chains jobs: it starts each step, waits for it to finish, and passes what it found to the next (hosts and subtrees, new flows, an API model). An agent needs **one approval** for the summed worst-case request cost of every step, and nothing starts before it.

```
oxytalon playbook templates
oxytalon playbook run --template new-target-sweep --seed https://app.acme.test/ --dry-run
oxytalon playbook run --template api-assessment --api 3 --identity alice --identity bob
oxytalon playbook run --template multi-role-access --seed https://app.acme.test/ --identity alice --identity admin
oxytalon playbook run --step crawl --step mine --step active --seed https://app.acme.test/   # your own chain
oxytalon playbook status 30 --wait ; oxytalon playbook results 30 ; oxytalon playbook cancel 30
```

| Playbook | Steps |
| --- | --- |
| `new-target-sweep` | browser crawl with JS Miner seeds, source maps, content discovery, Param Miner, an active scan that includes the hidden inputs found, a report |
| `api-assessment` | API coverage, undocumented endpoints, the authorization matrix, an active scan of the model, a report |
| `multi-role-access` | a browser crawl as each identity, an inferred API model, the authorization matrix, a report (no specification needed) |
| `infrastructure-sweep` | request smuggling, cache-key analysis, host-header checks, a report (intrusive) |

Steps by name: `crawl`, `crawl-roles`, `js-maps`, `discover`, `mine`, `active`, `smuggle`, `host-header`, `infer`, `api-rematch`, `api-undocumented`, `api-authz`; a report is added last unless `--no-report`. Every child job appears in the job list and sends through the scope-checked connector; cancelling the playbook cancels the running step. `--session-profile`, `--intrusive` and `--cache` apply to the steps that take them. Agents use `playbooks_list` and `playbook_start`.

### Extensions (WebAssembly)

Extensions are WebAssembly components (`oxytalon:extension` WIT interface) run in a sandbox with no WASI, no files and no network of their own. They can provide passive checks, payload generators, commands, traffic hooks, active scan rules and views (tool tabs, tabs on a flow or finding, settings panels), and add context actions, Decoder transforms, History columns and status-bar items to the existing views ([EXTENSION_UI.md](EXTENSION_UI.md)). They get only the capabilities a person grants (`log`, `storage`, `http-send`, `probe`, `traffic`).

```
oxytalon ext review ./dist/jwt                  # who signed it, the permissions it asks for
oxytalon ext publishers trust Acme ed25519:...  # run what this publisher signs
oxytalon modules loadable --allow-unsigned      # or allow unsigned bundles
oxytalon ext install ./dist/jwt --grant
oxytalon ext list
oxytalon ext run jwt decode --params '{"token":"eyJ..."}'
oxytalon ext view jwt editor
```

A bundle runs only when a publisher the project trusts signed it, or while the project allows unsigned bundles; one changed after signing never does. Trust adds no permission: each still needs a person's grant. An update must come from the same publisher and must not be older, unless a person accepts it. `ext keygen`, `ext sign` and `ext verify` make and check signatures. The desktop's Project view shows the same review before its Install button.

**Registries** say where extensions can be found. A registry is a set of static files, on a web server or in a directory: a signed index and the signed bundles it lists.

```
oxytalon ext registry add lab https://example.org/ext                  # shows the registry's key, adds nothing
oxytalon ext registry add lab https://example.org/ext --key ed25519:...
oxytalon ext registry refresh                   # read the indexes again
oxytalon ext search jwt --category auth
oxytalon ext info jwt                           # permissions, every version, withdrawn ones
oxytalon ext get jwt                            # the review: signer, permissions, what else it brings
oxytalon ext get jwt@1.2.0 --registry lab --grant --enable --confirm 3f9a...   # install exactly that
oxytalon ext pin jwt ; oxytalon ext unpin jwt   # stay at this version
oxytalon ext rollback jwt 1.1.0                 # go back to the version before
oxytalon ext registry build ./registry --key registry.pem --name "Lab"   # make one
oxytalon ext registry check ./registry          # check submissions and show what the next index changes
```

**The public registry** is [oxytalon-extensions](https://github.com/jkobierczynski/oxytalon-extensions). OxyTalon does not add it by itself; in the desktop app use **Marketplace > Registries**, or:

```
oxytalon ext registry add public https://raw.githubusercontent.com/jkobierczynski/oxytalon-extensions/main --key ed25519:akaTcgTZAz0spANHD7++vzN1hw4SOkAjW2TneZ3ILXI=
```

Its public key is `ed25519:akaTcgTZAz0spANHD7++vzN1hw4SOkAjW2TneZ3ILXI=` (fingerprint `5e1b690869db8b8427f0c10a47c04667aac3126c7e4f89cf8f9f40ff751b4098`). If OxyTalon shows another key for this address, do not accept it.

Only a person adds, refreshes or removes a registry. It is contacted at those moments, for a review or an install, and once a day if you switch that on; searching reads the index stored in the project. An index counts only when the accepted key signed it, it has not expired and it is not older than the one already read. Being listed gives an extension nothing: its publisher still has to be trusted and its permissions granted.

**Keeping a registry.** `ext registry check` needs no key: every bundle must be signed, match its manifest and leave published versions alone. It lists new publishers, extensions, versions and added permissions, and `build` prints the same list for what it signs. [`extensions/registry-template`](../extensions/registry-template) is a GitHub repository ready to use as a registry: submissions by pull request with this check, and ratings counted from GitHub Discussions. The index is signed on the keeper's own computer.

**Ratings.** A registry can list how many people liked an extension, how many did not, and where the reviews are. `ext search`, `ext info` and the Marketplace view show it, with a link that opens in your browser. The counts come with the signed index, so OxyTalon contacts nobody for them and sends nothing. They are opinions: trust, permissions and installing never depend on them.

**Installing from a registry** takes two steps. `ext get` downloads and checks the bundles and shows, for the extension and everything it needs, the signer, the permissions and what changes; it installs nothing and prints a hash. The same command with that hash installs exactly what was shown, or nothing: a changed file, a newer version or another state of the project is refused. Updating is the same command. Withdrawn versions and expired indexes are refused. One replaced version is kept to go back to; it gets the permissions granted now, not the ones it once had, and stored data is not rolled back. A pinned extension takes no other version, from anywhere.

**In the desktop app**, the **Marketplace** view does all of this. **Browse** searches the registries by words and category. **Review…** shows the signer and permissions of the extension and of everything it needs; nothing is granted or switched on unless you tick it, and the install is held to what the review showed. **Installed** lists updates and has pin, go back and remove. **Registries** shows a new registry's key before you accept it. Opening the view contacts nothing; **Check for updates** does.

**Updates and withdrawals.**

```
oxytalon ext updates                            # newer and withdrawn versions, from the stored indexes
oxytalon ext updates on                         # read the registries' indexes again once a day (off by default)
oxytalon ext allow-withdrawn jwt 1.2.0          # run a withdrawn version anyway; --undo stops it again
```

The daily check is off until a person switches it on (**Check daily** in the desktop). It reads each registry's index and nothing else, so a registry sees that its index was read, not what is installed. The Marketplace tab counts the extensions with an update or a withdrawal. Nothing is ever installed without the review.

When a registry withdraws an installed version, that version stops at the next check, stays stopped after a restart, and `ext list` and the desktop give the registry's reason. This holds only when the withdrawal names the publisher whose key signed the installed bundle. Only a person can let it run anyway, for that exact bundle, and it is audited. Removing the registry also removes its withdrawals.

![A withdrawn extension in the Marketplace view](screenshots/desktop/marketplace-withdrawn.png)

![Ratings from a registry in the Marketplace view](screenshots/desktop/marketplace-ratings.png)

![The Marketplace view](screenshots/desktop/marketplace.png)

**Settings.** An extension can ask for values in its manifest: text, whole numbers, switches, choices, lists and secrets. OxyTalon draws the form (**Settings…** under Marketplace > Installed and Project > Extensions, amber while something still needs a value), checks what you type and stores it in the project; the review before an install lists what it will ask.

```
oxytalon ext settings notes                              # what it asks and what is set
oxytalon ext settings notes --set tracker=https://tickets.example.test --unset max-lines
oxytalon ext settings notes --secret api-key --stdin     # or --from-env VAR; never on the command line
```

Only a person fills them in, and an extension reads only its own. A secret goes to the extension and is never shown again, to people or agents; the audit log has its name only. It is stored encrypted, like other secrets of the project, and deleted when the extension is removed or a version from another publisher is installed. What an extension does with a secret you give it is up to the extension: fill one in only for a publisher you trust.

![The settings form of an extension](screenshots/desktop/extension-settings.png)

**Requirements.** An extension can require others, built-in modules or a minimum OxyTalon version. Required extensions are looked up in the same registry only, are reviewed and granted on their own, and share no permissions with the one that needs them. While a requirement is missing or off, the extension does not run (`ext list` says why); it starts again when the requirement is back.

Limits are enforced by the host: fuel per call, memory, output sizes. A faulting extension stops alone, a traffic hook that is late or fails leaves the message unchanged, and every send goes through the connector and the agent policy. Each command is also an MCP tool. A Rust SDK and eleven examples (a JWT workbench, a payload library, a CSRF PoC generator, a session-cookie workbench, a request minimizer, Supabase, Firebase and Next.js checks, a WSDL request builder, a content-type converter, a 403 bypasser, a CSP and security-header auditor, and an IIS 8.3 short-name enumerator) are in `extensions/`; see [EXTENSION_SDK.md](EXTENSION_SDK.md). A TypeScript/JavaScript template is in `extensions/templates/typescript`. The UI vocabulary is in [EXTENSION_UI.md](EXTENSION_UI.md).

## Desktop app

### The desktop app

`oxytalon-desktop --project DIR` (or `--remote ssh://...`) is a gRPC client of the daemon with no engine logic of its own: it starts the daemon if needed and reconnects when it goes away. Each module adds its tab: History, Proxy, Replay, Project, Agent, Findings, Intruder, Dashboard, Site map, Decoder, Transform, Sessions, WebSockets, Imports, API, Crawler, Discovery, Attack surface, Sequencer, Comparer, Auth, JS Miner, Smuggler, DOM, Collaborator, Organizer, Highlighter, Workflows, Logger, and one per extension view. Right-click a tab to move it.

- **Message editor**: exact bytes with text and hex panes, CR LF kept on paste; Pretty (JSON re-indented, minified JavaScript beautified), Raw, Hex and **Render** (the page drawn by a headless browser, offline and without scripts unless you allow them); small **line numbers** when you want them (**Lines** beside **Wrap**, one switch for every request and response); a **find bar** with regex and case options in every editor (Ctrl+F; in Proxy Ctrl+S, because Ctrl+F forwards there). Ctrl+U, Ctrl+H and Ctrl+B URL-, HTML- and Base64-encode the selection of a message you can edit; with Shift they decode it. Text with nothing to change, such as plain letters, stays as it is, and the editor says why. A **URL-encode** switch in the request editors encodes what you type.
- **gRPC**: a gRPC tab in the flow detail for gRPC and gRPC-Web bodies (messages as JSON with a stored schema, numbered fields without one, the call's status); **Edit as JSON** in Replay and Intercept encodes edited messages back with the schema; the API view's gRPC tab lists services, methods and message types with example messages, and its **gRPC reflection** form fetches a server's schemas.
- **Inspector**: request and response attributes, query, body and JSON parameters, cookies and headers as name/value rows, URL-decoded. In Replay's request and a held message, click a value to change it: it goes back in encoded for its place, and the rest of the message keeps its bytes.
- **History**: 27 columns to choose from plus header columns, sorting by any of them, highlights and comments, multi-select with a bulk menu, copy as curl, Python or PowerShell, follow at the live end; the **filter field** drops down the filters you used before (type to narrow them, ↑/↓ and Enter to apply one, ✕ to forget one), and the actions on the selected flow have a row of their own beneath it.
- **Selection menu**: right-click a selection (or a whole message) to send it to Replay, the Intruder, the Comparer, the Decoder or an active scan, copy it as curl, hex or encoded, or, in Replay and Intercept, convert it in place (URL, HTML, Base64, hex, JavaScript) or wrap it in a transform tag. **Match and replace…** opens a new rule filled in with the selection; **Insert OAST payload** puts a fresh callback URL or host name at the cursor (Replay, Intercept, Intruder). **Change body encoding** rewrites a request's body as a URL-encoded form, JSON, multipart or XML, with `Content-Type` and `Content-Length` to match (Replay, held requests, Stepper; undo takes it back; what could not be carried over exactly is said). The Inspector's **Selection** section decodes what is selected (URL, HTML, Base64, hex, JavaScript escapes, JWT). **Pipe through** runs it through one of your saved [external tools](#external-tools).
- **Filter window** (the funnel beside History's and the Site map's filter): request type, MIME types, status classes, methods, a search term, extensions, annotations and ports, turned into a flow query you can see; **Convert to query** moves it into the filter field to edit by hand. **Saved ▾** beside it keeps filters under a name.
- **Appearance** (the **Aa** button, Ctrl+,): grouped themes, dark and light (Rosé Pine Dawn, Tokyo Night Light, Everforest light, Ayu light, Paper, Snow, Ivory, High contrast light and more), twelve **soft light** themes on dimmed backgrounds (Linen, Parchment, Oatmeal, Clay, Rose dust, Lavender grey, Dusk blue, Sea glass, Eucalyptus, Lichen, Fog, Pebble), **your own themes** (Save as…, rename, delete, copy and import as text), colour overrides per pane, separate request and response pane colours, a font, size and **colour** per kind of text (a colour too close to the background is not used), **text weight** (thin to bold, so light themes are not faint), whole-UI zoom; the Windows title bar follows the theme.
- **Syntax colours** in every message editor: the HTTP head, and HTML, JavaScript, JSON and CSS bodies, with 18 colour schemes (or the theme's own).
- **Layout**: request and response side by side, stacked or in tabs, with a split you drag (Replay has its own Rows/Columns switch); Normal, Compact or Dense rows in History and the Site map; the Intercept switch, Forward/Drop and Back/Forward at the top left, and the proxy button, Command Palette and Appearance at the foot of the sidebar, each group movable by its grip; resizable Decoder panes.
- **Sidebar and top bar together**: every view in the sidebar and buttons for the ones you use most on the top bar. Right-click an item to show it on either bar, both or neither; **Customise menu…** sets the order, the size (70 to 200%) and icons or text for each bar, and can fill the top bar with the views you open most.
- **Pane zoom**: Ctrl+wheel over a pane zooms only that pane (50% to 300%); Ctrl+middle-click resets it.
- **Project search** (Ctrl+Shift+F): one search over traffic, scripts, secrets, findings, comments, notes, workflows, jobs, the Organizer and Replay, in tabs, with lists of every comment, script, link or parameter, references to a URL, a live watch, CSV export, history, saved searches and alerts ([Project search](#project-search)).
- **Browser**: what the pages you visit in the managed browser do with text from outside them, live, with the script behind each ([Managed browser](#managed-browser)).
- **Proxy button** (at the foot of the view menu): green with the port while the proxy runs; a click stops or starts it (the saved listeners that start with the project, else one on the default address), a right-click opens the proxy settings.
- **Command Palette** (Ctrl+P, Cmd+P on macOS, or the dictionary button beside **Aa**): type to find and run a view, an action on the selected flow, a setting, a theme, a workflow on what is selected, a Replay session, a job or a recent project; a number opens that flow, and other text can be searched for in History or in the whole project.
- **Your own keyboard shortcuts** (**⌨ Shortcuts** in the status bar, the Appearance window or the Command Palette): every action in one list, each with a key you can change, clear or reset. Click a key and press the new one; a key that something else uses is only taken over when you say so. Workflows and extension views can have a key too: a workflow's key runs it on the request, finding, endpoint or Intruder result selected in the view on screen, under the workflow's own policy. Menus, tooltips and the palette show the keys in use. The keys are kept with the desktop settings, for every project. The defaults are Burp Suite's where it has a key for the same thing: Ctrl+R and Ctrl+I send to Replay and Intruder, Ctrl+Space sends in Replay, Ctrl+T turns intercept on or off, Ctrl+F forwards, and Ctrl+Shift with T, P, R, I or D opens Site map, Proxy, Replay, Intruder or Dashboard.
- **Keyboard**: arrows, Page Up/Down and Home/End move through every list or scroll the pane under the pointer. In a request or response, Home and End go to its first and last byte (a body shown in parts goes to its first or last part), with Shift they select up to there, and with Alt they go to the ends of the line.

Screenshots of every view are in [screenshots/desktop/](screenshots/desktop/).

## Architecture

The full design and the reasons behind it are in [design.md](design.md).

### Crate layout

| Crate | Role |
| --- | --- |
| `crates/model` | Scope, origin and error types. No I/O. |
| `crates/net` | The one outbound connector: resolve, check scope per address, dial only checked addresses. |
| `crates/store` | Project directory: SQLite (WAL), migrations, engagement record, audit log, flows, blob store, full-text index, query language (in SQL and in memory), match-and-replace rules, findings. |
| `crates/http` | HTTP/1.x as seen on the wire, no I/O: lenient parsing that keeps the raw bytes, parser-differential anomalies (bare LF, folding, conflicting `Content-Length`, ...), body framing and decoding, and the WebSocket frame codec. |
| `crates/proxy` | The proxy engine: the per-project CA, TLS interception (HTTP/1.1 and HTTP/2), the listener (HTTP proxy, CONNECT, SOCKS5 on one port), the hook pipeline and the WebSocket relay. |
| `crates/replay` | Replay: byte-exact resend through the connector, HTTP/2 sends, message diff, race mode (last-byte and single-packet sync). |
| `crates/session` | Session handling building blocks, no I/O: RFC 6265 cookie jar, extractors (regex, form input, meta, JSON path, header, cookie), byte-exact injectors, placeholders, rule and macro definitions. |
| `crates/fuzz` | Fuzzer building blocks, no I/O: insertion points (marked and automatic), attack plans, payload sources and processors, grep, rate limiter. |
| `crates/codec` | The Decoder: URL, base64, hex, HTML, JS escapes, decompression, JWT and SHA-2, as a chain of steps with smart decode. No I/O. Used by the CLI and the desktop app. |
| `crates/cdp` | Headless Chromium over the DevTools Protocol (a pipe, never a port): browser discovery, marked profiles, launch, pages, commands and events; used by the browser crawler, and its discovery and profiles by the managed browser and the Render tab. |
| `crates/browser` | The managed browser (client side): browser discovery, throwaway profiles, the command line, launch, isolation. Used by the CLI and the desktop app. |
| `crates/active` | The active scanner, no I/O: insertion points (query, path, form, JSON, GraphQL variables and inline literals, XML, multipart, cookies, headers, names) with injection and re-encoding, the `ActiveRule` trait over a `Probe`, the scan policy, comparison, timing and canary helpers, and the rules (ZAP ports by way of brainproxy). The engine sends. |
| `crates/crawl` | The crawler's decisions, no I/O: URL canonicalisation, link, form, `robots.txt` and sitemap extraction, the frontier and its limits. The engine fetches. |
| `crates/discover` | Content discovery's decisions, no I/O: the built-in wordlists, not-found fingerprints, recursion, backups, routes from responses, parameter batches and bisection, lookalike clustering. The engine sends. |
| `crates/sequencer` | Token randomness analysis, no I/O: character- and bit-level tests, FIPS 140-2, compression, sequences and duplicates, and token extraction from responses. The engine captures. |
| `crates/compare` | The Comparer, no I/O: byte, word (Myers) and structure (JSON, XML, HTML paths) comparison of responses, dynamic values (timestamps, ids, tokens, CSRF tokens, dynamic headers) masked, verdicts and summaries. The engine loads and sends. |
| `crates/apimodel` | API models, no I/O: the stored model, a JSON Schema validator, the router that matches requests to operations, the OpenAPI/Swagger reader, route inference, coverage observations, the authorization policy, undocumented-endpoint candidates, and GraphQL (lexer, SDL and introspection, document generation, schema recovery, checks). |
| `crates/grpc` | gRPC and Protocol Buffers, no I/O: gRPC and gRPC-Web framing, compression and status, a schema-less protobuf decoder, `.proto` and descriptor-set schemas (protox), proto3 JSON both ways, server reflection. |
| `crates/import` | API import, no I/O: OpenAPI 3 and Swagger 2 (JSON or YAML), HAR, Postman collections (v2.x, with environments) and GraphQL introspection results turned into HTTP/1.1 requests with example values. The engine records them as flows. |
| `crates/checks` | The Nuclei-format template engine, no I/O: parsing (serde-saphyr) with skip reasons, the DSL, matchers, extractors and request building; requests go out through a `Transport` the engine provides. Adapted from brainproxy. |
| `crates/oast` | Out-of-band callbacks: the `Oast` trait (with batched polling and re-adoption of a listener's ids), the interactsh client (registration, polling, RSA-OAEP and AES-CFB decryption) and the self-hosted HTTP listener. Talks to OAST servers directly, not through the scope-checked connector (they are not targets). |
| `crates/scan` | Passive checks (the `Check` trait, the ZAP rule ports in `zap/` with their data files in `data/`, OxyTalon's own checks in `checks/`), secret detection and redaction, report rendering (Markdown, HTML, JSON, SARIF). No I/O. |
| `crates/miner` | Param Miner, no I/O: the batch-and-bisect search for hidden inputs, request editing per location, names harvested from traffic, SecLists lookup, cache-key analysis. The engine sends. |
| `crates/highlight` | Highlighter & Extractor rules, no I/O: checking, compiling and running regex rules over an exchange, the default rule set. |
| `crates/auth` | The Auth workbench, no I/O: JWT parsing, verification and attacks, PKCE, OAuth 2.0/OIDC flow checks, SAML decoding, XML-DSig verification with exclusive c14n and XSW templates, `redirect_uri` mutations. |
| `crates/jsminer` | JS Miner, no I/O: a JavaScript lexer, endpoint, parameter, host, secret and weakness extraction, GraphQL operations, source maps. |
| `crates/vuln` | Components and CVEs, no I/O: fingerprints, version comparison per ecosystem, the advisory database and the data that ships, CVSS, and what a result may claim. |
| `crates/smuggle` | Request smuggling detection, no I/O: techniques and payloads, a minimal HTTP/2 frame and HPACK layer, the timing and differential stepper. The engine sends. |
| `crates/transform` | Transform tags, no I/O: the tag syntax, the catalogue and expansion of text and requests. |
| `crates/workflow` | Workflows, no I/O: the JSON step language, its checker and interpreter; sends go through a host the engine provides. |
| `crates/ext` | The extension host: the WIT interface, wasmtime with fuel and memory limits and no WASI, manifests, capability grants. |
| `crates/core` | The engine: live scope, event bus, audit, flow recording and queries, the hook stages (match-and-replace, extension hooks, intercept, response modification), agent policy and the approval queue, the passive scanner and findings, the job manager (fuzz, race, template, active, crawl, discovery, mining, smuggling and other jobs), session profiles and macros, modules, workflows and extensions. Knows nothing about interfaces. |
| `crates/api` | gRPC schema (`proto/`), server on a Unix socket (named pipe on Windows), client, and the remote client over ssh (`remote.rs`). Translation only. |
| `crates/winsec` | Windows security calls (owner-only pipe and file ACLs, the pipe server check, starting processes without inherited handles). The only crate with `unsafe`; empty of it on other platforms. |
| `crates/mcp` | The MCP server (`oxytalon mcp`): JSON-RPC over stdio, tools mapped onto the API. Translation only. |
| `crates/desktop` | The desktop app (egui): a gRPC client of the daemon. |
| `crates/oxytalon` | The binary: daemon and CLI. |

The full design and the reasons behind the crate boundaries are in [docs/design.md](design.md).
