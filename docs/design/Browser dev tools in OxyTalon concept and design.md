# Browser dev tools in OxyTalon: concept and design

Dec 25, 2026 · @Jurgen Kobierczynski

## Summary

OxyTalon links to the browser you already start with **Open browser**. While you click around, two things become visible:

1. **Who sent this request.** History shows the function, script and position behind each request. The full call stack opens beside the request, with the script beautified at the right place.
2. **Live DOM.** A Browser view lists text from the URL, storage or messages that reaches a risky place such as `innerHTML`, with the code that put it there.

Page state (storage, cookies, console errors) and pausing where a request is signed are later steps.

This is a proposal. Nothing is built yet.

![Concept: History with a Sent by column and call stack, and a Browser view with live DOM sinks, page state and pauses](images/image-568a623bf3fa93dd.png)

## What exists already

The first message in the project chat was written before the code was checked. This is what is really there:

| Part | Today | What is missing |
| --- | --- | --- |
| Browser started by OxyTalon | Exists: visible window, own throwaway profile, project proxy. Chrome’s own F12 works in it. | OxyTalon has no link to it once it runs |
| Script behind a request | The browser crawler reads it, but keeps only the script’s address, for its endpoint list | Line, column, function and call stack, saved with the request in History |
| DOM sinks | The DOM scan watches them, but only for test text it planted itself, in a hidden browser | Watching real values while you browse |
| Page state and pausing | Nothing | Everything |

**A bug found on the way:** the DOM scan tries to watch `location.assign` and `location.replace`, but Chrome does not allow those two to be replaced, so the scan misses redirects made that way. Chrome does report such a navigation with the code that started it, so this can be fixed separately.

## Design

### How it connects

- **A private pipe, no port.** OxyTalon talks to the browser over the same kind of pipe the crawler uses. No other program or web page can connect to it.
- **A small helper process holds the pipe.** Chrome closes when the pipe closes. With a helper, the browser stays open when you restart the desktop app.
- **Each request gets a label.** The browser adds a header with an id, and the proxy removes it before the request leaves, as it does for PwnFox colours. That is how two identical requests sent at the same moment each get the right source.
- **Results are stored with the request.** They go through the normal API, so the desktop, CLI and MCP all show the same thing.

### Rules

- Only the browser OxyTalon started, never your everyday profile.
- Traffic still goes through the proxy, with the same scope check.
- Live DOM rows are leads, not findings. A DOM scan confirms them.
- Values from storage and cookies are shown live, hidden until clicked, and not saved.
- An agent can read which code sent a request. Anything that acts on the page needs your approval.

### What was tested

Tested with Chrome 159 and a small test shop:

| Question | Result |
| --- | --- |
| Do we get function, line and column? | Yes, also for a web worker and a frame from another site. Minified code sits on one line, so the column matters. |
| Does the stack continue past an `await`? | Yes, with Chrome’s debugger part switched on |
| Does the label reach the proxy on every request? | Yes, on every request in the test, including two identical ones at once. No extra preflight requests appeared. |
| What does the label cost? | About 1 ms per request (2.2 to 3.4 ms, median of 200 local requests) |
| Can F12 be open at the same time? | Yes |
| Can we pause before a signed request goes out? | Yes. The unsigned object and the signature were both readable. |
| Can a page freeze itself with a `debugger;` line? | Yes, so pausing stays off unless you ask for a pause |

Not tested: labels on WebSocket connections, Windows and macOS, and whether a site can notice the link.

### Why not a DevTools extension

An extension would work in your everyday browser, but it is weaker. Firefox [does not support the debugger interface](https://developer.mozilla.org/en-US/Add-ons/WebExtensions/Chrome_incompatibilities), so pausing is not possible there. In Chrome it [shows a warning bar](https://developer.chrome.com/docs/extensions/reference/api/debugger) in every window. Linking to your everyday Chrome profile from outside is [blocked since Chrome 136](https://developer.chrome.com/blog/remote-debugging-port).

## Pull requests

| Step | What you get |
| --- | --- |
| 1. Link | **Open browser** starts a linked browser, with the helper and the request labels |
| 2. Source per request | The source is stored with each request and shown in the CLI and MCP |
| 3. History | The **Sent by** and **Tab** columns, the call stack and the code beside a request |
| 4. Live DOM | The Browser view with live sinks and a button to DOM scan the page |
| 5. Page state (later) | Storage, cookies and console errors |
| 6. Pauses (later) | Pause on a chosen request and read the values before signing |

Steps 1 to 4 are the first build. No new dependencies are expected.

## Decision for Jurgen

**How much to build first?** Recommended: steps 1 to 4. They give the most for daily testing and never stop the page. Page state and pauses can follow once you have used it.

Choices made in this design that you can still change: the link is on by default for **Open browser**, only Chrome-family browsers are supported, and stored cookie and storage values are never saved.
