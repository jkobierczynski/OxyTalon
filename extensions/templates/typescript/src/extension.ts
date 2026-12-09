// A starter OxyTalon extension in TypeScript: a small transcoder. It has two
// commands (`encode` and `decode`, both risk `read`) that convert text through
// base64, URL or hex, and one tool tab (`transcoder`) that drives them. It
// needs no capabilities and sends nothing, so it loads with no grants.
//
// How the pieces fit:
//   * Each exported WIT interface becomes an exported object here whose
//     methods are the interface's functions. `command.run` and `ui.render`
//     take and return JSON *text* (the host parses and checks it).
//   * A WIT `result<string, string>` maps to: return the ok string, or throw
//     an Error whose `payload` field is the error string (see `fail` below) to
//     signal the `err` variant. We return a JSON object with an `ok` field for
//     application-level errors (the host passes it through as the ok value) and
//     only throw for a call the manifest should never make.
//   * The view returns a widget tree in the host's fixed vocabulary
//     (see docs/EXTENSION_UI.md): every node is `{ "type": "...", ... }`.
//
// Build it with ./build.sh (jco + componentize-js). See README.md.

// ---- helpers ---------------------------------------------------------------

type Json = Record<string, unknown>;

// Signal the `err` variant of a WIT `result<_, string>`: jco reads the error
// string from the thrown Error's `payload` field. A plain `throw new Error()`
// (no `payload`) would trap instead.
function fail(message: string): never {
  throw Object.assign(new Error(message), { payload: message });
}

function parse(text: string): Json {
  try {
    const v = JSON.parse(text || "{}");
    return v && typeof v === "object" ? (v as Json) : {};
  } catch {
    return {};
  }
}

// Form fields arrive under `form`; fall back to the top level for CLI/MCP use.
function field(params: Json, name: string): string {
  const form = params.form as Json | undefined;
  const v = (form && form[name]) ?? params[name];
  return typeof v === "string" ? v : "";
}

function toHex(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

function fromHex(text: string): Uint8Array {
  const clean = text.replace(/\s+/g, "");
  if (clean.length % 2 !== 0 || /[^0-9a-fA-F]/.test(clean)) {
    throw new Error("not valid hex");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

const CODECS = ["base64", "url", "hex"] as const;
type Codec = (typeof CODECS)[number];

function transcode(codec: string, text: string, decode: boolean): string {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  switch (codec as Codec) {
    case "base64":
      // btoa/atob are byte-string based; round-trip UTF-8 through them.
      if (decode) return dec.decode(Uint8Array.from(atob(text), (c) => c.charCodeAt(0)));
      return btoa(String.fromCharCode(...enc.encode(text)));
    case "url":
      return decode ? decodeURIComponent(text) : encodeURIComponent(text);
    case "hex":
      return decode ? dec.decode(fromHex(text)) : toHex(enc.encode(text));
    default:
      throw new Error(`unknown codec ${JSON.stringify(codec)}; use base64, url or hex`);
  }
}

function result(name: string, params: string, decode: boolean): string {
  const p = parse(params);
  const codec = field(p, "codec") || "base64";
  const text = field(p, "text");
  try {
    return JSON.stringify({ ok: true, output: transcode(codec, text, decode) });
  } catch (e) {
    return JSON.stringify({ ok: false, error: String(e instanceof Error ? e.message : e) });
  }
}

// ---- command export --------------------------------------------------------

export const command = {
  run(name: string, params: string): string {
    switch (name) {
      case "encode":
        return result(name, params, false);
      case "decode":
        return result(name, params, true);
      default:
        return fail(`unknown command: ${name}`);
    }
  },
};

// ---- ui export -------------------------------------------------------------

// A few small builders for the widget vocabulary, so the tree below reads
// clearly. Only the fields each node uses are set.
const node = {
  heading: (text: string) => ({ type: "heading", text }),
  text: (text: string, style?: string) => ({ type: "text", text, ...(style ? { style } : {}) }),
  input: (id: string, label: string, value = "") => ({ type: "input", id, label, value }),
  editor: (id: string, label: string, value = "") => ({ type: "editor", id, label, value }),
  code: (text: string) => ({ type: "code", text }),
  button: (label: string, command: string) => ({ type: "button", label, command }),
  row: (children: unknown[]) => ({ type: "row", children }),
  column: (children: unknown[]) => ({ type: "column", children }),
};

export const ui = {
  render(view: string, context: string): string {
    if (view !== "transcoder") fail(`unknown view: ${view}`);
    const ctx = parse(context);
    const form = (ctx.form as Json) ?? {};

    // The clients pass the last command's result back as `result`:
    // { "command": "...", "ok": true, "output": <command JSON> }.
    const last = ctx.result as Json | undefined;
    const outNodes: unknown[] = [];
    if (last && last.output && typeof last.output === "object") {
      const out = last.output as Json;
      if (out.ok) outNodes.push(node.heading("Output"), node.code(String(out.output ?? "")));
      else outNodes.push(node.text(`Error: ${String(out.error ?? "")}`, "muted"));
    }

    const tree = node.column([
      node.heading("Transcoder"),
      node.text("Convert text through base64, URL or hex encoding.", "muted"),
      node.input("codec", "Codec (base64, url, hex)", (form.codec as string) ?? "base64"),
      node.editor("text", "Text", (form.text as string) ?? ""),
      node.row([node.button("Encode", "encode"), node.button("Decode", "decode")]),
      ...outNodes,
    ]);
    return JSON.stringify(tree);
  },
};
