// Serialize a loaded page's DOM and fingerprint its tag structure.
//
// Reads only. The browser has already parsed the page, so this walks the live
// DOM and returns two things: the serialized markup
// (document.documentElement.outerHTML, size-capped) and a compact "shape"
// string — every element's tag name and its attribute *names*, nested, with
// all text and attribute *values* stripped — so two pages built from the same
// template share one shape however different their content. It changes
// nothing, runs no page code, and carries no payloads.
(() => {
  const HTML_CAP = 2 * 1024 * 1024; // serialized DOM bytes kept
  const NODE_CAP = 20000; // elements walked for the shape
  let nodes = 0;
  let capped = false;
  // Keep names to a small safe set so the shape string parses unambiguously.
  const clean = (s) => String(s).toLowerCase().replace(/[^a-z0-9:_-]/g, "_");
  const shapeOf = (el) => {
    if (nodes >= NODE_CAP) {
      capped = true;
      return "";
    }
    nodes++;
    const tag = el.tagName ? clean(el.tagName) : "node";
    const names = [];
    if (el.attributes) {
      for (let i = 0; i < el.attributes.length; i++) {
        names.push(clean(el.attributes[i].name));
      }
      names.sort();
    }
    const head = names.length ? tag + "[" + names.join(",") + "]" : tag;
    const kids = [];
    const children = el.children || [];
    for (let i = 0; i < children.length; i++) {
      if (nodes >= NODE_CAP) {
        capped = true;
        break;
      }
      const s = shapeOf(children[i]);
      if (s) kids.push(s);
    }
    return kids.length ? head + "(" + kids.join(" ") + ")" : head;
  };
  let html = "";
  try {
    const root = document.documentElement;
    html = root ? root.outerHTML : "";
  } catch (e) {
    html = "";
  }
  let truncated = false;
  if (html.length > HTML_CAP) {
    html = html.slice(0, HTML_CAP);
    truncated = true;
  }
  let shape = "";
  try {
    const root = document.documentElement;
    shape = root ? shapeOf(root) : "";
  } catch (e) {
    shape = "";
  }
  return JSON.stringify({
    html: html,
    shape: shape,
    nodes: nodes,
    truncated: truncated || capped,
  });
})();
