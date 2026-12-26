// OxyTalon live DOM: what a page does with text from outside it while a
// person browses.
//
// Injected before any page script into the linked managed browser. It plants
// nothing and changes nothing: it learns the values the page really has in
// its address, window name, referrer, messages and storage, and when one of
// them comes back in a call that makes markup, code or an address of it, it
// says so and lets the call go on.
//
// It speaks through a function only the browser's client listens to. The
// function is taken off the page before any of the page's own code runs. What
// is said is described in crates/dom/src/live.rs. Two things are read there
// instead, because a page cannot be watched for them without breaking some:
// eval (a replaced eval loses the caller's variables) and location (a page's
// location cannot be replaced).
//
// Nothing here may throw into the page, and the built-ins used are taken
// first, since a page may replace them.
(() => {
  'use strict';
  const BINDING = '__oxlive';
  const tell = window[BINDING];
  if (typeof tell !== 'function') return;
  delete window[BINDING];

  // Values remembered per document, and how long each may be.
  const MAX_VALUES = 200;
  const MAX_LEN = 2000;
  // Reports per document.
  const MAX_REPORTS = 200;
  // Text kept around a value.
  const BEFORE = 100;
  const WINDOW = 500;

  const { apply, getOwnPropertyDescriptor: descriptor, defineProperty } = {
    apply: Reflect.apply,
    getOwnPropertyDescriptor: Object.getOwnPropertyDescriptor,
    defineProperty: Object.defineProperty,
  };
  const stringify = JSON.stringify;
  const parse = JSON.parse;
  const PLAIN = /^[A-Za-z0-9_-]+$/;
  const ABSOLUTE = /^(?:[a-z][a-z0-9+.-]*:|[\\/]{2})/i;

  const values = [];
  const known = new Set();
  let fresh = [];

  const learn = (source, name, value) => {
    if (typeof value !== 'string' || value.length < 2 || value.length > MAX_LEN) return;
    if (values.length >= MAX_VALUES) return;
    const key = source + '\n' + value;
    if (known.has(key)) return;
    known.add(key);
    const v = { source, name: String(name).slice(0, 200), value };
    values.push(v);
    fresh.push([v.source, v.name, v.value]);
  };

  const flush = () => {
    if (!fresh.length) return;
    const list = fresh;
    fresh = [];
    tell(stringify({ kind: 'values', page: location.href, values: list }));
  };

  const decoded = (s) => {
    try { return decodeURIComponent(s); } catch (e) { return s; }
  };

  const params = (source, text) => {
    new URLSearchParams(text).forEach((v, k) => learn(source, k, v));
    for (const pair of text.split('&')) {
      const eq = pair.indexOf('=');
      // As written, for code that takes the address apart by hand.
      if (eq > 0) learn(source, decoded(pair.slice(0, eq)), pair.slice(eq + 1));
    }
  };

  let seen = null;
  const readAddress = () => {
    const href = location.href;
    if (href === seen) return;
    seen = href;
    const query = location.search.slice(1);
    if (query) {
      params('query', query);
      learn('query', '', query);
      learn('query', '', decoded(query));
    }
    const hash = location.hash.slice(1);
    if (hash) {
      const mark = hash.indexOf('?');
      const args = mark >= 0 ? hash.slice(mark + 1) : hash;
      if (args.includes('=')) params('fragment', args);
      // `#/orders` and `#!/orders` name a screen of the application, whose
      // menus hold the same text.
      if (!/^!?\//.test(hash)) {
        learn('fragment', '', hash);
        learn('fragment', '', decoded(hash));
      }
    }
  };

  // The strings in a message, with where in it they are.
  const readMessage = (data) => {
    let left = 100;
    const walk = (v, name, depth) => {
      if (left-- <= 0 || depth > 4) return;
      if (typeof v === 'string') {
        learn('message', name, v);
        if (depth === 0 && (v[0] === '{' || v[0] === '[')) {
          let inner;
          try { inner = parse(v); } catch (e) { return; }
          walk(inner, '', 1);
        }
      } else if (v && typeof v === 'object') {
        const proto = Object.getPrototypeOf(v);
        if (proto !== Object.prototype && proto !== Array.prototype) return;
        for (const k of Object.keys(v).slice(0, 100)) {
          walk(v[k], name ? name + '.' + k : k, depth + 1);
        }
      }
    };
    walk(data, '', 0);
  };

  // --- does a call use a value? ---

  // Text that becomes markup or code: the value is all of it, or in it and
  // long or odd enough not to be there by chance.
  const inText = (text, v) => {
    if (text === v) return v.length >= 3 ? 0 : -1;
    const plain = PLAIN.test(v);
    if (v.length < (plain ? 6 : 4) || (plain && text.length > 300)) return -1;
    return text.indexOf(v);
  };
  // Text that becomes an address: the value decides where it leads.
  const inAddress = (text, v) => {
    const at = text.length - text.trimStart().length;
    if (v === '/' || !text.startsWith(v, at)) return -1;
    const rest = text.slice(at + v.length);
    return rest === '' || ABSOLUTE.test(v) || '?#&'.includes(rest[0]) ? at : -1;
  };
  // The address of a script: any part of it matters.
  const inScript = (text, v) => (v.length >= 3 && v !== '/' ? text.indexOf(v) : -1);

  // The calls that led here, as the engine writes them.
  const stack = () => {
    const own = descriptor(Error, 'prepareStackTrace');
    const limit = Error.stackTraceLimit;
    try {
      Error.prepareStackTrace = undefined;
      Error.stackTraceLimit = 40;
      return String(new Error().stack).slice(0, 16384);
    } finally {
      Error.stackTraceLimit = limit;
      if (own) defineProperty(Error, 'prepareStackTrace', own);
      else delete Error.prepareStackTrace;
    }
  };

  let reports = 0;
  const said = new Set();
  const check = (sink, find, given) => {
    try {
      if (reports >= MAX_REPORTS || given == null) return;
      const kind = typeof given;
      // Trusted Types are objects that hold a string.
      if (kind !== 'string' && !(kind === 'object' && /^Trusted/.test(given.constructor.name))) return;
      const text = String(given);
      if (!text) return;
      readAddress();
      flush();
      for (const v of values) {
        const at = find(text, v.value);
        if (at < 0) continue;
        const calls = stack();
        const key = [sink, v.source, v.name, calls].join('\n');
        if (said.has(key)) return;
        said.add(key);
        reports++;
        const from = Math.max(0, at - BEFORE);
        // Storage holds sessions and tokens: its text stays in the page.
        const secret = v.source === 'storage';
        tell(stringify({
          kind: 'reach',
          page: location.href,
          source: v.source,
          name: v.name,
          sink,
          value: secret ? '' : text.slice(from, from + WINDOW),
          stack: calls,
        }));
        return;
      }
    } catch (e) { /* the page goes on */ }
  };

  // --- the calls watched ---

  // A replacement with the name and length of what it replaces.
  const alike = (fn, real) => {
    for (const p of ['name', 'length']) {
      const d = descriptor(real, p);
      if (d) defineProperty(fn, p, d);
    }
    return fn;
  };
  const setter = (type, prop, find, sink) => {
    try {
      const proto = window[type].prototype;
      const d = descriptor(proto, prop);
      if (!d || !d.set || !d.configurable) return;
      const real = d.set;
      const { set } = { set(v) { check(sink, find, v); return apply(real, this, [v]); } };
      defineProperty(proto, prop, { ...d, set: alike(set, real) });
    } catch (e) { /* not in this browser */ }
  };
  const method = (owner, prop, look) => {
    try {
      const d = descriptor(owner, prop);
      if (!d || typeof d.value !== 'function' || !d.configurable) return;
      const real = d.value;
      const { fn } = { fn(...args) {
        try { look(args, this); } catch (e) { /* the page goes on */ }
        return apply(real, this, args);
      } };
      defineProperty(owner, prop, { ...d, value: alike(fn, real) });
    } catch (e) { /* not in this browser */ }
  };

  for (const type of ['Element', 'ShadowRoot']) {
    setter(type, 'innerHTML', inText, 'innerHTML');
    method(window[type].prototype, 'setHTMLUnsafe', (a) => check('setHTMLUnsafe', inText, a[0]));
  }
  setter('Element', 'outerHTML', inText, 'outerHTML');
  method(Element.prototype, 'insertAdjacentHTML', (a) => check('insertAdjacentHTML', inText, a[1]));
  method(Document.prototype, 'write', (a) => check('document.write', inText, a.join('')));
  method(Document.prototype, 'writeln', (a) => check('document.writeln', inText, a.join('')));
  method(Range.prototype, 'createContextualFragment',
    (a) => check('createContextualFragment', inText, a[0]));
  setter('HTMLIFrameElement', 'srcdoc', inText, 'iframe.srcdoc');
  setter('HTMLScriptElement', 'src', inScript, 'script.src');
  setter('HTMLScriptElement', 'text', inText, 'script.text');
  for (const [type, prop, sink] of [
    ['HTMLAnchorElement', 'href', 'a.href'],
    ['HTMLAreaElement', 'href', 'area.href'],
    ['HTMLBaseElement', 'href', 'base.href'],
    ['HTMLIFrameElement', 'src', 'iframe.src'],
    ['HTMLEmbedElement', 'src', 'embed.src'],
    ['HTMLObjectElement', 'data', 'object.data'],
    ['HTMLFormElement', 'action', 'form.action'],
    ['HTMLButtonElement', 'formAction', 'button.formaction'],
    ['HTMLInputElement', 'formAction', 'input.formaction'],
  ]) setter(type, prop, inAddress, sink);
  method(window, 'open', (a) => check('window.open', inAddress, a[0]));

  // The same through attributes.
  const ADDRESSES = new Set(['a.href', 'area.href', 'base.href', 'iframe.src', 'embed.src',
    'object.data', 'form.action', 'button.formaction', 'input.formaction']);
  method(Element.prototype, 'setAttribute', (a, el) => {
    if (!values.length && location.href === seen) return;
    const attr = String(a[0]).toLowerCase();
    if (attr.startsWith('on')) return check(attr, inText, a[1]);
    if (!/^(?:href|src|srcdoc|data|action|formaction)$/.test(attr)) return;
    const sink = el.localName + '.' + attr;
    if (sink === 'script.src') check(sink, inScript, a[1]);
    else if (sink === 'iframe.srcdoc') check(sink, inText, a[1]);
    else if (ADDRESSES.has(sink)) check(sink, inAddress, a[1]);
  });

  // What the page reads from storage, by the name it asks for.
  try {
    const d = descriptor(Storage.prototype, 'getItem');
    const real = d.value;
    const { fn } = { fn(...args) {
      const v = apply(real, this, args);
      try { if (v && v.length >= 6) { learn('storage', args[0], v); flush(); } } catch (e) { /* as above */ }
      return v;
    } };
    defineProperty(Storage.prototype, 'getItem', { ...d, value: alike(fn, real) });
  } catch (e) { /* no storage here */ }

  // Before any listener of the page: this one is added first.
  window.addEventListener('message', (e) => {
    try { readMessage(e.data); flush(); } catch (x) { /* as above */ }
  }, true);

  // An application that changes its own address goes on in this document.
  for (const change of ['hashchange', 'popstate']) {
    window.addEventListener(change, () => {
      try { readAddress(); flush(); } catch (x) { /* as above */ }
    }, true);
  }

  try {
    readAddress();
    learn('window_name', '', window.name);
    // A page's own menus hold the plain addresses of its other pages.
    if (document.referrer.includes('?')) learn('referrer', '', document.referrer);
    flush();
  } catch (e) { /* as above */ }
})();
//# sourceURL=oxytalon-live
