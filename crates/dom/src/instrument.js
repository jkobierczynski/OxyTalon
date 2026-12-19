// OxyTalon DOM testing: the in-page instrumentation.
//
// Injected before any page script with Page.addScriptToEvaluateOnNewDocument,
// so it runs first on every document and frame. It plants nothing dangerous:
// the driver seeds opaque tracers (each carrying the prefix PREFIX) into the
// page's sources, and this script
//   1. reads each source and registers the tracer values it finds there, and
//   2. wraps the dangerous sinks so that, when a registered tracer reaches one,
//      it reports a record over the native binding, then calls the real API.
// It only observes; the page behaves exactly as it would unhooked.
//
// The confirmation markers that actually test execution are NOT here: the
// driver plants those from the operator's table (safe defaults) in a later
// step, so this script carries no break-out strings.
//
// It reports by calling window[BINDING](JSON.stringify(signal)); the driver
// receives it as Runtime.bindingCalled. The signal shapes are Signal in
// crates/dom/src/record.rs. This PR emits only the {"kind":"sink", ...} signal.
(() => {
  var BINDING = '__oxdom';
  var PREFIX = 'oxsrc';
  var FIND = /oxsrc[0-9a-z]+/g;
  var MAX_VALUE = 4096;

  var report = function (sig) {
    try {
      var fn = window[BINDING];
      if (typeof fn === 'function') fn(JSON.stringify(sig));
    } catch (e) { /* never let reporting break the page */ }
  };

  var cut = function (s) {
    s = String(s == null ? '' : s);
    return s.length > MAX_VALUE ? s.slice(0, MAX_VALUE) : s;
  };

  var stack = function () {
    try {
      return (new Error().stack || '').split('\n').slice(2, 12).map(function (l) {
        return l.trim();
      });
    } catch (e) { return []; }
  };

  // tracer value -> { source, name }
  var tracers = new Map();
  var register = function (val, source, name) {
    if (typeof val !== 'string' || val.indexOf(PREFIX) < 0) return;
    FIND.lastIndex = 0;
    var m;
    while ((m = FIND.exec(val))) {
      if (!tracers.has(m[0])) tracers.set(m[0], { source: source, name: name || '' });
    }
  };

  // Read every source and register the tracer values the driver seeded there.
  var scanSources = function () {
    try { register(location.hash, 'fragment', ''); } catch (e) {}
    try {
      var q = new URLSearchParams(location.search);
      q.forEach(function (v, k) { register(v, 'query', k); });
    } catch (e) {}
    try {
      location.pathname.split('/').forEach(function (seg) { register(seg, 'path', ''); });
    } catch (e) {}
    try { register(document.referrer, 'referrer', ''); } catch (e) {}
    try { register(window.name, 'window_name', ''); } catch (e) {}
    try { register(document.cookie, 'cookie', ''); } catch (e) {}
    ['localStorage', 'sessionStorage'].forEach(function (which) {
      try {
        var s = window[which];
        for (var i = 0; i < s.length; i++) {
          var k = s.key(i);
          register(k, 'storage', k);
          register(s.getItem(k), 'storage', k);
        }
      } catch (e) {}
    });
  };

  // --- open-redirect confirmation ---
  //
  // The driver plants an off-origin URL marker (the operator table, in the
  // engine, holds the actual URL; this script only knows the host to watch)
  // into a source. If the page feeds that source into a navigation sink as the
  // destination, the navigation would leave for the marker host — a client-side
  // open redirect. We recognise it by the destination host, never by a tracer,
  // and never contact the host: the report fires before the real API runs, and
  // the scan's proxy refuses the out-of-scope host anyway.
  var REDIR_MARKER = 'oxy-redirect.invalid';
  var redirReported = false;
  var checkRedirect = function (sinkName, value) {
    if (redirReported || typeof value !== 'string') return;
    var host;
    try { host = new URL(value, location.href).hostname; } catch (e) { return; }
    if (host.toLowerCase() !== REDIR_MARKER) return;
    redirReported = true;
    report({
      kind: 'proof',
      sink: 'navigation',
      sink_name: sinkName,
      source: 'other',
      source_name: '',
      marker: REDIR_MARKER,
      url: location.href,
    });
  };

  // One signal per (sink, sinkName, source, tracer).
  var seen = new Set();
  var check = function (sinkName, sinkKind, value) {
    if (sinkKind === 'navigation') checkRedirect(sinkName, value);
    if (typeof value !== 'string' || value.indexOf(PREFIX) < 0) return;
    tracers.forEach(function (src, t) {
      var off = value.indexOf(t);
      if (off < 0) return;
      var key = sinkKind + '\u0000' + sinkName + '\u0000' + src.source + '\u0000' + t;
      if (seen.has(key)) return;
      seen.add(key);
      report({
        kind: 'sink',
        source: src.source,
        source_name: src.name,
        tracer: t,
        sink: sinkKind,
        sink_name: sinkName,
        value: cut(value),
        offset: off,
        stack: stack(),
        url: location.href,
      });
    });
  };

  // --- sink wrappers: observe the argument, then call the real API ---

  var wrapSetter = function (proto, prop, sinkName, sinkKind) {
    try {
      var d = Object.getOwnPropertyDescriptor(proto, prop);
      if (!d || !d.set) return;
      Object.defineProperty(proto, prop, {
        configurable: true,
        enumerable: d.enumerable,
        get: d.get,
        set: function (v) {
          try { check(sinkName, sinkKind, v); } catch (e) {}
          return d.set.call(this, v);
        },
      });
    } catch (e) {}
  };

  var wrapMethod = function (obj, name, sinkName, sinkKind, argIndex) {
    try {
      var orig = obj[name];
      if (typeof orig !== 'function') return;
      obj[name] = function () {
        try { check(sinkName, sinkKind, arguments[argIndex || 0]); } catch (e) {}
        return orig.apply(this, arguments);
      };
    } catch (e) {}
  };

  // Markup sinks.
  wrapSetter(Element.prototype, 'innerHTML', 'Element.innerHTML', 'html');
  wrapSetter(Element.prototype, 'outerHTML', 'Element.outerHTML', 'html');
  wrapMethod(Element.prototype, 'insertAdjacentHTML', 'Element.insertAdjacentHTML', 'html', 1);
  wrapMethod(document, 'write', 'document.write', 'html', 0);
  wrapMethod(document, 'writeln', 'document.writeln', 'html', 0);

  // Code sinks. (window.eval observes indirect eval; direct eval is a known
  // gap. The Function constructor is left unwrapped: replacing it safely is
  // delicate and a later PR adds it.)
  wrapMethod(window, 'eval', 'eval', 'code', 0);
  ['setTimeout', 'setInterval'].forEach(function (name) {
    try {
      var orig = window[name];
      if (typeof orig !== 'function') return;
      window[name] = function (h) {
        try { if (typeof h === 'string') check(name + '(string)', 'code', h); } catch (e) {}
        return orig.apply(this, arguments);
      };
    } catch (e) {}
  });

  // Navigation sinks.
  wrapSetter(HTMLAnchorElement.prototype, 'href', 'a.href', 'navigation');
  wrapSetter(HTMLScriptElement.prototype, 'src', 'script.src', 'navigation');
  wrapSetter(HTMLIFrameElement.prototype, 'src', 'iframe.src', 'navigation');
  ['assign', 'replace'].forEach(function (name) {
    try {
      var orig = location[name];
      if (typeof orig !== 'function') return;
      location[name] = function (u) {
        try { check('location.' + name, 'navigation', u); } catch (e) {}
        return orig.apply(this, arguments);
      };
    } catch (e) {}
  });

  // --- postMessage (web message) listeners ---
  //
  // The driver posts a web message carrying a Source::Message tracer. We wrap
  // message listeners so that, when one runs, we (1) register any tracer the
  // message carried as a message source, so a sink the handler then reaches is
  // attributed to the message, and (2) report whether the handler validated the
  // message origin. A handler that acts on a message without checking the
  // origin accepts messages from any page, including an attacker's — a
  // postMessage-origin weakness. We only observe; the real handler still runs,
  // and we carry no payload.
  //
  // Whether a handler checks the origin is read once, from its source: if it
  // references `origin` we treat it as validating (and if we cannot read the
  // source — a native or bound function — we assume it does, to stay quiet).
  var messageSeen = new Set();
  var checksOrigin = function (listener) {
    try {
      var src = Function.prototype.toString.call(listener);
      if (src.indexOf('native code') >= 0) return true;
      return /origin/i.test(src);
    } catch (e) { return true; }
  };
  var wrapMessage = function (listener) {
    if (typeof listener !== 'function') return listener;
    var checked = checksOrigin(listener);
    var wrapped = function (event) {
      try {
        var data = event && event.data;
        var text;
        if (typeof data === 'string') {
          text = data;
        } else {
          try { text = JSON.stringify(data); } catch (e) { text = String(data); }
        }
        register(text, 'message', '');
        var origin = (event && event.origin) || '';
        var key = origin + '\u0000' + checked;
        if (!messageSeen.has(key)) {
          messageSeen.add(key);
          report({
            kind: 'message',
            direction: 'received',
            origin: origin,
            origin_checked: checked,
            data: cut(text),
            url: location.href,
          });
        }
      } catch (e) {}
      return listener.apply(this, arguments);
    };
    return wrapped;
  };
  try {
    var origAdd = window.addEventListener;
    if (typeof origAdd === 'function') {
      window.addEventListener = function (type, listener, opts) {
        if (type === 'message') {
          return origAdd.call(this, type, wrapMessage(listener), opts);
        }
        return origAdd.apply(this, arguments);
      };
    }
  } catch (e) {}
  try {
    var od = Object.getOwnPropertyDescriptor(window, 'onmessage') ||
      (window.Window && Object.getOwnPropertyDescriptor(Window.prototype, 'onmessage'));
    if (od && od.set) {
      Object.defineProperty(window, 'onmessage', {
        configurable: true,
        enumerable: od.enumerable,
        get: od.get,
        set: function (fn) { return od.set.call(this, wrapMessage(fn)); },
      });
    }
  } catch (e) {}

  // --- confirmation marker observer ---
  //
  // The driver plants a benign custom element in a source (the operator table,
  // in the engine, holds the break-out string; this script only knows the tag
  // name to watch). If the sink's context let the source break out of its text
  // and parse as markup, that element appears in the DOM. A MutationObserver
  // reports a proof when it does. The element is a bare custom element with no
  // handler and no script, so it never runs code: its mere parsing into an
  // element is the whole demonstration that the context is injectable.
  var MARKER = 'oxy-proof';
  var proofReported = false;
  var proveIf = function (node) {
    if (proofReported || !node || node.nodeType !== 1) return;
    var matched = false;
    try {
      if (node.tagName && node.tagName.toLowerCase() === MARKER) {
        matched = true;
      } else if (node.getElementsByTagName && node.getElementsByTagName(MARKER).length) {
        matched = true;
      }
    } catch (e) { return; }
    if (!matched) return;
    proofReported = true;
    report({
      kind: 'proof',
      sink: 'html',
      sink_name: MARKER,
      source: 'other',
      source_name: '',
      marker: MARKER,
      url: location.href,
    });
  };

  try {
    var mo = new MutationObserver(function (records) {
      for (var i = 0; i < records.length && !proofReported; i++) {
        var added = records[i].addedNodes;
        for (var j = 0; j < added.length && !proofReported; j++) proveIf(added[j]);
      }
    });
    mo.observe(document, { childList: true, subtree: true });
  } catch (e) {}

  // --- prototype-pollution observer ---
  //
  // The driver plants a payload in a source whose poison key and value are a
  // tracer (the operator table, in the engine, holds the `__proto__`/
  // `constructor` payload text; this script carries none). If a gadget merges
  // that source into an object, Object.prototype gains a property named with
  // the tracer. We only READ Object.prototype — no payload, no assignment — and
  // report the tracer-named property. A gadget may pollute asynchronously, so
  // we check after the page settles as well as on load.
  var pollutionSeen = new Set();
  var checkPollution = function () {
    try {
      var names = Object.getOwnPropertyNames(Object.prototype);
      for (var i = 0; i < names.length; i++) {
        var k = names[i];
        if (k.indexOf(PREFIX) === 0 && !pollutionSeen.has(k)) {
          pollutionSeen.add(k);
          report({ kind: 'pollution', property: k, source: 'other', source_name: '', url: location.href });
        }
      }
    } catch (e) {}
  };

  scanSources();
  try { addEventListener('hashchange', scanSources, true); } catch (e) {}
  try { addEventListener('popstate', scanSources, true); } catch (e) {}
  try { addEventListener('DOMContentLoaded', checkPollution, true); } catch (e) {}
  try {
    addEventListener('load', function () {
      checkPollution();
      setTimeout(checkPollution, 0);
      setTimeout(checkPollution, 50);
      setTimeout(checkPollution, 150);
    }, true);
  } catch (e) {}
  try { setTimeout(checkPollution, 0); } catch (e) {}
})();
