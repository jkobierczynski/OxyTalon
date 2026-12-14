// OxyTalon browser crawler: what can be done on this page.
// Run with Runtime.evaluate (returnByValue) in an isolated world, so the
// page cannot see or change it. It reads the DOM and changes nothing.
// Returns a Snapshot (crates/crawl/src/spa/snapshot.rs).
(() => {
  const MAX = 2000;
  const cut = (s, n) => (s || '').replace(/\s+/g, ' ').trim().slice(0, n);
  const esc = (v) => (window.CSS && CSS.escape) ? CSS.escape(v) : String(v).replace(/[^\w-]/g, '\\$&');
  // Read attributes, never properties that a page can shadow: a form's
  // `action` or `id` is its <input name="action"> when it has one, and an
  // SVG anchor's `href` is an object. Every string field is a string.
  const attr = (el, n) => Element.prototype.getAttribute.call(el, n);
  const idOf = (el) => attr(el, 'id') || '';
  const abs = (h) => { try { return new URL(h, document.baseURI).href; } catch (e) { return h; } };
  const unique = (sel) => { try { return document.querySelectorAll(sel).length === 1; } catch (e) { return false; } };
  const selector = (el) => {
    if (idOf(el) && unique('#' + esc(idOf(el)))) return '#' + esc(idOf(el));
    for (const a of ['data-testid', 'data-test', 'data-cy', 'name', 'aria-label']) {
      const v = el.getAttribute(a);
      if (v) {
        const s = el.tagName.toLowerCase() + '[' + a + '="' + String(v).replace(/["\\]/g, '\\$&') + '"]';
        if (unique(s)) return s;
      }
    }
    const parts = [];
    let e = el;
    while (e && e.nodeType === 1 && e !== document.documentElement && parts.length < 8) {
      let p = e.tagName.toLowerCase();
      if (idOf(e) && unique('#' + esc(idOf(e)))) { parts.unshift('#' + esc(idOf(e))); break; }
      const parent = e.parentElement;
      if (parent) {
        const same = Array.from(parent.children).filter((c) => c.tagName === e.tagName);
        if (same.length > 1) p += ':nth-of-type(' + (same.indexOf(e) + 1) + ')';
      }
      parts.unshift(p);
      e = parent;
    }
    return parts.join(' > ');
  };
  const visible = (el) => {
    const r = el.getBoundingClientRect();
    if (r.width === 0 && r.height === 0) return false;
    const st = getComputedStyle(el);
    return st.visibility !== 'hidden' && st.display !== 'none' && st.opacity !== '0';
  };
  const kindOf = (el) => {
    const tag = el.tagName.toLowerCase();
    const role = (el.getAttribute('role') || '').toLowerCase();
    const href = el.getAttribute('href');
    if (tag === 'a' && href !== null) {
      if (href.startsWith('#/') || href.startsWith('#!')) return 'route';
      return 'link';
    }
    if (el.hasAttribute('routerlink') || el.hasAttribute('ng-reflect-router-link') || el.hasAttribute('data-href')) return 'route';
    if (role === 'menuitem' || role === 'tab' || role === 'option') return 'menu';
    if (tag === 'button' || role === 'button' || tag === 'summary') return 'button';
    if (tag === 'input' && ['button', 'submit', 'image', 'reset'].includes((el.type || '').toLowerCase())) return 'button';
    return 'clickable';
  };
  const clickable = Array.from(document.querySelectorAll(
    'a[href], button, summary, [role=button], [role=menuitem], [role=tab], [role=link], [onclick], [routerlink], [data-href], ' +
    '[ng-click], [v-on\\:click], [\\@click], input[type=button], input[type=submit], input[type=image], [tabindex]:not([tabindex="-1"])'
  ));
  // Elements styled as clickable (cursor: pointer) that are not inside one already listed.
  const listed = new Set(clickable);
  for (const el of document.querySelectorAll('div, span, li, td, img, svg, i')) {
    if (listed.size >= MAX * 2) break;
    if (listed.has(el)) continue;
    if (getComputedStyle(el).cursor === 'pointer' && !el.closest('a, button') && !(el.parentElement && getComputedStyle(el.parentElement).cursor === 'pointer')) {
      listed.add(el);
      clickable.push(el);
    }
  }
  const elements = [];
  for (const el of clickable) {
    if (elements.length >= MAX) break;
    if (el.closest('form') && el.matches('button[type=submit], input[type=submit], button:not([type])')) continue;
    const href = el.getAttribute('href') || el.getAttribute('routerlink') || el.getAttribute('data-href');
    elements.push({
      selector: selector(el),
      tag: el.tagName.toLowerCase(),
      kind: kindOf(el),
      role: el.getAttribute('role') || '',
      text: cut(el.innerText || el.value || el.getAttribute('aria-label') || el.getAttribute('title') || el.getAttribute('alt'), 120),
      href: href === null ? null : (el.tagName.toLowerCase() === 'a' ? abs(href) : href),
      id: idOf(el),
      name: el.getAttribute('name') || '',
      visible: visible(el),
      disabled: el.disabled === true || el.getAttribute('aria-disabled') === 'true',
    });
  }
  const forms = [];
  for (const f of document.querySelectorAll('form')) {
    if (forms.length >= 200) break;
    const fields = [];
    for (const i of f.querySelectorAll('input, select, textarea')) {
      if (fields.length >= 100) break;
      const type = (i.tagName === 'INPUT' ? (i.getAttribute('type') || 'text') : i.tagName).toLowerCase();
      if (['submit', 'button', 'image', 'reset'].includes(type)) continue;
      fields.push({
        selector: selector(i),
        tag: i.tagName.toLowerCase(),
        input_type: type,
        name: i.getAttribute('name') || '',
        id: idOf(i),
        required: !!i.required,
        value: type === 'password' ? '' : cut(i.value, 200),
        placeholder: cut(i.getAttribute('placeholder'), 80),
        autocomplete: i.getAttribute('autocomplete') || '',
        options: i.tagName === 'SELECT' ? Array.from(i.options).slice(0, 50).map((o) => o.value) : [],
        min: i.getAttribute('min') || '',
        visible: visible(i),
      });
    }
    const submit = f.querySelector('button[type=submit], input[type=submit], button:not([type])');
    forms.push({
      selector: selector(f),
      method: (f.getAttribute('method') || 'get').toLowerCase(),
      action: abs(attr(f, 'action') || location.href),
      fields,
      submit: submit ? selector(submit) : null,
      submit_text: submit ? cut(submit.innerText || submit.value, 80) : '',
      id: idOf(f),
      name: f.getAttribute('name') || '',
    });
  }
  // Structure, not text: tag names down the tree, to tell screens apart.
  const shape = [];
  const walk = (n, d) => {
    if (shape.length > 4000 || d > 12) return;
    for (const c of n.children) {
      const t = c.tagName.toLowerCase();
      if (t === 'script' || t === 'style' || t === 'svg') continue;
      shape.push(d + t);
      walk(c, d + 1);
    }
  };
  if (document.body) walk(document.body, 0);
  return {
    url: location.href,
    title: cut(document.title, 200),
    elements,
    forms,
    shape: shape.join(','),
  };
})()
