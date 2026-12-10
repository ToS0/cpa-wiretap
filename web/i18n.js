// cpa-wiretap, languages of the tab. Each language is one file in
// /static/i18n/, named by its BCP 47 tag (en.json, de.json, zh-CN.json):
// a flat object from key to text, plus _meta.name, the language's name in
// itself. en.json is the reference; a key missing elsewhere falls back to
// English. A text takes named parameters as {name}; a number is formatted
// for the language, a string goes in as it is. A text that depends on a
// count is an object of the CLDR plural categories of its language (zero,
// one, two, few, many, other), picked by Intl.PluralRules on the parameter
// count; other is always required. A parameter may itself be a message
// from the server, {key, args}, and is then said in the same language.
//
// In index.html, data-i18n sets the text of an element, data-i18n-title
// its tooltip and data-i18n-placeholder the placeholder of a field. The
// page stays hidden until the texts are in, see .i18n-pending in style.css.
//
// The tab asks /api/locales for the files there are and for the language
// the user chose; without a choice it takes the first of the browser's
// languages that has a file, by full tag and then by primary subtag, and
// English after that. Changing the language reloads the tab.
'use strict';

(() => {
  const FALLBACK = 'en';
  let tag = FALLBACK;
  let chosen = '';
  let available = [];
  let dict = {};
  let base = {};
  let rules = new Intl.PluralRules(FALLBACK);
  let numbers = new Intl.NumberFormat(FALLBACK);
  const warned = new Set();

  async function load(t) {
    const res = await fetch(`/static/i18n/${t}.json`);
    if (!res.ok) throw new Error(`i18n: ${t}.json: ${res.status}`);
    return res.json();
  }

  function pick() {
    const tags = available.map((l) => l.tag);
    const find = (want) => tags.find((x) => x.toLowerCase() === want.toLowerCase());
    if (chosen && find(chosen)) return find(chosen);
    for (const want of navigator.languages || [navigator.language]) {
      if (!want) continue;
      const exact = find(want);
      if (exact) return exact;
      const primary = want.split('-')[0].toLowerCase();
      const near = tags.find((x) => x.split('-')[0].toLowerCase() === primary);
      if (near) return near;
    }
    return FALLBACK;
  }

  function warn(text) {
    if (warned.has(text)) return;
    warned.add(text);
    console.warn(text);
  }

  function lookup(key) {
    if (Object.hasOwn(dict, key)) return dict[key];
    if (Object.hasOwn(base, key)) {
      if (tag !== FALLBACK) warn(`i18n: ${tag}.json lacks ${key}, English instead`);
      return base[key];
    }
    warn(`i18n: no text for ${key}`);
    return null;
  }

  // t returns the text of key in the chosen language with params filled in;
  // a key no file knows comes back as itself.
  function t(key, params) {
    let text = lookup(key);
    if (text == null) return key;
    if (typeof text === 'object') {
      const n = params && typeof params.count === 'number' ? params.count : 0;
      text = text[rules.select(n)] ?? text.other ?? '';
    }
    if (!params) return text;
    return text.replace(/\{(\w+)\}/g, (all, name) => {
      if (!Object.hasOwn(params, name)) return all;
      const v = params[name];
      if (typeof v === 'number') return numbers.format(v);
      if (v && typeof v === 'object' && typeof v.key === 'string') return t(v.key, v.args);
      return String(v);
    });
  }

  // say renders a message from the server, {key, args}; null gives ''.
  const say = (m) => (m ? t(m.key, m.args) : '');

  // apply sets the texts of the elements below root that carry data-i18n,
  // data-i18n-title or data-i18n-placeholder.
  function apply(root) {
    for (const el of root.querySelectorAll('[data-i18n]')) el.textContent = t(el.dataset.i18n);
    for (const el of root.querySelectorAll('[data-i18n-title]')) el.title = t(el.dataset.i18nTitle);
    for (const el of root.querySelectorAll('[data-i18n-placeholder]')) el.placeholder = t(el.dataset.i18nPlaceholder);
  }

  async function init() {
    try {
      const res = await fetch('/api/locales');
      if (res.ok) ({ available, chosen } = await res.json());
    } catch (e) {
      console.error(e);
    }
    tag = pick();
    try {
      base = await load(FALLBACK);
    } catch (e) {
      console.error(e);
    }
    dict = base;
    if (tag !== FALLBACK) {
      try {
        dict = await load(tag);
      } catch (e) {
        console.error(e);
        tag = FALLBACK;
      }
    }
    rules = new Intl.PluralRules(tag);
    numbers = new Intl.NumberFormat(tag);
    document.documentElement.lang = tag;
    apply(document);
  }

  const ready = init().finally(() => document.documentElement.classList.remove('i18n-pending'));

  window.I18N = Object.freeze({
    ready,
    t,
    say,
    apply,
    locale: () => tag,
    chosen: () => chosen,
    languages: () => available.slice(),
  });
})();
