// cpa-wiretap, the pseudonyms of the privacyfilter in a text, by the rules
// of internal/pseudonym on the server, which explains them at length. In
// short: by shape where no real value has it, a prefix h-, d-, f-, u- or
// PF_ with twelve lower-case hex digits, or an address of the filter's
// marker ranges, 100.64.0.0/10 and fdff:5046:5346::/48, in canonical spelling
// with a tag, "~" and four hex digits; by a table of the replacements for
// everything else, names, MAC addresses, addresses without tag, and the
// whole of a domain, file name or e-mail address. A letter, digit or mark
// of any script next to a pseudonym makes it part of a longer word, unless
// a percent escape such as %20 ends in front of it. Of overlapping
// pseudonyms the one that begins first wins, and of those the longest.
//
// PSEUDONYMS.table(list) builds a table, PSEUDONYMS.spans(text, table)
// returns the spans [start, end) in UTF-16 units; table may be null.
'use strict';

(() => {
  const HEX_SHAPE = /(?:[hdfu]-|PF_)[0-9a-f]{12}/g;
  const TAG = /~[0-9a-f]{4}/g;
  const TAG_LEN = 5;
  const MAX_ADDR_TEXT = 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'.length;
  const OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
  const CGNAT = new RegExp(`^100\\.(?:6[4-9]|[7-9]\\d|1[01]\\d|12[0-7])\\.${OCTET}\\.${OCTET}$`);
  const ULA_HEAD = [0xfdff, 0x5046, 0x5346];
  const GROUP = /^[0-9a-f]{1,4}$/;
  const WORD = /[\p{L}\p{N}\p{M}]/u;

  // continuesWord tells whether the code point c binds to a neighbouring
  // pseudonym.
  function continuesWord(c) {
    if (c < 0x80) return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
    return WORD.test(String.fromCodePoint(c));
  }

  const isHex = (c) => (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
  const isAddressChar = (c) => (c >= 48 && c <= 57) || (c >= 97 && c <= 102) || c === 46 || c === 58;

  // pointBefore is the code point that ends in front of text[i].
  function pointBefore(text, i) {
    const c = text.charCodeAt(i - 1);
    if (c >= 0xdc00 && c <= 0xdfff && i >= 2) {
      const high = text.charCodeAt(i - 2);
      if (high >= 0xd800 && high <= 0xdbff) return text.codePointAt(i - 2);
    }
    return c;
  }

  // opens tells whether a pseudonym may begin at text[i].
  function opens(text, i) {
    if (i === 0 || !continuesWord(pointBefore(text, i))) return true;
    return i >= 3 && text[i - 3] === '%' && isHex(text.charCodeAt(i - 2)) && isHex(text.charCodeAt(i - 1));
  }

  // closes tells whether a pseudonym may end in front of text[end].
  const closes = (text, end) => end >= text.length || !continuesWord(text.codePointAt(end));

  function hexSpans(text) {
    const out = [];
    HEX_SHAPE.lastIndex = 0;
    let m;
    while ((m = HEX_SHAPE.exec(text))) {
      const end = m.index + m[0].length;
      if (opens(text, m.index) && closes(text, end)) out.push([m.index, end]);
      else HEX_SHAPE.lastIndex = m.index + 1;
    }
    return out;
  }

  // groups6 reads an IPv6 address without zone or IPv4 part into its eight
  // groups, null when it is none.
  function groups6(s) {
    const halves = s.split('::');
    if (halves.length > 2) return null;
    const part = (x) => (x === '' ? [] : x.split(':'));
    const head = part(halves[0]);
    const tail = halves.length === 2 ? part(halves[1]) : [];
    const n = head.length + tail.length;
    if (halves.length === 1 ? n !== 8 : n > 7) return null;
    const all = [...head, ...Array(8 - n).fill('0'), ...tail];
    if (!all.every((g) => GROUP.test(g))) return null;
    return all.map((g) => parseInt(g, 16));
  }

  // canonical6 spells eight groups as Go's netip does, after RFC 5952: the
  // first of the longest runs of two or more zero groups becomes "::".
  function canonical6(g) {
    let at = -1;
    let len = 0;
    for (let i = 0; i < 8; i++) {
      let j = i;
      while (j < 8 && g[j] === 0) j++;
      if (j - i >= 2 && j - i > len) {
        at = i;
        len = j - i;
      }
    }
    const hex = (a) => a.map((x) => x.toString(16)).join(':');
    return at < 0 ? hex(g) : `${hex(g.slice(0, at))}::${hex(g.slice(at + len))}`;
  }

  function isULA(s) {
    const g = groups6(s);
    return !!g && ULA_HEAD.every((x, i) => g[i] === x) && canonical6(g) === s;
  }

  function taggedSpans(text) {
    const out = [];
    if (!text.includes('~')) return out;
    for (const m of text.matchAll(TAG)) {
      const i = m.index;
      const end = i + TAG_LEN;
      if (!closes(text, end)) continue;
      let start = i;
      while (start > 0 && i - start < MAX_ADDR_TEXT && isAddressChar(text.charCodeAt(start - 1))) start--;
      for (let s = start; s < i; s++) {
        if (!opens(text, s)) continue;
        const a = text.slice(s, i);
        if (CGNAT.test(a) || isULA(a)) {
          out.push([s, end]);
          break;
        }
      }
    }
    return out;
  }

  function table(list) {
    const set = new Set();
    for (const p of list) if (p) set.add(p);
    const lens = [...new Set([...set].map((p) => p.length))].sort((a, b) => b - a);
    const first = new Set([...set].map((p) => p[0]));
    return { set, lens, first };
  }

  function tableSpans(text, t) {
    const out = [];
    if (!t || !t.set.size) return out;
    for (let i = 0; i < text.length; i++) {
      if (!t.first.has(text[i]) || !opens(text, i)) continue;
      for (const n of t.lens) {
        const end = i + n;
        if (end > text.length || !closes(text, end) || !t.set.has(text.slice(i, end))) continue;
        out.push([i, end]);
        i = end - 1;
        break;
      }
    }
    return out;
  }

  function spans(text, t) {
    const all = [...hexSpans(text), ...taggedSpans(text), ...tableSpans(text, t)];
    all.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
    const out = [];
    for (const s of all) if (!out.length || s[0] >= out[out.length - 1][1]) out.push(s);
    return out;
  }

  window.PSEUDONYMS = Object.freeze({ table, spans });
})();
