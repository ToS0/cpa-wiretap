// cpa-wiretap, browser tab. Vanilla JavaScript without a build step;
// marked, highlight.js and DOMPurify come from /static/vendor/. Every text
// from the server is foreign: Markdown goes through DOMPurify, everything
// else into textContent. The CSP forbids inline code and outside
// connections, so whatever slips through can neither run nor call home.
// Texts of the tab come from i18n.js, loaded before this file; tr is its
// lookup, named so because t is taken by turns throughout.
'use strict';

(() => {
  const tr = I18N.t;
  const HIGHLIGHT_LIMIT = 60000;
  const DIFF_LIMIT = 250000;
  const SEARCH_LIMIT = 200;
  const PURIFY = {
    FORBID_TAGS: ['style', 'img', 'svg', 'math', 'form', 'input', 'button', 'textarea', 'select', 'iframe', 'object', 'embed', 'video', 'audio'],
    FORBID_ATTR: ['style'],
  };
  const KIND_OF_TYPE ={ text: 'assistant', thinking: 'thinking', redacted_thinking: 'thinking', tool_use: 'tool_use' };

  // The text tables. initTexts fills them once i18n.js knows the language,
  // before anything is drawn.
  let KIND, KIND_HINT, HARNESS, OUTCOME, SUB_KIND, BROKEN_BY, THREAD_HINT, LINK_HINT, HINT;

  function initTexts() {
    KIND = {
      tools: tr('kind.tools'), system: tr('kind.system'), user: tr('kind.user'), assistant: tr('kind.assistant'),
      reminder: tr('kind.reminder'), thinking: tr('kind.thinking'), tool_use: tr('kind.tool_use'),
      tool_result: tr('kind.tool_result'), media: tr('kind.media'), json: tr('kind.json'),
    };
    KIND_HINT = {
      tools: tr('kind_hint.tools'), system: tr('kind_hint.system'), user: tr('kind_hint.user'),
      assistant: tr('kind_hint.assistant'), reminder: tr('kind_hint.reminder'), thinking: tr('kind_hint.thinking'),
      tool_use: tr('kind_hint.tool_use'), tool_result: tr('kind_hint.tool_result'), media: tr('kind_hint.media'),
      json: tr('kind_hint.json'),
    };
    // HARNESS names what Claude Code wrote into a user turn; the keys come
    // from the server, see harnessMarks in internal/store/view.go.
    HARNESS = {
      reminder: [tr('harness.reminder.name'), tr('harness.reminder.hint')],
      notification: [tr('harness.notification.name'), tr('harness.notification.hint')],
      file: [tr('harness.file.name'), tr('harness.file.hint')],
      summary: [tr('harness.summary.name'), tr('harness.summary.hint')],
      compact: [tr('harness.compact.name'), tr('harness.compact.hint')],
      interrupt: [tr('harness.interrupt.name'), tr('harness.interrupt.hint')],
      caveat: [tr('harness.caveat.name'), tr('harness.caveat.hint')],
      stdout: [tr('harness.stdout.name'), tr('harness.stdout.hint')],
    };
    OUTCOME = { failed: tr('outcome.failed'), canceled: tr('outcome.canceled'), rejected: tr('outcome.rejected') };
    // SUB_KIND names the kinds of pseudonymizer, see detect.go there.
    SUB_KIND = {
      host: tr('sub_kind.host'), domain: tr('sub_kind.domain'), path_segment: tr('sub_kind.path_segment'),
      filename: tr('sub_kind.filename'), person: tr('sub_kind.person'), email: tr('sub_kind.email'),
      ipv4: tr('sub_kind.ipv4'), ipv6: tr('sub_kind.ipv6'), cidr: tr('sub_kind.cidr'), mac: tr('sub_kind.mac'),
      iban: tr('sub_kind.iban'), url: tr('sub_kind.url'), uuid: tr('sub_kind.uuid'), hexid: tr('sub_kind.hexid'),
      fingerprint: tr('sub_kind.fingerprint'), serial: tr('sub_kind.serial'), secret: tr('sub_kind.secret'),
    };
    BROKEN_BY = { filter: tr('broken_by.filter'), client: tr('broken_by.client'), unknown: tr('broken_by.unknown') };
    THREAD_HINT = {
      main: tr('thread_hint.main'), agent: tr('thread_hint.agent'), count: tr('thread_hint.count'), side: tr('thread_hint.side'),
    };
    LINK_HINT = { call: tr('link_hint.call'), result: tr('link_hint.result'), none: tr('link_hint.none') };
    HINT = {
      session: tr('hint.session'), tree: tr('hint.tree'), rename: tr('hint.rename'), hide: tr('hint.hide'),
      audit: tr('hint.audit'), word: tr('hint.word'),
    };
  }
  const PLACES_LIMIT = 100; // placesLimit in internal/server/http.go
  const EXT_LANG = {
    go: 'go', js: 'javascript', mjs: 'javascript', cjs: 'javascript', jsx: 'javascript', ts: 'typescript', tsx: 'typescript',
    py: 'python', sh: 'bash', bash: 'bash', zsh: 'bash', rs: 'rust', java: 'java', kt: 'kotlin', swift: 'swift',
    c: 'c', h: 'c', cc: 'cpp', cpp: 'cpp', hpp: 'cpp', cs: 'csharp', rb: 'ruby', php: 'php', lua: 'lua', sql: 'sql',
    json: 'json', yaml: 'yaml', yml: 'yaml', toml: 'ini', ini: 'ini', conf: 'ini', md: 'markdown',
    html: 'xml', xml: 'xml', svg: 'xml', css: 'css', scss: 'scss', mk: 'makefile',
  };

  const chat = document.getElementById('chat');
  const state = {
    sessions: [],
    status: null,
    thread: null,
    session: null,
    turns: new Map(), // req → {turn, node, events, plain, plainData, plainError, plainLoading}
    seen: new Map(), // session → request count when last looked at
    baselined: false,
    newCount: 0,
    pendingNew: false,
    refetch: new Map(),
    threadMissing: false,
    wireFilesOpen: false,
    connected: false,
    collapsed: new Set(), // threads whose entries below are hidden in the tree
    loads: 0, // thread loads under way, see loading
    deferred: new Set(), // requests notified meanwhile
    showHidden: false, // hidden sessions shown in the list
    renaming: null, // session whose name field is open
    subs: new Map(), // pseudonym → row of the replacements, for the hints
    table: null, // the pseudonyms of subs for the marks, see pseudonym.js
    subsSig: '', // counts of the audit log behind subs
    subsData: null, // the list in the dialog
    subsOpen: null, // key of the row whose places are open
  };

  // ------------------------------------------------------------ helpers

  function h(tag, attrs, ...children) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k === 'class') e.className = v;
      else if (k === 'text') e.textContent = v;
      else if (k === 'onclick') e.addEventListener('click', v);
      else if (k === 'dataset') Object.assign(e.dataset, v);
      else e.setAttribute(k, v === true ? '' : String(v));
    }
    for (const c of children.flat()) {
      if (c != null && c !== false) e.append(c instanceof Node ? c : String(c));
    }
    return e;
  }

  async function api(path, init) {
    const res = await fetch(path, init);
    let body = null;
    try { body = await res.json(); } catch { /* not JSON */ }
    if (!res.ok) {
      if (body && body.key) throw Object.assign(new Error(tr(body.key, body.args)), { key: body.key });
      throw new Error((body && body.error) || `${res.status} ${res.statusText}`);
    }
    return body;
  }

  function post(path, data) {
    return api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) });
  }

  // failed words an error of a save: a message of the server says what
  // went wrong by itself, any other error gets the text of key in front.
  const failed = (e, key) => (e.key ? e.message : tr(key, { reason: e.message }));

  // The formats follow the language of the tab. They are made on first use,
  // after I18N.ready; a change of language reloads the tab.
  let nf;
  let rtf;
  const num = (n) => (nf ||= new Intl.NumberFormat(I18N.locale())).format(n || 0);
  const say = I18N.say;

  function bytes(n) {
    const f = (x, d) => x.toLocaleString(I18N.locale(), { maximumFractionDigits: d });
    if (n < 1e3) return `${num(n)} B`;
    if (n < 1e6) return `${f(n / 1e3, 1)} kB`;
    if (n < 1e9) return `${f(n / 1e6, 1)} MB`;
    return `${f(n / 1e9, 2)} GB`;
  }

  const clock = (ts) => new Date(ts).toLocaleTimeString(I18N.locale());

  function ago(ts) {
    const s = (Date.now() - new Date(ts).getTime()) / 1000;
    if (s >= 86400) return new Date(ts).toLocaleDateString(I18N.locale());
    rtf ||= new Intl.RelativeTimeFormat(I18N.locale(), { numeric: 'auto', style: 'short' });
    if (s < 60) return rtf.format(0, 'second');
    if (s < 3600) return rtf.format(-Math.round(s / 60), 'minute');
    return rtf.format(-Math.round(s / 3600), 'hour');
  }

  let toastTimer;
  function toast(text, bad) {
    const t = document.getElementById('toast');
    t.textContent = text;
    t.className = bad ? 'bad' : '';
    t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.hidden = true; }, bad ? 10000 : 4000);
  }

  function escapeRegExp(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

  // wrapSpans marks in every text node below root the spans that spansOf
  // returns for its text.
  function wrapSpans(root, spansOf, cls) {
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    const work = [];
    while (walker.nextNode()) {
      const spans = spansOf(walker.currentNode.data);
      if (spans.length) work.push([walker.currentNode, spans]);
    }
    for (const [node, spans] of work) {
      const text = node.data;
      const frag = document.createDocumentFragment();
      let last = 0;
      for (const [a, b] of spans) {
        frag.append(text.slice(last, a), h('mark', { class: cls, text: text.slice(a, b) }));
        last = b;
      }
      frag.append(text.slice(last));
      node.replaceWith(frag);
    }
  }

  // wrap marks every match of re in the text nodes below root.
  function wrap(root, re, cls) {
    wrapSpans(root, (text) => [...text.matchAll(re)].map((m) => [m.index, m.index + m[0].length]), cls);
  }

  function markQuery(root, query) {
    if (query) wrap(root, new RegExp(escapeRegExp(query), 'gi'), 'hit');
  }

  // markPseudonyms marks the pseudonyms below root, by shape and by table.
  function markPseudonyms(root, cls, table = state.table) {
    wrapSpans(root, (text) => PSEUDONYMS.spans(text, table), cls);
  }

  // remark marks root anew after the table changed. The old marks turn back
  // into text first, so that a longer pseudonym the table now knows wins over
  // the shape at its beginning.
  function remark(root, cls) {
    for (const m of root.querySelectorAll('mark.pseudo')) m.replaceWith(m.textContent);
    root.normalize();
    markPseudonyms(root, cls);
    explain(root);
  }

  // insertAt puts a fresh node from make() at every offset that cuts()
  // returns for a text node below root.
  function insertAt(root, cuts, make) {
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    const work = [];
    while (walker.nextNode()) {
      const at = cuts(walker.currentNode.data);
      if (at.length) work.push([walker.currentNode, at]);
    }
    for (const [node, at] of work) {
      const text = node.data;
      const frag = document.createDocumentFragment();
      let last = 0;
      for (const i of at) {
        frag.append(text.slice(last, i), make());
        last = i;
      }
      frag.append(text.slice(last));
      node.replaceWith(frag);
    }
  }

  // A long run without spaces, a path, a URL, a chain of pseudonyms, may
  // break after these characters; an escape such as \n stays whole, and //
  // does not come apart. A <wbr> adds nothing to copied text.
  const LONG_RUN = /\S{24,}/g;
  const BREAK_AFTER = /\\[\\nrt"]|\\|&&|\|\||\/(?!\/)|[&|;,=?]/g;

  function softBreaks(text) {
    const cuts = [];
    for (const run of text.matchAll(LONG_RUN)) {
      const end = run.index + run[0].length;
      for (const m of run[0].matchAll(BREAK_AFTER)) {
        const at = run.index + m.index + m[0].length;
        if (at < end) cuts.push(at);
      }
    }
    return cuts;
  }

  // breakPlaces are the soft breaks of text outside its pseudonyms: a break
  // would split a pseudonym over two text nodes, and the address of a
  // network pseudonym has a slash.
  function breakPlaces(text) {
    const cuts = softBreaks(text);
    if (!cuts.length) return cuts;
    const spans = PSEUDONYMS.spans(text, state.table);
    return cuts.filter((c) => !spans.some(([a, b]) => c > a && c < b));
  }

  // A \n escape in a JSON string, not one after an escaped backslash. The
  // line break after it is generated content, so copied JSON stays valid.
  const JSON_NL = /(?<!\\)(?:\\\\)*\\n/g;
  const jsonNewlines = (text) => [...text.matchAll(JSON_NL)].map((m) => m.index + m[0].length);

  // ------------------------------------------------------------ rendering text

  function highlight(code) {
    if (!window.hljs || code.textContent.length > HIGHLIGHT_LIMIT) return;
    try { window.hljs.highlightElement(code); } catch { /* leave it plain */ }
  }

  function codeBlock(text, lang) {
    const code = h('code', { text });
    if (lang && window.hljs && window.hljs.getLanguage(lang)) {
      code.className = `language-${lang}`;
      highlight(code);
    }
    if (lang === 'json') insertAt(code, jsonNewlines, () => h('span', { class: 'jnl' }));
    return h('pre', null, code);
  }

  // ------------------------------------------------------------ shell layout

  // shellLayout lays a one-line command out for the eye: a line for each
  // statement and for each link of a chain with &&, || or |, the links one
  // level in; do, then, else, the in of case and { open a level, done, fi,
  // esac and } close it. Nothing breaks inside quotes, $( ), ( ), ${ },
  // backticks or [[ ]], except the script of a shell call: the argument
  // after -c of a shell or su, the remote command of ssh and the argument
  // of eval open on lines of their own when the script has several.
  const SHELLS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'ash', 'su']);
  const SSH_VALUE = 'BbcDEeFIiJLlmOoPpRSWw'; // ssh options that take a value
  const OPENS = new Set(['do', 'then', 'else', '{']);
  const CLOSES = new Set(['done', 'fi', 'esac', '}', 'else', 'elif']);
  const SCRIPT_NEST = 2; // a script inside a script, no deeper
  const SLOT_WORDS = 64; // no script slot after this many words

  const baseName = (w) => w.slice(w.lastIndexOf('/') + 1);

  // scriptSlot tells whether the next word of a simple command with these
  // words so far is the script of a shell call.
  function scriptSlot(words) {
    const n = words.length;
    if (!n || n > SLOT_WORDS) return false;
    const last = words[n - 1];
    if (last === 'eval') return n === 1 || /^(?:if|while|until|!|time)$/.test(words[n - 2]);
    if (/^-[A-Za-z]*c[A-Za-z]*$/.test(last) && words.slice(0, -1).some((w) => SHELLS.has(baseName(w)))) return true;
    const k = words.findIndex((w) => baseName(w) === 'ssh');
    if (k < 0) return false;
    let i = k + 1;
    while (i < n && words[i].length > 1 && words[i].startsWith('-')) {
      const w = words[i];
      // -o takes the next word as its value, -oValue and -tt do not
      i += [...w.slice(1)].findIndex((c) => SSH_VALUE.includes(c)) === w.length - 2 ? 2 : 1;
    }
    return n === i + 1; // the destination was the last word
  }

  // scanShell walks s from start as plain shell text, or as the inside of a
  // script in single quotes, where '\'' and '"'"' stand for a single quote,
  // or in double quotes, where \" stands for a double quote. It returns
  // where the region ends, at its closing quote or the end of s, its line
  // breaks as { at, indent }, and the quotes around the scripts it laid out
  // as [from, to), all as offsets into s.
  function scanShell(s, start, mode, base, nest) {
    const breaks = [];
    const quotes = [];
    const frames = []; // per open level: indent of its first line, level before
    const stack = []; // open quotes, substitutions, ${ } and backticks
    let level = base; // indent of the next statement
    let line = base; // indent of the current line
    let words = []; // words of the current simple command
    let word = -1; // start of the current word
    let opened = false; // a keyword opened a level: the next word starts a line
    let cond = false; // inside [[ ]], where && and || do not chain
    let i = start;

    const sqToken = (j) => {
      if (mode !== 'sq') return s[j] === "'" ? 1 : 0;
      if (s.startsWith("'\\''", j)) return 4;
      return s.startsWith(`'"'"'`, j) ? 5 : 0;
    };
    const dqToken = (j) => (mode === 'dq' ? (s.startsWith('\\"', j) ? 2 : 0) : s[j] === '"' ? 1 : 0);
    const atEnd = (j) => j >= s.length || (mode === 'sq' && s[j] === "'" && !sqToken(j)) || (mode === 'dq' && s[j] === '"');
    const peek = (j) => {
      let k = j;
      while (k < s.length && !/[\s;&|<>()'"`\\]/.test(s[k])) k++;
      return s.slice(j, k);
    };
    const scriptQuote = (j) => {
      if (mode === 'plain' && s[j] === "'") return { n: 1, mode: 'sq' };
      if (mode !== 'dq' && s[j] === '"') return { n: 1, mode: 'dq' };
      return null;
    };

    const brk = (at, indent) => {
      const last = breaks[breaks.length - 1];
      if (last && last.at === at) last.indent = indent;
      else breaks.push({ at, indent });
      line = indent;
    };

    // opAt names the operator at j that ends a statement or links a chain;
    // >| <& >& &> and the like are redirections.
    const opAt = (j) => {
      const c = s[j];
      const next = s[j + 1];
      if (c === ';') return { n: next === ';' ? (s[j + 2] === '&' ? 3 : 2) : next === '&' ? 2 : 1 };
      if (c === '|') return s[j - 1] === '>' ? null : { n: next === '|' || next === '&' ? 2 : 1, chain: true };
      if (c !== '&') return null;
      if (next === '&') return { n: 2, chain: true };
      return next === '>' || s[j - 1] === '>' || s[j - 1] === '<' ? null : { n: 1 };
    };

    const endWord = (j) => {
      if (word < 0) return;
      const w = s.slice(word, j);
      word = -1;
      words.push(w);
      if (w === '[[') cond = true;
      else if (w === ']]') cond = false;
      const n = words.length;
      const opens = (n === 1 && OPENS.has(w))
        || (n > 1 && w === '{' && (words[0] === 'function' || words[n - 2].endsWith('()')))
        || (n === 3 && w === 'in' && words[0] === 'case');
      if (!opens) return;
      frames.push({ line, level });
      level = line + 1;
      words = [];
      opened = true;
    };

    // separator steps over the operator at j and the blanks after it and
    // starts the next line there; ; do and ; then stay on their line.
    const separator = (j, op) => {
      let k = j + op.n;
      while (s[k] === ' ' || s[k] === '\t') k++;
      words = [];
      cond = false;
      if (atEnd(k)) return k;
      if (op.chain) {
        brk(k, level + 1);
        return k;
      }
      const next = peek(k);
      if (next === 'do' || next === 'then') return k;
      if (CLOSES.has(next) && frames.length) {
        const f = frames.pop();
        level = f.level;
        brk(k, f.line);
        return k;
      }
      brk(k, level);
      return k;
    };

    // script lays out the quoted script that starts at j and returns the
    // offset after its closing quote. A script of one line stays inline.
    const script = (j, q) => {
      const inner = scanShell(s, j + q.n, q.mode, line + 1, nest + 1);
      if (inner.end >= s.length) return s.length; // not closed: a call still arriving
      if (inner.breaks.length) {
        const at = line;
        quotes.push([j, j + q.n], ...inner.quotes, [inner.end, inner.end + 1]);
        brk(j + q.n, at + 1);
        breaks.push(...inner.breaks);
        brk(inner.end, at);
      }
      return inner.end + 1;
    };

    while (!atEnd(i)) {
      const c = s[i];
      const top = stack[stack.length - 1];
      if (top === "'") {
        const q = sqToken(i);
        if (q) stack.pop();
        i += q || (mode === 'dq' && c === '\\' ? 2 : 1);
        continue;
      }
      if (!top) {
        if (c === ' ' || c === '\t') {
          endWord(i);
          i++;
          continue;
        }
        const op = opAt(i);
        if (op && !(cond && op.chain)) {
          endWord(i);
          i = separator(i, op);
          continue;
        }
        if (word < 0) {
          if (opened) {
            opened = false;
            brk(i, level);
          }
          if (c === '#') { // a comment, to the end of the region
            while (!atEnd(i)) i++;
            break;
          }
          word = i;
          const q = nest < SCRIPT_NEST ? scriptQuote(i) : null;
          if (q && scriptSlot(words)) {
            i = script(i, q);
            continue;
          }
        }
      }
      const dq = dqToken(i);
      if (dq) {
        if (top === '"') stack.pop();
        else stack.push('"');
        i += dq;
        continue;
      }
      if (c === '\\') {
        i += 2;
        continue;
      }
      if (s.startsWith('${', i)) {
        stack.push('{');
        i += 2;
        continue;
      }
      if (top === '"') {
        if (s.startsWith('$(', i)) {
          stack.push('(');
          i += 2;
          continue;
        }
        if (c === '`') stack.push('`');
        i++;
        continue;
      }
      const sq = sqToken(i);
      if (sq) {
        stack.push("'");
        i += sq;
        continue;
      }
      if (c === '(') stack.push('(');
      else if (c === ')' && top === '(') stack.pop();
      else if (c === '}' && top === '{') stack.pop();
      else if (c === '`') {
        if (top === '`') stack.pop();
        else stack.push('`');
      }
      i++;
    }
    endWord(i);
    return { end: i, breaks, quotes };
  }

  // shellLayout returns the lines of cmd as { from, to, indent }, joined
  // they are cmd, and the quotes around laid-out scripts as [from, to).
  function shellLayout(cmd) {
    const { breaks, quotes } = scanShell(cmd, 0, 'plain', 0, 0);
    const lines = [];
    let from = 0;
    let indent = 0;
    for (const b of breaks) {
      if (b.at <= from || b.at >= cmd.length) continue;
      lines.push({ from, to: b.at, indent });
      from = b.at;
      indent = b.indent;
    }
    lines.push({ from, to: cmd.length, indent });
    return { lines, quotes: quotes.sort((a, b) => a[0] - b[0]) };
  }

  // bashBlock shows a one-line command as shellLayout lays it out. Each
  // line is an inline block as wide as the code: on screen a line of its
  // own, copied no line break, so the copy is the command as it was. The
  // quotes around a laid-out script are coloured apart, so that highlight.js
  // does not take the rest of their line for a string. A command with line
  // breaks of its own stays as written.
  function bashBlock(cmd) {
    if (cmd.includes('\n') || cmd.length > HIGHLIGHT_LIMIT) return codeBlock(cmd, 'bash');
    const { lines, quotes } = shellLayout(cmd);
    if (lines.length < 2) return codeBlock(cmd, 'bash');
    const hl = window.hljs && window.hljs.getLanguage('bash');
    const piece = (text) => {
      const span = h('span');
      try {
        if (hl) span.innerHTML = window.hljs.highlight(text, { language: 'bash', ignoreIllegals: true }).value;
        else span.textContent = text;
      } catch {
        span.textContent = text;
      }
      return span;
    };
    const code = h('code', { class: hl ? 'hljs language-bash' : null });
    let q = 0;
    for (const l of lines) {
      const row = h('span', { class: `sl i${Math.min(l.indent, 8)}` });
      let at = l.from;
      while (q < quotes.length && quotes[q][0] < l.to) {
        const [a, b] = quotes[q++];
        if (a > at) row.append(piece(cmd.slice(at, a)));
        row.append(h('span', { class: 'hljs-string', text: cmd.slice(a, b) }));
        at = b;
      }
      if (at < l.to) row.append(piece(cmd.slice(at, l.to)));
      code.append(row);
    }
    return h('pre', null, code);
  }

  function markdown(text) {
    const div = h('div', { class: 'md' });
    let html = null;
    try { html = window.marked.parse(text, { gfm: true, async: false }); } catch { /* shown as text below */ }
    if (html == null || !window.DOMPurify) {
      div.append(h('div', { class: 'text-pre', text }));
      return div;
    }
    div.innerHTML = window.DOMPurify.sanitize(html, PURIFY);
    for (const a of div.querySelectorAll('a')) {
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
    }
    for (const code of div.querySelectorAll('pre code')) highlight(code);
    return div;
  }

  function prettyJSON(text) {
    const t = text.trim();
    if (!/^[[{]/.test(t)) return null;
    try { return JSON.stringify(JSON.parse(t), null, 2); } catch { return null; }
  }

  function langOf(path) {
    if (!path) return null;
    if (/(^|\/)Dockerfile$/.test(path)) return 'dockerfile';
    if (/(^|\/)Makefile$/.test(path)) return 'makefile';
    const m = /\.([A-Za-z0-9]+)$/.exec(path);
    return m ? EXT_LANG[m[1].toLowerCase()] || null : null;
  }

  // diff shows an Edit as a line diff, longest common subsequence.
  function diff(before, after) {
    const a = (before || '').split('\n');
    const b = (after || '').split('\n');
    const pre = h('pre', { class: 'diff' });
    const line = (op, text) => pre.append(h('span', { class: { '-': 'del', '+': 'ins', ' ': 'ctx' }[op], text: `${op} ${text}\n` }));
    if (a.length * b.length > DIFF_LIMIT) {
      a.forEach((t) => line('-', t));
      b.forEach((t) => line('+', t));
      return pre;
    }
    const w = b.length + 1;
    const dp = new Uint32Array((a.length + 1) * w);
    for (let i = a.length - 1; i >= 0; i--) {
      for (let j = b.length - 1; j >= 0; j--) {
        dp[i * w + j] = a[i] === b[j] ? dp[(i + 1) * w + j + 1] + 1 : Math.max(dp[(i + 1) * w + j], dp[i * w + j + 1]);
      }
    }
    let i = 0;
    let j = 0;
    while (i < a.length || j < b.length) {
      if (i < a.length && j < b.length && a[i] === b[j]) { line(' ', a[i]); i++; j++; }
      else if (j < b.length && (i === a.length || dp[i * w + j + 1] >= dp[(i + 1) * w + j])) { line('+', b[j]); j++; }
      else { line('-', a[i]); i++; }
    }
    return pre;
  }

  function field(box, label, value) {
    if (value == null || value === '') return;
    box.append(h('div', { class: 'field' }, h('span', { class: 'label', text: label }), h('span', { class: 'value', text: String(value) })));
  }

  // fields shows a tool's input key by key: a short value on one line,
  // text with line breaks or of some length as a block of its own, and
  // anything nested as JSON.
  function fields(box, input) {
    for (const [k, v] of Object.entries(input)) {
      if (v !== null && typeof v === 'object') {
        box.append(h('div', { class: 'field' }, h('span', { class: 'label', text: k })), codeBlock(JSON.stringify(v, null, 2), 'json'));
      } else if (typeof v === 'string' && (v.includes('\n') || v.length > 120)) {
        box.append(h('div', { class: 'field' }, h('span', { class: 'label', text: k })), h('div', { class: 'text-pre fblock', text: v }));
      } else {
        field(box, k, v === null ? 'null' : v);
      }
    }
  }

  function extras(box, input, known) {
    fields(box, Object.fromEntries(Object.entries(input).filter(([k]) => !known.includes(k))));
  }

  function toolUse(tool, text) {
    let input;
    try { input = JSON.parse(text); } catch { return codeBlock(text, null); } // a live call is partial JSON
    if (!input || typeof input !== 'object') return codeBlock(text, 'json');
    const box = h('div');
    switch (tool) {
      case 'Bash':
        field(box, tr('tool.purpose'), input.description);
        box.append(bashBlock(input.command || ''));
        extras(box, input, ['command', 'description']);
        return box;
      case 'Read':
        field(box, tr('tool.file'), input.file_path);
        extras(box, input, ['file_path']);
        return box;
      case 'Write':
        field(box, tr('tool.file'), input.file_path);
        box.append(codeBlock(input.content || '', langOf(input.file_path)));
        extras(box, input, ['file_path', 'content']);
        return box;
      case 'Edit':
        field(box, tr('tool.file'), input.file_path);
        if (input.replace_all) field(box, tr('tool.replaces'), tr('tool.all_occurrences'));
        box.append(diff(input.old_string, input.new_string));
        extras(box, input, ['file_path', 'old_string', 'new_string', 'replace_all']);
        return box;
      case 'MultiEdit':
        field(box, tr('tool.file'), input.file_path);
        for (const e of input.edits || []) box.append(diff(e.old_string, e.new_string));
        extras(box, input, ['file_path', 'edits']);
        return box;
      default:
        fields(box, input);
        if (!box.children.length) box.append(h('div', { class: 'muted', text: tr('tool.no_input') }));
        return box;
    }
  }

  function toolResult(text) {
    const pretty = prettyJSON(text);
    if (pretty) return codeBlock(pretty, 'json');
    return h('pre', null, h('code', { text }));
  }

  // unreadable counts the characters of text that stand for bytes rather
  // than writing: U+FFFD, which a decoder puts in for every byte that is not
  // UTF-8, and control characters other than tab, line feed, form feed and
  // carriage return.
  function unreadable(text) {
    let n = 0;
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      if (c === 0xfffd || c === 0x7f || (c < 0x20 && c !== 9 && c !== 10 && c !== 12 && c !== 13)) n++;
    }
    return n;
  }

  // binaryCount returns the number of unreadable characters when text looks
  // like binary data read as text, otherwise 0: at least eight of them and at
  // least a tenth of its length. A log with a few broken umlauts stays below.
  function binaryCount(text) {
    const n = unreadable(text);
    return n >= 8 && n * 10 >= text.length ? n : 0;
  }

  // Kinds whose text comes from the client's serializer or is not shown.
  const NOT_BINARY = ['tools', 'json', 'tool_use', 'media'];

  function renderBody(view, bad) {
    const text = view.text || '';
    // Binary data goes out as plain text: Markdown would turn its stray
    // asterisks, tildes and backticks into formatting.
    const binary = NOT_BINARY.includes(view.kind) ? 0 : binaryCount(text);
    let out;
    switch (binary ? 'binary' : view.kind) {
      case 'binary':
        out = h('div', { class: 'text-pre', text });
        break;
      case 'user':
      case 'assistant':
        out = markdown(text);
        break;
      case 'tools':
      case 'json':
        out = codeBlock(prettyJSON(text) || text, 'json');
        break;
      case 'tool_use':
        out = toolUse(view.tool, text);
        break;
      case 'tool_result':
        out = toolResult(text);
        break;
      case 'media':
        out = h('div', { class: 'muted', text: tr('block.media') });
        break;
      default:
        out = h('div', { class: 'text-pre', text: text || blockTitle(view) });
    }
    // Break places first, none inside a pseudonym, so that each pseudonym
    // stays in one text node for the marks.
    insertAt(out, breakPlaces, () => document.createElement('wbr'));
    markPseudonyms(out, bad ? 'pseudo bad' : 'pseudo');
    explain(out);
    if (!binary) return out;
    const notice = h('div', { class: 'notice', title: tr('block.binary_title'), text: tr('block.binary', { count: binary }) });
    return h('div', null, notice, out);
  }

  // ------------------------------------------------------------ blocks

  function kindLabel(v) {
    if (v.kind === 'tool_use' || v.kind === 'tool_result') return `${KIND[v.kind]} ${v.tool || '?'}`;
    if (v.kind === 'reminder' && HARNESS[v.harness]) return `${KIND.reminder} · ${HARNESS[v.harness][0]}`;
    return KIND[v.kind] || v.kind;
  }

  // blockTitle words what the server sends as data; a title taken from the
  // request itself comes as it is.
  function blockTitle(v) {
    if (v.kind === 'tools' && v.count) return tr('block.tools', { count: v.count });
    if (v.redacted) return tr('block.thinking_redacted');
    if (v.chars) return tr('block.thinking_length', { count: v.chars });
    if (v.no_text) return tr('block.no_text');
    return v.title || '';
  }

  function kindHint(v) {
    const hint = KIND_HINT[v.kind] || '';
    const harness = v.kind === 'reminder' && HARNESS[v.harness];
    return harness ? `${hint}\n${harness[0]}: ${harness[1]}` : hint;
  }

  function previewLines(text) {
    return (text || '').split('\n').filter((l) => l.trim() !== '').slice(0, 3).join('\n');
  }

  // openFor applies the rules: tool list, system prompt and harness
  // attachments stay closed; thinking and errors are open; in the newest
  // request everything else is open; elsewhere the server's flag holds.
  function openFor(v, newest) {
    if (['tools', 'system', 'reminder', 'json'].includes(v.kind)) return false;
    if (v.kind === 'thinking' || v.error || newest) return true;
    return !v.collapsed;
  }

  function blockNode(view, open, bad) {
    const node = h('section', {
      class: `block k-${view.kind}${view.error ? ' error' : ''}${view.live ? ' live' : ''}`,
      dataset: { id: view.id, pos: String(view.pos ?? -1) },
    });
    const head = h('div', { class: 'bhead', role: 'button', tabindex: '0' });
    head.append(h('span', { class: 'kind', title: kindHint(view), text: kindLabel(view) }));
    const title = blockTitle(view);
    if (title && title !== kindLabel(view)) head.append(h('span', { class: 'title', text: title }));
    if (view.note) {
      const changed = view.note === 'changed';
      head.append(h('span', {
        class: changed ? 'tag warn' : 'note',
        title: tr('block.note.title'),
        text: changed ? tr('block.note.changed') : tr('block.note.same'),
      }));
    }
    const tokens = h('span', { class: 'tokens', title: tr('block.tokens_title') });
    const len = h('span', { class: 'len', title: tr('block.len_title') });
    const pcount = h('span', {
      class: `pcount${bad ? ' bad' : ''}`,
      title: bad ? tr('block.pseudo_bad_title') : tr('block.pseudo_title'),
    });
    head.append(tokens, len, pcount);
    const preview = h('div', { class: 'preview' });
    const body = h('div', { class: 'body' });
    node.append(head, preview, body);
    node._view = view;
    node._bad = bad;
    node._parts = { tokens, len, pcount, preview, body };
    const toggle = () => setOpen(node, node.classList.contains('collapsed'));
    head.addEventListener('click', toggle);
    head.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); }
    });
    updateHead(node);
    if (open) render(node);
    else node.classList.add('collapsed');
    return node;
  }

  function updateHead(node) {
    const v = node._view;
    const p = node._parts;
    p.tokens.textContent = v.tokens ? tr('block.tokens', { count: v.tokens }) : '';
    p.len.textContent = v.lazy ? tr('block.chars_lazy', { count: v.len || 0 }) : tr('block.chars', { count: v.len || 0 });
    p.pcount.textContent = v.pseudo ? tr('block.pseudonyms', { count: v.pseudo }) : '';
    if (v.kind === 'tool_result' || v.kind === 'tool_use') p.preview.textContent = previewLines(v.text);
  }

  // render fills the body; a lazy block first fetches its text.
  async function render(node) {
    const v = node._view;
    const body = node._parts.body;
    if (v.lazy) {
      body.replaceChildren(h('div', { class: 'muted', text: tr('common.loading') }));
      try {
        const res = await api(`/api/block?id=${encodeURIComponent(v.id)}`);
        v.text = res.text;
        v.lazy = false;
        updateHead(node);
      } catch (e) {
        body.replaceChildren(h('div', { class: 'errline', text: e.message }));
        return;
      }
    }
    // Some models send the text of a thinking block only once it is finished.
    const waiting = v.kind === 'thinking' && v.live && !v.text;
    body.replaceChildren(waiting ? h('div', { class: 'muted', text: tr('block.thinking_waiting') }) : renderBody(v, node._bad));
    node._rendered = true;
    node._dirty = false;
  }

  async function setOpen(node, open) {
    node.classList.toggle('collapsed', !open);
    if (open && (!node._rendered || node._dirty)) await render(node);
  }

  // A live block renders at most every 150 ms.
  function scheduleRender(node) {
    updateHead(node);
    if (node.classList.contains('collapsed')) {
      node._dirty = true;
      return;
    }
    if (node._timer) return;
    node._timer = setTimeout(() => {
      node._timer = null;
      const bottom = atBottom();
      render(node);
      if (bottom) scrollBottom();
    }, 150);
  }

  // ------------------------------------------------------------ turns

  function cacheLine(turn) {
    const u = turn.usage;
    if (!u) return null;
    if (turn.kind === 'count') {
      return h('span', { class: 'cache', title: tr('cache.count_title'), text: tr('cache.count', { count: u.input || 0 }) });
    }
    const total = (u.input || 0) + (u.cache_read || 0) + (u.cache_creation || 0);
    if (!total) return null;
    const cls = turn.share >= 50 ? 'ok' : turn.first ? '' : 'warn';
    return h('span', {
      class: `cache ${cls}`,
      title: tr('cache.title'),
      text: tr('cache.line', {
        share: turn.share || 0, read: u.cache_read || 0, written: u.cache_creation || 0, new: u.input || 0, output: u.output || 0,
      }),
    });
  }

  // posLabel names a position the server sends as {kind, n, role}.
  function posLabel(p) {
    if (!p) return '';
    if (p.kind === 'tools') return tr('pos.tools');
    if (p.kind === 'system') return tr('pos.system');
    return tr('pos.message', { n: p.n, role: p.role || '?' });
  }

  function prefixParts(turn) {
    const p = turn.prefix;
    const out = [];
    if (!p) {
      out.push(h('span', { class: 'tag', title: tr('prefix.fresh_title'), text: tr('prefix.fresh') }));
      return out;
    }
    if (p.model_changed) out.push(h('span', { class: 'tag warn', title: tr('prefix.model_title'), text: tr('prefix.model', { change: p.model_changed }) }));
    if (!p.compared) {
      out.push(h('span', { class: 'tag', title: tr('prefix.uncompared_title'), text: tr('prefix.uncompared') }));
      return out;
    }
    if (p.broken < 0) {
      out.push(h('span', { class: 'tag ok', title: tr('prefix.kept_title'), text: tr('prefix.kept', { count: p.same || 0 }) }));
    } else {
      out.push(h('button', {
        class: `prefix ${p.by === 'client' ? 'client' : 'broken'}`,
        title: tr('prefix.broken_title'),
        text: tr('prefix.broken', { at: posLabel(p.broken_at) || tr('pos.index', { n: p.broken }), by: BROKEN_BY[p.by] || p.by }),
        onclick: () => jumpTo(turn.req, p.broken),
      }));
    }
    if (p.client_changed && p.client_changed.length) {
      out.push(h('span', { class: 'tag warn', title: tr('prefix.client_title'), text: tr('prefix.client', { parts: p.client_changed.map(posLabel).join(', ') }) }));
    }
    return out;
  }

  function prefixDetail(turn) {
    const p = turn.prefix;
    if (!p || p.broken < 0 || !(p.old || p.new || p.only_then || p.only_now)) return null;
    const box = h('div', { class: `pdetail${p.by === 'client' ? ' client' : ''}` });
    if (p.old || p.new) {
      box.append(h('div', { class: 'snippet' }, p.before || '', h('del', { text: p.old || '' }), h('ins', { text: p.new || '' }), p.after || ''));
    }
    if (p.only_then && p.only_then.length) box.append(h('div', { text: tr('prefix.only_then', { keys: p.only_then.join(', ') }) }));
    if (p.only_now && p.only_now.length) box.append(h('div', { text: tr('prefix.only_now', { keys: p.only_now.join(', ') }) }));
    return box;
  }

  function turnHead(turn, t) {
    const head = h('header', { class: 'thead' });
    head.append(h('span', { class: 'time', title: tr('turn.start_title', { time: new Date(turn.ts).toLocaleString(I18N.locale()) }), text: clock(turn.ts) }));
    if (turn.kind === 'count') head.append(h('span', { class: 'tag', title: THREAD_HINT.count, text: 'count_tokens' }));
    head.append(h('span', { title: tr('turn.model_title'), text: turn.model || '' }), h('span', { title: tr('turn.size_title'), text: bytes(turn.size || 0) }));
    if (!turn.done) head.append(h('span', { class: 'tag live', title: tr('turn.live_title'), text: tr('common.running') }));
    if (turn.seconds) head.append(h('span', { title: tr('turn.seconds_title'), text: `${turn.seconds.toLocaleString(I18N.locale(), { maximumFractionDigits: 1 })} s` }));
    if (turn.status && turn.status !== 200) head.append(h('span', { class: 'tag bad', title: tr('turn.status_title'), text: `HTTP ${turn.status}` }));
    if (turn.outcome && OUTCOME[turn.outcome]) head.append(h('span', { class: 'tag bad', title: tr('turn.outcome_title'), text: OUTCOME[turn.outcome] }));
    head.append(...[cacheLine(turn), ...prefixParts(turn)].filter(Boolean));
    if (turn.pseudo) {
      head.append(h('span', { class: 'tag', title: tr('turn.pseudo_title'), text: tr('turn.pseudo', { count: turn.pseudo }) }));
    }
    if (turn.plain_log) {
      head.append(h('button', {
        title: t.plain ? tr('turn.show_wire_title') : tr('turn.show_plain_title'),
        text: t.plain ? tr('turn.show_wire') : tr('turn.show_plain'),
        onclick: () => togglePlain(turn.req),
      }));
    }
    return head;
  }

  function errorText(turn) {
    const what = OUTCOME[turn.outcome] || tr('common.error');
    return `${what}: ${turn.error}`;
  }

  // fillTurn draws a turn into its node; with keep, blocks keep the state
  // the user gave them.
  function fillTurn(t, newest, keep) {
    const node = t.node;
    const turn = t.turn;
    const was = new Map();
    if (keep) for (const b of node.querySelectorAll('.block')) was.set(b.dataset.id, !b.classList.contains('collapsed'));
    // a boolean on purpose: toggle with undefined flips instead of setting
    const failed = !!OUTCOME[turn.outcome] || !!(turn.done && turn.error);
    node.classList.toggle('failed', failed);
    node.replaceChildren(turnHead(turn, t));
    const detail = prefixDetail(turn);
    if (detail) node.append(detail);
    if (t.plain) {
      node.append(plainSection(t));
      return;
    }
    const open = (v) => (was.has(v.id) ? was.get(v.id) : openFor(v, newest));
    const blocks = h('div', { class: 'blocks' });
    for (const v of turn.blocks || []) blocks.append(blockNode(v, open(v), false));
    const ans = h('div', { class: 'answer' });
    for (const v of turn.answer || []) ans.append(blockNode(v, open(v), false));
    if (turn.error) ans.append(h('div', { class: 'errline', text: errorText(turn) }));
    node.append(blocks, ans);
    spawnButtons(node);
  }

  function plainSection(t) {
    const box = h('div', { class: 'plain' });
    if (t.plainLoading) {
      box.append(h('div', { class: 'muted', text: tr('plain.loading') }));
      return box;
    }
    if (t.plainError) {
      box.append(h('div', { class: 'errline', text: t.plainError }));
      return box;
    }
    const p = t.plainData;
    box.append(h('div', { class: 'pnote', text: `${tr('plain.from', { file: p.file })}${p.status ? `, HTTP ${p.status}` : ''}` }));
    if (p.note) {
      box.append(h('div', { class: 'notice', text: p.note === 'positions_differ' ? tr('plain.note.positions_differ') : tr('plain.note.client_unreadable') }));
    }
    if (p.pseudo) box.append(h('div', { class: 'errline', text: tr('plain.pseudo', { count: p.pseudo }) }));
    const blocks = h('div', { class: 'blocks' });
    for (const v of p.blocks || []) blocks.append(blockNode(v, openFor(v, true), false));
    // A pseudonym in the answer to the client is a fault of the way back,
    // except in thinking, which the filter leaves alone on purpose.
    const ans = h('div', { class: 'answer' });
    for (const v of p.answer || []) ans.append(blockNode(v, openFor(v, true), v.kind !== 'thinking'));
    box.append(blocks, ans);
    return box;
  }

  async function togglePlain(req) {
    const t = state.turns.get(req);
    if (!t) return;
    t.plain = !t.plain;
    if (t.plain && !t.plainData) {
      t.plainLoading = true;
      t.plainError = null;
      fillTurn(t, isNewest(req), true);
      try {
        t.plainData = await api(`/api/plain?req=${encodeURIComponent(req)}`);
      } catch (e) {
        t.plainError = e.message;
      }
      t.plainLoading = false;
    }
    if (!t.plain && t.stale) {
      t.stale = false;
      refetchTurn(req);
      return;
    }
    fillTurn(t, isNewest(req), true);
  }

  function isNewest(req) {
    const last = chat.querySelector('.turn:last-of-type');
    return !!last && last.dataset.req === req;
  }

  function newTurn(turn, newest) {
    const t = { turn, events: turn.events || 0, plain: false };
    t.node = h('article', { class: 'turn', dataset: { req: turn.req, t: String(time(turn.ts)) } });
    fillTurn(t, newest, false);
    state.turns.set(turn.req, t);
    return t;
  }

  // ------------------------------------------------------------ scrolling

  const atBottom = () => chat.scrollHeight - chat.scrollTop - chat.clientHeight < 80;

  function scrollBottom() {
    chat.scrollTop = chat.scrollHeight;
    state.newCount = 0;
    state.pendingNew = false;
    updateNewer();
  }

  function updateNewer() {
    const b = document.getElementById('newer');
    if (state.newCount > 0) b.textContent = tr('newer.count', { count: state.newCount });
    else if (state.pendingNew) b.textContent = tr('newer.some');
    b.hidden = !(state.newCount > 0 || state.pendingNew);
  }

  chat.addEventListener('scroll', () => {
    if (atBottom() && (state.newCount || state.pendingNew)) {
      state.newCount = 0;
      state.pendingNew = false;
      updateNewer();
    }
  });
  document.getElementById('newer').addEventListener('click', scrollBottom);

  function flash(node) {
    node.classList.add('flash');
    setTimeout(() => node.classList.remove('flash'), 1800);
  }

  async function focusBlock(id, query) {
    const node = chat.querySelector(`.block[data-id="${CSS.escape(id)}"]`);
    if (!node) {
      toast(tr('toast.block_not_here'), true);
      return;
    }
    await setOpen(node, true);
    markQuery(node._parts.body, query);
    node.scrollIntoView({ block: 'center' });
    flash(node);
  }

  function focusTurn(req) {
    const node = chat.querySelector(`.turn[data-req="${CSS.escape(req)}"]`);
    if (!node) {
      toast(tr('toast.request_not_here'), true);
      return;
    }
    node.scrollIntoView({ block: 'start' });
    flash(node);
  }

  // focus goes to a block or a request; it reports whether the target is
  // on screen at all.
  async function focus(target) {
    if (target.block && chat.querySelector(`.block[data-id="${CSS.escape(target.block)}"]`)) {
      await focusBlock(target.block, target.query);
      return true;
    }
    if (target.req && chat.querySelector(`.turn[data-req="${CSS.escape(target.req)}"]`)) {
      focusTurn(target.req);
      return true;
    }
    return false;
  }

  // jumpTo opens the block at a position: in this request when it shows
  // the position, else in the predecessor that showed it first. A timeline
  // mixes chains, so it follows the predecessors, not the order on screen.
  async function jumpTo(req, pos) {
    const seen = new Set();
    for (let cur = req; cur && !seen.has(cur); ) {
      seen.add(cur);
      const t = state.turns.get(cur);
      if (!t) break;
      const node = t.node.querySelector(`.blocks .block[data-pos="${pos}"]`);
      if (node) {
        await setOpen(node, true);
        node.scrollIntoView({ block: 'center' });
        flash(node);
        return;
      }
      cur = t.turn.prefix && t.turn.prefix.prev;
    }
    toast(tr('toast.place_before'), true);
  }

  // ------------------------------------------------------------ threads

  // A thread is one entry of a session's tree: the main conversation, a
  // subagent, or the count_tokens or side requests of either, each with all
  // its requests in one timeline.

  function sessionById(id) { return state.sessions.find((s) => s.id === id); }
  function threadById(sess, id) { return sess ? sess.threads.find((t) => t.id === id) : undefined; }
  const sessName = (sess) => sess.name || sess.project || tr('session.fallback', { id: sess.id.slice(0, 8) });
  const mainOf = (sess) => sess.threads.find((t) => t.kind === 'main') || sess.threads[0];
  const time = (ts) => new Date(ts).getTime();

  function threadLabel(t) {
    switch (t.kind) {
      case 'main': return tr('thread.main');
      case 'agent': return t.task || tr('thread.agent', { id: t.agent.slice(0, 8) });
      case 'count': return 'count_tokens';
      default: return tr('thread.side');
    }
  }

  function threadHint(t) {
    const lines = [THREAD_HINT[t.kind] || ''];
    if (t.kind === 'agent') {
      if (t.task) lines.push(tr('thread.task', { task: t.task }));
      lines.push(tr('thread.agent_id', { id: t.agent }), LINK_HINT[t.link || 'none']);
    }
    if (t.parts > 1) lines.push(tr('thread.fresh_starts', { count: t.parts - 1 }));
    lines.push(t.model
      ? tr('thread.summary_model', { count: t.count, time: clock(t.last), model: t.model })
      : tr('thread.summary', { count: t.count, time: clock(t.last) }));
    return lines.join('\n');
  }

  // childrenOf groups the threads of a session below their parents: the
  // subagents newest first, then count_tokens, then the side requests.
  function childrenOf(sess) {
    const kids = new Map();
    for (const t of sess.threads) {
      if (!t.parent || !threadById(sess, t.parent)) continue;
      if (!kids.has(t.parent)) kids.set(t.parent, []);
      kids.get(t.parent).push(t);
    }
    for (const list of kids.values()) list.sort(byRank);
    return kids;
  }

  const RANK = { main: 0, agent: 1, count: 2, side: 3 };
  function byRank(a, b) { return RANK[a.kind] - RANK[b.kind] || time(b.start) - time(a.start); }

  function pathTo(sess, id) {
    const path = [];
    const seen = new Set();
    for (let t = threadById(sess, id); t && !seen.has(t.id); t = threadById(sess, t.parent)) {
      seen.add(t.id);
      path.unshift(t);
    }
    return path;
  }

  // threadHead names the session and the path from the main conversation
  // to the thread shown; a subagent links back to the call that started it.
  function threadHead() {
    const sess = sessionById(state.session);
    const t = threadById(sess, state.thread);
    const head = h('div', { class: `strand-head s${sess ? sess.color : 0}` }, h('span', { class: 'dot' }));
    head.append(h('span', { class: 'what', title: sess ? tr('session.fallback', { id: sess.id }) : '', text: sess ? sessName(sess) : '' }));
    if (!sess || !t) return head;
    const crumbs = h('span', { class: 'crumbs' });
    pathTo(sess, t.id).forEach((p, i) => {
      if (i) crumbs.append(h('span', { class: 'sep', text: '›' }));
      crumbs.append(p.id === t.id
        ? h('span', { class: 'here', title: threadHint(p), text: threadLabel(p) })
        : h('button', { class: 'crumb', type: 'button', title: tr('thread.switch_to', { name: threadLabel(p) }), text: threadLabel(p), onclick: () => selectThread(p.id) }));
    });
    head.append(crumbs, h('span', { class: 'n', text: tr('common.requests', { count: t.count }) }));
    if (t.parent && (t.call || t.at)) {
      head.append(h('button', {
        class: 'origin',
        type: 'button',
        title: t.call ? tr('thread.origin_call_title') : tr('thread.origin_req_title'),
        text: t.call ? tr('thread.origin_call') : tr('thread.origin_req'),
        onclick: () => selectThread(t.parent, t.call ? { block: t.call } : { req: t.at }),
      }));
    }
    return head;
  }

  async function selectThread(id, target) {
    const same = id === state.thread;
    state.thread = id;
    state.session = id.split('/')[0];
    const sess = sessionById(state.session);
    if (sess) {
      state.seen.set(sess.id, sess.count);
      for (const p of pathTo(sess, id).slice(0, -1)) state.collapsed.delete(p.id);
    }
    renderSessions();
    if (same && target && await focus(target)) return;
    await loadThread(target, false);
  }

  // While a thread loads anew, notifications about single requests wait:
  // the list they would go into is about to be replaced, and the answer
  // may predate them. Afterwards each waiting request is fetched once.
  async function loading(work) {
    state.loads++;
    try {
      return await work();
    } finally {
      state.loads--;
      if (!state.loads) {
        const reqs = [...state.deferred];
        state.deferred.clear();
        for (const req of reqs) scheduleRefetch(req);
      }
    }
  }

  function deferred(req) {
    if (!state.loads) return false;
    state.deferred.add(req);
    return true;
  }

  function loadThread(target, keepScroll) {
    return loading(() => fillThread(target, keepScroll));
  }

  async function fillThread(target, keepScroll) {
    const id = state.thread;
    if (!id) return;
    let turns;
    try {
      turns = await api(`/api/strand?id=${encodeURIComponent(id)}`);
    } catch (e) {
      if (id !== state.thread) return;
      state.threadMissing = true;
      state.turns = new Map();
      chat.replaceChildren(h('div', { class: 'empty', text: tr('thread.missing', { reason: e.message }) }));
      return;
    }
    if (id !== state.thread) return;
    // read only now: the user may have scrolled while the answer was on its way
    const bottom = atBottom();
    const top = chat.scrollTop;
    state.threadMissing = false;
    const plain = new Map([...state.turns].filter(([, t]) => t.plain));
    state.turns = new Map();
    const list = h('div', { class: 'strand-list' }, threadHead());
    turns.forEach((turn, i) => {
      const old = plain.get(turn.req);
      const t = newTurn(turn, i === turns.length - 1);
      if (old) {
        Object.assign(t, { plain: true, plainData: old.plainData, plainError: old.plainError });
        fillTurn(t, i === turns.length - 1, false);
      }
      list.append(t.node);
    });
    chat.replaceChildren(list);
    if (target) {
      if (!await focus(target)) toast(tr('toast.place_not_here'), true);
    } else if (keepScroll && !bottom) chat.scrollTop = top;
    else scrollBottom();
  }

  function scheduleRefetch(req) {
    if (state.refetch.has(req)) return;
    state.refetch.set(req, setTimeout(() => {
      state.refetch.delete(req);
      refetchTurn(req);
    }, 80));
  }

  async function refetchTurn(req) {
    let turn;
    try { turn = await api(`/api/turn?req=${encodeURIComponent(req)}`); } catch { return; }
    if (deferred(req)) return;
    if (turn.thread !== state.thread) return;
    const bottom = atBottom();
    const list = chat.querySelector('.strand-list');
    if (!list) return;
    let t = state.turns.get(req);
    if (t) {
      t.turn = turn;
      t.events = turn.events || 0;
      if (t.plain) t.stale = false;
      fillTurn(t, isNewest(req), true);
    } else {
      t = newTurn(turn, true);
      // by the time each node carries, whatever state.turns holds
      const at = time(turn.ts);
      const later = [...list.querySelectorAll(':scope > .turn')].find((n) => n !== t.node && Number(n.dataset.t) > at);
      if (later) list.insertBefore(t.node, later);
      else list.append(t.node);
      if (!bottom) state.newCount++;
    }
    if (bottom) scrollBottom();
    else updateNewer();
  }

  function onTurn(m) {
    if (!(state.turns.has(m.req) || m.session === state.session)) return;
    if (!deferred(m.req)) scheduleRefetch(m.req);
  }

  // onDelta places a chunk by the answer's event count; the server leaves a
  // count of 0 out. During a load it is dropped: the next chunk then no
  // longer fits the count and fetches the whole request.
  function onDelta(m) {
    if (deferred(m.req)) return;
    const t = state.turns.get(m.req);
    if (!t) return;
    const from = m.from || 0;
    const to = m.to || 0;
    if (to <= t.events) return;
    if (from !== t.events) {
      scheduleRefetch(m.req);
      return;
    }
    t.events = to;
    if (t.plain) {
      t.stale = true;
      return;
    }
    const bottom = atBottom();
    for (const c of m.changes || []) applyChange(t, c);
    if (bottom) scrollBottom();
    else if ((m.changes || []).length) {
      state.pendingNew = true;
      updateNewer();
    }
  }

  function applyChange(t, c) {
    const id = `${t.turn.req}/a${c.index}`;
    const ans = t.node.querySelector('.answer');
    if (!ans) return;
    let node = ans.querySelector(`.block[data-id="${CSS.escape(id)}"]`);
    if (!node) {
      const kind = KIND_OF_TYPE[c.type] || 'json';
      const view = { id, pos: -1, kind, role: 'assistant', tool: c.name || '', text: '', len: 0, pseudo: 0, live: true };
      node = blockNode(view, true, false);
      const err = ans.querySelector('.errline');
      ans.insertBefore(node, err);
    }
    const v = node._view;
    if (c.append) {
      v.text = (v.text || '') + c.append;
      v.len += [...c.append].length;
      v.pseudo = PSEUDONYMS.spans(v.text, state.table).length;
    }
    if (c.tokens) v.tokens = (v.tokens || 0) + c.tokens;
    if (c.stop) {
      v.live = false;
      node.classList.remove('live');
    }
    scheduleRender(node);
  }

  // ------------------------------------------------------------ sessions

  // activate makes an element answer to a click and to Enter or space.
  function activate(el, fn) {
    el.addEventListener('click', fn);
    el.addEventListener('keydown', (e) => {
      if (e.target !== el) return;
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fn(); }
    });
  }

  function badges(broken, errors) {
    return [
      broken ? h('span', { class: 'bad', title: tr('badge.broken_title'), text: tr('badge.broken', { count: broken }) }) : null,
      errors ? h('span', { class: 'bad', title: tr('badge.errors_title'), text: tr('badge.errors', { count: errors }) }) : null,
    ];
  }

  // summary counts what a session holds besides its main conversation.
  function summary(sess) {
    const sum = (kind) => sess.threads.filter((t) => t.kind === kind).reduce((n, t) => n + t.count, 0);
    const agents = sess.threads.filter((t) => t.kind === 'agent').length;
    return [
      agents ? tr('summary.agents', { count: agents }) : '',
      sum('count') ? `${num(sum('count'))}× count_tokens` : '',
      sum('side') ? tr('summary.side', { count: sum('side') }) : '',
    ].filter(Boolean).join(' · ');
  }

  // A session is listed unless the user hid it; the one shown on the right
  // stays listed so the list never loses the selection.
  const listed = (s) => !s.hidden || state.showHidden || s.id === state.session;

  // renameInput is the open name field. It survives a redraw of the list,
  // which comes with every new request, so typing is not interrupted.
  let renameInput = null;
  let redrawing = false;

  function startRename(s) {
    if (renameInput) finishRename(true);
    state.renaming = s.id;
    const input = h('input', { class: 'rename', type: 'text', maxlength: '120', spellcheck: 'false', 'aria-label': tr('session.name_label'), title: `${HINT.rename}\n${tr('session.rename_keys')}` });
    input.value = s.name || s.project || '';
    input.placeholder = s.project || tr('session.fallback', { id: s.id.slice(0, 8) });
    input.addEventListener('click', (e) => e.stopPropagation());
    input.addEventListener('keydown', (e) => {
      e.stopPropagation();
      if (e.key === 'Enter') { e.preventDefault(); finishRename(true); }
      if (e.key === 'Escape') { e.preventDefault(); finishRename(false); }
    });
    input.addEventListener('blur', () => { if (!redrawing && input === renameInput) finishRename(true); });
    renameInput = input;
    renderSessions();
    input.focus();
    input.select();
  }

  async function finishRename(save) {
    const id = state.renaming;
    const input = renameInput;
    state.renaming = null;
    renameInput = null;
    renderSessions();
    const sess = id && sessionById(id);
    if (!save || !sess || !input) return;
    let name = input.value.trim().replace(/\s+/g, ' ');
    if (name === sess.project) name = '';
    if (name === (sess.name || '')) return;
    try {
      await post('/api/session', { id, name });
    } catch (e) {
      toast(failed(e, 'session.name_not_saved'), true);
      return;
    }
    sess.name = name;
    renderSessions();
    renderSessionFilter();
  }

  async function setHidden(s, hidden) {
    try {
      await post('/api/session', { id: s.id, hidden });
    } catch (e) {
      toast(failed(e, 'common.not_saved'), true);
      return;
    }
    s.hidden = hidden;
    if (hidden && s.id === state.session && !state.showHidden) {
      const next = state.sessions.find((x) => !x.hidden && x.id !== s.id);
      if (next && mainOf(next)) selectThread(mainOf(next).id);
      else clearSelection();
    } else renderSessions();
    renderSessionFilter();
    if (hidden) toast(tr('session.hidden_toast', { name: sessName(s) }));
  }

  function clearSelection() {
    state.session = null;
    state.thread = null;
    state.turns = new Map();
    chat.replaceChildren(h('div', { class: 'empty', text: tr('chat.none') }));
    renderSessions();
  }

  function sessionActions(s) {
    const button = (text, label, title, fn) => {
      const b = h('button', { class: 'sbtn', type: 'button', 'aria-label': label, title, text });
      b.addEventListener('click', (e) => {
        e.stopPropagation();
        fn();
      });
      return b;
    };
    return h('span', { class: 'sact' },
      button('✎', tr('session.rename'), HINT.rename, () => startRename(s)),
      s.hidden
        ? button('↺', tr('session.unhide'), tr('session.unhide_title'), () => setHidden(s, false))
        : button('⊘', tr('session.hide'), HINT.hide, () => setHidden(s, true)));
  }

  function renderSessions() {
    const nav = document.getElementById('sessions');
    const top = nav.scrollTop;
    const focused = renameInput && document.activeElement === renameInput;
    const sel = focused ? [renameInput.selectionStart, renameInput.selectionEnd] : null;
    redrawing = true;
    nav.replaceChildren(h('div', { class: 'colhead', title: HINT.session, text: tr('sessions.heading') }));
    const hiddenCount = state.sessions.filter((s) => s.hidden).length;
    const shown = state.sessions.filter(listed);
    if (!shown.length) {
      nav.append(h('div', { class: 'empty', text: state.sessions.length ? tr('sessions.all_hidden') : tr('sessions.none') }));
    }
    for (const s of shown) {
      const fresh = state.seen.has(s.id) ? s.count > state.seen.get(s.id) : true;
      const renaming = s.id === state.renaming && renameInput;
      const box = h('div', {
        class: `session s${s.color}${s.id === state.session ? ' active' : ''}${s.hidden ? ' is-hidden' : ''}${renaming ? ' renaming' : ''}`,
        role: 'button',
        tabindex: '0',
        title: [
          HINT.session, tr('session.id', { id: s.id }), s.name && s.project ? tr('session.project', { project: s.project }) : '',
          s.hidden ? tr('session.hidden_mark') : '',
        ].filter(Boolean).join('\n'),
      });
      const name = renaming ? renameInput : h('span', { class: 'project', text: sessName(s) });
      if (!renaming) name.addEventListener('dblclick', (e) => { e.stopPropagation(); startRename(s); });
      box.append(h('div', { class: 'shead' },
        h('span', { class: 'dot' }),
        name,
        s.threads.some((t) => t.live) ? h('span', { class: 'live-dot', title: tr('session.live_title') }) : null,
        fresh && s.id !== state.session && !s.hidden ? h('span', { class: 'new', title: tr('session.new_title'), text: tr('session.new') }) : null,
        renaming ? null : sessionActions(s),
        h('span', { class: 'count', title: tr('session.count_title'), text: num(s.count) })));
      box.append(h('div', { class: 'smeta', text: `${s.model || ''} · ${ago(s.last)}${s.hidden ? ` · ${tr('session.hidden_word')}` : ''}` }));
      const more = summary(s);
      if (more) box.append(h('div', { class: 'smeta', text: more }));
      activate(box, () => {
        const main = mainOf(s);
        if (main && main.id !== state.thread) selectThread(main.id);
      });
      nav.append(box);
    }
    if (hiddenCount) {
      nav.append(h('button', {
        class: 'show-hidden',
        type: 'button',
        title: tr('sessions.toggle_hidden_title'),
        text: state.showHidden ? tr('sessions.hide_hidden') : tr('sessions.show_hidden', { count: hiddenCount }),
        onclick: () => {
          state.showHidden = !state.showHidden;
          renderSessions();
          renderSessionFilter();
        },
      }));
    }
    redrawing = false;
    if (renameInput && !renameInput.isConnected) {
      state.renaming = null;
      renameInput = null;
    } else if (focused) {
      renameInput.focus();
      renameInput.setSelectionRange(sel[0], sel[1]);
    }
    nav.scrollTop = top;
    renderTree();
  }

  function nodeMeta(t) {
    const parts = [];
    if (t.kind === 'agent') parts.push(tr('tree.subagent'));
    if (t.model && (t.kind === 'main' || t.kind === 'agent')) parts.push(t.model);
    if (t.kind === 'agent') parts.push(t.agent.slice(0, 8));
    if (t.parts > 1 && (t.kind === 'main' || t.kind === 'agent')) parts.push(tr('tree.fresh_starts', { count: t.parts - 1 }));
    parts.push(ago(t.last));
    return parts.join(' · ');
  }

  function treeNode(sess, t, kids) {
    const children = kids.get(t.id) || [];
    const closed = state.collapsed.has(t.id);
    const li = h('li', { class: `node k-${t.kind}${t.id === state.thread ? ' active' : ''}` });
    const row = h('div', { class: 'nrow', role: 'button', tabindex: '0', title: threadHint(t) });
    const twisty = h('span', { class: 'twisty', text: children.length ? (closed ? '▸' : '▾') : '' });
    if (children.length) {
      twisty.title = closed ? tr('tree.show_below', { count: children.length }) : tr('tree.hide_below');
      twisty.addEventListener('click', (e) => {
        e.stopPropagation();
        if (closed) state.collapsed.delete(t.id);
        else state.collapsed.add(t.id);
        renderTree();
      });
    }
    row.append(twisty,
      t.live ? h('span', { class: 'live-dot', title: tr('tree.live_title') }) : '',
      h('span', { class: 'nlabel', text: threadLabel(t) }),
      t.kind === 'agent' && !t.link ? h('span', { class: 'unknown', title: LINK_HINT.none, text: '?' }) : '',
      ...badges(t.broken, t.errors).filter(Boolean),
      h('span', { class: 'n', title: tr('tree.count_title'), text: num(t.count) }),
      h('span', { class: 'nmeta', text: nodeMeta(t) }));
    activate(row, () => selectThread(t.id));
    li.append(row);
    if (children.length && !closed) li.append(h('ul', null, children.map((c) => treeNode(sess, c, kids))));
    return li;
  }

  // renderTree draws the threads of the selected session as a tree in the
  // second column.
  function renderTree() {
    const nav = document.getElementById('tree');
    const sess = sessionById(state.session);
    const main = document.getElementById('main');
    if (main.classList.contains('with-tree') !== !!sess) {
      main.classList.toggle('with-tree', !!sess);
      layoutColumns();
    }
    nav.hidden = !sess;
    if (!sess) {
      nav.replaceChildren();
      return;
    }
    const top = nav.scrollTop;
    const kids = childrenOf(sess);
    const roots = sess.threads.filter((t) => !t.parent || !threadById(sess, t.parent)).sort(byRank);
    nav.replaceChildren(
      h('div', { class: `colhead s${sess.color}`, title: HINT.tree }, h('span', { class: 'dot' }), h('span', { class: 'what', text: sessName(sess) })),
      h('ul', { class: 'tree' }, roots.map((t) => treeNode(sess, t, kids))));
    nav.scrollTop = top;
  }

  // spawnButtons gives every Agent call below root that started a known
  // subagent a button that opens it.
  function spawnButtons(root) {
    const sess = sessionById(state.session);
    if (!sess) return;
    for (const node of root.querySelectorAll('.block.k-tool_use')) {
      const v = node._view;
      if (!v || node._spawn || (v.tool !== 'Agent' && v.tool !== 'Task')) continue;
      const t = sess.threads.find((x) => x.call === v.id);
      if (!t) continue;
      const b = h('button', { class: 'spawn', type: 'button', title: tr('spawn.title', { name: threadLabel(t) }), text: tr('spawn.label') });
      b.addEventListener('click', (e) => {
        e.stopPropagation();
        selectThread(t.id);
      });
      b.addEventListener('keydown', (e) => e.stopPropagation());
      node._parts.len.before(b);
      node._spawn = b;
    }
  }

  function renderSessionFilter() {
    const sel = document.getElementById('f-session');
    const value = sel.value;
    sel.replaceChildren(h('option', { value: '', text: tr('common.all_sessions') }));
    const offered = state.sessions.filter((s) => listed(s) || s.id === value);
    for (const s of offered) sel.append(h('option', { value: s.id, text: s.hidden ? tr('session.hidden_name', { name: sessName(s) }) : sessName(s) }));
    sel.value = offered.some((s) => s.id === value) ? value : '';
  }

  async function loadSessions() {
    try {
      state.sessions = await api('/api/sessions');
    } catch (e) {
      toast(e.message, true);
      return;
    }
    if (!state.baselined) {
      for (const s of state.sessions) state.seen.set(s.id, s.count);
      state.baselined = true;
    }
    if (state.session) {
      const sess = sessionById(state.session);
      if (sess) state.seen.set(sess.id, sess.count);
    }
    renderSessions();
    renderSessionFilter();
    const first = state.sessions.find((s) => !s.hidden);
    if (!state.thread && first) {
      const main = mainOf(first);
      if (main) selectThread(main.id);
    } else if (state.threadMissing && state.sessions.some((s) => s.threads.some((t) => t.id === state.thread))) {
      loadThread(null, false);
    } else if (state.thread) {
      const head = chat.querySelector('.strand-head');
      if (head) head.replaceWith(threadHead());
      spawnButtons(chat);
    }
  }

  // ------------------------------------------------------------ status

  function auditStatus(au) {
    if (au.no_filter) return h('span', { class: 'muted', title: tr('audit.no_filter_title'), text: tr('audit.no_filter') });
    if (au.error) return h('span', { class: 'tag bad', title: HINT.audit, text: tr('audit.error', { reason: au.error }) });
    if (!au.ready) return h('span', { class: 'tag live', title: HINT.audit, text: tr('audit.starting') });
    return h('span', {
      class: 'tag ok',
      title: `${HINT.audit}\n${tr('audit.so_far', {
        restored: tr('audit.restored', { count: au.restored || 0 }),
        unknown: tr('audit.unknown', { count: au.unknown || 0 }),
        size: bytes(au.files.bytes),
      })}`,
      text: tr('audit.on', { count: au.maps || 0 }),
    });
  }

  function renderStatus() {
    const s = state.status;
    const box = document.getElementById('status');
    box.replaceChildren();
    if (!s) return;
    box.append(h('span', { class: 'source', title: tr('status.source_title'), text: s.source }));
    if (!state.connected) box.append(h('span', { class: 'tag bad', title: tr('status.offline_title'), text: tr('status.offline') }));
    box.append(s.wire.up
      ? h('span', { class: 'tag ok', title: tr('status.wire_up_title'), text: tr('status.wire_up') })
      : h('span', { class: 'tag bad', title: say(s.wire.error), text: s.wire.error ? tr('status.wire_down_reason', { reason: s.wire.error }) : tr('status.wire_down') }));
    if (s.plugin) {
      const lines = [tr('status.plugin_title')];
      if (s.run) lines.push(tr('status.run', { run: s.run }));
      if (s.thinking === 'length') lines.push(tr('status.thinking_length_title'));
      box.append(h('span', {
        class: 'muted',
        title: lines.join('\n'),
        text: s.thinking === 'length' ? tr('status.plugin_length', { version: s.plugin }) : `wiretap ${s.plugin}`,
      }));
    }
    if (s.dropped) box.append(h('span', { class: 'tag bad', title: tr('status.dropped_title'), text: tr('status.dropped', { count: s.dropped }) }));
    if (s.bad_lines) box.append(h('span', { class: 'tag warn', title: s.last_bad || '', text: tr('status.bad_lines', { count: s.bad_lines }) }));

    const sw = s.switch;
    const on = !!(sw && sw.container);
    box.append(h('button', {
      class: `switch${on ? ' on' : ''}`,
      title: on ? tr('switch.off_title') : tr('switch.on_title'),
      text: sw ? (on ? tr('switch.is_on') : tr('switch.is_off')) : tr('switch.unknown'),
      disabled: !!s.busy || !sw,
      onclick: toggleSwitch,
    }));
    if (sw && sw.host !== sw.container) box.append(h('span', { class: 'tag bad', text: tr('switch.split') }));
    if (s.switch_error) box.append(h('span', { class: 'tag bad', text: say(s.switch_error) }));
    box.append(h('span', { title: tr('status.logs_title'), text: tr('status.logs', { files: tr('common.files', { count: s.logs.files }), size: bytes(s.logs.bytes) }) }));
    if (s.audit) box.append(auditStatus(s.audit));
    if (s.audit && s.audit.ready) {
      box.append(h('button', { type: 'button', title: tr('subs.open_title'), text: tr('subs.open'), onclick: openSubs }));
    }

    const det = h('details', null, h('summary', {
      title: tr('status.wire_log_title'),
      text: tr('status.wire_log', { files: tr('common.files', { count: s.wire_log.files }), size: bytes(s.wire_log.bytes) }),
    }));
    det.open = state.wireFilesOpen;
    det.addEventListener('toggle', () => { state.wireFilesOpen = det.open; });
    const ul = h('ul');
    for (const f of s.wire_files || []) {
      const li = h('li', null, h('span', { class: 'name', text: f.name }), h('span', { class: 'muted', text: bytes(f.size) }));
      if (f.current) li.append(h('span', { class: 'tag', text: tr('common.running') }));
      else if (f.loaded) li.append(h('span', { class: 'tag ok', text: tr('wire_files.loaded') }));
      else li.append(h('button', { text: tr('wire_files.load'), disabled: !!s.busy, onclick: () => loadWire(f.name) }));
      ul.append(li);
    }
    if (!ul.children.length) ul.append(h('li', { class: 'muted', text: tr('wire_files.none') }));
    det.append(ul);
    box.append(det);

    box.append(h('button', {
      class: 'danger',
      title: tr('purge.open_title'),
      text: tr('purge.open'),
      disabled: !!s.busy || s.logs.files + s.wire_log.files === 0,
      onclick: openPurge,
    }));
    if (s.busy) box.append(h('span', { class: 'tag live', text: `${say(s.busy)} …` }));
    if (s.stats_error) box.append(h('span', { class: 'tag bad', text: say(s.stats_error) }));
    if (!s.watch.up && s.watch.error) box.append(h('span', { class: 'tag warn', text: tr('status.watch_down', { reason: s.watch.error }) }));
  }

  async function loadStatus() {
    try { state.status = await api('/api/status'); } catch (e) { toast(e.message, true); return; }
    renderStatus();
    auditGrew(state.status);
  }

  async function toggleSwitch() {
    const on = !(state.status.switch && state.status.switch.container);
    state.status.busy = on ? { key: 'busy.switch_on' } : { key: 'busy.switch_off' };
    renderStatus();
    try {
      state.status = await post('/api/switch', { on });
      toast(on ? tr('switch.now_on') : tr('switch.now_off'));
    } catch (e) {
      toast(e.message, true);
      await loadStatus();
    }
    renderStatus();
  }

  async function loadWire(name) {
    try {
      state.status = await post('/api/load', { name });
      toast(tr('wire_files.loaded_toast', { name }));
    } catch (e) {
      toast(e.message, true);
    }
    renderStatus();
  }

  const help = document.getElementById('help');
  document.getElementById('help-open').addEventListener('click', () => help.showModal());
  document.getElementById('help-close').addEventListener('click', () => help.close());

  // ------------------------------------------------------------ language

  // renderLanguages fills the language menu: the browser's language, then
  // every language file by its name in itself. A change is saved in the
  // state file and reloads the tab, so that every text follows.
  const langMenu = document.getElementById('lang');
  function renderLanguages() {
    langMenu.replaceChildren(
      h('option', { value: '', text: tr('lang.auto') }),
      ...I18N.languages().map((l) => h('option', { value: l.tag, lang: l.tag, text: l.name })),
    );
    langMenu.value = I18N.chosen();
  }
  langMenu.addEventListener('change', async () => {
    try {
      await post('/api/language', { language: langMenu.value });
      location.reload();
    } catch (e) {
      langMenu.value = I18N.chosen();
      toast(failed(e, 'lang.not_saved'), true);
    }
  });

  const purge = document.getElementById('purge');

  function openPurge() {
    const s = state.status;
    const logs = document.getElementById('purge-logs');
    const wire = document.getElementById('purge-wire');
    document.getElementById('purge-logs-label').textContent =
      tr('purge.logs', { files: tr('common.files', { count: s.logs.files }), size: bytes(s.logs.bytes) });
    document.getElementById('purge-wire-label').textContent =
      tr('purge.wire', { files: tr('common.files', { count: s.wire_log.files }), size: bytes(s.wire_log.bytes) });
    logs.checked = s.logs.files > 0;
    logs.disabled = s.logs.files === 0;
    wire.checked = s.wire_log.files > 0;
    wire.disabled = s.wire_log.files === 0;
    purge.showModal();
  }

  document.getElementById('purge-cancel').addEventListener('click', () => purge.close());
  document.getElementById('purge-ok').addEventListener('click', async () => {
    const logs = document.getElementById('purge-logs').checked;
    const wire = document.getElementById('purge-wire').checked;
    purge.close();
    if (!logs && !wire) return;
    try {
      state.status = await post('/api/purge', { logs, wire });
      toast(tr('purge.done'));
    } catch (e) {
      toast(e.message, true);
    }
    renderStatus();
  });

  // ------------------------------------------------------------ replacements

  // The audit log of pseudonymizer says which original each pseudonym
  // stands for. The tab keeps the rows of all sessions for the hints on
  // pseudonyms and shows them as a list in a dialog. A secret comes without
  // its original; the server never sends it.

  const subKind = (k) => SUB_KIND[k] || k || tr('sub_kind.unknown');

  function when(ts) {
    const d = new Date(ts);
    return d.toDateString() === new Date().toDateString() ? clock(ts) : d.toLocaleString(I18N.locale());
  }

  function originalHint(row) {
    if (row.secret) return tr('subs.secret_hint', { count: row.secret });
    if (!row.original) return tr('subs.no_original');
    return `${tr('subs.original', { original: row.original })} · ${subKind(row.kind)}${row.word ? ` · ${tr('subs.in_dictionary')}` : ''}`;
  }

  // explain gives every pseudonym marked below root its original as hint.
  function explain(root) {
    if (!state.subs.size) return;
    for (const m of root.querySelectorAll('mark.pseudo')) {
      const row = state.subs.get(m.textContent);
      if (row) m.title = originalHint(row);
    }
  }

  // restore writes into a snippet the originals in place of their
  // pseudonyms, marked, with the pseudonym in the hint. table holds the
  // pseudonyms of row besides those of the hints, which may not know them
  // yet.
  function restore(root, row, table) {
    const own = new Set(row.pseudonyms);
    markPseudonyms(root, 'pseudo', table);
    for (const m of root.querySelectorAll('mark.pseudo')) {
      const p = m.textContent;
      const known = own.has(p) ? row : state.subs.get(p);
      if (own.has(p)) m.classList.add('own');
      if (!known) continue;
      m.title = `${p} · ${originalHint(known)}`;
      if (known.original && !known.secret) {
        m.textContent = known.original;
        m.classList.add('restored');
      }
    }
  }

  // loadSubs fetches the rows of all sessions for the hints, once the
  // audit log has grown.
  async function loadSubs() {
    let ov;
    try { ov = await api('/api/replacements'); } catch { return; }
    const map = new Map();
    for (const row of ov.rows) for (const p of row.pseudonyms) map.set(p, row);
    const same = map.size === state.subs.size && [...map.keys()].every((p) => state.subs.has(p));
    state.subs = map;
    if (same) {
      explain(chat);
      explain(hitsBox);
      return;
    }
    state.table = PSEUDONYMS.table(map.keys());
    for (const node of chat.querySelectorAll('.block')) {
      if (node._rendered) remark(node._parts.body, node._bad ? 'pseudo bad' : 'pseudo');
    }
    for (const snip of hitsBox.querySelectorAll('.snip')) remark(snip, 'pseudo');
  }

  // auditGrew is called with each status; when the counts of the audit log
  // changed, the hints load anew and an open list offers to.
  function auditGrew(s) {
    const au = s && s.audit;
    const sig = au && au.ready ? `${au.requests}/${au.maps}/${au.restored}/${au.unknown}` : '';
    if (sig === state.subsSig) return;
    state.subsSig = sig;
    if (!sig) return;
    loadSubs();
    if (subsDialog.open && !document.getElementById('subs-more')) {
      document.getElementById('subs-cover').append(' ', h('button', { id: 'subs-more', type: 'button', text: tr('subs.more'), onclick: refreshSubs }));
    }
  }

  const subsDialog = document.getElementById('subs');
  const subsScope = document.getElementById('subs-scope');
  const subsFilter = document.getElementById('subs-filter');
  const subsWords = document.getElementById('subs-words');
  const subsList = document.getElementById('subs-list');

  function openSubs() {
    subsScope.replaceChildren(h('option', { value: '', text: tr('common.all_sessions') }));
    for (const s of state.sessions) subsScope.append(h('option', { value: s.id, text: s.hidden ? tr('session.hidden_name', { name: sessName(s) }) : sessName(s) }));
    subsScope.value = state.session && sessionById(state.session) ? state.session : '';
    state.subsOpen = null;
    state.subsData = null;
    subsList.replaceChildren(h('p', { class: 'muted', text: tr('common.loading') }));
    document.getElementById('subs-cover').replaceChildren();
    subsDialog.showModal();
    refreshSubs();
  }

  async function refreshSubs() {
    const scope = subsScope.value;
    let ov;
    try {
      ov = await api(`/api/replacements?${new URLSearchParams({ session: scope })}`);
    } catch (e) {
      subsList.replaceChildren(h('p', { class: 'bad', text: e.message }));
      return;
    }
    if (subsScope.value !== scope) return;
    state.subsData = ov;
    renderSubs();
  }

  function coverText(ov) {
    if (!ov.on) return tr('cover.off');
    if (!ov.since) return tr('cover.empty');
    const parts = [tr('cover.since', { time: when(ov.since), count: ov.rows.length })];
    if (ov.missing > 0) {
      parts.push(tr('cover.missing', { count: ov.missing, sessions: tr('common.sessions', { count: ov.counted }) }), tr('cover.restart'));
    } else if (ov.counted > 0) {
      parts.push(tr('cover.complete', { sessions: tr('common.sessions', { count: ov.counted }) }));
    }
    parts.push(ov.words && ov.words.length ? tr('cover.words', { list: ov.words.join(', ') }) : tr('cover.no_words'));
    return parts.join(' ');
  }

  const rowKey = (r) => r.pseudonyms.join(' ');

  function sessionNames(ids) {
    return ids.map((id) => {
      if (!id) return tr('common.unknown');
      const s = sessionById(id);
      return s ? sessName(s) : tr('session.fallback', { id: id.slice(0, 8) });
    });
  }

  function sessionCell(ids) {
    const names = sessionNames(ids);
    const text = names.length > 2 ? `${names.slice(0, 2).join(', ')} +${names.length - 2}` : names.join(', ');
    return h('td', { title: names.join('\n'), text });
  }

  function toggleSub(key) {
    state.subsOpen = state.subsOpen === key ? null : key;
    renderSubs();
  }

  function pseudoCell(list) {
    const td = h('td', { class: 'mono' });
    for (const p of list) td.append(h('mark', { class: 'pseudo', text: p }), ' ');
    return td;
  }

  function subRow(r) {
    const key = rowKey(r);
    const orig = r.secret
      ? h('span', { class: 'muted', text: tr('subs.secret', { count: r.secret }), title: tr('subs.secret_title') })
      : h('span', { class: 'orig', text: r.original });
    const row = h('tr', { class: `sub${r.word ? ' word' : ''}${state.subsOpen === key ? ' open' : ''}`, tabindex: '0', title: tr('subs.row_title') },
      h('td', null, orig,
        r.word ? h('span', { class: 'tag warn', text: tr('subs.word'), title: HINT.word }) : null,
        r.older ? h('span', { class: 'tag', text: tr('subs.older'), title: tr('subs.older_title') }) : null),
      pseudoCell(r.pseudonyms),
      h('td', { text: subKind(r.kind) }),
      sessionCell(r.sessions),
      h('td', { class: 'num', text: clock(r.first), title: when(r.first) }),
      h('td', { class: 'num', text: r.restored ? `${num(r.restored)}×` : '–' }));
    activate(row, () => toggleSub(key));
    return row;
  }

  function strayRow(u) {
    const key = `u:${u.token}`;
    const row = h('tr', { class: `sub${state.subsOpen === key ? ' open' : ''}`, tabindex: '0', title: tr('subs.row_title') },
      pseudoCell([u.token]),
      h('td', { class: 'num', text: `${num(u.count)}×` }),
      sessionCell(u.sessions),
      h('td', { class: 'num', text: clock(u.last), title: when(u.last) }));
    activate(row, () => toggleSub(key));
    return row;
  }

  function placesRow(row, cols) {
    const cell = h('td', { colspan: String(cols) }, h('div', { class: 'muted', text: tr('places.searching') }));
    loadPlaces(row, cell);
    return h('tr', { class: 'places' }, cell);
  }

  async function loadPlaces(row, cell) {
    const params = new URLSearchParams({ session: subsScope.value });
    for (const p of row.pseudonyms) params.append('p', p);
    let hits;
    try {
      hits = await api(`/api/replacements/places?${params}`);
    } catch (e) {
      cell.replaceChildren(h('div', { class: 'bad', text: e.message }));
      return;
    }
    if (!hits.length) {
      cell.replaceChildren(h('div', { class: 'muted', text: tr('places.none') }));
      return;
    }
    const list = h('div', { class: 'place-list' }, h('div', {
      class: 'hcount',
      text: hits.length >= PLACES_LIMIT ? tr('places.newest', { count: PLACES_LIMIT }) : tr('places.count', { count: hits.length }),
    }));
    const table = row.pseudonyms.every((p) => state.subs.has(p))
      ? state.table
      : PSEUDONYMS.table([...state.subs.keys(), ...row.pseudonyms]);
    for (const hit of hits) {
      const sess = sessionById(hit.session);
      const snip = h('span', { class: 'snip', text: hit.snippet });
      restore(snip, row, table);
      const query = row.pseudonyms.find((p) => hit.snippet.includes(p)) || row.pseudonyms[0];
      list.append(h('button', {
        class: 'hit',
        type: 'button',
        title: tr('places.open_title'),
        onclick: () => {
          subsDialog.close();
          selectThread(hit.thread, { block: hit.block, query });
        },
      }, h('span', { class: `dot s${sess ? sess.color : 0}` }), h('span', { class: 'hmeta', text: `${clock(hit.ts)} · ${sess ? sessName(sess) : ''} · ${kindLabel(hit)}` }), snip));
    }
    cell.replaceChildren(list);
  }

  function renderSubs() {
    const ov = state.subsData;
    if (!ov) return;
    document.getElementById('subs-cover').textContent = coverText(ov);
    const needle = subsFilter.value.trim().toLowerCase();
    const match = (...texts) => !needle || texts.some((x) => (x || '').toLowerCase().includes(needle));
    const rows = ov.rows.filter((r) => (!subsWords.checked || r.word) && match(r.original, subKind(r.kind), ...r.pseudonyms));
    const out = [];
    if (rows.length) {
      const body = h('tbody');
      for (const r of rows) {
        body.append(subRow(r));
        if (state.subsOpen === rowKey(r)) body.append(placesRow(r, 6));
      }
      out.push(h('table', { class: 'subs' },
        h('thead', null, h('tr', null,
          h('th', { text: tr('subs.col.original') }), h('th', { text: tr('subs.col.pseudonym') }), h('th', { text: tr('subs.col.kind') }),
          h('th', { text: tr('subs.col.sessions') }),
          h('th', { text: tr('subs.col.since'), title: tr('subs.col.since_title') }),
          h('th', { text: tr('subs.col.back'), title: tr('subs.col.back_title') }))),
        body));
    } else {
      out.push(h('p', { class: 'muted', text: ov.rows.length ? tr('subs.no_match') : tr('subs.none') }));
    }
    const strays = subsWords.checked ? [] : ov.unknown.filter((u) => match(u.token));
    if (strays.length) {
      const body = h('tbody');
      for (const u of strays) {
        body.append(strayRow(u));
        if (state.subsOpen === `u:${u.token}`) body.append(placesRow({ pseudonyms: [u.token] }, 4));
      }
      out.push(h('h3', {
        text: tr('strays.heading'),
        title: tr('strays.heading_title'),
      }), h('table', { class: 'subs' },
        h('thead', null, h('tr', null, h('th', { text: tr('strays.col.string') }), h('th', { text: tr('strays.col.count') }),
          h('th', { text: tr('subs.col.sessions') }), h('th', { text: tr('strays.col.last') }))),
        body));
    }
    subsList.replaceChildren(...out);
  }

  // exportSubs downloads the list for an agent session. The server sends it
  // as an attachment, so the page stays and the CSP needs no blob: source;
  // the text filter does not apply, the scope and "words only" do.
  function exportSubs() {
    const params = new URLSearchParams({ session: subsScope.value });
    if (subsWords.checked) params.set('words', '1');
    if (document.getElementById('subs-orig').checked) params.set('originals', '1');
    const a = h('a', { href: `/api/replacements/export?${params}`, download: '', hidden: true });
    subsDialog.append(a);
    a.click();
    a.remove();
  }

  document.getElementById('subs-close').addEventListener('click', () => subsDialog.close());
  document.getElementById('subs-export').addEventListener('click', exportSubs);
  subsScope.addEventListener('input', () => {
    state.subsOpen = null;
    refreshSubs();
  });
  subsFilter.addEventListener('input', renderSubs);
  subsWords.addEventListener('input', renderSubs);

  // ------------------------------------------------------------ search

  const q = document.getElementById('q');
  const hitsBox = document.getElementById('hits');
  let searchTimer;

  function scheduleSearch() {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(runSearch, 250);
  }

  async function runSearch() {
    const query = q.value.trim();
    if (!query) {
      hitsBox.hidden = true;
      return;
    }
    const params = new URLSearchParams({
      q: query,
      session: document.getElementById('f-session').value,
      role: document.getElementById('f-role').value,
      tool: document.getElementById('f-tool').value.trim(),
      limit: String(SEARCH_LIMIT),
    });
    let hits;
    try { hits = await api(`/api/search?${params}`); } catch (e) { toast(e.message, true); return; }
    if (q.value.trim() !== query) return;
    const count = !hits.length ? tr('search.none')
      : hits.length >= SEARCH_LIMIT ? tr('search.first', { count: SEARCH_LIMIT })
        : tr('search.hits', { count: hits.length });
    hitsBox.replaceChildren(h('div', { class: 'hcount', text: count }));
    for (const hit of hits) {
      const sess = sessionById(hit.session);
      const snip = h('span', { class: 'snip', text: hit.snippet });
      markQuery(snip, query);
      markPseudonyms(snip, 'pseudo');
      explain(snip);
      const where = sess ? sessName(sess) : '';
      hitsBox.append(h('button', {
        class: 'hit',
        type: 'button',
        onclick: () => {
          hitsBox.hidden = true;
          selectThread(hit.thread, { block: hit.block, query });
        },
      }, h('span', { class: `dot s${sess ? sess.color : 0}` }), h('span', { class: 'hmeta', text: `${clock(hit.ts)} · ${where} · ${kindLabel(hit)}` }), snip));
    }
    hitsBox.hidden = false;
  }

  q.addEventListener('input', scheduleSearch);
  q.addEventListener('focus', () => { if (q.value.trim() && hitsBox.children.length) hitsBox.hidden = false; });
  for (const id of ['f-session', 'f-role', 'f-tool']) document.getElementById(id).addEventListener('input', scheduleSearch);
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') hitsBox.hidden = true;
    if (e.key === '/' && document.activeElement === document.body) {
      e.preventDefault();
      q.focus();
    }
    if (e.key === '?' && document.activeElement === document.body && !help.open) {
      e.preventDefault();
      help.showModal();
    }
  });
  document.addEventListener('click', (e) => {
    if (!e.target.closest('.search')) hitsBox.hidden = true;
  });

  // ------------------------------------------------------------ columns

  // The borders on the right of the session list and of the tree can be
  // dragged, moved with the arrow keys (with Shift four times as far) and
  // put back with a double click. The widths live in the state file beside
  // the language, as the port and with it localStorage change on every
  // start; zero stands for the starting width, which style.css repeats as
  // its fallback. A window too narrow for the chosen widths narrows the
  // columns as drawn, not the choice.
  const COLUMNS = {
    sessions: { start: 270, min: 160 },
    tree: { start: 330, min: 180 },
  };
  const CHAT_MIN = 360;
  const KEY_STEP = 16;
  const mainBox = document.getElementById('main');
  const chosen = { sessions: 0, tree: 0 };
  const drawn = { sessions: COLUMNS.sessions.start, tree: COLUMNS.tree.start };
  const columnsLoaded = api('/api/columns').catch(() => null);

  // widest is the most column name may take beside the other as drawn,
  // leaving the chat CHAT_MIN.
  function widest(name) {
    const room = mainBox.clientWidth - CHAT_MIN;
    if (name === 'tree') return room - drawn.sessions;
    return room - (mainBox.classList.contains('with-tree') ? drawn.tree : 0);
  }

  // layoutColumns draws the chosen widths as far as the window allows: each
  // column at least its minimum, the chat at least CHAT_MIN, and where that
  // is too much the tree gives way before the session list.
  function layoutColumns() {
    const room = mainBox.clientWidth - CHAT_MIN;
    const want = (name) => chosen[name] || COLUMNS[name].start;
    const treeMin = mainBox.classList.contains('with-tree') ? COLUMNS.tree.min : 0;
    drawn.sessions = Math.max(COLUMNS.sessions.min, Math.min(want('sessions'), room - treeMin));
    drawn.tree = Math.max(COLUMNS.tree.min, Math.min(want('tree'), room - drawn.sessions));
    mainBox.style.setProperty('--w-sessions', `${drawn.sessions}px`);
    mainBox.style.setProperty('--w-tree', `${drawn.tree}px`);
    for (const [name, sep] of Object.entries(splitters)) {
      sep.setAttribute('aria-valuemin', COLUMNS[name].min);
      sep.setAttribute('aria-valuemax', Math.max(COLUMNS[name].min, widest(name)));
      sep.setAttribute('aria-valuenow', drawn[name]);
    }
  }

  let columnsTimer;
  function saveColumns() {
    clearTimeout(columnsTimer);
    columnsTimer = setTimeout(async () => {
      try {
        await post('/api/columns', chosen);
      } catch (e) {
        toast(failed(e, 'columns.not_saved'), true);
      }
    }, 500);
  }

  function setColumn(name, width) {
    chosen[name] = Math.round(Math.max(COLUMNS[name].min, Math.min(width, widest(name))));
    layoutColumns();
    saveColumns();
  }

  function resetColumn(name) {
    chosen[name] = 0;
    layoutColumns();
    saveColumns();
  }

  // splitter wires the border on the right of column name. Cancelling
  // pointerdown keeps the drag from selecting text, but the spec leaves
  // open whether dblclick still follows; so a splitter counts a second press
  // within DOUBLE_MS and DOUBLE_PX as the double click itself.
  const DOUBLE_MS = 500;
  const DOUBLE_PX = 4;
  function splitter(name) {
    const sep = document.getElementById(`split-${name}`);
    let last = null;
    sep.addEventListener('pointerdown', (e) => {
      if (e.button !== 0) return;
      e.preventDefault();
      if (last && e.timeStamp - last.at < DOUBLE_MS && Math.abs(e.clientX - last.x) <= DOUBLE_PX) {
        last = null;
        resetColumn(name);
        return;
      }
      last = { at: e.timeStamp, x: e.clientX };
      sep.setPointerCapture(e.pointerId);
      sep.classList.add('dragging');
      document.body.classList.add('resizing');
      const offset = e.clientX - drawn[name];
      const move = (ev) => setColumn(name, ev.clientX - offset);
      // lostpointercapture follows pointerup and pointercancel alike.
      const end = () => {
        sep.removeEventListener('pointermove', move);
        sep.removeEventListener('lostpointercapture', end);
        sep.classList.remove('dragging');
        document.body.classList.remove('resizing');
      };
      sep.addEventListener('pointermove', move);
      sep.addEventListener('lostpointercapture', end);
    });
    sep.addEventListener('keydown', (e) => {
      const step = { ArrowLeft: -KEY_STEP, ArrowRight: KEY_STEP }[e.key];
      if (!step) return;
      e.preventDefault();
      setColumn(name, drawn[name] + (e.shiftKey ? 4 * step : step));
    });
    return sep;
  }
  const splitters = { sessions: splitter('sessions'), tree: splitter('tree') };
  window.addEventListener('resize', layoutColumns);

  // ------------------------------------------------------------ events

  let sessionsTimer;
  let statusTimer;
  function scheduleSessions() {
    clearTimeout(sessionsTimer);
    sessionsTimer = setTimeout(loadSessions, 200);
  }
  function scheduleStatus() {
    clearTimeout(statusTimer);
    statusTimer = setTimeout(loadStatus, 200);
  }

  // reloadAll counts as a load from its first moment, so that what arrives
  // while status and sessions load waits as well.
  function reloadAll() {
    return loading(async () => {
      await Promise.all([loadStatus(), loadSessions()]);
      if (state.thread) await fillThread(null, true);
    });
  }

  function handle(m) {
    switch (m.kind) {
      case 'hello':
        reloadAll();
        break;
      case 'reset':
        state.turns = new Map();
        state.baselined = false;
        reloadAll();
        break;
      case 'sessions':
        scheduleSessions();
        break;
      case 'status':
        scheduleStatus();
        break;
      case 'turn':
        onTurn(m);
        break;
      case 'delta':
        onDelta(m);
        break;
      default:
    }
  }

  function connect() {
    const es = new EventSource('/api/events');
    es.onopen = () => {
      state.connected = true;
      renderStatus();
    };
    es.onerror = () => {
      state.connected = false;
      renderStatus();
    };
    es.onmessage = (e) => {
      let m;
      try { m = JSON.parse(e.data); } catch { return; }
      handle(m);
    };
  }

  setInterval(() => { if (state.sessions.length) renderSessions(); }, 60000);
  I18N.ready.then(async () => {
    initTexts();
    renderLanguages();
    Object.assign(chosen, await columnsLoaded);
    layoutColumns();
    connect();
  });
})();
