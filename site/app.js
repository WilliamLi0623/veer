/* veer site: i18n, path simulator, tabs, copy buttons. Classic script, no modules, works on file:// too. */
(function () {
  'use strict';

  var doc = document;
  var root = doc.documentElement;
  var SVGNS = 'http://www.w3.org/2000/svg';
  var SUPPORTED = ['en', 'zh-CN', 'zh-TW', 'ja', 'ko'];
  var REPO_BLOB = 'https://github.com/WilliamLi0623/veer/blob/main/';
  var L = window.VEER_LOCALES || {};
  var lang = 'en';

  root.classList.add('js');

  function $(s, c) { return (c || doc).querySelector(s); }
  function $$(s, c) { return Array.prototype.slice.call((c || doc).querySelectorAll(s)); }

  /* ------------------------------------------------------------------ i18n */

  function lookup(key) {
    var cur = L[lang];
    if (cur && cur[key] != null) return cur[key];
    if (L.en && L.en[key] != null) return L.en[key];
    return null;
  }

  function t(key, vars) {
    var s = lookup(key);
    if (s == null) s = key;
    if (vars) {
      s = s.replace(/\{(\w+)\}/g, function (m, k) { return vars[k] != null ? vars[k] : m; });
    }
    return s;
  }

  var scratch = doc.createElement('div');
  function plain(html) { scratch.innerHTML = html; return scratch.textContent; }

  function normalize(code) {
    if (!code) return null;
    var c = String(code).trim().toLowerCase().replace('_', '-');
    for (var i = 0; i < SUPPORTED.length; i++) {
      if (SUPPORTED[i].toLowerCase() === c) return SUPPORTED[i];
    }
    if (c.indexOf('zh') === 0) return /(tw|hk|mo|hant)/.test(c) ? 'zh-TW' : 'zh-CN';
    if (c.indexOf('ja') === 0) return 'ja';
    if (c.indexOf('ko') === 0) return 'ko';
    if (c.indexOf('en') === 0) return 'en';
    return null;
  }

  function loaded(code) { return code === 'en' || !!L[code]; }

  function detectLang() {
    var q = null;
    try { q = normalize(new URLSearchParams(location.search).get('lang')); } catch (e) { /* old browser */ }
    if (q) return q;
    try {
      var s = normalize(localStorage.getItem('veer-lang'));
      if (s) return s;
    } catch (e) { /* storage blocked */ }
    var navs = navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language];
    for (var i = 0; i < navs.length; i++) {
      var n = normalize(navs[i]);
      if (n) return n;
    }
    return 'en';
  }

  function setParam(name, value) {
    try {
      var u = new URL(location.href);
      if (value == null) u.searchParams.delete(name);
      else u.searchParams.set(name, value);
      history.replaceState(history.state, '', u.href);
    } catch (e) { /* file:// in some browsers */ }
  }

  function docPath(name, code) {
    if (name === 'readme') return code === 'en' ? 'README.md' : 'README.' + code + '.md';
    return 'docs/i18n/' + code + '/' + name + '.md';
  }

  var origHTML = new Map();
  var origAttr = new Map();

  function captureOriginals() {
    $$('[data-i18n]').forEach(function (el) { origHTML.set(el, el.innerHTML); });
    $$('[data-i18n-attr]').forEach(function (el) {
      var m = {};
      el.getAttribute('data-i18n-attr').split(',').forEach(function (pair) {
        var i = pair.indexOf(':');
        if (i > 0) { var a = pair.slice(0, i).trim(); m[a] = el.getAttribute(a); }
      });
      origAttr.set(el, m);
    });
  }

  function applyLang(requested, fromUser) {
    lang = loaded(requested) ? requested : 'en';
    root.lang = lang;

    doc.title = plain(t('meta.title'));
    var md = $('meta[name="description"]');
    if (md) md.setAttribute('content', plain(t('meta.description')));
    var ogt = $('meta[property="og:title"]');
    if (ogt) ogt.setAttribute('content', plain(t('meta.title')));

    $$('[data-i18n]').forEach(function (el) {
      var s = lookup(el.getAttribute('data-i18n'));
      if (s == null) s = origHTML.get(el);
      if (s == null) return;
      if (el.namespaceURI === SVGNS) el.textContent = plain(s);
      else if (el.innerHTML !== s) el.innerHTML = s;
    });

    $$('[data-i18n-attr]').forEach(function (el) {
      var orig = origAttr.get(el) || {};
      el.getAttribute('data-i18n-attr').split(',').forEach(function (pair) {
        var i = pair.indexOf(':');
        if (i < 1) return;
        var attr = pair.slice(0, i).trim();
        var s = lookup(pair.slice(i + 1).trim());
        if (s == null) s = orig[attr];
        if (s != null) el.setAttribute(attr, plain(s));
      });
    });

    $$('a[data-doc]').forEach(function (a) {
      a.href = REPO_BLOB + docPath(a.getAttribute('data-doc'), lang);
    });
    $$('a[data-site-page]').forEach(function (a) {
      var base = a.getAttribute('data-site-page');
      var hash = a.getAttribute('data-site-hash') || '';
      a.setAttribute('href', base + (lang === 'en' ? '' : '?lang=' + encodeURIComponent(lang)) + hash);
    });
    $$('a[href*="/docs/i18n/"]:not([data-doc])').forEach(function (a) {
      a.href = a.href.replace(/\/docs\/i18n\/[^/]+\//, '/docs/i18n/' + lang + '/');
    });

    var sel = $('#lang-select');
    if (sel) sel.value = lang;
    $$('.footer-langs a[data-lang]').forEach(function (a) {
      if (a.getAttribute('data-lang') === lang) a.setAttribute('aria-current', 'true');
      else a.removeAttribute('aria-current');
    });

    if (fromUser) {
      try { localStorage.setItem('veer-lang', lang); } catch (e) { /* ignore */ }
      setParam('lang', lang === 'en' ? null : lang);
    }

    if (sim) sim.values();
    $$('.copy[data-copy]').forEach(function (b) { b.classList.remove('is-done'); });
  }

  /* ------------------------------------------------------------- simulator */

  var sim = null;

  function initSim() {
    var section = $('#simulator');
    var gE = $('#sim-edges');
    var gL = $('#sim-labels');
    if (!section || !gE || !gL) return null;

    var POS = { A: [70, 160], B: [260, 56], C: [260, 264], D: [450, 160] };
    var NID = { A: '0001', B: '0002', C: '0003', D: '0004' };
    var R = 22;
    /* [u, v, d(u→v), d(v→u), capacity Mbps]. Illustrative values. */
    var PAIRS = [
      ['A', 'B', 22, 24, 300],
      ['B', 'D', 52, 55, 480],
      ['A', 'C', 78, 82, 200],
      ['C', 'D', 5, 3, 480],
      ['B', 'C', 47, 53, 1700]
    ];
    var FN = { '10': 'd010', '20': 'd020', '30': 'd030' };
    var CONGEST = { key: 'BD', ms: 40 };
    var LOST = 'BD';
    var MARKER = { idle: 'ah-idle', fwd: 'ah-fwd', ret: 'ah-ret', warn: 'ah-warn', backup: 'ah-idle', lost: 'ah-lost' };
    var LAYER = ['idle', 'backup', 'warn', 'ret', 'fwd', 'lost'];

    var S = { color: '10', scn: 'nominal', theta: 0 };
    var EDGES = [];
    var BY = {};

    PAIRS.forEach(function (p) {
      [[p[0], p[1], p[2]], [p[1], p[0], p[3]]].forEach(function (x) {
        var e = { u: x[0], v: x[1], d0: x[2], cap: p[4], key: x[0] + x[1], role: 'idle' };
        EDGES.push(e);
        BY[e.key] = e;
      });
    });

    /* Geometry: each direction bows to its own right, so a pair never overlaps. */
    EDGES.forEach(function (e) {
      var a = POS[e.u], b = POS[e.v];
      var dx = b[0] - a[0], dy = b[1] - a[1], len = Math.sqrt(dx * dx + dy * dy);
      var ux = dx / len, uy = dy / len, nx = -uy, ny = ux;
      var off = 5, bow = 16;
      var x0 = a[0] + ux * (R + 3) + nx * off, y0 = a[1] + uy * (R + 3) + ny * off;
      var x2 = b[0] - ux * (R + 5) + nx * off, y2 = b[1] - uy * (R + 5) + ny * off;
      var cx = (a[0] + b[0]) / 2 + nx * (off + bow), cy = (a[1] + b[1]) / 2 + ny * (off + bow);
      var mx = 0.25 * x0 + 0.5 * cx + 0.25 * x2, my = 0.25 * y0 + 0.5 * cy + 0.25 * y2;

      var path = doc.createElementNS(SVGNS, 'path');
      path.setAttribute('d', 'M' + r1(x0) + ' ' + r1(y0) + 'Q' + r1(cx) + ' ' + r1(cy) + ' ' + r1(x2) + ' ' + r1(y2));
      path.addEventListener('animationend', function () { path.classList.remove('is-new'); });
      gE.appendChild(path);

      var label = doc.createElementNS(SVGNS, 'text');
      label.setAttribute('x', r1(mx + nx * 13));
      label.setAttribute('y', r1(my + ny * 13));
      gL.appendChild(label);

      e.path = path;
      e.label = label;
    });

    function r1(n) { return Math.round(n * 10) / 10; }
    function th(n) { return n === 'B' ? S.theta : 0; }

    function live(e) {
      var warn = S.scn === 'congest' && e.key === CONGEST.key;
      var d = e.d0 + (warn ? CONGEST.ms : 0);
      return { d: d, m: d + th(e.v) - th(e.u), warn: warn, lost: S.scn === 'blackhole' && e.key === LOST };
    }

    function allPaths(s, dst, skipLost) {
      var out = [];
      (function walk(p) {
        var last = p[p.length - 1];
        if (last === dst) { out.push(p.slice()); return; }
        EDGES.forEach(function (e) {
          if (e.u !== last || p.indexOf(e.v) >= 0) return;
          if (skipLost && live(e).lost) return;
          p.push(e.v); walk(p); p.pop();
        });
      })([s]);
      return out;
    }

    function stats(p) {
      var M = 0, D = 0, bw = Infinity, lost = false;
      for (var i = 0; i < p.length - 1; i++) {
        var e = BY[p[i] + p[i + 1]], x = live(e);
        M += x.m; D += x.d; bw = Math.min(bw, e.cap); lost = lost || x.lost;
      }
      return { path: p, M: M, D: D, bw: bw, lost: lost, hops: p.length - 1 };
    }

    function byLatency(a, b) {
      return (a.M - b.M) || (a.hops - b.hops) || (a.path.join('') < b.path.join('') ? -1 : 1);
    }
    function byWidth(a, b) { return (b.bw - a.bw) || byLatency(a, b); }

    function disjointPair(s, dst) {
      var ps = allPaths(s, dst, false).map(stats), best = null;
      for (var i = 0; i < ps.length; i++) {
        for (var j = i + 1; j < ps.length; j++) {
          var a = ps[i].path.slice(1, -1), b = ps[j].path.slice(1, -1);
          if (a.some(function (n) { return b.indexOf(n) >= 0; })) continue;
          var sum = ps[i].M + ps[j].M;
          if (!best || sum < best.sum) best = { sum: sum, pair: [ps[i], ps[j]].sort(byLatency) };
        }
      }
      return best ? best.pair : null;
    }

    function route(s, dst) {
      if (S.color === '30') {
        var pr = disjointPair(s, dst);
        if (pr) {
          /* S-BFD fails over to the pre-installed backup; it does not recompute. */
          if (pr[0].lost && !pr[1].lost) return { fwd: pr[1], backup: pr[0], failed: true };
          return { fwd: pr[0], backup: pr[1], failed: false };
        }
      }
      var ps = allPaths(s, dst, true).map(stats);
      ps.sort(S.color === '20' ? byWidth : byLatency);
      return { fwd: ps[0] || null, backup: null, failed: false };
    }

    function pathStr(p) { return p ? p.path.join(' → ') : t('sim.none'); }
    function fmt(n) { return (n < 0 ? '−' : '') + Math.abs(n).toFixed(1); }
    function signed(n) { return n > 0 ? '+' + n : n < 0 ? '−' + Math.abs(n) : '0'; }
    function nt(s) { return '<span translate="no">' + s + '</span>'; }
    function edgesOf(p) {
      var o = {};
      if (p) for (var i = 0; i < p.path.length - 1; i++) o[p.path[i] + p.path[i + 1]] = 1;
      return o;
    }
    /* "d ± |θ| = m ms" for m = d + sign·θ */
    function term(d, sign, theta) {
      var op = theta === 0 ? (sign > 0 ? '+' : '−') : (sign * theta > 0 ? '+' : '−');
      return fmt(d) + ' ' + op + ' ' + Math.abs(theta) + ' = ' + fmt(d + sign * theta) + ' ms';
    }
    function setText(id, s) { var el = doc.getElementById(id); if (el) el.textContent = s; }
    function setHTML(id, s) { var el = doc.getElementById(id); if (el) el.innerHTML = s; }

    var fw, rt, lastSig = null;

    function structure() {
      fw = route('A', 'D');
      rt = route('D', 'A');
      section.setAttribute('data-color', S.color);

      var inF = edgesOf(fw.fwd), inR = edgesOf(rt.fwd);
      var inB = S.color === '30' && fw.backup && !fw.failed ? edgesOf(fw.backup) : {};

      EDGES.forEach(function (e) {
        var x = live(e);
        e.role = x.lost ? 'lost' : inF[e.key] ? 'fwd' : inR[e.key] ? 'ret' : x.warn ? 'warn' : inB[e.key] ? 'backup' : 'idle';
        e.path.setAttribute('class', 'edge e-' + e.role);
        e.path.setAttribute('marker-end', 'url(#' + MARKER[e.role] + ')');
        if (e.role === 'fwd') e.path.setAttribute('pathLength', '1');
        else e.path.removeAttribute('pathLength');
      });

      /* Stack highlighted edges on top. */
      LAYER.forEach(function (role) {
        EDGES.forEach(function (e) {
          if (e.role === role) { gE.appendChild(e.path); gL.appendChild(e.label); }
        });
      });

      /* The one motion on the page: redraw the forward path when it changes. */
      var sig = S.color + '|' + pathStr(fw.fwd);
      var animate = lastSig !== null && sig !== lastSig;
      lastSig = sig;
      if (animate) {
        EDGES.forEach(function (e) {
          if (e.role !== 'fwd') return;
          e.path.classList.remove('is-new');
          void e.path.getBoundingClientRect();
          e.path.classList.add('is-new');
        });
      }
    }

    function values() {
      if (!fw) structure();
      var theta = S.theta;

      /* Edge labels */
      var anyNeg = false;
      EDGES.forEach(function (e) {
        var x = live(e);
        if (!x.lost && x.m < 0) anyNeg = true;
        e.label.setAttribute('class', 'elabel l-' + e.role);
        e.label.textContent = x.lost ? '× ' + plain(t('sim.lost')) : fmt(x.m);
      });

      /* θ output */
      setHTML('sim-theta-out', t('sim.theta.out', { t: signed(theta) }));
      var range = $('#sim-theta');
      if (range) range.setAttribute('aria-valuetext', plain(t('sim.theta.valuetext', { t: signed(theta) })));

      /* Status */
      setText('sim-fwd', pathStr(fw.fwd));
      setText('sim-ret', pathStr(rt.fwd));
      var bRow = $('#sim-backup-row');
      if (bRow) {
        var showB = S.color === '30' && !!fw.backup;
        bRow.hidden = !showB;
        if (showB) {
          setText('sim-backup', fw.failed ? plain(t('sim.backup.failed', { path: pathStr(fw.backup) })) : pathStr(fw.backup));
        }
      }

      /* Note */
      var parts = [];
      var vars = {
        fwd: nt(pathStr(fw.fwd)), ret: nt(pathStr(rt.fwd)),
        bk: nt(pathStr(fw.backup)), old: nt(pathStr(fw.backup)),
        fm: fw.fwd ? fmt(fw.fwd.M) : '', rm: rt.fwd ? fmt(rt.fwd.M) : '',
        bw: fw.fwd ? fw.fwd.bw.toLocaleString('en-US') : '', t: signed(theta)
      };
      if (S.color === '30' && fw.failed) {
        parts.push(t('sim.note.blackhole30', vars));
      } else {
        parts.push(t('sim.note.c' + S.color, vars));
        if (S.scn === 'congest') parts.push(t('sim.note.congest', vars));
        if (S.scn === 'blackhole') parts.push(t('sim.note.blackhole', vars));
        parts.push(t('sim.note.ret', vars));
      }
      if (theta !== 0) parts.push(t('sim.note.theta', vars));
      setHTML('sim-note', parts.join(' '));

      var desc = $('#sim-svg-desc');
      if (desc) desc.textContent = plain(t('sim.svg.desc', { fwd: pathStr(fw.fwd), ret: pathStr(rt.fwd) }));

      /* Proof */
      var ab = live(BY.AB), bd = live(BY.BD);
      setText('pf-mab', term(ab.d, 1, theta));
      setText('pf-mbd', term(bd.d, -1, theta) + (bd.lost ? ' · ' + plain(t('sim.lost')) : ''));
      var p1 = stats(['A', 'B', 'D']), p2 = stats(['A', 'C', 'D']);
      var na = plain(t('sim.na'));
      setText('pf-m1', p1.lost ? plain(t('sim.lost_long')) : fmt(p1.M) + ' ms');
      setText('pf-m2', p2.lost ? plain(t('sim.lost_long')) : fmt(p2.M) + ' ms');
      var ok = !p1.lost && !p2.lost;
      setText('pf-dm', ok ? fmt(p1.M - p2.M) + ' ms' : na);
      setText('pf-dd', ok ? fmt(p1.D - p2.D) + ' ms' : na);
      setText('pf-drift', ok ? fmt(Math.abs((p1.M - p2.M) - (p1.D - p2.D))) + ' ms' : na);
      var cyc = stats(['A', 'B', 'C', 'A']);
      setText('pf-cycle', plain(t('sim.proof.cycle_val', { m: fmt(cyc.M), x: fmt(Math.abs(cyc.M - cyc.D)) })));
      var neg = $('#pf-neg');
      if (neg) neg.hidden = !anyNeg;

      /* Table */
      var tb = $('#sim-tbody');
      if (tb) {
        var rows = EDGES.map(function (e) {
          var x = live(e);
          var cls = x.lost ? ' class="row-lost"' : x.warn ? ' class="row-warn"' : '';
          var m = x.lost ? plain(t('sim.lost_long')) : fmt(x.m);
          var dCell = fmt(x.d) + (x.warn ? ' <span class="badge">' + plain(t('sim.congest_badge')) + '</span>' : '');
          return '<tr' + cls + '><th scope="row" translate="no">' + e.u + ' → ' + e.v + '</th>' +
            '<td class="num">' + dCell + '</td><td class="num">' + m + '</td>' +
            '<td class="num">' + e.cap.toLocaleString('en-US') + '</td></tr>';
        });
        tb.innerHTML = rows.join('');
      }

      /* Carrier */
      var hops = fw.fwd ? fw.fwd.path.slice(1) : [];
      var slots = hops.map(function (n) { return { v: NID[n], cls: 'is-on', label: t('car.slot.node', { n: n }) }; });
      slots.push({ v: FN[S.color], cls: 'is-fn', label: t('car.slot.fn') });
      while (slots.length < 6) slots.push({ v: '0000', cls: '', label: t('car.slot.unused') });
      var groups = [
        { v: 'fd7e', cls: 'is-block', label: t('car.slot.block') },
        { v: '7e00', cls: 'is-block', label: t('car.slot.block') }
      ].concat(slots.slice(0, 6));
      var used = groups.filter(function (g) { return g.v !== '0000'; }).map(function (g) { return g.v; });
      setText('car-text', used.join(':') + '::');
      var ol = $('#car-slots');
      if (ol) {
        ol.innerHTML = groups.map(function (g) {
          return '<li' + (g.cls ? ' class="' + g.cls + '"' : '') + '><code translate="no">' + g.v + '</code><span>' + g.label + '</span></li>';
        }).join('');
      }
    }

    function render(structural) {
      if (structural) structure();
      values();
    }

    $$('input[name="sim-color"]').forEach(function (r) {
      if (r.checked) S.color = r.value;
      r.addEventListener('change', function () { if (r.checked) { S.color = r.value; render(true); } });
    });
    $$('input[name="sim-scn"]').forEach(function (r) {
      if (r.checked) S.scn = r.value;
      r.addEventListener('change', function () { if (r.checked) { S.scn = r.value; render(true); } });
    });
    var range = $('#sim-theta');
    if (range) {
      S.theta = parseInt(range.value, 10) || 0;
      range.addEventListener('input', function () { S.theta = parseInt(range.value, 10) || 0; render(false); });
    }
    var reset = $('#sim-theta-reset');
    if (reset && range) {
      reset.addEventListener('click', function () { range.value = '0'; S.theta = 0; render(false); });
    }

    structure();
    return { values: values };
  }

  /* ------------------------------------------------------------------ tabs */

  function initTabs(box) {
    var tabs = $$('[role="tab"]', box);
    if (!tabs.length) return;
    var panels = tabs.map(function (tb) { return doc.getElementById(tb.getAttribute('aria-controls')); });
    var param = box.getAttribute('data-param');

    function select(i, focus, user) {
      tabs.forEach(function (tb, j) {
        var on = j === i;
        tb.setAttribute('aria-selected', on ? 'true' : 'false');
        tb.tabIndex = on ? 0 : -1;
        if (panels[j]) panels[j].hidden = !on;
      });
      if (focus) tabs[i].focus();
      if (user && param) setParam(param, i === 0 ? null : tabs[i].getAttribute('data-tab'));
    }

    var start = 0;
    tabs.forEach(function (tb, i) { if (tb.getAttribute('aria-selected') === 'true') start = i; });
    if (param) {
      try {
        var want = new URLSearchParams(location.search).get(param);
        tabs.forEach(function (tb, i) { if (want && tb.getAttribute('data-tab') === want) start = i; });
      } catch (e) { /* ignore */ }
    }
    panels.forEach(function (p) { if (p) p.tabIndex = 0; });
    select(start, false, false);

    tabs.forEach(function (tb, i) {
      tb.addEventListener('click', function () { select(i, false, true); });
      tb.addEventListener('keydown', function (ev) {
        var n = null, last = tabs.length - 1;
        if (ev.key === 'ArrowRight') n = i === last ? 0 : i + 1;
        else if (ev.key === 'ArrowLeft') n = i === 0 ? last : i - 1;
        else if (ev.key === 'Home') n = 0;
        else if (ev.key === 'End') n = last;
        if (n === null) return;
        ev.preventDefault();
        select(n, true, true);
      });
    });
  }

  /* ------------------------------------------------------------------ copy */

  function fallbackCopy(text) {
    var ta = doc.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-1000px';
    ta.style.opacity = '0';
    doc.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = doc.execCommand('copy'); } catch (e) { ok = false; }
    doc.body.removeChild(ta);
    return ok;
  }

  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).then(function () { return true; }, function () { return fallbackCopy(text); });
    }
    return Promise.resolve(fallbackCopy(text));
  }

  function initCopy() {
    var status = $('#copy-status');
    $$('.copy[data-copy]').forEach(function (btn) {
      var timer = null;
      btn.addEventListener('click', function () {
        var src = doc.getElementById(btn.getAttribute('data-copy'));
        if (!src) return;
        copyText(src.textContent).then(function (ok) {
          btn.textContent = plain(t(ok ? 'copy.copied' : 'copy.failed_short'));
          btn.classList.add('is-done');
          if (status) {
            status.textContent = '';
            setTimeout(function () { status.textContent = plain(t(ok ? 'copy.done' : 'copy.failed')); }, 60);
          }
          clearTimeout(timer);
          timer = setTimeout(function () {
            btn.innerHTML = t('qs.copy');
            btn.classList.remove('is-done');
          }, 2000);
        });
      });
    });
  }

  /* ------------------------------------------------------------------ boot */

  captureOriginals();
  sim = initSim();
  $$('.tabs').forEach(initTabs);
  initCopy();

  var sel = $('#lang-select');
  if (sel) sel.addEventListener('change', function () { applyLang(sel.value, true); });
  $$('.footer-langs a[data-lang]').forEach(function (a) {
    a.addEventListener('click', function (ev) {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.button === 1) return;
      ev.preventDefault();
      applyLang(a.getAttribute('data-lang'), true);
    });
  });

  applyLang(detectLang(), false);
})();
