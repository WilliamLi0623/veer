/* veer docs: i18n, accessible tabs, copy buttons, sticky TOC tracking. Classic script (works on file://). */
(function () {
  'use strict';

  var doc = document;
  var root = doc.documentElement;
  var SUPPORTED = ['en', 'zh-CN', 'zh-TW', 'ja', 'ko'];
  var REPO_BLOB = 'https://github.com/WilliamLi0623/veer/blob/main/';
  var L = window.VEER_DOCS_LOCALES || {};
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

  function t(key) {
    var s = lookup(key);
    return s == null ? key : s;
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
    try { q = normalize(new URLSearchParams(location.search).get('lang')); } catch (e) { /* ignore */ }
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

    doc.title = plain(t('docs.meta.title'));
    var md = $('meta[name="description"]');
    if (md) md.setAttribute('content', plain(t('docs.meta.description')));
    var ogt = $('meta[property="og:title"]');
    if (ogt) ogt.setAttribute('content', plain(t('docs.meta.title')));

    $$('[data-i18n]').forEach(function (el) {
      var s = lookup(el.getAttribute('data-i18n'));
      if (s == null) s = origHTML.get(el);
      if (s == null) return;
      if (el.innerHTML !== s) el.innerHTML = s;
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

    $$('a[data-site-page]').forEach(function (a) {
      var base = a.getAttribute('data-site-page');
      var hash = a.getAttribute('data-site-hash') || '';
      a.setAttribute('href', base + (lang === 'en' ? '' : '?lang=' + encodeURIComponent(lang)) + hash);
    });

    $$('a[data-doc]').forEach(function (a) {
      a.href = REPO_BLOB + docPath(a.getAttribute('data-doc'), lang);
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

    $$('.copy[data-copy]').forEach(function (b) { b.classList.remove('is-done'); });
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
            btn.innerHTML = t('docs.copy');
            btn.classList.remove('is-done');
          }, 2000);
        });
      });
    });
  }

  /* ------------------------------------------------------------------ toc */

  function initToc() {
    var links = $$('.toc-list a[href^="#"]');
    var sections = $$('section.doc-sec[id]');
    var mobile = $('.toc-mobile');

    function setActive(id) {
      links.forEach(function (a) {
        if (a.getAttribute('href') === '#' + id) a.setAttribute('aria-current', 'true');
        else a.removeAttribute('aria-current');
      });
    }

    if (mobile) {
      $$('a[href^="#"]', mobile).forEach(function (a) {
        a.addEventListener('click', function () { mobile.removeAttribute('open'); });
      });
    }

    var initial = location.hash ? location.hash.slice(1) : (sections[0] ? sections[0].id : '');
    if (initial) setActive(initial);

    if ('IntersectionObserver' in window && sections.length) {
      var obs = new IntersectionObserver(function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) setActive(entry.target.id);
        });
      }, { rootMargin: '-96px 0px -65% 0px', threshold: 0 });
      sections.forEach(function (sec) { obs.observe(sec); });
    }
  }

  /* ------------------------------------------------------------------ boot */

  captureOriginals();
  $$('.tabs').forEach(initTabs);
  initCopy();
  initToc();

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
