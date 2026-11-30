/* Writeup search, filters and pagination. Progressive enhancement over server-rendered rows. */
(function () {
  'use strict';
  var PER = 30;
  var h = location.hash.slice(1);
  if (h && h.indexOf('=') < 0 && /^[\w-]+$/.test(h) && /writeups(\.html)?$/.test(location.pathname)) {
    location.replace('events/' + h + '.html');
    return;
  }
  var $ = function (id) { return document.getElementById(id); };
  var input = $('wuSearch'), list = $('wuList');
  if (!input || !list) return;
  var catsEl = $('wuCats'), diffEl = $('wuDiff'), count = $('wuCount'),
      empty = $('wuEmpty'), clear = $('wuClear'), pager = $('wuPager');
  var items = Array.prototype.slice.call(list.querySelectorAll('.wl-item'));
  var total = items.length;
  var st = { q: '', c: [], d: [], p: 1 };
  var timer = 0;

  function parse() {
    var o = { q: '', c: [], d: [], p: 1 };
    location.hash.slice(1).split('&').forEach(function (kv) {
      var i = kv.indexOf('='); if (i < 0) return;
      var k = kv.slice(0, i), v = kv.slice(i + 1);
      try { v = decodeURIComponent(v.replace(/\+/g, ' ')); } catch (e) { return; }
      if (k === 'q') o.q = v;
      else if (k === 'c') o.c = v.split(',').filter(Boolean);
      else if (k === 'd') o.d = v.split(',').filter(Boolean);
      else if (k === 'p') o.p = Math.max(1, parseInt(v, 10) || 1);
    });
    return o;
  }
  function write() {
    var a = [];
    if (st.q) a.push('q=' + encodeURIComponent(st.q));
    if (st.c.length) a.push('c=' + st.c.join(','));
    if (st.d.length) a.push('d=' + st.d.join(','));
    if (st.p > 1) a.push('p=' + st.p);
    var s = a.length ? '#' + a.join('&') : '';
    if (s !== location.hash) {
      try { history.replaceState(null, '', location.pathname + location.search + s); }
      catch (e) { location.hash = s; }
    }
  }
  function syncButtons(box, attr, sel) {
    if (!box) return;
    Array.prototype.forEach.call(box.querySelectorAll('button[' + attr + ']'), function (b) {
      b.setAttribute('aria-pressed', sel.indexOf(b.getAttribute(attr)) >= 0 ? 'true' : 'false');
    });
  }
  function toggle(arr, v) {
    var i = arr.indexOf(v);
    if (i >= 0) arr.splice(i, 1); else arr.push(v);
  }

  function render() {
    var words = st.q.toLowerCase().split(/\s+/).filter(Boolean);
    var hits = items.filter(function (li) {
      if (st.c.length && st.c.indexOf(li.getAttribute('data-c')) < 0) return false;
      if (st.d.length && st.d.indexOf(li.getAttribute('data-d')) < 0) return false;
      var k = li.getAttribute('data-k') || '';
      for (var i = 0; i < words.length; i++) if (k.indexOf(words[i]) < 0) return false;
      return true;
    });
    var pages = Math.max(1, Math.ceil(hits.length / PER));
    if (st.p > pages) st.p = pages;
    var from = (st.p - 1) * PER, to = Math.min(hits.length, from + PER);
    var show = {};
    hits.slice(from, to).forEach(function (li) { show[li.getAttribute('data-s')] = 1; });
    items.forEach(function (li) { li.hidden = !show[li.getAttribute('data-s')]; });
    if (count) {
      count.textContent = hits.length
        ? 'Showing ' + (from + 1) + '-' + to + ' of ' + hits.length + ' writeups'
        : 'No writeups match';
    }
    if (empty) empty.hidden = hits.length > 0;
    list.hidden = hits.length === 0;
    syncButtons(catsEl, 'data-cat', st.c);
    syncButtons(diffEl, 'data-diff', st.d);
    renderPager(pages);
    write();
  }

  function pbtn(label, p, disabled, current, aria) {
    var b = document.createElement('button');
    b.type = 'button'; b.textContent = label; b.setAttribute('data-p', p);
    if (aria) b.setAttribute('aria-label', aria);
    if (disabled) b.disabled = true;
    if (current) b.setAttribute('aria-current', 'page');
    return b;
  }
  function renderPager(pages) {
    if (!pager) return;
    pager.textContent = '';
    pager.hidden = pages < 2;
    if (pages < 2) return;
    pager.appendChild(pbtn('Previous', st.p - 1, st.p === 1, false));
    for (var i = 1; i <= pages; i++) {
      pager.appendChild(pbtn(String(i), i, false, i === st.p, 'Page ' + i));
    }
    pager.appendChild(pbtn('Next', st.p + 1, st.p === pages, false));
  }

  function change() { st.p = 1; render(); }
  input.addEventListener('input', function () {
    clearTimeout(timer);
    timer = setTimeout(function () { st.q = input.value.trim(); change(); }, 120);
  });
  input.addEventListener('keydown', function (e) {
    if (e.key === 'Enter') e.preventDefault();
  });
  if (catsEl) catsEl.addEventListener('click', function (e) {
    var b = e.target.closest('button[data-cat]'); if (!b) return;
    toggle(st.c, b.getAttribute('data-cat')); change();
  });
  if (diffEl) diffEl.addEventListener('click', function (e) {
    var b = e.target.closest('button[data-diff]'); if (!b) return;
    toggle(st.d, b.getAttribute('data-diff')); change();
  });
  if (pager) pager.addEventListener('click', function (e) {
    var b = e.target.closest('button[data-p]'); if (!b || b.disabled) return;
    st.p = parseInt(b.getAttribute('data-p'), 10); render();
    var top = count || list;
    if (top.scrollIntoView) top.scrollIntoView({ block: 'start' });
    var f = pager.querySelector('[aria-current]') || pager.querySelector('button:not(:disabled)');
    if (f) f.focus({ preventScroll: true });
  });
  if (clear) clear.addEventListener('click', function () {
    st = { q: '', c: [], d: [], p: 1 }; input.value = ''; render(); input.focus();
  });
  window.addEventListener('hashchange', function () {
    var n = parse();
    if (JSON.stringify(n) === JSON.stringify(st)) return;
    st = n; input.value = st.q; render();
  });

  st = parse();
  input.value = st.q;
  render();
})();
