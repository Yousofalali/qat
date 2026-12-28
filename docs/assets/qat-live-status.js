/* QAT live status: reads GitHub release and CI facts in the browser.
   No build step, no secrets, no invented fallback numbers. If GitHub cannot be
   reached, the strip falls back to plain links to the authoritative GitHub pages. */
(function () {
  'use strict';

  var root = document.getElementById('qat-live-status');
  if (!root) { return; }

  var repo = root.getAttribute('data-repo') || 'Yousofalali/qat';
  var workflow = root.getAttribute('data-workflow') || 'ci.yml';
  var branch = root.getAttribute('data-branch') || 'main';
  var compact = root.hasAttribute('data-compact');
  var API = 'https://api.github.com/repos/' + repo;
  var REPO_URL = 'https://github.com/' + repo;
  var CACHE_KEY = 'qat.liveStatus.v1:' + repo;
  var CACHE_TTL = 10 * 60 * 1000;
  var FETCH_TIMEOUT = 9000;

  var LINKS = {
    releases: REPO_URL + '/releases',
    latest: REPO_URL + '/releases/latest',
    ci: REPO_URL + '/actions/workflows/' + encodeURIComponent(workflow)
  };

  var TEXT = {
    en: {
      label: 'Live from GitHub',
      refresh: 'Refresh',
      refreshing: 'Checking…',
      releaseK: 'Latest release',
      ciK: 'CI · main',
      ciShort: 'CI',
      assetsK: 'artifacts',
      files: 'files',
      experimental: 'Experimental',
      preOnly: 'pre-release · not stable',
      checked: 'Checked',
      cached: 'Cached snapshot · checked',
      stale: 'GitHub refresh failed — last checked',
      allReleases: 'All releases',
      ciHistory: 'CI history',
      checking: 'Checking GitHub for the latest release and CI status…',
      fallback: 'Live GitHub status is unavailable right now.',
      latestLink: 'Latest release on GitHub',
      ciLink: 'CI runs on GitHub',
      expLink: 'Experimental pre-releases',
      releaseFallback: 'Releases on GitHub',
      ciNone: 'CI status unavailable',
      ciUnavailable: 'unavailable',
      unknownDate: 'date unavailable',
      stPass: 'passing',
      stFail: 'failing',
      stRunning: 'running',
      stQueued: 'queued',
      stCancel: 'cancelled',
      stSkip: 'skipped',
      stNeutral: 'neutral',
      stAction: 'action required',
      stUnknown: 'unknown'
    },
    ar: {
      label: 'مباشر من GitHub',
      refresh: 'تحديث',
      refreshing: 'جارٍ الفحص…',
      releaseK: 'أحدث إصدار',
      ciK: 'الاختبارات · main',
      ciShort: 'الاختبارات',
      assetsK: 'ملفات الإصدار',
      files: 'ملفًا',
      experimental: 'تجريبي',
      preOnly: 'إصدار أولي · غير مستقر',
      checked: 'فُحص',
      cached: 'نسخة مخزّنة · فُحصت',
      stale: 'تعذّر تحديث GitHub — آخر فحص',
      allReleases: 'كل الإصدارات',
      ciHistory: 'سجل الاختبارات',
      checking: 'جارٍ جلب أحدث إصدار وحالة الاختبارات من GitHub…',
      fallback: 'حالة GitHub المباشرة غير متاحة الآن.',
      latestLink: 'أحدث إصدار على GitHub',
      ciLink: 'تشغيلات الاختبارات على GitHub',
      expLink: 'إصدارات تجريبية أولية',
      releaseFallback: 'الإصدارات على GitHub',
      ciNone: 'حالة الاختبارات غير متاحة',
      ciUnavailable: 'غير متاحة',
      unknownDate: 'التاريخ غير متاح',
      stPass: 'ناجح',
      stFail: 'فاشل',
      stRunning: 'قيد التشغيل',
      stQueued: 'في الانتظار',
      stCancel: 'ملغى',
      stSkip: 'متجاوز',
      stNeutral: 'محايد',
      stAction: 'بانتظار إجراء',
      stUnknown: 'غير معروف'
    }
  };

  var state = { data: null, fetchedAt: 0, stale: false, loading: true, error: false };
  var currentAr = /^ar\b/i.test(document.documentElement.lang || '');

  function make(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }

  function clear(node) {
    while (node.firstChild) { node.removeChild(node.firstChild); }
  }

  function safeHref(url) {
    if (!url || typeof url !== 'string') { return null; }
    try {
      var u = new URL(url);
      if (u.protocol !== 'https:' || u.hostname !== 'github.com') { return null; }
      var p = u.pathname.toLowerCase();
      var base = '/' + repo.toLowerCase();
      if (p !== base && p.indexOf(base + '/') !== 0) { return null; }
      return u.href;
    } catch (e) { return null; }
  }

  function appendLink(parent, href, text, cls) {
    var safe = safeHref(href);
    if (!safe) { return null; }
    var a = make('a', cls || '', text);
    a.href = safe;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    parent.appendChild(a);
    return a;
  }

  function parseDate(value) {
    if (value === null || value === undefined || value === '') { return null; }
    var d = new Date(value);
    return isNaN(d.getTime()) ? null : d;
  }

  function fmtDate(value, ar) {
    var d = parseDate(value);
    if (!d) { return ''; }
    try {
      return new Intl.DateTimeFormat(ar ? 'ar' : 'en-GB', {
        day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC'
      }).format(d);
    } catch (e) { return d.toISOString().slice(0, 10); }
  }

  function fmtClock(value, ar) {
    var d = parseDate(value);
    if (!d) { return ''; }
    try {
      return new Intl.DateTimeFormat(ar ? 'ar' : 'en-GB', {
        hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZone: 'UTC'
      }).format(d) + ' UTC';
    } catch (e) { return d.toISOString().slice(11, 16) + ' UTC'; }
  }

  function fmtBytes(n) {
    if (typeof n !== 'number' || !isFinite(n) || n < 0) { return ''; }
    if (n < 1024) { return n + ' B'; }
    if (n < 1048576) { return (n / 1024).toFixed(0) + ' KB'; }
    return (n / 1048576).toFixed(1) + ' MB';
  }

  function readCache() {
    try {
      var raw = window.localStorage.getItem(CACHE_KEY);
      if (!raw) { return null; }
      var obj = JSON.parse(raw);
      if (!obj || typeof obj.t !== 'number' || !obj.data || typeof obj.data !== 'object') { return null; }
      return obj;
    } catch (e) { return null; }
  }

  function writeCache(data) {
    try { window.localStorage.setItem(CACHE_KEY, JSON.stringify({ t: Date.now(), data: data })); } catch (e) { /* private mode */ }
  }

  function fetchJson(url) {
    var ctrl = typeof AbortController === 'function' ? new AbortController() : null;
    var timer = setTimeout(function () { if (ctrl) { ctrl.abort(); } }, FETCH_TIMEOUT);
    var opts = { headers: { 'Accept': 'application/vnd.github+json' }, cache: 'no-store' };
    if (ctrl) { opts.signal = ctrl.signal; }
    return fetch(url, opts).then(function (res) {
      if (!res.ok) { throw new Error('GitHub HTTP ' + res.status); }
      return res.json();
    }).then(function (json) {
      clearTimeout(timer);
      return json;
    }, function (err) {
      clearTimeout(timer);
      throw err;
    });
  }

  function pickRelease(r) {
    if (!r || typeof r !== 'object' || r.draft) { return null; }
    var url = safeHref(r.html_url);
    if (!url || typeof r.tag_name !== 'string' || !r.tag_name) { return null; }
    var assets = [];
    if (Array.isArray(r.assets)) {
      r.assets.forEach(function (a) {
        if (!a || typeof a.name !== 'string') { return; }
        var u = safeHref(a.browser_download_url);
        if (!u) { return; }
        assets.push({ name: a.name, url: u, size: typeof a.size === 'number' ? a.size : null });
      });
    }
    return {
      tag: r.tag_name,
      url: url,
      publishedAt: typeof r.published_at === 'string' ? r.published_at : '',
      assets: assets
    };
  }

  function pickPrereleases(list) {
    if (!Array.isArray(list)) { return []; }
    return list.filter(function (r) {
      return r && !r.draft && r.prerelease === true;
    }).map(function (r) {
      var u = safeHref(r.html_url);
      if (!u || typeof r.tag_name !== 'string' || !r.tag_name) { return null; }
      return { tag: r.tag_name, url: u, publishedAt: typeof r.published_at === 'string' ? r.published_at : '' };
    }).filter(Boolean).sort(function (a, b) {
      return (Date.parse(b.publishedAt) || 0) - (Date.parse(a.publishedAt) || 0);
    }).slice(0, 2);
  }

  function pickCi(json) {
    var r = json && Array.isArray(json.workflow_runs) ? json.workflow_runs[0] : null;
    if (!r) { return null; }
    var u = safeHref(r.html_url);
    if (!u) { return null; }
    return {
      status: typeof r.status === 'string' ? r.status : '',
      conclusion: typeof r.conclusion === 'string' ? r.conclusion : '',
      url: u,
      number: typeof r.run_number === 'number' ? r.run_number : null,
      updatedAt: typeof r.updated_at === 'string' ? r.updated_at : ''
    };
  }

  function ciWord(ci, T) {
    if (!ci) { return T.ciUnavailable; }
    if (ci.status && ci.status !== 'completed') {
      return ci.status === 'queued' ? T.stQueued : T.stRunning;
    }
    var map = {
      success: T.stPass,
      failure: T.stFail,
      timed_out: T.stFail,
      startup_failure: T.stFail,
      action_required: T.stAction,
      cancelled: T.stCancel,
      skipped: T.stSkip,
      neutral: T.stNeutral
    };
    return map[ci.conclusion] || T.stUnknown;
  }

  function ciKind(ci) {
    if (!ci) { return 'muted'; }
    if (ci.status && ci.status !== 'completed') { return 'run'; }
    if (ci.conclusion === 'success') { return 'pass'; }
    if (ci.conclusion === 'failure' || ci.conclusion === 'timed_out' || ci.conclusion === 'startup_failure' || ci.conclusion === 'action_required') { return 'fail'; }
    return 'muted';
  }

  function assetRank(name) {
    var n = name.toLowerCase();
    if (n.indexOf('windows') !== -1 && /\.zip$/.test(n)) { return 0; }
    if (n.indexOf('windows') !== -1 && /setup\.exe$/.test(n)) { return 1; }
    if (n.indexOf('linux') !== -1 && /x64/.test(n) && /\.tar\.gz$/.test(n)) { return 2; }
    if (n.indexOf('linux') !== -1 && /\.appimage$/.test(n)) { return 3; }
    if (/\.deb$/.test(n)) { return 4; }
    if (n.indexOf('linux') !== -1) { return 5; }
    if (n.indexOf('darwin') !== -1) { return /arm64/.test(n) ? 6 : 7; }
    if (/sha256sums/.test(n)) { return 8; }
    if (/checksums/.test(n)) { return 9; }
    if (/\.cdx\.json$/.test(n)) { return 10; }
    return 20;
  }

  function sortedAssets(assets) {
    return assets.slice().sort(function (a, b) {
      var d = assetRank(a.name) - assetRank(b.name);
      return d || a.name.localeCompare(b.name);
    });
  }

  function assetLabel(name) {
    var n = name.toLowerCase();
    if (n.indexOf('windows') !== -1 && /\.zip$/.test(n)) { return 'Windows x64'; }
    if (n.indexOf('windows') !== -1 && /setup\.exe$/.test(n)) { return 'Windows installer'; }
    if (n.indexOf('windows') !== -1) { return 'Windows'; }
    if (n.indexOf('linux') !== -1 && /\.appimage$/.test(n)) { return 'Linux AppImage'; }
    if (n.indexOf('linux') !== -1 && /arm64/.test(n)) { return 'Linux arm64'; }
    if (n.indexOf('linux') !== -1) { return 'Linux x64'; }
    if (n.indexOf('darwin') !== -1 || n.indexOf('macos') !== -1) { return /arm64/.test(n) ? 'macOS arm64' : 'macOS x64'; }
    if (/sha256|checksum/.test(n)) { return 'Checksums'; }
    if (/\.cdx\.json$/.test(n)) { return 'SBOM'; }
    if (/\.deb$/.test(n)) { return 'Debian package'; }
    return name.length > 22 ? name.slice(0, 19) + '…' : name;
  }

  function compactAssets(assets) {
    var pool = assets.slice();
    var chosen = [];
    var tests = [
      function (n) { return n.indexOf('windows') !== -1 && /\.zip$/.test(n); },
      function (n) { return n.indexOf('linux') !== -1 && /x64/.test(n) && /\.tar\.gz$/.test(n); },
      function (n) { return /sha256sums/.test(n); },
      function (n) { return /checksums/.test(n); }
    ];
    tests.forEach(function (test) {
      for (var i = 0; i < pool.length; i++) {
        if (test(pool[i].name.toLowerCase())) { chosen.push(pool[i]); pool.splice(i, 1); break; }
      }
    });
    while (chosen.length < 3 && pool.length) { chosen.push(pool.shift()); }
    return chosen.slice(0, 3);
  }

  function appendHead(parent, T) {
    var head = make('div', 'qat-live__head');
    var lab = make('span', 'qat-live__label');
    lab.appendChild(make('span', 'qat-live__pulse'));
    lab.appendChild(document.createTextNode(T.label));
    head.appendChild(lab);
    var btn = make('button', 'qat-live__refresh', state.loading ? T.refreshing : T.refresh);
    btn.type = 'button';
    btn.disabled = !!state.loading;
    btn.title = T.refresh;
    btn.setAttribute('aria-label', T.refresh + ' — ' + T.label);
    btn.addEventListener('click', function () { load(true); });
    head.appendChild(btn);
    parent.appendChild(head);
  }

  function appendFallback(parent, T) {
    var note = make('p', 'qat-live__note');
    if (state.error) {
      note.appendChild(document.createTextNode(T.fallback + ' '));
      appendLink(note, LINKS.latest, T.latestLink);
      note.appendChild(document.createTextNode(' · '));
      appendLink(note, LINKS.ci, T.ciLink);
      note.appendChild(document.createTextNode(' · '));
      appendLink(note, LINKS.releases, T.expLink);
    } else {
      note.appendChild(document.createTextNode(T.checking));
    }
    parent.appendChild(note);
  }

  function makeFoot(T) {
    var foot = make('div', 'qat-live__foot');
    if (state.error && state.data) {
      foot.appendChild(document.createTextNode(T.stale + ' '));
    } else {
      foot.appendChild(document.createTextNode((state.stale ? T.cached : T.checked) + ' '));
    }
    var stamp = state.fetchedAt || Date.now();
    var tm = make('time', '', fmtClock(stamp, currentAr));
    var d = parseDate(stamp);
    if (d) { tm.dateTime = d.toISOString(); }
    foot.appendChild(tm);
    foot.appendChild(document.createTextNode(' · '));
    appendLink(foot, LINKS.releases, T.allReleases);
    foot.appendChild(document.createTextNode(' · '));
    appendLink(foot, LINKS.ci, T.ciHistory);
    return foot;
  }

  function renderFull(data, T) {
    var inner = make('div', 'qat-live__inner');
    appendHead(inner, T);
    if (!data) { appendFallback(inner, T); return inner; }
    var rel = data.release;
    var ci = data.ci;
    var prs = Array.isArray(data.prereleases) ? data.prereleases : [];

    var grid = make('div', 'qat-live__grid');

    var rc = make('div', 'qat-live__cell');
    rc.appendChild(make('span', 'qat-live__k', T.releaseK));
    var rv = rel ? appendLink(rc, rel.url, rel.tag, 'qat-live__v') : appendLink(rc, LINKS.latest, T.releaseFallback, 'qat-live__v');
    if (rv) { rv.title = rel ? rel.tag : T.latestLink; }
    rc.appendChild(make('span', 'qat-live__meta', rel ? (fmtDate(rel.publishedAt, currentAr) || T.unknownDate) : T.fallback));
    grid.appendChild(rc);

    var cc = make('div', 'qat-live__cell');
    cc.appendChild(make('span', 'qat-live__k', T.ciK));
    var cv = make('a', 'qat-live__v');
    var cu = safeHref(ci ? ci.url : LINKS.ci);
    if (cu) { cv.href = cu; cv.target = '_blank'; cv.rel = 'noopener noreferrer'; }
    cv.appendChild(make('span', 'qat-live__dot is-' + ciKind(ci)));
    cv.appendChild(document.createTextNode(ciWord(ci, T)));
    cc.appendChild(cv);
    var cmeta = T.ciNone;
    if (ci) {
      cmeta = (ci.number !== null ? '#' + ci.number : '') +
        (ci.updatedAt ? (ci.number !== null ? ' · ' : '') + fmtDate(ci.updatedAt, currentAr) : '');
    }
    cc.appendChild(make('span', 'qat-live__meta', cmeta));
    grid.appendChild(cc);
    inner.appendChild(grid);

    if (rel && rel.assets && rel.assets.length) {
      var det = make('details', 'qat-live__assets');
      var sum = make('summary');
      sum.appendChild(document.createTextNode(rel.tag + ' ' + T.assetsK + ' '));
      sum.appendChild(make('span', 'qat-live__count', rel.assets.length + ' ' + T.files));
      det.appendChild(sum);
      var ul = make('ul', 'qat-live__assetlist');
      sortedAssets(rel.assets).forEach(function (a) {
        var li = make('li');
        appendLink(li, a.url, a.name);
        li.appendChild(make('span', 'qat-live__size', a.size !== null ? fmtBytes(a.size) : ''));
        ul.appendChild(li);
      });
      det.appendChild(ul);
      inner.appendChild(det);
    }

    var exp = make('div', 'qat-live__exp');
    exp.appendChild(make('span', 'qat-live__tag', T.experimental));
    if (prs.length) {
      prs.forEach(function (p, idx) {
        if (idx) { exp.appendChild(document.createTextNode(' · ')); }
        var pl = appendLink(exp, p.url, p.tag);
        if (pl) { pl.title = p.tag + ' — ' + T.preOnly; }
      });
      exp.appendChild(document.createTextNode('· ' + T.preOnly));
    } else {
      appendLink(exp, LINKS.releases, T.expLink);
    }
    inner.appendChild(exp);

    inner.appendChild(makeFoot(T));
    return inner;
  }

  function renderCompact(data, T) {
    var inner = make('div', 'qat-live__inner');
    appendHead(inner, T);
    if (!data) { appendFallback(inner, T); return inner; }
    var rel = data.release;
    var ci = data.ci;
    var prs = Array.isArray(data.prereleases) ? data.prereleases : [];

    var row1 = make('div', 'qat-live__row');
    if (rel) {
      var rl = appendLink(row1, rel.url, rel.tag);
      if (rl) { rl.title = T.releaseK + ' · ' + (fmtDate(rel.publishedAt, currentAr) || T.unknownDate); }
      row1.appendChild(make('span', '', '· ' + (fmtDate(rel.publishedAt, currentAr) || T.unknownDate)));
    } else {
      appendLink(row1, LINKS.latest, T.releaseFallback);
    }
    row1.appendChild(document.createTextNode('·'));
    var cs = make('a', 'qat-live__ci');
    var cu = safeHref(ci ? ci.url : LINKS.ci);
    if (cu) { cs.href = cu; cs.target = '_blank'; cs.rel = 'noopener noreferrer'; }
    cs.appendChild(make('span', 'qat-live__dot is-' + ciKind(ci)));
    cs.appendChild(document.createTextNode(T.ciShort + ' ' + ciWord(ci, T) + (ci && ci.number !== null ? ' #' + ci.number : '')));
    row1.appendChild(cs);
    inner.appendChild(row1);

    var row2 = make('div', 'qat-live__row');
    if (rel && rel.assets && rel.assets.length) {
      var chosen = compactAssets(rel.assets);
      chosen.forEach(function (a, idx) {
        if (idx) { row2.appendChild(document.createTextNode('·')); }
        var al = appendLink(row2, a.url, assetLabel(a.name));
        if (al) { al.title = a.name + (a.size !== null ? ' · ' + fmtBytes(a.size) : ''); }
      });
      row2.appendChild(document.createTextNode('·'));
      appendLink(row2, rel.url, rel.assets.length + ' ' + T.files);
      row2.appendChild(document.createTextNode('·'));
    }
    row2.appendChild(make('span', 'qat-live__tag', T.experimental));
    if (prs.length) {
      prs.forEach(function (p, idx) {
        if (idx) { row2.appendChild(document.createTextNode('/')); }
        var pl = appendLink(row2, p.url, p.tag);
        if (pl) { pl.title = p.tag + ' — ' + T.preOnly; }
      });
    } else {
      appendLink(row2, LINKS.releases, T.expLink);
    }
    inner.appendChild(row2);

    inner.appendChild(makeFoot(T));
    return inner;
  }

  function render() {
    var T = TEXT[currentAr ? 'ar' : 'en'];
    root.setAttribute('aria-busy', state.loading ? 'true' : 'false');
    clear(root);
    root.appendChild(compact ? renderCompact(state.data, T) : renderFull(state.data, T));
  }

  function load(force) {
    var cached = readCache();
    if (!force && cached && Date.now() - cached.t < CACHE_TTL) {
      state.data = cached.data;
      state.fetchedAt = cached.t;
      state.stale = false;
      state.loading = false;
      state.error = false;
      render();
      return;
    }
    if (cached) {
      state.data = cached.data;
      state.fetchedAt = cached.t;
      state.stale = true;
    }
    state.loading = true;
    state.error = false;
    render();

    var urls = [
      API + '/releases/latest',
      API + '/releases?per_page=10',
      API + '/actions/workflows/' + encodeURIComponent(workflow) + '/runs?branch=' + encodeURIComponent(branch) + '&per_page=1'
    ];
    function settle(url) {
      return fetchJson(url).then(function (value) {
        return { ok: true, value: value };
      }, function (error) {
        return { ok: false, error: error };
      });
    }
    Promise.all(urls.map(settle)).then(function (res) {
      var any = res.some(function (r) { return r.ok; });
      state.loading = false;
      if (!any) {
        state.error = true;
        state.stale = !!state.data;
        render();
        return;
      }
      var next = {
        release: res[0].ok ? pickRelease(res[0].value) : null,
        prereleases: res[1].ok ? pickPrereleases(res[1].value) : [],
        ci: res[2].ok ? pickCi(res[2].value) : null
      };
      state.data = next;
      state.fetchedAt = Date.now();
      state.stale = false;
      state.error = false;
      writeCache(next);
      render();
    }).catch(function () {
      state.loading = false;
      state.error = true;
      state.stale = !!state.data;
      render();
    });
  }

  if (typeof MutationObserver === 'function') {
    new MutationObserver(function () {
      var ar = /^ar\b/i.test(document.documentElement.lang || '');
      if (ar !== currentAr) {
        currentAr = ar;
        render();
      }
    }).observe(document.documentElement, { attributes: true, attributeFilter: ['lang'] });
  }

  load(false);
})();
