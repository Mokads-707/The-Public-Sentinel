(function () {
  'use strict';
  var root = document.documentElement;
  var mqReduce = matchMedia('(prefers-reduced-motion: reduce)');
  var mqDesktop = matchMedia('(min-width: 960px)');
  var mqFine = matchMedia('(hover: hover) and (pointer: fine)');
  var mqLight = matchMedia('(prefers-color-scheme: light)');
  function clamp(v, a, b) { return v < a ? a : v > b ? b : v; }

  /* ---------- Theme ---------- */
  var toggle = document.querySelector('[data-theme-toggle]');
  var themeListeners = [];
  function effective() { return root.dataset.theme || (mqLight.matches ? 'light' : 'dark'); }
  function syncToggle() {
    var dark = effective() === 'dark';
    toggle.setAttribute('aria-label', dark ? 'Switch to light theme' : 'Switch to dark theme');
    toggle.querySelector('i').className = 'ph ' + (dark ? 'ph-sun' : 'ph-moon');
    themeListeners.forEach(function (f) { f(); });
  }
  toggle.addEventListener('click', function () {
    var next = effective() === 'dark' ? 'light' : 'dark';
    root.dataset.theme = next;
    try { localStorage.setItem('sentinel-theme', next); } catch (e) {}
    syncToggle();
  });
  if (mqLight.addEventListener) mqLight.addEventListener('change', syncToggle);

  /* ---------- Reveals (major blocks only) ---------- */
  var rio = new IntersectionObserver(function (es) {
    es.forEach(function (e) { if (e.isIntersecting) { e.target.classList.add('is-in'); rio.unobserve(e.target); } });
  }, { rootMargin: '0px 0px -12% 0px', threshold: 0.05 });
  document.querySelectorAll('.reveal').forEach(function (el) { rio.observe(el); });

  /* ---------- Hex lattice with verification sweep ---------- */
  var HX = 46 / 54; // the logo hexagon's width-to-radius ratio
  function rand(seed) { var s = seed; return function () { s = (s * 16807) % 2147483647; return (s - 1) / 2147483646; }; }

  function Lattice(canvas, opts) {
    var ctx = canvas.getContext('2d');
    var base = document.createElement('canvas');
    var bctx = base.getContext('2d');
    var W = 0, H = 0, dpr = 1, R = 26, cells = [], color = '', alpha = 0.11;
    var running = false, visible = false, raf = 0, cycleStart = -1e9;
    var SWEEP = opts.sweep || 7000, REST = opts.rest || 1600;
    var ptr = { x: -1e4, y: -1e4, tx: -1e4, ty: -1e4, vx: 0, vy: 0, on: false };

    function hex(c, x, y, r) {
      c.moveTo(x, y - r); c.lineTo(x + HX * r, y - r / 2); c.lineTo(x + HX * r, y + r / 2);
      c.lineTo(x, y + r); c.lineTo(x - HX * r, y + r / 2); c.lineTo(x - HX * r, y - r / 2); c.closePath();
    }
    function readTheme() {
      var cs = getComputedStyle(canvas);
      color = cs.color;
      alpha = parseFloat(cs.getPropertyValue('--lattice-alpha')) || 0.11;
      alpha *= opts.alpha || 1;
    }
    function layout() {
      var rect = canvas.getBoundingClientRect();
      W = Math.max(1, rect.width); H = Math.max(1, rect.height);
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
      base.width = canvas.width; base.height = canvas.height;
      R = W < 640 ? 18 : 26;
      var sx = 2 * HX * R, sy = 1.5 * R, rows = Math.ceil(H / sy) + 2, cols = Math.ceil(W / sx) + 2;
      var rnd = rand(7919);
      cells = [];
      for (var r = -1; r < rows; r++) {
        for (var c = -1; c < cols; c++) {
          var x = c * sx + (r & 1 ? HX * R : 0), y = r * sy;
          cells.push({ x: x, y: y, s: (x + y * 0.42) / (W + H * 0.42), hit: -1e9, ok: false, ph: -1e9, pok: false, j: rnd() });
        }
      }
      drawBase();
      cycleStart = -1e9;
      if (!running) still();
    }
    function drawBase() {
      bctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      bctx.clearRect(0, 0, W, H);
      bctx.globalAlpha = alpha; bctx.strokeStyle = color; bctx.lineWidth = 1; bctx.lineJoin = 'round';
      bctx.beginPath();
      for (var i = 0; i < cells.length; i++) hex(bctx, cells[i].x, cells[i].y, R * 0.84);
      bctx.stroke();
    }
    function newCycle(t) {
      cycleStart = t;
      var rnd = rand(Math.floor(t) % 2147483646 + 1);
      for (var i = 0; i < cells.length; i++) {
        var c = cells[i];
        c.ph = c.hit; c.pok = c.ok;
        c.hit = t + c.s * SWEEP + c.j * 140;
        c.ok = rnd() < (opts.confirm || 0.03);
      }
    }
    function probe(dt) { if (dt < 0) return 0; if (dt < 160) return dt / 160; return Math.exp(-(dt - 160) / 650); }
    function hold(dt) { if (dt < 0) return 0; if (dt < 260) return dt / 260; if (dt < 3200) return 1; if (dt < 4200) return 1 - (dt - 3200) / 1000; return 0; }

    function paint(t, staticFrame) {
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, W, H);
      ctx.globalAlpha = 1;
      ctx.drawImage(base, 0, 0, W, H);
      ctx.strokeStyle = color; ctx.fillStyle = color; ctx.lineWidth = 1;
      for (var i = 0; i < cells.length; i++) {
        var c = cells[i], p, k, h = 0;
        if (staticFrame) {
          p = 0; k = c.j < 0.028 ? 1 : 0;
          if (!k && c.j > 0.94) p = 0.35;
        } else {
          p = Math.max(probe(t - c.hit), probe(t - c.ph) * 0.999);
          k = Math.max(c.ok ? hold(t - c.hit) : 0, c.pok ? hold(t - c.ph) : 0);
          if (ptr.on) {
            var dx = c.x - ptr.x, dy = c.y - ptr.y, d = Math.sqrt(dx * dx + dy * dy);
            if (d < 190) { h = 1 - d / 190; h *= h; }
          }
        }
        if (p < 0.01 && k < 0.01 && h < 0.01) continue;
        ctx.beginPath(); hex(ctx, c.x, c.y, R * 0.84);
        ctx.globalAlpha = Math.min(1, alpha + 0.42 * h + 0.5 * p + 0.6 * k);
        ctx.stroke();
        var fill = 0.16 * p * (1 - k);
        if (fill > 0.005) { ctx.globalAlpha = fill; ctx.fill(); }
        if (k > 0.01) {
          ctx.beginPath(); hex(ctx, c.x, c.y, R * 0.62);
          ctx.globalAlpha = 0.85 * k * (opts.alpha || 1); ctx.fill();
        }
      }
      ctx.globalAlpha = 1;
    }
    function frame(t) {
      raf = 0;
      if (!running) return;
      if (t - cycleStart > SWEEP + REST) newCycle(t);
      // spring-smoothed pointer
      ptr.vx = (ptr.vx + (ptr.tx - ptr.x) * 0.09) * 0.74;
      ptr.vy = (ptr.vy + (ptr.ty - ptr.y) * 0.09) * 0.74;
      ptr.x += ptr.vx; ptr.y += ptr.vy;
      paint(t, false);
      raf = requestAnimationFrame(frame);
    }
    function still() { paint(0, true); }
    function update() {
      var should = visible && !document.hidden && !mqReduce.matches;
      if (should && !running) { running = true; if (!raf) raf = requestAnimationFrame(frame); }
      else if (!should && running) { running = false; if (raf) cancelAnimationFrame(raf); raf = 0; if (mqReduce.matches) still(); }
    }
    new IntersectionObserver(function (es) { visible = es[0].isIntersecting; update(); }).observe(canvas);
    document.addEventListener('visibilitychange', update);
    if (mqReduce.addEventListener) mqReduce.addEventListener('change', function () { update(); if (mqReduce.matches) still(); });
    if (window.ResizeObserver) new ResizeObserver(function () { layout(); }).observe(canvas);
    themeListeners.push(function () { readTheme(); drawBase(); if (!running) still(); });

    if (opts.pointer) {
      var host = canvas.parentElement;
      host.addEventListener('pointermove', function (e) {
        if (!mqFine.matches || e.pointerType !== 'mouse') return;
        var r = canvas.getBoundingClientRect();
        ptr.tx = e.clientX - r.left; ptr.ty = e.clientY - r.top;
        if (!ptr.on) { ptr.x = ptr.tx; ptr.y = ptr.ty; ptr.on = true; }
      });
      host.addEventListener('pointerleave', function () { ptr.tx = ptr.ty = -1e4; setTimeout(function () { if (ptr.tx < -1e3) ptr.on = false; }, 900); });
    }
    readTheme(); layout();
  }
  var heroCanvas = document.querySelector('[data-lattice="hero"]');
  var closeCanvas = document.querySelector('[data-lattice="closing"]');
  if (heroCanvas && heroCanvas.getContext) new Lattice(heroCanvas, { pointer: true, confirm: 0.035 });
  if (closeCanvas && closeCanvas.getContext) new Lattice(closeCanvas, { pointer: true, confirm: 0.02, alpha: 0.8, sweep: 9000, rest: 2400 });
  syncToggle();

  /* ---------- Scroll progress driver (IO + rAF, no scroll listeners) ---------- */
  var tracked = new Map(), praf = 0;
  function tick() {
    tracked.forEach(function (fn, el) { fn(el); });
    praf = tracked.size ? requestAnimationFrame(tick) : 0;
  }
  function track(el, fn) {
    new IntersectionObserver(function (es) {
      es.forEach(function (e) {
        if (e.isIntersecting) { tracked.set(el, fn); if (!praf) praf = requestAnimationFrame(tick); }
        else { tracked.delete(el); fn(el); }
      });
    }, { rootMargin: '20% 0px 20% 0px' }).observe(el);
  }
  function pinProgress(el) {
    var r = el.getBoundingClientRect(), span = r.height - innerHeight;
    return span > 0 ? clamp(-r.top / span, 0, 1) : (r.top < 0 ? 1 : 0);
  }

  /* Screenshot wipe */
  var shot = document.querySelector('[data-progress="shot"]');
  var lastShot = -1;
  track(shot, function (el) {
    if (mqReduce.matches) { el.style.setProperty('--p', 1); return; }
    var r = el.getBoundingClientRect();
    var p = clamp((innerHeight - r.top) / (innerHeight * 0.85), 0, 1);
    p = 1 - Math.pow(1 - p, 3);
    if (Math.abs(p - lastShot) > 0.001) { el.style.setProperty('--p', p.toFixed(4)); lastShot = p; }
  });

  /* ---------- Verification gate ---------- */
  var gate = document.querySelector('.gate');
  var seq = gate.querySelector('[data-progress="gate"]');
  var qbig = Array.prototype.slice.call(gate.querySelectorAll('.qbig'));
  var evs = Array.prototype.slice.call(gate.querySelectorAll('[data-ev]'));
  var ticks = Array.prototype.slice.call(gate.querySelectorAll('.tick'));
  var railFill = gate.querySelector('.rail-fill');
  var morph = gate.querySelector('.morph');
  var statusLabel = gate.querySelector('[data-status-label]');
  var confEl = gate.querySelector('[data-confidence]');
  var countEl = gate.querySelector('[data-count]');
  var nextBtn = gate.querySelector('[data-gate-next]');
  var CONF = ['Not yet known', 'Low', 'Low', 'Medium', 'Medium', 'High', 'High', 'High', 'Proven'];
  var LABEL = { potential: 'Unproven', detected: 'Likely', confirmed: 'Proven' };
  var current = -1;
  function statusFor(i) { return i >= 8 ? 'confirmed' : i >= 3 ? 'detected' : 'potential'; }
  function setStep(i) {
    if (i === current) return;
    current = i;
    qbig.forEach(function (q, k) {
      q.classList.toggle('is-active', k === i);
      q.classList.toggle('is-past', k < i);
      if (k === i) q.removeAttribute('aria-hidden'); else q.setAttribute('aria-hidden', 'true');
    });
    evs.forEach(function (ev, k) {
      ev.classList.toggle('is-active', k === i);
      if (k === i) ev.removeAttribute('aria-hidden'); else ev.setAttribute('aria-hidden', 'true');
    });
    var done = i === 8;
    ticks.forEach(function (t, k) {
      t.classList.toggle('is-done', k < i || (done && k === i));
      t.classList.toggle('is-active', k === i && !done);
      if (k === i) t.setAttribute('aria-current', 'step'); else t.removeAttribute('aria-current');
    });
    var st = statusFor(i);
    morph.dataset.state = st;
    statusLabel.textContent = LABEL[st];
    confEl.textContent = CONF[i];
    countEl.textContent = String(i + 1);
    if (!gate.classList.contains('is-pinned')) railFill.style.setProperty('--rail', ((i) / 8).toFixed(4));
    if (nextBtn) nextBtn.hidden = done;
  }
  function gateMode() {
    var pinned = mqDesktop.matches && !mqReduce.matches;
    gate.classList.toggle('is-pinned', pinned);
    if (!pinned) railFill.style.setProperty('--rail', (Math.max(current, 0) / 8).toFixed(4));
  }
  gateMode();
  setStep(0);
  track(seq, function (el) {
    if (!gate.classList.contains('is-pinned')) return;
    var p = pinProgress(el);
    railFill.style.setProperty('--rail', p.toFixed(4));
    setStep(Math.min(8, Math.floor(p * 9 * 0.9999)));
  });
  ticks.forEach(function (t, k) {
    t.addEventListener('click', function () {
      if (gate.classList.contains('is-pinned')) {
        var r = seq.getBoundingClientRect(), span = r.height - innerHeight;
        var top = scrollY + r.top + span * ((k + 0.5) / 9);
        window.scrollTo({ top: top, behavior: mqReduce.matches ? 'auto' : 'smooth' });
      } else {
        setStep(k);
      }
    });
  });
  if (nextBtn) nextBtn.addEventListener('click', function () { setStep(Math.min(current + 1, 8)); });

  /* ---------- Platform horizontal pan ---------- */
  var pan = document.querySelector('.pan');
  var panSeq = pan.querySelector('[data-progress="pan"]');
  var panTrack = pan.querySelector('.pan-track');
  var panLine = pan.querySelector('.pan-line');
  var nodes = Array.prototype.slice.call(pan.querySelectorAll('.node'));
  var panDist = 0, nodeFrac = [];
  function panMode() {
    var pinned = mqDesktop.matches && !mqReduce.matches;
    pan.classList.toggle('is-pinned', pinned);
    if (!pinned) { panSeq.style.height = ''; panTrack.style.transform = ''; nodes.forEach(function (n) { n.classList.add('is-reached'); }); return; }
    panTrack.style.transform = 'translate3d(0,0,0)';
    var w = panTrack.scrollWidth;
    panDist = Math.max(0, w - innerWidth);
    panSeq.style.height = (innerHeight + panDist) + 'px';
    var lineLeft = panTrack.querySelector('.panel--col').offsetLeft;
    panLine.style.left = lineLeft + 'px';
    panLine.style.width = (w - lineLeft) + 'px';
    panLine.style.top = (nodes[0].offsetTop + nodes[0].offsetHeight / 2 - 1) + 'px';
    nodeFrac = nodes.map(function (n) { return (n.parentElement.offsetLeft + n.offsetLeft - lineLeft + 12) / (w - lineLeft); });
  }
  track(panSeq, function (el) {
    if (!pan.classList.contains('is-pinned')) return;
    var p = pinProgress(el);
    panTrack.style.transform = 'translate3d(' + (-p * panDist).toFixed(1) + 'px,0,0)';
    // the line reaches the right edge of the viewport as the track pans
    var reach = clamp((p * panDist + innerWidth * 0.62 - parseFloat(panLine.style.left)) / parseFloat(panLine.style.width), 0, 1);
    panLine.style.setProperty('--draw', reach.toFixed(4));
    nodes.forEach(function (n, k) { n.classList.toggle('is-reached', reach >= nodeFrac[k]); });
  });

  function onLayout() { gateMode(); panMode(); }
  onLayout();
  window.addEventListener('resize', function () { onLayout(); });
  if (mqDesktop.addEventListener) mqDesktop.addEventListener('change', onLayout);
  if (mqReduce.addEventListener) mqReduce.addEventListener('change', onLayout);
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(onLayout);
  window.addEventListener('load', onLayout);
})();
