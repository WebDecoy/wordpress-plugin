/**
 * WebDecoy Bot Scanner for WordPress
 * Client-side bot detection with server-side forwarding to WebDecoy ingest
 *
 * @package WebDecoy
 */

(function() {
  'use strict';
  // BEGIN bounded input timing collector (keep copies identical across browser surfaces).
  function createInputTimingCollector(doc, clock) {
    var keys = 0, inputs = 0, mouse = 0, touch = 0, nonMouse = false;
    var invalid = false, target = null, down = null, previous = null, awaitingInput = false;
    var intervals = [], holds = [], listeners = [], stopped = false;
    function eligible(node) {
      if (!node || !/^(INPUT|TEXTAREA)$/.test(node.tagName)) return false;
      if (node.tagName === 'INPUT' && !/^(text|search)$/.test(node.type || 'text')) return false;
      var autocomplete = node.getAttribute('autocomplete');
      return (!autocomplete || autocomplete === 'off') && !node.disabled && !node.readOnly;
    }
    function listen(name, fn) { doc.addEventListener(name, fn, true); listeners.push([name, fn]); }
    function reset(node) {
      keys = 0; inputs = 0; invalid = false; down = previous = null;
      awaitingInput = false; intervals = []; holds = []; target = node;
    }
    listen('keydown', function(e) {
      if (!eligible(e.target)) { reset(null); return; }
      if (target !== e.target || (keys > 0 && previous === null)) reset(e.target);
      if (keys >= 200) { invalid = true; return; }
      var now = clock();
      if (e.isComposing || e.repeat || e.ctrlKey || e.altKey || e.metaKey || down !== null) invalid = true;
      if (previous !== null) intervals.push(now - previous);
      previous = down = now; awaitingInput = true; keys++;
    });
    listen('keyup', function(e) {
      if (target !== e.target || down === null || keys > 200) return;
      if (holds.length < 200) holds.push(clock() - down);
      down = null;
    });
    listen('input', function(e) {
      if (!eligible(e.target)) return;
      if (target !== e.target) reset(e.target);
      if (inputs < 201) inputs++;
      if (!awaitingInput || e.isComposing || e.inputType !== 'insertText') invalid = true;
      awaitingInput = false;
    });
    listen('paste', function(e) { if (eligible(e.target)) { if (target !== e.target) reset(e.target); invalid = true; } });
    listen('compositionstart', function(e) { if (eligible(e.target)) { if (target !== e.target) reset(e.target); invalid = true; } });
    listen('focusout', function(e) {
      if (target === e.target) {
        if (down !== null || awaitingInput || inputs !== keys) invalid = true;
        down = previous = null;
      }
    });
    listen('mousemove', function() { mouse = Math.min(mouse + 1, 1000000); });
    listen('touchstart', function() { touch = Math.min(touch + 1, 200); });
    listen('pointerdown', function(e) { if (e.pointerType !== 'mouse') nonMouse = true; });
    function summary(values) {
      if (!values.length) return { samples: 0, mean: 0, variance: 0, min: 0, max: 0 };
      var mean = values.reduce(function(a, b) { return a + b; }, 0) / values.length;
      return { samples: values.length, mean: mean,
        variance: values.reduce(function(a, b) { return a + (b - mean) * (b - mean); }, 0) / values.length,
        min: Math.min.apply(null, values), max: Math.max.apply(null, values) };
    }
    return {
      snapshot: function() {
        return { behavioral: { totalPoints: mouse, touchEvents: touch, pointerHasNonMouseType: nonMouse,
          inputForensics: { keyTiming: { version: invalid ? 0 : 1, keydowns: keys,
            intervals: summary(intervals), holds: summary(holds) } } },
          formAnalysis: { typing: { inputEvents: inputs, pasteEvents: 0, pasteInputs: 0,
            inputsWithoutKeys: 0, inputsWithoutInputType: 0 } } };
      },
      stop: function() { if (!stopped) listeners.forEach(function(item) { doc.removeEventListener(item[0], item[1], true); }); stopped = true; }
    };
  }
  // END bounded input timing collector.


  // Configuration injected by WordPress (via wp_localize_script)
  if (typeof webdecoyScanner === 'undefined') {
    console.warn('[WebDecoy] Scanner configuration not found');
    return;
  }

  const config = webdecoyScanner;

  if (!config.enabled) {
    return;
  }

  // A bounded, content-free interaction summary. The hosted ingest service
  // independently closes these windows into an observe-only actor timeline.
  function createActionWindowCollector(doc, win, clock) {
    var VERSION = 1, QUANTUM_MS = 250, MAX_WINDOWS = 48, MAX_BYTES = 8192;
    var started = clock(), windows = [], listeners = [], stopped = false, truncated = false;
    var pointerMoves = [], keysDown = {}, lastScroll = null, pointerX = null, pointerY = null;
    var excludedKeys = { Shift: true, Control: true, Alt: true, Meta: true,
      CapsLock: true, NumLock: true, ScrollLock: true };
    function listen(name, fn) { doc.addEventListener(name, fn, true); listeners.push([name, fn]); }
    function family(list, value) { if (list.indexOf(value) === -1 && list.length < 4) list.push(value); }
    function action(kind, now, mergeWithin) {
      var item = windows.length ? windows[windows.length - 1] : null;
      if (mergeWithin > 0 && item && item.kind === kind && now - item.lastAt <= mergeWithin) {
        item.lastAt = now;
        return item;
      }
      if (windows.length >= MAX_WINDOWS) { truncated = true; return null; }
      item = { t: Math.min(65535, Math.max(0, Math.floor((now - started) / QUANTUM_MS))),
        kind: kind, events: 0, firstAt: now, lastAt: now, holds: [],
        humanEvidenceFamilies: [], agentEvidenceFamilies: [] };
      windows.push(item);
      return item;
    }
    listen('pointermove', function(e) {
      var now = clock(), coalesced = 1, zeroMovement = false;
      if (e.pointerType !== 'touch' && typeof e.getCoalescedEvents === 'function') {
        try { var values = e.getCoalescedEvents(); coalesced = values && values.length ? values.length : 1; }
        catch (_err) { coalesced = 1; }
      }
      if (e.pointerType !== 'touch' && pointerX !== null &&
          (e.clientX !== pointerX || e.clientY !== pointerY) &&
          (Number(e.movementX) || 0) === 0 && (Number(e.movementY) || 0) === 0) zeroMovement = true;
      pointerMoves.push({ at: now, coalesced: coalesced, zeroMovement: zeroMovement });
      if (pointerMoves.length > 16) pointerMoves.shift();
      pointerX = Number(e.clientX) || 0; pointerY = Number(e.clientY) || 0;
    });
    listen('pointerdown', function(e) {
      var now = clock(), x = Number(e.clientX) || 0, y = Number(e.clientY) || 0;
      var teleport = pointerX !== null && Math.hypot(x - pointerX, y - pointerY) > 150;
      var item = action('click', now, 0);
      if (!item) return;
      item.events = 1;
      var recent = pointerMoves.filter(function(move) { return now >= move.at && now - move.at <= 1000; });
      if (recent.length >= 3 && recent[recent.length - 1].at - recent[0].at >= 32 &&
          recent.some(function(move) { return move.coalesced > 1; }) &&
          !recent.some(function(move) { return move.zeroMovement; })) family(item.humanEvidenceFamilies, 'pointer_path');
      var last = recent.length ? recent[recent.length - 1] : null;
      if (teleport || (last && now - last.at <= 50 && last.coalesced <= 1 && last.zeroMovement)) {
        family(item.agentEvidenceFamilies, 'pointer_provenance');
      }
      pointerMoves = []; pointerX = x; pointerY = y;
    });
    listen('keydown', function(e) {
      var now = clock();
      if (e.repeat || excludedKeys[e.key]) return;
      var id = e.code || e.key;
      if (!id) return;
      var item = action('key', now, 1000);
      if (!item) return;
      item.events = Math.min(255, item.events + 1);
      keysDown[id] = { at: now, item: item };
    });
    listen('keyup', function(e) {
      var id = e.code || e.key, press = keysDown[id];
      if (!press) return;
      delete keysDown[id];
      var hold = clock() - press.at;
      if (hold > 0 && hold < 2000 && press.item.holds.length < 16) press.item.holds.push(hold);
    });
    listen('scroll', function() {
      var now = clock(), x = Number(win.scrollX) || 0, y = Number(win.scrollY) || 0;
      var item = action('scroll', now, 250);
      if (!item) return;
      item.events = Math.min(255, item.events + 1);
      var step = lastScroll ? Math.abs(x - lastScroll.x) + Math.abs(y - lastScroll.y) : 0;
      item.maxStep = Math.max(item.maxStep || 0, step);
      lastScroll = { x: x, y: y };
    });
    ['touchstart', 'touchmove', 'touchend'].forEach(function(name) {
      listen(name, function(e) {
        var touches = e.touches && e.touches.length ? e.touches : e.changedTouches;
        if (!touches || !touches.length) return;
        var now = clock(), touch = touches[0], item = action('touch', now, e.type === 'touchstart' ? 0 : 750);
        if (!item) return;
        item.events = Math.min(255, item.events + 1);
        var force = typeof touch.force === 'number' ? touch.force : 0;
        var radius = Math.max(typeof touch.radiusX === 'number' ? touch.radiusX : 0,
          typeof touch.radiusY === 'number' ? touch.radiusY : 0);
        item.forceMin = Math.min(item.forceMin === undefined ? force : item.forceMin, force);
        item.forceMax = Math.max(item.forceMax === undefined ? force : item.forceMax, force);
        item.radiusMin = Math.min(item.radiusMin === undefined ? radius : item.radiusMin, radius);
        item.radiusMax = Math.max(item.radiusMax === undefined ? radius : item.radiusMax, radius);
        item.multiTouch = item.multiTouch || Boolean(e.touches && e.touches.length > 1);
      });
    });
    function boundedSnapshot() {
      var closed = windows.map(function(item) {
        if (item.kind === 'key' && item.holds.length >= 3) {
          var plausible = item.holds.filter(function(hold) { return hold >= 20 && hold <= 500; });
          var range = Math.max.apply(null, item.holds) - Math.min.apply(null, item.holds);
          if (plausible.length >= 2 && range >= 5) family(item.humanEvidenceFamilies, 'typing_cadence');
          if (item.holds.every(function(hold) { return hold <= 5; })) family(item.agentEvidenceFamilies, 'typing_cadence');
        }
        if (item.kind === 'scroll') {
          if (item.events >= 3 && item.lastAt - item.firstAt >= 32) family(item.humanEvidenceFamilies, 'scroll_behavior');
          else if (item.events === 1 && (item.maxStep || 0) >= 300) family(item.agentEvidenceFamilies, 'scroll_behavior');
        }
        if (item.kind === 'touch' && item.events >= 3 &&
            (item.multiTouch || item.forceMax - item.forceMin > 0.05 || item.radiusMax - item.radiusMin > 1)) {
          family(item.humanEvidenceFamilies, 'touch_provenance');
        }
        return { t: item.t, kind: item.kind, events: item.events,
          humanEvidenceFamilies: item.humanEvidenceFamilies.slice().sort(),
          agentEvidenceFamilies: item.agentEvidenceFamilies.slice().sort() };
      });
      var value = { version: VERSION, quantumMs: QUANTUM_MS, maxWindows: MAX_WINDOWS,
        truncated: truncated, windows: closed };
      while (JSON.stringify(value).length > MAX_BYTES && value.windows.length) {
        value.windows.pop(); value.truncated = true;
      }
      return value;
    }
    return {
      snapshot: boundedSnapshot,
      stop: function() {
        if (!stopped) listeners.forEach(function(item) { doc.removeEventListener(item[0], item[1], true); });
        stopped = true; pointerMoves = []; keysDown = {};
      }
    };
  }

  var actionWindowCollector = null;
  var handoffObservationSent = false;
  var inputTimingObservationSent = false;

  function collectInputEvidence() {
    var evidence = inputTimingCollector ? inputTimingCollector.snapshot() : { behavioral: { inputForensics: {} } };
    if (actionWindowCollector) {
      evidence.behavioral.actionWindows = actionWindowCollector.snapshot();
    }
    return evidence;
  }

  function hasPotentialHandoff(actionWindows) {
    var previous = 'unknown';
    return actionWindows.windows.some(function(window) {
      var human = window.humanEvidenceFamilies.length > 0;
      var agent = window.agentEvidenceFamilies.length > 0;
      var actor = human === agent ? 'unknown' : (human ? 'human' : 'agent');
      var changed = previous !== 'unknown' && actor !== 'unknown' && previous !== actor;
      previous = actor;
      return changed;
    });
  }

  function hasInputTimingEvidence(evidence) {
    var timing = evidence && evidence.behavioral && evidence.behavioral.inputForensics &&
      evidence.behavioral.inputForensics.keyTiming;
    return Boolean(timing && timing.keydowns > 0);
  }

  /**
   * Detects if browser is running under webdriver protocol
   */
  function detectWebdriver() {
    try {
      return navigator.webdriver === true;
    } catch (e) {
      return false;
    }
  }

  /**
   * Stealth-browser (F1) detection: native functions patched to hide automation.
   *
   * A real, unmodified browser never rewrites its own native functions. Stealth
   * tooling (puppeteer-extra-stealth, botasaurus, etc.) patches them to spoof
   * away fingerprint tells — but the patch itself is detectable: a patched
   * function's toString() no longer reports "[native code]". This catches the
   * exact class of scraper that defeats conventional fingerprinting.
   *
   * Signals are split by false-positive risk:
   *   - strong: near-zero FP. A patched Function.prototype.toString or a
   *     modified navigator.webdriver getter is an automation signature.
   *   - weak:   privacy extensions (canvas/WebGL blockers) legitimately patch
   *     some of these, so they're reported but scored gently, never decisive
   *     on their own.
   */
  function detectLies() {
    var strong = [];
    var weak = [];

    function isPatched(fn) {
      try {
        return typeof fn === 'function' && fn.toString().indexOf('[native code]') === -1;
      } catch (e) {
        return false;
      }
    }

    try {
      // Function.prototype.toString itself patched → stealth plugins do this to
      // hide their other patches. Extremely strong tell.
      if (isPatched(Function.prototype.toString)) {
        strong.push('Function.prototype.toString');
      }

      // navigator.webdriver getter replaced with a non-native function → the
      // browser is actively lying about being automated.
      try {
        var desc = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(navigator), 'webdriver') ||
          Object.getOwnPropertyDescriptor(navigator, 'webdriver');
        if (desc && typeof desc.get === 'function' &&
          desc.get.toString().indexOf('[native code]') === -1) {
          strong.push('navigator.webdriver getter');
        }
      } catch (e) { /* ignore */ }

      // Weak: real privacy tooling patches some of these.
      if (navigator.permissions && isPatched(navigator.permissions.query)) {
        weak.push('navigator.permissions.query');
      }
      if (window.Notification && isPatched(window.Notification.requestPermission)) {
        weak.push('Notification.requestPermission');
      }
      if (window.HTMLCanvasElement && isPatched(window.HTMLCanvasElement.prototype.toDataURL)) {
        weak.push('HTMLCanvasElement.toDataURL');
      }
      if (window.WebGLRenderingContext && isPatched(window.WebGLRenderingContext.prototype.getParameter)) {
        weak.push('WebGLRenderingContext.getParameter');
      }
      if (navigator.mediaDevices && isPatched(navigator.mediaDevices.enumerateDevices)) {
        weak.push('mediaDevices.enumerateDevices');
      }
    } catch (e) {
      return { detected: false, strong: [], weak: [], signals: [] };
    }

    return {
      detected: strong.length > 0 || weak.length > 0,
      strong: strong,
      weak: weak,
      signals: strong.concat(weak)
    };
  }

  /**
   * Detects headless browser indicators
   */
  function detectHeadless() {
    const headlessIndicators = [
      // Chrome/Chromium headless
      /HeadlessChrome/.test(navigator.userAgent),

      // Firefox headless
      /firefox/.test(navigator.userAgent.toLowerCase()) &&
      !window.mozInnerScreenX && !window.mozInnerScreenY,

      // Missing chrome object in headless mode (only check for Chrome user agents)
      /chrome/i.test(navigator.userAgent) && !(window.chrome && window.chrome.webstore),

      // Phantom JS
      /PhantomJS/.test(navigator.userAgent),

      // Check for headless-specific navigator properties
      navigator.vendor === '' && navigator.userAgent.includes('Headless'),
    ];

    return headlessIndicators.some(function(indicator) { return indicator === true; });
  }

  /**
   * Detects Chrome object inconsistencies that stealth plugins often miss
   * Updated to remove deprecated chrome.csi() and chrome.loadTimes() checks
   */
  function detectChromeInconsistency() {
    try {
      if (!/Chrome/.test(navigator.userAgent)) {
        return { detected: false, signals: [] };
      }

      var signals = [];

      // Check for missing chrome object entirely
      if (!window.chrome) {
        signals.push('no_chrome_object');
      } else {
        // NOTE: chrome.runtime absence intentionally NOT flagged — genuine Chrome on
        // ordinary pages frequently lacks chrome.runtime, so it is a false positive.

        // chrome.app check - should exist in Chrome
        if (window.chrome.app && typeof window.chrome.app.isInstalled !== 'undefined') {
          if (typeof window.chrome.app.isInstalled !== 'boolean') {
            signals.push('invalid_chrome_app');
          }
        }

        // Check chrome.webstore existence (removed in Chrome 88+ from normal pages,
        // but presence in headless mode is suspicious)
        // Note: We only flag if it exists AND has unusual properties
      }

      // Check error stack trace format - Chrome has specific format
      try {
        throw new Error('test');
      } catch (e) {
        if (e.stack && !/at .+:\d+:\d+/.test(e.stack)) {
          signals.push('non_chrome_stack_trace');
        }
      }

      // Check Performance API - modern and reliable
      if (window.performance && window.performance.memory) {
        // Chrome exposes performance.memory
        if (typeof window.performance.memory.jsHeapSizeLimit !== 'number') {
          signals.push('invalid_performance_memory');
        }
      } else if (/Chrome/.test(navigator.userAgent) && !navigator.userAgent.includes('Edge')) {
        // Chrome should have performance.memory (except some contexts)
        // Only flag in main window context
        if (window === window.top) {
          signals.push('missing_performance_memory');
        }
      }

      // Check navigator.permissions API behavior
      if (navigator.permissions && typeof navigator.permissions.query === 'function') {
        // Headless browsers may have broken permissions API
        try {
          var permissionDescriptor = Object.getOwnPropertyDescriptor(navigator, 'permissions');
          if (permissionDescriptor && permissionDescriptor.get &&
              permissionDescriptor.get.toString().includes('native code') === false) {
            signals.push('modified_permissions_api');
          }
        } catch (e) {}
      }

      // Check for Puppeteer/Playwright specific properties
      if (window.cdc_adoQpoasnfa76pfcZLmcfl_Array ||
          window.cdc_adoQpoasnfa76pfcZLmcfl_Promise ||
          window.cdc_adoQpoasnfa76pfcZLmcfl_Symbol) {
        signals.push('chrome_devtools_protocol');
      }

      // Check navigator.languages consistency
      if (navigator.languages && navigator.languages.length === 0) {
        signals.push('empty_languages_array');
      }

      // Check for overridden native functions
      try {
        if (navigator.plugins.toString() !== '[object PluginArray]') {
          signals.push('modified_plugins_array');
        }
      } catch (e) {}

      return {
        detected: signals.length > 0,
        signals: signals
      };
    } catch (e) {
      return { detected: false, signals: [] };
    }
  }

  /**
   * Detects Permission API inconsistencies
   */
  function detectPermissionInconsistency() {
    return new Promise(function(resolve) {
      try {
        if (!navigator.permissions || typeof navigator.permissions.query !== 'function') {
          resolve({ detected: false, signals: [] });
          return;
        }

        var signals = [];

        navigator.permissions.query({ name: 'notifications' })
          .then(function(result) {
            if (result.state === 'denied' && typeof Notification !== 'undefined') {
              if (Notification.permission !== 'denied') {
                signals.push('permission_notification_mismatch');
              }
            }

            if (result.state === 'prompt') {
              try {
                if (typeof Notification !== 'undefined' && Notification.permission === 'denied') {
                  signals.push('notification_permission_inconsistent');
                }
              } catch (e) {}
            }

            resolve({
              detected: signals.length > 0,
              signals: signals
            });
          })
          .catch(function() {
            signals.push('permissions_api_failed');
            resolve({
              detected: signals.length > 0,
              signals: signals
            });
          });
      } catch (e) {
        resolve({ detected: false, signals: [] });
      }
    });
  }

  /**
   * Detects iframe anomalies
   */
  function detectIframeAnomaly() {
    try {
      if (!/Chrome/.test(navigator.userAgent)) {
        return { detected: false, signals: [] };
      }

      var signals = [];
      var iframe = document.createElement('iframe');
      iframe.style.display = 'none';
      document.body.appendChild(iframe);

      try {
        var iframeWindow = iframe.contentWindow;

        if (!iframeWindow.chrome) {
          signals.push('iframe_no_chrome');
        } else if (iframeWindow.chrome && Object.keys(iframeWindow.chrome).length === 0) {
          signals.push('iframe_empty_chrome');
        }

        if (iframeWindow.navigator && iframeWindow.navigator.webdriver !== navigator.webdriver) {
          signals.push('iframe_webdriver_mismatch');
        }

        if (iframeWindow.navigator && iframeWindow.navigator.plugins) {
          if (iframeWindow.navigator.plugins.length !== navigator.plugins.length) {
            signals.push('iframe_plugins_mismatch');
          }
        }
      } finally {
        document.body.removeChild(iframe);
      }

      return {
        detected: signals.length > 0,
        signals: signals
      };
    } catch (e) {
      return { detected: false, signals: [] };
    }
  }

  /**
   * Detects unrealistically fast API timing (headless browsers)
   */
  function detectAPITiming() {
    try {
      var signals = [];

      // Test 1: DOM manipulation timing
      var start1 = performance.now();
      var div = document.createElement('div');
      div.style.width = '100px';
      div.style.height = '100px';
      div.style.position = 'absolute';
      div.style.left = '-9999px';
      document.body.appendChild(div);

      void div.getBoundingClientRect();
      void div.offsetHeight;

      document.body.removeChild(div);
      var duration1 = performance.now() - start1;

      if (duration1 < 0.01) {
        signals.push('dom_timing_too_fast');
      }

      // Test 2: Canvas rendering timing
      var start2 = performance.now();
      var canvas = document.createElement('canvas');
      canvas.width = 200;
      canvas.height = 200;
      var ctx = canvas.getContext('2d');
      if (ctx) {
        ctx.fillStyle = '#ff0000';
        ctx.fillRect(0, 0, 200, 200);
        ctx.fillStyle = '#00ff00';
        for (var i = 0; i < 50; i++) {
          ctx.fillRect(i * 4, i * 4, 10, 10);
        }
        void canvas.toDataURL();
      }
      var duration2 = performance.now() - start2;

      if (duration2 < 0.1) {
        signals.push('canvas_timing_too_fast');
      }

      // Test 3: Performance.now() precision
      var times = [];
      for (var j = 0; j < 100; j++) {
        times.push(performance.now());
      }

      var uniqueTimes = [];
      times.forEach(function(t) {
        var mod = t % 1;
        if (uniqueTimes.indexOf(mod) === -1) {
          uniqueTimes.push(mod);
        }
      });
      if (uniqueTimes.length > 90) {
        signals.push('timing_precision_suspicious');
      }

      return {
        detected: signals.length > 0,
        signals: signals,
        timing: {
          domOperation: duration1,
          canvasOperation: duration2
        }
      };
    } catch (e) {
      return { detected: false, signals: [] };
    }
  }

  /**
   * Detects automation frameworks
   */
  function detectAutomationFramework() {
    var frameworks = {
      puppeteer: function() { return navigator.webdriver || '__puppeteer' in window || navigator.userAgent.indexOf('Headless') !== -1; },
      playwright: function() { return '__playwright' in window || navigator.userAgent.indexOf('Playwright') !== -1; },
      selenium: function() { return '__webdriver_evaluate' in window || '__driver_evaluate' in window || '__webdrivereval' in window; },
      nightmare: function() { return '__nightmare' in window; },
      phantom: function() { return /PhantomJS/.test(navigator.userAgent); },
      watir: function() { return '__watir' in window; },
      chromedp: function() { return navigator.userAgent.indexOf('ChromeHeadless') !== -1; },
      cypress: function() { return '__cypress' in window || window.cy !== undefined; },
      protractor: function() { return '__protractor' in window; },
      jsdom: function() { return navigator.userAgent.indexOf('jsdom') !== -1; },
      testcafe: function() { return '__testcafe' in window || navigator.userAgent.indexOf('TestCafe') !== -1; },
      casperjs: function() { return /CasperJS/.test(navigator.userAgent); },
      zombie: function() { return navigator.userAgent.indexOf('Zombie') !== -1; }
    };

    for (var framework in frameworks) {
      try {
        if (frameworks[framework]()) {
          return framework;
        }
      } catch (e) {}
    }

    return null;
  }

  /**
   * Detects missing browser headers
   */
  function detectMissingHeaders() {
    var missing = [];

    try {
      // Note: navigator.plugins is deprecated in modern browsers and returns empty array
      // So we no longer check for no_plugins - it creates false positives
      if (!navigator.language && !navigator.userLanguage) {
        missing.push('no_language');
      }
      if (!navigator.userAgent) {
        missing.push('no_user_agent');
      }
    } catch (e) {}

    return missing;
  }

  /**
   * Detects AI/ML crawlers and known bots
   */
  function detectAICrawler() {
    var userAgent = navigator.userAgent.toLowerCase();

    var crawlers = {
      'GPTBot': /gptbot/i,
      'ClaudeBot': /claudebot/i,
      'PerplexityBot': /perplexitybot/i,
      'CCBot': /ccbot/i,
      'OAI-SearchBot': /oai-searchbot/i,
      'anthropic-ai': /anthropic-ai/i,
      'Googlebot': /googlebot/i,
      'Bingbot': /bingbot/i,
      'Slurp': /slurp/i,
      'DuckDuckBot': /duckduckbot/i,
      'Baiduspider': /baiduspider/i,
      'YandexBot': /yandexbot/i,
      'AppleBot': /applebot/i,
      'Facebookexternalhit': /facebookexternalhit/i,
      'Twitterbot': /twitterbot/i,
      'LinkedInBot': /linkedinbot/i,
      'WhatsApp': /whatsapp/i,
      'Slack': /slackbot|slack-imgproxy/i,
      'Telegram': /telegrambot/i,
      'Semrush': /semrushbot|semrush/i,
      'Ahrefs': /ahrefs|ahrefsbot/i,
      'MJ12bot': /mj12bot/i,
      'Scrapy': /scrapy/i,
      'Curl': /curl/i,
      'Wget': /wget/i,
      'Python-Requests': /python-requests/i
    };

    for (var crawler in crawlers) {
      if (crawlers[crawler].test(userAgent)) {
        return crawler;
      }
    }

    return null;
  }

  /**
   * Detects WebRTC IP leak - can reveal real IP even when using VPN
   * Returns a promise that resolves with the detected IPs
   */
  function detectWebRTCIP() {
    return new Promise(function(resolve) {
      try {
        // Check if WebRTC is available
        var RTCPeerConnection = window.RTCPeerConnection ||
                                 window.webkitRTCPeerConnection ||
                                 window.mozRTCPeerConnection;

        if (!RTCPeerConnection) {
          resolve({ available: false, ips: [] });
          return;
        }

        var ips = [];
        var ipRegex = /([0-9]{1,3}(\.[0-9]{1,3}){3}|[a-f0-9]{1,4}(:[a-f0-9]{1,4}){7})/gi;

        // Create a peer connection with STUN servers
        var pc = new RTCPeerConnection({
          iceServers: [
            { urls: 'stun:stun.l.google.com:19302' },
            { urls: 'stun:stun1.l.google.com:19302' }
          ]
        });

        // Create a data channel to trigger ICE gathering
        pc.createDataChannel('');

        // Listen for ICE candidates
        pc.onicecandidate = function(event) {
          if (!event || !event.candidate || !event.candidate.candidate) {
            return;
          }

          var candidate = event.candidate.candidate;
          var matches = candidate.match(ipRegex);

          if (matches) {
            for (var i = 0; i < matches.length; i++) {
              var ip = matches[i];
              // Skip local/private IPs for VPN detection
              if (!isPrivateIP(ip) && ips.indexOf(ip) === -1) {
                ips.push(ip);
              }
            }
          }
        };

        // Create offer to start ICE gathering
        pc.createOffer()
          .then(function(offer) {
            return pc.setLocalDescription(offer);
          })
          .catch(function() {
            // Silently fail
          });

        // Wait for ICE gathering to complete (with timeout)
        setTimeout(function() {
          pc.close();
          resolve({
            available: true,
            ips: ips,
            // Return the first public IP found (most likely the real IP)
            publicIP: ips.length > 0 ? ips[0] : null
          });
        }, 1000); // 1 second timeout for ICE gathering

      } catch (e) {
        resolve({ available: false, ips: [], error: e.message });
      }
    });
  }

  /**
   * Checks if an IP is private/local
   */
  function isPrivateIP(ip) {
    // IPv4 private ranges
    if (/^10\./.test(ip)) return true;
    if (/^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(ip)) return true;
    if (/^192\.168\./.test(ip)) return true;
    if (/^127\./.test(ip)) return true;
    if (/^169\.254\./.test(ip)) return true;
    if (/^0\./.test(ip)) return true;

    // IPv6 private/local
    if (/^::1$/.test(ip)) return true;
    if (/^fe80:/i.test(ip)) return true;
    if (/^fc00:/i.test(ip)) return true;
    if (/^fd00:/i.test(ip)) return true;

    return false;
  }

  /**
   * Collects browser fingerprint data
   */
  function collectFingerprint() {
    var fp = {
      userAgent: navigator.userAgent,
      language: navigator.language,
      languages: navigator.languages ? Array.prototype.slice.call(navigator.languages) : [navigator.language],
      platform: navigator.platform,
      hardwareConcurrency: navigator.hardwareConcurrency,
      deviceMemory: navigator.deviceMemory,
      maxTouchPoints: navigator.maxTouchPoints,
      vendor: navigator.vendor,
      plugins: navigator.plugins ? Array.prototype.slice.call(navigator.plugins).map(function(p) { return p.name; }) : [],
      doNotTrack: navigator.doNotTrack,
      cookieEnabled: navigator.cookieEnabled,
      timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
      screenResolution: {
        width: window.screen.width,
        height: window.screen.height,
        colorDepth: window.screen.colorDepth,
        pixelDepth: window.screen.pixelDepth
      },
      webGL: (function() {
        try {
          var canvas = document.createElement('canvas');
          var gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
          return gl ? gl.getParameter(gl.VERSION) : null;
        } catch (e) {
          return null;
        }
      })(),
      canvas: (function() {
        try {
          var canvas = document.createElement('canvas');
          return canvas.toDataURL() !== 'data:,';
        } catch (e) {
          return false;
        }
      })(),
      localStorage: (function() {
        try {
          var test = '__test__';
          localStorage.setItem(test, test);
          localStorage.removeItem(test);
          return true;
        } catch (e) {
          return false;
        }
      })(),
      sessionStorage: (function() {
        try {
          var test = '__test__';
          sessionStorage.setItem(test, test);
          sessionStorage.removeItem(test);
          return true;
        } catch (e) {
          return false;
        }
      })(),
      indexedDB: typeof indexedDB !== 'undefined',
      openDatabase: typeof openDatabase !== 'undefined'
    };

    return fp;
  }

  /**
   * Calculates client-side threat score (0-100)
   */
  function calculateScore(signals) {
    var score = 0;

    if (signals.webdriver) score += 40;
    if (signals.headless) score += 25;
    if (signals.automationFramework) score += 35;
    if (signals.aiBot) score += 50;
    if (signals.missingHeaders.length > 0) {
      score += Math.min(signals.missingHeaders.length * 2, 10);
    }
    if (signals.honeypotTriggered) score += 60;

    if (signals.chromeInconsistency && signals.chromeInconsistency.detected) {
      score += Math.min(signals.chromeInconsistency.signals.length * 10, 30);
    }
    if (signals.permissionInconsistency && signals.permissionInconsistency.detected) {
      score += 20;
    }
    if (signals.iframeAnomaly && signals.iframeAnomaly.detected) {
      score += 25;
    }
    if (signals.apiTiming && signals.apiTiming.detected) {
      score += Math.min(signals.apiTiming.signals.length * 15, 30);
    }

    // Stealth-browser (F1): patched native functions. The single strongest bot
    // signal. Strong tells are near-certain automation; weak tells (which real
    // privacy extensions can trigger) are scored gently so they never block a
    // legitimate user on their own.
    if (signals.lieDetection && signals.lieDetection.detected) {
      var strongCount = signals.lieDetection.strong.length;
      var weakCount = signals.lieDetection.weak.length;
      if (strongCount > 0) {
        score += Math.min(70 + (strongCount - 1) * 12 + weakCount * 3, 97);
      } else if (weakCount >= 2) {
        score += Math.min(20 + weakCount * 5, 40);
      }
      // A single weak tell alone contributes nothing (likely a privacy tool).
    }

    // Behavioral analysis scoring
    if (signals.behavioral && signals.behavioral.detected) {
      var behavioralSignals = signals.behavioral.signals;
      for (var i = 0; i < behavioralSignals.length; i++) {
        var sig = behavioralSignals[i];
        switch (sig) {
          case 'instant_interaction':
            score += 15;
            break;
          case 'clicks_without_mouse_movement':
            score += 20;
            break;
          case 'robotic_mouse_movement':
            score += 25;
            break;
          case 'rapid_clicking':
            score += 20;
            break;
          case 'robotic_scrolling':
            score += 20;
            break;
          case 'instant_page_load':
            score += 10;
            break;
          case 'suspicious_direct_navigation':
            score += 10;
            break;
          case 'no_interaction_5s':
            // This alone isn't highly suspicious, but combined with other signals
            score += 5;
            break;
          default:
            score += 10;
        }
      }
    }

    return Math.min(score, 100);
  }

  /**
   * Checks for honeypot field triggers
   */
  function checkHoneypot() {
    // Check for WordPress honeypot fields injected by WebDecoy
    var honeypotSelectors = [
      'input.webdecoy-hp-wrap input',
      'input[name^="webdecoy_hp_"]',
      'input[style*="display: none"]',
      'input[style*="visibility: hidden"]',
      '.webdecoy-hp-wrap input'
    ];

    for (var i = 0; i < honeypotSelectors.length; i++) {
      var fields = document.querySelectorAll(honeypotSelectors[i]);
      for (var j = 0; j < fields.length; j++) {
        if (fields[j].value && fields[j].value.trim() !== '') {
          return true;
        }
      }
    }

    return false;
  }

  var detectionSent = false;

  /**
   * Behavioral analysis state
   */
  var behavioralState = {
    pageLoadTime: Date.now(),
    firstInteractionTime: null,
    mouseMovements: [],
    scrollEvents: [],
    keyPresses: 0,
    clicks: 0,
    focusChanges: 0,
    touchEvents: 0,
    rapidClicks: [],
    lastMousePos: null,
    straightLineMovements: 0,
    totalMouseMovements: 0
  };

  /**
   * Tracks mouse movements for behavioral analysis
   */
  function trackMouseMovement(e) {
    var now = Date.now();
    if (!behavioralState.firstInteractionTime) {
      behavioralState.firstInteractionTime = now;
    }

    var pos = { x: e.clientX, y: e.clientY, t: now };

    // Check for straight-line movements (bot behavior)
    if (behavioralState.lastMousePos && behavioralState.mouseMovements.length > 2) {
      var prev = behavioralState.lastMousePos;
      var prevPrev = behavioralState.mouseMovements[behavioralState.mouseMovements.length - 2];

      if (prevPrev) {
        // Calculate angle consistency (bots often move in perfectly straight lines)
        var angle1 = Math.atan2(prev.y - prevPrev.y, prev.x - prevPrev.x);
        var angle2 = Math.atan2(pos.y - prev.y, pos.x - prev.x);
        var angleDiff = Math.abs(angle1 - angle2);

        if (angleDiff < 0.01 && angleDiff !== 0) {
          behavioralState.straightLineMovements++;
        }
      }
    }

    behavioralState.lastMousePos = pos;
    behavioralState.totalMouseMovements++;

    // Store limited history
    if (behavioralState.mouseMovements.length < 100) {
      behavioralState.mouseMovements.push(pos);
    }
  }

  /**
   * Tracks scroll events
   */
  function trackScroll() {
    var now = Date.now();
    if (!behavioralState.firstInteractionTime) {
      behavioralState.firstInteractionTime = now;
    }

    behavioralState.scrollEvents.push({
      y: window.scrollY,
      t: now
    });

    // Keep limited history
    if (behavioralState.scrollEvents.length > 50) {
      behavioralState.scrollEvents.shift();
    }
  }

  /**
   * Tracks click events
   */
  function trackClick(e) {
    var now = Date.now();
    if (!behavioralState.firstInteractionTime) {
      behavioralState.firstInteractionTime = now;
    }

    behavioralState.clicks++;
    behavioralState.rapidClicks.push(now);

    // Keep only recent clicks (last 5 seconds)
    behavioralState.rapidClicks = behavioralState.rapidClicks.filter(function(t) {
      return now - t < 5000;
    });
  }

  /**
   * Tracks keyboard events
   */
  function trackKeyPress() {
    if (!behavioralState.firstInteractionTime) {
      behavioralState.firstInteractionTime = Date.now();
    }
    behavioralState.keyPresses++;
  }

  /**
   * Tracks focus changes
   */
  function trackFocusChange() {
    behavioralState.focusChanges++;
  }

  /**
   * Tracks touch events (mobile)
   */
  function trackTouch() {
    if (!behavioralState.firstInteractionTime) {
      behavioralState.firstInteractionTime = Date.now();
    }
    behavioralState.touchEvents++;
  }

  /**
   * Analyzes behavioral patterns for bot signals
   */
  function analyzeBehavior() {
    var signals = [];
    var now = Date.now();
    var timeOnPage = now - behavioralState.pageLoadTime;

    // 1. No interaction after sufficient time on page (suspicious for non-bots)
    if (timeOnPage > 5000 && !behavioralState.firstInteractionTime) {
      signals.push('no_interaction_5s');
    }

    // 2. Instant interaction (bots often interact immediately)
    if (behavioralState.firstInteractionTime) {
      var timeToFirstInteraction = behavioralState.firstInteractionTime - behavioralState.pageLoadTime;
      if (timeToFirstInteraction < 100) {
        signals.push('instant_interaction');
      }
    }

    // 3. No mouse movements at all (suspicious for desktop with clicks)
    if (behavioralState.clicks > 0 && behavioralState.totalMouseMovements === 0) {
      if (navigator.maxTouchPoints === 0) { // Not a touch device
        signals.push('clicks_without_mouse_movement');
      }
    }

    // 4. Too many straight-line mouse movements (bot behavior)
    if (behavioralState.totalMouseMovements > 20) {
      var straightLineRatio = behavioralState.straightLineMovements / behavioralState.totalMouseMovements;
      if (straightLineRatio > 0.5) {
        signals.push('robotic_mouse_movement');
      }
    }

    // 5. Rapid clicking (click spam)
    if (behavioralState.rapidClicks.length >= 10) {
      // 10+ clicks in 5 seconds
      signals.push('rapid_clicking');
    }

    // 6. Inhuman scroll patterns
    if (behavioralState.scrollEvents.length >= 3) {
      var scrollDeltas = [];
      for (var i = 1; i < behavioralState.scrollEvents.length; i++) {
        var delta = behavioralState.scrollEvents[i].y - behavioralState.scrollEvents[i - 1].y;
        var timeDelta = behavioralState.scrollEvents[i].t - behavioralState.scrollEvents[i - 1].t;
        if (timeDelta > 0) {
          scrollDeltas.push(Math.abs(delta / timeDelta)); // Scroll velocity
        }
      }

      // Check for perfectly consistent scroll velocity (bot behavior)
      if (scrollDeltas.length >= 3) {
        var avgVelocity = scrollDeltas.reduce(function(a, b) { return a + b; }, 0) / scrollDeltas.length;
        var variance = scrollDeltas.reduce(function(sum, v) {
          return sum + Math.pow(v - avgVelocity, 2);
        }, 0) / scrollDeltas.length;

        if (variance < 0.001 && avgVelocity > 0) {
          signals.push('robotic_scrolling');
        }
      }
    }

    // 7. Form filling too fast
    // This is tracked separately by form timing

    // 8. Navigation timing anomalies
    if (window.performance && window.performance.timing) {
      var timing = window.performance.timing;
      var pageLoadDuration = timing.loadEventEnd - timing.navigationStart;

      // Suspiciously fast page load (might be cached bot)
      if (pageLoadDuration > 0 && pageLoadDuration < 50) {
        signals.push('instant_page_load');
      }

      // Check if page was loaded via back/forward (bots rarely use history)
      if (window.performance.navigation) {
        var navType = window.performance.navigation.type;
        // type 2 = back/forward - not suspicious
        // type 1 = reload - slightly suspicious if rapid
        // type 0 = direct navigation - normal
      }
    }

    // 9. Missing referrer with direct navigation (suspicious for non-bookmarks)
    if (!document.referrer && document.visibilityState === 'visible') {
      // Only flag if it looks like an automated direct hit
      if (behavioralState.firstInteractionTime &&
          (behavioralState.firstInteractionTime - behavioralState.pageLoadTime) < 200) {
        signals.push('suspicious_direct_navigation');
      }
    }

    // 10. Check for copy-paste behavior patterns
    // High key presses but only in bursts (paste behavior)

    return {
      detected: signals.length > 0,
      signals: signals,
      metrics: {
        timeOnPage: timeOnPage,
        timeToFirstInteraction: behavioralState.firstInteractionTime ?
          behavioralState.firstInteractionTime - behavioralState.pageLoadTime : null,
        mouseMovements: behavioralState.totalMouseMovements,
        straightLineRatio: behavioralState.totalMouseMovements > 0 ?
          behavioralState.straightLineMovements / behavioralState.totalMouseMovements : 0,
        clicks: behavioralState.clicks,
        scrollEvents: behavioralState.scrollEvents.length,
        keyPresses: behavioralState.keyPresses
      }
    };
  }

  /**
   * Initialize behavioral tracking
   */
  function initBehavioralTracking() {
    // Mouse tracking (throttled)
    var mouseThrottleTimer = null;
    document.addEventListener('mousemove', function(e) {
      if (!mouseThrottleTimer) {
        mouseThrottleTimer = setTimeout(function() {
          trackMouseMovement(e);
          mouseThrottleTimer = null;
        }, 50);
      }
    }, { passive: true });

    // Scroll tracking (throttled)
    var scrollThrottleTimer = null;
    window.addEventListener('scroll', function() {
      if (!scrollThrottleTimer) {
        scrollThrottleTimer = setTimeout(function() {
          trackScroll();
          scrollThrottleTimer = null;
        }, 100);
      }
    }, { passive: true });

    // Click tracking
    document.addEventListener('click', trackClick, { passive: true });

    // Keyboard tracking
    document.addEventListener('keydown', trackKeyPress, { passive: true });

    // Focus tracking
    window.addEventListener('focus', trackFocusChange);
    window.addEventListener('blur', trackFocusChange);

    // Touch tracking (mobile)
    document.addEventListener('touchstart', trackTouch, { passive: true });
  }

  /**
   * Runs all detection checks
   */
  function runDetectionAsync() {
    return new Promise(function(resolve) {
      try {
        var signals = {
          webdriver: detectWebdriver(),
          headless: detectHeadless(),
          automationFramework: detectAutomationFramework(),
          aiBot: detectAICrawler(),
          missingHeaders: detectMissingHeaders(),
          honeypotTriggered: false,
          chromeInconsistency: detectChromeInconsistency(),
          iframeAnomaly: detectIframeAnomaly(),
          apiTiming: detectAPITiming(),
          permissionInconsistency: null,
          webrtcIP: null,
          behavioral: analyzeBehavior(),
          lieDetection: detectLies()
        };

        signals.honeypotTriggered = checkHoneypot();

        // Run async checks in parallel with timeout
        var permissionPromise = detectPermissionInconsistency();
        var webrtcPromise = detectWebRTCIP();

        var timeoutPromise = new Promise(function(res) {
          setTimeout(function() {
            res({ timeout: true });
          }, 1500); // 1.5s timeout for async checks (WebRTC needs more time)
        });

        // Run both async checks in parallel
        Promise.all([
          Promise.race([permissionPromise, timeoutPromise]),
          Promise.race([webrtcPromise, timeoutPromise])
        ])
          .then(function(results) {
            var permResult = results[0];
            var webrtcResult = results[1];

            // Set permission result if not timed out
            if (!permResult.timeout) {
              signals.permissionInconsistency = permResult;
            } else {
              signals.permissionInconsistency = { detected: false, signals: [] };
            }

            // Set WebRTC result if not timed out
            if (!webrtcResult.timeout) {
              signals.webrtcIP = webrtcResult;
            }

            var clientScore = calculateScore(signals);

            // Only send if score meets threshold
            if (clientScore < config.minScore) {
              resolve(null);
              return;
            }

            // Collect fingerprint and add WebRTC IP data
            var fingerprint = collectFingerprint();

            // Add WebRTC IP to fingerprint for geo consistency check on server
            if (signals.webrtcIP && signals.webrtcIP.publicIP) {
              fingerprint.webrtcIP = signals.webrtcIP.publicIP;
              fingerprint.webrtcIPs = signals.webrtcIP.ips;
            }

            resolve({
              signals: signals,
              fingerprint: fingerprint,
              score: clientScore
            });
          })
          .catch(function() {
            var clientScore = calculateScore(signals);
            if (clientScore < config.minScore) {
              resolve(null);
              return;
            }

            var fingerprint = collectFingerprint();
            resolve({
              signals: signals,
              fingerprint: fingerprint,
              score: clientScore
            });
          });
      } catch (error) {
        resolve(null);
      }
    });
  }

  /**
   * Submits detection to WordPress endpoint (which forwards to ingest)
   */
  function submitDetection(signals, fingerprint) {
    try {
      var flags = [];
      if (signals.webdriver) flags.push('webdriver');
      if (signals.headless) flags.push('headless');
      if (signals.automationFramework) flags.push(signals.automationFramework);
      if (signals.missingHeaders.length > 0) {
        for (var i = 0; i < signals.missingHeaders.length; i++) {
          flags.push(signals.missingHeaders[i]);
        }
      }
      if (signals.honeypotTriggered) flags.push('honeypot');

      if (signals.lieDetection && signals.lieDetection.detected) {
        for (var s = 0; s < signals.lieDetection.signals.length; s++) {
          flags.push('lie:' + signals.lieDetection.signals[s]);
        }
      }

      if (signals.chromeInconsistency && signals.chromeInconsistency.detected) {
        for (var j = 0; j < signals.chromeInconsistency.signals.length; j++) {
          flags.push(signals.chromeInconsistency.signals[j]);
        }
      }
      if (signals.permissionInconsistency && signals.permissionInconsistency.detected) {
        for (var k = 0; k < signals.permissionInconsistency.signals.length; k++) {
          flags.push(signals.permissionInconsistency.signals[k]);
        }
      }
      if (signals.iframeAnomaly && signals.iframeAnomaly.detected) {
        for (var l = 0; l < signals.iframeAnomaly.signals.length; l++) {
          flags.push(signals.iframeAnomaly.signals[l]);
        }
      }
      if (signals.apiTiming && signals.apiTiming.detected) {
        for (var m = 0; m < signals.apiTiming.signals.length; m++) {
          flags.push(signals.apiTiming.signals[m]);
        }
      }
      if (signals.behavioral && signals.behavioral.detected) {
        for (var n = 0; n < signals.behavioral.signals.length; n++) {
          flags.push('behavior_' + signals.behavioral.signals[n]);
        }
      }

      var clientScore = calculateScore(signals);
      var inputEvidence = collectInputEvidence();
      if (inputEvidence && hasPotentialHandoff(inputEvidence.behavioral.actionWindows)) {
        handoffObservationSent = true;
      }
      if (hasInputTimingEvidence(inputEvidence)) {
        inputTimingObservationSent = true;
      }

      submitScannerReport({
        v: 1,
        s: clientScore,
        f: flags,
        fp: fingerprint,
        url: window.location.href,
        ref: document.referrer,
        ts: Date.now(),
        ai: signals.aiBot || '',
        hp: signals.honeypotTriggered ? 'filled' : '',
        timing: signals.apiTiming ? signals.apiTiming.timing : null,
        behavior: signals.behavioral ? signals.behavioral.metrics : null,
        input_evidence: inputEvidence
      });
    } catch (error) {
      // Silently fail
    }
  }

  function submitScannerReport(detection) {
    var serialized = JSON.stringify(detection);
    function reportBody(nonce) {
      return 'action=webdecoy_client_detection&nonce=' + encodeURIComponent(nonce) +
        '&detection=' + encodeURIComponent(serialized);
    }

    if (typeof window.fetch === 'function' && typeof URL === 'function' &&
        typeof Request === 'function' && 'keepalive' in Request.prototype) {
      var ajax = new URL(config.ajaxUrl, window.location.href);
      if (ajax.origin === window.location.origin) {
        function post(body) {
          return window.fetch(ajax.href, {
            method: 'POST',
            mode: 'same-origin',
            credentials: 'same-origin',
            redirect: 'error',
            cache: 'no-store',
            keepalive: true,
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: body
          });
        }

        // A nonce rejection is emitted before any report side effects. Retry
        // only once, after that explicit response and a successful renewal.
        return post(reportBody(config.nonce)).then(function(response) {
          if (response.status !== 403) return;
          return response.json().then(function(result) {
            if (!result || !result.data || result.data.code !== 'invalid_scanner_nonce') return;
            return post('action=webdecoy_scanner_nonce').then(function(refresh) {
              if (!refresh.ok) return;
              return refresh.json().then(function(result) {
                var nonce = result && result.success && result.data && result.data.nonce;
                if (typeof nonce === 'string' && nonce && nonce !== config.nonce) {
                  return post(reportBody(nonce));
                }
              });
            });
          });
        }).catch(function() {});
      }
    }

    if (navigator.sendBeacon) {
      var formData = new FormData();
      formData.append('action', 'webdecoy_client_detection');
      formData.append('nonce', config.nonce);
      formData.append('detection', serialized);
      navigator.sendBeacon(config.ajaxUrl, formData);
      return;
    }

    var xhr = new XMLHttpRequest();
    xhr.open('POST', config.ajaxUrl, true);
    xhr.setRequestHeader('Content-Type', 'application/x-www-form-urlencoded');
    xhr.send(reportBody(config.nonce));
  }

  /**
   * Main detection function
   */
  function sendDetection() {
    if (detectionSent) {
      return;
    }

    runDetectionAsync().then(function(result) {
      if (result && !detectionSent) {
        detectionSent = true;
        submitDetection(result.signals, result.fingerprint);
      }
    }).catch(function() {});
  }

  /**
   * Initialize
   */
  var inputTimingCollector = null;
  function init() {
    inputTimingCollector = createInputTimingCollector(document, function() { return performance.now(); });
    // Start behavioral tracking immediately
    initBehavioralTracking();
    actionWindowCollector = createActionWindowCollector(document, window, function() { return performance.now(); });

    window.addEventListener('pagehide', function(event) {
      var evidence = collectInputEvidence();
      var handoff = !handoffObservationSent && hasPotentialHandoff(evidence.behavioral.actionWindows);
      var timing = !inputTimingObservationSent && hasInputTimingEvidence(evidence);
      if (handoff || timing) {
        handoffObservationSent = handoffObservationSent || handoff;
        inputTimingObservationSent = inputTimingObservationSent || timing;
        submitScannerReport({
          v: 1,
          s: 0,
          f: [],
          url: window.location.href,
          ref: document.referrer,
          ts: Date.now(),
          input_evidence: evidence
        });
      }
      if (!event.persisted && actionWindowCollector) {
        actionWindowCollector.stop();
        inputTimingCollector.stop();
      }
    });

    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', sendDetection);
      window.addEventListener('load', sendDetection);
    } else {
      sendDetection();
    }

    window.addEventListener('beforeunload', sendDetection);

    // Also run detection after some time on page to capture behavioral signals
    setTimeout(function() {
      if (!detectionSent) {
        sendDetection();
      }
    }, 5000);
  }

  init();
})();
