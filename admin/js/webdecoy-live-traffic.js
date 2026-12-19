/* global webdecoyLive */
/**
 * Live traffic page. Polls for new rows every 5 seconds. Every value comes
 * from a request a bot sent, so it is only ever inserted with textContent.
 */
(function () {
    'use strict';
    if (typeof webdecoyLive === 'undefined' || !webdecoyLive.enabled) {
        return;
    }
    var cfg = webdecoyLive;
    var s = cfg.strings;
    var body = document.querySelector('#webdecoy-live-table tbody');
    var status = document.getElementById('webdecoy-live-status');
    var filter = document.getElementById('webdecoy-live-outcome');
    var pause = document.getElementById('webdecoy-live-pause');
    if (!body || !filter || !pause) {
        return;
    }
    var MAX_ROWS = 500;
    var lastId = 0;
    var paused = false;
    var timer = null;
    var serverOffset = 0;

    function ago(t) {
        var secs = Math.max(0, Math.round(Date.now() / 1000 + serverOffset - t));
        if (secs < 60) { return s.secondsAgo.replace('%d', secs); }
        if (secs < 3600) { return s.minutesAgo.replace('%d', Math.floor(secs / 60)); }
        return s.hoursAgo.replace('%d', Math.floor(secs / 3600));
    }

    function cell(tr, text, title) {
        var td = document.createElement('td');
        td.textContent = text;
        if (title) { td.title = title; }
        tr.appendChild(td);
        return td;
    }

    function emptyRow() {
        var tr = document.createElement('tr');
        tr.className = 'webdecoy-live-empty';
        var td = cell(tr, s.empty);
        td.colSpan = 8;
        return tr;
    }

    function render(row) {
        var tr = document.createElement('tr');
        tr.dataset.time = String(row.time);
        var when = cell(tr, ago(row.time), new Date(row.time * 1000).toLocaleString());
        when.className = 'webdecoy-live-when';
        cell(tr, row.ip);
        cell(tr, row.country || '\u2013', row.country_name || '');
        cell(tr, row.asn || '\u2013', row.asn_org || '');
        var req = cell(tr, (row.method ? row.method + ' ' : '') + row.path);
        req.style.overflowWrap = 'anywhere';
        var ua = cell(tr, row.ua.length > 60 ? row.ua.slice(0, 60) + '\u2026' : row.ua, row.ua);
        ua.style.overflowWrap = 'anywhere';
        var verdict = cell(tr, s[row.outcome] || row.outcome);
        verdict.className = 'webdecoy-live-' + row.outcome;
        cell(tr, row.reason);
        return tr;
    }

    function refreshTimes() {
        Array.prototype.forEach.call(body.querySelectorAll('tr[data-time]'), function (tr) {
            tr.querySelector('.webdecoy-live-when').textContent = ago(Number(tr.dataset.time));
        });
    }

    function poll(force) {
        if (paused && !force) { return; }
        var url = cfg.ajaxUrl + '?action=webdecoy_live_traffic&nonce=' + encodeURIComponent(cfg.nonce)
            + '&after=' + lastId + '&outcome=' + encodeURIComponent(filter.value);
        fetch(url, { credentials: 'same-origin' })
            .then(function (r) { return r.json(); })
            .then(function (res) {
                if (!res || !res.success) { throw new Error('bad response'); }
                serverOffset = res.data.now - Date.now() / 1000;
                var rows = res.data.rows;
                if (rows.length) {
                    var empty = body.querySelector('.webdecoy-live-empty');
                    if (empty) { empty.remove(); }
                    var frag = document.createDocumentFragment();
                    rows.forEach(function (row) { frag.appendChild(render(row)); });
                    body.insertBefore(frag, body.firstChild);
                    lastId = Math.max(lastId, rows[0].id);
                    while (body.rows.length > MAX_ROWS) { body.deleteRow(-1); }
                } else if (!body.rows.length) {
                    body.appendChild(emptyRow());
                }
                status.textContent = '';
                refreshTimes();
            })
            .catch(function () { status.textContent = s.error; });
    }

    function restart() {
        lastId = 0;
        while (body.rows.length) { body.deleteRow(0); }
        // A new filter always loads, even while paused.
        poll(true);
    }

    filter.addEventListener('change', restart);
    pause.addEventListener('click', function () {
        paused = !paused;
        pause.setAttribute('aria-pressed', paused ? 'true' : 'false');
        pause.textContent = paused ? s.resume : s.pause;
        if (!paused) { poll(); }
    });
    poll(true);
    timer = setInterval(poll, 5000);
    document.addEventListener('visibilitychange', function () {
        if (document.hidden) { clearInterval(timer); timer = null; } else if (!timer) { poll(); timer = setInterval(poll, 5000); }
    });
}());
