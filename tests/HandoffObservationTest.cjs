const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const scanner = fs.readFileSync(path.join(__dirname, '../public/js/webdecoy-scanner.js'), 'utf8');
const start = scanner.indexOf('function createActionWindowCollector');
const end = scanner.indexOf('\n\n  var actionWindowCollector', start);
assert.ok(start > 0 && end > start, 'collector source is present');
const createCollector = vm.runInNewContext('(' + scanner.slice(start, end) + ')', { Math, Number, Boolean, JSON });

function harness() {
    let now = 0;
    const listeners = new Map();
    const document = {
        addEventListener(name, fn) {
            if (!listeners.has(name)) listeners.set(name, []);
            listeners.get(name).push(fn);
        },
        removeEventListener(name, fn) {
            listeners.set(name, (listeners.get(name) || []).filter((value) => value !== fn));
        }
    };
    const window = { scrollX: 0, scrollY: 0 };
    const collector = createCollector(document, window, () => now);
    function emit(name, values = {}) {
        for (const fn of listeners.get(name) || []) fn({ type: name, ...values });
    }
    function type(holds) {
        holds.forEach((hold, index) => {
            const code = 'Key' + String.fromCharCode(65 + index);
            emit('keydown', { key: code, code, repeat: false });
            now += hold;
            emit('keyup', { key: code, code });
            now += 10;
        });
    }
    return { collector, emit, type, advance(value) { now += value; }, listeners };
}

test('records a bounded human to agent typing transition without content', () => {
    const value = harness();
    value.type([35, 55, 75]);
    value.advance(1100);
    value.type([1, 1, 1]);
    const sample = value.collector.snapshot();

    assert.equal(sample.version, 1);
    assert.equal(sample.quantumMs, 250);
    assert.equal(Array.from(sample.windows[0].humanEvidenceFamilies).join(','), 'typing_cadence');
    assert.equal(Array.from(sample.windows[1].agentEvidenceFamilies).join(','), 'typing_cadence');
    assert.doesNotMatch(JSON.stringify(sample), /KeyA|KeyB|KeyC|value|selector|clientX|clientY/);
});

test('ambiguous activity contains no actor evidence and cannot claim a handoff', () => {
    const value = harness();
    value.emit('pointerdown', { pointerType: 'mouse', clientX: 10, clientY: 10 });
    const window = value.collector.snapshot().windows[0];

    assert.equal(window.humanEvidenceFamilies.length, 0);
    assert.equal(window.agentEvidenceFamilies.length, 0);
    assert.equal(scanner.includes('e.isTrusted'), false);
});

test('caps the sample and removes every listener', () => {
    const value = harness();
    for (let index = 0; index < 60; index++) {
        value.emit('pointerdown', { pointerType: 'mouse', clientX: index, clientY: index });
        value.advance(300);
    }
    const sample = value.collector.snapshot();
    assert.equal(sample.windows.length, 48);
    assert.equal(sample.truncated, true);
    assert.ok(JSON.stringify(sample).length <= 8192);

    value.collector.stop();
    assert.ok([...value.listeners.values()].every((items) => items.length === 0));
});
