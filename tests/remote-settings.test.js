import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { promoteRemoteSettings } from '../src/client/remote-settings.ts';

// remote-settings mirror promotion (DSH 0.1.1-rc.2 remote-mode workaround).
// Behaviour contract:
//   - memory-mode mirror (remote/non-loopback browser) -> promoted to host
//     mode and one load() is triggered;
//   - host-mode mirror (loopback browser) -> untouched, no load;
//   - absent settingsScope / absent describe -> silent no-op (must never fail
//     the plugin, matching the defensive contract in client/index.ts apply);
//   - settingsScope provided later (fiber order not contractual) -> promotion
//     still happens when the internal/service event reports it.

function makeMirror(persistence = 'memory') {
  const calls = [];
  return {
    persistence,
    load() {
      calls.push('load');
      return Promise.resolve();
    },
    calls,
  };
}

function makeCtx({ scope, provided = true } = {}) {
  const listeners = {};
  const state = { provided };
  return {
    get(name) {
      if (name !== 'settingsScope') throw new Error(`unexpected service ${name}`);
      // Real cordis ctx.get(strict) returns undefined for an absent/inactive
      // service — it does NOT throw. The mock must mirror that, because the
      // whole "wait for internal/service" contract depends on distinguishing
      // "not ready yet" (undefined, keep waiting) from "ready but no mirror".
      if (!state.provided) return undefined;
      return scope;
    },
    on(name, fn) {
      (listeners[name] ||= []).push(fn);
    },
    _listeners: listeners,
    _fire(name, ...args) {
      for (const fn of listeners[name] || []) fn(...args);
    },
    _setProvided(value) {
      state.provided = value;
    },
  };
}

describe('promoteRemoteSettings', () => {
  test('promotes a memory-mode mirror to host mode and triggers one load', () => {
    const mirror = makeMirror('memory');
    promoteRemoteSettings(makeCtx({ scope: { describe: () => mirror } }));
    assert.equal(mirror.persistence, 'host');
    assert.deepEqual(mirror.calls, ['load']);
  });

  test('leaves a host-mode mirror untouched (loopback browsers)', () => {
    const mirror = makeMirror('host');
    promoteRemoteSettings(makeCtx({ scope: { describe: () => mirror } }));
    assert.equal(mirror.persistence, 'host');
    assert.deepEqual(mirror.calls, []);
  });

  test('keeps waiting when settingsScope is absent at apply time (host without settings UI yet)', () => {
    const mirror = makeMirror('memory');
    const ctx = makeCtx({ scope: { describe: () => mirror }, provided: false });
    // ctx.get returns undefined (real cordis strict behaviour) — the plugin
    // must not fail, and must NOT give up: the promotion depends on the later
    // internal/service retry.
    assert.doesNotThrow(() => promoteRemoteSettings(ctx));
    assert.equal(mirror.persistence, 'memory');
    // The service arrives later -> promotion still happens.
    ctx._setProvided(true);
    ctx._fire('internal/service', 'settingsScope');
    assert.equal(mirror.persistence, 'host');
    assert.deepEqual(mirror.calls, ['load']);
  });

  test('tolerates a describe face without describe()', () => {
    const mirror = makeMirror('memory');
    assert.doesNotThrow(() => promoteRemoteSettings(makeCtx({ scope: {} })));
    assert.equal(mirror.persistence, 'memory');
  });

  test('promotes when settingsScope is provided after apply (internal/service)', () => {
    const mirror = makeMirror('memory');
    const ctx = makeCtx({ scope: { describe: () => mirror }, provided: false });
    promoteRemoteSettings(ctx);
    // Not yet provided -> no promotion at apply time.
    assert.equal(mirror.persistence, 'memory');
    // Now the settings plugin provides the service; the event fires.
    ctx._setProvided(true);
    ctx._fire('internal/service', 'settingsScope');
    assert.equal(mirror.persistence, 'host');
    assert.deepEqual(mirror.calls, ['load']);
  });

  test('ignores internal/service events for unrelated services', () => {
    const mirror = makeMirror('memory');
    const ctx = makeCtx({ scope: { describe: () => mirror }, provided: false });
    promoteRemoteSettings(ctx);
    ctx._fire('internal/service', 'connection');
    assert.equal(mirror.persistence, 'memory');
  });

  test('does not re-promote or re-load when settingsScope fires again after promotion', () => {
    const mirror = makeMirror('memory');
    const ctx = makeCtx({ scope: { describe: () => mirror }, provided: false });
    promoteRemoteSettings(ctx);
    ctx._setProvided(true);
    ctx._fire('internal/service', 'settingsScope');
    assert.equal(mirror.persistence, 'host');
    assert.deepEqual(mirror.calls, ['load']);
    // Repeated internal/service (normal in cordis: provided effects, set(),
    // fiber refresh all emit it) must not trigger a second load.
    ctx._fire('internal/service', 'settingsScope');
    ctx._fire('internal/service', 'settingsScope');
    assert.equal(mirror.persistence, 'host');
    assert.deepEqual(mirror.calls, ['load']);
  });
});
