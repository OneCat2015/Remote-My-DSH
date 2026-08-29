// @ts-nocheck
// Remote-settings mirror promotion (DSH 0.1.1-rc.2 remote-mode workaround).
//
// When the browser reaches DSH through the remote gateway (non-loopback host,
// e.g. LAN IP / IPv6), DSH's own client marks the connection as not-loopback
// and builds the settings describe mirror in "memory" persistence: the mirror
// never issues settings.describe and its view stays undefined, so the Models
// settings page throws "settings are unavailable in this browser"
// (dsh-client-ui-settings-models, UI defect — every other settings surface
// degrades gracefully instead).
//
// The data plane does reach the inner DSH webServer: our AEAD fetch wrapper
// forwards any /api/* (including settings.describe/settings.mutate) to the
// inner server, and the Models page writes settings.mutate directly (no
// scope persistence gate). The only thing blocking a remote browser is the
// mirror's memory mode. This module promotes the mirror to "host" mode and
// triggers one read so the view fills in; the settings plugin's own
// invalidation subscriptions then keep it fresh.
//
// Guarded to memory-mode mirrors only: loopback (localhost) browsers build a
// "host" mirror already, so local access is a no-op here.
//
// Timing: our plugin applies after the settings plugin (we inject its
// runtime), but the exact fiber order is not contractual, so promotion runs
// on both paths — immediately if settingsScope is already provided, and again
// when the "internal/service" event reports it (whichever comes first wins;
// a promoted mirror is skipped on re-entry).
export function promoteRemoteSettings(ctx) {
  if (!ctx || typeof ctx.get !== 'function') return;
  let done = false;
  const attempt = () => {
    if (done) return;
    let scope;
    let mirror;
    try {
      // settingsScope is a DSH client-runtime service. Hosts without a
      // settings UI never provide it; on hosts that do, the provider fiber
      // may not be active yet when our apply() runs. ctx.get(strict) does NOT
      // throw for an absent/inactive service — it returns undefined — so a
      // missing mirror here means "not ready yet", never "skip forever".
      scope = ctx.get('settingsScope');
      mirror = scope && typeof scope.describe === 'function' ? scope.describe() : undefined;
    } catch {
      // ctx.get throwing is not expected, but must not fail the plugin; keep
      // waiting (no done) so a later internal/service retry can still run.
      return;
    }
    if (!scope || !mirror) {
      // settingsScope not provided / not yet active: wait for the
      // internal/service event rather than giving up (the models fix depends
      // on the promotion happening after settings activates).
      console.debug('[remote-my-dsh] settingsScope not ready yet — will promote describe mirror on internal/service');
      return;
    }
    if (mirror.persistence !== 'memory') {
      // host-mode (loopback) mirror, or a mirror already handled: nothing to
      // do, and nothing more to wait for.
      done = true;
      return;
    }
    mirror.persistence = 'host';
    // The settings plugin already subscribed to settings/document-updated
    // and connection/reset → mirror.load(); promoting persistence makes
    // those load calls real again. Kick one read now so a freshly opened
    // Models page gets its provider directory without waiting for an
    // invalidation.
    void mirror.load().catch((error) => {
      // The load failure is the page's to surface; never let a rejected
      // mirror load turn into an unhandled promise rejection.
      console.debug('[remote-my-dsh] settings describe mirror load failed', error);
    });
    done = true;
    console.debug('[remote-my-dsh] settings describe mirror promoted to host mode (remote access)');
  };
  attempt();
  if (done || typeof ctx.on !== 'function') return;
  ctx.on('internal/service', (name) => {
    if (name === 'settingsScope') attempt();
  });
}
