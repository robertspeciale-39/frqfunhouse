/* FRQ Funhouse — shared helpers (storage, firewall-rule checker, misc) */
(function () {
  const FH = {};

  /* ---------- storage (localStorage, never throws) ---------- */
  FH.load = function (key, fallback) {
    try { const v = localStorage.getItem('frqfh_' + key); return v ? JSON.parse(v) : fallback; }
    catch (e) { return fallback; }
  };
  FH.save = function (key, value) {
    try { localStorage.setItem('frqfh_' + key, JSON.stringify(value)); } catch (e) {}
  };
  FH.saveBest = function (game, pct) {
    const best = FH.load('best', {});
    if (best[game] == null || pct > best[game]) best[game] = pct;
    FH.save('best', best);
  };

  /* ---------- small utils ---------- */
  FH.esc = function (s) {
    return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  };
  FH.shuffle = function (arr) {
    const a = arr.slice();
    for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; }
    return a;
  };
  FH.today = function () { return new Date().toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }); };

  /* ---------- firewall rules (Topic 3.4.D) ---------- */
  // Parses: "ALLOW inbound TCP port 8443 from 10.20.0.31"  (optional "Rule 3:" prefix)
  // Returns { ok, action, dir, proto, port, src } or { ok:false, error }
  FH.parseRule = function (input) {
    const t = String(input).trim().replace(/[\u2018\u2019\u201C\u201D"';]/g, '').replace(/\s+/g, ' ');
    if (!t) return { ok: false, error: 'No rule entered.' };
    const m = t.match(/^(?:rule\s*\d+\s*[:.\-]?\s*)?(allow|deny)\s+(inbound|outbound)\s+(?:(tcp|udp|icmp|all)\s+)?port\s+(\d{1,5}|all)\s+from\s+(all|any|\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?)$/i);
    if (!m) return { ok: false, error: 'Use the format: ALLOW inbound TCP port 443 from ALL (action, direction, protocol, port, source).' };
    const src = m[5].toUpperCase() === 'ANY' ? 'ALL' : m[5].toUpperCase();
    if (src !== 'ALL' && src.split(/[./]/).slice(0, 4).some(o => +o > 255)) return { ok: false, error: 'That source IP is not a valid address.' };
    return { ok: true, action: m[1].toUpperCase(), dir: m[2].toLowerCase(), proto: (m[3] || 'ALL').toUpperCase(), port: m[4].toUpperCase(), src: src };
  };
  function ipNum(ip) { return ip.split('.').reduce((a, o) => a * 256 + (+o), 0); }
  FH.srcMatches = function (ruleSrc, ip) {
    if (ruleSrc === 'ALL') return true;
    if (!ruleSrc.includes('/')) return ruleSrc === ip;
    const [net, bits] = ruleSrc.split('/'); const b = +bits; if (b === 0) return true;
    const mask = Math.pow(2, 32) - Math.pow(2, 32 - b);
    return Math.floor(ipNum(net) / Math.pow(2, 32 - b)) === Math.floor(ipNum(ip) / Math.pow(2, 32 - b)) && mask > 0;
  };
  // conn = { src:'10.20.0.31', port:8443, proto:'TCP', dir:'inbound' }
  FH.ruleMatches = function (rule, conn) {
    return rule.dir === (conn.dir || 'inbound') &&
      (rule.port === 'ALL' || +rule.port === conn.port) &&
      (rule.proto === 'ALL' || rule.proto === conn.proto) &&
      FH.srcMatches(rule.src, conn.src);
  };
  FH.ruleText = function (r) { return r.action + ' ' + r.dir + ' ' + r.proto + ' port ' + r.port + ' from ' + r.src; };

  /* ---------- source rendering (used by Evidence Locker + Mission Clock) ---------- */
  // returns HTML for one source; each line/row gets data-line="S2-4"
  FH.renderSource = function (src, opts) {
    opts = opts || {};
    let h = '<div class="src" data-src="' + src.id + '"><div class="src-title"><b>' + src.id.replace('S', 'Source ') + '</b> · ' + FH.esc(src.title) + '</div>';
    if (src.cmd) h += '<div class="src-cmd">$ ' + FH.esc(src.cmd) + '</div>';
    if (src.type === 'table') {
      h += '<table class="src-table"><thead><tr>' + src.head.map(c => '<th>' + FH.esc(c) + '</th>').join('') + '</tr></thead><tbody>';
      src.rows.forEach((r, i) => {
        h += '<tr class="ln" data-line="' + src.id + '-' + (i + 1) + '">' + r.map(c => '<td>' + FH.esc(c) + '</td>').join('') + '</tr>';
      });
      h += '</tbody></table>';
    } else {
      h += '<div class="src-log">';
      src.lines.forEach((l, i) => {
        h += '<div class="ln" data-line="' + src.id + '-' + (i + 1) + '"><span class="lnno">' + (i + 1) + '</span><span class="lntx">' + FH.esc(l) + '</span></div>';
      });
      h += '</div>';
    }
    return h + '</div>';
  };

  FH.lineLabel = function (id) {
    const [s, n] = id.split('-');
    return 'Source ' + s.slice(1) + (s === 'S1' ? ' rule ' : s === 'S6' ? ' item ' : s === 'S5' ? ' entry ' : ' line ') + n;
  };

  window.FH = FH;
})();
