// Length-bias audit for the FRQ Funhouse question banks.
// Run from the repo root:  node tools/length-audit.js
// For every multiple-choice set it checks whether the correct answer is the longest option.
// Target: the correct answer is the longest in no more than about 1 of every 3 sets
// (pure chance for 3 options), and correct answers are sometimes the shortest.
const fs = require('fs'), vm = require('vm'), path = require('path');
const root = path.join(__dirname, '..');
function bank(file) {
  const html = fs.readFileSync(path.join(root, file), 'utf8');
  const js = html.split('<script>').pop().split('</' + 'script>')[0];
  const data = js.slice(0, js.indexOf("const app=document")).replace(/^const (\w+)=/gm, 'var $1=');
  const ctx = { FH: {} }; vm.createContext(ctx); vm.runInContext(data, ctx); return ctx;
}
function cases() { const ctx = { window: {} }; vm.createContext(ctx); vm.runInContext(fs.readFileSync(path.join(root, 'shared/cases.js'), 'utf8'), ctx); return ctx.window.FRQ_CASES; }
const sets = []; // {game, name, lens:[...], correct:i}
const vl = bank('verb-lock/index.html');
vl.PICKS.forEach(p => sets.push({ game: 'Verb Lock', name: p.p.slice(0, 50), lens: p.o.map(o => o.length), correct: 0 }));
const td = bank('trap-door/index.html');
td.ROOMS.forEach(r => sets.push({ game: 'Trap Door', name: r.l, lens: r.d.map(d => d.t.length), correct: r.d.findIndex(d => d.safe) }));
const rr = bank('reading-room/index.html');
rr.FIXES.forEach(f => sets.push({ game: 'Reading Room Fix-It', name: f.part, lens: f.opts.map(o => o[0].length), correct: f.opts.findIndex(o => o[1]) }));
cases().forEach(c => c.parts.filter(p => p.tiles).forEach(p => ['claim', 'reason'].forEach((k, i) =>
  sets.push({ game: 'Evidence Locker', name: c.name + ' ' + p.label + ' ' + k, lens: p.tiles[k].map(t => t.length), correct: p.tiles.correct[i] }))));
// Midterm Mania sentence choices
{ const ctx = { window: {} }; vm.createContext(ctx); vm.runInContext(fs.readFileSync(path.join(root, 'midterm-mania/shared/frq.js'), 'utf8'), ctx);
  ctx.window.MM.myths.forEach(m => sets.push({ game: 'Midterm Mania Dunk Tank', name: m.s.slice(0, 50), lens: m.r.map(x => x.length), correct: 0 }));
  ctx.window.MM.steps.forEach(st => sets.push({ game: 'Midterm Mania Workshop', name: st.q, lens: st.opts.map(o => o.t.length), correct: st.opts.findIndex(o => o.ok) })); }
const games = {};
sets.forEach(s => {
  const g = games[s.game] = games[s.game] || { n: 0, longest: 0, shortest: 0, flagged: [] };
  const mx = Math.max(...s.lens), mn = Math.min(...s.lens), c = s.lens[s.correct];
  g.n++;
  // "longest" = strictly longer than every other option by more than 10%
  const others = s.lens.filter((_, i) => i !== s.correct);
  if (c > Math.max(...others) * 1.10) { g.longest++; g.flagged.push(s.name + ' [' + s.lens.join(', ') + ']'); }
  if (c === mn) g.shortest++;
});
let fail = false;
Object.entries(games).forEach(([name, g]) => {
  const pct = Math.round(g.longest / g.n * 100);
  console.log(`${name}: ${g.n} sets · correct clearly longest in ${g.longest} (${pct}%) · correct shortest in ${g.shortest}`);
  if (pct > 34) { fail = true; g.flagged.forEach(f => console.log('   longest: ' + f)); }
});
const pts = rr.ITEMS.filter(i => i.pt).map(i => i.resp.length), nps = rr.ITEMS.filter(i => !i.pt).map(i => i.resp.length);
const avg = a => Math.round(a.reduce((x, y) => x + y, 0) / a.length);
console.log(`Reading Room stamps: POINT responses avg ${avg(pts)} chars (${Math.min(...pts)}–${Math.max(...pts)}) · NO POINT avg ${avg(nps)} chars (${Math.min(...nps)}–${Math.max(...nps)})`);

// Strategy check: score from blindly picking the longest or the shortest option.
console.log('\nBlind-strategy scores (should both stay near chance, about 33% for 3 options):');
Object.keys(games).forEach(name => {
  const ss = sets.filter(s => s.game === name);
  // ties split the credit (a blind picker would guess among the tied options)
  const pick = (s, v) => { const tied = s.lens.filter(l => l === v).length; return s.lens[s.correct] === v ? 1 / tied : 0; };
  const L = ss.reduce((a, s) => a + pick(s, Math.max(...s.lens)), 0);
  const S = ss.reduce((a, s) => a + pick(s, Math.min(...s.lens)), 0);
  console.log(`  ${name}: always-longest ${Math.round(L / ss.length * 100)}% · always-shortest ${Math.round(S / ss.length * 100)}%`);
});
process.exit(fail ? 1 : 0);
