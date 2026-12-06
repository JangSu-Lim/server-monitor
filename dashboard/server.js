// ServerMon dashboard backend
// Uses Node's BUILT-IN sqlite (node:sqlite, Node v22.5+). No native build,
// no better-sqlite3, no npm compile step. Reads monitoring.db read-only.
// Run:  node server.js   (http://localhost:8787)

const express = require('express');
const path = require('path');
const fs = require('fs');
const { DatabaseSync } = require('node:sqlite');

const DB_PATH = process.env.SERVERMON_DB || path.join(__dirname, '..', 'monitoring.db');
const PORT = process.env.PORT || 8787;

// Read credentials from the same .env the PowerShell side uses, so there is
// one place to change them.
function readEnv(key) {
  try {
    const p = path.join(__dirname, '..', '.env');
    for (const line of fs.readFileSync(p, 'utf8').split(/\r?\n/)) {
      const m = line.match(/^\s*([A-Za-z0-9_]+)\s*=\s*(.*)$/);
      if (m && m[1] === key) return m[2].trim().replace(/^["']|["']$/g, '');
    }
  } catch (e) {}
  return '';
}

const AUTH_USER = process.env.DASHBOARD_USER || readEnv('DASHBOARD_USER');
const AUTH_PASS = process.env.DASHBOARD_PASS || readEnv('DASHBOARD_PASS');

const app = express();

// Basic auth. The dashboard shows every server's state, active alerts and
// audit findings - it should not be open to the whole internal network.
// If credentials are not set, access is left open so a missing .env cannot
// lock us out of our own monitoring.
app.use((req, res, next) => {
  if (!AUTH_USER || !AUTH_PASS) return next();
  const h = req.headers.authorization || '';
  const sp = h.indexOf(' ');
  if (sp > 0 && h.slice(0, sp) === 'Basic') {
    const dec = Buffer.from(h.slice(sp + 1), 'base64').toString('utf8');
    const c = dec.indexOf(':');
    if (c > 0 && dec.slice(0, c) === AUTH_USER && dec.slice(c + 1) === AUTH_PASS) return next();
  }
  res.set('WWW-Authenticate', 'Basic realm="ServerMon"');
  res.status(401).send('Authentication required');
});

app.use(express.static(path.join(__dirname, 'public')));

function openDb() {
  if (!fs.existsSync(DB_PATH)) throw new Error('DB not found: ' + DB_PATH);
  // open read-only
  const db = new DatabaseSync(DB_PATH, { readOnly: true });
  // 수집기가 2분마다 트랜잭션을 건다. 대기 없이 읽으면 즉시
  // database is locked 로 실패한다. 5초까지 기다린다. (2026-11-27)
  try { db.exec('PRAGMA busy_timeout = 5000'); } catch (e) {}
  return db;
}

// PowerShell 5.1 writes UTF8 with a BOM and JSON.parse rejects it,
// so strip it here. Returns null rather than throwing - a missing or
// malformed state file must not take the whole status call down.
function readJsonFile(p) {
  try {
    if (!fs.existsSync(p)) return null;
    let s = fs.readFileSync(p, 'utf8');
    if (s.charCodeAt(0) === 0xFEFF) s = s.slice(1);
    return JSON.parse(s);
  } catch (e) { return null; }
}

app.get('/api/status', (req, res) => {
  let db;
  try {
    db = openDb();

    const servers = db.prepare(`
      SELECT s.code, s.name, s.host,
             m.ts, m.cpu, m.mem, m.disk_max, m.disk_detail, m.uptime_sec
      FROM servers s
      LEFT JOIN metrics m ON m.rowid = (
        SELECT rowid FROM metrics WHERE server = s.code ORDER BY ts DESC LIMIT 1
      )
      ORDER BY s.code
    `).all();

    const alerts = db.prepare(`
      SELECT ts, server, rule_id, severity, message, item
      FROM alerts WHERE state='active' ORDER BY
        CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, ts DESC
    `).all();

    // 30 days is enough to answer "when did this start" without shipping the
    // whole table. The client filters within this window.
    const alertHistory = db.prepare(`
      SELECT ts, server, rule_id, severity, state, message, item, resolved_ts
      FROM alerts WHERE ts > datetime('now','localtime','-30 days')
      ORDER BY rowid DESC LIMIT 1500
    `).all();

    const changes = db.prepare(`
      SELECT ts, server, kind, change, item_key
      FROM baseline_change ORDER BY rowid DESC LIMIT 30
    `).all();

    const baseCounts = db.prepare(`
      SELECT server, kind, COUNT(*) AS n FROM baseline GROUP BY server, kind
    `).all();

    const defender = db.prepare(`
      SELECT server, running, rtp, sig_version, sig_age, ts
      FROM defender_status
    `).all();

    const serviceIps = db.prepare(`
      SELECT server, item_key FROM baseline WHERE kind='service_ip'
    `).all();

    // backup_age is collected but never shown. "이 서버 백업이 몇 시간 전"
    // belongs on the card, not buried in a rule that only fires past 30h.
    const backupAge = db.prepare(`
      SELECT target, age_min FROM backup_age
      WHERE ts = (SELECT MAX(ts) FROM backup_age)
    `).all();

    // seclog_status 도 수집만 하고 화면에 없었다. 90% 에서 알림이 오지만
    // 4688 을 켠 뒤 사흘 만에 100% 가 된 적이 있어, 차오르는 것이 보여야
    // 늘릴 시간이 있다.
    const seclogStatus = db.prepare(`SELECT server, pct, oldest FROM seclog_status`).all();

    const lastMetric = db.prepare(`SELECT MAX(ts) AS t FROM metrics`).get().t;

    let heartbeat = null;
    try {
      const hbPath = path.join(path.dirname(DB_PATH), 'heartbeat.txt');
      if (fs.existsSync(hbPath)) heartbeat = fs.readFileSync(hbPath, 'utf8').trim();
    } catch (e) {}

    let automation = { ts: null, jobs: [] };

    try {

      const apath = path.join(path.dirname(DB_PATH), 'automation-state.json');

      const aj = readJsonFile(apath);

      if (aj) automation = aj;

    } catch (e) {}

    

    db.close();

    // Which target actually holds each server's backup. Parsed from
    // config.psd1 so there is one definition rather than three.
    let backupReplica = {};
    try {
      const cfgTxt = fs.readFileSync(path.join(__dirname, '..', 'config.psd1'), 'utf8');
      const blk = cfgTxt.match(/BackupReplica\s*=\s*@\{([\s\S]*?)\}/);
      if (blk) {
        for (const m of blk[1].matchAll(/(\w+)\s*=\s*'([^']+)'/g)) backupReplica[m[1]] = m[2];
      }
    } catch (e) {}
    
    res.json({ now: new Date().toISOString(), collector: { lastMetric, heartbeat }, backupReplica, automation,
               servers, alerts, alertHistory, changes, baseCounts, defender, serviceIps, backupAge, seclogStatus });
  } catch (e) {
    if (db) try { db.close(); } catch (_) {}
    res.status(500).json({ error: String(e.message || e) });
  }
});
// 점검 결과는 audit CSV 에서 읽는다. monitoring.db 에 쓰지 않는 이유는
// 수집기가 2분마다 트랜잭션을 걸기 때문 - busy_timeout 설정이 없어
// 같은 시각에 쓰면 database is locked 가 난다.
app.get('/api/audit', (req, res) => {
  try {
    const dir = path.join(path.dirname(DB_PATH), 'audit');
    if (!fs.existsSync(dir)) return res.json({ runs: [] });

    const files = fs.readdirSync(dir)
      .filter(f => f.endsWith('.csv'))
      .sort().reverse().slice(0, 20);

    const runs = files.map(f => {
      const raw = fs.readFileSync(path.join(dir, f), 'utf8');
      const lines = raw.split(/\r?\n/).filter(l => l.trim());
      const rows = [];
      // 첫 줄은 헤더. 값에 콤마가 들어갈 수 있어 따옴표를 고려해 자른다.
      for (let i = 1; i < lines.length; i++) {
        const m = lines[i].match(/(".*?"|[^,]*)(?:,|$)/g);
        if (!m || m.length < 4) continue;
        const v = m.slice(0, 4).map(s => s.replace(/,$/, '').replace(/^"|"$/g, '').replace(/""/g, '"'));
        rows.push({ severity: v[0], category: v[1], server: v[2], detail: v[3] });
      }
      return {
        file: f,
        kind: f.startsWith('live_monthly') ? 'monthly'
            : f.startsWith('live_weekly')  ? 'live' : 'baseline',
        ts: f.replace(/^(audit|live_weekly|live_monthly)_/, '').replace('.csv', ''),
        high: rows.filter(r => r.severity === 'HIGH').length,
        med:  rows.filter(r => r.severity === 'MED').length,
        rows
      };
    });

    res.json({ now: new Date().toISOString(), runs });
  } catch (e) {
    res.status(500).json({ error: String(e.message || e) });
  }
});

// 알림을 받은 사람이 바로 열어볼 수 있게 가이드를 대시보드에서 띄운다.
// 텔레그램 메시지에 URL 을 넣어 여기로 보낸다.
app.get('/api/guide', (req, res) => {
  try {
    const p = path.join(__dirname, '..', 'alert-guide.md');
    if (!fs.existsSync(p)) return res.json({ md: '' });
    res.json({ md: fs.readFileSync(p, 'utf8') });
  } catch (e) {
    res.status(500).json({ error: String(e.message || e) });
  }
});

// Manually start one automation job. Used when a weekly or monthly
// job missed its window - waiting for the next one costs a week.
//
// The browser sends an index, never a name. The name comes from our
// own automation-jobs.json, and execFile takes an argument array, so
// nothing from the request can become part of a command.
app.post('/api/run-job', (req, res) => {
  // CSRF guard. A cross-site request always carries Origin or Referer; a
  // same-origin call from our own page carries one that matches Host.
  // Requests with neither header (curl, a local script) are left alone.
  const src = req.headers.origin || req.headers.referer || '';
  if (src) {
    let h = '';
    try { h = new URL(src).host; } catch (e) {}
    if (h !== req.headers.host) {
      return res.status(403).json({ ok: false, error: 'cross-origin request refused' });
    }
  }
  const { execFile } = require('child_process');
  let jobs = [];
  try {
    const jpath = path.join(__dirname, '..', 'automation-jobs.json');
    jobs = ((readJsonFile(jpath) || {}).jobs || []).filter(j => j.task);
  } catch (e) {
    return res.status(500).json({ ok: false, error: 'job list unreadable' });
  }

  const i = parseInt(req.query.i, 10);
  if (!Number.isInteger(i) || i < 0 || i >= jobs.length) {
    return res.status(400).json({ ok: false, error: 'unknown job' });
  }
  const task = jobs[i].task;

  try {
    const line = new Date().toISOString().slice(0, 19).replace('T', ' ') +
                 '  manual run: ' + task + ' (from ' + (req.ip || '?') + ')\n';
    fs.appendFileSync(path.join(path.dirname(DB_PATH), 'run-cycle.log'), line);
  } catch (e) {}

  execFile('schtasks', ['/run', '/tn', task], { timeout: 15000 }, (err, stdout, stderr) => {
    if (err) return res.json({ ok: false, task, error: (stderr || err.message || '').trim() });
    res.json({ ok: true, task });
  });
});

app.get('/api/health', (req, res) => res.json({ ok: true }));

app.listen(PORT, () => {
  console.log(`ServerMon dashboard -> http://localhost:${PORT}`);
  console.log(`Reading DB: ${DB_PATH}`);
});