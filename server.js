// Serveur Tondeuse 3D — comptes, pseudonymes uniques, sauvegarde en base SQLite.
// Aucune dépendance externe : Node.js 22.13+ (module node:sqlite intégré).
const http = require('http');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;
const ORIGIN = process.env.ALLOWED_ORIGIN || '*';   // mettre l'adresse exacte du jeu en production
const db = new DatabaseSync(process.env.DB_FILE || 'tondeuse.db');

db.exec(`
PRAGMA journal_mode = WAL;
CREATE TABLE IF NOT EXISTS players (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  pseudo TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pass_salt TEXT NOT NULL,
  pass_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  save TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  player_id INTEGER NOT NULL REFERENCES players(id),
  created_at INTEGER NOT NULL
);
`);

const q = {
  byPseudo: db.prepare('SELECT * FROM players WHERE pseudo = ?'),
  insert: db.prepare('INSERT INTO players (pseudo, pass_salt, pass_hash, created_at) VALUES (?, ?, ?, ?)'),
  session: db.prepare('INSERT INTO sessions (token_hash, player_id, created_at) VALUES (?, ?, ?)'),
  getSession: db.prepare('SELECT p.* FROM sessions s JOIN players p ON p.id = s.player_id WHERE s.token_hash = ?'),
  saveOf: db.prepare('UPDATE players SET save = ? WHERE id = ?'),
};

const sha256 = s => crypto.createHash('sha256').update(s).digest('hex');
const PSEUDO_RE = /^[A-Za-z0-9_]{3,16}$/;

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  return { salt, hash: crypto.scryptSync(password, salt, 64).toString('hex') };
}
function checkPassword(password, salt, hash) {
  const h = crypto.scryptSync(password, salt, 64);
  const ref = Buffer.from(hash, 'hex');
  return ref.length === h.length && crypto.timingSafeEqual(h, ref);
}
function newSession(playerId) {
  const token = crypto.randomBytes(32).toString('hex');
  q.session.run(sha256(token), playerId, Date.now());
  return token;
}

// Valeurs de sauvegarde autorisées (le reste est ignoré).
const NUM_FIELDS = ['cash', 'cuts', 'level', 'xp', 'speed', 'gain', 'mult', 'regrow', 'mower', 'outfit', 'p0', 'p1', 'p2'];
const LIMITS = { cash: 1e12, cuts: 1e12, level: 50, xp: 1e9, speed: 10, gain: 20, mult: 10, regrow: 6, mower: 3, outfit: 3, p0: 1, p1: 1, p2: 1 };
function defaultSave() { return { cash: 0, cuts: 0, level: 1, xp: 0, speed: 0, gain: 0, mult: 0, regrow: 0, mower: 0, outfit: 0, p0: 0, p1: 0, p2: 0 }; }
function sanitizeSave(input) {
  const out = defaultSave();
  for (const k of NUM_FIELDS) {
    const v = Number(input && input[k]);
    if (Number.isFinite(v) && v >= 0) out[k] = Math.min(v, LIMITS[k]);
  }
  out.level = Math.max(1, Math.floor(out.level));
  return out;
}

function send(res, code, obj) {
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': ORIGIN,
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, OPTIONS',
  });
  res.end(JSON.stringify(obj));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', c => { data += c; if (data.length > 10000) { reject(new Error('too_big')); req.destroy(); } });
    req.on('end', () => { try { resolve(data ? JSON.parse(data) : {}); } catch { reject(new Error('bad_json')); } });
  });
}
function authPlayer(req) {
  const m = /^Bearer ([a-f0-9]{64})$/.exec(req.headers.authorization || '');
  return m ? q.getSession.get(sha256(m[1])) : undefined;
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') return send(res, 204, {});
  const url = new URL(req.url, 'http://x');
  try {
    if (req.method === 'POST' && url.pathname === '/api/register') {
      const { pseudo, password } = await readBody(req);
      if (typeof pseudo !== 'string' || !PSEUDO_RE.test(pseudo)) return send(res, 400, { error: 'pseudo_invalide' });
      if (typeof password !== 'string' || password.length < 8) return send(res, 400, { error: 'mot_de_passe_trop_court' });
      if (q.byPseudo.get(pseudo)) return send(res, 409, { error: 'pseudo_deja_pris' });
      const { salt, hash } = hashPassword(password);
      const info = q.insert.run(pseudo, salt, hash, Date.now());
      const token = newSession(Number(info.lastInsertRowid));
      return send(res, 201, { token, pseudo });
    }
    if (req.method === 'POST' && url.pathname === '/api/login') {
      const { pseudo, password } = await readBody(req);
      const p = typeof pseudo === 'string' ? q.byPseudo.get(pseudo) : undefined;
      if (!p || typeof password !== 'string' || !checkPassword(password, p.pass_salt, p.pass_hash))
        return send(res, 401, { error: 'identifiants_incorrects' });
      return send(res, 200, { token: newSession(p.id), pseudo: p.pseudo });
    }
    if (req.method === 'GET' && url.pathname === '/api/save') {
      const p = authPlayer(req);
      if (!p) return send(res, 401, { error: 'non_connecte' });
      return send(res, 200, { pseudo: p.pseudo, save: sanitizeSave(JSON.parse(p.save)) });
    }
    if (req.method === 'PUT' && url.pathname === '/api/save') {
      const p = authPlayer(req);
      if (!p) return send(res, 401, { error: 'non_connecte' });
      const body = await readBody(req);
      const save = sanitizeSave(body.save);
      q.saveOf.run(JSON.stringify(save), p.id);
      return send(res, 200, { ok: true, save });
    }
    if (req.method === 'GET' && url.pathname === '/api/health') return send(res, 200, { ok: true });
    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
      return res.end(fs.readFileSync(path.join(__dirname, 'index.html')));
    }
    send(res, 404, { error: 'introuvable' });
  } catch (e) {
    send(res, 400, { error: e.message || 'erreur' });
  }
});

server.listen(PORT, () => console.log(`Serveur Tondeuse 3D sur le port ${PORT}`));
