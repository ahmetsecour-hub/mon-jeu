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
CREATE TABLE IF NOT EXISTS global_events (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  kind TEXT NOT NULL,
  message TEXT NOT NULL,
  multiplier REAL NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS global_commands (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  value INTEGER NOT NULL,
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
const adminSessions = new Map();
const ADMIN_KEY = process.env.ADMIN_KEY || '';
function authAdmin(req) {
  const m = /^Bearer ([a-f0-9]{64})$/.exec(req.headers.authorization || '');
  if (!m) return false;
  const expiry = adminSessions.get(sha256(m[1]));
  if (!expiry || expiry < Date.now()) { adminSessions.delete(sha256(m[1])); return false; }
  return true;
}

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
const PET_FIELDS = Array.from({ length: 11 }, (_, i) => 'p' + i);
const NUM_FIELDS = ['cash', 'cuts', 'level', 'xp', 'speed', 'gain', 'mult', 'regrow', 'mower', 'outfit', 'eggs', 'placedEggs', 'baseLevel', ...PET_FIELDS];
const LIMITS = { cash: 1e12, cuts: 1e12, level: 200, xp: 1e9, speed: 10, gain: 20, mult: 10, regrow: 6, mower: 3, outfit: 3, eggs: 1000000, placedEggs: 1000000, baseLevel: 3, ...Object.fromEntries(PET_FIELDS.map(k => [k, 1])) };
function defaultSave() { return { cash: 0, cuts: 0, level: 1, xp: 0, speed: 0, gain: 0, mult: 0, regrow: 0, mower: 0, outfit: 0, eggs: 0, placedEggs: 0, baseLevel: 1, equippedPets: [], ...Object.fromEntries(PET_FIELDS.map(k => [k, 0])) }; }
function sanitizeSave(input) {
  const out = defaultSave();
  for (const k of NUM_FIELDS) {
    const v = Number(input && input[k]);
    if (Number.isFinite(v) && v >= 0) out[k] = Math.min(v, LIMITS[k]);
  }
  out.level = Math.max(1, Math.floor(out.level));
  out.equippedPets = Array.isArray(input && input.equippedPets) ? [...new Set(input.equippedPets.filter(k => PET_FIELDS.includes(k)))].slice(0, 3) : [];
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
    if (req.method === 'POST' && url.pathname === '/api/admin/login') {
      const { key } = await readBody(req);
      if (!ADMIN_KEY || typeof key !== 'string' || key.length > 200) return send(res, 503, { error: 'admin_non_configure' });
      const a = Buffer.from(key); const b = Buffer.from(ADMIN_KEY);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return send(res, 401, { error: 'cle_incorrecte' });
      const token = crypto.randomBytes(32).toString('hex');
      adminSessions.set(sha256(token), Date.now() + 8 * 60 * 60 * 1000);
      return send(res, 200, { token, expiresIn: 28800 });
    }
    if (req.method === 'POST' && url.pathname === '/api/admin/action') {
      if (!authAdmin(req)) return send(res, 401, { error: 'admin_non_connecte' });
      const body = await readBody(req);
      if (body.action === 'give_cash') {
        const amount = Math.floor(Number(body.amount));
        if (!Number.isSafeInteger(amount) || amount < 1 || amount > 1000000000) return send(res, 400, { error: 'montant_invalide' });
        const players = db.prepare('SELECT id, save FROM players').all();
        const update = db.prepare('UPDATE players SET save = ? WHERE id = ?');
        const apply = db.transaction(() => { for (const p of players) { const save = sanitizeSave(JSON.parse(p.save)); save.cash = Math.min(LIMITS.cash, save.cash + amount); update.run(JSON.stringify(save), p.id); } });
        apply();
        db.prepare('INSERT INTO global_commands (kind,value,created_at) VALUES (?,?,?)').run('cash', amount, Date.now());
        return send(res, 200, { ok: true, affected: players.length, message: amount + ' $ ajoutés aux sauvegardes et envoyés aux joueurs.' });
      }
      if (body.action === 'give_pet') {
        const field = ({ poulet: 'p0', mouton: 'p1', chevre: 'p2', tortue: 'p3', lion: 'p4', crabe: 'p5', crocodile_royal: 'p6', panda: 'p7', renard: 'p8', requin: 'p9', dragon: 'p10' })[body.pet];
        if (!field) return send(res, 400, { error: 'animal_invalide' });
        const players = db.prepare('SELECT id, save FROM players').all();
        const update = db.prepare('UPDATE players SET save = ? WHERE id = ?');
        const apply = db.transaction(() => { for (const p of players) { const save = sanitizeSave(JSON.parse(p.save)); save[field] = 1; update.run(JSON.stringify(save), p.id); } });
        apply();
        db.prepare('INSERT INTO global_commands (kind,value,created_at) VALUES (?,?,?)').run(field, 1, Date.now());
        return send(res, 200, { ok: true, affected: players.length, message: 'Animal offert aux sauvegardes et envoyé aux joueurs.' });
      }
      if (body.action === 'give_eggs') {
        const amount = Math.floor(Number(body.amount));
        if (!Number.isSafeInteger(amount) || amount < 1 || amount > 10000) return send(res, 400, { error: 'nombre_oeufs_invalide' });
        const players = db.prepare('SELECT id, save FROM players').all();
        const update = db.prepare('UPDATE players SET save = ? WHERE id = ?');
        const apply = db.transaction(() => { for (const p of players) { const save = sanitizeSave(JSON.parse(p.save)); save.eggs = Math.min(LIMITS.eggs, save.eggs + amount); update.run(JSON.stringify(save), p.id); } });
        apply();
        db.prepare('INSERT INTO global_commands (kind,value,created_at) VALUES (?,?,?)').run('eggs', amount, Date.now());
        return send(res, 200, { ok: true, affected: players.length, message: amount + ' œuf(s) ajouté(s) aux joueurs.' });
      }
      if (body.action === 'give_all_new_pets') {
        const players = db.prepare('SELECT id, save FROM players').all();
        const fields = ['p3','p4','p5','p6','p7','p8','p9','p10'];
        const update = db.prepare('UPDATE players SET save = ? WHERE id = ?');
        const apply = db.transaction(() => { for (const p of players) { const save = sanitizeSave(JSON.parse(p.save)); for (const field of fields) save[field] = 1; update.run(JSON.stringify(save), p.id); } });
        apply();
        const add = db.prepare('INSERT INTO global_commands (kind,value,created_at) VALUES (?,?,?)');
        for (const field of fields) add.run(field, 1, Date.now());
        return send(res, 200, { ok: true, affected: players.length, message: 'Les 8 nouveaux animaux ont été offerts !' });
      }
      if (body.action === 'event') {
        const events = { pluie: ['Pluie d’argent', 2], doree: ['Herbe dorée', 3], fete: ['Fête du serveur', 2], chance: ['Chance du serveur', 4], herbe: ['Herbe ultra-rapide', 3] };
        const event = events[body.kind];
        if (!event) return send(res, 400, { error: 'evenement_invalide' });
        const minutes = Math.max(1, Math.min(60, Math.floor(Number(body.minutes) || 5)));
        db.prepare('INSERT INTO global_events (id,kind,message,multiplier,expires_at) VALUES (1,?,?,?,?) ON CONFLICT(id) DO UPDATE SET kind=excluded.kind,message=excluded.message,multiplier=excluded.multiplier,expires_at=excluded.expires_at')
          .run(body.kind, event[0], event[1], Date.now() + minutes * 60000);
        const suffix = body.kind === 'chance' ? ' · œufs plus chanceux' : body.kind === 'herbe' ? ' · repousse accélérée' : ' · gains multipliés';
        return send(res, 200, { ok: true, message: event[0] + ' x' + event[1] + ' lancé pendant ' + minutes + ' minute(s)' + suffix + '.' });
      }
      if (body.action === 'stop_event') { db.prepare('DELETE FROM global_events WHERE id=1').run(); return send(res, 200, { ok: true, message: 'Événement arrêté.' }); }
      return send(res, 400, { error: 'action_inconnue' });
    }
    if (req.method === 'GET' && url.pathname === '/api/commands') {
      const rawAfter = url.searchParams.get('after');
      const since = url.searchParams.get('since');
      const latest = Number(db.prepare('SELECT COALESCE(MAX(id),0) AS id FROM global_commands').get().id);
      let commands;
      if (rawAfter !== null) {
        const after = Math.max(0, Math.floor(Number(rawAfter) || 0));
        commands = db.prepare('SELECT id,kind,value FROM global_commands WHERE id>? ORDER BY id LIMIT 100').all(after);
      } else if (since !== null) {
        const timestamp = Math.max(0, Math.floor(Number(since) || 0));
        commands = db.prepare('SELECT id,kind,value FROM global_commands WHERE created_at>=? ORDER BY id LIMIT 100').all(timestamp);
      } else return send(res, 200, { commands: [], latest });
      return send(res, 200, { commands, latest });
    }
    if (req.method === 'GET' && url.pathname === '/api/event') {
      let event = db.prepare('SELECT kind,message,multiplier,expires_at FROM global_events WHERE id=1').get();
      if (event && event.expires_at <= Date.now()) { db.prepare('DELETE FROM global_events WHERE id=1').run(); event = null; }
      return send(res, 200, { event: event || null });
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
