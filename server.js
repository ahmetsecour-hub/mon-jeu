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
  created_at INTEGER NOT NULL,
  last_seen INTEGER NOT NULL DEFAULT 0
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
CREATE TABLE IF NOT EXISTS bans (
  player_id INTEGER PRIMARY KEY REFERENCES players(id),
  reason TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER,
  created_by INTEGER NOT NULL REFERENCES players(id)
);
`);
try { db.exec('ALTER TABLE sessions ADD COLUMN last_seen INTEGER NOT NULL DEFAULT 0'); } catch {}

const q = {
  byPseudo: db.prepare('SELECT * FROM players WHERE pseudo = ?'),
  insert: db.prepare('INSERT INTO players (pseudo, pass_salt, pass_hash, created_at) VALUES (?, ?, ?, ?)'),
  session: db.prepare('INSERT INTO sessions (token_hash, player_id, created_at, last_seen) VALUES (?, ?, ?, ?)'),
  touchSession: db.prepare('UPDATE sessions SET last_seen = ? WHERE token_hash = ?'),
  activeSessions: db.prepare('SELECT player_id, MAX(last_seen) AS last_seen FROM sessions GROUP BY player_id'),
  getSession: db.prepare('SELECT p.* FROM sessions s JOIN players p ON p.id = s.player_id WHERE s.token_hash = ?'),
  saveOf: db.prepare('UPDATE players SET save = ? WHERE id = ?'),
  byId: db.prepare('SELECT * FROM players WHERE id = ?'),
  allPlayers: db.prepare('SELECT id, pseudo FROM players ORDER BY pseudo COLLATE NOCASE'),
  banOf: db.prepare('SELECT * FROM bans WHERE player_id = ?'),
  saveBan: db.prepare('INSERT INTO bans (player_id,reason,created_at,expires_at,created_by) VALUES (?,?,?,?,?) ON CONFLICT(player_id) DO UPDATE SET reason=excluded.reason,created_at=excluded.created_at,expires_at=excluded.expires_at,created_by=excluded.created_by'),
  deleteBan: db.prepare('DELETE FROM bans WHERE player_id = ?'),
  allBans: db.prepare('SELECT * FROM bans'),
};

const sha256 = s => crypto.createHash('sha256').update(s).digest('hex');
const PSEUDO_RE = /^[A-Za-z0-9_]{3,16}$/;
const adminSessions = new Map();
const ADMIN_KEY = process.env.ADMIN_KEY || '';
const OWNER_PSEUDO = (process.env.OWNER_PSEUDO || '').trim().toLowerCase();
function authAdmin(req) {
  const m = /^Bearer ([a-f0-9]{64})$/.exec(req.headers.authorization || '');
  if (!m) return false;
  const key = sha256(m[1]);
  const session = adminSessions.get(key);
  if (!session || session.expiresAt < Date.now()) { adminSessions.delete(key); return false; }
  return session;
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
  const now = Date.now();
  q.session.run(sha256(token), playerId, now, now);
  return token;
}

// Valeurs de sauvegarde autorisées (le reste est ignoré).
const PET_FIELDS = Array.from({ length: 12 }, (_, i) => 'p' + i);
const NUM_FIELDS = ['cash', 'cuts', 'level', 'xp', 'speed', 'gain', 'mult', 'regrow', 'mower', 'outfit', 'land', 'eggs', 'pass1', 'pass2', 'pass3', 'pass4', 'pass5', 'crown', 'fly', ...PET_FIELDS];
const MAX_SAFE = Number.MAX_SAFE_INTEGER;
const LIMITS = { cash: MAX_SAFE, cuts: MAX_SAFE, level: 100000, xp: MAX_SAFE, speed: 10, gain: 20, mult: 10, regrow: 6, mower: 6, outfit: 3, land: 2, eggs: 1000000000, pass1:1, pass2:1, pass3:1, pass4:1, pass5:1, crown:1, fly:1, ...Object.fromEntries(PET_FIELDS.map(k => [k, 1])) };
function defaultSave() { return { cash: 0, cuts: 0, level: 1, xp: 0, speed: 0, gain: 0, mult: 0, regrow: 0, mower: 0, outfit: 0, land: 0, eggs: 0, pass1:0, pass2:0, pass3:0, pass4:0, pass5:0, crown:0, fly:0, placedPets: [], items: [], ...Object.fromEntries(PET_FIELDS.map(k => [k, 0])) }; }
function sanitizeSave(input) {
  const out = defaultSave();
  for (const k of NUM_FIELDS) {
    const v = Number(input && input[k]);
    if (Number.isFinite(v) && v >= 0) out[k] = Math.min(v, LIMITS[k]);
  }
  out.level = Math.max(1, Math.floor(out.level));
  const pets = input && Array.isArray(input.placedPets) ? input.placedPets : [];
  out.placedPets = [...new Set(pets.filter(k => PET_FIELDS.includes(k)))];
  const items = input && Array.isArray(input.items) ? input.items : [];
  out.items = [...new Set(items.filter(k => typeof k === 'string' && /^[a-z0-9_-]{1,40}$/i.test(k)))].slice(0, 100);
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
  if (!m) return undefined;
  const tokenHash = sha256(m[1]);
  const p = q.getSession.get(tokenHash);
  if (!p) return undefined;
  const ban = q.banOf.get(p.id);
  if (ban && (ban.expires_at === null || ban.expires_at > Date.now())) return undefined;
  if (ban) q.deleteBan.run(p.id);
  q.touchSession.run(Date.now(), tokenHash);
  return p;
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
      const ban = q.banOf.get(p.id);
      if (ban && (ban.expires_at === null || ban.expires_at > Date.now())) {
        return send(res, 403, { error: 'compte_banni', reason: ban.reason, expiresAt: ban.expires_at });
      }
      if (ban) q.deleteBan.run(p.id);
      return send(res, 200, { token: newSession(p.id), pseudo: p.pseudo });
    }
    if (req.method === 'GET' && url.pathname === '/api/owner/status') {
      const player = authPlayer(req);
      if (!player) return send(res, 401, { error: 'non_connecte' });
      return send(res, 200, { isOwner: !!OWNER_PSEUDO && player.pseudo.toLowerCase() === OWNER_PSEUDO });
    }
    if (req.method === 'POST' && url.pathname === '/api/admin/login') {
      const owner = authPlayer(req);
      if (!OWNER_PSEUDO || !owner || owner.pseudo.toLowerCase() !== OWNER_PSEUDO)
        return send(res, 403, { error: 'proprietaire_uniquement' });
      const { key } = await readBody(req);
      if (!ADMIN_KEY || typeof key !== 'string' || key.length > 200) return send(res, 503, { error: 'admin_non_configure' });
      const a = Buffer.from(key); const b = Buffer.from(ADMIN_KEY);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return send(res, 401, { error: 'cle_incorrecte' });
      const token = crypto.randomBytes(32).toString('hex');
      adminSessions.set(sha256(token), { expiresAt: Date.now() + 8 * 60 * 60 * 1000, playerId: owner.id });
      return send(res, 200, { token, expiresIn: 28800 });
    }
    if (req.method === 'GET' && url.pathname === '/api/admin/players') {
      const admin = authAdmin(req);
      if (!admin) return send(res, 401, { error: 'admin_non_connecte' });
      const bans = new Map(q.allBans.all().map(b => [b.player_id, b]));
      const seen = new Map(q.activeSessions.all().map(x => [x.player_id, x.last_seen]));
      const players = q.allPlayers.all().map(p => {
        const ban = bans.get(p.id);
        const active = !!ban && (ban.expires_at === null || ban.expires_at > Date.now());
        if (ban && !active) q.deleteBan.run(p.id);
        return { id: p.id, pseudo: p.pseudo, online: (seen.get(p.id) || 0) > Date.now() - 90000, banned: active, reason: active ? ban.reason : null, expiresAt: active ? ban.expires_at : null };
      });
      return send(res, 200, { players });
    }
    if (req.method === 'POST' && url.pathname === '/api/admin/ban') {
      const admin = authAdmin(req);
      if (!admin) return send(res, 401, { error: 'admin_non_connecte' });
      const body = await readBody(req);
      const playerId = Math.floor(Number(body.playerId));
      const minutes = Number(body.minutes);
      const reason = typeof body.reason === 'string' ? body.reason.trim().slice(0, 300) : '';
      if (!Number.isSafeInteger(playerId) || playerId < 1 || ![0,10,30,50,60,180,1440].includes(minutes) || !reason)
        return send(res, 400, { error: 'parametres_bannissement_invalides' });
      if (playerId === admin.playerId) return send(res, 400, { error: 'impossible_de_se_bannir' });
      if (!q.byId.get(playerId)) return send(res, 404, { error: 'joueur_introuvable' });
      const now = Date.now(), expiresAt = minutes === 0 ? null : now + minutes * 60000;
      q.saveBan.run(playerId, reason, now, expiresAt, admin.playerId);
      return send(res, 200, { ok: true, message: 'Bannissement enregistré.' });
    }
    if (req.method === 'POST' && url.pathname === '/api/admin/unban') {
      const admin = authAdmin(req);
      if (!admin) return send(res, 401, { error: 'admin_non_connecte' });
      const body = await readBody(req);
      const playerId = Math.floor(Number(body.playerId));
      if (!Number.isSafeInteger(playerId) || playerId < 1) return send(res, 400, { error: 'joueur_invalide' });
      q.deleteBan.run(playerId);
      return send(res, 200, { ok: true, message: 'Bannissement retiré.' });
    }
    if (req.method === 'POST' && url.pathname === '/api/owner/action') {
      const admin = authAdmin(req);
      if (!admin) return send(res, 401, { error: 'admin_non_connecte' });
      const owner = q.byId.get(admin.playerId);
      if (!owner || !OWNER_PSEUDO || owner.pseudo.toLowerCase() !== OWNER_PSEUDO)
        return send(res, 403, { error: 'proprietaire_uniquement' });
      const body = await readBody(req);
      const save = sanitizeSave(JSON.parse(owner.save));
      if (body.action === 'add_cash') {
        const amount = Math.floor(Number(body.amount));
        if (!Number.isSafeInteger(amount) || amount < 0) return send(res, 400, { error: 'montant_invalide' });
        save.cash = Math.min(LIMITS.cash, save.cash + amount);
      } else if (body.action === 'set_crown') {
        save.crown = body.enabled ? 1 : 0;
      } else if (body.action === 'set_fly') {
        save.fly = body.enabled ? 1 : 0;
      } else if (body.action === 'add_eggs') {
        const amount = Math.floor(Number(body.amount));
        if (!Number.isSafeInteger(amount) || amount < 0) return send(res, 400, { error: 'nombre_oeufs_invalide' });
        save.eggs = Math.min(LIMITS.eggs, save.eggs + amount);
      } else if (body.action === 'unlock_all_pets') {
        for (const field of PET_FIELDS) save[field] = 1;
      } else if (body.action === 'unlock_all_mowers') {
        save.mower = 6;
      } else if (body.action === 'unlock_all_items') {
        save.speed = 10; save.gain = 20; save.mult = 10; save.regrow = 6; save.outfit = 3; save.land = 2;
      } else if (body.action === 'set_level') {
        const level = Math.floor(Number(body.level));
        if (!Number.isSafeInteger(level) || level < 1 || level > 100000) return send(res, 400, { error: 'niveau_invalide' });
        save.level = level;
      } else if (body.action === 'set_cash') {
        const amount = Math.floor(Number(body.amount));
        if (!Number.isSafeInteger(amount) || amount < 0) return send(res, 400, { error: 'montant_invalide' });
        save.cash = Math.min(LIMITS.cash, amount);
      } else if (body.action === 'set_eggs') {
        const amount = Math.floor(Number(body.amount));
        if (!Number.isSafeInteger(amount) || amount < 0) return send(res, 400, { error: 'nombre_oeufs_invalide' });
        save.eggs = Math.min(LIMITS.eggs, amount);
      } else return send(res, 400, { error: 'action_inconnue' });
      q.saveOf.run(JSON.stringify(save), owner.id);
      return send(res, 200, { ok: true, save });
    }
    if (req.method === 'POST' && url.pathname === '/api/admin/action') {
      if (!authAdmin(req)) return send(res, 401, { error: 'admin_non_connecte' });
      const body = await readBody(req);
      if (body.action === 'give_pet') {
        const field = ({ poulet: 'p0', mouton: 'p1', chevre: 'p2', tortue: 'p3', lion: 'p4', crabe: 'p5', crocodile_royal: 'p6', panda: 'p7', renard: 'p8', requin: 'p9', dragon: 'p10', aigle_royal: 'p11' })[body.pet];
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
        const events = { pluie: ['Pluie d’argent', 2], doree: ['Herbe dorée', 3], fete: ['Fête du serveur', 2], chance: ['Chance du serveur', 4], herbe: ['Herbe ultra-rapide', 3], tacos: ['Fête des tacos', 1], crabe: ['Événement crabe', 1] };
        const event = events[body.kind];
        if (!event) return send(res, 400, { error: 'evenement_invalide' });
        const minutes = Math.max(1, Math.min(60, Math.floor(Number(body.minutes) || 5)));
        db.prepare('INSERT INTO global_events (id,kind,message,multiplier,expires_at) VALUES (1,?,?,?,?) ON CONFLICT(id) DO UPDATE SET kind=excluded.kind,message=excluded.message,multiplier=excluded.multiplier,expires_at=excluded.expires_at')
          .run(body.kind, event[0], event[1], Date.now() + minutes * 60000);
        const suffix = body.kind === 'chance' ? ' · œufs plus chanceux' : body.kind === 'herbe' ? ' · repousse accélérée' : ['tacos','crabe'].includes(body.kind) ? ' · musique originale activable en touchant la bannière' : ' · gains multipliés';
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
      return send(res, 200, { pseudo: p.pseudo, hasSave: p.save !== '{}', save: sanitizeSave(JSON.parse(p.save)) });
    }
    if (req.method === 'PUT' && url.pathname === '/api/save') {
      const p = authPlayer(req);
      if (!p) return send(res, 401, { error: 'non_connecte' });
      const body = await readBody(req);
      const save = sanitizeSave(body.save);
      if (!OWNER_PSEUDO || p.pseudo.toLowerCase() !== OWNER_PSEUDO) {
        const previous = sanitizeSave(JSON.parse(p.save));
        save.crown = previous.crown;
        save.fly = previous.fly;
      }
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
