const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin123';
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DB = path.join(DATA_DIR, 'db.json');
const blankDatabase = () => ({ academy: { name: 'TARGET FENCING ACADEMY', tagline: 'منذ 2014 · استاد القاهرة' }, players: [] });
fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(DB)) fs.writeFileSync(DB, JSON.stringify(blankDatabase(), null, 2), 'utf8');

const load = () => JSON.parse(fs.readFileSync(DB, 'utf8'));
const save = data => {
  fs.writeFileSync(DB + '.tmp', JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(DB + '.tmp', DB);
};
const str = (v, n) => String(v ?? '').trim().slice(0, n);
const passwordHash = password => {
  const salt = crypto.randomBytes(16).toString('hex');
  return `${salt}:${crypto.scryptSync(String(password), salt, 64).toString('hex')}`;
};
const passwordMatches = (password, stored) => {
  if (!stored || !stored.includes(':')) return false;
  const [salt, hash] = stored.split(':');
  const actual = crypto.scryptSync(String(password), salt, 64);
  const expected = Buffer.from(hash, 'hex');
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
};
const cleanPlayer = (input, id, previous = {}) => {
  const newPassword = String(input.accessPassword || '').trim();
  return {
    id,
    name: str(input.name, 80) || 'بدون اسم',
    age: Math.max(0, Math.min(99, +input.age || 0)),
    photo: str(input.photo, 500),
    accessPassword: newPassword ? passwordHash(newPassword) : previous.accessPassword || '',
    updates: (Array.isArray(input.updates) ? input.updates : []).map(update => ({
      date: /^\d{4}-\d{2}-\d{2}$/.test(update.date) ? update.date : '',
      type: str(update.type, 40) || 'تدريب',
      title: str(update.title, 100),
      note: str(update.note, 2000)
    })).filter(update => update.date && (update.title || update.note)).sort((a, b) => a.date.localeCompare(b.date)).slice(-2000)
  };
};

const adminTokens = new Map();
const playerTokens = new Map();
const failures = new Map();
const app = express();
app.use(express.json({ limit: '1mb' }));

function adminAuth(req, res, next) {
  const expiry = adminTokens.get(req.get('x-token'));
  if (expiry && expiry > Date.now()) return next();
  return res.status(401).json({ error: 'انتهت الجلسة، سجّل الدخول مرة أخرى' });
}

app.post('/api/login', (req, res) => {
  const ip = req.ip;
  const failure = failures.get(ip) || { count: 0, at: 0 };
  if (failure.count >= 5 && Date.now() - failure.at < 10 * 60_000) return res.status(429).json({ error: 'محاولات كثيرة، جرّب بعد عشر دقائق' });
  const supplied = Buffer.from(String(req.body.password || ''));
  const expected = Buffer.from(ADMIN_PASSWORD);
  const ok = supplied.length === expected.length && crypto.timingSafeEqual(supplied, expected);
  if (!ok) {
    failures.set(ip, { count: failure.count + 1, at: Date.now() });
    return res.status(401).json({ error: 'كلمة السر غير صحيحة' });
  }
  failures.delete(ip);
  const token = crypto.randomBytes(32).toString('hex');
  adminTokens.set(token, Date.now() + 12 * 3600_000);
  return res.json({ token });
});

// Public visitors can see the player directory, but never their private reports.
app.get('/api/data', (req, res) => {
  const db = load();
  res.json({ academy: db.academy, players: db.players.map(({ id, name, photo }) => ({ id, name, photo })) });
});

app.get('/api/admin/data', adminAuth, (req, res) => {
  const db = load();
  res.json({ academy: db.academy, players: db.players.map(({ accessPassword, ...player }) => player) });
});

app.post('/api/player/:id/login', (req, res) => {
  const key = `${req.ip}:${req.params.id}`;
  const failure = failures.get(key) || { count: 0, at: 0 };
  if (failure.count >= 5 && Date.now() - failure.at < 10 * 60_000) return res.status(429).json({ error: 'محاولات كثيرة، جرّب بعد عشر دقائق' });
  const player = load().players.find(item => item.id === req.params.id);
  if (!player || !passwordMatches(req.body.password, player.accessPassword)) {
    failures.set(key, { count: failure.count + 1, at: Date.now() });
    return res.status(401).json({ error: 'كلمة السر غير صحيحة' });
  }
  failures.delete(key);
  const token = crypto.randomBytes(32).toString('hex');
  playerTokens.set(token, { id: player.id, expiry: Date.now() + 8 * 3600_000 });
  res.json({ token });
});

app.get('/api/player/:id', (req, res) => {
  const session = playerTokens.get(req.get('x-player-token'));
  if (!session || session.id !== req.params.id || session.expiry <= Date.now()) return res.status(401).json({ error: 'سجّل الدخول لعرض ملف اللاعب' });
  const player = load().players.find(item => item.id === req.params.id);
  if (!player) return res.status(404).json({ error: 'اللاعب غير موجود' });
  const { accessPassword, ...privateProfile } = player;
  res.json(privateProfile);
});

app.put('/api/academy', adminAuth, (req, res) => {
  const db = load();
  db.academy = { ...db.academy, name: str(req.body.name, 80) || 'TARGET FENCING ACADEMY', tagline: str(req.body.tagline, 120) };
  save(db);
  res.json(db.academy);
});

app.post('/api/players', adminAuth, (req, res) => {
  if (String(req.body.accessPassword || '').trim().length < 4) return res.status(400).json({ error: 'كلمة سر اللاعب لازم تكون 4 أحرف على الأقل' });
  const db = load();
  const player = cleanPlayer(req.body, crypto.randomUUID());
  db.players.push(player);
  save(db);
  const { accessPassword, ...safePlayer } = player;
  res.json(safePlayer);
});

app.put('/api/players/:id', adminAuth, (req, res) => {
  const db = load();
  const index = db.players.findIndex(item => item.id === req.params.id);
  if (index < 0) return res.status(404).json({ error: 'اللاعب غير موجود' });
  db.players[index] = cleanPlayer(req.body, req.params.id, db.players[index]);
  save(db);
  const { accessPassword, ...safePlayer } = db.players[index];
  res.json(safePlayer);
});

app.delete('/api/players/:id', adminAuth, (req, res) => {
  const db = load();
  db.players = db.players.filter(player => player.id !== req.params.id);
  save(db);
  res.json({ ok: true });
});

app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin.html')));
app.get('/players', (req, res) => res.sendFile(path.join(__dirname, 'public', 'players.html')));
app.use(express.static(path.join(__dirname, 'public')));
app.listen(PORT, () => console.log(`Target Fencing Academy: http://localhost:${PORT} (admin: /admin)`));
