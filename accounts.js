import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { bad } from './lib.js';

export const USERNAME_RE = /^[a-z][a-z0-9_-]{0,31}$/;
export const ROLES = new Set(['viewer', 'operator', 'admin']);
export const MIN_PASSWORD = 12;

const KEYLEN = 32;
const SALT_LEN = 16;
const SCRYPT = { N: 16384, r: 8, p: 1 };

export function hashPassword(password) {
  if (typeof password !== 'string' || password.length < MIN_PASSWORD) {
    throw bad('password must be at least 12 characters');
  }
  const salt = crypto.randomBytes(SALT_LEN);
  const hash = crypto.scryptSync(password, salt, KEYLEN, SCRYPT);
  return { hash: hash.toString('hex'), salt: salt.toString('hex') };
}

export function createUser(username, role, password) {
  if (typeof username !== 'string' || !USERNAME_RE.test(username)) throw bad('username is invalid');
  if (!ROLES.has(role)) throw bad('role is invalid');
  const { hash, salt } = hashPassword(password);
  return {
    id: crypto.randomUUID(),
    username,
    role,
    disabled: false,
    hash,
    salt
  };
}

const DUMMY = hashPassword(crypto.randomBytes(24).toString('hex'));

export function verifyPassword(password, user) {
  const salt = Buffer.from(String(user?.salt || ''), 'hex');
  const expected = Buffer.from(String(user?.hash || ''), 'hex');
  if (salt.length !== SALT_LEN || expected.length !== KEYLEN) return false;
  const actual = crypto.scryptSync(String(password ?? ''), salt, KEYLEN, SCRYPT);
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

export function passwordMatches(password, user) {
  return verifyPassword(password, user || DUMMY);
}

export function publicUser(user) {
  return { username: user.username, role: user.role, disabled: user.disabled };
}

export function isLastEnabledAdmin(list, user) {
  if (!user || user.role !== 'admin' || user.disabled) return false;
  let count = 0;
  for (const item of list) {
    if (item.role === 'admin' && !item.disabled) count += 1;
  }
  return count <= 1;
}

function hexField(value, size) {
  if (typeof value !== 'string' || value.length !== size * 2 || !/^[0-9a-f]+$/.test(value)) {
    throw new Error('users file is invalid');
  }
  return value;
}

function normalizeStoredUser(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('users file is invalid');
  if (typeof raw.username !== 'string' || !USERNAME_RE.test(raw.username)) throw new Error('users file is invalid');
  if (!ROLES.has(raw.role)) throw new Error('users file is invalid');
  if (typeof raw.disabled !== 'boolean') throw new Error('users file is invalid');
  if (typeof raw.id !== 'string' || !/^[0-9a-f-]{16,80}$/i.test(raw.id)) throw new Error('users file is invalid');
  return {
    id: raw.id,
    username: raw.username,
    role: raw.role,
    disabled: raw.disabled,
    hash: hexField(raw.hash, KEYLEN),
    salt: hexField(raw.salt, SALT_LEN)
  };
}

function restrict(file) {
  try {
    fs.chmodSync(file, 0o600);
  } catch (err) {
    if (err.code !== 'EPERM' && err.code !== 'EROFS' && err.code !== 'EBUSY') throw err;
  }
}

export function saveUsers(file, users) {
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true });
  const payload = `${JSON.stringify({ users }, null, 2)}\n`;
  const tmp = path.join(dir, `.${path.basename(file)}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`);
  fs.writeFileSync(tmp, payload, { mode: 0o600 });
  try {
    try {
      fs.renameSync(tmp, file);
    } catch (err) {
      // A bind-mounted file cannot be replaced with rename.
      if (err.code !== 'EBUSY' && err.code !== 'EXDEV' && err.code !== 'EPERM') throw err;
      fs.writeFileSync(file, payload, { mode: 0o600 });
    }
    restrict(file);
  } finally {
    fs.rmSync(tmp, { force: true });
  }
}

export function loadOrBootstrap(file, bootstrapPassword) {
  let parsed = null;
  if (fs.existsSync(file)) {
    const raw = fs.readFileSync(file, 'utf8');
    if (raw.trim()) {
      try {
        parsed = JSON.parse(raw);
      } catch {
        throw new Error('users file is invalid');
      }
    }
  }
  if (parsed && !Array.isArray(parsed.users)) throw new Error('users file is invalid');
  const list = parsed ? parsed.users : null;
  if (!list || list.length === 0) {
    const admin = createUser('admin', 'admin', bootstrapPassword);
    saveUsers(file, [admin]);
    return [admin];
  }
  const users = list.map(normalizeStoredUser);
  const names = new Set();
  for (const user of users) {
    if (names.has(user.username)) throw new Error('users file is invalid');
    names.add(user.username);
  }
  return users;
}
