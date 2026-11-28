export const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
export const SHA_RE = /^[0-9a-f]{64}$/;
export const HOST_RE = /^[A-Za-z0-9][A-Za-z0-9.-]{0,253}$/;
export const USER_RE = /^[a-z_][a-z0-9_-]{0,31}$/;
export const BIN_RE = /^\/[A-Za-z0-9_./-]{1,200}$/;
export const KEYDIR_RE = /^\/(?:[A-Za-z0-9._-]+\/)*[A-Za-z0-9._-]+$/;

export function bad(message, status = 400) {
  const err = new Error(message);
  err.status = status;
  return err;
}

export function check(value, pattern, message) {
  if (typeof value !== 'string' || !pattern.test(value) || value.split('/').includes('..')) {
    throw bad(message);
  }
  return value;
}

export function redact(text, secrets) {
  let out = String(text ?? '');
  const list = [...secrets].filter((item) => typeof item === 'string' && item.length > 0);
  list.sort((a, b) => b.length - a.length);
  for (const secret of list) out = out.split(secret).join('[redacted]');
  return out;
}

export function loadHosts(raw) {
  const data = typeof raw === 'string' ? JSON.parse(raw) : raw;
  const operator = {
    host: check(data.operator?.host, HOST_RE, 'operator host is invalid'),
    user: check(data.operator?.user, USER_RE, 'operator user is invalid'),
    shirudo: check(data.operator?.shirudo, BIN_RE, 'operator shirudo path is invalid'),
    keysDir: check(data.operator?.keysDir, KEYDIR_RE, 'operator keysDir must be an absolute path')
  };
  const targets = (data.targets || []).map((target) => ({
    name: check(target.name, NAME_RE, 'target name is invalid'),
    host: check(target.host, HOST_RE, 'target host is invalid'),
    user: check(target.user, USER_RE, 'target user is invalid'),
    shirudo: check(target.shirudo, BIN_RE, 'target shirudo path is invalid')
  }));
  if (!targets.length) throw bad('hosts file has no targets');
  const names = new Set();
  for (const target of targets) {
    if (names.has(target.name)) throw bad(`duplicate target ${target.name}`);
    names.add(target.name);
  }
  return { operator, targets };
}

export function targetByName(hosts, name) {
  check(name, NAME_RE, 'target name is invalid');
  const target = hosts.targets.find((item) => item.name === name);
  if (!target) throw bad('unknown target', 404);
  return target;
}

function lines(parts) {
  return parts.join('\n');
}

export function statusScript(bin) {
  return lines(['set -euo pipefail', 'ulimit -l unlimited', `exec ${bin} status --json`]);
}

export function listScript(bin) {
  return lines(['set -euo pipefail', 'ulimit -l unlimited', `exec ${bin} upatch list --json`]);
}

export function loadScript(bin) {
  return lines([
    'set -euo pipefail',
    'ulimit -l unlimited',
    'umask 077',
    'tmp=$(mktemp /tmp/shirudo-mgr.XXXXXX.upatch)',
    'trap \'rm -f "$tmp"\' EXIT',
    'cat > "$tmp"',
    `${bin} upatch load --report=- "$tmp"`
  ]);
}

export function unloadBuildScript({ bin, name, sha, keysB64 }) {
  check(keysB64, /^[A-Za-z0-9+/]+=*$/, 'keys encoding is invalid');
  return lines([
    'set -euo pipefail',
    'ulimit -l unlimited',
    'umask 077',
    'tmp=$(mktemp /tmp/shirudo-mgr.XXXXXX.upatch)',
    'trap \'rm -f "$tmp"\' EXIT',
    `keys=$(printf %s ${keysB64} | base64 -d)`,
    `${bin} build --unload ${name} --payload-sha256 ${sha} --keys-dir "$keys" -o "$tmp" >/dev/null`,
    'cat "$tmp"'
  ]);
}

export function unloadApplyScript(bin) {
  return lines([
    'set -euo pipefail',
    'ulimit -l unlimited',
    'umask 077',
    'tmp=$(mktemp /tmp/shirudo-mgr.XXXXXX.upatch)',
    'trap \'rm -f "$tmp"\' EXIT',
    'cat > "$tmp"',
    `${bin} upatch unload --report=- "$tmp"`
  ]);
}

export function remoteCommand(script) {
  const encoded = Buffer.from(script).toString('base64');
  return `bash -c 'eval "$(printf %s ${encoded} | base64 -d)"'`;
}

export function loadedUpatches(listDoc) {
  const rows = Array.isArray(listDoc?.upatches) ? listDoc.upatches : [];
  return rows.filter((row) => row && row.loaded === true && row.type === 'load' && SHA_RE.test(row.payload_sha256 || '') && NAME_RE.test(row.name || ''));
}
