import { spawn } from 'node:child_process';
import { redact, remoteCommand } from './lib.js';

export function runRemote({
  sshBin = 'ssh',
  identity,
  user,
  host,
  script,
  input = Buffer.alloc(0),
  secrets = [],
  timeoutMs = 120000
}) {
  const args = [
    '-T',
    '-o', 'BatchMode=yes',
    '-o', 'StrictHostKeyChecking=accept-new',
    '-o', 'IdentitiesOnly=yes',
    '-o', 'ConnectTimeout=10',
    '-i', identity,
    `${user}@${host}`,
    remoteCommand(script)
  ];
  return new Promise((resolve, reject) => {
    const child = spawn(sshBin, args, { stdio: ['pipe', 'pipe', 'pipe'] });
    const out = [];
    const err = [];
    let settled = false;
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
    }, timeoutMs);
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (error) reject(error);
      else resolve(value);
    };
    child.stdout.on('data', (chunk) => out.push(chunk));
    child.stderr.on('data', (chunk) => err.push(chunk));
    child.stdin.on('error', (error) => {
      if (error.code === 'EPIPE') return;
      finish(error);
    });
    child.on('error', (error) => finish(error));
    child.on('close', (code) => {
      const stdout = Buffer.concat(out);
      const stderr = redact(Buffer.concat(err).toString('utf8'), secrets);
      if (code !== 0) {
        const error = new Error(stderr.trim() || `remote command exited ${code}`);
        error.status = 502;
        error.remoteStatus = code;
        finish(error);
        return;
      }
      finish(null, { stdout, stderr });
    });
    child.stdin.end(input);
  });
}
