/**
 * @module RunWebScript
 * Thuật toán: Khởi chạy `@sda/web` (`dev` hoặc `start` standalone) có đồng bộ `WEB_PORT`, `NEXT_DIST_DIR` và `INTERNAL_API_ORIGIN` từ `.env` gốc
 * (dùng `util.parseEnv` chuẩn Node 24 để không hỏng giá trị nhiều dòng như `DATABASE_CA_CERT` và ưu tiên `WEB_PORT` thay vì `PORT` của API).
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseEnv } from 'node:util';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(scriptDir, '..');
const repoRoot = path.resolve(webDir, '../..');
const mode = process.argv[2] === 'start' ? 'start' : 'dev';

function loadDotenvFallback(filePath) {
  if (!fs.existsSync(filePath)) return {};
  try {
    const content = fs.readFileSync(filePath, 'utf8');
    return parseEnv(content);
  } catch {
    return {};
  }
}

const mergedEnv = {
  ...loadDotenvFallback(path.join(repoRoot, '.local', 'dev.env')),
  ...loadDotenvFallback(path.join(repoRoot, '.env')),
  ...process.env,
};

// BUG-11: Ưu tiên WEB_PORT trước thay vì PORT (vốn là cổng API 3001/3201) để tránh va chạm EADDRINUSE.
const resolvedPort = String(process.env['WEB_PORT'] || mergedEnv['WEB_PORT'] || '3000').trim();
const resolvedHost = String(mergedEnv['HOSTNAME'] || '127.0.0.1').trim();
const resolvedDistDir = String(mergedEnv['NEXT_DIST_DIR'] || '.next').trim() || '.next';
mergedEnv['PORT'] = resolvedPort;
mergedEnv['HOSTNAME'] = resolvedHost;
mergedEnv['NEXT_DIST_DIR'] = resolvedDistDir;

console.log(
  `[@sda/web] Starting Next.js (${mode}) — khuyến nghị truy cập: http://localhost:${resolvedPort} (bind ${resolvedHost}:${resolvedPort})`,
);

const childArgs =
  mode === 'start'
    ? [path.join(webDir, resolvedDistDir, 'standalone', 'apps', 'web', 'server.js')]
    : [
        path.join(webDir, 'node_modules', 'next', 'dist', 'bin', 'next'),
        'dev',
        '--hostname',
        resolvedHost,
        '--port',
        resolvedPort,
      ];

const child = spawn(process.execPath, childArgs, {
  cwd: webDir,
  env: mergedEnv,
  stdio: 'inherit',
  shell: false,
});

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => child.kill(sig));
}
child.on('exit', (code) => process.exit(code ?? 0));
