/**
 * Thuật toán: Điều Phối Kép Biên Dịch Tăng Lượng TypeScript & Tự Khởi Động Lại Tiến Trình Node (`dev-watch`)
 * Mục đích: Đảm bảo khi chạy `pnpm dev` trong `@sda/api` và `@sda/worker`, mọi thay đổi trên tệp `.ts` đều được `tsc --watch` biên dịch tức thì sang `dist/` trước khi `node --watch` nạp lại mô-đun, và thu hồi trọn cây tiến trình con (`taskkill /T /F` trên Windows) khi nhận tín hiệu dừng (`SIGINT`/`SIGTERM`) để không bỏ sót cổng lắng nghe (BUG-20).
 */
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const cwd = process.cwd();
const entryPoint = process.argv[2] ?? 'dist/main.js';
const entryPath = path.resolve(cwd, entryPoint);

const tscProcess = spawn(
  process.execPath,
  [
    path.resolve(cwd, '../../node_modules/typescript/bin/tsc'),
    '-p',
    'tsconfig.json',
    '--watch',
    '--preserveWatchOutput',
  ],
  { cwd, stdio: 'inherit' },
);

let nodeProcess = null;
let pollTimer = null;
let isShuttingDown = false;

function startNodeWatch() {
  if (nodeProcess || isShuttingDown) return;
  nodeProcess = spawn(
    process.execPath,
    [
      '--env-file-if-exists=../../.local/dev.env',
      '--env-file-if-exists=../../.env',
      '--watch',
      entryPath,
    ],
    {
      cwd,
      stdio: 'inherit',
    },
  );
  nodeProcess.on('exit', (code) => {
    if (!isShuttingDown && code !== null && code !== 0) {
      process.exitCode = code;
    }
  });
}

if (fs.existsSync(entryPath)) {
  startNodeWatch();
} else {
  pollTimer = setInterval(() => {
    if (fs.existsSync(entryPath)) {
      clearInterval(pollTimer);
      pollTimer = null;
      startNodeWatch();
    }
  }, 250);
  pollTimer.unref();
}

function killProcessTree(child, signal) {
  if (!child || child.exitCode !== null || !child.pid) return;
  if (process.platform === 'win32') {
    try {
      spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], {
        stdio: 'ignore',
        windowsHide: true,
      });
    } catch {
      try {
        child.kill('SIGTERM');
      } catch {
        // Bỏ qua nếu tiến trình đã thoát
      }
    }
    return;
  }
  try {
    child.kill(signal);
  } catch {
    // Bỏ qua nếu tiến trình đã thoát
  }
}

function waitForExit(child, timeoutMs = 1500) {
  if (!child || child.exitCode !== null) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, timeoutMs);
    timer.unref();
    child.once('exit', () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

async function shutdown(signal) {
  if (isShuttingDown) return;
  isShuttingDown = true;
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
  const activeNode = nodeProcess;
  killProcessTree(activeNode, signal);
  killProcessTree(tscProcess, signal);
  await Promise.all([waitForExit(activeNode), waitForExit(tscProcess)]);
  process.exit(0);
}

process.on('SIGINT', () => {
  void shutdown('SIGINT');
});
process.on('SIGTERM', () => {
  void shutdown('SIGTERM');
});
process.on('SIGHUP', () => {
  void shutdown('SIGTERM');
});
process.on('exit', () => {
  killProcessTree(nodeProcess, 'SIGTERM');
  killProcessTree(tscProcess, 'SIGTERM');
});
