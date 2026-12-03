/**
 * @module WorkerWorkspacePathHelper
 * Thuật toán: Định Vị Gốc Monorepo Theo `pnpm-workspace.yaml` & Neo Đường Dẫn Tương Đối Cho `@sda/worker` (`resolveMonorepoPath`, BUG-07)
 * Mục đích: Đảm bảo `EXPORT_STORAGE_DIR=.local/exports` và `SDA_DEV_MAIL_SINK_DIR=.local/mail-sink` luôn neo về gốc monorepo
 * đồng nhất 100% với `@sda/api` bất kể `process.cwd()` là `apps/worker` khi chạy `pnpm dev`.
 */
import fs from 'node:fs';
import path from 'node:path';

export function resolveMonorepoRootFrom(startDir: string, fallbackRelativeUp: string): string {
  let current = path.resolve(startDir);
  for (let depth = 0; depth < 8; depth += 1) {
    if (fs.existsSync(path.join(current, 'pnpm-workspace.yaml'))) {
      return current;
    }
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return path.resolve(startDir, fallbackRelativeUp);
}

export function resolveMonorepoPath(
  rawPath: string | undefined,
  defaultRelativePath: string,
  startDir: string,
  fallbackRelativeUp: string,
): string {
  const monorepoRoot = resolveMonorepoRootFrom(startDir, fallbackRelativeUp);
  const trimmed = rawPath?.trim();
  if (!trimmed) {
    return path.resolve(monorepoRoot, defaultRelativePath);
  }
  if (path.isAbsolute(trimmed)) {
    return path.resolve(trimmed);
  }
  return path.resolve(monorepoRoot, trimmed);
}
