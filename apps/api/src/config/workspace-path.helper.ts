/**
 * @module WorkspacePathHelper
 * Thuật toán: Định Vị Gốc Monorepo Theo `pnpm-workspace.yaml` & Neo Đường Dẫn Tương Đối (`resolveMonorepoPath`, BUG-07)
 * Mục đích: Đảm bảo các đường dẫn tương đối trong `.env` (như `EXPORT_STORAGE_DIR=.local/exports`, `SDA_DEV_MAIL_SINK_DIR=.local/mail-sink`)
 * luôn phân giải về cùng một vị trí vật lý tại thư mục gốc monorepo giữa `@sda/api` và `@sda/worker` bất kể `process.cwd()` dưới `pnpm dev`.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';

/**
 * Thuật toán: Leo tối đa 8 cấp từ `startDir` tìm `pnpm-workspace.yaml` làm gốc monorepo;
 * nếu chạy trong ảnh container độc lập không chứa `pnpm-workspace.yaml`, lùi về `path.resolve(startDir, fallbackRelativeUp)`.
 */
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

/**
 * Thuật toán: Phân giải đường dẫn cấu hình an toàn:
 * - Giữ nguyên đường dẫn tuyệt đối (`path.isAbsolute`).
 * - Neo đường dẫn tương đối vào gốc monorepo thay vì `process.cwd()`.
 * - Khi biến môi trường rỗng, dùng `defaultRelativePath` tại gốc monorepo.
 */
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
