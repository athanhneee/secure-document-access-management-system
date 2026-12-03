import assert from 'node:assert/strict';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { resolveWorkerExportCleanupDir } from '../dist/export-cleanup-job.js';
import { resolveWorkerExportStorageDir } from '../dist/export-processor-job.js';
import { resolveWorkerMailSinkDir } from '../dist/outbox-mailer.helper.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../../..');

test('[BUG-07] Worker resolves relative EXPORT_STORAGE_DIR and SDA_DEV_MAIL_SINK_DIR to monorepo root regardless of process.cwd()', () => {
  const prevExportDir = process.env['EXPORT_STORAGE_DIR'];
  const prevMailSink = process.env['SDA_DEV_MAIL_SINK_DIR'];
  const prevCwd = process.cwd();
  try {
    process.env['EXPORT_STORAGE_DIR'] = '.local/exports';
    process.env['SDA_DEV_MAIL_SINK_DIR'] = '.local/mail-sink';
    process.chdir(path.join(repoRoot, 'apps/worker'));

    const expectedExports = path.resolve(repoRoot, '.local/exports');
    const expectedMailSink = path.resolve(repoRoot, '.local/mail-sink');
    assert.equal(resolveWorkerExportStorageDir(), expectedExports);
    assert.equal(resolveWorkerExportCleanupDir(), expectedExports);
    assert.equal(resolveWorkerMailSinkDir(), expectedMailSink);

    const absoluteOverride = path.resolve(repoRoot, 'tmp-worker-abs');
    assert.equal(resolveWorkerExportStorageDir(absoluteOverride), absoluteOverride);
    assert.equal(resolveWorkerExportCleanupDir(absoluteOverride), absoluteOverride);
  } finally {
    process.chdir(prevCwd);
    if (prevExportDir === undefined) delete process.env['EXPORT_STORAGE_DIR'];
    else process.env['EXPORT_STORAGE_DIR'] = prevExportDir;
    if (prevMailSink === undefined) delete process.env['SDA_DEV_MAIL_SINK_DIR'];
    else process.env['SDA_DEV_MAIL_SINK_DIR'] = prevMailSink;
  }
});
