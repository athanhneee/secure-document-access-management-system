import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { PDFDocument } from 'pdf-lib';
import { formatExportPayload } from '../dist/exports/export-formatter.js';
import { setWorkerRealtimeTestObserver } from '../dist/realtime-redis-publisher.js';
import { runDetectionCycle } from '../dist/security-detection-job.js';
import { runGrantExpiryBatch } from '../dist/grant-expiry-job.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

test('[BUG-12 Worker] PDF embeds NotoSans CIDFontType2 Unicode font and CSV uses UTF-8 BOM + EXPORT_REPORT_SPECS headers', async () => {
  const sampleRows = [
    {
      id: '101',
      created_at: '2026-12-03T10:00:00.000Z',
      partition_key: 'ACCESS_GRANT',
      sequence_no: '12',
      action: 'Phát hiện rò rỉ — Mật • 1.500.000₫',
      outcome: 'SUCCESS',
      actor_username: 'nguyenvana',
      object_type: 'DOCUMENT',
      object_id: 'doc-1',
      ip_address: '10.0.0.15',
    },
  ];

  const csv = await formatExportPayload('AUDIT_LOGS', 'CSV', sampleRows);
  const csvStr = csv.buffer.toString('utf8');
  assert.equal(csvStr.charCodeAt(0), 0xfeff, 'Worker CSV must begin with UTF-8 BOM');
  assert.ok(csvStr.includes('\r\n'), 'Worker CSV must use CRLF');
  assert.ok(
    csvStr.startsWith('\uFEFFLog ID,Timestamp (UTC),Actor,Action'),
    'Worker CSV must use EXPORT_REPORT_SPECS headers',
  );

  const pdf = await formatExportPayload('AUDIT_LOGS', 'PDF', sampleRows);
  assert.equal(pdf.buffer.subarray(0, 4).toString('ascii'), '%PDF');
  const loaded = await PDFDocument.load(pdf.buffer);
  const plainPdf = Buffer.from(await loaded.save({ useObjectStreams: false })).toString('latin1');
  assert.ok(
    plainPdf.includes('NotoSans') && plainPdf.includes('/CIDFontType2'),
    'Worker PDF must embed NotoSans CIDFontType2 font',
  );
  assert.ok(
    !plainPdf.includes('/BaseFont /Helvetica'),
    'Worker PDF must not fall back to Helvetica',
  );
});

test('[BUG-18 Worker] Grant expiry attaches targetDepartmentId on ACCESS_SESSION_UPDATED and ICAP alert sink marks isSystemGlobal: true', async () => {
  const icapSinkSrc = fs.readFileSync(
    path.resolve(__dirname, '../src/icap/icap-alert-sink.ts'),
    'utf8',
  );
  assert.match(icapSinkSrc, /isSystemGlobal:\s*true/u);

  const observed = [];
  setWorkerRealtimeTestObserver((ev) => observed.push(ev));
  try {
    const expiredGrantId = '00000000-0000-4000-8000-000000000011';
    const expiredSessId = '00000000-0000-4000-8000-000000000022';
    const docId = '00000000-0000-4000-8000-000000000033';

    const mockTx = {
      $queryRawUnsafe: async (sql) => {
        if (sql.includes('FROM access_grants')) {
          return [
            {
              id: expiredGrantId,
              document_id: docId,
              principal_user_id: 77n,
              principal_role_id: null,
              principal_type: 'USER',
            },
          ];
        }
        return [];
      },
      $executeRawUnsafe: async () => 0,
      accessGrant: {
        updateMany: async () => ({ count: 1 }),
      },
      document: {
        findMany: async () => [{ id: docId, owner_id: 10n, department_id: 14n }],
      },
      accessSession: {
        findMany: async () => [
          {
            id: expiredSessId,
            user_id: 77n,
            access_grant_id: expiredGrantId,
            document_versions: { document_id: docId },
          },
        ],
        updateMany: async () => ({ count: 1 }),
      },
      auditLog: {
        findFirst: async () => null,
        create: async () => ({ id: 1n }),
      },
    };
    const mockDb = {
      ...mockTx,
      $transaction: async (fn) => fn(mockTx),
    };

    const expired = await runGrantExpiryBatch('a'.repeat(64), undefined, {
      databaseClient: mockDb,
    });
    assert.equal(expired, 1);

    const sessEv = observed.find((e) => e.type === 'ACCESS_SESSION_UPDATED');
    assert.ok(sessEv, 'Grant expiry must emit ACCESS_SESSION_UPDATED');
    assert.equal(sessEv.targetDepartmentId, '14');
  } finally {
    setWorkerRealtimeTestObserver(null);
  }
});

test('[BUG-18 Worker] Security detection job publishes SECURITY_ALERT_UPDATED with resolved targetDepartmentId', async () => {
  const observed = [];
  setWorkerRealtimeTestObserver((ev) => observed.push(ev));
  try {
    const createdAlertId = '00000000-0000-4000-8000-000000000099';
    const mockDb = {
      detectionRuleConfig: {
        findMany: async () => [],
      },
      auditLog: {
        findMany: async ({ where }) => {
          if (where?.action?.in?.includes('DOCUMENT_DOWNLOADED')) {
            return Array.from({ length: 12 }, (_, i) => ({
              id: BigInt(i + 1),
              actor_user_id: 55n,
              document_id: null,
              action: 'DOCUMENT_DOWNLOADED',
              outcome: 'SUCCESS',
              occurred_at: new Date(),
            }));
          }
          return [];
        },
      },
      $transaction: async (fn) => fn(mockDb),
      $executeRaw: async () => 0,
      securityAlert: {
        findFirst: async () => null,
        create: async () => ({ id: createdAlertId }),
        findMany: async () => [
          {
            id: createdAlertId,
            users_security_alerts_detected_user_idTousers: { department_id: 9n },
            documents: null,
          },
        ],
      },
      alertAuditLink: {
        createMany: async () => ({ count: 6 }),
      },
      securityAlertAuditLink: {
        createMany: async () => ({ count: 6 }),
      },
    };

    await runDetectionCycle({ databaseClient: mockDb });

    const alertEv = observed.find((e) => e.type === 'SECURITY_ALERT_UPDATED');
    assert.ok(alertEv, 'Detection cycle must publish SECURITY_ALERT_UPDATED');
    assert.equal(alertEv.targetDepartmentId, '9');
  } finally {
    setWorkerRealtimeTestObserver(null);
  }
});
