import assert from 'node:assert/strict';
import { test } from 'node:test';
import crypto from 'node:crypto';
import { Readable } from 'node:stream';
import { AppErrorCode } from '@sda/contracts';
import { DocumentAuditService } from '../dist/modules/documents/document-audit.service.js';
import { DocumentIngestionController } from '../dist/modules/documents/document-ingestion.controller.js';
import { createSamplePdfBuffer } from './helpers/zip-builder.mjs';
import { createIngestionHarness } from './helpers/document-ingestion-mocks.mjs';

test('DocumentIngestionService: streaming upload enforces file size limit and aborts immediately', async () => {
  const { ingestion, recordedAudits } = createIngestionHarness({
    configOverrides: { UPLOAD_MAX_FILE_SIZE_BYTES: 1024 },
  });

  const largeData = Buffer.alloc(2048, 'A');
  const stream = Readable.from([largeData]);

  const principal = {
    userId: 100n,
    sessionId: 'session-1',
    username: 'test_officer',
    roles: ['DOCUMENT_OWNER'],
    mfa: true,
  };
  const context = { ip: '127.0.0.1', correlationId: crypto.randomUUID() };

  await assert.rejects(async () => {
    await ingestion.ingestDocument({
      fileStream: stream,
      rawFilename: 'large_memo.pdf',
      declaredMime: 'application/pdf',
      principal,
      context,
    });
  }, /File size exceeds allowed limit/i);

  const failedAudit = recordedAudits.find((a) => a.action === 'DOCUMENT_UPLOAD_FAILED');
  assert.ok(failedAudit);
  assert.equal(failedAudit.outcome, 'FAILED');
});

test('DocumentIngestionService: EICAR infected file is quarantined and NEVER becomes ACTIVE', async () => {
  const { ingestion, storage, recordedAudits } = createIngestionHarness();

  const eicarString = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
  const infectedData = Buffer.from(`%PDF-1.4\n${eicarString}\n%%EOF`);
  const stream = Readable.from([infectedData]);

  const principal = {
    userId: 101n,
    sessionId: 'session-2',
    username: 'test_officer',
    roles: ['DOCUMENT_OWNER'],
    mfa: true,
  };
  const context = { ip: '127.0.0.1', correlationId: crypto.randomUUID() };

  await assert.rejects(async () => {
    await ingestion.ingestDocument({
      fileStream: stream,
      rawFilename: 'infected_memo.pdf',
      declaredMime: 'application/pdf',
      principal,
      context,
    });
  }, /Malware detected/i);

  const scanAudit = recordedAudits.find((a) => a.action === 'DOCUMENT_SCAN_RESULT');
  assert.ok(scanAudit);
  assert.equal(scanAudit.details?.scanStatus, 'INFECTED');

  const failedAudit = recordedAudits.find((a) => a.action === 'DOCUMENT_UPLOAD_FAILED');
  assert.ok(failedAudit);
  assert.equal(failedAudit.reasonCode, 'MALWARE_DETECTED');

  const quarantineKey = failedAudit.details?.quarantineKey;
  assert.ok(quarantineKey);
  const existsInQuarantine = await storage.objectExists(storage.quarantineBucket, quarantineKey);
  assert.equal(existsInQuarantine, true);

  for (const log of recordedAudits) {
    const serialized = JSON.stringify(log, (_k, v) => (typeof v === 'bigint' ? v.toString() : v));
    assert.equal(serialized.includes(eicarString), false);
    assert.equal(serialized.includes('dek'), false);
  }
});

test('Audit log details do not log DEK, IV, or plaintext file contents', async () => {
  const { ingestion, recordedAudits } = createIngestionHarness();

  const secretPlaintext = 'TOP SECRET CLEARANCE LEVEL 4 INTELLIGENCE REPORT';
  const cleanPdf = createSamplePdfBuffer(secretPlaintext);
  const stream = Readable.from([cleanPdf]);

  const principal = {
    userId: 102n,
    sessionId: 'session-3',
    username: 'test_officer',
    roles: ['DOCUMENT_OWNER'],
    mfa: true,
  };
  const context = { ip: '127.0.0.1', correlationId: crypto.randomUUID() };

  try {
    await ingestion.ingestDocument({
      fileStream: stream,
      rawFilename: 'classified_brief.pdf',
      declaredMime: 'application/pdf',
      principal,
      context,
    });
  } catch {
    // DB transaction may fail without postgres connection in unit test, expected
  }

  assert.ok(recordedAudits.length >= 2);
  for (const log of recordedAudits) {
    const serialized = JSON.stringify(log, (_k, v) => (typeof v === 'bigint' ? v.toString() : v));
    assert.equal(
      serialized.includes(secretPlaintext),
      false,
      'Plaintext secret must not appear in audit log',
    );
    assert.equal(serialized.includes('"dek"'), false, 'DEK must not appear in audit log');
  }
});

test('DocumentIngestionService: saves description, retention date, classification history, and sets current_version_id on document', async () => {
  let createdDocument = null;
  let updatedDocument = null;
  let createdVersion = null;
  let createdClassification = null;

  const mockDb = {
    $transaction: async (fn) =>
      fn({
        document: {
          findUnique: async () => null,
          create: async ({ data }) => {
            createdDocument = data;
            return { id: data.id, ...data };
          },
          update: async ({ where, data }) => {
            updatedDocument = { where, data };
            return { id: where.id, ...data };
          },
        },
        documentVersion: {
          create: async ({ data }) => {
            createdVersion = data;
            return { id: 'ver-123', ...data };
          },
        },
        documentClassificationHistory: {
          create: async ({ data }) => {
            createdClassification = data;
            return { id: 1n, ...data };
          },
        },
      }),
  };

  const { ingestion } = createIngestionHarness({ mockDb });
  const cleanPdf = createSamplePdfBuffer('Metadata and Classification Test Content');
  const stream = Readable.from([cleanPdf]);
  const principal = {
    userId: 201n,
    sessionId: 'session-metadata-test',
    username: 'uploader_user',
    roles: ['DOCUMENT_OWNER'],
    mfa: true,
  };
  const context = { ip: '127.0.0.1', correlationId: crypto.randomUUID() };

  const output = await ingestion.ingestDocument({
    fileStream: stream,
    rawFilename: 'test_report.pdf',
    declaredMime: 'application/pdf',
    title: 'Financial Audit 2026',
    departmentId: 5n,
    documentCode: 'DOC-FIN-001',
    description: 'Internal financial audit report',
    classificationLevelId: 3n,
    businessCategoryId: 1n,
    retentionUntil: '2027-12-31',
    changeNote: 'Initial upload',
    principal,
    context,
  });

  assert.equal(output.scanStatus, 'CLEAN');
  assert.equal(output.status, 'DRAFT');
  assert.equal(output.versionNo, 1);

  assert.ok(createdDocument);
  assert.equal(createdDocument.title, 'Financial Audit 2026');
  assert.equal(createdDocument.document_code, 'DOC-FIN-001');
  assert.equal(createdDocument.description, 'Internal financial audit report');
  assert.equal(createdDocument.department_id, 5n);
  assert.equal(createdDocument.owner_id, 201n);
  assert.equal(createdDocument.retention_until?.toISOString(), '2027-12-31T00:00:00.000Z');

  assert.ok(createdVersion);
  assert.equal(createdVersion.scan_status, 'CLEAN');
  assert.equal(createdVersion.version_no, 1);

  assert.ok(updatedDocument);
  assert.equal(updatedDocument.data.current_version_id, 'ver-123');

  assert.ok(createdClassification);
  assert.equal(createdClassification.classification_level_id, 3n);
  assert.equal(createdClassification.business_category_id, 1n);
  assert.equal(createdClassification.classified_by, 201n);
});

test('DocumentIngestionService & Controller: reject past or impossible retentionUntil before spooling with RETENTION_DATE_INVALID', async () => {
  const { ingestion } = createIngestionHarness();
  const principal = {
    userId: 202n,
    sessionId: 'session-retention-guard',
    username: 'uploader_user',
    roles: ['DOCUMENT_OWNER'],
    mfa: true,
  };
  const context = { ip: '127.0.0.1', correlationId: crypto.randomUUID() };
  const yesterdayIso = new Date(Date.now() - 86_400_000).toISOString().slice(0, 10);

  for (const invalidDate of [yesterdayIso, '2026-02-31']) {
    const stream = Readable.from([createSamplePdfBuffer('Retention validation test')]);
    await assert.rejects(
      ingestion.ingestDocument({
        fileStream: stream,
        rawFilename: 'past_retention.pdf',
        declaredMime: 'application/pdf',
        retentionUntil: invalidDate,
        principal,
        context,
      }),
      (err) => err.response?.errorCode === AppErrorCode.RETENTION_DATE_INVALID,
    );
    assert.equal(stream.destroyed, true);
  }

  let ingestionCalled = false;
  const controller = new DocumentIngestionController(
    {
      ingestDocument: async () => {
        ingestionCalled = true;
        throw new Error('should not be reached');
      },
    },
    { assertRequest: () => {} },
  );

  for (const invalidDate of [yesterdayIso, '2026-02-31']) {
    let streamDestroyed = false;
    await assert.rejects(
      controller.uploadDocument({
        isMultipart: () => true,
        file: async () => ({
          filename: 'bad.pdf',
          mimetype: 'application/pdf',
          file: {
            destroy: () => {
              streamDestroyed = true;
            },
          },
          fields: {
            retentionUntil: { value: invalidDate },
          },
        }),
        auth: principal,
        ip: '127.0.0.1',
        headers: {},
      }),
      (err) => err.response?.errorCode === AppErrorCode.RETENTION_DATE_INVALID,
    );
    assert.equal(streamDestroyed, true);
  }
  assert.equal(ingestionCalled, false);
});

test('DocumentIngestionService Anti-BOLA: rejects peer DOCUMENT_OWNER uploading a new version to another owner document', async () => {
  const victimDocId = crypto.randomUUID();
  const mockDb = {
    document: {
      findUnique: async ({ where }) =>
        where.id === victimDocId
          ? { id: victimDocId, owner_id: 9n, department_id: 10n, status: 'ACTIVE' }
          : null,
    },
  };
  const { ingestion } = createIngestionHarness({
    mockDb,
    authorization: { hasPermission: async () => true },
  });

  const peerOwner = {
    userId: 30n,
    sessionId: 'session-peer-bola',
    username: 'athanhnee',
    roles: ['DOCUMENT_OWNER'],
    mfa: true,
  };
  const stream = Readable.from([createSamplePdfBuffer('Unauthorized version injection')]);

  await assert.rejects(
    ingestion.ingestDocument({
      fileStream: stream,
      rawFilename: 'trojan_v2.pdf',
      declaredMime: 'application/pdf',
      documentId: victimDocId,
      principal: peerOwner,
      context: { ip: '127.0.0.1', correlationId: crypto.randomUUID() },
    }),
    (err) => err.response?.errorCode === AppErrorCode.DOCUMENT_ACCESS_DENIED,
  );
  assert.equal(stream.destroyed, true);
});

test('DocumentIngestionService ABAC Pre-Check: rejects uploader missing required SUBJECT_DEPARTMENT before spooling', async () => {
  const mockDb = {
    user: {
      findUnique: async () => ({ department_id: null, status: 'ACTIVE' }),
    },
    attributeDefinition: {
      findFirst: async () => ({ is_required: true }),
    },
  };
  const { ingestion } = createIngestionHarness({ mockDb });
  const stream = Readable.from([createSamplePdfBuffer('Quarterly financial report')]);
  const ownerWithoutDept = {
    userId: 30n,
    sessionId: 'session-no-dept',
    username: 'athanhnee',
    roles: ['DOCUMENT_OWNER'],
    mfa: false,
  };

  await assert.rejects(
    ingestion.ingestDocument({
      fileStream: stream,
      rawFilename: 'bctc_q3.pdf',
      declaredMime: 'application/pdf',
      title: 'Báo cáo tài chính quý 3/2026',
      departmentId: 9n,
      principal: ownerWithoutDept,
      context: { ip: '127.0.0.1', correlationId: crypto.randomUUID() },
    }),
    (err) =>
      err.response?.errorCode === AppErrorCode.POLICY_DENIED &&
      err.response?.details?.reasonCode === 'MISSING_REQUIRED_ATTRIBUTE' &&
      Array.isArray(err.response?.details?.missingAttributes) &&
      err.response.details.missingAttributes.includes('SUBJECT_DEPARTMENT'),
  );
  assert.equal(stream.destroyed, true);
});

test('DocumentIngestionService & DocumentAuditService [BUG-02]: decouple pre-persistence documentId from objectId/prospectiveDocumentId and persist quarantined document before MALWARE_DETECTED audit', async () => {
  // 1. DocumentAuditService preserves distinct objectId when documentId is null (and defaults objectId to documentId when omitted)
  const createdAuditRows = [];
  const auditMockDb = {
    $transaction: async (fn) =>
      fn({
        $queryRawUnsafe: async () => [{ entry_hash: null, chain_sequence: null }],
        auditLog: {
          create: async ({ data }) => {
            createdAuditRows.push(data);
            return {
              id: BigInt(createdAuditRows.length),
              entry_hash: data.entry_hash,
              chain_partition: data.chain_partition,
              chain_sequence: data.chain_sequence,
            };
          },
        },
      }),
  };
  const { config } = createIngestionHarness();
  const auditService = new DocumentAuditService(config, auditMockDb);
  const prospectiveId = crypto.randomUUID();
  const existingId = crypto.randomUUID();

  await auditService.record(
    {
      action: 'DOCUMENT_UPLOAD_STARTED',
      outcome: 'SUCCESS',
      actorUserId: 401n,
      actorUsername: 'owner.fk',
      documentId: null,
      objectId: prospectiveId,
      details: { prospectiveDocumentId: prospectiveId },
    },
    { ip: '127.0.0.1', correlationId: crypto.randomUUID() },
  );
  await auditService.record(
    {
      action: 'DOCUMENT_UPLOAD_COMPLETED',
      outcome: 'SUCCESS',
      actorUserId: 401n,
      actorUsername: 'owner.fk',
      documentId: existingId,
    },
    { ip: '127.0.0.1', correlationId: crypto.randomUUID() },
  );

  assert.equal(createdAuditRows[0].document_id, null);
  assert.equal(createdAuditRows[0].object_id, prospectiveId);
  assert.equal(createdAuditRows[0].details.prospectiveDocumentId, prospectiveId);
  assert.equal(createdAuditRows[1].document_id, existingId);
  assert.equal(createdAuditRows[1].object_id, existingId);

  // 2. New clean upload: pre-persistence events pass documentId=null + objectId/prospectiveDocumentId, COMPLETED passes documentId=output.documentId
  {
    const { ingestion, recordedAudits } = createIngestionHarness();
    const out = await ingestion.ingestDocument({
      fileStream: Readable.from([createSamplePdfBuffer('Clean FK test')]),
      rawFilename: 'clean_fk.pdf',
      declaredMime: 'application/pdf',
      principal: {
        userId: 402n,
        sessionId: 'sess-clean-fk',
        username: 'owner.clean',
        roles: ['DOCUMENT_OWNER'],
        mfa: true,
      },
      context: { ip: '127.0.0.1', correlationId: crypto.randomUUID() },
    });

    const started = recordedAudits.find((a) => a.action === 'DOCUMENT_UPLOAD_STARTED');
    const scanned = recordedAudits.find((a) => a.action === 'DOCUMENT_SCAN_RESULT');
    const completed = recordedAudits.find((a) => a.action === 'DOCUMENT_UPLOAD_COMPLETED');

    assert.equal(started.documentId, null);
    assert.equal(started.objectId, out.documentId);
    assert.equal(started.details?.prospectiveDocumentId, out.documentId);

    assert.equal(scanned.documentId, null);
    assert.equal(scanned.objectId, out.documentId);
    assert.equal(scanned.details?.prospectiveDocumentId, out.documentId);

    assert.equal(completed.documentId, out.documentId);
    assert.equal(completed.objectId, out.documentId);
  }

  // 3. New EICAR upload: recordQuarantinedInfectedVersion MUST run strictly BEFORE DOCUMENT_UPLOAD_FAILED (MALWARE_DETECTED)
  {
    const timeline = [];
    const persistedDocIds = new Set();
    const malwareDb = {
      $transaction: async (fn) =>
        fn({
          document: {
            findUnique: async ({ where }) =>
              persistedDocIds.has(where.id) ? { id: where.id, versions: [] } : null,
            create: async ({ data }) => {
              persistedDocIds.add(data.id);
              timeline.push(`DOC_CREATE:${data.id}`);
              return data;
            },
          },
          documentVersion: {
            create: async ({ data }) => {
              timeline.push(`VER_CREATE:${data.scan_status}`);
              return data;
            },
          },
        }),
    };
    const harness = createIngestionHarness({ mockDb: malwareDb });
    const origRecord = harness.ingestion.audit.record;
    harness.ingestion.audit.record = async (event, ctx) => {
      timeline.push(`AUDIT:${event.action}:${event.documentId ?? 'NULL'}`);
      if (event.documentId !== null && event.documentId !== undefined) {
        assert.ok(
          persistedDocIds.has(event.documentId),
          `Audit ${event.action} referenced non-existent document_id=${event.documentId} (would violate audit_logs_document_id_fkey)`,
        );
      }
      return origRecord(event, ctx);
    };

    const eicar = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
    await assert.rejects(
      () =>
        harness.ingestion.ingestDocument({
          fileStream: Readable.from([Buffer.from(`%PDF-1.4\n${eicar}\n%%EOF`)]),
          rawFilename: 'virus_test.pdf',
          declaredMime: 'application/pdf',
          principal: {
            userId: 403n,
            sessionId: 'sess-eicar-fk',
            username: 'owner.eicar',
            roles: ['DOCUMENT_OWNER'],
            mfa: true,
          },
          context: { ip: '127.0.0.1', correlationId: crypto.randomUUID() },
        }),
      (err) => err.response?.errorCode === AppErrorCode.MALWARE_DETECTED,
    );

    const failedAudit = harness.recordedAudits.find((a) => a.action === 'DOCUMENT_UPLOAD_FAILED');
    assert.ok(failedAudit);
    assert.equal(failedAudit.reasonCode, AppErrorCode.MALWARE_DETECTED);
    assert.ok(failedAudit.documentId !== null && persistedDocIds.has(failedAudit.documentId));
    assert.equal(failedAudit.objectId, failedAudit.documentId);

    const docCreateIdx = timeline.findIndex((t) => t.startsWith('DOC_CREATE:'));
    const malwareAuditIdx = timeline.findIndex((t) =>
      t.startsWith('AUDIT:DOCUMENT_UPLOAD_FAILED:'),
    );
    assert.ok(docCreateIdx !== -1 && malwareAuditIdx > docCreateIdx);
  }

  // 4. Existing document version upload (v2): documentId is already valid across all audit events
  {
    const existingDocId = crypto.randomUUID();
    const v2Db = {
      document: {
        findUnique: async ({ where }) =>
          where.id === existingDocId
            ? { id: existingDocId, owner_id: 404n, department_id: 1n, status: 'ACTIVE' }
            : null,
      },
      $transaction: async (fn) =>
        fn({
          document: {
            findUnique: async () => ({
              id: existingDocId,
              owner_id: 404n,
              status: 'ACTIVE',
              current_version_id: 'v1',
              versions: [{ version_no: 1 }],
              classification_history: [{ id: 1n }],
            }),
            update: async ({ where, data }) => ({ id: where.id, ...data }),
          },
          documentVersion: {
            create: async ({ data }) => ({ id: 'v2', ...data }),
          },
        }),
    };
    const { ingestion, recordedAudits } = createIngestionHarness({ mockDb: v2Db });
    await ingestion.ingestDocument({
      fileStream: Readable.from([createSamplePdfBuffer('Version 2 content')]),
      rawFilename: 'existing_v2.pdf',
      declaredMime: 'application/pdf',
      documentId: existingDocId,
      principal: {
        userId: 404n,
        sessionId: 'sess-v2-fk',
        username: 'owner.v2',
        roles: ['DOCUMENT_OWNER'],
        mfa: true,
      },
      context: { ip: '127.0.0.1', correlationId: crypto.randomUUID() },
    });

    for (const ev of recordedAudits) {
      assert.equal(ev.documentId, existingDocId);
      assert.equal(ev.objectId, existingDocId);
    }
  }

  // 5. Oversized new upload (FILE_SIZE_EXCEEDED): both STARTED and FAILED use documentId=null + matching objectId/prospectiveDocumentId
  {
    const { ingestion, recordedAudits } = createIngestionHarness({
      configOverrides: { UPLOAD_MAX_FILE_SIZE_BYTES: 1024 },
    });
    await assert.rejects(
      () =>
        ingestion.ingestDocument({
          fileStream: Readable.from([Buffer.alloc(2048, 'A')]),
          rawFilename: 'oversized_new.pdf',
          declaredMime: 'application/pdf',
          principal: {
            userId: 405n,
            sessionId: 'sess-oversized-fk',
            username: 'owner.oversized',
            roles: ['DOCUMENT_OWNER'],
            mfa: true,
          },
          context: { ip: '127.0.0.1', correlationId: crypto.randomUUID() },
        }),
      (err) => err.response?.errorCode === AppErrorCode.FILE_SIZE_EXCEEDED,
    );
    const started = recordedAudits.find((a) => a.action === 'DOCUMENT_UPLOAD_STARTED');
    const failed = recordedAudits.find((a) => a.action === 'DOCUMENT_UPLOAD_FAILED');
    assert.ok(started && failed);
    assert.equal(started.documentId, null);
    assert.equal(failed.documentId, null);
    assert.equal(failed.reasonCode, AppErrorCode.FILE_SIZE_EXCEEDED);
    assert.ok(started.objectId);
    assert.equal(failed.objectId, started.objectId);
    assert.equal(failed.details?.prospectiveDocumentId, started.objectId);
  }

  // 6. New EICAR upload when quarantine DB insert fails: MALWARE_DETECTED audit falls back to documentId=null instead of violating FK
  {
    const failingQuarantineDb = {
      $transaction: async () => {
        throw new Error('simulated quarantine db outage');
      },
    };
    const { ingestion, recordedAudits } = createIngestionHarness({ mockDb: failingQuarantineDb });
    const eicar = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
    await assert.rejects(
      () =>
        ingestion.ingestDocument({
          fileStream: Readable.from([Buffer.from(`%PDF-1.4\n${eicar}\n%%EOF`)]),
          rawFilename: 'virus_db_fail.pdf',
          declaredMime: 'application/pdf',
          principal: {
            userId: 406n,
            sessionId: 'sess-eicar-fallback',
            username: 'owner.eicar.fallback',
            roles: ['DOCUMENT_OWNER'],
            mfa: true,
          },
          context: { ip: '127.0.0.1', correlationId: crypto.randomUUID() },
        }),
      (err) => err.response?.errorCode === AppErrorCode.MALWARE_DETECTED,
    );
    const failedAudit = recordedAudits.find((a) => a.action === 'DOCUMENT_UPLOAD_FAILED');
    assert.ok(failedAudit);
    assert.equal(failedAudit.reasonCode, AppErrorCode.MALWARE_DETECTED);
    assert.equal(failedAudit.documentId, null);
    assert.ok(failedAudit.objectId);
    assert.equal(failedAudit.details?.prospectiveDocumentId, failedAudit.objectId);
  }
});
