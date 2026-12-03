/**
 * Module: PostgreSQL Integration Regression Test for BUG-010
 * Verifies Bell-LaPadula clearance dominance and active classification/category guards
 * against real PostgreSQL when uploading a file with `classificationLevelId` into an
 * unclassified `DRAFT` document created via `DocumentsService.createDocumentDraft`.
 */
import 'reflect-metadata';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { Readable } from 'node:stream';
import { after, before, test } from 'node:test';
import { AppErrorCode } from '@sda/contracts';
import { createEphemeralDatabaseHarness } from '../helpers/postgres-integration-harness.mjs';

const dbHarness = createEphemeralDatabaseHarness('sda_bug010_draft', { coerceBigIntId: true });

let DocumentsService;
let validateIngestionPreconditions;
let persistCleanIngestedVersion;
let documentsService;
let dept;
let rank1Owner;
let levelInternal;
let levelTopSecret;
let levelInactive;
let categoryActive;
let categoryInactive;

before(async () => {
  const ready = await dbHarness.setup();
  if (!ready) return;

  ({ DocumentsService } = await import('../../dist/modules/documents/documents.service.js'));
  ({ validateIngestionPreconditions } =
    await import('../../dist/modules/documents/ingestion-validation.helper.js'));
  ({ persistCleanIngestedVersion } =
    await import('../../dist/modules/documents/ingestion-version.helper.js'));

  const { sql, insertOne, prisma } = dbHarness;

  dept = await insertOne(
    "INSERT INTO departments(code,name,is_active) VALUES ('ING_OPS','Khối Tiếp nhận',true) RETURNING id",
  );
  rank1Owner = await insertOne(
    `INSERT INTO users(username,email,password_hash,full_name,department_id,status)
     VALUES ('owner.rank1','owner.rank1@corp.local','hash','Chủ sở hữu Bậc 1',$1,'ACTIVE') RETURNING id`,
    [dept.id],
  );

  levelInternal = await insertOne(
    `INSERT INTO classification_levels(code,name,rank,default_view_days,allow_download,require_watermark,is_active)
     VALUES ('INTERNAL','Nội bộ',2,7,true,true,true) RETURNING id`,
  );
  levelTopSecret = await insertOne(
    `INSERT INTO classification_levels(code,name,rank,default_view_days,allow_download,require_watermark,is_active)
     VALUES ('TOP_SECRET','Tuyệt mật',4,1,false,true,true) RETURNING id`,
  );
  levelInactive = await insertOne(
    `INSERT INTO classification_levels(code,name,rank,default_view_days,allow_download,require_watermark,is_active)
     VALUES ('LEGACY_DISABLED','Cấp đã tắt',1,7,true,true,false) RETURNING id`,
  );

  categoryActive = await insertOne(
    "INSERT INTO business_categories(code,name,department_id,is_active) VALUES ('CAT_ACTIVE','Nghiệp vụ chuẩn',$1,true) RETURNING id",
    [dept.id],
  );
  categoryInactive = await insertOne(
    "INSERT INTO business_categories(code,name,department_id,is_active) VALUES ('CAT_OFF','Danh mục đã tắt',$1,false) RETURNING id",
    [dept.id],
  );

  const clearanceDef = await insertOne(
    "INSERT INTO attribute_definitions(code,name,scope,value_type,is_required,is_active,created_by) VALUES ('CLEARANCE_LEVEL','Clearance','USER','ENUM',true,true,$1) RETURNING id",
    [rank1Owner.id],
  );
  const rank2Opt = await insertOne(
    "INSERT INTO attribute_options(attribute_definition_id,value_code,display_name,numeric_rank,is_active) VALUES ($1,'INTERNAL','Rank 2',2,true) RETURNING id",
    [clearanceDef.id],
  );
  await sql.query(
    `INSERT INTO user_attribute_assignments(user_id,attribute_definition_id,option_id,valid_from,assigned_by)
     VALUES ($1,$2,$3,now() - interval '1 hour',$1)`,
    [rank1Owner.id, clearanceDef.id, rank2Opt.id],
  );

  documentsService = new DocumentsService(
    { record: async () => {} },
    { hasPermission: async () => true, visibleDepartmentIds: async () => null },
    { invalidateUser: () => {} },
    prisma,
  );
});

after(async () => {
  await dbHarness.teardown();
});

test('BUG-010 PostgreSQL integration — unclassified DRAFT upload rejects TOP_SECRET escalation, inactive level, and inactive category, while permitting rank-1 classification', async () => {
  const principal = {
    userId: rank1Owner.id,
    sessionId: randomUUID(),
    username: 'owner.rank1',
    departmentId: dept.id,
    roles: ['DOCUMENT_OWNER'],
    mfa: true,
  };
  const ctx = { ip: '10.0.0.15', userAgent: 'integration-bug010', correlationId: randomUUID() };

  // Create unclassified DRAFT via DocumentsService.createDocumentDraft (no classificationLevelId / businessCategoryId)
  const draft = await documentsService.createDocumentDraft(
    {
      title: 'Bản nháp chưa phân loại',
      documentCode: 'DOC-UNCLASS-010',
      departmentId: dept.id,
    },
    principal,
    ctx,
  );
  assert.equal(draft.status, 'DRAFT');

  const baseInput = {
    rawFilename: 'draft.pdf',
    declaredMime: 'application/pdf',
    documentId: draft.id,
    principal,
    context: ctx,
  };
  const validatedInfo = {
    sanitizedFilename: 'draft.pdf',
    extension: 'pdf',
    mimeType: 'application/pdf',
    isOfficeFormat: false,
  };

  // 1. Escalation to TOP_SECRET (rank 4 > rank 1) rejected in BOTH pre-validation and SQL transaction
  await assert.rejects(
    () =>
      validateIngestionPreconditions(
        {
          ...baseInput,
          fileStream: Readable.from([Buffer.from('%PDF-1.4')]),
          classificationLevelId: levelTopSecret.id,
          businessCategoryId: categoryActive.id,
        },
        dbHarness.prisma,
      ),
    (err) => err.response?.errorCode === AppErrorCode.BELL_LAPADULA_CLEARANCE_INSUFFICIENT,
  );
  await assert.rejects(
    () =>
      persistCleanIngestedVersion({
        database: dbHarness.prisma,
        input: {
          ...baseInput,
          fileStream: Readable.from([]),
          classificationLevelId: levelTopSecret.id,
          businessCategoryId: categoryActive.id,
        },
        targetDocId: draft.id,
        validatedInfo,
        documentStorageKey: 'vault/top-secret-attempt.enc',
        totalBytes: 512,
        sha256Hash: '1'.repeat(64),
        dekReference: 'kms:dek:ts',
      }),
    (err) => err.response?.errorCode === AppErrorCode.BELL_LAPADULA_CLEARANCE_INSUFFICIENT,
  );

  // 2. Inactive classification level rejected in BOTH pre-validation and SQL transaction
  await assert.rejects(
    () =>
      validateIngestionPreconditions(
        {
          ...baseInput,
          fileStream: Readable.from([Buffer.from('%PDF-1.4')]),
          classificationLevelId: levelInactive.id,
          businessCategoryId: categoryActive.id,
        },
        dbHarness.prisma,
      ),
    (err) => err.response?.errorCode === AppErrorCode.VALIDATION_FAILED,
  );
  await assert.rejects(
    () =>
      persistCleanIngestedVersion({
        database: dbHarness.prisma,
        input: {
          ...baseInput,
          fileStream: Readable.from([]),
          classificationLevelId: levelInactive.id,
          businessCategoryId: categoryActive.id,
        },
        targetDocId: draft.id,
        validatedInfo,
        documentStorageKey: 'vault/inactive-level-attempt.enc',
        totalBytes: 512,
        sha256Hash: '2'.repeat(64),
        dekReference: 'kms:dek:il',
      }),
    (err) => err.response?.errorCode === AppErrorCode.VALIDATION_FAILED,
  );

  // 3. Inactive business category rejected in BOTH pre-validation and SQL transaction
  await assert.rejects(
    () =>
      validateIngestionPreconditions(
        {
          ...baseInput,
          fileStream: Readable.from([Buffer.from('%PDF-1.4')]),
          classificationLevelId: levelInternal.id,
          businessCategoryId: categoryInactive.id,
        },
        dbHarness.prisma,
      ),
    (err) => err.response?.errorCode === AppErrorCode.VALIDATION_FAILED,
  );
  await assert.rejects(
    () =>
      persistCleanIngestedVersion({
        database: dbHarness.prisma,
        input: {
          ...baseInput,
          fileStream: Readable.from([]),
          classificationLevelId: levelInternal.id,
          businessCategoryId: categoryInactive.id,
        },
        targetDocId: draft.id,
        validatedInfo,
        documentStorageKey: 'vault/inactive-cat-attempt.enc',
        totalBytes: 512,
        sha256Hash: '3'.repeat(64),
        dekReference: 'kms:dek:ic',
      }),
    (err) => err.response?.errorCode === AppErrorCode.VALIDATION_FAILED,
  );

  // Verify database remained completely untouched after all blocked attempts
  const beforeValid = await dbHarness.sql.query(
    `SELECT
       (SELECT count(*)::int FROM document_versions WHERE document_id = $1) AS ver_cnt,
       (SELECT count(*)::int FROM document_classification_history WHERE document_id = $1) AS class_cnt`,
    [draft.id],
  );
  assert.equal(beforeValid.rows[0].ver_cnt, 0);
  assert.equal(beforeValid.rows[0].class_cnt, 0);

  // 4. Valid rank-1 active classification + active category succeeds and persists cleanly
  await validateIngestionPreconditions(
    {
      ...baseInput,
      fileStream: Readable.from([Buffer.from('%PDF-1.4')]),
      classificationLevelId: levelInternal.id,
      businessCategoryId: categoryActive.id,
    },
    dbHarness.prisma,
  );
  const versionNo = await persistCleanIngestedVersion({
    database: dbHarness.prisma,
    input: {
      ...baseInput,
      fileStream: Readable.from([]),
      classificationLevelId: levelInternal.id,
      businessCategoryId: categoryActive.id,
    },
    targetDocId: draft.id,
    validatedInfo,
    documentStorageKey: 'vault/valid-rank1.enc',
    totalBytes: 512,
    sha256Hash: '4'.repeat(64),
    dekReference: 'kms:dek:ok',
  });
  assert.equal(versionNo, 1);

  const afterValid = await dbHarness.sql.query(
    `SELECT dch.classification_level_id, dch.business_category_id, d.current_version_id
     FROM documents d
     JOIN document_classification_history dch ON dch.document_id = d.id AND dch.effective_to IS NULL
     WHERE d.id = $1`,
    [draft.id],
  );
  assert.equal(afterValid.rows.length, 1);
  assert.equal(BigInt(afterValid.rows[0].classification_level_id), levelInternal.id);
  assert.equal(BigInt(afterValid.rows[0].business_category_id), categoryActive.id);
  assert.ok(afterValid.rows[0].current_version_id !== null);
});

test('BUG-02 PostgreSQL integration — real DocumentAuditService + audit_logs_document_id_fkey succeeds under production fail-closed for new clean, EICAR malware, and invalid uploads', async () => {
  const { AppConfigService } = await import('../../dist/config/config.service.js');
  const { FileValidationService } =
    await import('../../dist/modules/documents/file-validation.service.js');
  const { ZipBombGuardService } =
    await import('../../dist/modules/documents/zip-bomb-guard.service.js');
  const { ObjectStorageService } =
    await import('../../dist/modules/documents/object-storage.service.js');
  const { createChunkedEicarMatcher } =
    await import('../../dist/modules/documents/antivirus-scanner.service.js');
  const { LocalKmsService } = await import('../../dist/modules/documents/kms.service.js');
  const { DocumentEncryptionService } =
    await import('../../dist/modules/documents/document-encryption.service.js');
  const { DocumentAuditService } =
    await import('../../dist/modules/documents/document-audit.service.js');
  const { OrphanCompensationService } =
    await import('../../dist/modules/documents/orphan-compensation.service.js');
  const { DocumentIngestionService } =
    await import('../../dist/modules/documents/document-ingestion.service.js');
  const { AuditRedactionService } =
    await import('../../dist/modules/audit/audit-redaction.service.js');
  const { AuditWriterService } = await import('../../dist/modules/audit/audit-writer.service.js');
  const { AuditVerifierService } =
    await import('../../dist/modules/audit/audit-verifier.service.js');

  const config = new AppConfigService({
    NODE_ENV: 'test',
    STORAGE_MOCK: 'true',
    APP_ENCRYPTION_MASTER_KEY: 'integration-bug02-master-key-32-chars-0000',
    AUDIT_INTEGRITY_KEY: 'integration-bug02-audit-hmac-key-32-chars-00',
  });
  const storage = new ObjectStorageService(config);
  const deterministicScanner = {
    async scan(stream) {
      const matcher = createChunkedEicarMatcher();
      let infected = false;
      for await (const chunk of stream) {
        if (matcher.inspectChunk(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk))) {
          infected = true;
        }
      }
      return infected
        ? { status: 'INFECTED', virusName: 'Eicar-Test-Signature', durationMs: 1 }
        : { status: 'CLEAN', virusName: null, durationMs: 1 };
    },
  };
  const ingestion = new DocumentIngestionService(
    config,
    new FileValidationService(),
    new ZipBombGuardService(config),
    storage,
    deterministicScanner,
    new DocumentEncryptionService(new LocalKmsService(config)),
    new DocumentAuditService(config, dbHarness.prisma),
    new OrphanCompensationService(storage),
    dbHarness.prisma,
  );

  const principal = {
    userId: rank1Owner.id,
    sessionId: randomUUID(),
    username: 'owner.rank1',
    departmentId: dept.id,
    roles: ['DOCUMENT_OWNER'],
    mfa: true,
  };

  const prevNodeEnv = process.env['NODE_ENV'];
  process.env['NODE_ENV'] = 'production';
  try {
    // 1. Clean new document upload under production fail-closed audit mode
    const cleanCorrelationId = randomUUID();
    const cleanOutput = await ingestion.ingestDocument({
      fileStream: Readable.from([Buffer.from('%PDF-1.5\nClean integration body\n%%EOF')]),
      rawFilename: 'new_clean_doc.pdf',
      declaredMime: 'application/pdf',
      title: 'Tài liệu mới sạch',
      departmentId: dept.id,
      classificationLevelId: levelInternal.id,
      businessCategoryId: categoryActive.id,
      principal,
      context: { ip: '10.0.0.21', userAgent: 'bug02-it', correlationId: cleanCorrelationId },
    });
    assert.equal(cleanOutput.scanStatus, 'CLEAN');

    const cleanAuditRes = await dbHarness.sql.query(
      `SELECT action, outcome, document_id, object_id, details
       FROM audit_logs
       WHERE correlation_id = $1::uuid
       ORDER BY chain_sequence ASC`,
      [cleanCorrelationId],
    );
    assert.deepEqual(
      cleanAuditRes.rows.map((r) => r.action),
      ['DOCUMENT_UPLOAD_STARTED', 'DOCUMENT_SCAN_RESULT', 'DOCUMENT_UPLOAD_COMPLETED'],
    );
    assert.equal(cleanAuditRes.rows[0].document_id, null);
    assert.equal(cleanAuditRes.rows[0].object_id, cleanOutput.documentId);
    assert.equal(cleanAuditRes.rows[0].details.prospectiveDocumentId, cleanOutput.documentId);
    assert.equal(cleanAuditRes.rows[1].document_id, null);
    assert.equal(cleanAuditRes.rows[1].object_id, cleanOutput.documentId);
    assert.equal(cleanAuditRes.rows[1].details.prospectiveDocumentId, cleanOutput.documentId);
    assert.equal(cleanAuditRes.rows[2].document_id, cleanOutput.documentId);
    assert.equal(cleanAuditRes.rows[2].object_id, cleanOutput.documentId);

    // 2. EICAR malware new upload: quarantined DRAFT persisted first, then MALWARE_DETECTED audit linked via FK
    const malwareCorrelationId = randomUUID();
    const eicar = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
    await assert.rejects(
      () =>
        ingestion.ingestDocument({
          fileStream: Readable.from([Buffer.from(`%PDF-1.4\n${eicar}\n%%EOF`)]),
          rawFilename: 'eicar_demo.pdf',
          declaredMime: 'application/pdf',
          title: 'Tệp EICAR thử nghiệm',
          departmentId: dept.id,
          principal,
          context: { ip: '10.0.0.22', userAgent: 'bug02-it', correlationId: malwareCorrelationId },
        }),
      (err) => err.response?.errorCode === AppErrorCode.MALWARE_DETECTED,
    );

    const malwareAuditRes = await dbHarness.sql.query(
      `SELECT action, outcome, reason_code, document_id, object_id, details
       FROM audit_logs
       WHERE correlation_id = $1::uuid
       ORDER BY chain_sequence ASC`,
      [malwareCorrelationId],
    );
    assert.deepEqual(
      malwareAuditRes.rows.map((r) => r.action),
      ['DOCUMENT_UPLOAD_STARTED', 'DOCUMENT_SCAN_RESULT', 'DOCUMENT_UPLOAD_FAILED'],
    );
    const quarantinedDocId = malwareAuditRes.rows[0].object_id;
    assert.equal(malwareAuditRes.rows[0].document_id, null);
    assert.equal(malwareAuditRes.rows[1].document_id, null);
    assert.equal(malwareAuditRes.rows[1].object_id, quarantinedDocId);
    assert.equal(malwareAuditRes.rows[2].reason_code, AppErrorCode.MALWARE_DETECTED);
    assert.equal(malwareAuditRes.rows[2].document_id, quarantinedDocId);
    assert.equal(malwareAuditRes.rows[2].object_id, quarantinedDocId);

    const quarantinedDocRow = await dbHarness.sql.query(
      `SELECT status, discoverable FROM documents WHERE id = $1::uuid`,
      [quarantinedDocId],
    );
    assert.equal(quarantinedDocRow.rows.length, 1);
    assert.equal(quarantinedDocRow.rows[0].status, 'DRAFT');
    assert.equal(quarantinedDocRow.rows[0].discoverable, false);

    // 3. Invalid extension new upload: persists DOCUMENT_UPLOAD_FAILED with document_id=NULL & prospectiveDocumentId
    const invalidCorrelationId = randomUUID();
    await assert.rejects(
      () =>
        ingestion.ingestDocument({
          fileStream: Readable.from([Buffer.from('MZ fake exe')]),
          rawFilename: 'evil.exe',
          declaredMime: 'application/x-msdownload',
          departmentId: dept.id,
          principal,
          context: { ip: '10.0.0.23', userAgent: 'bug02-it', correlationId: invalidCorrelationId },
        }),
      (err) => err.response?.errorCode === AppErrorCode.INVALID_FILE_TYPE,
    );

    const invalidAuditRes = await dbHarness.sql.query(
      `SELECT action, outcome, reason_code, document_id, object_id, details
       FROM audit_logs
       WHERE correlation_id = $1::uuid`,
      [invalidCorrelationId],
    );
    assert.equal(invalidAuditRes.rows.length, 1);
    assert.equal(invalidAuditRes.rows[0].action, 'DOCUMENT_UPLOAD_FAILED');
    assert.equal(invalidAuditRes.rows[0].reason_code, AppErrorCode.INVALID_FILE_TYPE);
    assert.equal(invalidAuditRes.rows[0].document_id, null);
    assert.ok(invalidAuditRes.rows[0].object_id);
    assert.equal(
      invalidAuditRes.rows[0].details.prospectiveDocumentId,
      invalidAuditRes.rows[0].object_id,
    );

    // 4. Verify entire DOCUMENT HMAC hash chain remains 100% cryptographically valid
    const verifier = new AuditVerifierService(
      new AuditWriterService(config, new AuditRedactionService(), dbHarness.prisma),
      dbHarness.prisma,
    );
    const verification = await verifier.verifyPartition('DOCUMENT', { fullScan: true });
    assert.equal(verification.valid, true, JSON.stringify(verification.violations));
    assert.equal(verification.totalChecked, 7);
  } finally {
    if (prevNodeEnv === undefined) {
      delete process.env['NODE_ENV'];
    } else {
      process.env['NODE_ENV'] = prevNodeEnv;
    }
  }
});
