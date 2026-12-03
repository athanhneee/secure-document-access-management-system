import 'reflect-metadata';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { PDFDocument } from 'pdf-lib';
import { generateCsv } from '../dist/modules/reports/csv-formula-sanitizer.js';
import { generatePdfTable } from '../dist/modules/reports/export-formatter.js';
import { renderSanitizedTextToPdf } from '../dist/modules/documents/office-fallback-pdf.js';
import {
  UpsertAbacPolicySchema,
  serializeAbacPolicyRow,
} from '../dist/modules/abac/abac-policy-dto.helper.js';
import { executeUpsertAbacPolicy } from '../dist/modules/abac/abac-policy-mutation.helper.js';
import { reverifyRedeemedTicketState } from '../dist/modules/documents/delivery-ticket-redemption.helper.js';
import { executeReclassifyDocument } from '../dist/modules/documents/document-classification.helper.js';
import { executeRevokeGrantWorkflow } from '../dist/modules/access-grants/grant-revocation.helper.js';
import { executeControlledDownload } from '../dist/modules/documents/delivery-download.helper.js';
import {
  ensurePermittedOwnerSystemGrant,
  resolveEligibleGrant,
} from '../dist/modules/documents/pep-clearance.helper.js';
import { persistCleanIngestedVersionWithStatus } from '../dist/modules/documents/ingestion-version.helper.js';
import { applyAlertScopeToWhere } from '../dist/modules/security-operations/security-operations-scope.helper.js';
import { RealtimeEventsService } from '../dist/modules/realtime/realtime-events.service.js';
import { raiseAuditIntegrityAlert } from '../dist/modules/audit/audit-alert-escalator.js';
import { UsersService } from '../dist/modules/users/users.service.js';
import { PasswordService } from '../dist/modules/auth/password.service.js';
import { DocumentSearchService } from '../dist/modules/documents/document-search.service.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const testCtx = { ip: '10.0.0.10', correlationId: randomUUID() };

test('[BUG-12] API PDF exports & Office fallback embed NotoSans Unicode CIDFontType2 and CSV starts with UTF-8 BOM + CRLF', async () => {
  const vnTitle = 'Báo cáo kiểm toán an ninh — Phòng Tài chính';
  const vnCell = 'Phát hiện rò rỉ dữ liệu — Mật • 1.500.000₫ (Đạt chuẩn)';

  const pdfBuf = await generatePdfTable(vnTitle, ['Mã', 'Nội dung chi tiết'], [['LOG-1', vnCell]]);
  assert.equal(pdfBuf.subarray(0, 4).toString('ascii'), '%PDF');
  const loadedReport = await PDFDocument.load(pdfBuf);
  const plainReport = Buffer.from(await loadedReport.save({ useObjectStreams: false })).toString(
    'latin1',
  );
  assert.ok(
    plainReport.includes('NotoSans') && plainReport.includes('/CIDFontType2'),
    'generatePdfTable must embed NotoSans CIDFontType2 Unicode font',
  );
  assert.ok(
    !plainReport.includes('/BaseFont /Helvetica'),
    'Must not fall back to WinAnsi Helvetica',
  );

  const officePdf = await renderSanitizedTextToPdf(
    'ke-hoach-2026.docx',
    'Kế hoạch bảo mật — Đợt 3\nNgân sách dự kiến: 2.500.000₫ • Lưu hành nội bộ',
  );
  const loadedOffice = await PDFDocument.load(officePdf);
  const plainOffice = Buffer.from(await loadedOffice.save({ useObjectStreams: false })).toString(
    'latin1',
  );
  assert.ok(
    plainOffice.includes('NotoSans') && plainOffice.includes('/CIDFontType2'),
    'renderSanitizedTextToPdf must embed NotoSans Unicode font',
  );

  const csv = generateCsv(
    [{ id: '1', note: '=SUM(A1:A2) — Tiếng Việt' }],
    [
      { key: 'id', header: 'Mã' },
      { key: 'note', header: 'Ghi chú' },
    ],
  );
  assert.equal(csv.charCodeAt(0), 0xfeff, 'CSV must begin with UTF-8 BOM for Excel');
  assert.ok(csv.includes('\r\n'), 'CSV must use CRLF line endings');
  assert.ok(csv.includes("'=SUM(A1:A2)"), 'CSV must keep formula neutralization intact');
});

test('[BUG-13] ABAC Upsert schema & mutation persist validFrom/validTo and reject validTo <= validFrom', async () => {
  const validPayload = UpsertAbacPolicySchema.parse({
    code: 'POL_TEMP_ACCESS',
    name: 'Quy tắc theo khung thời gian',
    effect: 'PERMIT',
    priority: 50,
    targetAction: 'VIEW',
    validFrom: '2026-12-01T00:00:00.000Z',
    validTo: '2026-12-31T23:59:59.000Z',
    groups: [
      {
        conditions: [{ attribute: 'subject.clearanceRank', operator: 'GTE', expected: 2 }],
      },
    ],
    obligations: [],
  });
  assert.equal(validPayload.validFrom, '2026-12-01T00:00:00.000Z');
  assert.equal(validPayload.validTo, '2026-12-31T23:59:59.000Z');

  assert.throws(() =>
    UpsertAbacPolicySchema.parse({
      code: 'POL_INVALID_WINDOW',
      name: 'Khung thời gian ngược',
      effect: 'DENY',
      priority: 10,
      validFrom: '2026-12-10T00:00:00.000Z',
      validTo: '2026-12-05T00:00:00.000Z',
      groups: [
        { conditions: [{ attribute: 'subject.clearanceRank', operator: 'GTE', expected: 1 }] },
      ],
    }),
  );

  let persistedCreateData = null;
  const createdRow = {
    id: 77n,
    code: 'POL_TEMP_ACCESS',
    name: 'Quy tắc theo khung thời gian',
    description: null,
    effect: 'PERMIT',
    priority: 50,
    target_resource: 'DOCUMENT',
    target_action: 'VIEW',
    combining_algorithm: 'DENY_OVERRIDES',
    is_active: true,
    valid_from: new Date('2026-12-01T00:00:00.000Z'),
    valid_to: new Date('2026-12-31T23:59:59.000Z'),
    obligations: [],
    version: 1,
    policy_rule_conditions: [],
  };

  const mockTx = {
    attributeDefinition: {
      findMany: async () => [
        { id: 1n, code: 'CLEARANCE_LEVEL', data_type: 'INTEGER', is_active: true },
      ],
    },
    policyRule: {
      findFirst: async () => null,
      findUnique: async () => createdRow,
      findUniqueOrThrow: async () => createdRow,
      create: async ({ data }) => {
        persistedCreateData = data;
        return { id: 77n };
      },
    },
    policyRuleCondition: {
      deleteMany: async () => ({ count: 0 }),
    },
    systemSetting: {
      upsert: async () => ({}),
    },
  };
  const mockDb = {
    $transaction: async (fn) => fn(mockTx),
    attributeDefinition: mockTx.attributeDefinition,
    policyRule: mockTx.policyRule,
  };
  const adminPrincipal = {
    userId: 1n,
    sessionId: 's1',
    username: 'admin',
    roles: ['SYSTEM_ADMIN'],
    mfa: true,
  };

  const created = await executeUpsertAbacPolicy({
    input: validPayload,
    principal: adminPrincipal,
    context: testCtx,
    database: mockDb,
    repository: {
      currentPolicyVersion: async () => 1,
      loadPolicySource: async () => ({ version: 2, rules: [], requiredAttributes: [] }),
    },
    cache: { invalidate: async () => {}, bumpPolicyEpoch: async () => 2 },
    audit: { record: async () => {} },
  });
  assert.equal(persistedCreateData.valid_from.toISOString(), '2026-12-01T00:00:00.000Z');
  assert.equal(persistedCreateData.valid_to.toISOString(), '2026-12-31T23:59:59.000Z');
  assert.equal(created.validFrom, '2026-12-01T00:00:00.000Z');
  assert.equal(created.validTo, '2026-12-31T23:59:59.000Z');

  const serialized = serializeAbacPolicyRow(createdRow);
  assert.equal(serialized.validFrom, '2026-12-01T00:00:00.000Z');
  assert.equal(serialized.validTo, '2026-12-31T23:59:59.000Z');
});

test('[BUG-14] reverifyRedeemedTicketState checks DOCUMENT:DOWNLOAD with { anyScope: true } for cross-department granted reader', async () => {
  const capturedPermissionOpts = [];
  const docId = randomUUID();
  const grantId = randomUUID();
  const sessionId = randomUUID();
  const versionId = randomUUID();
  const now = new Date();

  const mockAuthorization = {
    effectiveGrants: async () => [
      {
        code: 'DOCUMENT_DOWNLOAD',
        roleCode: 'DOCUMENT_READER',
        resource: 'DOCUMENT',
        action: 'DOWNLOAD',
        scopeDepartmentId: 10n,
      },
    ],
    hasPermission: async (_principal, resource, action, opts) => {
      capturedPermissionOpts.push({ resource, action, opts });
      // Scoped reader holds DOCUMENT:DOWNLOAD in dept 10, NOT doc's dept 20 -> only { anyScope: true } passes
      return Boolean(opts?.anyScope);
    },
  };

  const mockDb = {
    authSession: {
      findFirst: async () => ({
        status: 'ACTIVE',
        expires_at: new Date(now.getTime() + 600_000),
        last_seen_at: now,
        mfa_verified_at: now,
      }),
    },
    user: {
      findUnique: async () => ({
        username: 'reader.dept10',
        status: 'ACTIVE',
        locked_until: null,
        department_id: 10n,
      }),
    },
    document: {
      findUnique: async () => ({
        id: docId,
        status: 'ACTIVE',
        department_id: 20n,
        owner_id: 99n,
        classification_history: [{ classification_levels: { rank: 2, allow_download: true } }],
      }),
    },
    accessSession: {
      findUnique: async () => ({
        id: sessionId,
        user_id: 42n,
        status: 'ACTIVE',
        expires_at: new Date(now.getTime() + 600_000),
        access_grant_id: grantId,
        document_version_id: versionId,
        client_ip: '10.0.0.10',
        document_versions: {
          document_id: docId,
          status: 'CLEAN',
        },
      }),
    },
    userAttributeAssignment: {
      findFirst: async () => ({ attribute_options: { numeric_rank: 3, is_active: true } }),
    },
  };

  await reverifyRedeemedTicketState({
    database: mockDb,
    grantsService: {
      assertSessionGrantActive: async () => {},
    },
    authorization: mockAuthorization,
    entry: {
      documentId: docId,
      sessionId,
      userId: 42n,
      principal: {
        userId: 42n,
        sessionId: 'auth-42',
        username: 'reader.dept10',
        roles: ['DOCUMENT_READER'],
        mfa: true,
      },
      issuedIp: '10.0.0.10',
      issuedUa: null,
      createdAt: now.getTime(),
      expiresAt: now.getTime() + 60_000,
    },
    context: testCtx,
    now,
  });

  const downloadChecks = capturedPermissionOpts.filter(
    (c) => c.resource === 'DOCUMENT' && c.action === 'DOWNLOAD',
  );
  assert.equal(downloadChecks.length, 1);
  assert.deepEqual(downloadChecks[0].opts, { anyScope: true });
});

test('[BUG-15 & BUG-17] Reclassify targets TERMINATED SSE only to affected session owners, bumps effectiveTransitionAt on clock tie, and ROLE revocation excludes untouched holders', async () => {
  const docId = randomUUID();
  const futureEffectiveFrom = new Date(Date.now() + 5000);
  const publishedEvents = [];
  let closedEffectiveTo = null;
  let newEffectiveFrom = null;

  const mockTx = {
    $queryRawUnsafe: async () => [{ id: docId }],
    document: {
      findUnique: async () => ({ id: docId, status: 'ACTIVE', owner_id: 10n, department_id: 5n }),
    },
    classificationLevel: {
      findUnique: async () => ({
        id: 3n,
        code: 'SECRET',
        name: 'Tối mật',
        rank: 3,
        allow_download: false,
        is_active: true,
      }),
    },
    businessCategory: {
      findUnique: async () => ({ id: 1n, code: 'FIN', name: 'Tài chính', is_active: true }),
    },
    documentClassificationHistory: {
      findFirst: async () => ({
        id: 100n,
        effective_from: futureEffectiveFrom,
        classification_levels: { id: 2n, code: 'CONFIDENTIAL', rank: 2, allow_download: true },
      }),
      update: async ({ data }) => {
        closedEffectiveTo = data.effective_to;
        return { id: 100n };
      },
      create: async ({ data }) => {
        newEffectiveFrom = data.effective_from;
        return { id: 101n };
      },
    },
    accessGrant: {
      findMany: async () => [
        {
          id: 'g-low',
          principal_type: 'USER',
          principal_user_id: 21n,
          principal_role_id: null,
          permissions: ['VIEW'],
          version: 1,
        },
        {
          id: 'g-high',
          principal_type: 'USER',
          principal_user_id: 22n,
          principal_role_id: null,
          permissions: ['VIEW'],
          version: 1,
        },
      ],
      update: async () => ({}),
      updateMany: async () => ({ count: 1 }),
    },
    userAttributeAssignment: {
      findFirst: async ({ where } = {}) => ({
        attribute_options: { numeric_rank: where?.user_id === 21n ? 1 : 4, is_active: true },
      }),
      findMany: async () => [
        { user_id: 21n, attribute_options: { numeric_rank: 1, is_active: true } },
        { user_id: 22n, attribute_options: { numeric_rank: 4, is_active: true } },
      ],
    },
    accessSession: {
      findMany: async () => [{ id: 'sess-low', user_id: 21n }],
      updateMany: async () => ({ count: 1 }),
    },
  };

  await executeReclassifyDocument({
    database: { $transaction: async (fn) => fn(mockTx), ...mockTx },
    authorization: { hasPermission: async () => true },
    cache: { invalidateAll: async () => {}, invalidateUser: async () => {} },
    audit: { record: async () => {} },
    realtime: { publish: (ev) => publishedEvents.push(ev) },
    documentId: docId,
    input: { classificationLevelId: 3n, businessCategoryId: 1n, reason: 'Nâng cấp độ mật' },
    principal: {
      userId: 10n,
      sessionId: 's10',
      username: 'owner',
      roles: ['DOCUMENT_OWNER'],
      mfa: true,
    },
    context: testCtx,
  });

  // BUG-17: effectiveTransitionAt must strictly exceed current.effective_from (no CHECK 23514)
  assert.ok(closedEffectiveTo.getTime() > futureEffectiveFrom.getTime());
  assert.equal(newEffectiveFrom.getTime(), closedEffectiveTo.getTime());

  // BUG-15: ACCESS_SESSION_UPDATED TERMINATED must ONLY target user 21 (NOT owner 10 or cleared user 22)
  const termEvent = publishedEvents.find((e) => e.type === 'ACCESS_SESSION_UPDATED');
  assert.ok(termEvent);
  assert.deepEqual(termEvent.targetUserIds, ['21']);
  assert.deepEqual(termEvent.targetRoles, ['SECURITY_OFFICER']);
  assert.deepEqual(termEvent.payload.terminatedSessionIds, ['sess-low']);

  // BUG-15: ROLE grant revocation must NOT broadcast TERMINATED to role holders without active sessions
  const revokeEvents = [];
  const roleGrantId = randomUUID();
  const grantRow = {
    id: roleGrantId,
    document_id: docId,
    principal_type: 'ROLE',
    principal_user_id: null,
    principal_role_id: 7n,
    status: 'ACTIVE',
    source: 'DIRECT',
    access_request_id: null,
    valid_from: new Date(Date.now() - 60_000),
    valid_until: new Date(Date.now() + 600_000),
    granted_by: 10n,
    granted_at: new Date(Date.now() - 60_000),
    revoked_by: null,
    revoked_at: null,
    revoke_reason: null,
    version: 1,
    access_grant_permissions: [{ permission: 'VIEW' }],
    documents: {
      id: docId,
      title: 'Tài liệu A',
      status: 'ACTIVE',
      owner_id: 10n,
      department_id: 5n,
    },
  };
  const revokeTx = {
    $executeRawUnsafe: async () => 1,
    accessGrant: {
      findUnique: async () => grantRow,
      update: async () => ({ ...grantRow, status: 'REVOKED', version: 2 }),
      updateMany: async () => ({ count: 1 }),
    },
    accessSession: {
      findMany: async () => [{ id: 'sess-holder-a', user_id: 31n }],
      updateMany: async () => ({ count: 1 }),
    },
    userRole: {
      findMany: async () => [{ user_id: 31n }, { user_id: 32n }, { user_id: 33n }],
    },
  };
  await executeRevokeGrantWorkflow({
    database: { $transaction: async (fn) => fn(revokeTx), ...revokeTx },
    cache: { invalidateUser: async () => {} },
    audit: { record: async () => {} },
    realtime: { publish: (ev) => revokeEvents.push(ev) },
    grantId: roleGrantId,
    input: { reason: 'Thu hồi quyền vai trò theo yêu cầu nghiệp vụ', expectedVersion: 1 },
    principal: {
      userId: 10n,
      sessionId: 's10',
      username: 'owner',
      roles: ['DOCUMENT_OWNER'],
      mfa: true,
    },
    context: testCtx,
  });
  const roleTermEvent = revokeEvents.find((e) => e.type === 'ACCESS_SESSION_UPDATED');
  assert.deepEqual(
    roleTermEvent.targetUserIds,
    ['31'],
    'Must only target user 31 with active session, not 32/33',
  );
  assert.deepEqual(roleTermEvent.payload.terminatedSessionIds, ['sess-holder-a']);
});

test('[BUG-16] executeControlledDownload emits ACCESS_SESSION_UPDATED (ENDED) to SECURITY_OFFICER', async () => {
  const published = [];
  const docId = randomUUID();
  const versionId = randomUUID();
  const sessionId = randomUUID();
  const samplePdf = await renderSanitizedTextToPdf('sample.txt', 'Hello download');
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'sda-dl-test-'));
  const tmpPdfPath = path.join(tmpDir, 'plain.pdf');
  await fsp.writeFile(tmpPdfPath, samplePdf);

  await executeControlledDownload({
    database: {
      accessSession: {
        findUnique: async () => ({
          id: sessionId,
          user_id: 50n,
          status: 'ACTIVE',
          access_type: 'DOWNLOAD',
          access_grant_id: randomUUID(),
          expires_at: new Date(Date.now() + 600_000),
          client_ip: '10.0.0.10',
          document_version_id: versionId,
          document_versions: {
            id: versionId,
            document_id: docId,
            version_no: 1,
            original_filename: 'report.pdf',
            mime_type: 'application/pdf',
            storage_key: 'clean/report.pdf',
            encryption_key_ref: 'enc-ref',
            file_size_bytes: BigInt(samplePdf.length),
            status: 'CLEAN',
            document: {
              id: docId,
              document_code: 'DOC-16',
              title: 'Báo cáo tài chính',
              status: 'ACTIVE',
              department_id: 8n,
              owner_id: 99n,
              retention_until: null,
              classification_history: [
                {
                  classification_levels: {
                    code: 'CONFIDENTIAL',
                    rank: 2,
                    allow_download: true,
                    require_watermark: false,
                  },
                },
              ],
            },
          },
        }),
        updateMany: async () => ({ count: 1 }),
      },
      user: {
        findUnique: async () => ({
          id: 50n,
          username: 'reader',
          full_name: 'Reader Demo',
          email: 'reader@s.local',
          employee_code: 'EMP-50',
          departments: { name: 'Phòng IT' },
        }),
      },
    },
    pep: {
      enforceSessionPolicy: async () => ({
        watermarkRequired: false,
        forbidDownload: false,
        noCache: true,
      }),
    },
    storage: {
      documentsBucket: 'sda-docs',
      getObject: async () => samplePdf,
    },
    encryption: {
      decryptToTempFile: async () => ({
        tempFilePath: tmpPdfPath,
        cleanup: async () => {
          await fsp.rm(tmpDir, { recursive: true, force: true });
        },
      }),
    },
    officeConverter: { convertOfficeToPdf: async () => samplePdf },
    watermarkEngine: {},
    grantsService: {
      assertGrantValidForAccess: async () => {},
    },
    audit: { record: async () => {} },
    realtime: { publish: (ev) => published.push(ev) },
    documentId: docId,
    sessionId,
    principal: {
      userId: 50n,
      sessionId: 'auth-50',
      username: 'reader',
      roles: ['DOCUMENT_READER'],
      mfa: true,
    },
    context: testCtx,
  });

  const endedEv = published.find(
    (e) => e.type === 'ACCESS_SESSION_UPDATED' && e.payload?.status === 'ENDED',
  );
  assert.ok(endedEv, 'Download completion must emit ACCESS_SESSION_UPDATED ENDED');
  assert.deepEqual(endedEv.targetRoles, ['SECURITY_OFFICER']);
  assert.deepEqual(endedEv.targetUserIds, ['50']);
  assert.equal(endedEv.targetDepartmentId, '8');
  assert.equal(endedEv.payload.sessionId, sessionId);
});

test('[BUG-17] Retention allows same-day access until 23:59:59.999Z and v2+ upload atomically updates current_version_id', async () => {
  const retentionDate = new Date('2026-12-03T00:00:00.000Z');
  const sameDayAfternoon = new Date('2026-12-03T15:30:00.000Z');
  const nextDayMidnight = new Date('2026-12-04T00:00:00.000Z');

  const docId = randomUUID();
  const ownerPrincipal = {
    userId: 10n,
    sessionId: 's10',
    username: 'owner',
    roles: ['DOCUMENT_OWNER'],
    mfa: true,
  };
  let createdValidUntil = null;
  let persistedGrantId = null;
  const mockDb = {
    accessGrant: {
      findFirst: async () => null,
      findMany: async () => [],
      create: async ({ data }) => {
        createdValidUntil = data.valid_until;
        persistedGrantId = data.id;
        return { id: data.id };
      },
    },
    accessGrantPermission: {
      createMany: async () => ({ count: 2 }),
    },
    userRole: {
      findMany: async () => [],
    },
    userAttributeAssignment: {
      findFirst: async () => ({ attribute_options: { numeric_rank: 4, is_active: true } }),
    },
  };

  // Same-day afternoon must succeed (NOT blocked 24h early) and clamp valid_until to 23:59:59.999Z
  const sameDayGrantId = await resolveEligibleGrant({
    database: mockDb,
    documentId: docId,
    documentDepartmentId: 5n,
    userId: 10n,
    action: 'VIEW',
    now: sameDayAfternoon,
    documentRank: 2,
    isOwner: true,
    classAllowDownload: true,
    documentRetentionUntil: retentionDate,
  });
  assert.equal(sameDayGrantId, persistedGrantId);
  assert.equal(createdValidUntil.toISOString(), '2026-12-03T23:59:59.999Z');

  // Next day 00:00:00.000Z must deny
  const nextDayGrantId = await resolveEligibleGrant({
    database: mockDb,
    documentId: docId,
    documentDepartmentId: 5n,
    userId: 10n,
    action: 'VIEW',
    now: nextDayMidnight,
    documentRank: 2,
    isOwner: true,
    classAllowDownload: true,
    documentRetentionUntil: retentionDate,
  });
  assert.equal(nextDayGrantId, null);
  await assert.rejects(() =>
    ensurePermittedOwnerSystemGrant({
      database: mockDb,
      documentId: docId,
      userId: 10n,
      action: 'VIEW',
      now: nextDayMidnight,
      classAllowDownload: true,
      documentRetentionUntil: retentionDate,
    }),
  );

  // v2+ clean upload must update documents.current_version_id atomically
  let updatedCurrentVersionId = null;
  const newVerId = randomUUID();
  const existingDocId = randomUUID();
  const verTx = {
    $queryRawUnsafe: async () => [{ id: existingDocId }],
    document: {
      findUnique: async () => ({
        id: existingDocId,
        status: 'ACTIVE',
        owner_id: 10n,
        versions: [{ version_no: 1 }],
      }),
      update: async ({ data }) => {
        updatedCurrentVersionId = data.current_version_id;
        return { id: existingDocId, current_version_id: data.current_version_id };
      },
    },
    documentVersion: {
      findFirst: async () => ({ version_no: 1 }),
      create: async () => ({ id: newVerId, version_no: 2 }),
    },
  };
  const persisted = await persistCleanIngestedVersionWithStatus({
    database: { $transaction: async (fn) => fn(verTx) },
    redlock: undefined,
    authorization: { hasPermission: async () => true },
    input: {
      fileStream: null,
      rawFilename: 'v2.pdf',
      declaredMime: 'application/pdf',
      documentId: existingDocId,
      changeNote: 'Phiên bản 2',
      principal: ownerPrincipal,
      context: testCtx,
    },
    targetDocId: existingDocId,
    validatedInfo: {
      sanitizedFilename: 'v2.pdf',
      detectedMime: 'application/pdf',
      extension: '.pdf',
    },
    documentStorageKey: 'clean/v2.pdf',
    totalBytes: 120,
    sha256Hash: 'a'.repeat(64),
    dekReference: 'kms-v2',
  });
  assert.equal(persisted.versionNo, 2);
  assert.equal(
    updatedCurrentVersionId,
    newVerId,
    'v2+ upload must atomically update documents.current_version_id',
  );
});

test('[BUG-18] Scoped SOC sees unattributed DLP/Audit alerts (REST + SSE), tamper escalator publishes SSE, and RealtimeController maps DETECTION_RULE_UPDATED to SECURITY_ALERT', async () => {
  // 1. Fail-Closed for empty scope [] — must NOT include unattributed global alerts branch
  const emptyScopeWhere = applyAlertScopeToWhere({}, []);
  const emptyJson = JSON.stringify(emptyScopeWhere);
  assert.ok(!emptyJson.includes('NETWORK_DLP_VIOLATION'));
  assert.ok(!emptyJson.includes('AUDIT_INTEGRITY_COMPROMISED'));

  // 2. Scoped SOC sees department alerts PLUS unattributed system-global NETWORK_DLP_VIOLATION / AUDIT_INTEGRITY_COMPROMISED
  const scopedWhere = applyAlertScopeToWhere({ status: 'OPEN' }, [5n]);
  const scopedJson = JSON.stringify(scopedWhere, (_k, v) =>
    typeof v === 'bigint' ? v.toString() : v,
  );
  assert.ok(scopedJson.includes('NETWORK_DLP_VIOLATION'));
  assert.ok(scopedJson.includes('AUDIT_INTEGRITY_COMPROMISED'));
  assert.ok(scopedJson.includes('"detected_user_id":null'));
  assert.ok(scopedJson.includes('"document_id":null'));

  // 3. RealtimeEventsService delivers isSystemGlobal alerts to scoped SOC, blocks empty-scope and cross-dept alerts
  const realtime = new RealtimeEventsService();
  const scopedFrames = [];
  const emptyScopeFrames = [];
  const scopedClientId = realtime.registerClient({
    userId: 'soc-1',
    roles: ['SECURITY_OFFICER'],
    allowedSocEvents: new Set(['SECURITY_ALERT_UPDATED']),
    allowedDeptIdsByEvent: new Map([['SECURITY_ALERT_UPDATED', new Set(['5'])]]),
    writeFrame: (frame) => scopedFrames.push(frame),
    close: () => {},
  });
  const emptyClientId = realtime.registerClient({
    userId: 'soc-empty',
    roles: ['SECURITY_OFFICER'],
    allowedSocEvents: new Set(['SECURITY_ALERT_UPDATED']),
    allowedDeptIdsByEvent: new Map([['SECURITY_ALERT_UPDATED', new Set()]]),
    writeFrame: (frame) => emptyScopeFrames.push(frame),
    close: () => {},
  });

  realtime.publish({
    type: 'SECURITY_ALERT_UPDATED',
    targetRoles: ['SECURITY_OFFICER'],
    payload: { alertType: 'NETWORK_DLP_VIOLATION', isSystemGlobal: true },
  });
  realtime.publish({
    type: 'SECURITY_ALERT_UPDATED',
    targetRoles: ['SECURITY_OFFICER'],
    targetDepartmentId: '99',
    payload: { alertType: 'MASS_DOWNLOAD' },
  });
  realtime.unregisterClient(scopedClientId);
  realtime.unregisterClient(emptyClientId);

  assert.equal(
    scopedFrames.length,
    1,
    'Scoped SOC must receive isSystemGlobal alert but not dept 99 alert',
  );
  assert.ok(scopedFrames[0].includes('NETWORK_DLP_VIOLATION'));
  assert.equal(emptyScopeFrames.length, 0, 'Empty-scope SOC must remain fail-closed');

  // 4. raiseAuditIntegrityAlert emits SECURITY_ALERT_UPDATED with isSystemGlobal: true
  const escalatorEvents = [];
  const escalatorTx = {
    $executeRaw: async () => 0,
    securityAlert: {
      findFirst: async () => null,
      create: async () => ({ id: 'alert-tamper-1' }),
    },
  };
  await raiseAuditIntegrityAlert(
    {
      ...escalatorTx,
      $transaction: async (fn) => fn(escalatorTx),
    },
    { error: () => {}, warn: () => {} },
    'AUTH',
    [{ code: 'AUDIT_LOG_TAMPERED', partition: 'AUTH', sequence: 2n, message: 'Tampered payload' }],
    { publish: (ev) => escalatorEvents.push(ev) },
  );
  assert.equal(escalatorEvents.length, 1);
  assert.equal(escalatorEvents[0].type, 'SECURITY_ALERT_UPDATED');
  assert.equal(escalatorEvents[0].payload.isSystemGlobal, true);

  // 5. RealtimeEventsController maps SECURITY_ALERT -> DETECTION_RULE_UPDATED (not nonexistent DETECTION_RULE)
  const controllerSrc = fs.readFileSync(
    path.resolve(__dirname, '../src/modules/realtime/realtime-events.controller.ts'),
    'utf8',
  );
  assert.doesNotMatch(controllerSrc, /resource_type\s*===\s*'DETECTION_RULE'/u);
  assert.match(controllerSrc, /grantSocEventScope\('DETECTION_RULE_UPDATED'/u);
});

test('[BUG-20] UsersService server-side action/sort/facets, DOCUMENT_MANAGE lookup, and DocumentSearchService departmentId', async () => {
  const capturedFindManyArgs = [];
  const allUsers = [
    {
      id: 1n,
      username: 'u.low',
      email: 'a@s.local',
      full_name: 'An',
      employee_code: null,
      department_id: 1n,
      status: 'ACTIVE',
      locked_until: null,
      version: 0,
    },
    {
      id: 2n,
      username: 'u.high',
      email: 'b@s.local',
      full_name: 'Bình',
      employee_code: null,
      department_id: 2n,
      status: 'DISABLED',
      locked_until: null,
      version: 0,
    },
    {
      id: 3n,
      username: 'u.mid',
      email: 'c@s.local',
      full_name: 'Chi',
      employee_code: null,
      department_id: 1n,
      status: 'PENDING',
      locked_until: null,
      version: 0,
    },
  ];
  const clearances = new Map([
    [
      '1',
      {
        option_id: 1n,
        attribute_options: {
          id: 1n,
          value_code: 'INTERNAL',
          display_name: 'Nội bộ',
          numeric_rank: 1,
          is_active: true,
        },
      },
    ],
    [
      '2',
      {
        option_id: 4n,
        attribute_options: {
          id: 4n,
          value_code: 'TOP_SECRET',
          display_name: 'Tuyệt mật',
          numeric_rank: 4,
          is_active: true,
        },
      },
    ],
    [
      '3',
      {
        option_id: 2n,
        attribute_options: {
          id: 2n,
          value_code: 'CONFIDENTIAL',
          display_name: 'Mật',
          numeric_rank: 2,
          is_active: true,
        },
      },
    ],
  ]);

  const mockDb = {
    user: {
      findMany: async (args) => {
        capturedFindManyArgs.push(args);
        return allUsers;
      },
      count: async ({ where } = {}) => {
        if (where?.status === 'DISABLED') return 1;
        if (where?.status === 'PENDING') return 1;
        if (where?.status === 'LOCKED') return 0;
        if (where?.status === 'ACTIVE' && where?.locked_until?.gt) return 0;
        if (where?.status === 'ACTIVE') return 1;
        return 3;
      },
      groupBy: async () => [
        { department_id: 1n, _count: { _all: 2 } },
        { department_id: 2n, _count: { _all: 1 } },
      ],
    },
    userAttributeAssignment: {
      findMany: async () =>
        [...clearances.entries()].map(([uid, row]) => ({
          user_id: BigInt(uid),
          ...row,
        })),
    },
  };
  const authz = {
    visibleDepartmentIds: async () => null,
    hasPermission: async () => true,
  };
  const usersSvc = new UsersService(
    authz,
    new PasswordService(),
    { record: async () => {} },
    mockDb,
  );
  const adminPrincipal = {
    userId: 99n,
    sessionId: 's99',
    username: 'admin',
    roles: ['SYSTEM_ADMIN'],
    mfa: true,
  };

  // Server-side action=REACTIVATE + clearance desc sort + facets
  const res = await usersSvc.list(adminPrincipal, {
    page: 1,
    pageSize: 2,
    action: 'REACTIVATE',
    sortField: 'clearance',
    sortDir: 'desc',
  });
  assert.deepEqual(
    res.data.map((u) => [u.username, u.clearanceRank]),
    [
      ['u.high', 4],
      ['u.mid', 2],
    ],
    'Must sort across entire set by clearanceRank desc and paginate',
  );
  assert.deepEqual(capturedFindManyArgs[0].where.status, { in: ['DISABLED', 'PENDING'] });
  assert.equal(res.facets.totalVisible, 3);
  assert.equal(res.facets.actionCounts.REACTIVATE, 2);
  assert.equal(res.facets.actionCounts.DISABLE, 2);
  assert.equal(res.facets.departmentCounts['1'], 2);

  // lookup?capability=DOCUMENT_MANAGE excludes DOCUMENT_READER, SoD roles, and self
  const lookupDb = {
    user: {
      findMany: async () => [
        {
          id: 10n,
          username: 'owner.self',
          full_name: 'Self Owner',
          department_id: 1n,
          locked_until: null,
          departments: { id: 1n, name: 'IT', is_active: true },
          user_roles_user_roles_user_idTousers: [
            {
              roles: {
                code: 'DOCUMENT_OWNER',
                role_permissions: [
                  {
                    permissions: {
                      code: 'DOCUMENT_MANAGE',
                      resource_type: 'DOCUMENT',
                      action: 'MANAGE',
                    },
                  },
                ],
              },
            },
          ],
          user_attribute_assignments_user_attribute_assignments_user_idTousers: [
            {
              attribute_options: {
                numeric_rank: 3,
                value_code: 'SECRET',
                display_name: 'Tối mật',
                is_active: true,
              },
            },
          ],
        },
        {
          id: 11n,
          username: 'owner.peer',
          full_name: 'Peer Owner',
          department_id: 1n,
          locked_until: null,
          departments: { id: 1n, name: 'IT', is_active: true },
          user_roles_user_roles_user_idTousers: [
            {
              roles: {
                code: 'DOCUMENT_OWNER',
                role_permissions: [
                  {
                    permissions: {
                      code: 'DOCUMENT_MANAGE',
                      resource_type: 'DOCUMENT',
                      action: 'MANAGE',
                    },
                  },
                ],
              },
            },
          ],
          user_attribute_assignments_user_attribute_assignments_user_idTousers: [
            {
              attribute_options: {
                numeric_rank: 2,
                value_code: 'CONFIDENTIAL',
                display_name: 'Mật',
                is_active: true,
              },
            },
          ],
        },
        {
          id: 12n,
          username: 'reader.only',
          full_name: 'Reader Only',
          department_id: 1n,
          locked_until: null,
          departments: { id: 1n, name: 'IT', is_active: true },
          user_roles_user_roles_user_idTousers: [
            {
              roles: {
                code: 'DOCUMENT_READER',
                role_permissions: [
                  {
                    permissions: {
                      code: 'DOCUMENT_VIEW',
                      resource_type: 'DOCUMENT',
                      action: 'VIEW',
                    },
                  },
                ],
              },
            },
          ],
          user_attribute_assignments_user_attribute_assignments_user_idTousers: [],
        },
      ],
    },
  };
  const lookupSvc = new UsersService(
    authz,
    new PasswordService(),
    { record: async () => {} },
    lookupDb,
  );
  const ownerCandidates = await lookupSvc.lookup(
    { userId: 10n, sessionId: 's10', username: 'owner.self', roles: ['DOCUMENT_OWNER'], mfa: true },
    'DOCUMENT_MANAGE',
  );
  assert.deepEqual(
    ownerCandidates.data.map((u) => [u.username, u.clearanceRank]),
    [['owner.peer', 2]],
  );

  // DocumentSearchService projects departmentId
  let capturedSql = '';
  const searchSvc = new DocumentSearchService(
    { visibleDepartmentIds: async () => null },
    { record: async () => {} },
  );
  searchSvc.database = {
    userAttributeAssignment: {
      findFirst: async () => ({ attribute_options: { numeric_rank: 4, is_active: true } }),
    },
    $queryRaw: async (sqlObj) => {
      capturedSql = sqlObj.strings.join('?');
      return [
        {
          id: randomUUID(),
          document_code: 'DOC-20',
          title: 'Hồ sơ phòng 9',
          description: null,
          status: 'ACTIVE',
          department_id: '9',
          department_name: 'Phòng Pháp chế',
          classification_level_name: 'Mật',
          classification_level_code: 'CONFIDENTIAL',
          created_at: new Date(),
          updated_at: new Date(),
        },
      ];
    },
  };
  const searchRes = await searchSvc.searchDocuments(
    { scope: 'owned', page: 1, pageSize: 20, sort: 'created_at', order: 'desc' },
    { userId: 10n, sessionId: 's10', username: 'owner', roles: ['DOCUMENT_OWNER'], mfa: true },
    testCtx,
  );
  assert.ok(capturedSql.includes('d."department_id"::text AS "department_id"'));
  assert.equal(searchRes.data[0].departmentId, '9');
});
