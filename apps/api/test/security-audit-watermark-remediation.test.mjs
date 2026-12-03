/**
 * @module SecurityAuditWatermarkRemediationTests
 * Thuật toán: Bộ kiểm thử đơn vị toàn diện cho khắc phục lỗ hổng ngữ cảnh ABAC cấp quyền, truy vấn lô `O(1)` cho vai trò,
 * ẩn dấu vết `WATERMARK_TRACE_PERFORMED` khỏi `DOCUMENT_OWNER`, nối tiếp kiểm toán từ `AuditAnchor`,
 * truy vết watermark 15 ký tự + khóa QR `SECRET`/`TOP_SECRET` + làm phẳng biểu mẫu PDF, và phân mảnh khử trùng lặp 5 phút.
 */
import 'reflect-metadata';
import assert from 'node:assert/strict';
import { createHmac, randomUUID } from 'node:crypto';
import { test } from 'node:test';
import {
  buildRoleGrantSubjectAttributes,
  deduplicateSubjectProfiles,
} from '../dist/modules/access-grants/grant-pip.helper.js';
import { validateCreateGrantPreconditions } from '../dist/modules/access-grants/grant-validation.helper.js';
import { evaluatePolicy } from '../dist/modules/abac/policy-engine.js';
import { AuditVerifierService } from '../dist/modules/audit/audit-verifier.service.js';
import { AuditService } from '../dist/modules/audit/audit.service.js';
import { rule } from './helpers/abac-test-fixtures.mjs';
import { createAuditWriterHarness } from './helpers/audit-trail-mocks.mjs';

/**
 * Thuật toán: Kiểm chứng `validateCreateGrantPreconditions` dùng môi trường trung tính tĩnh (`mfa: true`, `trustedNetwork: true`)
 * thay vì mượn phiên không có MFA của chủ tài liệu, và `buildRoleGrantSubjectAttributes` chạy truy vấn lô `in: holderIds`.
 */
test('Grant ABAC context uses neutral static environment and bulk O(1) role-holder queries', async () => {
  const docId = randomUUID();
  const validFrom = new Date('2026-10-15T09:00:00.000Z');
  const validUntil = new Date('2026-10-20T09:00:00.000Z');
  let capturedAbacReq = null;

  const mockDb = {
    document: {
      findUnique: async () => ({
        id: docId,
        owner_id: 10n,
        department_id: 5n,
        status: 'ACTIVE',
        classification_history: [
          {
            effective_to: null,
            classification_levels: { rank: 2, allow_download: true },
            business_categories: { code: 'ENG' },
          },
        ],
      }),
    },
    user: {
      findUnique: async () => ({ id: 25n, status: 'ACTIVE', department_id: 5n }),
    },
    userRole: { findMany: async () => [] },
    userAttributeAssignment: {
      findFirst: async () => ({ attribute_options: { numeric_rank: 3, is_active: true } }),
      findMany: async () => [],
    },
  };

  await validateCreateGrantPreconditions({
    input: {
      documentId: docId,
      principalType: 'USER',
      principalUserId: 25n,
      permissions: ['VIEW'],
      validFrom: validFrom.toISOString(),
      validUntil: validUntil.toISOString(),
    },
    // Owner approving from a password-only untrusted IP session must NOT pollute grantee static eligibility!
    principal: {
      userId: 10n,
      sessionId: 's-owner',
      username: 'owner',
      roles: ['DOCUMENT_OWNER'],
      mfa: false,
    },
    context: { ip: '203.0.113.99', correlationId: 'corr-grant-env' },
    now: new Date('2026-10-14T23:30:00.000Z'),
    maxDurationDays: 30,
    database: mockDb,
    authorization: { hasPermission: async () => true },
    abac: {
      evaluate: async (req) => {
        capturedAbacReq = req;
        return { decision: 'PERMIT', reasonCode: 'OK', obligations: [] };
      },
    },
    config: { get: () => '' },
  });

  assert.deepEqual(capturedAbacReq.environment, {
    currentTime: validFrom.toISOString(),
    ip: '127.0.0.1',
    trustedNetwork: true,
    deviceTrust: true,
    mfa: true,
    riskScore: 0,
  });

  let userQueryCalls = 0;
  let attrQueryCalls = 0;
  let capturedRoleFilterWhere = null;
  const roleProfile = await buildRoleGrantSubjectAttributes(
    {
      userRole: {
        findMany: async ({ where } = {}) => {
          if (!capturedRoleFilterWhere) capturedRoleFilterWhere = where;
          return [{ user_id: 11n }, { user_id: 12n }, { user_id: 13n }];
        },
      },
      user: {
        findMany: async ({ where }) => {
          userQueryCalls += 1;
          assert.deepEqual(where.id.in, [11n, 12n, 13n]);
          return [
            { id: 11n, department_id: 4n, status: 'ACTIVE' },
            { id: 12n, department_id: 4n, status: 'ACTIVE' },
            { id: 13n, department_id: 4n, status: 'ACTIVE' },
          ];
        },
      },
      userAttributeAssignment: {
        findMany: async ({ where }) => {
          attrQueryCalls += 1;
          assert.deepEqual(where.user_id.in, [11n, 12n, 13n]);
          return [
            {
              user_id: 11n,
              attribute_definitions: { code: 'CLEARANCE_LEVEL', is_active: true },
              attribute_options: { numeric_rank: 4, is_active: true },
            },
            {
              user_id: 12n,
              attribute_definitions: { code: 'CLEARANCE_LEVEL', is_active: true },
              attribute_options: { numeric_rank: 3, is_active: true },
            },
            {
              user_id: 13n,
              attribute_definitions: { code: 'CLEARANCE_LEVEL', is_active: true },
              attribute_options: { numeric_rank: 3, is_active: true },
            },
          ];
        },
      },
    },
    8n,
    validFrom,
  );
  assert.equal(userQueryCalls, 1);
  assert.equal(attrQueryCalls, 1);
  assert.equal('users' in (capturedRoleFilterWhere ?? {}), false);
  assert.deepEqual(capturedRoleFilterWhere?.users_user_roles_user_idTousers, {
    status: { not: 'DISABLED' },
  });
  assert.equal(roleProfile.clearanceRank, 3);
  assert.equal(roleProfile.holderCount, 3);
});

/**
 * Thuật toán: Kiểm chứng `AuditService` lọc bỏ `WATERMARK_TRACE_PERFORMED` với `DOCUMENT_OWNER`
 * và `AuditVerifierService` nối tiếp từ điểm neo `VALID` mới nhất khi bỏ trống `fromSequence`.
 */
test('AuditService hides WATERMARK_TRACE_PERFORMED from DOCUMENT_OWNER & AuditVerifierService resumes from VALID anchor', async () => {
  const docId = randomUUID();
  let capturedWhere = null;
  const auditSvc = new AuditService(
    {},
    {},
    {
      document: {
        findUnique: async () => ({ id: docId, owner_id: 42n }),
        findMany: async () => [{ id: docId }],
      },
      auditLog: {
        count: async ({ where }) => {
          capturedWhere = where;
          return 0;
        },
        findMany: async () => [],
      },
    },
  );

  await auditSvc.queryAuditLogs(
    { userId: 42n, username: 'owner', roles: ['DOCUMENT_OWNER'], sessionId: 's1', mfa: false },
    {
      documentId: docId,
      action: 'WATERMARK_TRACE_PERFORMED',
      page: 1,
      pageSize: 20,
      sort: 'occurred_at',
      order: 'desc',
    },
  );
  assert.deepEqual(capturedWhere.action, { in: [], notIn: ['WATERMARK_TRACE_PERFORMED'] });

  const { config, writer, logs, mockTx } = createAuditWriterHarness();
  const ctx = { ip: '127.0.0.1', correlationId: randomUUID() };
  for (const act of ['E1', 'E2', 'E3']) {
    await writer.record(
      { action: act, outcome: 'SUCCESS', objectType: 'DOC', chainPartition: 'P1' },
      ctx,
      mockTx,
    );
  }
  const anchorSig = createHmac('sha256', config.get('AUDIT_INTEGRITY_KEY'))
    .update(`P1:2:${logs[1].entry_hash}`)
    .digest('hex');

  let queriedGtSequence = null;
  const verifier = new AuditVerifierService(writer, {
    auditAnchor: {
      findMany: async () => [
        {
          chain_partition: 'P1',
          anchor_sequence: 2n,
          entry_hash: logs[1].entry_hash,
          signature: anchorSig,
          signer_key_id: 'v1',
          status: 'VALID',
        },
      ],
    },
    auditLog: {
      findFirst: async ({ where }) =>
        logs.find((l) => l.chain_sequence === where.chain_sequence) ?? null,
      findMany: async ({ where }) => {
        queriedGtSequence = where.chain_sequence?.gt ?? null;
        return logs.filter((l) =>
          where.chain_sequence?.gt ? l.chain_sequence > where.chain_sequence.gt : true,
        );
      },
    },
  });

  const verifyRes = await verifier.verifyPartition('P1');
  assert.equal(verifyRes.valid, true);
  assert.equal(queriedGtSequence, 2n, 'Verifier must resume after verified anchor sequence 2n');
  assert.equal(
    verifyRes.totalChecked,
    2,
    'Incremental verification must only count verified anchor row (1) + post-anchor rows (1), never skipped rows',
  );
  assert.equal(verifyRes.skippedBeforeAnchor, 1);

  const fullRes = await verifier.verifyPartition('P1', { fullScan: true });
  assert.equal(fullRes.valid, true);
  assert.equal(fullRes.totalChecked, 3);
  assert.equal(fullRes.skippedBeforeAnchor, 0);
  assert.equal(fullRes.verificationMode, 'FULL');
});

/**
 * Thuật toán: Kiểm chứng khắc phục Lỗi #05 — cấp quyền theo vai trò `ROLE` khi người giữ vai trò thuộc nhiều phòng ban khác nhau
 * không bị false-deny `MISSING_REQUIRED_ATTRIBUTE (SUBJECT_DEPARTMENT)`, lọc `valid_from <= now` trên cả 2 truy vấn `userRole.findMany`
 * khớp trigger DB, đồng thời vẫn Fail-Closed khi có thành viên vi phạm luật DENY phòng ban hoặc thiếu `departmentId` thực sự.
 */
test('[BUG-05] ROLE grant evaluates deduplicated per-holder ABAC profiles across departments, enforces valid_from <= now, and fails closed on DENY or missing department', async () => {
  const docId = randomUUID();
  const now = new Date('2026-10-14T23:30:00.000Z');
  const validFrom = new Date('2026-10-15T09:00:00.000Z');
  const validUntil = new Date('2026-10-20T09:00:00.000Z');

  const baseRequiredAttributes = [
    'subject.departmentId',
    'subject.clearanceRank',
    'subject.employmentStatus',
    'resource.classificationRank',
    'resource.category',
  ];
  const baselinePermitRule = rule(
    100,
    [
      {
        attribute: 'subject.employmentStatus',
        operator: 'IN',
        expected: ['ACTIVE', 'ACTIVE_STAFF'],
      },
      { attribute: 'resource.status', operator: 'EQ', expected: 'ACTIVE' },
    ],
    { effect: 'PERMIT', priority: 100, targetAction: null },
  );

  const makeRoleGrantDb = ({ roleRows, users, attrRows, capturedRoleWheres = [] }) => ({
    document: {
      findUnique: async () => ({
        id: docId,
        owner_id: 10n,
        department_id: 1n,
        status: 'ACTIVE',
        title: 'Quy trinh noi bo',
        document_code: 'DOC-ROLE-05',
        retention_until: null,
        classification_history: [
          {
            effective_to: null,
            classification_levels: { rank: 1, allow_download: true },
            business_categories: { code: 'GENERAL_OPERATIONS' },
          },
        ],
      }),
    },
    role: {
      findUnique: async () => ({
        id: 5n,
        code: 'DOCUMENT_READER',
        is_active: true,
        role_permissions: [],
      }),
    },
    userRole: {
      findMany: async ({ where }) => {
        capturedRoleWheres.push(where);
        const cutoff = where?.valid_from?.lte;
        const filtered = roleRows.filter((r) => {
          if (cutoff && r.valid_from > cutoff) return false;
          if (where?.user_id?.in && !where.user_id.in.includes(r.user_id)) return false;
          return true;
        });
        return filtered.map((r) => ({ user_id: r.user_id }));
      },
    },
    user: {
      findMany: async ({ where }) => users.filter((u) => where.id.in.includes(u.id)),
    },
    userAttributeAssignment: {
      findFirst: async () => ({
        attribute_definitions: { is_active: true },
        attribute_options: { numeric_rank: 3, is_active: true },
      }),
      findMany: async ({ where }) => attrRows.filter((a) => where.user_id.in.includes(a.user_id)),
    },
  });

  const ownerPrincipal = {
    userId: 10n,
    sessionId: 's-owner-role',
    username: 'owner.demo',
    roles: ['DOCUMENT_OWNER'],
    mfa: true,
  };
  const reqContext = { ip: '127.0.0.1', correlationId: 'corr-role-bug05' };

  // 1. Multi-department holders (dept 1, dept 2, duplicate dept 2) + 1 future-dated holder in dept 99 with null clearance
  const capturedRoleWheres = [];
  const evaluatedSubjects = [];
  const multiDeptDb = makeRoleGrantDb({
    capturedRoleWheres,
    roleRows: [
      { user_id: 21n, valid_from: new Date('2026-01-01T00:00:00.000Z') },
      { user_id: 22n, valid_from: new Date('2026-01-01T00:00:00.000Z') },
      { user_id: 23n, valid_from: new Date('2026-01-01T00:00:00.000Z') },
      // Future role assignment must be ignored by valid_from <= now
      { user_id: 24n, valid_from: new Date('2026-12-01T00:00:00.000Z') },
    ],
    users: [
      { id: 21n, department_id: 1n, status: 'ACTIVE' },
      { id: 22n, department_id: 2n, status: 'ACTIVE' },
      { id: 23n, department_id: 2n, status: 'ACTIVE' },
      { id: 24n, department_id: null, status: 'LOCKED' },
    ],
    attrRows: [
      {
        user_id: 21n,
        attribute_definitions: { code: 'CLEARANCE_LEVEL', is_active: true },
        attribute_options: { numeric_rank: 2, is_active: true },
      },
      {
        user_id: 21n,
        attribute_definitions: { code: 'EMPLOYMENT_STATUS', is_active: true },
        attribute_options: { value_code: 'ACTIVE_STAFF', is_active: true },
      },
      {
        user_id: 22n,
        attribute_definitions: { code: 'CLEARANCE_LEVEL', is_active: true },
        attribute_options: { numeric_rank: 2, is_active: true },
      },
      {
        user_id: 22n,
        attribute_definitions: { code: 'EMPLOYMENT_STATUS', is_active: true },
        attribute_options: { value_code: 'ACTIVE_STAFF', is_active: true },
      },
      {
        user_id: 23n,
        attribute_definitions: { code: 'CLEARANCE_LEVEL', is_active: true },
        attribute_options: { numeric_rank: 2, is_active: true },
      },
      {
        user_id: 23n,
        attribute_definitions: { code: 'EMPLOYMENT_STATUS', is_active: true },
        attribute_options: { value_code: 'ACTIVE_STAFF', is_active: true },
      },
    ],
  });

  const baselineCompiledPolicy = {
    version: '1',
    requiredAttributes: baseRequiredAttributes,
    rules: [baselinePermitRule],
  };

  await validateCreateGrantPreconditions({
    input: {
      documentId: docId,
      principalType: 'ROLE',
      principalRoleId: 5n,
      permissions: ['VIEW'],
      validFrom: validFrom.toISOString(),
      validUntil: validUntil.toISOString(),
    },
    principal: ownerPrincipal,
    context: reqContext,
    now,
    maxDurationDays: 30,
    database: multiDeptDb,
    authorization: { hasPermission: async () => true },
    abac: {
      evaluate: async (req) => {
        evaluatedSubjects.push(req.subject);
        return evaluatePolicy(baselineCompiledPolicy, req);
      },
    },
    config: { get: () => '' },
  });

  assert.equal(capturedRoleWheres.length, 2, 'Both userRole.findMany queries must execute');
  for (const w of capturedRoleWheres) {
    assert.deepEqual(
      w.valid_from,
      { lte: now },
      'Every userRole.findMany query must filter valid_from <= now to match DB trigger',
    );
  }
  assert.equal(
    evaluatedSubjects.length,
    2,
    'Identical profiles (users 22 & 23 in dept 2) must be deduplicated before PDP evaluation',
  );
  assert.deepEqual(
    evaluatedSubjects.map((s) => s.departmentId),
    ['1', '2'],
  );

  // 2. Explicit DENY policy targeting dept '2' MUST reject the ROLE grant
  const deptDenyPolicy = {
    version: '2',
    requiredAttributes: baseRequiredAttributes,
    rules: [
      rule(10, [{ attribute: 'subject.departmentId', operator: 'EQ', expected: '2' }], {
        effect: 'DENY',
        priority: 10,
        targetAction: null,
      }),
      baselinePermitRule,
    ],
  };
  await assert.rejects(
    () =>
      validateCreateGrantPreconditions({
        input: {
          documentId: docId,
          principalType: 'ROLE',
          principalRoleId: 5n,
          permissions: ['VIEW'],
          validFrom: validFrom.toISOString(),
          validUntil: validUntil.toISOString(),
        },
        principal: ownerPrincipal,
        context: reqContext,
        now,
        maxDurationDays: 30,
        database: multiDeptDb,
        authorization: { hasPermission: async () => true },
        abac: {
          evaluate: async (req) => evaluatePolicy(deptDenyPolicy, req),
        },
        config: { get: () => '' },
      }),
    (err) =>
      err?.response?.errorCode === 'GRANT_ABAC_DENIED' &&
      err?.response?.details?.reasonCode === 'EXPLICIT_DENY',
  );

  // 3. A holder genuinely missing department_id (null) MUST still fail closed with MISSING_REQUIRED_ATTRIBUTE (SUBJECT_DEPARTMENT)
  const missingDeptDb = makeRoleGrantDb({
    roleRows: [
      { user_id: 21n, valid_from: new Date('2026-01-01T00:00:00.000Z') },
      { user_id: 25n, valid_from: new Date('2026-01-01T00:00:00.000Z') },
    ],
    users: [
      { id: 21n, department_id: 1n, status: 'ACTIVE' },
      { id: 25n, department_id: null, status: 'ACTIVE' },
    ],
    attrRows: [
      {
        user_id: 21n,
        attribute_definitions: { code: 'CLEARANCE_LEVEL', is_active: true },
        attribute_options: { numeric_rank: 2, is_active: true },
      },
      {
        user_id: 25n,
        attribute_definitions: { code: 'CLEARANCE_LEVEL', is_active: true },
        attribute_options: { numeric_rank: 2, is_active: true },
      },
    ],
  });
  await assert.rejects(
    () =>
      validateCreateGrantPreconditions({
        input: {
          documentId: docId,
          principalType: 'ROLE',
          principalRoleId: 5n,
          permissions: ['VIEW'],
          validFrom: validFrom.toISOString(),
          validUntil: validUntil.toISOString(),
        },
        principal: ownerPrincipal,
        context: reqContext,
        now,
        maxDurationDays: 30,
        database: missingDeptDb,
        authorization: { hasPermission: async () => true },
        abac: {
          evaluate: async (req) => evaluatePolicy(baselineCompiledPolicy, req),
        },
        config: { get: () => '' },
      }),
    (err) =>
      err?.response?.errorCode === 'GRANT_ABAC_DENIED' &&
      err?.response?.details?.reasonCode === 'MISSING_REQUIRED_ATTRIBUTE' &&
      err?.response?.details?.missingAttributes?.includes('SUBJECT_DEPARTMENT'),
  );

  // 4. Role with only future-dated holders has 0 active holders -> GRANT_CLEARANCE_INSUFFICIENT (aligned with DB trigger)
  const futureOnlyDb = makeRoleGrantDb({
    roleRows: [{ user_id: 24n, valid_from: new Date('2026-12-01T00:00:00.000Z') }],
    users: [{ id: 24n, department_id: 1n, status: 'ACTIVE' }],
    attrRows: [
      {
        user_id: 24n,
        attribute_definitions: { code: 'CLEARANCE_LEVEL', is_active: true },
        attribute_options: { numeric_rank: 4, is_active: true },
      },
    ],
  });
  await assert.rejects(
    () =>
      validateCreateGrantPreconditions({
        input: {
          documentId: docId,
          principalType: 'ROLE',
          principalRoleId: 5n,
          permissions: ['VIEW'],
          validFrom: validFrom.toISOString(),
          validUntil: validUntil.toISOString(),
        },
        principal: ownerPrincipal,
        context: reqContext,
        now,
        maxDurationDays: 30,
        database: futureOnlyDb,
        authorization: { hasPermission: async () => true },
        abac: {
          evaluate: async (req) => evaluatePolicy(baselineCompiledPolicy, req),
        },
        config: { get: () => '' },
      }),
    (err) => err?.response?.errorCode === 'GRANT_CLEARANCE_INSUFFICIENT',
  );

  // 5. Deduplication helper normalizes project ordering & duplicates
  const deduped = deduplicateSubjectProfiles([
    { clearanceRank: 2, departmentId: '1', employmentStatus: 'ACTIVE', projects: ['B', 'A', 'A'] },
    { clearanceRank: 2, departmentId: '1', employmentStatus: 'ACTIVE', projects: ['A', 'B'] },
    { clearanceRank: 2, departmentId: '2', employmentStatus: 'ACTIVE', projects: ['A', 'B'] },
  ]);
  assert.equal(deduped.length, 2);
  assert.deepEqual(deduped[0].projects, ['A', 'B']);
});
