/**
 * @module Bug070809RemediationTests
 * Thuật toán: Bộ kiểm thử hồi quy Backend toàn diện cho:
 *   - Lỗi #07: Neo đường dẫn tương đối (`EXPORT_STORAGE_DIR=.local/exports`, `SDA_DEV_MAIL_SINK_DIR`) theo gốc monorepo & tự kiểm tra sức khỏe Worker với fallback inline trong `development`.
 *   - Lỗi #08: Đồng bộ 5 trường phân phạm vi RBAC (`globalPermissions`, `hasGlobalUserManage`, `userManageDepartmentIds`, `hasGlobalDocumentUpload`, `documentUploadDepartmentIds`) giữa `mapRecordToAuthUser` và `GET /users/me`.
 *   - Lỗi #09: Mở khóa tài khoản đang tạm khóa brute-force (`status = 'ACTIVE'`, `locked_until > now`), xóa bộ đếm `LoginRateLimitService`, lọc `status=LOCKED` và chặn mở khóa tài khoản không bị khóa / `DISABLED` / `PENDING`.
 */
import 'reflect-metadata';
import assert from 'node:assert/strict';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { ConflictException } from '@nestjs/common';
import { resolveMonorepoPath } from '../dist/config/workspace-path.helper.js';
import { mapRecordToAuthUser } from '../dist/modules/auth/auth-user.repository.js';
import { LoginRateLimitService } from '../dist/modules/auth/login-rate-limit.service.js';
import { PasswordService } from '../dist/modules/auth/password.service.js';
import { resolveWorkspaceExportDir } from '../dist/modules/reports/export-access-policy.helper.js';
import { ExportJobService } from '../dist/modules/reports/export-job.service.js';
import { UsersService } from '../dist/modules/users/users.service.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../../..');

test('[BUG-07] Relative EXPORT_STORAGE_DIR and SDA_DEV_MAIL_SINK_DIR anchor to monorepo root regardless of process.cwd(), while absolute paths stay intact', () => {
  const prevExportDir = process.env['EXPORT_STORAGE_DIR'];
  const prevCwd = process.cwd();
  try {
    process.env['EXPORT_STORAGE_DIR'] = '.local/exports';
    process.chdir(path.join(repoRoot, 'apps/api'));
    const fromApiCwd = resolveWorkspaceExportDir();
    process.chdir(path.join(repoRoot, 'apps/worker'));
    const fromWorkerCwd = resolveWorkspaceExportDir();

    const expectedRootExports = path.resolve(repoRoot, '.local/exports');
    assert.equal(fromApiCwd, expectedRootExports);
    assert.equal(fromWorkerCwd, expectedRootExports);

    const absoluteCustom = path.resolve(repoRoot, 'tmp-abs-exports');
    process.env['EXPORT_STORAGE_DIR'] = absoluteCustom;
    assert.equal(resolveWorkspaceExportDir(), absoluteCustom);

    const anchoredMailSink = resolveMonorepoPath(
      '.local/mail-sink',
      '.local/mail-sink',
      path.join(repoRoot, 'apps/api/dist/modules/auth'),
      '../../../../..',
    );
    assert.equal(anchoredMailSink, path.resolve(repoRoot, '.local/mail-sink'));
  } finally {
    process.chdir(prevCwd);
    if (prevExportDir === undefined) delete process.env['EXPORT_STORAGE_DIR'];
    else process.env['EXPORT_STORAGE_DIR'] = prevExportDir;
  }
});

test('[BUG-07] ExportJobService auto mode defers to alive Worker in dev, falls back inline when Worker is offline, and stays fail-closed in production', async () => {
  const prevMode = process.env['EXPORT_EXECUTION_MODE'];
  const prevEnv = process.env['NODE_ENV'];
  const actor = {
    userId: 5n,
    username: 'auditor.demo',
    sessionId: randomUUID(),
    roles: ['AUDITOR'],
    mfa: true,
  };

  const makeMockDb = () => {
    const jobs = new Map();
    return {
      jobs,
      db: {
        asyncExportJob: {
          create: async ({ data }) => {
            const row = { ...data, created_at: new Date(), completed_at: null, row_count: 0 };
            jobs.set(data.id, row);
            return row;
          },
          update: async ({ where, data }) => Object.assign(jobs.get(where.id), data),
          findUnique: async ({ where }) => jobs.get(where.id) ?? null,
        },
        auditLog: { findMany: async () => [] },
        securityAlert: { findMany: async () => [] },
        incidentReport: { findMany: async () => [] },
      },
    };
  };
  const authz = { hasPermission: async () => true, visibleDepartmentIds: async () => null };

  try {
    process.env['NODE_ENV'] = 'development';
    process.env['EXPORT_EXECUTION_MODE'] = 'auto';

    // 1. Worker alive -> stays PENDING (no inline run)
    const aliveHarness = makeMockDb();
    let inlineTriggeredAlive = false;
    const svcWorkerUp = new ExportJobService(
      aliveHarness.db,
      undefined,
      authz,
      undefined,
      async () => true,
    );
    svcWorkerUp.processExportJob = async () => {
      inlineTriggeredAlive = true;
    };
    const jobWhenUp = await svcWorkerUp.createExportJob(
      { exportType: 'AUDIT_LOGS', format: 'JSON' },
      actor,
    );
    assert.equal(jobWhenUp.status, 'PENDING');
    assert.equal(inlineTriggeredAlive, false);

    // 2. Worker offline in development -> automatically falls back inline
    const offlineHarness = makeMockDb();
    let inlineTriggeredOffline = false;
    const svcWorkerDown = new ExportJobService(
      offlineHarness.db,
      undefined,
      authz,
      undefined,
      async () => false,
    );
    svcWorkerDown.processExportJob = async () => {
      inlineTriggeredOffline = true;
    };
    await svcWorkerDown.createExportJob({ exportType: 'AUDIT_LOGS', format: 'JSON' }, actor);
    assert.equal(
      inlineTriggeredOffline,
      true,
      'Must execute inline in development when EXPORT_EXECUTION_MODE=auto and Worker is offline',
    );

    // 3. Production + auto + Worker offline -> NEVER falls back inline (fail-closed)
    process.env['NODE_ENV'] = 'production';
    const prodHarness = makeMockDb();
    let inlineTriggeredProd = false;
    const svcProd = new ExportJobService(
      prodHarness.db,
      undefined,
      authz,
      undefined,
      async () => false,
    );
    svcProd.processExportJob = async () => {
      inlineTriggeredProd = true;
    };
    await svcProd.createExportJob({ exportType: 'AUDIT_LOGS', format: 'JSON' }, actor);
    assert.equal(inlineTriggeredProd, false);
  } finally {
    if (prevMode === undefined) delete process.env['EXPORT_EXECUTION_MODE'];
    else process.env['EXPORT_EXECUTION_MODE'] = prevMode;
    if (prevEnv === undefined) delete process.env['NODE_ENV'];
    else process.env['NODE_ENV'] = prevEnv;
  }
});

test('[BUG-08] mapRecordToAuthUser returns identical 5 RBAC scoping fields as UsersService.currentUser for both scoped and global roles', async () => {
  const scopedRecord = {
    id: 42n,
    username: 'dept.lead',
    email: 'dept.lead@sda.local',
    password_hash: 'hash',
    full_name: 'Truong Phong Ban',
    department_id: 2n,
    version: 3,
    status: 'ACTIVE',
    locked_until: null,
    failed_login_count: 0,
    departments: { id: 2n, name: 'Phong Tai chinh' },
    user_attribute_assignments_user_attribute_assignments_user_idTousers: [],
    user_roles_user_roles_user_idTousers: [
      {
        scope_department_id: 2n,
        roles: {
          code: 'DEPT_ADMIN',
          role_permissions: [
            { permissions: { code: 'USER_MANAGE', resource_type: 'USER', action: 'MANAGE' } },
          ],
        },
      },
      {
        scope_department_id: 2n,
        roles: {
          code: 'DOCUMENT_OWNER',
          role_permissions: [
            {
              permissions: {
                code: 'DOCUMENT_UPLOAD',
                resource_type: 'DOCUMENT',
                action: 'UPLOAD',
              },
            },
          ],
        },
      },
      {
        scope_department_id: 5n,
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
    mfa_methods: [],
  };

  const authUser = mapRecordToAuthUser(scopedRecord);
  assert.deepEqual(authUser.profile.globalPermissions, []);
  assert.equal(authUser.profile.hasGlobalUserManage, false);
  assert.deepEqual(authUser.profile.userManageDepartmentIds, ['2']);
  assert.equal(authUser.profile.hasGlobalDocumentUpload, false);
  assert.deepEqual(authUser.profile.documentUploadDepartmentIds, ['2', '5']);

  // Compare directly against UsersService.currentUser with identical EffectiveGrant[]
  const usersService = new UsersService(
    {
      effectiveGrants: async () => [
        { roleCode: 'DEPT_ADMIN', resource: 'USER', action: 'MANAGE', scopeDepartmentId: 2n },
        {
          roleCode: 'DOCUMENT_OWNER',
          resource: 'DOCUMENT',
          action: 'UPLOAD',
          scopeDepartmentId: 2n,
        },
        {
          roleCode: 'DOCUMENT_OWNER',
          resource: 'DOCUMENT',
          action: 'MANAGE',
          scopeDepartmentId: 5n,
        },
      ],
    },
    new PasswordService(),
    { record: async () => {} },
    {
      user: {
        findUnique: async () => ({
          id: 42n,
          username: 'dept.lead',
          email: 'dept.lead@sda.local',
          full_name: 'Truong Phong Ban',
          department_id: 2n,
          status: 'ACTIVE',
          version: 3,
          departments: { id: 2n, name: 'Phong Tai chinh' },
        }),
      },
      userAttributeAssignment: { findFirst: async () => null },
      mfaMethod: { count: async () => 0 },
    },
  );
  const me = await usersService.currentUser({
    userId: 42n,
    sessionId: 's-me',
    username: 'dept.lead',
    roles: ['DEPT_ADMIN', 'DOCUMENT_OWNER'],
    mfa: false,
  });
  assert.deepEqual(authUser.profile.globalPermissions, me.globalPermissions);
  assert.equal(authUser.profile.hasGlobalUserManage, me.hasGlobalUserManage);
  assert.deepEqual(authUser.profile.userManageDepartmentIds, me.userManageDepartmentIds);
  assert.equal(authUser.profile.hasGlobalDocumentUpload, me.hasGlobalDocumentUpload);
  assert.deepEqual(authUser.profile.documentUploadDepartmentIds, me.documentUploadDepartmentIds);

  // Global role maps globalPermissions & boolean flags to true
  const globalAuthUser = mapRecordToAuthUser({
    ...scopedRecord,
    user_roles_user_roles_user_idTousers: [
      {
        scope_department_id: null,
        roles: {
          code: 'DOCUMENT_OWNER',
          role_permissions: [
            {
              permissions: {
                code: 'DOCUMENT_UPLOAD',
                resource_type: 'DOCUMENT',
                action: 'UPLOAD',
              },
            },
          ],
        },
      },
    ],
  });
  assert.deepEqual(globalAuthUser.profile.globalPermissions, ['DOCUMENT:UPLOAD']);
  assert.equal(globalAuthUser.profile.hasGlobalDocumentUpload, true);
  assert.deepEqual(globalAuthUser.profile.documentUploadDepartmentIds, []);
});

test('[BUG-09] UsersService.unlock unlocks brute-force temp-locked ACTIVE accounts, clears LoginRateLimitService, lists them under status=LOCKED, and rejects normal ACTIVE accounts', async () => {
  const futureLock = new Date(Date.now() + 10 * 60_000);
  const pastLock = new Date(Date.now() - 60_000);
  const users = new Map([
    [
      2n,
      {
        id: 2n,
        username: 'victim.demo',
        email: 'victim.demo@sda.local',
        full_name: 'Nan nhan Brute-force',
        department_id: 1n,
        status: 'ACTIVE',
        locked_until: futureLock,
        failed_login_count: 6,
        disabled_at: null,
        version: 1,
      },
    ],
    [
      3n,
      {
        id: 3n,
        username: 'normal.active',
        email: 'normal.active@sda.local',
        full_name: 'Binh thuong',
        department_id: 1n,
        status: 'ACTIVE',
        locked_until: pastLock,
        failed_login_count: 0,
        disabled_at: null,
        version: 0,
      },
    ],
  ]);

  const audits = [];
  let capturedListWhere = null;
  const tx = {
    user: {
      findUnique: async ({ where }) => users.get(where.id) ?? null,
      findUniqueOrThrow: async ({ where }) => users.get(where.id),
      updateMany: async ({ where, data }) => {
        const cur = users.get(where.id);
        if (!cur || cur.version !== where.version || cur.status !== where.status) {
          return { count: 0 };
        }
        const { version: _v, ...rest } = data;
        users.set(where.id, { ...cur, ...rest, version: cur.version + 1 });
        return { count: 1 };
      },
      findMany: async ({ where }) => {
        capturedListWhere = where;
        return [users.get(2n)];
      },
      count: async () => 1,
    },
    userRole: { findMany: async () => [] },
    userAttributeAssignment: { findMany: async () => [] },
  };
  const db = { ...tx, $transaction: async (fn) => fn(tx) };
  const authz = {
    hasPermission: async () => true,
    assertPermission: async () => {},
    visibleDepartmentIds: async () => null,
    effectiveGrants: async () => [
      { roleCode: 'SYSTEM_ADMIN', resource: 'USER', action: 'MANAGE', scopeDepartmentId: null },
    ],
    invalidateUser: async () => {},
  };

  const rateLimit = new LoginRateLimitService();
  // Simulate brute-force rate limit penalty on victim.demo
  for (let i = 0; i < 4; i += 1) {
    await rateLimit.recordFailure('127.0.0.1', 'victim.demo');
  }
  await assert.rejects(() => rateLimit.assertAllowed('127.0.0.1', 'victim.demo'));

  const service = new UsersService(
    authz,
    new PasswordService(),
    { record: async (_tx, ev) => audits.push(ev) },
    db,
    undefined,
    rateLimit,
  );
  const adminPrincipal = {
    userId: 1n,
    sessionId: 's-admin',
    username: 'admin.demo',
    roles: ['SYSTEM_ADMIN'],
    mfa: true,
  };
  const ctx = { ip: '127.0.0.1', correlationId: randomUUID() };

  // 1. Listing with status='LOCKED' queries both status='LOCKED' and ACTIVE with locked_until > now
  await service.list(adminPrincipal, { status: 'LOCKED' });
  assert.ok(Array.isArray(capturedListWhere?.OR));
  assert.ok(
    capturedListWhere.OR.some((branch) => branch.status === 'ACTIVE' && branch.locked_until?.gt),
    'status=LOCKED filter must include brute-force temp-locked ACTIVE accounts',
  );

  // 2. Unlocking brute-force temp-locked ACTIVE user succeeds, resets locked_until/failed_login_count, logs USER_UNLOCKED, and clears rate limiter
  const unlocked = await service.unlock(adminPrincipal, 2n, 1, ctx);
  assert.equal(unlocked.status, 'ACTIVE');
  assert.equal(users.get(2n).locked_until, null);
  assert.equal(users.get(2n).failed_login_count, 0);
  assert.equal(users.get(2n).version, 2);
  assert.equal(audits.at(-1)?.action, 'USER_UNLOCKED');
  await rateLimit.assertAllowed('127.0.0.1', 'victim.demo');

  // 3. Unlocking ordinary ACTIVE account (locked_until already expired) still throws 409 ConflictException
  await assert.rejects(() => service.unlock(adminPrincipal, 3n, 0, ctx), ConflictException);
});
