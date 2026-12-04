import 'reflect-metadata';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { UnauthorizedException } from '@nestjs/common';
import { AppErrorCode } from '@sda/contracts';
import * as OTPAuth from 'otpauth';
import { AuthController } from '../dist/modules/auth/auth.controller.js';
import { AuthService } from '../dist/modules/auth/auth.service.js';
import {
  activateMfaAuthSessionWithEviction,
  completeAuthLoginSession,
  rotateSessionRefreshToken,
} from '../dist/modules/auth/auth-session.repository.js';
import { DEFAULT_MAX_CONCURRENT_SESSIONS } from '../dist/modules/auth/auth-sessions-management.helper.js';
import { LoginRateLimitService } from '../dist/modules/auth/login-rate-limit.service.js';
import { MfaService } from '../dist/modules/auth/mfa.service.js';
import { PasswordService } from '../dist/modules/auth/password.service.js';
import { TokenService } from '../dist/modules/auth/token.service.js';
import { RealtimeEventsService } from '../dist/modules/realtime/realtime-events.service.js';
import { config } from './helpers/auth-security-mocks.mjs';

/**
 * Thuật toán: Kiểm Chứng Cưỡng Chế Duy Nhất 1 Trình Duyệt Đăng Nhập Tại Một Thời Điểm (`single-browser-session`)
 * Mục đích: Xác minh toàn bộ chuỗi bất biến bảo mật:
 *   1. Mặc định `DEFAULT_MAX_CONCURRENT_SESSIONS === 1`.
 *   2. Đăng nhập không cần MFA trên trình duyệt B khóa hàng `users`, thu hồi trình duyệt A, chấm dứt `access_sessions` cũ và phát SSE `USER_SESSION_REVOKED` chỉ tới trình duyệt A.
 *   3. Bước 1 tiền-MFA trên trình duyệt B KHÔNG được đá phiên MFA hợp lệ trên trình duyệt A (chống DoS tiền-MFA).
 *   4. Hoàn tất MFA trên trình duyệt B mới thu hồi phiên trên trình duyệt A (kèm `FOR UPDATE`), chấm dứt `access_sessions` cũ và ngắt SSE trình duyệt A.
 *   5. Trình duyệt A gọi `POST /auth/refresh` sau khi bị thay thế nhận `401 SESSION_REPLACED` (0 cảnh báo SOC giả) và bị xóa sạch cookie phiên.
 */

test('DEFAULT_MAX_CONCURRENT_SESSIONS defaults to 1 browser per account', () => {
  assert.equal(DEFAULT_MAX_CONCURRENT_SESSIONS, 1);
});

test('non-MFA login on Browser B locks user row before eviction, terminates Browser A access_sessions, and closes only Browser A SSE socket', async () => {
  const cfg = config({ AUTH_MAX_CONCURRENT_SESSIONS: 1 });
  const passwords = new PasswordService();
  const passwordPlain = 'SingleBrowserSecret#2026!';
  const passwordHash = await passwords.hash(passwordPlain);
  const tokens = new TokenService(cfg);
  const mfa = new MfaService(cfg);
  const realtime = new RealtimeEventsService();

  const sessionAId = randomUUID();
  const familyAId = randomUUID();
  const operationOrder = [];
  const revokedSessions = [];
  const terminatedAccessUpdates = [];
  const browserAFrames = [];
  const browserBFrames = [];
  const socFrames = [];
  let browserAClosed = false;
  let browserBClosed = false;

  realtime.registerClient({
    userId: '101',
    sessionId: sessionAId,
    roles: ['DOCUMENT_READER'],
    writeFrame: (frame) => {
      browserAFrames.push(frame);
      return true;
    },
    close: () => {
      browserAClosed = true;
    },
  });
  realtime.registerClient({
    userId: '202',
    sessionId: 'soc-session-1',
    roles: ['SECURITY_OFFICER'],
    allowedDeptIds: null,
    writeFrame: (frame) => {
      socFrames.push(frame);
      return true;
    },
    close: () => {},
  });

  const mockDb = {
    $transaction: async (fn) =>
      fn({
        user: {
          update: async () => {
            operationOrder.push('user.update');
            return {};
          },
        },
        authSession: {
          findMany: async () => {
            operationOrder.push('authSession.findMany');
            return [
              {
                id: sessionAId,
                user_id: 101n,
                token_family_id: familyAId,
                status: 'ACTIVE',
                mfa_verified_at: null,
              },
            ];
          },
          updateMany: async ({ where, data }) => {
            revokedSessions.push({ id: where.id, reason: data.revocation_reason });
            return { count: 1 };
          },
          create: async ({ data }) => {
            operationOrder.push('authSession.create');
            return data;
          },
        },
        refreshToken: {
          updateMany: async () => ({ count: 1 }),
          create: async () => ({}),
        },
        accessSession: {
          findMany: async () => [
            {
              id: 'access-session-A',
              document_versions: {
                document_id: 'doc-1',
                document: { department_id: 5n },
              },
            },
          ],
          updateMany: async ({ where, data }) => {
            terminatedAccessUpdates.push({ where, data });
            return { count: 1 };
          },
        },
      }),
  };

  const audits = [];
  const repository = {
    findUserByIdentifier: async () => ({
      id: 101n,
      username: 'reader.single',
      email: 'reader.single@corp.local',
      passwordHash,
      fullName: 'Reader Single',
      status: 'ACTIVE',
      lockedUntil: null,
      failedLoginCount: 0,
      roles: ['DOCUMENT_READER'],
      requiresMfa: false,
      mfaMethod: null,
    }),
    completeLoginSession: async (input, recordAuditInTx) =>
      completeAuthLoginSession(mockDb, { ...input, maxConcurrentSessions: 1 }, recordAuditInTx),
  };

  const authService = new AuthService(
    repository,
    passwords,
    tokens,
    mfa,
    new LoginRateLimitService(cfg),
    {
      record: async (event) => {
        audits.push(event);
      },
    },
    {},
    cfg,
    undefined,
    undefined,
    realtime,
  );

  const loginResult = await authService.login('reader.single', passwordPlain, {
    ip: '10.10.0.2',
    userAgent: 'Firefox/132.0',
    correlationId: 'corr-single-1',
  });
  const claimsB = await tokens.verifyAccessToken(loginResult.accessToken);

  realtime.registerClient({
    userId: '101',
    sessionId: claimsB.sid,
    roles: ['DOCUMENT_READER'],
    writeFrame: (frame) => {
      browserBFrames.push(frame);
      return true;
    },
    close: () => {
      browserBClosed = true;
    },
  });

  // 1. User row lock (`user.update`) must precede concurrent session query (`authSession.findMany`)
  assert.deepEqual(operationOrder.slice(0, 3), [
    'user.update',
    'authSession.findMany',
    'authSession.create',
  ]);
  // 2. Browser A session revoked & active document viewing session terminated
  assert.deepEqual(revokedSessions, [
    { id: sessionAId, reason: 'MAX_CONCURRENT_SESSIONS_EXCEEDED' },
  ]);
  assert.equal(terminatedAccessUpdates.length, 1);
  assert.equal(terminatedAccessUpdates[0].data.status, 'TERMINATED');
  assert.equal(
    terminatedAccessUpdates[0].data.terminated_reason,
    'MAX_CONCURRENT_SESSIONS_EXCEEDED',
  );
  // 3. Browser A SSE received USER_SESSION_REVOKED and closed; Browser B stays open
  assert.equal(browserAClosed, true);
  assert.equal(browserBClosed, false);
  assert.equal(browserBFrames.length, 0);
  assert.ok(
    browserAFrames.some(
      (f) =>
        f.includes('event: USER_SESSION_REVOKED') && f.includes('MAX_CONCURRENT_SESSIONS_EXCEEDED'),
    ),
  );
  // 4. SOC received ACCESS_SESSION_UPDATED for terminated reading session
  assert.ok(
    socFrames.some(
      (f) => f.includes('event: ACCESS_SESSION_UPDATED') && f.includes('access-session-A'),
    ),
  );
  // 5. Audit log captured evictedSessionsCount
  assert.equal(audits[0].details.evictedSessionsCount, 1);
  realtime.onModuleDestroy();
});

test('pre-MFA Step 1 login does NOT evict Browser A verified session; Browser A is evicted only when Browser B completes MFA', async () => {
  const cfg = config({ AUTH_MAX_CONCURRENT_SESSIONS: 1 });
  const passwords = new PasswordService();
  const passwordPlain = 'AdminMfaSecret#2026!';
  const passwordHash = await passwords.hash(passwordPlain);
  const tokens = new TokenService(cfg);
  const mfa = new MfaService(cfg);
  const enrollment = mfa.createEnrollment('admin.single');
  const realtime = new RealtimeEventsService();

  const browserASessionId = randomUUID();
  const browserAFamilyId = randomUUID();
  const sessions = new Map([
    [
      browserASessionId,
      {
        id: browserASessionId,
        user_id: 55n,
        token_family_id: browserAFamilyId,
        status: 'ACTIVE',
        ip_address: '10.0.0.1',
        user_agent: 'Chrome/130',
        login_ip_address: '10.0.0.1',
        login_user_agent: 'Chrome/130',
        mfa_verified_at: new Date(),
        last_seen_at: new Date(),
        expires_at: new Date(Date.now() + 86_400_000),
        hasRefreshToken: true,
      },
    ],
  ]);

  let browserAClosed = false;
  const browserAFrames = [];
  let rowLockCalls = 0;
  let accessSessionsTerminated = 0;

  realtime.registerClient({
    userId: '55',
    sessionId: browserASessionId,
    roles: ['SYSTEM_ADMIN'],
    writeFrame: (frame) => {
      browserAFrames.push(frame);
      return true;
    },
    close: () => {
      browserAClosed = true;
    },
  });

  const mockDb = {
    $transaction: async (fn) =>
      fn({
        $queryRaw: async () => {
          rowLockCalls += 1;
          return [{ id: 55n }];
        },
        user: { update: async () => ({}) },
        authSession: {
          findFirst: async ({ where }) => {
            const row = sessions.get(where.id);
            if (!row || row.user_id !== where.user_id || row.status !== 'ACTIVE') return null;
            return row;
          },
          findMany: async ({ where }) => {
            return [...sessions.values()].filter((row) => {
              if (row.user_id !== where.user_id || row.status !== 'ACTIVE') return false;
              if (where.id?.not && row.id === where.id.not) return false;
              if (where.mfa_verified_at === null && row.mfa_verified_at !== null) return false;
              if (where.refresh_tokens?.none && row.hasRefreshToken) return false;
              return true;
            });
          },
          updateMany: async ({ where, data }) => {
            const row = sessions.get(where.id);
            if (!row || row.status !== 'ACTIVE') return { count: 0 };
            Object.assign(row, data);
            return { count: 1 };
          },
          create: async ({ data }) => {
            sessions.set(data.id, { ...data, status: 'ACTIVE', hasRefreshToken: false });
            return data;
          },
        },
        refreshToken: {
          updateMany: async () => ({ count: 1 }),
          create: async ({ data }) => {
            const parent = sessions.get(data.auth_session_id);
            if (parent) parent.hasRefreshToken = true;
            return data;
          },
        },
        accessSession: {
          findMany: async () => [{ id: 'doc-view-55', document_versions: null }],
          updateMany: async () => {
            accessSessionsTerminated += 1;
            return { count: 1 };
          },
        },
      }),
  };

  const repository = {
    findUserByIdentifier: async () => ({
      id: 55n,
      username: 'admin.single',
      email: 'admin.single@corp.local',
      passwordHash,
      fullName: 'Admin Single',
      status: 'ACTIVE',
      lockedUntil: null,
      failedLoginCount: 0,
      roles: ['SYSTEM_ADMIN'],
      requiresMfa: true,
      mfaMethod: {
        id: 'mfa-55',
        encryptedSecret: enrollment.encryptedSecret,
        recoveryCodeHashes: [],
      },
    }),
    findUserById: async () => ({ id: 55n, profile: null }),
    getActiveMfaMethods: async () => [
      {
        id: 'mfa-55',
        methodType: 'TOTP',
        encryptedSecret: enrollment.encryptedSecret,
        recoveryCodeHashes: [],
        createdAt: new Date(),
      },
    ],
    completeLoginSession: async (input, recordAuditInTx) =>
      completeAuthLoginSession(mockDb, { ...input, maxConcurrentSessions: 1 }, recordAuditInTx),
    activateMfaSessionWithEviction: async (sid, uid, refresh, opts) =>
      activateMfaAuthSessionWithEviction(mockDb, sid, uid, refresh, {
        ...opts,
        maxConcurrentSessions: 1,
      }),
  };

  const authService = new AuthService(
    repository,
    passwords,
    tokens,
    mfa,
    new LoginRateLimitService(cfg),
    { record: async () => {} },
    {},
    cfg,
    undefined,
    undefined,
    realtime,
  );

  // Step 1: Browser B submits password only -> enters pre-MFA challenge
  const step1 = await authService.login('admin.single', passwordPlain, {
    ip: '10.0.0.2',
    userAgent: 'Edge/130',
    correlationId: 'corr-mfa-step1',
  });
  assert.equal(step1.mfaRequired, true);
  // CRITICAL: Browser A must STILL be ACTIVE and connected!
  assert.equal(sessions.get(browserASessionId).status, 'ACTIVE');
  assert.equal(browserAClosed, false);
  assert.equal(accessSessionsTerminated, 0);

  // Step 2: Browser B completes TOTP verification -> Browser A is NOW evicted immediately!
  const step1Claims = await tokens.verifyAccessToken(step1.accessToken);
  const totp = OTPAuth.URI.parse(enrollment.uri);
  const step2 = await authService.verifyMfa(
    {
      userId: 55n,
      sessionId: step1Claims.sid,
      username: 'admin.single',
      roles: ['SYSTEM_ADMIN'],
      mfa: false,
      mfaPending: true,
    },
    totp.generate(),
    undefined,
    { ip: '10.0.0.2', userAgent: 'Edge/130', correlationId: 'corr-mfa-step2' },
  );
  const step2Claims = await tokens.verifyAccessToken(step2.accessToken);

  assert.ok(rowLockCalls >= 1, 'activateMfaAuthSessionWithEviction must lock user row FOR UPDATE');
  assert.equal(sessions.get(browserASessionId).status, 'REVOKED');
  assert.equal(
    sessions.get(browserASessionId).revocation_reason,
    'MAX_CONCURRENT_SESSIONS_EXCEEDED',
  );
  assert.equal(sessions.get(step1Claims.sid).status, 'REVOKED');
  assert.equal(sessions.get(step1Claims.sid).revocation_reason, 'MFA_SESSION_ROTATED');
  assert.equal(sessions.get(step2Claims.sid).status, 'ACTIVE');
  assert.equal(accessSessionsTerminated, 1);
  assert.equal(browserAClosed, true);
  assert.ok(
    browserAFrames.some(
      (f) =>
        f.includes('event: USER_SESSION_REVOKED') && f.includes('MAX_CONCURRENT_SESSIONS_EXCEEDED'),
    ),
  );
  realtime.onModuleDestroy();
});

test('evicted Browser A refresh fails with 401 SESSION_REPLACED (no reuse alert) and AuthController clears cookies', async () => {
  const future = new Date(Date.now() + 86_400_000);
  let alertCreated = false;
  const mockDb = {
    $transaction: async (fn) =>
      fn({
        refreshToken: {
          findUnique: async () => ({
            id: 'rt-evicted',
            token_family_id: 'fam-evicted',
            expires_at: future,
            used_at: null,
            revoked_at: new Date(),
            revocation_reason: 'MAX_CONCURRENT_SESSIONS_EXCEEDED',
            auth_sessions: {
              id: 'sess-evicted',
              user_id: 99n,
              status: 'REVOKED',
              revocation_reason: 'MAX_CONCURRENT_SESSIONS_EXCEEDED',
              expires_at: future,
              last_seen_at: new Date(),
              mfa_verified_at: new Date(),
              users: { status: 'ACTIVE', locked_until: null },
            },
          }),
        },
        securityAlert: {
          create: async () => {
            alertCreated = true;
          },
        },
      }),
  };

  const rotResult = await rotateSessionRefreshToken(
    mockDb,
    'evicted-hash',
    { id: 'rt-next', hash: 'next-hash', expiresAt: future },
    async () => null,
  );
  assert.equal(rotResult.kind, 'invalid');
  assert.equal(rotResult.revocationReason, 'MAX_CONCURRENT_SESSIONS_EXCEEDED');
  assert.equal(alertCreated, false);

  const cfg = config();
  const authService = new AuthService(
    { rotateRefreshToken: async () => rotResult },
    new PasswordService(),
    new TokenService(cfg),
    new MfaService(cfg),
    new LoginRateLimitService(cfg),
    { record: async () => {} },
    {},
    cfg,
  );

  let thrownErr = null;
  try {
    await authService.refresh('raw-evicted-token', { ip: '10.0.0.1', correlationId: 'corr-ref' });
  } catch (err) {
    thrownErr = err;
  }
  assert.ok(thrownErr instanceof UnauthorizedException);
  assert.equal(thrownErr.getResponse().errorCode, AppErrorCode.SESSION_REPLACED);

  const clearedCookies = [];
  const controller = new AuthController(authService, { assertRequest: () => {} }, cfg);
  await assert.rejects(
    controller.refresh(
      { cookies: { sda_refresh: 'raw-evicted-token' }, ip: '10.0.0.1', headers: {} },
      {
        clearCookie: (name) => {
          clearedCookies.push(name);
        },
      },
    ),
    UnauthorizedException,
  );
  assert.ok(clearedCookies.includes('sda_access'));
  assert.ok(clearedCookies.includes('sda_refresh'));
  assert.ok(clearedCookies.includes('sda_csrf'));
});
