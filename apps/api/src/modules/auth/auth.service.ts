/**
 * @module AuthService
 * Thuật toán: Điều phối trung tâm xác thực đa giai đoạn hằng thời gian (Constant-Work Login chống dò tài khoản),
 * xoay vòng Refresh Token theo chuẩn RFC 9700 kèm phát hiện tái sử dụng cây họ token, quản lý vòng đời phiên
 * thiết bị và xác thực đa nhân tố TOTP / WebAuthn FIDO2.
 */
import { Injectable, Optional } from '@nestjs/common';
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/server';
import { getDatabaseClient } from '@sda/database';
import { AppConfigService } from '../../config/config.service.js';
import { DistributedStateService } from '../concurrency/distributed-state.service.js';
import { RealtimeEventsService } from '../realtime/realtime-events.service.js';
import { AuthAuditService } from './auth-audit.service.js';
import {
  evaluateSessionSecurityPosture,
  type SessionSecurityPosture,
} from './auth-session-posture.helper.js';
import {
  executeBeginMfaEnrollment,
  executeDisableMfa,
  executeRemoveMfaMethod,
  executeVerifyMfa,
  executeVerifyMfaEnrollment,
  hasMandatoryMfaPrivilegedCapability,
  type RemoveMfaMethodResult,
} from './auth-mfa.helper.js';
import {
  executeChangePassword,
  executeForgotPassword,
  executeResetPassword,
} from './auth-password.helper.js';
import { executeLogin, executeRefresh } from './auth-session.helper.js';
import {
  executeRevokeTargetSession,
  type ActiveAuthSessionItem,
} from './auth-sessions-management.helper.js';
import {
  executeBeginWebAuthnEnrollment,
  executeGetWebAuthnAuthOptions,
  executeVerifyWebAuthnAuth,
  executeVerifyWebAuthnEnrollment,
} from './auth-webauthn.helper.js';
import { AuthRepository, type TerminatedAccessSessionSummary } from './auth.repository.js';
import { type AuthPrincipal, type AuthUserProfile, type RequestContext } from './auth.types.js';
import { LoginRateLimitService } from './login-rate-limit.service.js';
import { MfaService } from './mfa.service.js';
import { PasswordService } from './password.service.js';
import { ResetMailerService } from './reset-mailer.service.js';
import { TokenService } from './token.service.js';
import { WebAuthnService } from './webauthn.service.js';

export interface SessionArtifacts {
  accessToken: string;
  refreshToken?: string | undefined;
  csrfToken: string;
  accessMaxAge: number;
  refreshMaxAge: number;
  mfaRequired: boolean;
  enrollmentRequired: boolean;
  user?: AuthUserProfile | undefined;
}

@Injectable()
export class AuthService {
  private readonly accessTtl: number;
  private readonly refreshTtl: number;
  private readonly resetTtl: number;
  private readonly webauthn: WebAuthnService;
  private readonly config: AppConfigService;
  private readonly database: ReturnType<typeof getDatabaseClient> | undefined;

  constructor(
    private readonly repository: AuthRepository,
    private readonly passwords: PasswordService,
    private readonly tokens: TokenService,
    private readonly mfa: MfaService,
    private readonly rateLimit: LoginRateLimitService,
    private readonly audit: AuthAuditService,
    private readonly mailer: ResetMailerService,
    config: AppConfigService,
    @Optional() webauthn?: WebAuthnService,
    @Optional() stateStore?: DistributedStateService,
    @Optional() private readonly realtime?: RealtimeEventsService,
  ) {
    this.config = config;
    try {
      this.database = getDatabaseClient();
    } catch {
      this.database = undefined;
    }
    this.webauthn = webauthn ?? new WebAuthnService(this.mfa, config, stateStore);
    this.accessTtl = config.get('AUTH_ACCESS_TTL_SECONDS');
    this.refreshTtl = config.get('AUTH_REFRESH_TTL_SECONDS');
    this.resetTtl = config.get('AUTH_RESET_TTL_SECONDS');
  }

  /** Thuật toán: Xác thực thông tin đăng nhập hằng thời gian kèm giới hạn tốc độ và khởi tạo phiên. */
  login(identifier: string, password: string, context: RequestContext): Promise<SessionArtifacts> {
    return executeLogin(this.deps(), identifier, password, context);
  }

  /** Thuật toán: Xoay vòng Refresh Token một lần dùng và thu hồi toàn bộ cây họ token nếu phát hiện dùng lại. */
  refresh(refreshToken: string, context: RequestContext): Promise<SessionArtifacts> {
    return executeRefresh(this.deps(), refreshToken, context);
  }

  /** Thuật toán: Thu hồi phiên hiện tại, đóng kết nối SSE phiên đó và ghi nhật ký kiểm toán `LOGOUT`. */
  async logout(principal: AuthPrincipal, context: RequestContext): Promise<void> {
    await this.repository.revokeSession(principal.sessionId, principal.userId, 'USER_LOGOUT');
    this.realtime?.publish({
      type: 'USER_SESSION_REVOKED',
      targetUserIds: [principal.userId.toString()],
      targetSessionIds: [principal.sessionId],
      payload: {
        userId: principal.userId.toString(),
        sessionId: principal.sessionId,
        reason: 'USER_LOGOUT',
      },
    });
    await this.audit.record(
      {
        action: 'LOGOUT',
        outcome: 'SUCCESS',
        actorUserId: principal.userId,
        actorUsername: principal.username,
        objectId: principal.sessionId,
      },
      context,
    );
  }

  /** Thuật toán: Thu hồi toàn bộ phiên đang hoạt động trên mọi thiết bị của người dùng (`LOGOUT_ALL`) và ngắt toàn bộ kênh SSE. */
  async logoutAll(principal: AuthPrincipal, context: RequestContext): Promise<void> {
    const count = await this.repository.revokeAllSessions(principal.userId, 'USER_LOGOUT_ALL');
    this.realtime?.publish({
      type: 'USER_SESSION_REVOKED',
      targetUserIds: [principal.userId.toString()],
      payload: { userId: principal.userId.toString(), reason: 'USER_LOGOUT_ALL' },
    });
    await this.audit.record(
      {
        action: 'LOGOUT_ALL',
        outcome: 'SUCCESS',
        actorUserId: principal.userId,
        actorUsername: principal.username,
        details: { revokedSessions: count },
      },
      context,
    );
  }

  /** Thuật toán: Truy xuất danh sách phiên thiết bị đang hoạt động kèm trạng thái xác thực `mfaVerified`. */
  async listSessions(principal: AuthPrincipal): Promise<{ data: ActiveAuthSessionItem[] }> {
    const data = await this.repository.listActiveSessions(principal.userId, principal.sessionId);
    return { data };
  }

  /**
   * Thuật toán: Đánh giá chỉ đọc trạng thái bảo mật cấp phiên hiện tại (`mfaVerified`, `trustedNetwork`,
   * `deviceTrust`, `riskScore`, `riskFactors`) phục vụ cảnh báo sớm trên giao diện trước khi mở tài liệu.
   */
  getSessionPosture(
    principal: AuthPrincipal,
    context: RequestContext,
    deviceFingerprint?: string,
  ): Promise<SessionSecurityPosture> {
    return evaluateSessionSecurityPosture({
      database: this.database,
      config: this.config,
      principal,
      context,
      deviceFingerprint,
    });
  }

  /** Thuật toán: Thu hồi mọi phiên song song khác của người dùng và đóng kênh SSE các thiết bị bị đá ra mà giữ nguyên phiên hiện tại (`LOGOUT_OTHERS`). */
  async logoutOthers(
    principal: AuthPrincipal,
    context: RequestContext,
  ): Promise<{ revokedCount: number }> {
    const revokedCount = await this.repository.revokeOtherSessions(
      principal.userId,
      principal.sessionId,
      'USER_LOGOUT_OTHERS',
    );
    if (revokedCount > 0) {
      this.realtime?.publish({
        type: 'USER_SESSION_REVOKED',
        targetUserIds: [principal.userId.toString()],
        excludeSessionId: principal.sessionId,
        payload: { userId: principal.userId.toString(), reason: 'USER_LOGOUT_OTHERS' },
      });
    }
    await this.audit.record(
      {
        action: 'LOGOUT_OTHERS',
        outcome: 'SUCCESS',
        actorUserId: principal.userId,
        actorUsername: principal.username,
        details: { revokedSessions: revokedCount },
      },
      context,
    );
    return { revokedCount };
  }

  /** Thuật toán: Thu hồi đích danh một phiên theo `sessionId`, đóng kênh SSE của phiên đó và báo hiệu xóa cookie nếu trùng phiên hiện tại. */
  async revokeTargetSession(
    principal: AuthPrincipal,
    targetSessionId: string,
    context: RequestContext,
  ): Promise<{ clearedCurrentCookies: boolean }> {
    const result = await executeRevokeTargetSession({
      repository: this.repository,
      audit: this.audit,
      principal,
      targetSessionId,
      context,
    });
    this.realtime?.publish({
      type: 'USER_SESSION_REVOKED',
      targetUserIds: [principal.userId.toString()],
      targetSessionIds: [targetSessionId],
      payload: {
        userId: principal.userId.toString(),
        sessionId: targetSessionId,
        reason: 'USER_SESSION_REVOKED',
      },
    });
    return result;
  }

  /** Thuật toán: Xác minh mật khẩu cũ, băm Argon2id mật khẩu mới, thu hồi các phiên thiết bị cũ và ngắt toàn bộ SSE. */
  async changePassword(
    principal: AuthPrincipal,
    currentPassword: string,
    newPassword: string,
    context: RequestContext,
  ): Promise<void> {
    await executeChangePassword(this.deps(), principal, currentPassword, newPassword, context);
    this.realtime?.publish({
      type: 'USER_SESSION_REVOKED',
      targetUserIds: [principal.userId.toString()],
      payload: { userId: principal.userId.toString(), reason: 'PASSWORD_CHANGED' },
    });
  }

  /** Thuật toán: Phát hành mã đặt lại mật khẩu một lần dùng chống dò tìm tài khoản (Enumeration-Safe). */
  forgotPassword(identifier: string, context: RequestContext): Promise<{ message: string }> {
    return executeForgotPassword(this.deps(), identifier, context);
  }

  /** Thuật toán: Tiêu thụ nguyên tử mã đặt lại mật khẩu, cập nhật Argon2id và thu hồi mọi phiên cũ. */
  resetPassword(token: string, newPassword: string, context: RequestContext): Promise<void> {
    return executeResetPassword(this.deps(), token, newPassword, context);
  }

  /** Thuật toán: Khởi tạo khóa bí mật TOTP mã hóa và sinh mã QR đăng ký xác thực hai lớp. */
  beginMfaEnrollment(
    principal: AuthPrincipal,
    label: string | undefined,
    context: RequestContext,
  ): Promise<{ secret: string; uri: string; qrCodeDataUrl: string }> {
    return executeBeginMfaEnrollment(this.deps(), principal, label, context);
  }

  /** Thuật toán: Xác nhận mã TOTP lần đầu, kích hoạt yếu tố MFA, sinh mã khôi phục và nâng cấp phiên. */
  verifyMfaEnrollment(
    principal: AuthPrincipal,
    code: string,
    context: RequestContext,
  ): Promise<SessionArtifacts & { recoveryCodes: string[] }> {
    return executeVerifyMfaEnrollment(this.deps(), principal, code, context);
  }

  /** Thuật toán: Sinh thử thách mật mã học WebAuthn FIDO2 để đăng ký khóa bảo mật phần cứng / Passkey. */
  beginWebAuthnEnrollment(
    principal: AuthPrincipal,
    label: string | undefined,
    context: RequestContext,
  ) {
    return executeBeginWebAuthnEnrollment(this.deps(), principal, label, context);
  }

  /** Thuật toán: Kiểm chứng chữ ký khóa công khai WebAuthn khi đăng ký và nâng cấp phiên đã xác thực MFA. */
  verifyWebAuthnEnrollment(
    principal: AuthPrincipal,
    response: RegistrationResponseJSON,
    challengeToken: string,
    label: string | undefined,
    context: RequestContext,
  ): Promise<SessionArtifacts & { recoveryCodes: string[] }> {
    return executeVerifyWebAuthnEnrollment(
      this.deps(),
      principal,
      response,
      challengeToken,
      label,
      context,
    );
  }

  /** Thuật toán: Phát hành thử thách xác thực WebAuthn gắn với khóa đã đăng ký của người dùng. */
  getWebAuthnAuthOptions(
    principal: AuthPrincipal | undefined,
    username: string | undefined,
    context: RequestContext,
  ) {
    return executeGetWebAuthnAuthOptions(this.deps(), principal, username, context);
  }

  /** Thuật toán: Kiểm chứng phản hồi chữ ký WebAuthn kèm bộ đếm chống nhân bản khóa (`signCount`). */
  verifyWebAuthnAuth(
    principal: AuthPrincipal,
    response: AuthenticationResponseJSON,
    challengeToken: string,
    context: RequestContext,
  ): Promise<SessionArtifacts> {
    return executeVerifyWebAuthnAuth(this.deps(), principal, response, challengeToken, context);
  }

  /** Thuật toán: Xác thực bước hai bằng mã TOTP chống phát lại hoặc tiêu thụ mã khôi phục dự phòng. */
  verifyMfa(
    principal: AuthPrincipal,
    code: string | undefined,
    recoveryCode: string | undefined,
    context: RequestContext,
  ): Promise<SessionArtifacts> {
    return executeVerifyMfa(this.deps(), principal, code, recoveryCode, context);
  }

  /** Thuật toán: Hủy kích hoạt MFA có kiểm tra mật khẩu + mã xác thực và chặn gỡ MFA đối với vai trò bắt buộc. */
  disableMfa(
    principal: AuthPrincipal,
    currentPassword: string,
    code: string | undefined,
    recoveryCode: string | undefined,
    context: RequestContext,
  ): Promise<void> {
    return executeDisableMfa(this.deps(), principal, currentPassword, code, recoveryCode, context);
  }

  /**
   * Thuật toán: Liệt Kê Các Nhân Tố MFA Đang Kích Hoạt Của Tài Khoản (Không Trả Bí Mật, V-48, BUG-003).
   */
  async listMfaMethods(principal: AuthPrincipal): Promise<{
    data: Array<{
      id: string;
      methodType: 'TOTP' | 'WEBAUTHN';
      label: string;
      createdAt: string;
    }>;
    canDisableMfa: boolean;
  }> {
    const [methods, liveUser] = await Promise.all([
      this.repository.getActiveMfaMethods(principal.userId),
      typeof this.repository.findUserById === 'function'
        ? this.repository.findUserById(principal.userId).catch(() => null)
        : Promise.resolve(null),
    ]);
    const requiresMandatoryMfa = hasMandatoryMfaPrivilegedCapability(liveUser, principal.roles);
    return {
      data: methods.map((m) => ({
        id: m.id,
        methodType: m.methodType,
        label:
          m.label ||
          (m.methodType === 'WEBAUTHN' ? 'Khóa bảo mật / Passkey' : 'Ứng dụng xác thực TOTP'),
        createdAt: m.createdAt.toISOString(),
      })),
      canDisableMfa: !requiresMandatoryMfa,
    };
  }

  /**
   * Thuật toán: Gỡ Một Khóa Bảo Mật / Nhân Tố MFA Đơn Lẻ Có Xác Thực Lại Step-Up, Giao Dịch `SERIALIZABLE` & Chặn Custom Role Đặc Quyền (`removeMfaMethod`, BUG-003).
   */
  removeMfaMethod(
    principal: AuthPrincipal,
    methodId: string,
    currentPassword: string,
    code: string | undefined,
    recoveryCode: string | undefined,
    context: RequestContext,
  ): Promise<RemoveMfaMethodResult> {
    return executeRemoveMfaMethod(
      this.deps(),
      principal,
      methodId,
      currentPassword,
      code,
      recoveryCode,
      context,
    );
  }

  /** Thuật toán: Công bố tập khóa công khai JSON Web Key Set (JWKS) phục vụ xác minh chữ ký JWT bất đối xứng. */
  jwks(): ReturnType<TokenService['jwks']> {
    return this.tokens.jwks();
  }

  /** Thuật toán: Đóng gói túi phụ thuộc nội bộ truyền xuống các hàm thực thi chuyên biệt theo miền. */
  private deps() {
    return {
      repository: this.repository,
      passwords: this.passwords,
      tokens: this.tokens,
      mfa: this.mfa,
      rateLimit: this.rateLimit,
      audit: this.audit,
      mailer: this.mailer,
      webauthn: this.webauthn,
      accessTtl: this.accessTtl,
      refreshTtl: this.refreshTtl,
      resetTtl: this.resetTtl,
      onUserSessionsRevoked: (
        userId: bigint,
        reason: string,
        options?: {
          targetSessionIds?: readonly string[] | undefined;
          excludeSessionId?: string | undefined;
          excludeSessionIds?: readonly string[] | undefined;
        },
      ) => {
        this.realtime?.publish({
          type: 'USER_SESSION_REVOKED',
          targetUserIds: [userId.toString()],
          ...(options?.targetSessionIds && options.targetSessionIds.length > 0
            ? { targetSessionIds: options.targetSessionIds }
            : {}),
          ...(options?.excludeSessionId ? { excludeSessionId: options.excludeSessionId } : {}),
          ...(options?.excludeSessionIds && options.excludeSessionIds.length > 0
            ? { excludeSessionIds: options.excludeSessionIds }
            : {}),
          payload: { userId: userId.toString(), reason },
        });
      },
      onAccessSessionsTerminated: (
        userId: bigint,
        sessions: readonly TerminatedAccessSessionSummary[],
        reason: string,
      ) => {
        for (const session of sessions) {
          this.realtime?.publish({
            type: 'ACCESS_SESSION_UPDATED',
            targetRoles: ['SECURITY_OFFICER'],
            targetDepartmentId: session.departmentId,
            payload: {
              id: session.id,
              sessionId: session.id,
              userId: userId.toString(),
              documentId: session.documentId,
              status: 'TERMINATED',
              action: 'TERMINATED',
              reason,
            },
          });
        }
      },
      onSecurityAlertCreated: (alertType: string, alertId?: string) => {
        this.realtime?.publish({
          type: 'SECURITY_ALERT_UPDATED',
          targetRoles: ['SECURITY_OFFICER'],
          payload: { alertType, ...(alertId ? { id: alertId } : {}), action: 'CREATED' },
        });
      },
    };
  }
}
