'use client';

import React, { createContext, useContext, useEffect, useState, useCallback, useMemo } from 'react';
import { useRouter, usePathname } from 'next/navigation';
import {
  apiClient,
  ApiError,
  getCsrfToken,
  isPreMfaApiError,
  sanitizeRedirectPath,
  subscribeSessionExpired,
} from './api-client';
import { disconnectRealtimeStream, subscribeRealtimeEvent } from './realtime-events';
import { clearNotificationMemoryCache } from '@/components/navigation/notification-bell-dialog';
import {
  canAccessPortal as evaluatePortalAccess,
  checkEffectivePermission,
  getAccessiblePortals,
  PORTAL_PATHS,
  resolveDefaultPortalForUser,
  type PermissionPrincipalLike,
  type SystemRoleType,
} from './role-permissions';

export interface AuthUser {
  id: string;
  username: string;
  fullName: string;
  email: string;
  departmentId: string | null;
  departmentName?: string | null;
  clearanceOptionId?: string | null;
  clearanceCode?: string | null;
  clearanceName?: string | null;
  clearanceRank?: number;
  mfaEnabled?: boolean;
  mfaVerified?: boolean;
  status: string;
  version: number;
  roles: string[];
  permissions: string[];
  globalPermissions?: string[] | undefined;
  hasGlobalUserManage?: boolean | undefined;
  userManageDepartmentIds?: string[] | undefined;
  hasGlobalDocumentUpload?: boolean | undefined;
  documentUploadDepartmentIds?: string[] | undefined;
}

export type RoleType = SystemRoleType;

export const ROLE_LABELS: Record<RoleType, string> = {
  SYSTEM_ADMIN: 'Quản trị viên hệ thống',
  DOCUMENT_OWNER: 'Chủ sở hữu tài liệu',
  DOCUMENT_READER: 'Người đọc tài liệu',
  SECURITY_OFFICER: 'Cán bộ an ninh thông tin',
  AUDITOR: 'Kiểm toán viên độc lập',
};

export const ROLE_PATHS: Record<RoleType, string> = PORTAL_PATHS;

/**
 * Thuật toán: Suy Diễn Cổng Làm Việc Mặc Định & Chống Bẫy Chuyển Hướng Chéo Phân Hệ Theo Quyền Thực Tế (`resolveDefaultPortalForRoles`, `resolveAuthorizedRedirectPath`)
 * Mục đích:
 *   - Cho phép tài khoản vai trò tùy chỉnh (Custom Role như `HR_MANAGER` có `USER:MANAGE`) tự động vào đúng phân hệ được cấp quyền (`/admin`) thay vì bị đẩy nhầm vào `/reader` và nhận lỗi `403`.
 *   - Khi tài khoản bị gỡ sạch quyền (`permissions: []`), trả về `'/'` thay vì ép vào một phân hệ không còn quyền truy cập.
 */
export function resolveDefaultPortalForRoles(
  userOrRoles: PermissionPrincipalLike | readonly string[] | null | undefined,
): string {
  if (!userOrRoles) return '/';
  if (Array.isArray(userOrRoles)) {
    const fallbackOrder: readonly RoleType[] = [
      'SYSTEM_ADMIN',
      'DOCUMENT_OWNER',
      'SECURITY_OFFICER',
      'AUDITOR',
      'DOCUMENT_READER',
    ];
    for (const candidate of fallbackOrder) {
      if (userOrRoles.includes(candidate)) return ROLE_PATHS[candidate];
    }
    return '/';
  }
  return resolveDefaultPortalForUser(userOrRoles as PermissionPrincipalLike);
}

export function resolveAuthorizedRedirectPath(
  rawRedirect: string | null | undefined,
  userOrRoles: PermissionPrincipalLike | readonly string[] | null | undefined,
): string {
  const safeRedirect = sanitizeRedirectPath(rawRedirect, '/');
  const defaultPortal = resolveDefaultPortalForRoles(userOrRoles);

  if (!userOrRoles) {
    return safeRedirect;
  }
  if (safeRedirect === '/') {
    return defaultPortal;
  }

  const matchedPortal = (Object.entries(ROLE_PATHS) as Array<[RoleType, string]>).find(
    ([, portalPrefix]) =>
      safeRedirect === portalPrefix ||
      safeRedirect.startsWith(`${portalPrefix}/`) ||
      safeRedirect.startsWith(`${portalPrefix}?`),
  );

  if (matchedPortal) {
    const [portalKey] = matchedPortal;
    const isAllowed = Array.isArray(userOrRoles)
      ? userOrRoles.includes(portalKey)
      : evaluatePortalAccess(userOrRoles as PermissionPrincipalLike, portalKey);
    return isAllowed ? safeRedirect : defaultPortal;
  }

  return safeRedirect;
}

export type SessionExpireReason = 'locked' | 'disabled' | 'session_revoked' | 'session_replaced';

const AUTH_SESSION_BROADCAST_CHANNEL = 'sda_auth_session';
const authTabInstanceId =
  typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
    ? crypto.randomUUID()
    : `auth-tab-${Date.now()}`;

interface AuthSessionBroadcastMessage {
  type: 'SESSION_EXPIRED' | 'LOGOUT';
  senderId: string;
  reason?: SessionExpireReason;
}

/**
 * Thuật toán: Xóa cookie `sda_csrf` phía trình duyệt (non-HttpOnly) khi phiên đã bị thu hồi hoặc thay thế
 * nhằm ngắt kết nối lại SSE vô ích và tránh gửi yêu cầu 401 dư thừa khi tải lại `/login`.
 */
function clearClientCsrfCookie(): void {
  if (typeof document === 'undefined') return;
  document.cookie = 'sda_csrf=; Path=/; Max-Age=0; SameSite=Strict';
  document.cookie = 'sda_csrf=; Path=/api/v1; Max-Age=0; SameSite=Strict';
}

interface AuthContextValue {
  user: AuthUser | null;
  activeRole: RoleType | null;
  accessiblePortals: RoleType[];
  isLoading: boolean;
  isAuthenticated: boolean;
  mfaPending: boolean;
  lastExpireReason: SessionExpireReason | null;
  setActiveRole: (role: RoleType) => void;
  hydrateUser: (nextUser: AuthUser | null) => void;
  refreshUser: () => Promise<AuthUser | null>;
  logout: () => Promise<void>;
  hasPermission: (permission: string) => boolean;
  hasGlobalPermission: (permission: string) => boolean;
  hasRole: (role: RoleType) => boolean;
  canAccessPortal: (portal: RoleType) => boolean;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

/**
 * Thuật toán: Máy Trạng Thái Phiên Xác Thực Không Chặn Điều Hướng, Định Tuyến Đúng Pre-MFA & Đăng Xuất Đợi Xóa Cookie (`AuthProvider`)
 * Mục đích:
 *   - Duy trì trạng thái định danh người dùng trong bộ nhớ React mà không gọi lại `/users/me` mỗi khi chuyển tuyến đường Sidebar.
 *   - Phân biệt lỗi `401` tiền-MFA (`mfa_required` -> `/mfa`, `V-14`, `BUG-036`) với lỗi hết phiên thực sự (`/login?reason=session_revoked`).
 *   - Khi đăng xuất (`logout`), đợi máy chủ xóa cookie HttpOnly (giới hạn 3 giây phòng rớt mạng) và xóa sạch cache thông báo trong RAM trước khi điều hướng (`V-11`).
 */
export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [mfaPending, setMfaPending] = useState(false);
  const [lastExpireReason, setLastExpireReason] = useState<SessionExpireReason | null>(null);
  const [roleOverride, setRoleOverride] = useState<{
    role: RoleType;
    fromPath: string | null;
  } | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const router = useRouter();
  const pathname = usePathname();

  const refreshUser = useCallback(async (): Promise<AuthUser | null> => {
    try {
      const data = await apiClient<AuthUser>('/users/me');
      setMfaPending(false);
      setLastExpireReason(null);
      setUser(data);
      return data;
    } catch (err) {
      // Chỉ xóa phiên khi 401 (hết hạn / chưa xác thực); tuyệt đối không tự ý đăng xuất khi gặp lỗi phân quyền hoặc lỗi mạng tạm thời
      if (err instanceof ApiError && err.status === 401) {
        setUser(null);
        setRoleOverride(null);
        setMfaPending(isPreMfaApiError(err));
      }
      return null;
    } finally {
      setIsLoading(false);
    }
  }, []);

  const hydrateUser = useCallback(
    (nextUser: AuthUser | null) => {
      setUser(nextUser);
      setMfaPending(false);
      if (nextUser) {
        setLastExpireReason(null);
      } else {
        setRoleOverride(null);
      }
      setIsLoading(false);
      // BUG-08: Phòng vệ nếu phản hồi login/MFA thiếu các trường phân phạm vi RBAC (`globalPermissions`...), tự đồng bộ nền `GET /users/me` không cần F5.
      if (
        nextUser &&
        (!Array.isArray(nextUser.globalPermissions) ||
          typeof nextUser.hasGlobalUserManage !== 'boolean' ||
          typeof nextUser.hasGlobalDocumentUpload !== 'boolean')
      ) {
        void refreshUser();
      }
    },
    [refreshUser],
  );

  const broadcastAuthSessionEvent = useCallback((message: AuthSessionBroadcastMessage) => {
    if (typeof window === 'undefined' || typeof BroadcastChannel === 'undefined') return;
    try {
      const channel = new BroadcastChannel(AUTH_SESSION_BROADCAST_CHANNEL);
      channel.postMessage(message);
      channel.close();
    } catch {
      // Bỏ qua nếu trình duyệt chặn BroadcastChannel
    }
  }, []);

  const forceExpireSession = useCallback(
    (
      reason: SessionExpireReason | 'mfa_required',
      options?: { broadcast?: boolean | undefined },
    ) => {
      disconnectRealtimeStream();
      clearNotificationMemoryCache();
      setUser(null);
      setRoleOverride(null);
      if (reason === 'mfa_required') {
        setMfaPending(true);
        setLastExpireReason(null);
        // BUG-036: Tuyệt đối giữ nguyên URL hiện tại khi đang đứng ở `/mfa...` (bảo toàn ?enroll=1&method=totp&redirect=...)
        if (!pathname?.startsWith('/mfa')) {
          const currentTarget =
            typeof window !== 'undefined'
              ? `${window.location.pathname}${window.location.search}`
              : pathname;
          if (
            currentTarget &&
            currentTarget !== '/' &&
            !currentTarget.startsWith('/login') &&
            !currentTarget.startsWith('/mfa')
          ) {
            router.replace(`/mfa?redirect=${encodeURIComponent(currentTarget)}`);
          } else {
            router.replace('/mfa');
          }
        }
        return;
      }
      clearClientCsrfCookie();
      setMfaPending(false);
      setLastExpireReason(reason);
      if (options?.broadcast !== false) {
        broadcastAuthSessionEvent({
          type: 'SESSION_EXPIRED',
          senderId: authTabInstanceId,
          reason,
        });
      }
      if (
        pathname === '/' ||
        pathname === '/forgot-password' ||
        pathname?.startsWith('/reset-password') ||
        pathname === '/login'
      ) {
        return;
      }
      router.replace(`/login?reason=${reason}`);
    },
    [broadcastAuthSessionEvent, pathname, router],
  );

  // BUG-036: Đăng ký kênh lắng nghe 401 ngay khi mount AuthProvider để không đánh rơi tín hiệu mfa_required hoặc session_replaced lúc F5 khởi tải.
  useEffect(() => {
    return subscribeSessionExpired((reason) => {
      if (reason === 'mfa_required') {
        forceExpireSession('mfa_required');
      } else if (reason === 'session_replaced') {
        forceExpireSession('session_replaced');
      } else {
        forceExpireSession('session_revoked');
      }
    });
  }, [forceExpireSession]);

  /**
   * Thuật toán: Đồng bộ cưỡng chế đăng xuất tức thì giữa mọi tab trong cùng một trình duyệt qua `BroadcastChannel('sda_auth_session')`
   * để đảm bảo khi 1 tab nhận tín hiệu thu hồi phiên hoặc bấm Đăng xuất, mọi tab nền khác của trình duyệt đó cũng đóng ngay.
   */
  useEffect(() => {
    if (typeof window === 'undefined' || typeof BroadcastChannel === 'undefined') {
      return;
    }
    let channel: BroadcastChannel | null = null;
    try {
      channel = new BroadcastChannel(AUTH_SESSION_BROADCAST_CHANNEL);
      channel.onmessage = (event: MessageEvent<AuthSessionBroadcastMessage>) => {
        const msg = event.data;
        if (!msg || typeof msg !== 'object' || msg.senderId === authTabInstanceId) {
          return;
        }
        if (msg.type === 'SESSION_EXPIRED') {
          forceExpireSession(msg.reason ?? 'session_revoked', { broadcast: false });
        } else if (msg.type === 'LOGOUT') {
          disconnectRealtimeStream();
          clearNotificationMemoryCache();
          clearClientCsrfCookie();
          setUser(null);
          setMfaPending(false);
          setLastExpireReason(null);
          setRoleOverride(null);
          if (pathname && pathname !== '/' && pathname !== '/login') {
            router.replace('/login');
          }
        }
      };
    } catch {
      channel = null;
    }
    return () => {
      try {
        channel?.close();
      } catch {
        // Bỏ qua lỗi khi đóng BroadcastChannel
      }
    };
  }, [forceExpireSession, pathname, router]);

  useEffect(() => {
    if (!getCsrfToken()) {
      // oxlint-disable-next-line react/set-state-in-effect
      setIsLoading(false);
      return;
    }
    void refreshUser();
  }, [refreshUser]);

  /**
   * Thuật toán: Cưỡng Chế Đăng Xuất Tức Thì Khi Tài Khoản Bị Khóa/Vô Hiệu Hoặc Đăng Nhập Ở Trình Duyệt Khác Qua SSE `USER_SESSION_REVOKED` (`AuthProvider`)
   */
  const authenticatedUserId = user?.id ?? null;
  useEffect(() => {
    if (!authenticatedUserId) {
      return;
    }
    const unsubscribeSse = subscribeRealtimeEvent<{
      userId?: string;
      status?: string;
      reason?: string;
    }>('USER_SESSION_REVOKED', (event) => {
      const targetUserId = event.payload?.userId;
      if (targetUserId && targetUserId !== authenticatedUserId) {
        return;
      }
      const status = String(event.payload?.status ?? '').toUpperCase();
      const reason = String(event.payload?.reason ?? '').toUpperCase();
      if (status === 'DISABLED') {
        forceExpireSession('disabled');
      } else if (status === 'LOCKED') {
        forceExpireSession('locked');
      } else if (reason === 'MAX_CONCURRENT_SESSIONS_EXCEEDED') {
        forceExpireSession('session_replaced');
      } else {
        forceExpireSession('session_revoked');
      }
    });
    return () => {
      unsubscribeSse();
    };
  }, [authenticatedUserId, forceExpireSession]);

  const accessiblePortals = useMemo<RoleType[]>(() => getAccessiblePortals(user), [user]);

  const activeRole = useMemo<RoleType | null>(() => {
    if (!user || accessiblePortals.length === 0) {
      return null;
    }
    if (
      roleOverride &&
      roleOverride.fromPath === pathname &&
      accessiblePortals.includes(roleOverride.role)
    ) {
      return roleOverride.role;
    }
    const pathRole = Object.entries(ROLE_PATHS).find(([, path]) =>
      pathname?.startsWith(path),
    )?.[0] as RoleType | undefined;
    if (pathRole && accessiblePortals.includes(pathRole)) {
      return pathRole;
    }
    if (roleOverride && accessiblePortals.includes(roleOverride.role)) {
      return roleOverride.role;
    }
    return accessiblePortals[0] ?? null;
  }, [user, accessiblePortals, pathname, roleOverride]);

  const setActiveRole = useCallback(
    (role: RoleType) => {
      setRoleOverride({ role, fromPath: pathname });
    },
    [pathname],
  );

  const logout = useCallback(async () => {
    disconnectRealtimeStream();
    clearNotificationMemoryCache();
    try {
      await Promise.race([
        apiClient('/auth/logout', { method: 'POST' }),
        new Promise<void>((resolve) => setTimeout(resolve, 3000)),
      ]);
    } catch {
      // Đảm bảo vẫn dọn sạch trạng thái phiên phía client nếu mất mạng
    } finally {
      clearClientCsrfCookie();
      broadcastAuthSessionEvent({ type: 'LOGOUT', senderId: authTabInstanceId });
      setUser(null);
      setMfaPending(false);
      setLastExpireReason(null);
      setRoleOverride(null);
      router.replace('/login');
    }
  }, [broadcastAuthSessionEvent, router]);

  const hasPermission = useCallback(
    (permission: string) => checkEffectivePermission(user, permission),
    [user],
  );

  const hasGlobalPermission = useCallback(
    (permission: string) => {
      if (!user) return false;
      if (Array.isArray(user.globalPermissions)) {
        return checkEffectivePermission(
          { roles: user.roles, permissions: user.globalPermissions },
          permission,
        );
      }
      return checkEffectivePermission(user, permission);
    },
    [user],
  );

  const hasRole = useCallback(
    (role: RoleType) => {
      if (!user) return false;
      return user.roles.includes(role);
    },
    [user],
  );

  const canAccessPortal = useCallback(
    (portal: RoleType) => evaluatePortalAccess(user, portal),
    [user],
  );

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      activeRole,
      accessiblePortals,
      isLoading,
      isAuthenticated: Boolean(user),
      mfaPending,
      lastExpireReason,
      setActiveRole,
      hydrateUser,
      refreshUser,
      logout,
      hasPermission,
      hasGlobalPermission,
      hasRole,
      canAccessPortal,
    }),
    [
      user,
      activeRole,
      accessiblePortals,
      isLoading,
      mfaPending,
      lastExpireReason,
      setActiveRole,
      hydrateUser,
      refreshUser,
      logout,
      hasPermission,
      hasGlobalPermission,
      hasRole,
      canAccessPortal,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
}
