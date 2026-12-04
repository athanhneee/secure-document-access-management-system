import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { describe, it } from 'node:test';
import { localizeApiErrorMessage } from '../../apps/web/lib/api-error-messages.ts';

/**
 * Thuật toán: Kiểm Chứng Hợp Đồng Giao Diện 1 Trình Duyệt Duy Nhất (`single-browser-session`)
 * Mục đích: Xác minh Việt hóa `SESSION_REPLACED`, xử lý SSE `MAX_CONCURRENT_SESSIONS_EXCEEDED` -> `session_replaced`,
 * đồng bộ đăng xuất liên tab `BroadcastChannel('sda_auth_session')`, bảo toàn `?reason=session_replaced` qua `AuthGuard`,
 * không hiển thị banner thông báo trùng phiên trên `/login` và hiển thị mục chính sách tại `/sessions`.
 */
describe('Single Active Browser Session Frontend Contracts', () => {
  it('localizes SESSION_REPLACED into an actionable Vietnamese message', () => {
    const localized = localizeApiErrorMessage(401, {
      errorCode: 'SESSION_REPLACED',
      message: 'Session is no longer valid.',
    });
    assert.match(localized, /trình duyệt hoặc thiết bị khác/u);
    assert.match(localized, /đăng xuất/u);
  });

  it('wires session_replaced across SSE, refresh fallback, cross-tab BroadcastChannel, AuthGuard, /login and /sessions', async () => {
    const [
      authContextSrc,
      authGuardSrc,
      loginPageSrc,
      apiRefreshSrc,
      apiClientSrc,
      realtimeSrc,
      overviewSrc,
    ] = await Promise.all([
      readFile(new URL('../../apps/web/lib/auth-context.tsx', import.meta.url), 'utf8'),
      readFile(new URL('../../apps/web/components/auth-guard.tsx', import.meta.url), 'utf8'),
      readFile(new URL('../../apps/web/app/login/page.tsx', import.meta.url), 'utf8'),
      readFile(new URL('../../apps/web/lib/api-refresh.ts', import.meta.url), 'utf8'),
      readFile(new URL('../../apps/web/lib/api-client.ts', import.meta.url), 'utf8'),
      readFile(new URL('../../apps/web/lib/realtime-events.ts', import.meta.url), 'utf8'),
      readFile(
        new URL('../../apps/web/app/sessions/session-security-overview.tsx', import.meta.url),
        'utf8',
      ),
    ]);

    assert.match(authContextSrc, /MAX_CONCURRENT_SESSIONS_EXCEEDED/u);
    assert.match(authContextSrc, /forceExpireSession\('session_replaced'\)/u);
    assert.match(authContextSrc, /AUTH_SESSION_BROADCAST_CHANNEL = 'sda_auth_session'/u);
    assert.match(authContextSrc, /clearClientCsrfCookie\(\)/u);
    assert.match(authGuardSrc, /if \(lastExpireReason\)/u);
    assert.doesNotMatch(loginPageSrc, /chỉ 1 trình duyệt hoạt động tại một thời điểm/u);
    assert.doesNotMatch(loginPageSrc, /sessionReason === 'session_replaced'/u);
    assert.match(apiRefreshSrc, /SESSION_REPLACED/u);
    assert.match(apiRefreshSrc, /export function consumeLastRefreshFailureReason/u);
    assert.match(apiClientSrc, /emitSessionExpired\('session_replaced'\)/u);
    assert.match(realtimeSrc, /emitSessionExpired\(failureReason\)/u);
    assert.match(overviewSrc, /id: 'single-browser'/u);
  });
});
