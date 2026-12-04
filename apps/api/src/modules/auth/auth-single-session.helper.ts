/**
 * @module AuthSingleSessionHelper
 * Thuật toán: Tuần tự hóa khóa hàng người dùng (`FOR UPDATE`), dọn phiên tiền-MFA cũ mà không đá phiên MFA hợp lệ,
 * và chấm dứt đồng bộ các phiên đọc tài liệu (`access_sessions`) khi chế độ 1 trình duyệt (`maxConcurrentSessions === 1`) thu hồi phiên cũ.
 */
import type { getDatabaseClient } from '@sda/database';
import { revokeTokenFamily } from './auth-sessions-management.helper.js';

type PrismaClient = ReturnType<typeof getDatabaseClient>;
type SingleSessionTx = Partial<
  Pick<PrismaClient, '$queryRaw' | 'authSession' | 'refreshToken' | 'accessSession'>
>;

export interface TerminatedAccessSessionSummary {
  id: string;
  documentId: string | null;
  departmentId: string | null;
}

/**
 * Thuật toán: Khóa bi quan hàng `public.users` (`SELECT ... FOR UPDATE`) trong giao dịch hiện hành
 * để tuần tự hóa tuyệt đối các lượt đăng nhập và thăng cấp MFA song song của cùng một tài khoản, triệt tiêu race condition tạo 2 phiên `ACTIVE`.
 */
export async function acquireUserSessionRowLock(
  transaction: Pick<SingleSessionTx, '$queryRaw'>,
  userId: bigint,
): Promise<void> {
  if (typeof transaction.$queryRaw === 'function') {
    await transaction.$queryRaw`SELECT id FROM public.users WHERE id = ${userId} FOR UPDATE`;
  }
}

/**
 * Thuật toán: Thu hồi chỉ các phiên thử thách tiền-MFA cũ (`mfa_verified_at IS NULL` và chưa có `refresh_tokens`)
 * khi trình duyệt mới bước vào bước 1 đăng nhập tài khoản yêu cầu MFA, bảo toàn tuyệt đối phiên đã xác thực MFA đang hoạt động
 * để chặn kẻ chỉ biết mật khẩu gây DoS đăng xuất chủ tài khoản.
 */
export async function revokeStalePreMfaSessions(
  transaction: Pick<SingleSessionTx, 'authSession' | 'refreshToken'>,
  userId: bigint,
): Promise<string[]> {
  if (
    typeof transaction.authSession?.findMany !== 'function' ||
    typeof transaction.authSession?.updateMany !== 'function' ||
    typeof transaction.refreshToken?.updateMany !== 'function'
  ) {
    return [];
  }
  const stalePreMfa = await transaction.authSession.findMany({
    where: {
      user_id: userId,
      status: 'ACTIVE',
      mfa_verified_at: null,
      refresh_tokens: { none: {} },
    },
  });
  const revokedIds: string[] = [];
  for (const session of stalePreMfa) {
    // Phòng vệ bổ sung cho bộ giả lập kiểm thử đơn vị: chỉ thu hồi khi chắc chắn chưa xác thực MFA.
    const verifiedAt = (session as { mfa_verified_at?: Date | null }).mfa_verified_at;
    if (verifiedAt !== null && verifiedAt !== undefined) {
      continue;
    }
    await revokeTokenFamily(
      transaction as Pick<PrismaClient, 'authSession' | 'refreshToken'>,
      session.token_family_id,
      session.id,
      'PRE_MFA_SUPERSEDED',
    );
    revokedIds.push(session.id);
  }
  return revokedIds;
}

/**
 * Thuật toán: Khi chế độ 1 trình duyệt (`maxConcurrentSessions === 1`) thu hồi phiên đăng nhập cũ của người dùng,
 * chấm dứt nguyên tử toàn bộ phiên xem tài liệu `access_sessions` đang `ACTIVE` của người dùng đó trong cùng giao dịch CSDL
 * để đóng kín mọi vé xem/tải còn sót lại và cập nhật chính xác bảng giám sát SOC.
 */
export async function terminateActiveAccessSessionsForEvictedUser(
  transaction: Pick<SingleSessionTx, 'accessSession'>,
  userId: bigint,
  now: Date,
  reason: string,
): Promise<TerminatedAccessSessionSummary[]> {
  if (typeof transaction.accessSession?.updateMany !== 'function') {
    return [];
  }

  let summaries: TerminatedAccessSessionSummary[] = [];
  if (typeof transaction.accessSession.findMany === 'function') {
    const activeRows = await transaction.accessSession.findMany({
      where: { user_id: userId, status: 'ACTIVE' },
      select: {
        id: true,
        document_versions: {
          select: {
            document_id: true,
            document: { select: { department_id: true } },
          },
        },
      },
    });
    if (activeRows.length === 0) {
      return [];
    }
    summaries = activeRows.map((row) => ({
      id: row.id,
      documentId: row.document_versions?.document_id ?? null,
      departmentId:
        row.document_versions?.document?.department_id !== undefined &&
        row.document_versions?.document?.department_id !== null
          ? row.document_versions.document.department_id.toString()
          : null,
    }));
  }

  await transaction.accessSession.updateMany({
    where: { user_id: userId, status: 'ACTIVE' },
    data: {
      status: 'TERMINATED',
      ended_at: now,
      terminated_reason: reason,
    },
  });

  return summaries;
}
