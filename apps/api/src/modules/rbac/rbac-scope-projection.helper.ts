/**
 * @module RbacScopeProjectionHelper
 * Thuật toán: Tổng Hợp Tập Quyền & 5 Trường Phân Phạm Vi RBAC Dùng Chung Giữa `GET /users/me`, `POST /auth/login` và `POST /auth/mfa/verify` (`BUG-08`)
 * Mục đích: Đảm bảo hồ sơ người dùng trả về ngay sau đăng nhập/MFA luôn khớp tuyệt đối 100% với `/users/me`,
 * gồm `permissions`, `globalPermissions`, `hasGlobalUserManage`, `userManageDepartmentIds`, `hasGlobalDocumentUpload` và `documentUploadDepartmentIds`.
 */
export interface ScopedPermissionGrant {
  resource: string;
  action: string;
  scopeDepartmentId?: bigint | null | undefined;
}

export interface RbacProfileScopeSummary {
  permissions: string[];
  globalPermissions: string[];
  hasGlobalUserManage: boolean;
  userManageDepartmentIds: string[];
  hasGlobalDocumentUpload: boolean;
  documentUploadDepartmentIds: string[];
}

export function buildRbacProfileScopeSummary(
  grants: readonly ScopedPermissionGrant[],
): RbacProfileScopeSummary {
  const permissions = [...new Set(grants.map((g) => `${g.resource}:${g.action}`))].sort();
  const globalPermissions = [
    ...new Set(
      grants
        .filter((g) => (g.scopeDepartmentId ?? null) === null)
        .map((g) => `${g.resource}:${g.action}`),
    ),
  ].sort();

  const userManageGrants = grants.filter(
    (grant) => grant.resource === 'USER' && grant.action === 'MANAGE',
  );
  const hasGlobalUserManage = userManageGrants.some(
    (grant) => (grant.scopeDepartmentId ?? null) === null,
  );
  const userManageDepartmentIds = [
    ...new Set(
      userManageGrants
        .map((grant) => grant.scopeDepartmentId)
        .filter((id): id is bigint => id !== null && id !== undefined)
        .map((id) => id.toString()),
    ),
  ].sort();

  const docUploadGrants = grants.filter(
    (grant) =>
      grant.resource === 'DOCUMENT' &&
      (grant.action === 'UPLOAD' || grant.action === 'CLASSIFY' || grant.action === 'MANAGE'),
  );
  const hasGlobalDocumentUpload = docUploadGrants.some(
    (grant) => (grant.scopeDepartmentId ?? null) === null,
  );
  const documentUploadDepartmentIds = [
    ...new Set(
      docUploadGrants
        .map((grant) => grant.scopeDepartmentId)
        .filter((id): id is bigint => id !== null && id !== undefined)
        .map((id) => id.toString()),
    ),
  ].sort();

  return {
    permissions,
    globalPermissions,
    hasGlobalUserManage,
    userManageDepartmentIds,
    hasGlobalDocumentUpload,
    documentUploadDepartmentIds,
  };
}
