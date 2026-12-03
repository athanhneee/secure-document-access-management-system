import assert from 'node:assert/strict';
import fs from 'node:fs';
import { registerHooks } from 'node:module';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../..');
const webRoot = path.join(repoRoot, 'apps/web');

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith('@/')) {
      for (const ext of ['.ts', '.tsx']) {
        const candidate = path.join(webRoot, `${specifier.slice(2)}${ext}`);
        if (fs.existsSync(candidate)) {
          return { url: pathToFileURL(candidate).href, shortCircuit: true };
        }
      }
    }
    try {
      return nextResolve(specifier, context);
    } catch (error) {
      if (specifier.startsWith('./') || specifier.startsWith('../')) {
        return nextResolve(`${specifier}.ts`, context);
      }
      throw error;
    }
  },
});

const { localizeApiErrorMessage } = await import('../../apps/web/lib/api-error-messages.ts');
const { evaluatePolicySimulation, resolveSimulationDate } =
  await import('../../apps/web/components/abac/simulator-evaluator.ts');
const { AUDIT_PARTITIONS } = await import('../../apps/web/app/security/helpers.ts');
const { formatAuditPartitionLabel } = await import('../../apps/web/lib/ui-labels.ts');
const { resolveNotificationHref } =
  await import('../../apps/web/components/navigation/notification-routing.ts');
const { mergeServerUserFilterFacets } = await import('../../apps/web/app/admin/users-query.ts');

describe('Bugs #10 to #20 Frontend, Config & Workspace Regression Suite', () => {
  it('[BUG-10] guards self-clearance modification in EditUserModal/UsersTab and localizes backend 403 message', () => {
    const editModal = fs.readFileSync(
      path.join(webRoot, 'app/admin/modals/edit-user-modal.tsx'),
      'utf8',
    );
    const usersTab = fs.readFileSync(path.join(webRoot, 'app/admin/tabs/users-tab.tsx'), 'utf8');
    assert.match(editModal, /disabled=\{isSelf\}/u);
    assert.match(editModal, /clearanceChanged/u);
    assert.match(
      usersTab,
      /\{!isSelf && \(\s*<InteractiveHoverButton[\s\S]{0,200}text="Thẩm quyền"/u,
    );
    assert.match(
      localizeApiErrorMessage(403, {
        message: 'Administrators cannot modify their own security clearance.',
      }),
      /thẩm quyền.*chính mình|tự thay đổi/iu,
    );
  });

  it('[BUG-11] aligns same-origin proxy in .env.example, WEB_PORT in turbo.json/run-web.mjs, and 127.0.0.1->localhost warning', () => {
    const envExample = fs.readFileSync(path.join(repoRoot, '.env.example'), 'utf8');
    const turboJson = JSON.parse(fs.readFileSync(path.join(repoRoot, 'turbo.json'), 'utf8'));
    const runWeb = fs.readFileSync(path.join(webRoot, 'scripts/run-web.mjs'), 'utf8');
    const webauthnBinary = fs.readFileSync(
      path.join(webRoot, 'app/mfa/webauthn-binary.ts'),
      'utf8',
    );
    const loginPage = fs.readFileSync(path.join(webRoot, 'app/login/page.tsx'), 'utf8');

    assert.match(envExample, /^NEXT_PUBLIC_API_BASE_URL=\/api\/v1$/mu);
    assert.match(envExample, /^WEB_PORT=3000$/mu);
    assert.ok(turboJson.globalEnv.includes('WEB_PORT'));
    assert.match(runWeb, /parseEnv/u);
    assert.match(runWeb, /WEB_PORT/u);
    assert.match(runWeb, /NEXT_DIST_DIR/u);
    assert.doesNotMatch(webauthnBinary, /NODE_ENV !== 'development'/u);
    assert.match(webauthnBinary, /export function getLocalhostLoginUrl/u);
    assert.match(loginPage, /useLocalhostSwitchUrl/u);
  });

  it('[BUG-13] preserves numeric rule.id on template select, uses +07:00 clock time, enforces required attributes, and clears stale simulator results', () => {
    const builder = fs.readFileSync(
      path.join(webRoot, 'components/abac/visual-policy-builder.tsx'),
      'utf8',
    );
    const abacHelpers = fs.readFileSync(path.join(webRoot, 'app/admin/abac-helpers.ts'), 'utf8');
    const simDialog = fs.readFileSync(
      path.join(webRoot, 'components/abac/policy-simulator-dialog.tsx'),
      'utf8',
    );

    assert.ok(
      builder.includes('/^\\d+$/u.test(rule.id)'),
      'handleSelectTemplate must preserve numeric DB rule.id',
    );
    assert.match(abacHelpers, /CLASSIFICATION_RANK:\s*'resource\.classificationRank'/u);
    assert.match(abacHelpers, /RESOURCE_OWNER:\s*'resource\.ownerId'/u);
    assert.match(abacHelpers, /RISK_SCORE:\s*'environment\.riskScore'/u);
    assert.match(simDialog, /currentResultScopeKey/u);

    const parsedClock = resolveSimulationDate('10:30');
    assert.ok(parsedClock);
    // 10:30 +07:00 MUST equal 03:30 UTC regardless of host OS timezone
    assert.equal(parsedClock.getUTCHours(), 3);
    assert.equal(parsedClock.getUTCMinutes(), 30);

    const missingAttrRes = evaluatePolicySimulation(
      {
        id: '1',
        code: 'POL_TEST',
        name: 'Test',
        effect: 'PERMIT',
        priority: 10,
        targetResource: 'DOCUMENT',
        targetAction: 'VIEW',
        isActive: true,
        groups: [
          {
            id: 0,
            conditions: [
              { id: 'c1', attribute: 'subject.clearanceRank', operator: 'GTE', expected: 1 },
            ],
          },
        ],
        obligations: [],
      },
      'VIEW',
      { clearanceRank: 3, departmentId: null, employmentStatus: 'ACTIVE_STAFF', projects: [] },
      { classificationRank: 1, departmentId: '1', category: 'FIN', status: 'ACTIVE', ownerId: '2' },
      {
        currentTime: '10:30',
        ip: '10.0.0.1',
        trustedNetwork: true,
        deviceTrust: true,
        mfa: true,
        riskScore: 0,
      },
    );
    assert.equal(missingAttrRes.decision, 'DENY');
    assert.equal(missingAttrRes.reasonCode, 'MISSING_REQUIRED_ATTRIBUTE');
  });

  it('[BUG-15 & BUG-16] Reader & Owner guard SSE close by explicit IDs and flush active session on pagehide', () => {
    const readerViewer = fs.readFileSync(
      path.join(webRoot, 'app/reader/hooks/use-reader-viewer.ts'),
      'utf8',
    );
    const ownerDelivery = fs.readFileSync(
      path.join(webRoot, 'app/owner/hooks/use-owner-delivery.ts'),
      'utf8',
    );
    assert.match(readerViewer, /revokedGrantIds/u);
    for (const src of [readerViewer, ownerDelivery]) {
      assert.match(src, /terminatedSessionIds/u);
      assert.match(src, /addEventListener\('pagehide'/u);
      assert.match(src, /endAccessSessionFireAndForget/u);
    }
  });

  it('[BUG-18 & BUG-19] registers DOCUMENT_UPDATED SSE, adds ACCESS_GRANT/ABAC audit partitions, configures WORKER_HEALTH_URL, and routes notifications cleanly', () => {
    const realtimeEvents = fs.readFileSync(path.join(webRoot, 'lib/realtime-events.ts'), 'utf8');
    const ownerData = fs.readFileSync(
      path.join(webRoot, 'app/owner/hooks/use-owner-data.ts'),
      'utf8',
    );
    const readerCatalog = fs.readFileSync(
      path.join(webRoot, 'app/reader/hooks/use-reader-catalog.ts'),
      'utf8',
    );
    const composeProd = fs.readFileSync(path.join(repoRoot, 'infra/compose.prod.yaml'), 'utf8');
    const bellDialog = fs.readFileSync(
      path.join(webRoot, 'components/navigation/notification-bell-dialog.tsx'),
      'utf8',
    );

    assert.match(realtimeEvents, /'DOCUMENT_UPDATED'/u);
    assert.match(ownerData, /subscribeRealtimeEvent\('DOCUMENT_UPDATED'/u);
    assert.match(readerCatalog, /subscribeRealtimeEvent\('DOCUMENT_UPDATED'/u);
    assert.ok(AUDIT_PARTITIONS.includes('ACCESS_GRANT'));
    assert.ok(AUDIT_PARTITIONS.includes('ABAC'));
    assert.notEqual(formatAuditPartitionLabel('ACCESS_GRANT'), 'ACCESS_GRANT');
    assert.notEqual(formatAuditPartitionLabel('ABAC'), 'ABAC');
    assert.match(composeProd, /WORKER_HEALTH_URL:/u);
    assert.match(bellDialog, /subscribeRealtimeConnectionStatus/u);
    assert.doesNotMatch(bellDialog, /if \(hasCachedNotificationInbox\(userId\)\) return;/u);

    // AUDITOR alert routing
    assert.equal(
      resolveNotificationHref(
        {
          notificationType: 'SECURITY_ALERT_CREATED',
          relatedObjectType: 'SECURITY_ALERT',
        },
        {
          canAccessReader: false,
          canAccessOwner: false,
          canAccessSecurity: false,
          canAccessAuditor: true,
          canAccessAdmin: false,
          hasPermission: (p) => p === 'SECURITY_ALERT:VIEW',
        },
      ),
      '/auditor?tab=security-alerts',
    );

    // SYSTEM_ADMIN incident routing
    assert.equal(
      resolveNotificationHref(
        {
          notificationType: 'INCIDENT_REPORT_SUBMITTED',
          relatedObjectType: 'INCIDENT_REPORT',
        },
        {
          canAccessReader: false,
          canAccessOwner: false,
          canAccessSecurity: false,
          canAccessAuditor: false,
          canAccessAdmin: true,
          hasPermission: (p) => p === 'SYSTEM_HEALTH:VIEW',
        },
      ),
      '/admin?tab=health',
    );
  });

  it('[BUG-20] merges server facets, enforces hasGlobalPermission in AdminWorkspace, guards DepartmentModal/TransferOwnerModal, and cleans Windows process trees in dev-watch', () => {
    const merged = mergeServerUserFilterFacets(
      {
        totalVisible: 42,
        statusCounts: { ACTIVE: 35, LOCKED: 2, DISABLED: 4, PENDING: 1 },
        actionCounts: { DISABLE: 38, LOCK: 36, UNLOCK: 2, REACTIVATE: 5 },
        departmentCounts: { 2: 18, 1: 20 },
        unassignedDepartmentCount: 4,
      },
      [
        { id: '2', name: 'Phòng Tài chính' },
        { id: '1', name: 'Ban Pháp chế' },
      ],
    );
    assert.equal(merged.actionCounts.REACTIVATE, 5);
    assert.deepEqual(
      merged.departmentOptions.map((d) => [d.name, d.count]),
      [
        ['Ban Pháp chế', 20],
        ['Phòng Tài chính', 18],
      ],
    );

    const adminWorkspace = fs.readFileSync(path.join(webRoot, 'app/admin/workspace.tsx'), 'utf8');
    const deptModal = fs.readFileSync(
      path.join(webRoot, 'app/admin/modals/department-modal.tsx'),
      'utf8',
    );
    const transferModal = fs.readFileSync(
      path.join(webRoot, 'app/owner/modals/transfer-owner-modal.tsx'),
      'utf8',
    );
    const ownerData = fs.readFileSync(
      path.join(webRoot, 'app/owner/hooks/use-owner-data.ts'),
      'utf8',
    );
    const devWatch = fs.readFileSync(path.join(repoRoot, 'scripts/dev-watch.mjs'), 'utf8');

    assert.match(adminWorkspace, /const canManageRoles = hasGlobalPermission\('ROLE:MANAGE'\)/u);
    assert.match(
      adminWorkspace,
      /const canManagePolicies = hasGlobalPermission\('POLICY:MANAGE'\)/u,
    );
    assert.match(
      adminWorkspace,
      /const canManageAttributes = hasGlobalPermission\('ATTRIBUTE:MANAGE'\)/u,
    );
    assert.match(
      adminWorkspace,
      /const canSimulatePolicy = hasGlobalPermission\('POLICY:SIMULATE'\)/u,
    );
    assert.match(
      adminWorkspace,
      /const canManageWatermark = hasGlobalPermission\('WATERMARK_CONFIG:MANAGE'\)/u,
    );
    assert.match(deptModal, /hasGlobalDepartmentManage/u);
    assert.match(deptModal, /allowRootParent/u);
    assert.match(transferModal, /clearanceInsufficient/u);
    assert.match(ownerData, /\/users\/lookup\?capability=DOCUMENT_MANAGE/u);
    assert.match(devWatch, /taskkill/u);
    assert.match(devWatch, /'\/T'/u);
    assert.match(devWatch, /'\/F'/u);
  });
});
