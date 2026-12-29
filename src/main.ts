import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import "./styles.css";
import type {
  AccountKey,
  AccountPageError,
  AccountRecord,
  BrowserBridgeStatus,
  BrowserBridgeUpdateResponse,
  DirectChatRecord,
  DirectUploadAttachment,
  DownloadNoticeEvent,
  ExistingProxyMigrationPreview,
  ExternalAgentKind,
  ExternalAgentRecord,
  ExportSyncBundleResponse,
  ExternalBrowserOpenResult,
  GroupChatMessage,
  GroupChatRecord,
  GroupMediaLabel,
  GroupMemberRole,
  GroupSharedSkill,
  GroupUploadAttachment,
  GroupUserAttachment,
  GroupWorkflowMode,
  ImportSyncBundleResponse,
  InstallUpdateOutcome,
  LanSyncShareInfo,
  ManagerSnapshot,
  MusePageStateLogExport,
  ProviderId,
  ProviderInfo,
  ProxyPool,
  ProxyPoolNodeView,
  ProxyShareKind,
  ProxyTestResult,
  QuotaDetail,
  ScanQrResult,
  SiteAdaptersSnapshot,
  SyncImportSummary,
  ThemeMode,
  UpdateCheckResult,
  UpdateProgressEvent,
  WebDavPushResult,
  WebDavTestResult,
} from "./types";

type AccountDraft = {
  draft: string;
  proxyDraft: string;
  timezoneDraft: string;
  cookieDraft?: string;
  cookieImporting?: boolean;
  error?: string;
  saving?: boolean;
  proxyTesting?: boolean;
  proxyTestResult?: ProxyTestResult | null;
  confirmClear?: boolean;
  clearStillValid?: boolean;
  lightweightChat?: boolean;
  // 自定义头像草稿（仅账号设置弹窗）：undefined = 未动，"" = 恢复默认，data URL = 新头像
  customAvatarDraft?: string | null;
  customAvatarBusy?: boolean;
  // 双头像静态图草稿：同上语义（undefined 未动 / "" 清除 / data URL 新图）
  customStillAvatarDraft?: string | null;
  customStillAvatarBusy?: boolean;
};

const TIMEZONE_PRESETS: Array<{ label: string; value: string }> = [
  { label: "跟随系统", value: "" },
  { label: "纽约", value: "America/New_York" },
  { label: "洛杉矶", value: "America/Los_Angeles" },
  { label: "伦敦", value: "Europe/London" },
  { label: "东京", value: "Asia/Tokyo" },
  { label: "新加坡", value: "Asia/Singapore" },
  { label: "上海", value: "Asia/Shanghai" },
  { label: "UTC", value: "UTC" },
];

type ProxyPoolNodeTestResult = {
  nodeId?: string;
  providerId: ProviderId;
  providerName: string;
  proxy: string;
  ok: boolean;
  latencyMs: number;
  message: string;
};

type AccountProxyHealthResult = {
  providerId: ProviderId;
  uuid: string;
  configured: boolean;
  ok: boolean;
  latencyMs: number | null;
  message: string;
};

const proxyHealthMap = new Map<string, AccountProxyHealthResult>();
// 徽标是快照而非实时状态：5 分钟内切回同一平台不重测，避免非池
// 独立代理账号每次切平台都被逐个真测一遍。无成功记录、或有已配置
// 代理的账号缺记录（新账号/上次检测中途加入）时不受新鲜期限制。
const PROXY_HEALTH_FRESH_MS = 5 * 60 * 1000;
const proxyHealthCheckedAt = new Map<ProviderId, number>();
// 待检测平台 -> 是否强制（保存代理池后）。检测进行中来的请求入队
// 补跑，不再直接丢弃；同平台重复请求合并，强制优先。
const proxyHealthPending = new Map<ProviderId, boolean>();
let proxyHealthInFlight = false;
let proxyHealthObservedKey: string | null = null;

function proxyHealthKey(providerId: ProviderId, uuid: string): string {
  return `${providerId}:${uuid}`;
}

function proxyHealthIsFresh(providerId: ProviderId): boolean {
  const checkedAt = proxyHealthCheckedAt.get(providerId);
  if (checkedAt === undefined || Date.now() - checkedAt >= PROXY_HEALTH_FRESH_MS) {
    return false;
  }
  return !(snapshot?.accounts ?? []).some(
    (acc) =>
      acc.providerId === providerId &&
      Boolean(acc.proxyPoolId || acc.proxyUrl) &&
      !proxyHealthMap.has(proxyHealthKey(acc.providerId, acc.uuid))
  );
}

async function refreshProxyHealth(providerId: ProviderId, force = false): Promise<void> {
  proxyHealthPending.set(providerId, force || proxyHealthPending.get(providerId) === true);
  if (proxyHealthInFlight) return;
  proxyHealthInFlight = true;
  try {
    while (proxyHealthPending.size > 0) {
      const [nextProviderId, nextForce] = proxyHealthPending.entries().next().value as [
        ProviderId,
        boolean,
      ];
      proxyHealthPending.delete(nextProviderId);
      // 出队时再判新鲜期：排队期间刚测完的平台不用白测一遍。
      if (!nextForce && proxyHealthIsFresh(nextProviderId)) continue;
      try {
        const list = await invoke<AccountProxyHealthResult[]>("check_accounts_proxy_health", {
          providerId: nextProviderId,
        });
        for (const item of list) {
          proxyHealthMap.set(proxyHealthKey(item.providerId, item.uuid), item);
        }
        // 只有成功才记新鲜；失败不记，下次切入该平台会重试。
        proxyHealthCheckedAt.set(nextProviderId, Date.now());
        if (modal.kind === "none") {
          rerenderPreservingScroll();
        }
      } catch (err) {
        console.warn("代理健康检测失败", err);
      }
    }
  } finally {
    proxyHealthInFlight = false;
  }
}

// 切平台的统一收口：无论桌面/移动页签、跨平台切账号、群聊还是后端
// 回推，selectedProviderId 的变化最终都会经过 render。在这里观察，
// 就不用在每个入口分别补调用（也漏不掉）。观察键带上当前平台缺记录
// 的账号，同平台新配了代理的账号不用等切走再回来；检测失败时键不
// 变、不会被频繁的 render 反复重试，切走再切回才重试。
function observeSelectedProviderForProxyHealth(state: ManagerSnapshot): void {
  const providerId = state.selectedProviderId;
  const missing = state.accounts
    .filter(
      (acc) =>
        acc.providerId === providerId &&
        Boolean(acc.proxyPoolId || acc.proxyUrl) &&
        !proxyHealthMap.has(proxyHealthKey(acc.providerId, acc.uuid))
    )
    .map((acc) => acc.uuid)
    .sort()
    .join(",");
  const key = `${providerId}:${missing}`;
  if (proxyHealthObservedKey === key) return;
  proxyHealthObservedKey = key;
  queueMicrotask(() => {
    void refreshProxyHealth(providerId);
  });
}


function redactProxyLabel(raw: string | null | undefined): string {
  if (!raw) return "";
  try {
    const url = new URL(raw.replace(/\{[^}]+\}/g, "session"));
    return `${url.protocol}//${url.host}`;
  } catch {
    return "代理节点";
  }
}

function proxyNodeHealthText(
  state: ManagerSnapshot,
  providerId: ProviderId,
  fingerprint: string
): string {
  // 健康按平台记：只看这个账号平台的结果，旧无平台记录不算。
  const health = (state.proxyNodeHealth ?? []).find(
    (h) => h.fingerprint === fingerprint && h.providerId === providerId
  );
  if (!health) return "未探测";
  if (health.ok) return health.latencyMs != null ? `健康 ${health.latencyMs}ms` : "健康";
  if (health.cooldownUntilMs > Date.now()) {
    return `冷却至 ${new Date(health.cooldownUntilMs).toLocaleTimeString()}${health.message ? ` · ${health.message}` : ""}`;
  }
  return "冷却已到期，待复查";
}

// 池账号徽标直接读快照里的平台健康：后台周期探测/failover 推快照
// 后立刻是新的，不吃 proxyHealthMap 的 5 分钟旧缓存。无记录返回
// undefined 显示检测中。
function poolAccountHealth(
  state: ManagerSnapshot,
  acc: AccountRecord
): AccountProxyHealthResult | undefined {
  if (!acc.proxyPoolId) return undefined;
  const base = {
    providerId: acc.providerId,
    uuid: acc.uuid,
    configured: true,
    latencyMs: null,
  };
  const pool = (state.proxyPools ?? []).find((p) => p.id === acc.proxyPoolId);
  if (!pool) return { ...base, ok: false, message: "绑定的代理池已不存在，已阻止直连" };
  const node = (state.proxyPoolNodes ?? []).find(
    (n) => n.poolId === pool.id && n.nodeId === acc.proxyPoolNodeId
  );
  if (!node) {
    return { ...base, ok: false, message: `代理池「${pool.name}」${waitingReasonText(acc)}` };
  }
  const h = (state.proxyNodeHealth ?? []).find(
    (x) => x.fingerprint === node.fingerprint && x.providerId === acc.providerId
  );
  if (!h) return undefined;
  return {
    ...base,
    ok: h.ok,
    latencyMs: h.latencyMs,
    message: `池「${pool.name}」· ${node.label} · ${accountProxyAssignmentStatus(state, acc)} · ${h.message || proxyNodeHealthText(state, acc.providerId, node.fingerprint)}`,
  };
}

function activePairingBlocks(acc: AccountRecord) {
  return (acc.proxyPairingBlocks ?? []).filter(
    (b) => !b.manualOverride && b.blockedUntilMs > Date.now()
  );
}

function pairingBlockText(acc: AccountRecord, fingerprint: string): string {
  const block = activePairingBlocks(acc).find((b) => b.fingerprint === fingerprint);
  if (!block) return "";
  const until = new Date(block.blockedUntilMs).toLocaleDateString();
  return `本号曾 VM 401，暂时避开至 ${until}，手工可选`;
}

function waitingReasonText(acc: AccountRecord): string {
  const avoided = activePairingBlocks(acc).length;
  return avoided > 0
    ? `待分配：本号暂时避开 ${avoided} 个曾 VM 401 节点，其余暂无可用节点（不直连）；可手工选或清除避开记录`
    : "无可用节点（待分配，不直连）";
}

/// 账号实际出口一句话：排他/临时共用（与谁）/原出口钉住/待分配/悬空。
function accountProxySummary(state: ManagerSnapshot, acc: AccountRecord): string {
  if (!acc.proxyPoolId) {
    return acc.proxyUrl ? `独立代理 ${redactProxyLabel(acc.proxyUrl)}` : "直连网络";
  }
  const pool = (state.proxyPools ?? []).find((p) => p.id === acc.proxyPoolId);
  if (!pool) return "代理池已不存在（已阻止直连）";
  const node = (state.proxyPoolNodes ?? []).find(
    (n) => n.poolId === pool.id && n.nodeId === acc.proxyPoolNodeId
  );
  if (!node) return `池「${pool.name}」· ${waitingReasonText(acc)}`;
  const health = proxyNodeHealthText(state, acc.providerId, node.fingerprint);
  return `池「${pool.name}」· ${node.label} · ${accountProxyAssignmentStatus(state, acc)} · ${health}`;
}

/// 顶栏出口 pill（精简版）：只露健康点 + 节点名，值得注意的状态
/// （临时共用/共用/备用/冷却/等原节点）才带短后缀；池名、分配细节、
/// 健康原文收进 tooltip，池账号点击打开换节点弹窗看全貌。
/// 告警不藏：池不存在/待分配整 pill 红字，临时共用与冷却琥珀色。
function renderStageRoutePill(state: ManagerSnapshot, acc: AccountRecord): string {
  if (!acc.proxyPoolId && !acc.proxyUrl) return "";
  const full = accountProxySummary(state, acc);
  if (!acc.proxyPoolId) {
    const host = redactProxyLabel(acc.proxyUrl).replace(/^[^/]+\/\//, "");
    return `<span class="wx-stage-route-pill" title="${escapeHtml(full)}"><span class="wx-route-dot unknown"></span>${escapeHtml(host || "独立代理")}</span>`;
  }
  const pool = (state.proxyPools ?? []).find((pp) => pp.id === acc.proxyPoolId);
  const node = pool
    ? (state.proxyPoolNodes ?? []).find(
        (n) => n.poolId === pool.id && n.nodeId === acc.proxyPoolNodeId
      )
    : undefined;
  const openAttrs = `data-provider-id="${escapeHtml(acc.providerId)}" data-account-proxy-node-uuid="${escapeHtml(acc.uuid)}" type="button"`;
  if (!pool) {
    return `<button class="wx-stage-route-pill is-alert" ${openAttrs} title="${escapeHtml(`${full} · 点击处理`)}">池不存在 · 已阻止直连</button>`;
  }
  if (!node) {
    return `<button class="wx-stage-route-pill is-alert" ${openAttrs} title="${escapeHtml(`${full} · 点击选节点`)}">待分配 · 不直连</button>`;
  }
  const health = (state.proxyNodeHealth ?? []).find(
    (h) => h.fingerprint === node.fingerprint && h.providerId === acc.providerId
  );
  const cooling = Boolean(health && !health.ok && health.cooldownUntilMs > Date.now());
  const dotCls = !health ? "unknown" : health.ok ? "ok" : "bad";
  const peers = node.templated
    ? []
    : state.accounts.filter(
        (a) =>
          a.providerId === acc.providerId &&
          a.uuid !== acc.uuid &&
          a.proxyNodeFingerprint === node.fingerprint
      );
  const tempShared =
    peers.length > 0 && acc.proxyAssignmentShared && !acc.proxyAssignmentPinned;
  const homeWaiting = Boolean(
    acc.proxyHomeNodeFingerprint &&
      acc.proxyNodeFingerprint !== acc.proxyHomeNodeFingerprint
  );
  const suffix = [
    tempShared ? "临时共用" : peers.length > 0 ? "共用" : "",
    node.backup ? "备用" : "",
    cooling ? "冷却" : health && !health.ok ? "待复查" : "",
    homeWaiting ? "等原节点" : "",
  ]
    .filter(Boolean)
    .join(" · ");
  const toneCls = tempShared || cooling || (health && !health.ok) ? " is-warn" : "";
  return `<button class="wx-stage-route-pill${toneCls}" ${openAttrs} title="${escapeHtml(`${full} · 点击换节点`)}"><span class="wx-route-dot ${dotCls}"></span>${escapeHtml(node.label)}${suffix ? ` · ${escapeHtml(suffix)}` : ""}</button>`;
}

/// 分配列表用的紧凑状态。共用只认同平台：Muse 与 Hark 用同一节点
/// 互不影响，不标共用。
function accountProxyAssignmentStatus(state: ManagerSnapshot, acc: AccountRecord): string {
  const pool = (state.proxyPools ?? []).find((p) => p.id === acc.proxyPoolId);
  if (!pool) return "池不存在";
  const node = (state.proxyPoolNodes ?? []).find(
    (n) => n.poolId === pool.id && n.nodeId === acc.proxyPoolNodeId
  );
  const home = (state.proxyPoolNodes ?? []).find(
    (n) =>
      n.poolId === pool.id &&
      (acc.proxyHomeNodeFingerprint
        ? n.fingerprint === acc.proxyHomeNodeFingerprint
        : n.nodeId === acc.proxyHomeNodeId)
  );
  let homeSuffix = "";
  if (home && acc.proxyNodeFingerprint !== home.fingerprint) {
    const homeHealth = (state.proxyNodeHealth ?? []).find(
      (h) => h.fingerprint === home.fingerprint && h.providerId === acc.providerId
    );
    const occupied = state.accounts.some(
      (a) =>
        a.providerId === acc.providerId &&
        a.uuid !== acc.uuid &&
        a.proxyNodeFingerprint === home.fingerprint
    );
    homeSuffix = ` · 等待原节点 ${home.label}${homeHealth?.ok ? (occupied && !home.templated ? "空闲" : "，空闲时返回") : "恢复"}`;
  }
  if (!node) return `${waitingReasonText(acc)}${homeSuffix}`;
  if (node.templated) return `${node.backup ? "备用·模板会话" : "模板会话"}${homeSuffix}`;
  const peers = state.accounts.filter(
    (a) =>
      a.providerId === acc.providerId &&
      a.uuid !== acc.uuid &&
      a.proxyNodeFingerprint === node.fingerprint
  );
  // 钉住 = 收池时的原节点、手工改派或手工共用：不参与自动拆分/均衡，冲突裁决优先；
  // 节点确认坏了仍会切换并记住老家，确认恢复且空闲后优先回去。自动 = 池分配的，同样粘性。
  const kind = peers.length === 0
    ? acc.proxyAssignmentPinned
      ? "钉住·独占"
      : "自动·独占"
    : acc.proxyAssignmentShared
      ? acc.proxyAssignmentPinned
        ? "钉住·共用"
        : "临时共用"
      : acc.proxyAssignmentPinned
        ? "钉住·主号"
        : "自动·主号";
  const label = node.backup ? `备用·${kind}` : kind;
  // 分配/共用起始：共用取组内 shared 成员 proxyAssignedAtMs
  // 最小值，独占取本号分配时间；缺失不显示。
  const startedAtMs =
    peers.length > 0
      ? Math.min(
          ...[acc, ...peers]
            .filter((a) => a.proxyAssignmentShared && (a.proxyAssignedAtMs ?? 0) > 0)
            .map((a) => a.proxyAssignedAtMs as number),
          Number.POSITIVE_INFINITY
        )
      : acc.proxyAssignedAtMs ?? 0;
  const startedSuffix =
    Number.isFinite(startedAtMs) && startedAtMs > 0
      ? ` · 自 ${formatLocalDateTime(startedAtMs)}`
      : "";
  return `${peers.length > 0 ? `${label} · 与 ${peers.map((a) => a.alias).join("、")} 共用` : label}${startedSuffix}${homeSuffix}`;
}

interface ProxyShareGroupView {
  providerId: ProviderId;
  fingerprint: string;
  nodeLabel: string;
  members: AccountRecord[];
  kind: ProxyShareKind;
}

/// 当前同平台共用组（与后端历史采集同口径）：跨平台同节点不成
/// 组、不标注；模板会话节点不成组。
function proxyShareGroups(state: ManagerSnapshot): ProxyShareGroupView[] {
  const nodeInfo = new Map<string, { label: string; templated: boolean }>();
  for (const node of state.proxyPoolNodes ?? []) {
    const slot = nodeInfo.get(node.fingerprint);
    if (slot) slot.templated = slot.templated || Boolean(node.templated);
    else nodeInfo.set(node.fingerprint, { label: node.label, templated: Boolean(node.templated) });
  }
  const grouped = new Map<string, AccountRecord[]>();
  for (const acc of state.accounts) {
    if (!acc.proxyPoolId || !acc.proxyNodeFingerprint) continue;
    if (isDormantProviderId(state, acc.providerId)) continue;
    if (nodeInfo.get(acc.proxyNodeFingerprint)?.templated) continue;
    const key = `${acc.providerId}\0${acc.proxyNodeFingerprint}`;
    const list = grouped.get(key) ?? [];
    list.push(acc);
    grouped.set(key, list);
  }
  const out: ProxyShareGroupView[] = [];
  for (const members of grouped.values()) {
    if (members.length < 2) continue;
    const kind: ProxyShareKind = members.some(
      (a) => a.proxyAssignmentShared && !a.proxyAssignmentPinned
    )
      ? "temporary"
      : members.some((a) => a.proxyAssignmentShared && a.proxyAssignmentPinned) ||
          members.every((a) => a.proxyAssignmentPinned)
        ? "pinned"
        : "temporary";
    out.push({
      providerId: members[0].providerId,
      fingerprint: members[0].proxyNodeFingerprint as string,
      nodeLabel: nodeInfo.get(members[0].proxyNodeFingerprint as string)?.label ?? "代理节点",
      members,
      kind,
    });
  }
  return out;
}

/// 账号所在共用组（同平台才算）；不在组里回 undefined。
function accountShareGroup(
  state: ManagerSnapshot,
  acc: AccountRecord
): ProxyShareGroupView | undefined {
  if (!acc.proxyPoolId || !acc.proxyNodeFingerprint) return undefined;
  return proxyShareGroups(state).find(
    (g) =>
      g.providerId === acc.providerId &&
      g.fingerprint === acc.proxyNodeFingerprint &&
      g.members.some((m) => m.uuid === acc.uuid)
  );
}

/// 分配状态 span 的种类 class：临时共用醒目、钉住共用次之。
function accountShareStatusClass(state: ManagerSnapshot, acc: AccountRecord): string {
  const group = accountShareGroup(state, acc);
  if (!group) return "";
  if (acc.proxyAssignmentShared && !acc.proxyAssignmentPinned) return "is-temp-shared";
  if (acc.proxyAssignmentShared && acc.proxyAssignmentPinned) return "is-pinned-shared";
  return group.kind === "temporary" ? "is-temp-shared-main" : "is-pinned-shared-main";
}

type ProxyAssignmentPendingForce = {
  providerId: ProviderId;
  uuid: string;
  nodeId: string;
  message: string;
};

/// 节点下拉里的占用文案。排他只在同平台内成立，所以这里也只看
/// 当前账号平台：Muse 与 Hark 用同一节点不互相标占用/共用。
function proxyNodeOccupancyText(
  state: ManagerSnapshot,
  acc: AccountRecord,
  node: ProxyPoolNodeView
): string {
  const occupants = state.accounts.filter(
    (a) => a.providerId === acc.providerId && a.proxyNodeFingerprint === node.fingerprint
  );
  const peers = occupants.filter((a) => a.uuid !== acc.uuid);
  const isCurrent = occupants.some((a) => a.uuid === acc.uuid);
  if (node.templated) {
    return isCurrent ? "当前节点 · 模板会话" : "模板会话";
  }
  if (isCurrent) {
    return peers.length === 0
      ? "当前节点 · 独占"
      : `当前节点 · 与 ${peers.map((a) => a.alias).join("、")} 共用`;
  }
  if (peers.length === 0) return "空闲";
  if (peers.length === 1) {
    return `占用：${peers[0].alias}${peers[0].proxyAssignmentPinned ? "（钉住）" : ""}`;
  }
  return `共用中：${peers.map((a) => a.alias).join("、")}`;
}

function proxyAssignmentNodeText(
  state: ManagerSnapshot,
  acc: AccountRecord,
  node: ProxyPoolNodeView
): string {
  const avoided = pairingBlockText(acc, node.fingerprint);
  return `${node.backup ? "备用" : "主"} · ${node.label} · ${proxyNodeHealthText(state, acc.providerId, node.fingerprint)} · ${proxyNodeOccupancyText(state, acc, node)}${avoided ? ` · ${avoided}` : ""}`;
}

function proxyAssignmentNodeOptionsHtml(
  state: ManagerSnapshot,
  acc: AccountRecord,
  nodes: ProxyPoolNodeView[],
  selectedNodeId: string | null | undefined
): string {
  return nodes
    .map(
      (node) =>
        `<option value="${escapeHtml(node.nodeId)}" ${selectedNodeId === node.nodeId ? "selected" : ""}>${escapeHtml(proxyAssignmentNodeText(state, acc, node))}</option>`
    )
    .join("");
}

function proxyAssignmentPendingForceHtml(
  pending: ProxyAssignmentPendingForce,
  saving: boolean
): string {
  return `<div class="update-error-box proxy-assignment-pending" role="alert">
    <span>${escapeHtml(pending.message)}</span>
    <div class="proxy-assignment-pending-actions">
      <button class="mini-btn" data-proxy-assignment-pending="share" type="button" ${saving ? "disabled" : ""}>共用这个节点</button>
      <button class="mini-btn" data-proxy-assignment-pending="force" type="button" ${saving ? "disabled" : ""}>确认抢占</button>
    </div>
  </div>`;
}

const ICON_PROXY_STATUS = `<svg viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="8" r="6"/><path d="M2.3 8h11.4"/><path d="M8 2a8.6 8.6 0 0 1 2.4 6A8.6 8.6 0 0 1 8 14a8.6 8.6 0 0 1-2.4-6A8.6 8.6 0 0 1 8 2z"/></svg>`;

type ModalMode =
  | { kind: "none" }
  | ({ kind: "add"; providerId: ProviderId } & AccountDraft)
  | ({ kind: "rename"; account: AccountRecord } & AccountDraft)
  | { kind: "remove"; account: AccountRecord }
  | {
      kind: "clear-confirm";
      account: AccountRecord;
      /** confirm = 清理确认；still-valid = 探活拦截后等强制清理。 */
      stage: "confirm" | "still-valid";
      saving?: boolean;
      error?: string;
    }
  | {
      kind: "external-browser";
      account: AccountRecord;
      saving?: boolean;
      error?: string;
      /** 旧实例配置已过期：弹窗切到 stale 视图选先不重启/重启。 */
      stale?: { message: string; browserName: string };
    }
  | {
      kind: "proxy-pool";
      poolId: string | null;
      nameDraft: string;
      proxiesDraft: string;
      backupProxiesDraft: string;
      timezoneDraft: string;
      selectedAccounts: AccountKey[];
      testing?: boolean;
      testResults?: ProxyPoolNodeTestResult[];
      saving?: boolean;
      error?: string;
      migrationPreview?: ExistingProxyMigrationPreview | null;
      migrationNameDraft?: string;
      pendingForce?: ProxyAssignmentPendingForce | null;
      platformTab?: string;
    }
  | {
      kind: "account-proxy-node";
      providerId: ProviderId;
      uuid: string;
      selectedNodeId: string | null;
      saving?: boolean;
      error?: string;
      pendingForce?: ProxyAssignmentPendingForce | null;
    }
  | {
      kind: "group";
      group?: GroupChatRecord;
      nameDraft: string;
      selectedMembers: AccountKey[];
      error?: string;
      saving?: boolean;
    }
  | {
      kind: "group-knowledge";
      group: GroupChatRecord;
      tab: "context" | "skills" | "roles" | "adapters";
      contextDraft: string;
      skillsDraft: GroupSharedSkill[];
      rolesDraft: GroupMemberRole[];
      skillNameDraft: string;
      skillDescDraft: string;
      skillContentDraft: string;
      editingSkillId: string | null;
      adaptersSnap?: SiteAdaptersSnapshot | null;
      adaptersJsonDraft: string;
      adaptersLoaded?: boolean;
      error?: string;
      saving?: boolean;
    }
  | {
      kind: "external-agents";
      editingId: string | null;
      formKind: ExternalAgentKind;
      nameDraft: string;
      baseUrlDraft: string;
      apiKeyDraft: string;
      modelDraft: string;
      commandDraft: string;
      argsDraft: string;
      workdirDraft: string;
      error?: string;
      saving?: boolean;
    }
  | { kind: "delete-group"; group: GroupChatRecord }
  | {
      kind: "settings";
      minimizeToTray: boolean;
      globalShortcut: string;
      autoApprove: boolean;
      isolateSameProxyKeepAlive: boolean;
      silentSyncIntervalMins: number;
      enableProtocolTransport: boolean;
      maxWarmDesktopViews: number;
      idleReclaimMins: number;
      accountHotkeysEnabled: boolean;
      bridgeEnabled: boolean;
      bridgePort: number;
      bridgeMaxSteps: number;
      bridgeRequireApproval: boolean;
      bridgeStatus?: BrowserBridgeStatus | null;
      bridgeBusy?: boolean;
      // Muse 页面状态日志节的瞬时状态（不持久化；开关本身读 snapshot 设置）
      pageStateLogBusy?: boolean;
      pageStateLogHint?: string;
      pageStateLogConfirmClear?: boolean;
      error?: string;
      saving?: boolean;
    }
  | {
      kind: "sync";
      tab: "lan" | "webdav" | "file";
      includeProxy: boolean;
      selectedAccountKeys: string[];
      accountPickerExpanded: boolean;
      relayEnabled: boolean;
      relayUrlDraft: string;
      lanSharePassDraft: string;
      lanShareInfo?: LanSyncShareInfo | null;
      lanShareBusy?: boolean;
      lanPullAddrDraft: string;
      lanPullPassDraft: string;
      lanPullBusy?: boolean;
      lanScanBusy?: boolean;
      webdavUrlDraft: string;
      webdavUserDraft: string;
      webdavPassDraft: string;
      webdavFilenameDraft: string;
      webdavSyncPassDraft: string;
      webdavTestBusy?: boolean;
      webdavPushBusy?: boolean;
      webdavPullBusy?: boolean;
      webdavHint?: string;
      webdavAutoEnabled: boolean;
      webdavAutoIntervalMins: number;
      webdavAutoSaving?: boolean;
      fileExportPassDraft: string;
      fileExportResult?: ExportSyncBundleResponse | null;
      fileExportBusy?: boolean;
      fileImportJsonDraft: string;
      fileImportFileName?: string;
      fileImportPassDraft: string;
      fileImportBusy?: boolean;
      importSummary?: SyncImportSummary | null;
      importWarning?: string | null;
      copyHint?: string;
      error?: string;
    }
  | { kind: "update" }
  | { kind: "direct-chat"; providerId?: ProviderId; uuid: string };

type AccountProxyNodeModalState = Extract<ModalMode, { kind: "account-proxy-node" }>;
type ProxyAssignmentModalState = Extract<
  ModalMode,
  { kind: "proxy-pool" | "account-proxy-node" }
>;

let directStageBusy = false;
let directStageError = "";
let directSending = false;
let harkStageBusy = false;
let harkStageError = "";
let directSearchOpen = false;
let directSearchQuery = "";
let groupSearchOpen = false;
let groupSearchQuery = "";
type DirectDraftAttachment = {
  name: string;
  mimeType: string;
  size: number;
  isBinary: boolean;
  textContent?: string;
  dataBase64?: string;
  previewDataUrl?: string;
};
const directDrafts: Record<string, string> = {};
const directAttachedFiles: Record<string, DirectDraftAttachment[]> = {};

// 单聊/群聊共用的附件限额与读取。群聊文本文件也走本体上传，
// 绝不内联进 4000 字正文（与单聊小文本内联不同）。
const ATTACHMENT_MAX_FILES = 3;
const ATTACHMENT_MAX_BYTES = 8 * 1024 * 1024;

type GroupDraftAttachment = {
  name: string;
  mimeType: string;
  size: number;
  dataBase64: string;
  thumbnailBase64?: string;
  previewDataUrl?: string;
};

function readFileAsBase64(file: File): Promise<{ dataUrl: string; base64: string }> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const dataUrl = typeof reader.result === "string" ? reader.result : "";
      const comma = dataUrl.indexOf(",");
      resolve({ dataUrl, base64: comma >= 0 ? dataUrl.slice(comma + 1) : "" });
    };
    reader.onerror = () => reject(reader.error ?? new Error("read_failed"));
    reader.readAsDataURL(file);
  });
}

/** 图片小缩略图（最长边 240 的 JPEG）；后端独立落盘、懒加载，不进快照。 */
async function makeImageThumbnailBase64(file: File, mime: string): Promise<string | undefined> {
  if (!mime.startsWith("image/") || mime === "image/svg+xml") return undefined;
  const url = URL.createObjectURL(file);
  try {
    const img = new Image();
    await new Promise<void>((resolve, reject) => {
      img.onload = () => resolve();
      img.onerror = () => reject(new Error("image_decode_failed"));
      img.src = url;
    });
    if (!img.naturalWidth || !img.naturalHeight) return undefined;
    const scale = Math.min(1, 240 / Math.max(img.naturalWidth, img.naturalHeight));
    const canvas = document.createElement("canvas");
    canvas.width = Math.max(1, Math.round(img.naturalWidth * scale));
    canvas.height = Math.max(1, Math.round(img.naturalHeight * scale));
    const ctx = canvas.getContext("2d");
    if (!ctx) return undefined;
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
    const dataUrl = canvas.toDataURL("image/jpeg", 0.72);
    const comma = dataUrl.indexOf(",");
    const base64 = comma >= 0 ? dataUrl.slice(comma + 1) : "";
    return base64 && base64.length <= 90 * 1024 ? base64 : undefined;
  } catch {
    return undefined;
  } finally {
    URL.revokeObjectURL(url);
  }
}

function formatAttachmentSize(size: number): string {
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / (1024 * 1024)).toFixed(1)} MB`;
}

// 群附件缩略图前端缓存（id → data URL / null=没有），渲染后懒加载。
const groupAttachmentThumbCache = new Map<string, string | null>();
const groupAttachmentThumbLoading = new Set<string>();

function hydrateGroupAttachmentThumbs(): void {
  document
    .querySelectorAll<HTMLImageElement>("img[data-group-attachment-thumb]")
    .forEach((img) => {
      const id = img.dataset.groupAttachmentThumb;
      if (!id || img.getAttribute("src")) return;
      const cached = groupAttachmentThumbCache.get(id);
      if (cached) {
        img.src = cached;
        img.hidden = false;
        return;
      }
      if (cached === null || groupAttachmentThumbLoading.has(id)) return;
      groupAttachmentThumbLoading.add(id);
      void invoke<string | null>("get_group_attachment_thumbnail", { attachmentId: id })
        .then((dataUrl) => {
          const ok =
            dataUrl && dataUrl.startsWith("data:image/jpeg;base64,") ? dataUrl : null;
          groupAttachmentThumbCache.set(id, ok);
          if (ok) {
            document
              .querySelectorAll<HTMLImageElement>(
                `img[data-group-attachment-thumb="${CSS.escape(id)}"]`
              )
              .forEach((el) => {
                el.src = ok;
                el.hidden = false;
              });
          }
        })
        .catch(() => groupAttachmentThumbCache.set(id, null))
        .finally(() => groupAttachmentThumbLoading.delete(id));
    });
}

type ProviderLogoSpec = { src: string; fullBleed: boolean; monoDark?: boolean };

const PROVIDER_LOGOS: Record<string, ProviderLogoSpec> = {
  muse: { src: "/logos/muse.svg", fullBleed: false },
  hark: { src: "/logos/hark.svg", fullBleed: false, monoDark: true },
  today: { src: "/logos/today.png", fullBleed: true },
};

const GROUP_SKILL_PRESETS: Array<Omit<GroupSharedSkill, "id" | "enabled">> = [
  {
    name: "极致简洁中文",
    description: "约束各成员直接给结论和关键点，禁止寒暄和铺垫。",
    content: "统一使用简体中文回复；直接给结论、关键依据和可执行方案，禁止客套和冗余铺垫。",
  },
  {
    name: "架构与风险评审",
    description: "从稳定性、边界情况、安全性和性能四个维度输出意见。",
    content: "分析技术方案时优先检查边界情况、并发竞争、权限安全与资源占用，明确指出取舍与潜在风险。",
  },
  {
    name: "交叉事实核查",
    description: "要求先指出前序发言或前提中的漏洞，再补充新结论。",
    content: "若共享上下文或前序成员发言存在矛盾、假设漏洞或遗漏，请先指出修正，再给出补充判断。",
  },
];

const EXTERNAL_AGENT_PRESETS: Array<{
  label: string;
  kind: ExternalAgentKind;
  name: string;
  baseUrl: string;
  model: string;
  command: string;
  args: string;
}> = [
  {
    label: "OpenAI",
    kind: "openai_api",
    name: "GPT-4o",
    baseUrl: "https://api.openai.com/v1",
    model: "gpt-4o",
    command: "",
    args: "",
  },
  {
    label: "DeepSeek",
    kind: "openai_api",
    name: "DeepSeek",
    baseUrl: "https://api.deepseek.com/v1",
    model: "deepseek-chat",
    command: "",
    args: "",
  },
  {
    label: "Ollama 本地",
    kind: "openai_api",
    name: "Ollama-Qwen",
    baseUrl: "http://127.0.0.1:11434/v1",
    model: "qwen2.5:14b",
    command: "",
    args: "",
  },
  {
    label: "Claude CLI",
    kind: "local_cli",
    name: "Claude-Code",
    baseUrl: "",
    model: "",
    command: "claude",
    args: "-p",
  },
  {
    label: "Codex CLI",
    kind: "local_cli",
    name: "Codex-CLI",
    baseUrl: "",
    model: "",
    command: "codex",
    args: "exec {prompt}",
  },
];

const ICON_EXTERNAL = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>`;
const ICON_BROWSER_WINDOW = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2"/><line x1="3" y1="9" x2="21" y2="9"/><circle cx="6.5" cy="6.5" r="1.3" fill="currentColor" stroke="none"/><circle cx="10" cy="6.5" r="1.3" fill="currentColor" stroke="none"/></svg>`;
const ICON_BROWSER_HIDDEN = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.747 10.747 0 0 1-1.444 2.49"/><path d="M14.084 14.158a3 3 0 0 1-4.242-4.242"/><path d="M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-5.143"/><path d="m2 2 20 20"/><path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/></svg>`;
const ICON_REFRESH = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M21.5 2v6h-6M21.34 15.57a10 10 0 1 1-.57-8.38l5.67-5.67"/></svg>`;
const ICON_EDIT = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg>`;
const ICON_TRASH = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>`;
const ICON_USER_PLUS = `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><line x1="19" y1="8" x2="19" y2="14"/><line x1="22" y1="11" x2="16" y2="11"/></svg>`;
const ICON_UPDATE = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>`;
const ICON_SETTINGS = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>`;
const ICON_THEME_DARK = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>`;
const ICON_THEME_LIGHT = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><line x1="12" y1="2" x2="12" y2="4"/><line x1="12" y1="20" x2="12" y2="22"/><line x1="4.93" y1="4.93" x2="6.34" y2="6.34"/><line x1="17.66" y1="17.66" x2="19.07" y2="19.07"/><line x1="2" y1="12" x2="4" y2="12"/><line x1="20" y1="12" x2="22" y2="12"/><line x1="6.34" y1="17.66" x2="4.93" y2="19.07"/><line x1="19.07" y1="4.93" x2="17.66" y2="6.34"/></svg>`;
const ICON_THEME_SYSTEM = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>`;
const ICON_BOLT = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>`;
const ICON_SORT = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18"/><path d="M6 12h12"/><path d="M10 18h4"/></svg>`;
const ICON_GROUP = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/><path d="M8 10h.01"/><path d="M12 10h.01"/><path d="M16 10h.01"/></svg>`;
const ICON_PIN = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m19 21-7-4-7 4V5a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2v16z"/><line x1="12" x2="12" y1="7" y2="13"/><line x1="15" x2="9" y1="10" y2="10"/></svg>`;
const ICON_SYNC = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 2l4 4-4 4"/><path d="M3 11V9a4 4 0 0 1 4-4h14"/><path d="M7 22l-4-4 4-4"/><path d="M21 13v2a4 4 0 0 1-4 4H3"/></svg>`;
const ICON_QR_SCAN = `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7V5a2 2 0 0 1 2-2h2"/><path d="M17 3h2a2 2 0 0 1 2 2v2"/><path d="M21 17v2a2 2 0 0 1-2 2h-2"/><path d="M7 21H5a2 2 0 0 1-2-2v-2"/><line x1="7" x2="17" y1="12" y2="12"/></svg>`;
const ICON_COPY = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`;
const ICON_QUOTE = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 17 4 12 9 7"/><path d="M20 18v-2a4 4 0 0 0-4-4H4"/></svg>`;
const ICON_SEARCH = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>`;
const ICON_EXPORT = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>`;
const ICON_CONTACTS = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>`;
const ICON_ME = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M20 21a8 8 0 0 0-16 0"/></svg>`;
const ICON_PLUS = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>`;
const ICON_SPLIT = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2"/><line x1="12" y1="4" x2="12" y2="20"/></svg>`;
const ICON_MORE_DOTS = `<svg width="17" height="17" viewBox="0 0 24 24" fill="currentColor"><circle cx="5" cy="12" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="19" cy="12" r="1.8"/></svg>`;
const ICON_WIN_MIN = `<svg width="10" height="10" viewBox="0 0 12 12" stroke="currentColor" stroke-width="1.4"><line x1="2" y1="6" x2="10" y2="6"/></svg>`;
const ICON_WIN_MAX = `<svg width="10" height="10" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.2"><rect x="2.5" y="2.5" width="7" height="7" rx="0.8"/></svg>`;
const ICON_WIN_CLOSE = `<svg width="10" height="10" viewBox="0 0 12 12" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"><line x1="2.5" y1="2.5" x2="9.5" y2="9.5"/><line x1="9.5" y1="2.5" x2="2.5" y2="9.5"/></svg>`;
const syncingMsgIds = new Set<string>();

const THEME_STORAGE_KEY = "maam_theme_mode";
const systemDarkQuery = window.matchMedia("(prefers-color-scheme: dark)");
let themeMode: ThemeMode = loadSavedThemeMode();

function loadSavedThemeMode(): ThemeMode {
  try {
    const raw = localStorage.getItem(THEME_STORAGE_KEY);
    if (raw === "light" || raw === "dark" || raw === "system") {
      return raw;
    }
  } catch {
    // ignore storage errors
  }
  return "system";
}

function effectiveTheme(): "light" | "dark" {
  if (themeMode === "system") {
    return systemDarkQuery.matches ? "dark" : "light";
  }
  return themeMode;
}

function applyTheme(): void {
  document.documentElement.dataset.theme = effectiveTheme();
}

function themeLabel(mode: ThemeMode): string {
  if (mode === "dark") return "深色";
  if (mode === "light") return "浅色";
  return "跟随";
}

function themeIcon(mode: ThemeMode): string {
  if (mode === "dark") return ICON_THEME_DARK;
  if (mode === "light") return ICON_THEME_LIGHT;
  return ICON_THEME_SYSTEM;
}

function cycleThemeMode(): void {
  themeMode = themeMode === "system" ? "light" : themeMode === "light" ? "dark" : "system";
  try {
    localStorage.setItem(THEME_STORAGE_KEY, themeMode);
  } catch {
    // ignore storage errors
  }
  applyTheme();
  rerenderPreservingScroll();
}

applyTheme();
systemDarkQuery.addEventListener("change", () => {
  if (themeMode === "system") {
    applyTheme();
    if (snapshot) {
      rerenderPreservingScroll();
    }
  }
});

let snapshot: ManagerSnapshot | null = null;
// 本地粘性提示：后端 manager-state-changed 会整份覆盖 snapshot，
// 直接写 snapshot.notice 会一闪而过；本地提示独立存放、定时消失。
let localNotice: string | null = null;
let localNoticeTimer: number | null = null;
function showLocalNotice(text: string): void {
  localNotice = text;
  if (localNoticeTimer !== null) window.clearTimeout(localNoticeTimer);
  localNoticeTimer = window.setTimeout(() => {
    localNotice = null;
    localNoticeTimer = null;
    if (snapshot) render();
  }, 10000);
}
let modal: ModalMode = { kind: "none" };
let optimisticSwitching: AccountKey | null = null;
let busy = false;
// busy 期间点账号不再静默丢弃：只保留最后一个目标，当前命令结束后补发。
let pendingSwitch: { args: Record<string, unknown>; optimisticTarget: AccountKey | null } | null =
  null;
let snapshotRenderQueued = false;
// 分屏分隔条拖拽中：snapshot 只收不渲染（重渲染会换掉手柄、把
// 两侧 hole 的 flex 打回后端旧比例，看起来就是拖动卡顿/回弹），
// 松手后补渲染一次。
let splitDividerDragging = false;
let pendingRenderAfterSplitDrag = false;
// 群聊进行中状态渲染 120ms 合并（上游 v0.9.16 适配）：只在群聊
// 有 queued/sending/streaming 成员时节流 snapshot 回推渲染，
// modal/notice/审批卡/切账号/IME 结束一律立即 flush。
let snapshotCoalesceTimer: number | null = null;
const SNAPSHOT_COALESCE_MS = 120;

function flushSnapshotRender(): void {
  if (splitDividerDragging) {
    pendingRenderAfterSplitDrag = true;
    return;
  }
  if (snapshotCoalesceTimer !== null) {
    window.clearTimeout(snapshotCoalesceTimer);
    snapshotCoalesceTimer = null;
  }
  if (!snapshotRenderQueued) {
    snapshotRenderQueued = true;
    requestAnimationFrame(() => {
      snapshotRenderQueued = false;
      render();
      restoreScrollPosition();
    });
  }
}

function scheduleSnapshotRender(coalesce: boolean): void {
  if (!coalesce) {
    flushSnapshotRender();
    return;
  }
  // 节流不防抖：已有待渲染时不顺延，最迟首帧后 120ms 落地。
  if (snapshotRenderQueued || snapshotCoalesceTimer !== null) return;
  snapshotCoalesceTimer = window.setTimeout(() => {
    snapshotCoalesceTimer = null;
    flushSnapshotRender();
  }, SNAPSHOT_COALESCE_MS);
}

function snapshotNeedsImmediateRender(
  prev: ManagerSnapshot | null,
  next: ManagerSnapshot
): boolean {
  if (!prev) return true;
  if (modal.kind !== "none") return true;
  if (next.notice && next.notice !== prev.notice) return true;
  const acctKey = (a: ManagerSnapshot["activeAccount"]) =>
    a ? `${a.providerId}:${a.uuid}` : "";
  if (acctKey(prev.activeAccount) !== acctKey(next.activeAccount)) return true;
  if (acctKey(prev.switchingAccount) !== acctKey(next.switchingAccount)) return true;
  if (prev.activeGroupId !== next.activeGroupId) return true;
  const approvalSig = (snap: ManagerSnapshot) =>
    snap.groupChats
      .flatMap((g) =>
        g.messages
          .filter((m) => m.status === "waiting_approval" && m.pendingApproval)
          .map((m) => `${m.id}:${m.pendingApproval!.summary}`)
      )
      .join("|");
  if (approvalSig(prev) !== approvalSig(next)) return true;
  return false;
}

function groupChatInProgress(snap: ManagerSnapshot): boolean {
  return snap.groupChats.some((g) =>
    g.messages.some(
      (m) =>
        m.role === "assistant" &&
        (m.status === "queued" || m.status === "sending" || m.status === "streaming")
    )
  );
}
let viewMode: "provider" | "groups" = "provider";
let mobileGroupListOpen = false;
type MobileTab = "messages" | "contacts" | "me";
let mobileTab: MobileTab = "contacts";
let mobileQuickMenuOpen = false;
let mobileContactQuery = "";
const MOBILE_COLLAPSED_GROUPS_KEY = "maam.mobile.collapsedGroups";
const mobileCollapsedGroups = new Set<string>(loadCollapsedMobileGroups());

function loadCollapsedMobileGroups(): string[] {
  try {
    const raw = localStorage.getItem(MOBILE_COLLAPSED_GROUPS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

function saveCollapsedMobileGroups(): void {
  try {
    localStorage.setItem(MOBILE_COLLAPSED_GROUPS_KEY, JSON.stringify([...mobileCollapsedGroups]));
  } catch {
    // ignore storage errors
  }
}

// ---- 桌面左侧栏（v0.4.0 双栏模型降维到 v0.3.0 单栏：左栏总宽 + 折叠开关） ----
// v0.4.0: DesktopSidebarLayout { railVisible, listVisible, railWidth, listWidth }，
// 键 maam_desktop_sidebar_layout_v1，rail 默认 72 + list 默认 268 = 340。
// v0.3.0 旧结构是 .service-rail(68px) + .middle-column(min(312px, 100%-68px))，
// 合计 380px：这里只存总宽 + 可见性，默认总宽保留 380。
const DESKTOP_LEFT_PANE_LAYOUT_KEY = "maam_desktop_sidebar_layout_v1";
const DESKTOP_LEFT_PANE_DEFAULT_W = 380;
const DESKTOP_LEFT_PANE_MIN_W = 248;
const DESKTOP_LEFT_PANE_MAX_W = 524;
const DESKTOP_LEFT_PANE_COLLAPSE_THRESHOLD = 200;

type DesktopLeftPaneLayout = {
  leftVisible: boolean;
  leftWidth: number;
};

function loadDesktopLeftPaneLayout(): DesktopLeftPaneLayout {
  const def: DesktopLeftPaneLayout = {
    leftVisible: true,
    leftWidth: DESKTOP_LEFT_PANE_DEFAULT_W,
  };
  try {
    const raw = localStorage.getItem(DESKTOP_LEFT_PANE_LAYOUT_KEY);
    if (!raw) return def;
    const p = JSON.parse(raw) as Partial<DesktopLeftPaneLayout> &
      Partial<{
        railVisible: boolean;
        listVisible: boolean;
        railWidth: number;
        listWidth: number;
      }>;
    if (typeof p.leftWidth === "number" && Number.isFinite(p.leftWidth)) {
      return {
        leftVisible: typeof p.leftVisible === "boolean" ? p.leftVisible : true,
        leftWidth: Math.max(
          DESKTOP_LEFT_PANE_MIN_W,
          Math.min(DESKTOP_LEFT_PANE_MAX_W, Math.round(p.leftWidth))
        ),
      };
    }
    // 兼容 v0.4.0 形状的旧值（rail + list 合并为总宽），本分支从未发过 v0.4.0，仅作防御。
    if (typeof p.railWidth === "number" || typeof p.listWidth === "number") {
      const rail =
        typeof p.railWidth === "number" && Number.isFinite(p.railWidth)
          ? Math.round(p.railWidth)
          : 72;
      const list =
        typeof p.listWidth === "number" && Number.isFinite(p.listWidth)
          ? Math.round(p.listWidth)
          : 268;
      return {
        leftVisible: p.railVisible !== false && p.listVisible !== false,
        leftWidth: Math.max(
          DESKTOP_LEFT_PANE_MIN_W,
          Math.min(DESKTOP_LEFT_PANE_MAX_W, rail + list)
        ),
      };
    }
    return def;
  } catch {
    return def;
  }
}

let desktopLeftPaneLayout: DesktopLeftPaneLayout = loadDesktopLeftPaneLayout();
let desktopBackendWidthRaf: number | null = null;
let lastSyncedLeftPaneWidth = -1;
// 左栏动画只动 manager DOM：展开时后端先一次 layout 让位，左栏再滑入；
// 收起时左栏先淡出，后端再一次 layout。原生网页全程不参与动画——
// 逐帧 resize、平移、截图冻结三版真机都试过，拖影/重影，不要重试。
// 拖拽调宽仍跟手，中间帧走后端快速路径。
let desktopBackendWidthInFlight = false;
let desktopBackendWidthPromise: Promise<void> | null = null;

type DesktopLeftPaneAnimation = {
  id: number;
  phase: "expand-pending" | "running";
  targetVisible: boolean;
  displayWidth: number;
  startedAt: number;
  duration: number;
  fromOffset: number;
  toOffset: number;
  fromOpacity: number;
  toOpacity: number;
};

let desktopLeftPaneAnimation: DesktopLeftPaneAnimation | null = null;
let desktopLeftPaneAnimationSeq = 0;
let desktopLeftPaneAnimationRaf: number | null = null;
let pendingDesktopBackendWidth: { width: number; settle: boolean } | null = null;
// Last clean title-bar click, for our own double-click detection. The
// browser's ev.detail also counts two fast clicks in different spots (and
// used to fire once per nested drag layer), so it must not drive maximize.
let titleBarLastClick: { at: number; x: number; y: number } | null = null;

function saveDesktopLeftPaneLayout(): void {
  try {
    localStorage.setItem(DESKTOP_LEFT_PANE_LAYOUT_KEY, JSON.stringify(desktopLeftPaneLayout));
  } catch {
    // ignore storage errors
  }
}

function getDesktopLeftPaneWidth(): number {
  return desktopLeftPaneLayout.leftVisible ? desktopLeftPaneLayout.leftWidth : 0;
}

// 后端宽度只允许一个 invoke 在途，期间来的帧只留最新一份。拖拽逐帧
// 同步不会排队积压，旧帧也不会在终点帧之后落到后端把宽度改回去。
// settle=true 的终点帧即使宽度没变也要发，后端靠它做一次完整 layout。
function pushDesktopLeftPaneWidthToBackend(width: number, settle: boolean): Promise<void> {
  if (!snapshot || isMobilePlatform(snapshot.platform)) return Promise.resolve();
  if (!settle && !desktopBackendWidthInFlight && lastSyncedLeftPaneWidth === width) {
    return Promise.resolve();
  }
  pendingDesktopBackendWidth = { width, settle };
  if (desktopBackendWidthInFlight) return desktopBackendWidthPromise ?? Promise.resolve();
  desktopBackendWidthInFlight = true;
  desktopBackendWidthPromise = (async () => {
    try {
      while (pendingDesktopBackendWidth) {
        const next = pendingDesktopBackendWidth;
        pendingDesktopBackendWidth = null;
        lastSyncedLeftPaneWidth = next.width;
        await invoke<void>("set_desktop_left_pane_width", {
          width: next.width,
          settle: next.settle,
        }).catch(() => {});
      }
    } finally {
      desktopBackendWidthInFlight = false;
      desktopBackendWidthPromise = null;
    }
  })();
  return desktopBackendWidthPromise;
}

// immediate：折叠/展开/双击/拖拽松手，一次完整 layout；否则 rAF 节流
// 推拖拽中间帧。不实测顶栏高度，后端 webview 顶偏固定 52。
function syncDesktopLeftPaneWidthToBackend(immediate = false): Promise<void> {
  if (!snapshot || isMobilePlatform(snapshot.platform)) return Promise.resolve();
  if (immediate) {
    if (desktopBackendWidthRaf !== null) {
      cancelAnimationFrame(desktopBackendWidthRaf);
      desktopBackendWidthRaf = null;
    }
    return pushDesktopLeftPaneWidthToBackend(getDesktopLeftPaneWidth(), true);
  }
  if (desktopBackendWidthRaf === null) {
    desktopBackendWidthRaf = requestAnimationFrame(() => {
      desktopBackendWidthRaf = null;
      void pushDesktopLeftPaneWidthToBackend(getDesktopLeftPaneWidth(), false);
    });
  }
  return Promise.resolve();
}

// 把左栏显示宽度写进 DOM（终态或拖拽中间值）。rail 占前 68px，
// middle-column 占剩余；总宽小于 68 时 rail 一并收窄，所以整栏是
// 一个连续宽度，不再靠 is-left-collapsed 类把两列分别压到 0。
function applyDesktopSidebarWidthDom(leftW: number): void {
  const shell = document.querySelector<HTMLElement>(".desktop-shell");
  if (!shell) return;
  const collapsed = leftW <= 0.5;
  const isMac = snapshot?.platform === "macos";
  const stageHeaderPl = isMac ? Math.max(16, 78 - leftW) : 16;

  shell.style.setProperty("--left-pane-w", `${leftW}px`);
  shell.style.setProperty("--left-rail-w", `${Math.min(68, Math.max(0, leftW))}px`);
  shell.style.setProperty("--wx-stage-header-pl", `${stageHeaderPl}px`);
  shell.classList.toggle("is-left-collapsed", collapsed);

  const rail = shell.querySelector<HTMLElement>(".service-rail");
  if (rail) {
    rail.classList.toggle("is-collapsed", collapsed);
  }
  const listCol = shell.querySelector<HTMLElement>(".middle-column");
  if (listCol) {
    listCol.classList.toggle("is-collapsed", collapsed);
  }
  const resizer = shell.querySelector<HTMLElement>("#wx-left-resizer");
  if (resizer) {
    resizer.style.display = desktopLeftPaneLayout.leftVisible ? "" : "none";
  }

  shell.querySelectorAll<HTMLElement>("[data-toggle-desktop-pane='left']").forEach((btn) => {
    btn.classList.toggle("active", desktopLeftPaneLayout.leftVisible);
  });
  // 置顶条预渲染常驻 DOM，收起逻辑状态一变就同帧显隐，不等下一次
  // 快照重渲染（旧实现只在 render 时生成，收起后要等后端 settle
  // 推快照才出现，体感慢一拍）。展开等后端让位期间先留着，滑入
  // 开始再藏，免得顶栏先空一截。
  const showPinnedStrip =
    !desktopLeftPaneLayout.leftVisible ||
    desktopLeftPaneAnimation?.phase === "expand-pending";
  document.querySelectorAll<HTMLElement>(".wx-pinned-strip").forEach((strip) => {
    strip.classList.toggle("is-hidden", !showPinnedStrip);
  });
  paintDesktopLeftPaneAnimation(shell);
}

function applyDesktopSidebarDom(): void {
  // 动画中途快照重渲染也走这里：显示宽度以动画状态为准（收起淡出时
  // 逻辑状态已是隐藏，但左栏还要留在原地淡完），paint 再贴回当前帧。
  applyDesktopSidebarWidthDom(
    desktopLeftPaneAnimation?.displayWidth ?? getDesktopLeftPaneWidth()
  );
}

function sampleDesktopLeftPaneAnimation(
  anim: DesktopLeftPaneAnimation,
  now: number
): { offset: number; opacity: number; done: boolean } {
  if (anim.phase === "expand-pending") {
    return { offset: anim.fromOffset, opacity: anim.fromOpacity, done: false };
  }
  const raw = Math.min(1, Math.max(0, (now - anim.startedAt) / anim.duration));
  const eased = anim.targetVisible ? 1 - Math.pow(1 - raw, 3) : 1 - Math.pow(1 - raw, 2);
  return {
    offset: anim.fromOffset + (anim.toOffset - anim.fromOffset) * eased,
    opacity: anim.fromOpacity + (anim.toOpacity - anim.fromOpacity) * eased,
    done: raw >= 1,
  };
}

function paintDesktopLeftPaneAnimation(shell?: HTMLElement): void {
  const root = shell ?? document.querySelector<HTMLElement>(".desktop-shell");
  if (!root) return;
  const anim = desktopLeftPaneAnimation;
  root.classList.toggle("is-left-animating", Boolean(anim));
  const frame = anim ? sampleDesktopLeftPaneAnimation(anim, performance.now()) : null;
  root
    .querySelectorAll<HTMLElement>(".service-rail, .middle-column")
    .forEach((el) => {
      el.style.transform = frame ? `translate3d(${frame.offset}px, 0, 0)` : "";
      el.style.opacity = frame ? String(frame.opacity) : "";
    });
}

function syncDesktopDrawerIfNeeded(): void {
  if (!desktopDrawerOpen) return;
  const hasDrawerEl = Boolean(document.querySelector(".wx-detail-drawer"));
  if (canShowDesktopDrawer() !== hasDrawerEl) {
    rerenderPreservingScroll();
  }
}

function cancelDesktopLeftPaneAnimation(): void {
  desktopLeftPaneAnimation = null;
  if (desktopLeftPaneAnimationRaf !== null) {
    cancelAnimationFrame(desktopLeftPaneAnimationRaf);
    desktopLeftPaneAnimationRaf = null;
  }
}

function scheduleDesktopLeftPaneAnimation(): void {
  if (desktopLeftPaneAnimationRaf !== null) return;
  const tick = () => {
    desktopLeftPaneAnimationRaf = null;
    const anim = desktopLeftPaneAnimation;
    if (!anim || anim.phase !== "running") return;
    if (!sampleDesktopLeftPaneAnimation(anim, performance.now()).done) {
      paintDesktopLeftPaneAnimation();
      scheduleDesktopLeftPaneAnimation();
      return;
    }
    desktopLeftPaneAnimation = null;
    if (anim.targetVisible) {
      applyDesktopSidebarDom();
    } else {
      // 淡出完才扩网页：后端一次完整 layout，DOM 同帧终态。
      void syncDesktopLeftPaneWidthToBackend(true);
      applyDesktopSidebarDom();
      syncDesktopDrawerIfNeeded();
    }
  };
  desktopLeftPaneAnimationRaf = requestAnimationFrame(tick);
}

function startDesktopLeftPaneAnimation(
  anim: Omit<DesktopLeftPaneAnimation, "id" | "phase" | "startedAt">
): void {
  desktopLeftPaneAnimation = {
    ...anim,
    id: ++desktopLeftPaneAnimationSeq,
    phase: "running",
    startedAt: performance.now(),
  };
  applyDesktopSidebarDom();
  scheduleDesktopLeftPaneAnimation();
}

// 展开滑入、收起淡出。连点反向从当前帧接续：滑入中途收起就停在
// 当前位置淡出，淡出中途展开就滑/淡回原位（后端还没动，无需再 layout）。
async function setDesktopLeftPaneVisible(visible: boolean): Promise<void> {
  if (desktopLeftPaneLayout.leftVisible === visible && !desktopLeftPaneAnimation) return;
  desktopLeftPaneLayout.leftVisible = visible;
  saveDesktopLeftPaneLayout();
  const current = desktopLeftPaneAnimation;
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    cancelDesktopLeftPaneAnimation();
    void syncDesktopLeftPaneWidthToBackend(true);
    applyDesktopSidebarDom();
    syncDesktopDrawerIfNeeded();
    return;
  }
  if (current && current.phase === "running") {
    const frame = sampleDesktopLeftPaneAnimation(current, performance.now());
    startDesktopLeftPaneAnimation({
      targetVisible: visible,
      displayWidth: current.displayWidth,
      duration: visible ? 140 : 80,
      fromOffset: frame.offset,
      toOffset: visible ? 0 : frame.offset,
      fromOpacity: frame.opacity,
      toOpacity: visible ? 1 : 0,
    });
    return;
  }
  if (!visible) {
    if (current) {
      // 还在等后端让位就反悔：左栏没露过脸，直接终态，宽度队列会
      // 在让位 invoke 之后把 0 补推给后端。
      cancelDesktopLeftPaneAnimation();
      void syncDesktopLeftPaneWidthToBackend(true);
      applyDesktopSidebarDom();
      syncDesktopDrawerIfNeeded();
      return;
    }
    startDesktopLeftPaneAnimation({
      targetVisible: false,
      displayWidth: desktopLeftPaneLayout.leftWidth,
      duration: 80,
      fromOffset: 0,
      toOffset: 0,
      fromOpacity: 1,
      toOpacity: 0,
    });
    return;
  }
  // 展开：后端先一次 layout 让出区域（网页只重排这一次），左栏再在
  // 自己区域里整栏滑入。等后端期间 DOM 保持收起，超时也照常起步。
  const width = desktopLeftPaneLayout.leftWidth;
  const pending: DesktopLeftPaneAnimation = {
    id: ++desktopLeftPaneAnimationSeq,
    phase: "expand-pending",
    targetVisible: true,
    displayWidth: 0,
    startedAt: performance.now(),
    duration: 180,
    fromOffset: -width,
    toOffset: 0,
    fromOpacity: 1,
    toOpacity: 1,
  };
  desktopLeftPaneAnimation = pending;
  applyDesktopSidebarDom();
  await Promise.race([
    syncDesktopLeftPaneWidthToBackend(true),
    new Promise<void>((resolve) => setTimeout(resolve, 300)),
  ]);
  if (desktopLeftPaneAnimation?.id !== pending.id) return;
  desktopLeftPaneAnimation = {
    ...pending,
    phase: "running",
    displayWidth: width,
    startedAt: performance.now(),
  };
  applyDesktopSidebarDom();
  syncDesktopDrawerIfNeeded();
  if (desktopLeftPaneAnimation?.id !== pending.id) return;
  desktopLeftPaneAnimation.startedAt = performance.now();
  paintDesktopLeftPaneAnimation();
  scheduleDesktopLeftPaneAnimation();
}

const DESKTOP_PINNED_IDS_KEY = "maam.desktop.pinnedIds";
const desktopPinnedIds = new Set<string>(loadStringSetStorage(DESKTOP_PINNED_IDS_KEY));

function loadStringSetStorage(key: string): string[] {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

function saveStringSetStorage(key: string, values: Set<string>): void {
  try {
    localStorage.setItem(key, JSON.stringify([...values]));
  } catch {
    // ignore storage errors
  }
}

function toggleDesktopPin(itemId: string): void {
  if (desktopPinnedIds.has(itemId)) {
    desktopPinnedIds.delete(itemId);
  } else {
    desktopPinnedIds.add(itemId);
  }
  saveStringSetStorage(DESKTOP_PINNED_IDS_KEY, desktopPinnedIds);
}

// ---- 双账号分屏（仅账号页视图）：比例本机持久化，副账号会话级 ----
// 后端持 split_account/split_ratio 做原生双窗布局；前端只存比例，
// 启动时推一次，拖分隔条时中间帧推后端、松手落盘。
const DESKTOP_SPLIT_RATIO_KEY = "maam.desktop.splitRatio";
let desktopSplitRatio = loadDesktopSplitRatio();
let splitPickerOpen = false;

// 浮层从顶栏向下展开，落在原生账号网页区域内；原生子 webview 恒在
// manager DOM 之上，不先隐藏就会被整块盖住（点了分屏没反应）。
// 借 set_modal_active 隐藏/恢复，与弹窗同一条显隐通道；弹窗开着时
// 关浮层不恢复网页，免得盖住弹窗。
function setSplitPickerOpen(open: boolean): void {
  if (splitPickerOpen === open) return;
  splitPickerOpen = open;
  void invoke("set_modal_active", { active: open || modal.kind !== "none" }).catch(
    (err) => {
      if (snapshot) {
        snapshot = { ...snapshot, notice: String(err) };
        render();
      }
    }
  );
}

function loadDesktopSplitRatio(): number {
  try {
    const raw = Number(localStorage.getItem(DESKTOP_SPLIT_RATIO_KEY));
    return Number.isFinite(raw) && raw >= 0.2 && raw <= 0.8 ? raw : 0.5;
  } catch {
    return 0.5;
  }
}

function saveDesktopSplitRatio(): void {
  try {
    localStorage.setItem(DESKTOP_SPLIT_RATIO_KEY, String(desktopSplitRatio));
  } catch {
    // ignore storage errors
  }
}

// 分隔条比例推送合并：同一时刻只飞一个 invoke，中间帧只保留最新
// 比例（旧实现每 rAF 无条件发一个，invoke 排队后 bounds 追着旧
// 比例跑，松手还要等队列排空）。settle 帧不被后续中间帧吞掉：
// 队列里 settle 之后的新帧另起一项顺序发送。
const splitRatioPushQueue: Array<{ ratio: number; settle: boolean }> = [];
let splitRatioPushInFlight = false;
function pushSplitRatioToBackend(ratio: number, settle: boolean): void {
  const last = splitRatioPushQueue[splitRatioPushQueue.length - 1];
  if (last && !last.settle) {
    last.ratio = ratio;
    last.settle = settle;
  } else {
    splitRatioPushQueue.push({ ratio, settle });
  }
  if (splitRatioPushInFlight) return;
  splitRatioPushInFlight = true;
  void (async () => {
    try {
      while (splitRatioPushQueue.length > 0) {
        const next = splitRatioPushQueue.shift()!;
        await invoke("set_split_view", {
          providerId: null,
          uuid: null,
          ratio: next.ratio,
          ratioOnly: true,
          settle: next.settle,
        }).catch(() => {});
      }
    } finally {
      splitRatioPushInFlight = false;
    }
  })();
}

let desktopDrawerOpen = false;

function canShowDesktopDrawer(): boolean {
  return desktopDrawerOpen && window.innerWidth - getDesktopLeftPaneWidth() >= 620;
}

async function setDesktopDrawerOpen(open: boolean): Promise<void> {
  desktopDrawerOpen = open;
  try {
    await invoke<void>("set_desktop_drawer_open", { open });
  } catch {
    // ignore backend errors (e.g. command not yet registered)
  }
  rerenderPreservingScroll();
}

type AccountPresenceState = "online" | "low" | "limited" | "offline" | "unknown";

function resolveAccountPresence(
  state: ManagerSnapshot,
  acc: AccountRecord
): {
  state: AccountPresenceState;
  label: string;
  resetText: string;
} {
  const pageError = findAccountPageError(state, acc);
  if (acc.authState === "logged_out" || Boolean(pageError)) {
    return {
      state: "offline",
      label: pageError ? "异常" : "需重登",
      resetText: "",
    };
  }
  const quotaState = resolveQuotaState(acc);
  const resetText = formatShortResetText(acc.quotaDetail?.planSubtext ?? null);
  if (quotaState.status === "critical") {
    return {
      state: "limited",
      label: quotaState.label || "已限额",
      resetText,
    };
  }
  if (quotaState.status === "low") {
    return {
      state: "low",
      label: quotaState.label || "偏低",
      resetText,
    };
  }
  if (acc.authState === "authenticated") {
    return {
      state: "online",
      label: "在线可聊",
      resetText,
    };
  }
  return {
    state: "unknown",
    label: "待检测",
    resetText,
  };
}

function resolveElementProviderId(el: HTMLElement | null, fallback: ProviderId): ProviderId {
  const pid =
    el?.dataset.providerId ||
    el?.closest<HTMLElement>("[data-provider-id]")?.dataset.providerId;
  return (pid as ProviderId) || fallback;
}
let lastGroupListScroll = 0;
let shouldAnimateModal = false;
let modalOverlayScrollTop = 0;
let groupMemberPickerScrollTop = 0;
let modalCardScrollTop = 0;

function modalOverlayClass(): string {
  return shouldAnimateModal ? "inline-modal animate-in" : "inline-modal";
}
const groupDrafts: Record<string, string> = {};
const groupTargets: Record<string, AccountKey[]> = {};
const groupAutoChannels: Record<string, string[]> = {};
// 每群待引用的消息 id（输入框上方引用条）；发送时交给后端定版快照。
const groupReplyTo: Record<string, string> = {};
const groupAttachedFiles: Record<string, GroupDraftAttachment[]> = {};
const groupAttachErrors: Record<string, string> = {};
let newTopicConfirmGroupId: string | null = null;
type ChatScrollState = {
  scrollTop: number;
  atBottom: boolean;
};
const chatScrollStates: Record<string, ChatScrollState> = {};
const forceChatScrollBottomKeys = new Set<string>();
// 消息视频尺寸缓存（上游 v0.9.8）：loadedmetadata 后记住显示尺寸，
// 重渲染时直接写回 inline 宽高，视频不再先塌陷再撑开、滚动不跳。
// hybrid 无上游的 localPath 媒体缓存，key 用视频 url。
const mediaVideoDimensions = new Map<string, { width: number; height: number }>();

function renderGroupMediaVideoHtml(url: string): string {
  const dim = url ? mediaVideoDimensions.get(url) : undefined;
  const styleAttr = dim ? ` style="width:${dim.width}px;height:${dim.height}px"` : "";
  return `<video class="group-media-video" data-video-key="${escapeHtml(url)}"${styleAttr} src="${escapeHtml(url)}" controls preload="metadata"></video>`;
}
let groupSending = false;
// IME 组合输入保护（上游 v0.7.0）：中文输入法组合中不重渲染，流式快照
// 先收下、组合结束再补渲染，避免 innerHTML 重建把候选/拼音打断。
let imeComposing = false;
let lastCompositionEndMs = 0;
let pendingRenderAfterComposition = false;

function isImeComposingKeyEvent(ev: KeyboardEvent): boolean {
  return (
    ev.isComposing ||
    imeComposing ||
    ev.keyCode === 229 ||
    Date.now() - lastCompositionEndMs < 120
  );
}
// 群聊输入框自适应高（上游 v0.7.0 autoResizeComposerTextarea）：hybrid 原先
// 固定 rows=2 + 手动拖拽，无自适应。上限对齐 CSS max-height 132px；
// border-box 下补回边框高，避免差 2px 出滚动条。手动拖拽的高会在下次
// 输入时被自适应覆盖（上游同）。
function autoResizeComposerTextarea(el: HTMLTextAreaElement | null): void {
  if (!el) return;
  el.style.height = "auto";
  const borderH = el.offsetHeight - el.clientHeight;
  const next = Math.min(Math.max(el.scrollHeight + borderH, 44), 132);
  el.style.height = `${next}px`;
}
let lastRenderedUpdateStage: string | null = null;
const copyingCookies = new Set<string>();
let downloadToast: DownloadNoticeEvent | null = null;
let downloadToastTimer: number | undefined;
let draggingAccountUuid: string | null = null;

function clearDownloadToastTimer(): void {
  if (downloadToastTimer !== undefined) {
    window.clearTimeout(downloadToastTimer);
    downloadToastTimer = undefined;
  }
}

function scheduleDownloadToastDismiss(): void {
  clearDownloadToastTimer();
  if (!downloadToast || downloadToast.status === "started") return;
  downloadToastTimer = window.setTimeout(() => {
    downloadToast = null;
    rerenderPreservingScroll();
  }, 12000);
}

const updateState: {
  checking: boolean;
  installing: boolean;
  result: UpdateCheckResult | null;
  progress: UpdateProgressEvent | null;
  error: string | null;
  outcomeStatus: string | null;
  outcomeMessage: string | null;
  lastCheckedAt: number;
  lastFailedAt: number;
} = {
  checking: false,
  installing: false,
  result: null,
  progress: null,
  error: null,
  outcomeStatus: null,
  outcomeMessage: null,
  lastCheckedAt: 0,
  lastFailedAt: 0,
};

const scrollOffsets: Record<string, number> = {};

function isSameKey(a: AccountKey | null, b: AccountRecord): boolean {
  return Boolean(a && a.providerId === b.providerId && a.uuid === b.uuid);
}

function sameAccountKey(a: AccountKey, b: AccountKey): boolean {
  return a.providerId === b.providerId && a.uuid === b.uuid;
}

function isMobilePlatform(platform: ManagerSnapshot["platform"] | undefined): boolean {
  return platform === "android" || platform === "ios";
}

function syncViewModeFromSnapshot(state: ManagerSnapshot | null): void {
  if (!state) return;
  if (state.activeGroupId) {
    viewMode = "groups";
  } else if (state.activeAccount || state.switchingAccount) {
    viewMode = "provider";
  }
}

function findAccountPageErrorRecord(
  state: ManagerSnapshot | null,
  key: AccountKey
): AccountPageError | null {
  if (!state?.accountErrors) return null;
  return (
    state.accountErrors.find(
      (e) => e.providerId === key.providerId && e.uuid === key.uuid
    ) ?? null
  );
}

function findAccountPageError(
  state: ManagerSnapshot | null,
  key: AccountKey
): string | null {
  const hit = findAccountPageErrorRecord(state, key);
  return hit && hit.message.trim() ? hit.message.trim() : null;
}

// 后端脱敏摘要的展示零件：正文单独给（卡片上要能先截断它），时间/重试
// 拼成尾巴不被挤掉。无摘要返回 null，调用方整行不渲染、不占位。
function accountErrorSummaryParts(
  record: AccountPageError | null
): { text: string; meta: string; full: string } | null {
  const text = record?.summary?.trim();
  if (!record || !text) return null;
  const bits: string[] = [];
  if (
    typeof record.summaryAtMs === "number" &&
    Number.isFinite(record.summaryAtMs) &&
    record.summaryAtMs > 0
  ) {
    bits.push(formatShortTime(record.summaryAtMs));
  }
  const retries =
    typeof record.retries === "number" && Number.isFinite(record.retries)
      ? Math.max(0, Math.floor(record.retries))
      : 0;
  if (retries > 0) bits.push(`已自动重试 ${retries} 次`);
  const meta = bits.join(" · ");
  return { text, meta, full: meta ? `${text} · ${meta}` : text };
}

function isAccountGroupEligible(state: ManagerSnapshot, acc: AccountRecord): boolean {
  const provider = state.providers.find((p) => p.id === acc.providerId);
  if (!provider || !provider.enabled) return false;
  if (acc.authState !== "authenticated") return false;
  if (typeof acc.cookieExpiresAtMs === "number" && acc.cookieExpiresAtMs <= Date.now()) {
    return false;
  }
  if (findAccountPageError(state, acc)) return false;
  return true;
}

function formatShortTime(ms: number): string {
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function formatChatDividerTime(ms: number): string {
  const d = new Date(ms);
  const now = new Date();
  const timeStr = formatShortTime(ms);
  const sameYear = d.getFullYear() === now.getFullYear();
  const todayStart = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  const targetStart = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  const diffDays = Math.round((todayStart - targetStart) / 86_400_000);
  if (diffDays === 0) return timeStr;
  if (diffDays === 1) return `昨天 ${timeStr}`;
  if (sameYear) return `${d.getMonth() + 1}月${d.getDate()}日 ${timeStr}`;
  return `${d.getFullYear()}年${d.getMonth() + 1}月${d.getDate()}日 ${timeStr}`;
}

function shouldShowChatTimeDivider(prevMs: number | null, currMs: number): boolean {
  if (prevMs === null) return true;
  if (currMs - prevMs >= 5 * 60 * 1000) return true;
  const p = new Date(prevMs);
  const c = new Date(currMs);
  return (
    p.getFullYear() !== c.getFullYear() ||
    p.getMonth() !== c.getMonth() ||
    p.getDate() !== c.getDate()
  );
}

function renderUserAvatarHtml(): string {
  return `<div class="chat-user-avatar" aria-hidden="true">${ICON_ME}</div>`;
}

function groupHasNeedsAuth(group: GroupChatRecord): boolean {
  return group.messages.some((m) => m.status === "needs_auth");
}

function isExternalProviderId(providerId: ProviderId): boolean {
  return providerId === "api" || providerId === "cli";
}

/** 已移除/未知平台的休眠记录：数据保留可回滚，但无入口、不可用。 */
function isDormantProviderId(state: ManagerSnapshot, providerId: ProviderId): boolean {
  return (
    !isExternalProviderId(providerId) &&
    !state.providers.some((p) => p.id === providerId)
  );
}

function findAccountRecord(state: ManagerSnapshot, key: AccountKey | null): AccountRecord | undefined {
  if (!key || isExternalProviderId(key.providerId)) return undefined;
  return state.accounts.find((a) => a.providerId === key.providerId && a.uuid === key.uuid);
}

function findExternalAgent(state: ManagerSnapshot, key: AccountKey | null): ExternalAgentRecord | undefined {
  if (!key || !isExternalProviderId(key.providerId)) return undefined;
  return (state.externalAgents ?? []).find((e) => e.id === key.uuid);
}

function resolveMemberMeta(
  state: ManagerSnapshot,
  key: AccountKey
): {
  key: AccountKey;
  isExternal: boolean;
  acc?: AccountRecord;
  ext?: ExternalAgentRecord;
  alias: string;
  providerShort: string;
  loggedOut: boolean;
  dormant: boolean;
  pageError: string | null;
  warm: boolean;
} {
  if (isExternalProviderId(key.providerId)) {
    const ext = findExternalAgent(state, key);
    return {
      key,
      isExternal: true,
      ext,
      alias: ext?.name ?? key.uuid.slice(0, 6),
      providerShort: key.providerId === "api" ? "API" : "CLI",
      loggedOut: !ext,
      dormant: false,
      pageError: null,
      warm: Boolean(ext),
    };
  }
  const acc = findAccountRecord(state, key);
  const pInfo = state.providers.find((p) => p.id === key.providerId);
  const dormant = !pInfo;
  const loggedOut = dormant || !acc || acc.authState === "logged_out";
  return {
    key,
    isExternal: false,
    acc,
    alias: acc?.alias ?? key.uuid.slice(0, 6),
    providerShort: dormant ? "已移除" : pInfo.shortName,
    loggedOut,
    dormant,
    pageError: loggedOut ? null : findAccountPageError(state, key),
    warm: !dormant && state.warmAccounts.some((w) => sameAccountKey(w, key)),
  };
}

function resolveMemberCategory(
  state: ManagerSnapshot,
  key: AccountKey
): { id: string; label: string } {
  if (key.providerId === "api") {
    return { id: "api", label: "OpenAI API" };
  }
  if (key.providerId === "cli") {
    return { id: "cli", label: "本地 CLI" };
  }
  const pInfo = state.providers.find((p) => p.id === key.providerId);
  if (!pInfo) {
    return { id: "dormant", label: "已移除平台" };
  }
  return { id: pInfo.id, label: pInfo.shortName };
}

function groupByMemberCategory<T extends { key: AccountKey }>(
  state: ManagerSnapshot,
  items: T[]
): Array<{ id: string; label: string; items: T[] }> {
  const buckets = new Map<string, { id: string; label: string; items: T[] }>();
  for (const item of items) {
    const cat = resolveMemberCategory(state, item.key);
    let bucket = buckets.get(cat.id);
    if (!bucket) {
      bucket = { ...cat, items: [] };
      buckets.set(cat.id, bucket);
    }
    bucket.items.push(item);
  }
  const orderedIds: string[] = [
    ...state.providers.map((p) => p.id),
    "api",
    "cli",
    "dormant",
  ];
  const result: Array<{ id: string; label: string; items: T[] }> = [];
  for (const id of orderedIds) {
    const b = buckets.get(id);
    if (b && b.items.length > 0) {
      result.push(b);
      buckets.delete(id);
    }
  }
  for (const b of buckets.values()) {
    if (b.items.length > 0) {
      result.push(b);
    }
  }
  return result;
}

function resolveGroupMessageSenderName(state: ManagerSnapshot, msg: GroupChatMessage): string {
  if (msg.sender && isExternalProviderId(msg.sender.providerId)) {
    return findExternalAgent(state, msg.sender)?.name || msg.senderName;
  }
  const acc = findAccountRecord(state, msg.sender);
  return acc?.alias || msg.senderName;
}

// 引用摘要：压成一行再靠 CSS 截断，长回复/多行代码都不会撑爆气泡与引用条。
function groupQuoteSummaryText(text: string): string {
  return text.replace(/\s+/g, " ").trim().slice(0, 240);
}

// 媒体标注摘要（只数 kind 与名字，绝不带 media.url）：纯图/视频
// 回复正文为空时，引用条/气泡靠它说明引的是什么。
function groupMediaLabelsSummary(labels: GroupMediaLabel[]): string {
  const parts: string[] = [];
  for (const [kind, word] of [
    ["image", "图片"],
    ["video", "视频"],
    ["file", "文件"],
  ] as const) {
    const items = labels.filter((l) => l.kind === kind);
    if (items.length === 0) continue;
    const names = items
      .map((l) => l.name?.trim())
      .filter((n): n is string => Boolean(n))
      .map((n) => `「${n}」`);
    parts.push(
      names.length > 0 ? `${word}×${items.length}（${names.join("、")}）` : `${word}×${items.length}`
    );
  }
  return parts.join("、");
}

function groupMessageMediaLabels(msg: GroupChatMessage): GroupMediaLabel[] {
  return (msg.media ?? []).map((m) => ({ kind: m.kind, mimeType: m.mimeType, name: m.name }));
}

/** 可引用：有正文，或纯媒体（有媒体标注）。 */
function groupMessageQuotable(msg: GroupChatMessage): boolean {
  return Boolean(msg.content.trim()) || (msg.media ?? []).length > 0;
}

// magic-bytes MIME 判定（与后端 mime_sniff 同口径的精简版）：
// file.type 缺失/octet-stream/明显不符时以文件头为准，
// octet-stream 的真图片不再当普通 file。SVG 只认根元素，
// HTML 内嵌 <svg> 不误判。
function sniffMimeFromBytes(bytes: Uint8Array): string | null {
  const starts = (...sig: number[]) => sig.every((b, i) => bytes[i] === b);
  const ascii = (from: number, to: number) =>
    String.fromCharCode(...bytes.slice(from, to));
  if (starts(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)) return "image/png";
  if (starts(0xff, 0xd8, 0xff)) return "image/jpeg";
  if (ascii(0, 6) === "GIF87a" || ascii(0, 6) === "GIF89a") return "image/gif";
  if (bytes.length >= 12 && ascii(0, 4) === "RIFF") {
    const form = ascii(8, 12);
    if (form === "WEBP") return "image/webp";
    if (form === "WAVE") return "audio/wav";
    if (form === "AVI ") return "video/x-msvideo";
    return null;
  }
  if (bytes.length >= 12 && ascii(4, 8) === "ftyp") {
    const brand = ascii(8, 12);
    if (brand === "qt  ") return "video/quicktime";
    if (brand === "M4A " || brand === "M4B " || brand === "M4P ") return "audio/mp4";
    if (brand === "M4V " || brand === "M4VH" || brand === "M4VP") return "video/x-m4v";
    if (brand === "avif" || brand === "avis") return "image/avif";
    if (["heic", "heix", "hevc", "hevx"].includes(brand)) return "image/heic";
    if (["heif", "mif1", "mif2", "msf1"].includes(brand)) return "image/heif";
    if (brand.startsWith("3gp")) return "video/3gpp";
    if (brand.startsWith("3g2")) return "video/3gpp2";
    if (
      ["isom", "iso2", "iso3", "iso4", "iso5", "iso6", "avc1", "mp41", "mp42", "dash"].includes(
        brand
      )
    ) {
      return "video/mp4";
    }
    return null;
  }
  if (starts(0x1a, 0x45, 0xdf, 0xa3)) return "video/webm";
  if (ascii(0, 3) === "ID3" || starts(0xff, 0xfb) || starts(0xff, 0xf3)) return "audio/mpeg";
  if (ascii(0, 4) === "fLaC") return "audio/flac";
  if (ascii(0, 4) === "OggS") return "application/ogg";
  if (ascii(0, 5) === "%PDF-") return "application/pdf";
  if (starts(0x50, 0x4b, 0x03, 0x04)) return "application/zip";
  if (starts(0x1f, 0x8b)) return "application/gzip";
  // SVG：跳过 BOM/XML 声明/注释/DOCTYPE 后根标签必须是 svg。
  const head = new TextDecoder("utf-8", { fatal: false })
    .decode(bytes.slice(0, 1024))
    .replace(/^\uFEFF/, "")
    .trimStart();
  let rest = head;
  for (;;) {
    if (rest.startsWith("<?")) {
      const end = rest.indexOf("?>");
      if (end < 0) return null;
      rest = rest.slice(end + 2).trimStart();
    } else if (rest.startsWith("<!--")) {
      const end = rest.indexOf("-->");
      if (end < 0) return null;
      rest = rest.slice(end + 3).trimStart();
    } else if (/^<!doctype/i.test(rest)) {
      const end = rest.indexOf(">");
      if (end < 0) return null;
      rest = rest.slice(end + 1).trimStart();
    } else {
      break;
    }
  }
  if (/^<svg[\s>/]/i.test(rest) || /^<svg\/>/i.test(rest)) return "image/svg+xml";
  return null;
}

async function resolveFileMime(file: File): Promise<string> {
  const declared = (file.type || "").split(";")[0].trim().toLowerCase();
  let sniffed: string | null = null;
  try {
    const head = new Uint8Array(await file.slice(0, 1024).arrayBuffer());
    sniffed = sniffMimeFromBytes(head);
  } catch {
    sniffed = null;
  }
  if (!sniffed) return declared || "application/octet-stream";
  if (
    !declared ||
    declared === "application/octet-stream" ||
    declared === "binary/octet-stream"
  ) {
    return sniffed;
  }
  if (declared === sniffed) return declared;
  // zip 容器分不出 docx/xlsx，具体的 OOXML 声明优先。
  if (
    sniffed === "application/zip" &&
    (declared.includes("wordprocessingml") ||
      declared.includes("spreadsheetml") ||
      declared.includes("presentationml"))
  ) {
    return declared;
  }
  // 明显不符：以文件头为准。
  return sniffed;
}

function groupQuoteDisplayName(
  state: ManagerSnapshot,
  quote: { sender?: AccountKey | null; senderName: string; role: string }
): string {
  if (quote.role === "user") return "我";
  if (quote.sender) {
    return (
      resolveGroupMessageSenderName(state, {
        sender: quote.sender,
        senderName: quote.senderName,
      } as GroupChatMessage) || quote.senderName
    );
  }
  return quote.senderName || "成员";
}

// 头像优先级：用户自定义 > 平台同步来的 > 无（显示首字母）
function resolveAccountAvatarUrl(acc: AccountRecord | undefined): string | null {
  if (!acc) return null;
  return acc.customAvatarUrl || acc.avatarUrl || null;
}

const VIDEO_AVATAR_MARKER_PREFIX = "maam-video-avatar:";
const MAX_MP4_AVATAR_BYTES = 3 * 1024 * 1024;
const videoAvatarCache = new Map<
  string,
  { marker: string; url?: string; loading?: Promise<string | null> }
>();

function isVideoAvatarUrl(url: string | null | undefined): boolean {
  return Boolean(
    url &&
      (url.startsWith("data:video/mp4;base64,") ||
        url.startsWith(VIDEO_AVATAR_MARKER_PREFIX))
  );
}

// 静态场景（置顶条等）优先级：单独上传的静态图 > 旧的静态自定义
// 头像（Hark/Today 单头像）> 平台同步头像 > 无（首字母）。
// 自定义是 MP4 时不拿平台图冒充自定义静态图——没传静态图就只是回退。
function resolveStillAvatarUrl(acc: AccountRecord | undefined): string | null {
  if (!acc) return null;
  if (acc.customStillAvatarUrl) return acc.customStillAvatarUrl;
  if (acc.customAvatarUrl && !isVideoAvatarUrl(acc.customAvatarUrl)) {
    return acc.customAvatarUrl;
  }
  return acc.avatarUrl || null;
}

function videoAvatarIdentity(url: string): string {
  if (url.startsWith(VIDEO_AVATAR_MARKER_PREFIX)) return url;
  let hash = 2166136261;
  const step = Math.max(1, Math.floor(url.length / 4096));
  for (let i = 0; i < url.length; i += step) {
    hash ^= url.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return `${VIDEO_AVATAR_MARKER_PREFIX}${url.length}:${(hash >>> 0).toString(16)}`;
}

// site 是出现位置的稳定上下文（左栏 account、预览 preview、群消息
// group-msg:<群id>:<消息id> 等），与账号拼成全局唯一键：同一账号在一页
// 出现几十次时 collect/restore 的 Map 不会互相覆盖，重渲染后各节点对回
// 原位、不从头播。键里不要用下标/随机数（删除修剪会漂）。
function renderVideoAvatarElement(acc: AccountRecord, site: string, autoplay = true): string {
  const marker = videoAvatarIdentity(acc.customAvatarUrl ?? "");
  const cacheKey = `${acc.providerId}:${acc.uuid}`;
  const cached = videoAvatarCache.get(cacheKey);
  const src = cached?.marker === marker ? cached.url : undefined;
  return `<video class="avatar-video" data-avatar-video-key="${escapeHtml(site)}:${escapeHtml(cacheKey)}" data-avatar-video-marker="${escapeHtml(marker)}" data-avatar-provider-id="${escapeHtml(acc.providerId)}" data-avatar-uuid="${escapeHtml(acc.uuid)}"${src ? ` src="${escapeHtml(src)}"` : ""} muted loop${autoplay ? " autoplay" : ""} playsinline preload="auto" aria-hidden="true" draggable="false"></video>`;
}

function renderVideoAvatarHtml(
  acc: AccountRecord,
  site: "account" | "preview",
  extraClass = ""
): string {
  return `<div class="avatar has-photo ${escapeHtml(extraClass)}">${renderVideoAvatarElement(acc, site)}</div>`;
}

// 群聊等一页多份的位置（.avatar-video-wrap 内）由 IntersectionObserver
// 管播放：离屏暂停、可见再播，避免几十个视频同时解码（Blob 本身只取一份，
// 见 videoAvatarCache）。左栏/预览不在 wrap 内，行为不变。
const avatarVideoObserver =
  typeof IntersectionObserver !== "undefined"
    ? new IntersectionObserver(
        (entries) => {
          entries.forEach((entry) => {
            const video = entry.target as HTMLVideoElement;
            video.dataset.avatarVisible = entry.isIntersecting ? "1" : "0";
            syncAvatarVideoPlayback(video);
          });
        },
        { rootMargin: "80px" }
      )
    : null;

function isManagedAvatarVideo(video: HTMLVideoElement): boolean {
  return Boolean(video.closest(".avatar-video-wrap"));
}

function syncAvatarVideoPlayback(video: HTMLVideoElement): void {
  if (
    document.hidden ||
    (isManagedAvatarVideo(video) &&
      avatarVideoObserver &&
      video.dataset.avatarVisible !== "1")
  ) {
    video.pause();
    return;
  }
  if (video.getAttribute("src")) void video.play().catch(() => {});
}

function dataUrlToBlobUrl(dataUrl: string): string {
  const comma = dataUrl.indexOf(",");
  if (comma < 0) throw new Error("动态头像数据无效");
  const binary = atob(dataUrl.slice(comma + 1));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return URL.createObjectURL(new Blob([bytes], { type: "video/mp4" }));
}

function hydrateAvatarVideos(root: ParentNode = document): void {
  root.querySelectorAll<HTMLVideoElement>("video.avatar-video[data-avatar-video-marker]").forEach((video) => {
    video.muted = true;
    if (isManagedAvatarVideo(video)) {
      // 有底图/首字母垫着：视频能播了才显形，解码失败就摘掉露回退，不留空白圈。
      if (!video.dataset.avatarWired) {
        video.dataset.avatarWired = "1";
        video.addEventListener("loadeddata", () => video.classList.add("is-ready"));
        video.addEventListener("error", () => video.remove(), { once: true });
      }
      if (video.readyState >= 2) video.classList.add("is-ready");
      // 重渲染换了位置也重新观察，拿一次新鲜的可见性回调。
      avatarVideoObserver?.unobserve(video);
      avatarVideoObserver?.observe(video);
    }
    if (video.getAttribute("src")) {
      syncAvatarVideoPlayback(video);
      return;
    }
    const providerId = video.dataset.avatarProviderId;
    const uuid = video.dataset.avatarUuid;
    const marker = video.dataset.avatarVideoMarker;
    if (!providerId || !uuid || !marker) return;
    const cacheKey = `${providerId}:${uuid}`;
    let entry = videoAvatarCache.get(cacheKey);
    if (entry && entry.marker !== marker) {
      if (entry.url) URL.revokeObjectURL(entry.url);
      videoAvatarCache.delete(cacheKey);
      entry = undefined;
    }
    if (entry?.url) {
      video.src = entry.url;
      syncAvatarVideoPlayback(video);
      return;
    }
    if (!entry) {
      const loading = invoke<string | null>("get_custom_avatar_video", {
        providerId,
        uuid,
      })
        .then((dataUrl) => {
          if (!dataUrl || !dataUrl.startsWith("data:video/mp4;base64,")) return null;
          const url = dataUrlToBlobUrl(dataUrl);
          const current = videoAvatarCache.get(cacheKey);
          if (current?.marker === marker) current.url = url;
          return url;
        })
        .catch(() => null);
      entry = { marker, loading };
      videoAvatarCache.set(cacheKey, entry);
    }
    void entry.loading?.then((url) => {
      if (!video.isConnected) return;
      if (video.dataset.avatarVideoMarker !== marker) return;
      if (!url) {
        // MP4 取不到：多份位置摘掉视频露底图/首字母；左栏/预览保持原样。
        if (isManagedAvatarVideo(video)) video.remove();
        return;
      }
      if (!video.getAttribute("src")) video.src = url;
      syncAvatarVideoPlayback(video);
    });
  });
}

function collectAvatarVideos(root: HTMLElement): Map<string, HTMLVideoElement> {
  const preserved = new Map<string, HTMLVideoElement>();
  root.querySelectorAll<HTMLVideoElement>("video.avatar-video[data-avatar-video-key]").forEach((video) => {
    const key = video.dataset.avatarVideoKey;
    const marker = video.dataset.avatarVideoMarker;
    if (key && marker) preserved.set(`${key}|${marker}`, video);
  });
  return preserved;
}

function restoreAvatarVideos(preserved: Map<string, HTMLVideoElement>): void {
  document.querySelectorAll<HTMLVideoElement>("video.avatar-video[data-avatar-video-key]").forEach((placeholder) => {
    const key = placeholder.dataset.avatarVideoKey;
    const marker = placeholder.dataset.avatarVideoMarker;
    const old = key && marker ? preserved.get(`${key}|${marker}`) : undefined;
    if (old && old !== placeholder) {
      placeholder.replaceWith(old);
      old.muted = true;
      syncAvatarVideoPlayback(old);
    }
  });
  hydrateAvatarVideos();
}

function renderMemberAvatarNode(
  _state: ManagerSnapshot,
  acc: AccountRecord | undefined,
  fallbackName: string,
  extraClass = "",
  externalKind?: ExternalAgentKind,
  videoSite?: string
): string {
  if (externalKind) {
    const extCls = externalKind === "openai_api" ? "ext-api" : "ext-cli";
    const badge = externalKind === "openai_api" ? "API" : "CLI";
    return `<div class="avatar ${extCls} ${escapeHtml(extraClass)}">${badge}</div>`;
  }
  const photoUrl = resolveStillAvatarUrl(acc);
  // 传了稳定上下文键的位置（群列表/成员选择/角色/气泡/单聊头等）用 MP4
  // 动态头像：平台图或首字母垫底，视频就绪才盖上，取不到/解码失败露回退；
  // 离屏由 IntersectionObserver 暂停。没传键的位置保持静态回退。
  if (acc && videoSite && isVideoAvatarUrl(acc.customAvatarUrl)) {
    const initial =
      Array.from((acc.alias || fallbackName).trim())[0]?.toUpperCase() || "#";
    const fallback = photoUrl
      ? `<img src="${escapeHtml(photoUrl)}" class="avatar-photo" alt="" draggable="false" />`
      : escapeHtml(initial);
    return `<div class="avatar ${photoUrl ? "has-photo" : isDormantProviderId(_state, acc.providerId) ? "custom" : acc.providerId} avatar-video-wrap ${escapeHtml(extraClass)}">${fallback}${renderVideoAvatarElement(acc, videoSite, false)}</div>`;
  }
  if (photoUrl) {
    return `<div class="avatar has-photo ${escapeHtml(extraClass)}"><img src="${escapeHtml(photoUrl)}" class="avatar-photo" alt="" draggable="false" /></div>`;
  }
  const cls = acc && !isDormantProviderId(_state, acc.providerId) ? acc.providerId : "custom";
  const initial = Array.from((acc?.alias || fallbackName).trim())[0]?.toUpperCase() || "#";
  return `<div class="avatar ${cls} ${escapeHtml(extraClass)}">${escapeHtml(initial)}</div>`;
}

function effectiveSwitchingKey(state: ManagerSnapshot): AccountKey | null {
  return state.switchingAccount ?? optimisticSwitching;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderProviderLogo(provider: ProviderInfo, extraClass = ""): string {
  const cfg = PROVIDER_LOGOS[provider.id];
  if (cfg) {
    const cls = `${extraClass} ${cfg.fullBleed ? "full-bleed" : ""} ${cfg.monoDark ? "mono-dark-logo" : ""}`.trim();
    return `<img src="${cfg.src}" alt="${escapeHtml(provider.shortName)}" class="${cls}" draggable="false" />`;
  }
  const initial = Array.from(provider.shortName.trim())[0]?.toUpperCase() || "A";
  return `<span class="group-provider-tag ${escapeHtml(extraClass)}">${escapeHtml(initial)}</span>`;
}

function renderCategoryIcon(
  state: ManagerSnapshot,
  cat: { id: string; label: string }
): string {
  if (cat.id === "api") {
    return `<span class="cat-ext-icon ext-api" aria-hidden="true">API</span>`;
  }
  if (cat.id === "cli") {
    return `<span class="cat-ext-icon ext-cli" aria-hidden="true">&gt;_</span>`;
  }
  const provider = state.providers.find((p) => p.id === cat.id);
  if (provider) {
    return renderProviderLogo(provider, "cat-logo-img");
  }
  const initial = Array.from(cat.label.trim())[0]?.toUpperCase() || "A";
  return `<span class="group-provider-tag">${escapeHtml(initial)}</span>`;
}

function computeAvatarText(acc: AccountRecord): string {
  if (acc.autoAlias) {
    return "@";
  }
  const clean = acc.alias.trim();
  const first = Array.from(clean)[0];
  return first ? first.toUpperCase() : "#";
}

// 自定义头像压图：canvas 缩到最长边 256px、JPEG 0.85，逐档降质/
// 缩小直到 ≤50KB（配置 JSON 里只存压过的小图）；图片与视频首帧共用。
function encodeAvatarSourceToDataUrl(
  source: CanvasImageSource,
  sourceWidth: number,
  sourceHeight: number
): string {
  const encode = (maxSide: number, quality: number): string => {
    const scale = Math.min(1, maxSide / Math.max(sourceWidth, sourceHeight));
    const w = Math.max(1, Math.round(sourceWidth * scale));
    const h = Math.max(1, Math.round(sourceHeight * scale));
    const canvas = document.createElement("canvas");
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext("2d");
    if (!ctx) throw new Error("无法处理图片");
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, w, h);
    ctx.drawImage(source, 0, 0, w, h);
    return canvas.toDataURL("image/jpeg", quality);
  };
  for (const maxSide of [256, 192, 128]) {
    for (const quality of [0.85, 0.7, 0.55, 0.4]) {
      const out = encode(maxSide, quality);
      if (out.length <= 50_000) return out;
    }
  }
  return encode(128, 0.4);
}

async function downscaleAvatarImageToDataUrl(file: File): Promise<string> {
  const dataUrl = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(typeof reader.result === "string" ? reader.result : "");
    reader.onerror = () => reject(new Error("读取图片失败"));
    reader.readAsDataURL(file);
  });
  if (!dataUrl.startsWith("data:image/")) throw new Error("不是有效的图片文件");
  const img = await new Promise<HTMLImageElement>((resolve, reject) => {
    const image = new Image();
    image.onload = () => resolve(image);
    image.onerror = () => reject(new Error("图片无法解码"));
    image.src = dataUrl;
  });
  return encodeAvatarSourceToDataUrl(img, img.naturalWidth, img.naturalHeight);
}

// 静态头像传视频：本地解码取首帧截成静态图，走同一套压图落盘。
// 只在本机处理，视频本体不保存、不进同步包。
async function extractVideoFirstFrameToDataUrl(file: File): Promise<string> {
  const objectUrl = URL.createObjectURL(file);
  try {
    const video = document.createElement("video");
    video.muted = true;
    video.playsInline = true;
    video.preload = "auto";
    await new Promise<void>((resolve, reject) => {
      const timer = window.setTimeout(
        () => reject(new Error("视频解码超时，取不到首帧，请换一个可正常播放的 MP4 / WebM 文件")),
        15_000
      );
      const done = (fn: () => void) => () => {
        window.clearTimeout(timer);
        fn();
      };
      video.onerror = done(() =>
        reject(new Error("视频无法解码，取不到首帧，请换一个可正常播放的 MP4 / WebM 文件"))
      );
      video.onloadedmetadata = () => {
        if (!(video.videoWidth > 0 && video.videoHeight > 0)) {
          done(() => reject(new Error("视频没有可用的画面轨道，取不到首帧")))();
          return;
        }
        // seek 到开头确保首帧已解码呈现，再截帧（个别文件 loadeddata
        // 时画布还是黑的）。
        video.onseeked = done(resolve);
        try {
          video.currentTime = 0;
        } catch {
          done(resolve)();
        }
      };
      video.src = objectUrl;
    });
    if (!(video.videoWidth > 0 && video.videoHeight > 0)) {
      throw new Error("视频没有可用的画面轨道，取不到首帧");
    }
    return encodeAvatarSourceToDataUrl(video, video.videoWidth, video.videoHeight);
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}

async function readMp4AvatarToDataUrl(file: File): Promise<string> {
  if (file.size > MAX_MP4_AVATAR_BYTES) {
    throw new Error("MP4 动态头像不能超过 3MB");
  }
  const objectUrl = URL.createObjectURL(file);
  try {
    await new Promise<void>((resolve, reject) => {
      const video = document.createElement("video");
      const timer = window.setTimeout(() => reject(new Error("MP4 无法读取或解码超时")), 10_000);
      video.muted = true;
      video.playsInline = true;
      video.preload = "metadata";
      video.onloadedmetadata = () => {
        window.clearTimeout(timer);
        if (video.videoWidth > 0 && video.videoHeight > 0 && Number.isFinite(video.duration) && video.duration > 0) {
          resolve();
        } else {
          reject(new Error("MP4 没有可播放的视频轨道"));
        }
      };
      video.onerror = () => {
        window.clearTimeout(timer);
        reject(new Error("MP4 无法解码，请换一个可正常播放的文件"));
      };
      video.src = objectUrl;
    });
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
  const dataUrl = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(typeof reader.result === "string" ? reader.result : "");
    reader.onerror = () => reject(new Error("读取 MP4 失败"));
    reader.readAsDataURL(file);
  });
  const comma = dataUrl.indexOf(",");
  if (comma < 0) throw new Error("MP4 读取失败");
  return `data:video/mp4;base64,${dataUrl.slice(comma + 1)}`;
}

function splitQuotaValue(raw: string): { main: string; note: string | null } {
  const m = raw.trim().match(/^(.*?)\s*[（(]([^）)]+)[）)]\s*$/);
  if (m && m[1].trim()) {
    return { main: m[1].trim(), note: m[2].trim() };
  }
  return { main: raw.trim(), note: null };
}

type QuotaStatus = "normal" | "extra" | "low" | "critical";

function resolveQuotaState(acc: AccountRecord): {
  status: QuotaStatus;
  label: string;
  extraDepleted: boolean;
} {
  if (acc.quotaDetail) {
    const d = acc.quotaDetail;
    const planUsed = d.planUsedPercent;
    const planVal = d.planValue || "";
    const planDepleted =
      (planUsed !== null && planUsed >= 100) ||
      planVal.includes("用尽") ||
      planVal.includes("DEPLETED");
    const planLow =
      !planDepleted &&
      ((planUsed !== null && planUsed >= 85) ||
        planVal.includes("偏低") ||
        planVal.includes("LOW"));
    const hasExtra = Boolean(
      d.extraLabel || d.extraValue || d.extraUsedPercent !== null
    );
    const extraUsed = d.extraUsedPercent;
    const extraVal = d.extraValue || "";
    const extraDepleted =
      hasExtra &&
      ((extraUsed !== null && extraUsed >= 100) ||
        extraVal.includes("用尽") ||
        extraVal.includes("耗尽") ||
        extraVal.includes("DEPLETED") ||
        /剩余\s*0(\s|个|口|$)/.test(extraVal));
    const extraLow =
      hasExtra &&
      !extraDepleted &&
      ((extraUsed !== null && extraUsed >= 85) ||
        extraVal.includes("偏低") ||
        extraVal.includes("LOW"));
    const extraIsCap = Boolean(d.extraLabel && /月|周|monthly|weekly/i.test(d.extraLabel));

    if (extraIsCap) {
      if (planDepleted) {
        return { status: "critical", label: "已满", extraDepleted };
      }
      if (extraDepleted) {
        return { status: "critical", label: "已满", extraDepleted };
      }
      if (planLow || extraLow) {
        return { status: "low", label: "偏低", extraDepleted };
      }
      return { status: "normal", label: "", extraDepleted };
    }

    if (planDepleted) {
      if (!hasExtra || extraDepleted) {
        return { status: "critical", label: "用尽", extraDepleted };
      }
      if (extraLow) {
        return { status: "low", label: "偏低", extraDepleted };
      }
      return { status: "extra", label: "用额外", extraDepleted };
    }
    if (planLow) {
      if (!hasExtra || extraDepleted) {
        return { status: "low", label: "偏低", extraDepleted };
      }
      return { status: "normal", label: "", extraDepleted };
    }
    return { status: "normal", label: "", extraDepleted };
  }

  if (acc.quotaPercent === 0 || Boolean(acc.quotaText?.includes("用尽"))) {
    return { status: "critical", label: "用尽", extraDepleted: false };
  }
  if (
    (typeof acc.quotaPercent === "number" && acc.quotaPercent <= 15) ||
    Boolean(acc.quotaText?.includes("偏低"))
  ) {
    return { status: "low", label: "偏低", extraDepleted: false };
  }
  return { status: "normal", label: "", extraDepleted: false };
}

function scoreAccountAvailability(
  acc: AccountRecord,
  pageError?: string | null
): {
  tier: number;
  score: number;
  available: boolean;
} {
  if (acc.authState === "logged_out" || pageError) {
    return { tier: 0, score: -1, available: false };
  }
  const q = resolveQuotaState(acc);
  if (q.status === "critical") {
    return { tier: 1, score: 0, available: false };
  }
  const d = acc.quotaDetail;
  if (d) {
    if (d.planUsedPercent === null && /无限|UNLIMITED/i.test(d.planValue)) {
      return { tier: 6, score: 100, available: true };
    }
    const extraIsCap = Boolean(d.extraLabel && /月|周|monthly|weekly/i.test(d.extraLabel));
    if (q.status === "extra") {
      const extraRem =
        typeof d.extraUsedPercent === "number" ? Math.max(0, 100 - d.extraUsedPercent) : 50;
      return { tier: 2, score: 200 + extraRem, available: true };
    }
    let rem =
      typeof d.planUsedPercent === "number"
        ? Math.max(0, 100 - d.planUsedPercent)
        : typeof acc.quotaPercent === "number"
          ? acc.quotaPercent
          : 50;
    if (extraIsCap && typeof d.extraUsedPercent === "number") {
      rem = Math.min(rem, Math.max(0, 100 - d.extraUsedPercent));
    }
    return { tier: q.status === "low" ? 3 : 5, score: rem, available: true };
  }
  if (typeof acc.quotaPercent === "number") {
    return { tier: q.status === "low" ? 3 : 5, score: acc.quotaPercent, available: true };
  }
  if (acc.authState === "authenticated") {
    return { tier: 4, score: 50, available: true };
  }
  return { tier: 2, score: 50, available: true };
}

function compareAccountAvailability(
  a: AccountRecord,
  b: AccountRecord,
  state?: ManagerSnapshot | null
): number {
  const sa = scoreAccountAvailability(a, state ? findAccountPageError(state, a) : null);
  const sb = scoreAccountAvailability(b, state ? findAccountPageError(state, b) : null);
  if (sb.tier !== sa.tier) return sb.tier - sa.tier;
  return sb.score - sa.score;
}

function formatShortResetText(raw: string | null): string {
  const clean = (raw ?? "").trim();
  if (!clean) return "";
  const m = clean.match(/^(?:每周限额将在|周限额重置时间[:：]?|将在)\s*(.+?)\s*$/);
  if (m && m[1]) {
    const inner = m[1].trim();
    return inner.endsWith("重置") ? inner : `${inner}重置`;
  }
  return clean;
}

function formatShortExtraText(
  detail: QuotaDetail,
  extraDepleted: boolean
): string | null {
  if (
    !detail.extraLabel &&
    !detail.extraValue &&
    detail.extraUsedPercent === null
  ) {
    return null;
  }
  const prefix = detail.extraLabel && /月|周|monthly|weekly/i.test(detail.extraLabel) ? (/周|weekly/i.test(detail.extraLabel) ? "周" : "月") : "额外";
  if (extraDepleted) {
    return `${prefix} 100% · 已耗尽`;
  }
  const parsed = splitQuotaValue(detail.extraValue ?? "");
  const pctPart =
    typeof detail.extraUsedPercent === "number"
      ? `${detail.extraUsedPercent}%`
      : parsed.main.replace(/^已使用\s*/, "").trim();
  const notePart = parsed.note
    ? parsed.note
        .replace(/^剩余\s*/, "余 ")
        .replace(/个?口令$/, "")
        .replace(/\s*tokens?$/i, "")
        .trim()
    : "";
  if (pctPart && notePart) {
    return `${prefix} ${pctPart} · ${notePart}`;
  }
  if (notePart) {
    return `${prefix} · ${notePart}`;
  }
  if (pctPart) {
    return `${prefix} ${pctPart}`;
  }
  return detail.extraLabel ?? "额外额度";
}

type CookieExpiryTone = "normal" | "warn" | "critical" | "expired" | "session";

interface CookieExpiryDisplay {
  tone: CookieExpiryTone;
  shortText: string;
  detailText: string;
  tooltip: string;
}

function formatLocalDateTime(ms: number): string {
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function formatCookieExpiry(
  acc: AccountRecord,
  warningOnly = false
): CookieExpiryDisplay | null {
  if (acc.authState === "logged_out") return null;

  if (typeof acc.cookieExpiresAtMs === "number") {
    const diffMs = acc.cookieExpiresAtMs - Date.now();
    // 紧凑卡片只把 Cookie 当临期预警：剩 7 天以上不占一行，
    // 账号设置详情仍可查看完整到期时间。
    if (warningOnly && diffMs > 7 * 86_400_000) return null;
    const absStr = formatLocalDateTime(acc.cookieExpiresAtMs);
    if (diffMs <= 0) {
      return {
        tone: "expired",
        shortText: "Cookie 已过期",
        detailText: `Cookie 已于 ${absStr} 过期（需重新登录或刷新）`,
        tooltip: `Cookie 过期时间：${absStr}`,
      };
    }

    const days = Math.floor(diffMs / 86_400_000);
    const hours = Math.floor((diffMs % 86_400_000) / 3_600_000);
    const mins = Math.max(1, Math.floor((diffMs % 3_600_000) / 60_000));

    const shortText =
      days >= 365
        ? `Cookie 约 ${(days / 365).toFixed(1).replace(/\.0$/, "")} 年`
        : days >= 1
          ? `Cookie 剩 ${days} 天`
          : hours >= 1
            ? `Cookie 剩 ${hours} 小时`
            : `Cookie 剩 ${mins} 分钟`;

    const fullRem =
      days >= 1 && hours > 0
        ? `${days} 天 ${hours} 小时`
        : days >= 1
          ? `${days} 天`
          : hours >= 1
            ? `${hours} 小时 ${mins} 分钟`
            : `${mins} 分钟`;

    const tone: CookieExpiryTone =
      diffMs <= 24 * 3_600_000
        ? "critical"
        : diffMs <= 7 * 86_400_000
          ? "warn"
          : "normal";

    return {
      tone,
      shortText,
      detailText: `Cookie 有效期至 ${absStr}（剩余 ${fullRem}）`,
      tooltip: `Cookie 有效期至 ${absStr}`,
    };
  }

  if (acc.cookieSessionOnly) {
    return {
      tone: "session",
      shortText: "仅本次会话有效",
      detailText: "会话级 Cookie（关闭应用后可能需重新登录）",
      tooltip: "浏览器会话级 Cookie，未设置固定过期时间",
    };
  }

  return null;
}

function renderQuotaDetailPanel(
  detail: QuotaDetail,
  status: QuotaStatus,
  extraDepleted: boolean
): string {
  const shortVal =
    typeof detail.planUsedPercent === "number"
      ? `${detail.planUsedPercent}%`
      : splitQuotaValue(detail.planValue).main;
  const clamped =
    typeof detail.planUsedPercent === "number"
      ? Math.max(0, Math.min(100, detail.planUsedPercent))
      : null;
  const barHtml =
    clamped !== null
      ? `<div class="quota-bar-track ${status}"><div class="quota-bar-fill ${status} ${clamped > 0 ? "has-fill" : ""} qw-${clamped}"></div></div>`
      : `<div class="quota-compact-spacer"></div>`;

  const rawReset = detail.planSubtext ?? "";
  const shortReset = formatShortResetText(rawReset);
  const shortExtra = formatShortExtraText(detail, extraDepleted);
  const fullExtraTitle = [
    detail.extraLabel,
    detail.extraValue,
    detail.extraSubtext,
  ]
    .filter(Boolean)
    .join(" · ");

  const metaHtml =
    shortReset || shortExtra
      ? `
        <div class="quota-compact-meta">
          <span class="quota-sub-text" title="${escapeHtml(rawReset)}">${escapeHtml(shortReset)}</span>
          ${shortExtra ? `<span class="quota-extra-pill ${status}" title="${escapeHtml(fullExtraTitle)}">${escapeHtml(shortExtra)}</span>` : ""}
        </div>
      `
      : "";

  return `
    <div class="quota-compact-main">
      <span class="quota-plan-label ${status}">${escapeHtml(detail.planLabel)}</span>
      ${barHtml}
      <span class="quota-val ${status}">${escapeHtml(shortVal)}</span>
    </div>
    ${metaHtml}
  `;
}

// 滚动追踪（上游 v0.6.0+v0.6.2，适配 hybrid 现有 save/restore）：区分程序
// 滚动与用户滚动——只有用户真的滚过（wheel/触摸/按下后 scroll）才更新保存
// 位置，程序恢复/内容变高触发的 scroll 不再把位置冲掉；图片/视频加载完
// 按保存状态校正。hybrid 无上游的媒体尺寸缓存（computeMediaImgDisplaySize
// 等），故只搬校正本身。atBottom 阈值 64→96px。
function setChatScrollTopProgrammatically(
  msgEl: HTMLElement,
  targetTop: number,
  atBottom: boolean
): void {
  const key = msgEl.dataset.chatScrollKey;
  delete msgEl.dataset.userInteracted;
  msgEl.scrollTop = targetTop;
  msgEl.dataset.progScrollExpected = String(msgEl.scrollTop);
  if (key && msgEl.clientHeight > 0) {
    chatScrollStates[key] = {
      scrollTop: atBottom ? msgEl.scrollTop : targetTop,
      atBottom,
    };
  }
}

function reconcileChatScrollAfterMediaLoad(mediaEl: HTMLElement): void {
  const msgEl = mediaEl.closest<HTMLElement>(".group-messages[data-chat-scroll-key]");
  if (!msgEl || msgEl.clientHeight <= 0) return;
  const key = msgEl.dataset.chatScrollKey;
  if (!key) return;
  const saved = chatScrollStates[key];
  const forceBottom = forceChatScrollBottomKeys.has(key);
  if (forceBottom || !saved || saved.atBottom) {
    setChatScrollTopProgrammatically(msgEl, msgEl.scrollHeight, true);
  } else if (msgEl.dataset.userScrolled !== "1") {
    setChatScrollTopProgrammatically(msgEl, saved.scrollTop, false);
  }
}

function bindChatMessageScrollTracking(): void {
  document.querySelectorAll<HTMLElement>(".group-messages[data-chat-scroll-key]").forEach((msgEl) => {
    const key = msgEl.dataset.chatScrollKey;
    if (!key || msgEl.dataset.scrollTrackingBound === "1") return;
    msgEl.dataset.scrollTrackingBound = "1";
    const markUserIntent = () => {
      msgEl.dataset.userInteracted = "1";
    };
    msgEl.addEventListener("wheel", markUserIntent, { passive: true });
    msgEl.addEventListener("touchstart", markUserIntent, { passive: true });
    msgEl.addEventListener("pointerdown", markUserIntent, { passive: true });
    msgEl.addEventListener("scroll", () => {
      const expectedRaw = msgEl.dataset.progScrollExpected;
      if (
        msgEl.dataset.userInteracted !== "1" &&
        expectedRaw !== undefined &&
        Math.abs(msgEl.scrollTop - Number(expectedRaw)) <= 2
      ) {
        delete msgEl.dataset.progScrollExpected;
        return;
      }
      delete msgEl.dataset.progScrollExpected;
      if (msgEl.dataset.userInteracted !== "1") {
        return;
      }
      msgEl.dataset.userScrolled = "1";
      const atBottom = msgEl.scrollHeight - msgEl.scrollTop - msgEl.clientHeight <= 96;
      if (atBottom) {
        // 上游 v0.9.8：用户滚回底部即恢复「贴底跟随」，清掉手动滚动
        // 标记，后续流式增高/媒体加载继续自动贴底，不再停在旧位置。
        delete msgEl.dataset.userScrolled;
        delete msgEl.dataset.userInteracted;
      }
      chatScrollStates[key] = {
        scrollTop: msgEl.scrollTop,
        atBottom,
      };
      if (!atBottom) {
        forceChatScrollBottomKeys.delete(key);
      }
    });
  });

  document.querySelectorAll<HTMLImageElement>(".group-messages img.group-media-img").forEach((img) => {
    if (img.dataset.scrollTrackingBound === "1") return;
    img.dataset.scrollTrackingBound = "1";
    const onImgLoad = () => {
      if (img.naturalWidth > 0 && img.naturalHeight > 0) {
        reconcileChatScrollAfterMediaLoad(img);
      }
    };
    if (img.complete && img.naturalWidth > 0) {
      onImgLoad();
    }
    img.addEventListener("load", onImgLoad);
  });

  document.querySelectorAll<HTMLVideoElement>(".group-messages video.group-media-video").forEach((video) => {
    if (video.dataset.scrollTrackingBound === "1") return;
    video.dataset.scrollTrackingBound = "1";
    const onVideoMeta = () => {
      if (video.videoWidth > 0 && video.videoHeight > 0) {
        const scale = Math.min(320 / video.videoWidth, 240 / video.videoHeight, 1);
        const dim = {
          width: Math.max(120, Math.round(video.videoWidth * scale)),
          height: Math.max(80, Math.round(video.videoHeight * scale)),
        };
        const vk = video.dataset.videoKey;
        if (vk) {
          mediaVideoDimensions.set(vk, dim);
        }
        video.style.width = `${dim.width}px`;
        video.style.height = `${dim.height}px`;
      }
      reconcileChatScrollAfterMediaLoad(video);
    };
    if (video.readyState >= 1) {
      onVideoMeta();
    }
    video.addEventListener("loadedmetadata", onVideoMeta);
  });
}

function saveChatMessageScrollPositions(): void {
  document.querySelectorAll<HTMLElement>(".group-messages[data-chat-scroll-key]").forEach((msgEl) => {
    const key = msgEl.dataset.chatScrollKey;
    if (!key || msgEl.clientHeight <= 0) return;
    // 上游 v0.9.8：已贴底且用户没手动滚过时不重存——内容增高后
    // scrollTop 的瞬时值会把 atBottom 误判成 false，贴底跟随就断了。
    if (chatScrollStates[key]?.atBottom && msgEl.dataset.userInteracted !== "1") {
      return;
    }
    if (chatScrollStates[key] && msgEl.dataset.userScrolled !== "1") {
      return;
    }
    const atBottom = msgEl.scrollHeight - msgEl.scrollTop - msgEl.clientHeight <= 96;
    chatScrollStates[key] = {
      scrollTop: msgEl.scrollTop,
      atBottom,
    };
  });
}

function restoreChatMessageScrollPositions(): void {
  document.querySelectorAll<HTMLElement>(".group-messages[data-chat-scroll-key]").forEach((msgEl) => {
    const key = msgEl.dataset.chatScrollKey;
    if (!key) return;
    const saved = chatScrollStates[key];
    const forceBottom = forceChatScrollBottomKeys.has(key);
    if (forceBottom || !saved || saved.atBottom) {
      setChatScrollTopProgrammatically(msgEl, msgEl.scrollHeight, true);
      if (forceBottom && msgEl.clientHeight > 0) {
        forceChatScrollBottomKeys.delete(key);
      }
      if (msgEl.clientHeight > 0) {
        requestAnimationFrame(() => {
          if (
            msgEl.isConnected &&
            msgEl.dataset.userScrolled !== "1" &&
            (chatScrollStates[key]?.atBottom ?? true) &&
            msgEl.scrollHeight - msgEl.scrollTop - msgEl.clientHeight > 2
          ) {
            setChatScrollTopProgrammatically(msgEl, msgEl.scrollHeight, true);
          }
        });
      }
    } else {
      setChatScrollTopProgrammatically(msgEl, saved.scrollTop, false);
    }
  });
}

function saveScrollPosition(): void {
  if (!snapshot) return;
  const listEl = document.querySelector<HTMLElement>(".account-list");
  if (listEl) {
    if (viewMode === "groups") {
      lastGroupListScroll = listEl.scrollTop;
    } else {
      scrollOffsets[snapshot.selectedProviderId] = listEl.scrollTop;
    }
  }
  const mobileScrollEl = document.querySelector<HTMLElement>(".mobile-im-scroll");
  if (mobileScrollEl) {
    scrollOffsets[`mobile:${mobileTab}`] = mobileScrollEl.scrollTop;
  }
  saveChatMessageScrollPositions();
  const modalOverlayEl = document.querySelector<HTMLElement>(".inline-modal");
  if (modalOverlayEl) {
    modalOverlayScrollTop = modalOverlayEl.scrollTop;
  }
  const pickerEl = document.querySelector<HTMLElement>(".group-member-picker");
  if (pickerEl) {
    groupMemberPickerScrollTop = pickerEl.scrollTop;
  }
  const modalCardEl =
    document.querySelector<HTMLElement>(".settings-modal-body") ??
    document.querySelector<HTMLElement>(".account-proxy-node-body") ??
    document.querySelector<HTMLElement>(".modal-card");
  if (modalCardEl) {
    modalCardScrollTop = modalCardEl.scrollTop;
  }
}

function restoreScrollPosition(): void {
  if (!snapshot) return;
  const listEl = document.querySelector<HTMLElement>(".account-list");
  if (listEl) {
    listEl.scrollTop =
      viewMode === "groups"
        ? lastGroupListScroll
        : (scrollOffsets[snapshot.selectedProviderId] ?? 0);
  }
  const mobileScrollEl = document.querySelector<HTMLElement>(".mobile-im-scroll");
  if (mobileScrollEl) {
    mobileScrollEl.scrollTop = scrollOffsets[`mobile:${mobileTab}`] ?? 0;
  }
  restoreChatMessageScrollPositions();
  if (modal.kind !== "none") {
    const modalOverlayEl = document.querySelector<HTMLElement>(".inline-modal");
    if (modalOverlayEl) {
      modalOverlayEl.scrollTop = modalOverlayScrollTop;
    }
    const pickerEl = document.querySelector<HTMLElement>(".group-member-picker");
    if (pickerEl) {
      pickerEl.scrollTop = groupMemberPickerScrollTop;
    }
    const modalCardEl =
      document.querySelector<HTMLElement>(".settings-modal-body") ??
      document.querySelector<HTMLElement>(".account-proxy-node-body") ??
      document.querySelector<HTMLElement>(".modal-card");
    if (modalCardEl) {
      modalCardEl.scrollTop = modalCardScrollTop;
    }
  }
}

function rerenderPreservingScroll(): void {
  saveScrollPosition();
  render();
  restoreScrollPosition();
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return idx === 0 ? `${Math.round(val)} B` : `${val.toFixed(1)} ${units[idx]}`;
}

function formatProgressSummary(evt: UpdateProgressEvent): string {
  if (evt.stage === "verifying") return "校验中";
  if (evt.stage === "installing") return "正在替换";
  if (evt.stage === "ready") return "完成";
  if (evt.stage === "needs_permission") return "待授权";
  const pct = typeof evt.percent === "number" ? `${evt.percent}%` : "";
  const transferred = evt.total
    ? `${formatBytes(evt.downloaded)} / ${formatBytes(evt.total)}`
    : evt.downloaded > 0
      ? formatBytes(evt.downloaded)
      : "";
  if (pct && transferred) return `${pct} · ${transferred}`;
  return pct || transferred;
}

async function runCheckForUpdates(silent: boolean): Promise<void> {
  if (updateState.checking || updateState.installing) return;
  updateState.checking = true;
  if (!silent) {
    updateState.error = null;
    updateState.outcomeStatus = null;
    updateState.outcomeMessage = null;
    if (modal.kind === "update") {
      rerenderPreservingScroll();
    }
  }
  try {
    const res = await invoke<UpdateCheckResult>("check_for_updates");
    updateState.result = res;
    updateState.error = null;
    updateState.lastCheckedAt = Date.now();
    updateState.lastFailedAt = 0;
  } catch (err) {
    updateState.lastFailedAt = Date.now();
    if (!silent) {
      updateState.error = String(err);
    }
  } finally {
    updateState.checking = false;
    if (!silent || updateState.result?.hasUpdate || modal.kind === "update") {
      rerenderPreservingScroll();
    }
  }
}

async function maybeAutoCheckForUpdates(): Promise<void> {
  if (updateState.checking || updateState.installing) return;
  const now = Date.now();
  if (updateState.lastCheckedAt === 0) {
    if (updateState.lastFailedAt === 0 || now - updateState.lastFailedAt >= 2 * 60 * 1000) {
      await runCheckForUpdates(true);
    }
    return;
  }
  const interval = updateState.result?.hasUpdate ? 2 * 60 * 60 * 1000 : 30 * 60 * 1000;
  if (now - updateState.lastCheckedAt >= interval) {
    await runCheckForUpdates(true);
  }
}

async function runDownloadAndInstall(): Promise<void> {
  const res = updateState.result;
  if (!res?.downloadUrl || updateState.checking || updateState.installing) return;
  updateState.installing = true;
  updateState.error = null;
  updateState.outcomeStatus = null;
  updateState.outcomeMessage = null;
  lastRenderedUpdateStage = "downloading";
  updateState.progress = {
    stage: "downloading",
    downloaded: 0,
    total: res.size,
    percent: 0,
    message: "正在准备下载...",
  };
  rerenderPreservingScroll();
  try {
    const outcome = await invoke<InstallUpdateOutcome>("download_and_install_update", {
      request: {
        version: res.latestVersion,
        downloadUrl: res.downloadUrl,
        sha256: res.sha256,
        filename: res.filename,
      },
    });
    updateState.outcomeStatus = outcome.status;
    updateState.outcomeMessage = outcome.message;
  } catch (err) {
    updateState.error = String(err);
  } finally {
    updateState.installing = false;
    rerenderPreservingScroll();
  }
}

async function setModal(next: ModalMode): Promise<void> {
  if (modal.kind === "sync" && next.kind !== "sync" && modal.lanShareInfo) {
    void invoke("stop_lan_sync_share").catch(() => {});
  }
  const prevKind = modal.kind;
  // 单号换节点多半点的是列表靠下的账号：开/关都保住列表位置，
  // 别让弹窗一开账号列表就跳回顶部。其它弹窗维持原行为。
  const preserveScroll =
    prevKind === "account-proxy-node" || next.kind === "account-proxy-node";
  if (preserveScroll) saveScrollPosition();
  const wasActive = prevKind !== "none" || splitPickerOpen;
  // 开弹窗顺手关分屏浮层：两者共用 set_modal_active 显隐通道，
  // 弹窗关掉时不能把浮层留在原生网页底下。
  if (next.kind !== "none") splitPickerOpen = false;
  const isActive = next.kind !== "none" || splitPickerOpen;
  if (next.kind !== prevKind) {
    shouldAnimateModal = isActive;
    modalOverlayScrollTop = 0;
    groupMemberPickerScrollTop = 0;
    modalCardScrollTop = 0;
  }
  // 上游 v0.9.9：开/关弹窗即清 IME 组合标志。组合中途 compositionend
  // 可能丢失（焦点被弹窗抢走），标志卡死会让后续 render 全被 IME 守卫
  // 吞掉、界面假死；弹窗切换是明确的组合终止点。
  imeComposing = false;
  pendingRenderAfterComposition = false;
  modal = next;
  // 先发原生 webview 显隐 IPC、立刻用现有快照渲染弹窗，两边并行；
  // 以前等后端回全量快照才 render，开设置/代理池要串行付两份耗时。
  // 弹窗 DOM 在原生页底下先建好，隐藏完成即露出；关闭同理。
  const layoutPromise =
    wasActive !== isActive
      ? invoke("set_modal_active", { active: isActive }).catch((err) => {
          if (snapshot) {
            snapshot = { ...snapshot, notice: String(err) };
            render();
          }
        })
      : null;
  render();
  if (preserveScroll) restoreScrollPosition();
  if (layoutPromise) await layoutPromise;
  if (next.kind === "add" || next.kind === "rename") {
    const input = document.querySelector<HTMLInputElement>("#modal-alias-input");
    if (input) {
      input.focus();
      input.select();
    }
  } else if (next.kind === "group") {
    const input = document.querySelector<HTMLInputElement>("#modal-group-name-input");
    if (input) {
      input.focus();
      input.select();
    }
  } else if (next.kind === "group-knowledge") {
    document.querySelector<HTMLTextAreaElement>("#modal-group-context-input")?.focus();
  } else if (next.kind === "settings" && snapshot?.platform !== "windows") {
    document.querySelector<HTMLInputElement>("#modal-shortcut-input")?.focus({ preventScroll: true });
  } else if (next.kind === "remove" || next.kind === "delete-group") {
    document.querySelector<HTMLButtonElement>("#modal-confirm-btn")?.focus();
  } else if (next.kind === "clear-confirm") {
    document.querySelector<HTMLButtonElement>("#modal-cancel-btn")?.focus();
  } else if (next.kind === "external-browser") {
    // 不默认聚焦确认键，避免回车误开；先落取消。
    document.querySelector<HTMLButtonElement>("#modal-cancel-btn")?.focus();
  } else if (next.kind === "account-proxy-node") {
    document
      .querySelector<HTMLSelectElement>("#account-proxy-node-select")
      ?.focus({ preventScroll: true });
  }
}

/// 代理池编辑器与账号卡单号弹窗共用的改派调用：后端语义只走
/// proxy_assignment_action 一处。排他冲突转成待确认的共用/抢占，
/// 冷却等其它拒绝原样留在当前弹窗里；单号弹窗成功后关闭，
/// 编辑器留在原地看刷新后的实际分配。
async function runProxyAssignmentAction(
  currentModal: ProxyAssignmentModalState,
  action: string,
  providerId: ProviderId | null,
  uuid: string | null,
  nodeId: string | null,
  force: boolean,
  closeOnSuccess = false
): Promise<boolean> {
  if (modal !== currentModal || currentModal.saving) return false;
  // 冷却节点在前端就拒绝并说清：共用后端也会拒，但手工改派后端
  // 不查冷却（改完靠 rebalance 再迁走，用户只会看到「选了没生效」）。
  // 判断只读快照里的平台健康，标签仍是后端脱敏标签，不碰原始代理地址。
  if ((action === "assign_node" || action === "share_node") && providerId && nodeId && snapshot) {
    const node = (snapshot.proxyPoolNodes ?? []).find((n) => n.nodeId === nodeId);
    const health = node
      ? (snapshot.proxyNodeHealth ?? []).find(
          (h) => h.fingerprint === node.fingerprint && h.providerId === providerId
        )
      : undefined;
    if (node && health && !health.ok && health.cooldownUntilMs > Date.now()) {
      currentModal.error = `节点 ${node.label} 已知不可用（${proxyNodeHealthText(snapshot, providerId, node.fingerprint)}），已拒绝${action === "assign_node" ? "改派" : "共用"}，未切换出口。等冷却到期复查健康后再试，或先选其它健康节点。`;
      rerenderPreservingScroll();
      return false;
    }
  }
  currentModal.saving = true;
  currentModal.error = undefined;
  rerenderPreservingScroll();
  let succeeded = false;
  try {
    snapshot = await invoke<ManagerSnapshot>("proxy_assignment_action", {
      action,
      providerId,
      uuid,
      nodeId,
      force,
    });
    syncViewModeFromSnapshot(snapshot);
    currentModal.pendingForce = null;
    succeeded = true;
  } catch (err) {
    if (modal === currentModal) {
      const message = String(err);
      if (action === "assign_node" && !force && providerId && uuid && nodeId && message.includes("排他占用")) {
        currentModal.pendingForce = { providerId, uuid, nodeId, message };
      } else {
        currentModal.error = message;
      }
    }
  } finally {
    currentModal.saving = false;
    if (modal === currentModal && !(succeeded && closeOnSuccess)) {
      rerenderPreservingScroll();
    }
  }
  if (succeeded && closeOnSuccess && modal === currentModal) {
    await setModal({ kind: "none" });
  }
  return succeeded;
}

function bindProxyAssignmentPendingButtons(
  currentModal: ProxyAssignmentModalState,
  closeOnSuccess = false
): void {
  document
    .querySelectorAll<HTMLButtonElement>("[data-proxy-assignment-pending]")
    .forEach((btn) => {
      btn.addEventListener("click", async () => {
        if (modal !== currentModal || !currentModal.pendingForce) return;
        const pending = currentModal.pendingForce;
        const force = btn.dataset.proxyAssignmentPending === "force";
        await runProxyAssignmentAction(
          currentModal,
          force ? "assign_node" : "share_node",
          pending.providerId,
          pending.uuid,
          pending.nodeId,
          force,
          closeOnSuccess
        );
      });
    });
}

async function callCommand(
  cmd: string,
  args: Record<string, unknown> = {},
  optimisticTarget: AccountKey | null = null
): Promise<boolean> {
  if (busy) {
    if (cmd === "switch_account") {
      pendingSwitch = { args, optimisticTarget };
    }
    return false;
  }
  busy = true;
  saveScrollPosition();
  // 先发 IPC 再做乐观全量渲染，渲染耗时不挡在切换关键路径上。
  const resultPromise = invoke<ManagerSnapshot>(cmd, args);
  if (optimisticTarget) {
    optimisticSwitching = optimisticTarget;
    if (snapshot) {
      snapshot = { ...snapshot, activeAccount: null };
    }
    render();
    restoreScrollPosition();
  }
  try {
    snapshot = await resultPromise;
    syncViewModeFromSnapshot(snapshot);
    return true;
  } catch (err) {
    if (
      (cmd === "add_account" && modal.kind === "add") ||
      (cmd === "rename_account" && modal.kind === "rename") ||
      (cmd === "clear_account_data" && modal.kind === "rename") ||
      (cmd === "import_account_cookies" && modal.kind === "rename") ||
      ((cmd === "create_group_chat" || cmd === "update_group_chat") && modal.kind === "group") ||
      ((cmd === "update_group_knowledge" || cmd === "reset_group_thread_binding") &&
        modal.kind === "group-knowledge") ||
      ((cmd === "upsert_external_agent" || cmd === "delete_external_agent") &&
        modal.kind === "external-agents") ||
      (cmd === "update_app_settings" && modal.kind === "settings") ||
      (cmd === "set_muse_page_state_log_enabled" && modal.kind === "settings") ||
      ((cmd === "save_proxy_pool" ||
        cmd === "delete_proxy_pool" ||
        cmd === "proxy_assignment_action" ||
        cmd === "migrate_existing_proxies_to_pool") &&
        modal.kind === "proxy-pool")
    ) {
      modal.error = String(err);
    } else if (snapshot) {
      snapshot = { ...snapshot, notice: String(err) };
    }
    return false;
  } finally {
    optimisticSwitching = null;
    busy = false;
    render();
    restoreScrollPosition();
    const queued = pendingSwitch;
    pendingSwitch = null;
    if (queued && modal.kind === "none") {
      void callCommand("switch_account", queued.args, queued.optimisticTarget);
    }
  }
}

type ClearAccountResult = "cleared" | "still-valid" | "error";

/// 清理登录缓存（上游 v0.9.14 探活拦截）：force=false 时后端先
/// 只读探活，会话仍有效返回 SESSION_STILL_VALID 前缀错误，这里
/// 转成 still-valid 让调用方给「仍然强制清理」逃生口；探不到
/// 后端 fail-open 直接清。错误文案由调用方放进当前弹窗/通知。
async function runClearAccountData(
  providerId: ProviderId,
  uuid: string,
  force: boolean
): Promise<{ result: ClearAccountResult; error?: string }> {
  if (busy) return { result: "error", error: "正在处理其它操作，请稍后再试" };
  busy = true;
  saveScrollPosition();
  try {
    snapshot = await invoke<ManagerSnapshot>("clear_account_data", {
      providerId,
      uuid,
      force,
    });
    syncViewModeFromSnapshot(snapshot);
    return { result: "cleared" };
  } catch (err) {
    const text = String(err);
    if (text.startsWith("SESSION_STILL_VALID:")) {
      return { result: "still-valid", error: text.slice("SESSION_STILL_VALID:".length) };
    }
    return { result: "error", error: text };
  } finally {
    busy = false;
    render();
    restoreScrollPosition();
  }
}

async function applyBridgeConfig(regenerateToken: boolean): Promise<void> {
  if (modal.kind !== "settings" || modal.bridgeBusy) return;
  const currentModal = modal;
  currentModal.bridgeBusy = true;
  currentModal.error = undefined;
  render();
  try {
    const port = Math.min(65535, Math.max(1024, Math.floor(currentModal.bridgePort) || 17865));
    const maxSteps = Math.min(30, Math.max(1, Math.floor(currentModal.bridgeMaxSteps) || 12));
    const res = await invoke<BrowserBridgeUpdateResponse>("update_browser_bridge_config", {
      enabled: currentModal.bridgeEnabled,
      port,
      maxAgentSteps: maxSteps,
      requireApprovalForSensitive: currentModal.bridgeRequireApproval,
      regenerateToken,
    });
    snapshot = res.snapshot;
    syncViewModeFromSnapshot(snapshot);
    if (modal === currentModal) {
      currentModal.bridgeStatus = res.status;
      if (snapshot) {
        snapshot.notice = regenerateToken
          ? "密钥已重置，请在扩展侧栏重新粘贴连接"
          : "浏览器伴侣配置已更新";
      }
    }
  } catch (err) {
    if (modal === currentModal) {
      currentModal.error = String(err);
    } else if (snapshot) {
      snapshot = { ...snapshot, notice: String(err) };
    }
  } finally {
    if (modal === currentModal) {
      currentModal.bridgeBusy = false;
    }
    render();
  }
}

function currentProvider(state: ManagerSnapshot): ProviderInfo {
  return (
    state.providers.find((p) => p.id === state.selectedProviderId) ??
    state.providers[0]
  );
}

function shortCommit(commit: string | null | undefined): string {
  return commit ? commit.slice(0, 8) : "";
}

function formatBuildMoment(iso: string | null | undefined): string {
  if (!iso) return "";
  const at = new Date(iso);
  if (Number.isNaN(at.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${at.getFullYear()}-${pad(at.getMonth() + 1)}-${pad(at.getDate())} ${pad(at.getHours())}:${pad(at.getMinutes())}`;
}

function renderUpdateModal(): string {
  const res = updateState.result;
  const curVer = res ? res.currentVersion : "...";
  const hasUpdate = Boolean(res?.hasUpdate);
  // Same-version builds are told apart by commit, so name the build instead
  // of pretending the version moved.
  const sameVersion = Boolean(res && res.latestVersion === res.currentVersion);
  const title = hasUpdate
    ? sameVersion
      ? `发现新构建 ${escapeHtml(shortCommit(res!.latestCommit))}`
      : `发现新版本 v${escapeHtml(res!.latestVersion)}`
    : "检查更新";
  const curCommit = shortCommit(res?.currentCommit);
  const latestCommit = shortCommit(res?.latestCommit);
  const buildLine = res
    ? [
        curCommit ? `当前构建 ${curCommit}` : "当前为本地构建",
        formatBuildMoment(res.currentBuildTime)
          ? `构建于 ${formatBuildMoment(res.currentBuildTime)}`
          : "",
        hasUpdate && latestCommit ? `最新构建 ${latestCommit}` : "",
        hasUpdate && formatBuildMoment(res.pubDate)
          ? `发布于 ${formatBuildMoment(res.pubDate)}`
          : "",
      ]
        .filter(Boolean)
        .join(" · ")
    : "";

  const versionRow = res
    ? `
      <div class="update-version-row">
        <span class="update-version-pill">当前 v${escapeHtml(curVer)}${curCommit ? ` · ${escapeHtml(curCommit)}` : ""}</span>
        ${
          hasUpdate
            ? `<span>→</span><span class="update-version-pill latest">最新 v${escapeHtml(res.latestVersion)}${latestCommit ? ` · ${escapeHtml(latestCommit)}` : ""}</span>`
            : ""
        }
        ${res.size ? `<span class="update-size-label">${escapeHtml(formatBytes(res.size))}</span>` : ""}
      </div>
      ${buildLine ? `<div class="modal-desc">${escapeHtml(buildLine)}</div>` : ""}
    `
    : `<div class="modal-desc">正在连接 GitHub Releases 检查版本信息...</div>`;

  let bodyHtml = "";
  if (updateState.checking && !res) {
    bodyHtml = `
      <div class="update-progress-wrap">
        <div class="update-progress-track"><div class="update-progress-fill indeterminate"></div></div>
      </div>
    `;
  } else if (res) {
    const noteText = res.releaseNotes.trim();
    if (hasUpdate) {
      bodyHtml += `<div class="update-notes">${escapeHtml(noteText || "包含稳定性改进与问题修复。")}</div>`;
      if (!res.downloadUrl) {
        bodyHtml += `<div class="modal-desc">当前发布尚未包含本平台自动安装包，请点击「发布页」手动下载。</div>`;
      }
    } else {
      bodyHtml += `<div class="modal-desc">${escapeHtml(noteText || "当前已是最新版本。")}</div>`;
    }
  }

  const prog = updateState.progress;
  const showProgress =
    prog &&
    prog.stage !== "error" &&
    (updateState.installing ||
      updateState.outcomeStatus === "restarting" ||
      prog.stage === "ready");
  if (showProgress) {
    lastRenderedUpdateStage = prog.stage;
    const isIndeterminate = prog.percent === null;
    const widthStyle = isIndeterminate ? "" : `style="width:${Math.max(0, Math.min(100, prog.percent!))}%"`;
    bodyHtml += `
      <div class="update-progress-wrap">
        <div class="update-progress-meta">
          <span id="update-progress-text">${escapeHtml(prog.message)}</span>
          <span id="update-progress-pct" class="update-progress-pct">${escapeHtml(formatProgressSummary(prog))}</span>
        </div>
        <div class="update-progress-track">
          <div id="update-progress-bar" class="update-progress-fill ${isIndeterminate ? "indeterminate" : ""}" ${widthStyle}></div>
        </div>
      </div>
    `;
  }

  if (updateState.outcomeMessage) {
    bodyHtml += `<div class="update-outcome-box">${escapeHtml(updateState.outcomeMessage)}</div>`;
  }
  if (updateState.error) {
    bodyHtml += `<div class="update-error-box">${escapeHtml(updateState.error)}</div>`;
  }

  const canInstall = hasUpdate && Boolean(res?.downloadUrl);
  const disablePrimary =
    updateState.checking ||
    updateState.installing ||
    updateState.outcomeStatus === "restarting";
  const primaryBtn = canInstall
    ? `<button id="update-install-btn" class="btn primary" type="button" ${disablePrimary ? "disabled" : ""}>${
        updateState.installing
          ? "更新中..."
          : updateState.outcomeStatus === "needs_permission"
            ? "已授权，继续安装"
            : snapshot?.platform === "ios"
              ? "前往下载 IPA"
              : "立即下载并更新"
      }</button>`
    : `<button id="update-recheck-btn" class="btn primary" type="button" ${disablePrimary ? "disabled" : ""}>${
        updateState.checking ? "检查中..." : "重新检查"
      }</button>`;

  const pageBtn = res?.releasePageUrl
    ? `<button id="update-open-page-btn" class="btn" type="button">发布页</button>`
    : "";

  return `
    <div class="${modalOverlayClass()}" role="dialog" aria-modal="true">
      <div class="modal-card">
        <div class="modal-title">${title}</div>
        ${versionRow}
        ${bodyHtml}
        <div class="modal-footer">
          <button id="modal-cancel-btn" class="btn" type="button" ${updateState.installing ? "disabled" : ""}>关闭</button>
          ${pageBtn}
          ${primaryBtn}
        </div>
      </div>
    </div>
  `;
}

function supportsAccountProxy(platform: ManagerSnapshot["platform"]): boolean {
  return platform === "macos" || platform === "windows" || platform === "ios";
}

function formatGroupPickerHint(
  eligibleCount: number,
  ineligibleCount: number,
  selectedCount: number,
  hasPickerContent: boolean
): string {
  if (eligibleCount === 0 && !hasPickerContent) {
    return "暂无可用成员，请先登录网页账号或添加 API / CLI 成员。";
  }
  if (ineligibleCount > 0) {
    return `已自动过滤 ${ineligibleCount} 个未登录或登录失效网页账号（已选 ${selectedCount}/30）。`;
  }
  return `支持网页账号与 API / CLI 混合协同（已选 ${selectedCount}/30）。`;
}

/// 账号卡代理徽标打开的单号换节点弹窗。数据与文案全部复用代理池
/// 编辑器的快照/helper（平台健康、同平台占用、冲突确认）；这里只
/// 负责把一个账号摆进小弹窗，不复制分配语义。头、报错区、底栏
/// 固定，只有中间区滚动，矮窗口里关闭与操作也一直在视口内。
function renderAccountProxyNodeModal(
  state: ManagerSnapshot,
  nodeModal: AccountProxyNodeModalState
): string {
  const saving = Boolean(nodeModal.saving);
  const acc = state.accounts.find(
    (a) => a.providerId === nodeModal.providerId && a.uuid === nodeModal.uuid
  );
  const providerName =
    state.providers.find((p) => p.id === nodeModal.providerId)?.shortName ??
    nodeModal.providerId;
  const pool = acc?.proxyPoolId
    ? (state.proxyPools ?? []).find((p) => p.id === acc.proxyPoolId)
    : undefined;
  const unavailable = !acc
    ? "这个账号已不存在，无法换节点。"
    : !acc.proxyPoolId
      ? "这个账号没有绑定代理池，无法在这里换节点。"
      : !pool
        ? "绑定的代理池已不存在（已阻止直连），无法在这里换节点；请先在代理池或账号设置里处理。"
        : "";
  const currentHtml = acc
    ? `<div class="account-proxy-node-current">
        <span>当前节点与状态</span>
        <strong>${escapeHtml(accountProxySummary(state, acc))}</strong>
      </div>`
    : "";
  let bodyHtml = "";
  let footerHtml = "";
  if (unavailable || !acc || !pool) {
    bodyHtml = `${currentHtml}<div class="modal-desc">${escapeHtml(unavailable)}</div>`;
    footerHtml = `<button class="btn" data-account-proxy-node-close type="button" ${saving ? "disabled" : ""}>关闭</button>`;
  } else {
    const nodes = (state.proxyPoolNodes ?? []).filter((n) => n.poolId === pool.id);
    const selectedNode =
      nodes.find((n) => n.nodeId === nodeModal.selectedNodeId) ??
      nodes.find((n) => n.nodeId === acc.proxyPoolNodeId) ??
      nodes[0];
    bodyHtml = `
      ${currentHtml}
      <div class="account-proxy-node-field">
        <label class="modal-desc" for="account-proxy-node-select">选择节点（健康与占用只看 ${escapeHtml(providerName)}）</label>
        <select id="account-proxy-node-select" class="modal-input account-proxy-node-select" ${saving || nodes.length === 0 ? "disabled" : ""}>
          ${
            nodes.length === 0
              ? `<option value="">池里暂无节点</option>`
              : proxyAssignmentNodeOptionsHtml(state, acc, nodes, selectedNode?.nodeId)
          }
        </select>
        <div class="account-proxy-node-selected">${
          selectedNode
            ? escapeHtml(`所选：${proxyAssignmentNodeText(state, acc, selectedNode)}`)
            : "池里暂无节点，先到代理池里补节点。"
        }</div>
      </div>
      ${
        activePairingBlocks(acc).length > 0
          ? `<div class="modal-hint account-proxy-pairing-hint"><span>本号暂时避开 ${activePairingBlocks(acc).length} 个曾 VM 401 节点（到期自动失效，手工仍可选，选成功即解除该节点）。</span><button class="mini-btn" data-account-proxy-node-action="clear_pairing_blocks" type="button" ${saving ? "disabled" : ""}>清除避开记录</button></div>`
          : ""
      }
      <div class="modal-hint">改派会钉住所选节点；同平台已被排他占用时会先让你选共用或抢占。共用会手工钉住且不被自动拆走；自动会清掉钉住/原节点记忆，退回池分配。冷却中的节点会直接拒绝。</div>`;
    footerHtml = `
      <button class="btn account-proxy-node-auto" data-account-proxy-node-action="return_auto" type="button" ${saving || (!acc.proxyAssignmentPinned && !acc.proxyHomeNodeFingerprint) ? "disabled" : ""} title="清掉钉住/原节点记忆，退回池自动分配">自动</button>
      <div class="account-proxy-node-actions">
        <button class="btn" data-account-proxy-node-action="share_node" type="button" ${saving || nodes.length === 0 ? "disabled" : ""} title="手工强制共用所选节点并钉住；有空闲节点也不会被自动拆走">共用</button>
        <button class="btn primary" data-account-proxy-node-action="assign_node" type="button" ${saving || nodes.length === 0 ? "disabled" : ""}>${saving ? "处理中..." : "改派"}</button>
      </div>`;
  }
  const alertsHtml = [
    nodeModal.pendingForce
      ? proxyAssignmentPendingForceHtml(nodeModal.pendingForce, saving)
      : "",
    nodeModal.error
      ? `<div id="modal-error-box" class="update-error-box" role="alert">${escapeHtml(nodeModal.error)}</div>`
      : "",
  ]
    .filter(Boolean)
    .join("");
  return `
    <div class="${modalOverlayClass()}" role="dialog" aria-modal="true" aria-label="换代理节点">
      <div class="modal-card account-proxy-node-modal">
        <div class="account-proxy-node-head">
          <div class="account-proxy-node-heading">
            <div class="modal-title">换代理节点</div>
            <div class="account-proxy-node-account" title="${escapeHtml(acc ? `${providerName} · ${acc.alias}` : providerName)}">${escapeHtml(acc ? `${providerName} · ${acc.alias}` : providerName)}</div>
          </div>
          <button class="ghost-icon-btn" data-account-proxy-node-close type="button" aria-label="关闭" ${saving ? "disabled" : ""}>✕</button>
        </div>
        <div class="account-proxy-node-body">${bodyHtml}</div>
        ${alertsHtml ? `<div class="account-proxy-node-alerts">${alertsHtml}</div>` : ""}
        <div class="modal-footer account-proxy-node-footer">${footerHtml}</div>
      </div>
    </div>
  `;
}

function renderModal(state: ManagerSnapshot, provider: ProviderInfo): string {
  const platform = state.platform;
  if (modal.kind === "none") return "";
  if (modal.kind === "update") {
    return renderUpdateModal();
  }
  if (modal.kind === "account-proxy-node") {
    return renderAccountProxyNodeModal(state, modal);
  }
  if (modal.kind === "sync") {
    const busyAny = Boolean(
      modal.lanShareBusy ||
        modal.lanPullBusy ||
        modal.lanScanBusy ||
        modal.webdavTestBusy ||
        modal.webdavPushBusy ||
        modal.webdavPullBusy ||
        modal.webdavAutoSaving ||
        modal.fileExportBusy ||
        modal.fileImportBusy
    );
    const shareInfo = modal.lanShareInfo;
    const isRelayActive = shareInfo?.mode === "relay";
    const exportRes = modal.fileExportResult;
    const summary = modal.importSummary;
    const webdavAutoIntervalMins = modal.webdavAutoIntervalMins;
    const selectedKeySet = new Set(modal.selectedAccountKeys.map((k) => k.toLowerCase()));
    const totalSyncAccounts = state.accounts.length;
    const selectedSyncAccounts = state.accounts.filter((a) =>
      selectedKeySet.has(`${a.providerId}:${a.uuid}`.toLowerCase())
    ).length;
    const syncAccountPickerHtml =
      totalSyncAccounts > 0
        ? `
          <div class="sync-account-picker">
            <div class="sync-account-picker-head">
              <span id="sync-account-picker-count">同步 / 导出账号：${selectedSyncAccounts === totalSyncAccounts ? `全部 ${totalSyncAccounts} 个` : `已选 ${selectedSyncAccounts} / ${totalSyncAccounts} 个`}</span>
              <button id="sync-account-picker-toggle" class="mini-btn" type="button" ${busyAny ? "disabled" : ""}>${modal.accountPickerExpanded ? "收起" : "选择账号"}</button>
            </div>
            ${
              modal.accountPickerExpanded
                ? `
              <div class="sync-account-picker-actions">
                <button id="sync-account-select-all" class="mini-btn" type="button" ${busyAny ? "disabled" : ""}>全选</button>
                <button id="sync-account-select-none" class="mini-btn" type="button" ${busyAny ? "disabled" : ""}>清空</button>
              </div>
              <div class="sync-account-picker-list">
                ${state.accounts
                  .map((acc) => {
                    const key = `${acc.providerId}:${acc.uuid}`;
                    const checked = selectedKeySet.has(key.toLowerCase());
                    const dormantAcc = isDormantProviderId(state, acc.providerId);
                    const providerLabel = dormantAcc ? "已移除" : acc.providerId === "muse" ? "Muse" : acc.providerId === "hark" ? "Hark" : acc.providerId === "today" ? "Today" : acc.providerId;
                    const authLabel = dormantAcc ? "不可用 · 数据保留" : acc.authState === "authenticated" ? "已登录" : "未登录";
                    return `
                      <label class="sync-account-pick-item">
                        <input class="sync-account-pick-cb" type="checkbox" data-account-key="${escapeHtml(key)}" ${checked ? "checked" : ""} ${busyAny ? "disabled" : ""} />
                        <span class="sync-account-pick-tag">${escapeHtml(providerLabel)}</span>
                        <span class="sync-account-pick-name">${escapeHtml(acc.alias)}</span>
                        <span class="sync-account-pick-auth ${!dormantAcc && acc.authState === "authenticated" ? "ok" : ""}">${authLabel}</span>
                      </label>
                    `;
                  })
                  .join("")}
              </div>
            `
                : ""
            }
          </div>
        `
        : "";
    const tabBody =
      modal.tab === "lan"
        ? `
          <div class="sync-section">
            <div class="sync-section-title">作为发送端（生成临时加密共享）</div>
            <label class="sync-relay-toggle">
              <input id="sync-relay-toggle" type="checkbox" ${modal.relayEnabled ? "checked" : ""} ${busyAny ? "disabled" : ""} />
              <span>启用官网 / Cloudflare 加密中转通道（默认关闭，跨网或开代理时可选）</span>
            </label>
            ${
              modal.relayEnabled
                ? `
              <div class="sync-privacy-note">不收集任何用户数据：每次同步均在本地随机生成一次性 256-bit 密钥进行 AES-256-GCM 端到端加密，密钥仅包含在二维码/同步串中，绝不上传服务端；服务端仅临时暂存纯密文，无法解密，3 分钟或拉取完成后立即销毁。</div>
              <div class="sync-inline-row">
                <input id="sync-relay-url" class="modal-input" maxlength="260" placeholder="官网或自建 Cloudflare Worker 地址（https://...）" value="${escapeHtml(modal.relayUrlDraft)}" autocomplete="off" spellcheck="false" ${busyAny ? "disabled" : ""} />
                <button id="sync-lan-start-btn" class="btn primary" type="button" ${busyAny ? "disabled" : ""}>${modal.lanShareBusy ? "上传密文中..." : isRelayActive ? "重新生成" : "生成随机加密中转码"}</button>
              </div>
            `
                : `
              <div class="modal-hint">默认仅通过本地局域网点对点直连（3 分钟或最多 3 次拉取后自动关闭）。</div>
              <div class="sync-inline-row">
                <input id="sync-lan-share-pass" class="modal-input" maxlength="64" placeholder="同步口令（留空自动生成 6 位数字 PIN）" value="${escapeHtml(modal.lanSharePassDraft)}" autocomplete="off" spellcheck="false" ${busyAny ? "disabled" : ""} />
                <button id="sync-lan-start-btn" class="btn primary" type="button" ${busyAny ? "disabled" : ""}>${modal.lanShareBusy ? "开启中..." : shareInfo && !isRelayActive ? "重新开启" : "开启共享"}</button>
              </div>
            `
            }
            ${
              shareInfo
                ? `
              <div class="sync-qr-wrap">
                <div class="sync-qr-box">${shareInfo.qrSvg}</div>
                <div class="sync-meta-grid">
                  <span class="sync-meta-label">${isRelayActive ? "中转通道" : "局域网地址"}</span>
                  <span class="sync-meta-val">${escapeHtml(shareInfo.address)}</span>
                  <span class="sync-meta-label">${isRelayActive ? "端到端加密" : "同步口令"}</span>
                  <span class="sync-meta-val">${escapeHtml(shareInfo.passphrase)}</span>
                  <span class="sync-meta-label">打包内容</span>
                  <span>${shareInfo.accountCount} 个账号（含 ${shareInfo.cookieAccountCount} 个登录态）</span>
                  <span class="sync-meta-label">${isRelayActive ? "销毁策略" : "有效期"}</span>
                  <span>约 3 分钟 / 最多 ${shareInfo.maxDownloads} 次拉取${isRelayActive ? "后自动销毁" : ""}</span>
                </div>
                <div class="sync-ops-row">
                  <button id="sync-lan-copy-uri-btn" class="mini-btn" type="button">复制同步串</button>
                  <button id="sync-lan-stop-btn" class="mini-btn danger-btn" type="button">${isRelayActive ? "立即销毁并停止" : "停止共享"}</button>
                </div>
              </div>
            `
                : ""
            }
          </div>
          <div class="sync-section">
            <div class="sync-section-title">作为接收端（扫码或输入同步串拉取）</div>
            ${
              isMobilePlatform(state.platform)
                ? `<button id="sync-lan-scan-btn" class="btn primary sync-scan-btn" type="button" ${busyAny ? "disabled" : ""}>${ICON_QR_SCAN}<span>${modal.lanScanBusy ? "正在识别并同步..." : "扫码直接同步"}</span></button>`
                : ""
            }
            <input id="sync-lan-pull-addr" class="modal-input" maxlength="512" placeholder="输入局域网地址或粘贴 maam-sync:// 同步串（支持局域网与中转码）" value="${escapeHtml(modal.lanPullAddrDraft)}" autocomplete="off" spellcheck="false" ${busyAny ? "disabled" : ""} />
            <div class="sync-inline-row">
              <input id="sync-lan-pull-pass" class="modal-input" maxlength="128" placeholder="口令或二维码自动填入的端到端密钥片段" value="${escapeHtml(modal.lanPullPassDraft)}" autocomplete="off" spellcheck="false" ${busyAny ? "disabled" : ""} />
              <button id="sync-lan-pull-btn" class="btn primary" type="button" ${busyAny ? "disabled" : ""}>${modal.lanPullBusy ? "拉取中..." : "拉取并合并"}</button>
            </div>
          </div>
        `
        : modal.tab === "webdav"
          ? `
          <div class="sync-section">
            <div class="sync-section-title">WebDAV 服务器配置</div>
            <div class="modal-hint">支持坚果云、Nextcloud、AList / OpenList、NAS 等标准 WebDAV（公网需使用 HTTPS，局域网可用 HTTP）。连接或同步成功后会自动记住地址与凭据。</div>
            <input id="sync-webdav-url" class="modal-input" maxlength="512" placeholder="WebDAV 地址（如 https://dav.jianguoyun.com/dav/diehao/）" value="${escapeHtml(modal.webdavUrlDraft)}" autocomplete="off" spellcheck="false" ${busyAny ? "disabled" : ""} />
            <div class="sync-inline-row">
              <input id="sync-webdav-user" class="modal-input" maxlength="128" placeholder="用户名 / 邮箱" value="${escapeHtml(modal.webdavUserDraft)}" autocomplete="off" spellcheck="false" ${busyAny ? "disabled" : ""} />
              <input id="sync-webdav-pass" class="modal-input" type="password" maxlength="256" placeholder="应用密码" value="${escapeHtml(modal.webdavPassDraft)}" autocomplete="off" ${busyAny ? "disabled" : ""} />
            </div>
            <div class="sync-inline-row">
              <input id="sync-webdav-filename" class="modal-input" maxlength="128" placeholder="同步文件名（默认 maam-sync.maam）" value="${escapeHtml(modal.webdavFilenameDraft)}" autocomplete="off" spellcheck="false" ${busyAny ? "disabled" : ""} />
              <button id="sync-webdav-test-btn" class="btn" type="button" ${busyAny ? "disabled" : ""}>${modal.webdavTestBusy ? "测试中..." : "测试连接"}</button>
            </div>
            ${modal.webdavHint ? `<div class="modal-hint">${escapeHtml(modal.webdavHint)}</div>` : ""}
          </div>
          <div class="sync-section">
            <div class="sync-section-title">端到端加密上传与增量拉取</div>
            <div class="sync-privacy-note">所有账号、时区、群聊与 Cookie（代理配置按上方开关决定）均在本地使用 AES-256-GCM 加密后上传，WebDAV 网盘仅保存密文（加密口令不会上传；开启自动同步后口令会保存在本机配置中）；拉取采用增量合并，不删除本机已有账号。</div>
            <input id="sync-webdav-sync-pass" class="modal-input" type="password" maxlength="128" placeholder="设置/输入端到端加密口令（至少 4 位，两端需一致）" value="${escapeHtml(modal.webdavSyncPassDraft)}" autocomplete="off" ${busyAny ? "disabled" : ""} />
            <div class="sync-ops-row">
              <button id="sync-webdav-push-btn" class="btn primary" type="button" ${busyAny ? "disabled" : ""}>${modal.webdavPushBusy ? "加密上传中..." : "加密上传到 WebDAV"}</button>
              <button id="sync-webdav-pull-btn" class="btn" type="button" ${busyAny ? "disabled" : ""}>${modal.webdavPullBusy ? "拉取解密中..." : "从 WebDAV 拉取并合并"}</button>
            </div>
          </div>
          <div class="sync-section">
            <div class="sync-section-title">WebDAV 自动同步</div>
            <div class="modal-hint">开启后：本地变更约 3 秒后自动推送，启动、切回前台与定时自动拉取合并（增量合并，删除不传播）。加密口令会明文保存在本机配置中（与 WebDAV 密码同级），请勿在不可信设备开启。自动同步包含全部账号，代理按上方开关。</div>
            <label class="sync-relay-toggle">
              <input id="sync-webdav-auto-toggle" type="checkbox" ${modal.webdavAutoEnabled ? "checked" : ""} ${busyAny ? "disabled" : ""} />
              <span>开启 WebDAV 自动同步</span>
            </label>
            <div class="sync-inline-row">
              <label class="modal-hint" for="sync-webdav-auto-interval">定时拉取间隔</label>
              <select id="sync-webdav-auto-interval" class="modal-input" ${busyAny ? "disabled" : ""}>
                ${[5, 15, 30, 60].map((m) => `<option value="${m}" ${webdavAutoIntervalMins === m ? "selected" : ""}>每 ${m} 分钟</option>`).join("")}
              </select>
              <button id="sync-webdav-auto-save-btn" class="btn primary" type="button" ${busyAny ? "disabled" : ""}>${modal.webdavAutoSaving ? "保存中..." : "保存自动同步设置"}</button>
            </div>
            ${state.settings.webdav?.lastSyncStatus ? `<div class="modal-hint">最近同步：${escapeHtml(state.settings.webdav.lastSyncStatus)}${state.settings.webdav.lastSyncAtMs ? `（${new Date(state.settings.webdav.lastSyncAtMs).toLocaleString()}）` : ""}</div>` : ""}
          </div>
        `
          : `
          <div class="sync-section">
            <div class="sync-section-title">导出加密备份（.maam）</div>
            <div class="modal-hint">AES-256-GCM 端到端加密包含所有账号、时区、群聊与 Cookie 登录态（代理配置按上方开关决定）。</div>
            <div class="sync-inline-row">
              <input id="sync-file-export-pass" class="modal-input" type="password" maxlength="128" placeholder="设置加密口令（至少 4 位）" value="${escapeHtml(modal.fileExportPassDraft)}" autocomplete="off" ${busyAny ? "disabled" : ""} />
              <button id="sync-file-export-btn" class="btn primary" type="button" ${busyAny ? "disabled" : ""}>${modal.fileExportBusy ? "导出中..." : "导出备份"}</button>
            </div>
            ${
              exportRes
                ? `
              <div class="modal-hint">已加密 ${exportRes.accountCount} 个账号（${exportRes.cookieAccountCount} 个含 Cookie）。${exportRes.savedPath ? `<br/>已保存：<code>${escapeHtml(exportRes.savedPath)}</code>` : ""}</div>
              <div class="sync-ops-row">
                ${exportRes.downloadId != null ? `<button id="sync-file-reveal-btn" class="mini-btn" type="button">打开文件位置</button>` : ""}
                <button id="sync-file-download-btn" class="mini-btn" type="button">保存 .maam 文件</button>
                <button id="sync-file-copy-btn" class="mini-btn" type="button">复制密文</button>
              </div>
            `
                : ""
            }
          </div>
          <div class="sync-section">
            <div class="sync-section-title">导入并解密备份</div>
            <input id="sync-file-picker" class="sync-file-input" type="file" accept=".maam,.json,application/json,text/plain" ${busyAny ? "disabled" : ""} />
            ${modal.fileImportFileName ? `<div class="modal-hint">已读取文件：${escapeHtml(modal.fileImportFileName)}</div>` : ""}
            <textarea id="sync-file-import-json" class="modal-textarea compact-cookie-textarea" rows="3" placeholder="或直接在此粘贴 .maam 加密备份全文" spellcheck="false" ${busyAny ? "disabled" : ""}>${escapeHtml(modal.fileImportJsonDraft)}</textarea>
            <div class="sync-inline-row">
              <input id="sync-file-import-pass" class="modal-input" type="password" maxlength="128" placeholder="输入备份时的解密口令" value="${escapeHtml(modal.fileImportPassDraft)}" autocomplete="off" ${busyAny ? "disabled" : ""} />
              <button id="sync-file-import-btn" class="btn primary" type="button" ${busyAny ? "disabled" : ""}>${modal.fileImportBusy ? "导入中..." : "解密并导入"}</button>
            </div>
          </div>
        `;
    return `
      <div class="${modalOverlayClass()}" role="dialog" aria-modal="true">
        <div class="modal-card sync-modal-card">
          <div class="modal-title">多端加密同步</div>
          <div class="sync-tabs">
            <button id="sync-tab-lan" class="sync-tab-btn ${modal.tab === "lan" ? "active" : ""}" type="button" ${busyAny ? "disabled" : ""}>扫码 / 局域网</button>
            <button id="sync-tab-webdav" class="sync-tab-btn ${modal.tab === "webdav" ? "active" : ""}" type="button" ${busyAny ? "disabled" : ""}>WebDAV 云同步</button>
            <button id="sync-tab-file" class="sync-tab-btn ${modal.tab === "file" ? "active" : ""}" type="button" ${busyAny ? "disabled" : ""}>加密备份文件</button>
          </div>
          <label class="sync-relay-toggle">
            <input id="sync-include-proxy-toggle" type="checkbox" ${modal.includeProxy ? "checked" : ""} ${busyAny ? "disabled" : ""} />
            <span>同步 / 导出时包含账号代理配置（默认关闭，跨设备建议关闭）</span>
          </label>
          ${syncAccountPickerHtml}
          ${tabBody}
          ${
            summary
              ? `<div class="sync-summary-box">同步成功：新增 ${summary.addedAccounts} 个账号，更新 ${summary.updatedAccounts} 个账号，写入 ${summary.importedCookieAccounts} 个登录态${summary.mergedGroups > 0 ? `，合并 ${summary.mergedGroups} 个群聊` : ""}${summary.skippedCookieAccounts > 0 ? `（${summary.skippedCookieAccounts} 个 Cookie 写入跳过）` : ""}</div>`
              : ""
          }
          ${modal.importWarning ? `<div class="sync-warning-box" role="alert">${escapeHtml(modal.importWarning)}</div>` : ""}
          ${modal.copyHint ? `<div class="modal-hint">${escapeHtml(modal.copyHint)}</div>` : ""}
          ${modal.error ? `<div id="modal-error-box" class="update-error-box" role="alert">${escapeHtml(modal.error)}</div>` : ""}
          <div class="modal-footer">
            <button id="modal-cancel-btn" class="btn" type="button" ${busyAny ? "disabled" : ""}>关闭</button>
          </div>
        </div>
      </div>
    `;
  }
  if (modal.kind === "settings") {
    const saving = Boolean(modal.saving);
    const shortcutPresets = [
      { label: "默认", val: "CommandOrControl+Shift+M" },
      { label: "Alt+Space", val: "Alt+Space" },
      { label: "Cmd/Ctrl+Alt+A", val: "CommandOrControl+Alt+A" },
      { label: "禁用", val: "" },
    ];
    const statusText = state.globalShortcutActive
      ? "快捷键已生效"
      : state.globalShortcutError
        ? state.globalShortcutError
        : state.settings.globalShortcut
          ? "未激活"
          : "已禁用";
    const intervalPresets = [
      { label: "5 分钟", val: 5 },
      { label: "15 分钟", val: 15 },
      { label: "30 分钟", val: 30 },
      { label: "仅手动", val: 0 },
    ];
    const isMobile = isMobilePlatform(state.platform);
    const supportsProxy = supportsAccountProxy(state.platform);
    const bridgeStatus = modal.bridgeStatus ?? null;
    const bridgeStatusText = bridgeStatus?.running
      ? `监听中 · ${bridgeStatus.connectedClients} 个扩展已连接`
      : bridgeStatus?.lastError
        ? "启动失败"
        : "未启用";
    const bridgeBusy = Boolean(modal.bridgeBusy);
    const savedBridgeToken = state.settings.browserBridge?.token ?? "";
    return `
      <div class="${modalOverlayClass()} settings-modal-overlay" role="dialog" aria-modal="true">
        <div class="modal-card settings-modal-card">
          <div class="modal-title">${isMobile ? "应用设置" : "桌面端设置"}</div>
          <div class="settings-modal-body">
          ${!isMobile ? `
          <label class="setting-row" for="modal-tray-checkbox">
            <span class="setting-label">关闭主窗口时最小化到系统托盘</span>
            <input id="modal-tray-checkbox" class="setting-checkbox" type="checkbox" ${modal.minimizeToTray ? "checked" : ""} ${saving ? "disabled" : ""} />
          </label>
          ` : ""}
          <label class="setting-row" for="modal-auto-approve-checkbox">
            <span class="setting-label">${isMobile ? "自动审批权限请求（协议模式）" : "自动审批权限请求（前台与后台保活账号）"}</span>
            <input id="modal-auto-approve-checkbox" class="setting-checkbox" type="checkbox" ${modal.autoApprove ? "checked" : ""} ${saving ? "disabled" : ""} />
          </label>
          <div class="modal-hint">${isMobile ? "开启后，单聊/群聊协议模式的工具授权请求将自动允许，并跳过删除/退出/支付等高危操作。" : "开启后，单聊/群聊协议模式与保活网页的工具授权请求将自动允许，并跳过删除/退出/支付等高危操作。"}</div>
          ${!isMobile ? `
          <label class="setting-row" for="modal-isolate-proxy-checkbox">
            <span class="setting-label">同代理仅保活当前账号（防多号同 IP 限流）</span>
            <input id="modal-isolate-proxy-checkbox" class="setting-checkbox" type="checkbox" ${modal.isolateSameProxyKeepAlive ? "checked" : ""} ${saving ? "disabled" : ""} />
          </label>
          <div class="modal-hint">开启后，未配独立代理或共用同一代理的同平台账号仅保持当前活跃窗口，切号自动释放旧窗口；关闭则恢复全部后台预热保活。</div>
          <label class="setting-row" for="modal-account-hotkeys-checkbox">
            <span class="setting-label">启用快捷切号（Ctrl/Cmd+1~9、Ctrl/Cmd+↑/↓ 或 [ ]）</span>
            <input id="modal-account-hotkeys-checkbox" class="setting-checkbox" type="checkbox" ${modal.accountHotkeysEnabled ? "checked" : ""} ${saving ? "disabled" : ""} />
          </label>
          <div class="modal-hint">关闭后主界面和账号网页里这些按键都不切号，账号卡上的快捷药丸也隐藏。</div>
          ` : ""}
          <label class="setting-row">
            <span class="setting-label">启用协议直连加速（Hark / Muse 失败自动回退 WebView）</span>
            <input id="modal-protocol-transport-checkbox" class="setting-checkbox" type="checkbox" ${modal.enableProtocolTransport ? "checked" : ""} ${saving ? "disabled" : ""} />
          </label>
          <div class="setting-field">
            <div class="setting-field-head">
              <span class="modal-desc">Chrome 浏览器伴侣</span>
              <span id="modal-bridge-status-pill" class="shortcut-status-pill ${bridgeStatus?.running ? "ok" : bridgeStatus?.lastError ? "err" : ""}" title="${escapeHtml(bridgeStatus?.lastError ?? bridgeStatusText)}">${escapeHtml(bridgeStatusText)}</span>
            </div>
            <label class="setting-row" for="modal-bridge-enabled-checkbox">
              <span class="setting-label">启用桌面端本地桥接服务（仅限 127.0.0.1 扩展连接）</span>
              <input id="modal-bridge-enabled-checkbox" class="setting-checkbox" type="checkbox" ${modal.bridgeEnabled ? "checked" : ""} ${saving || bridgeBusy ? "disabled" : ""} />
            </label>
            <div class="setting-field-head">
              <label class="modal-desc" for="modal-bridge-port-input">本地端口（1024–65535）</label>
            </div>
            <input id="modal-bridge-port-input" class="modal-input" type="number" min="1024" max="65535" step="1" value="${escapeHtml(String(modal.bridgePort))}" ${saving || bridgeBusy ? "disabled" : ""} />
            <div class="setting-field-head">
              <label class="modal-desc" for="modal-bridge-steps-input">自动执行最大步数（1–30）</label>
            </div>
            <input id="modal-bridge-steps-input" class="modal-input" type="number" min="1" max="30" step="1" value="${escapeHtml(String(modal.bridgeMaxSteps))}" ${saving || bridgeBusy ? "disabled" : ""} />
            <label class="setting-row" for="modal-bridge-approval-checkbox">
              <span class="setting-label">高危操作（密码框/付款/删除/提交）前人工确认</span>
              <input id="modal-bridge-approval-checkbox" class="setting-checkbox" type="checkbox" ${modal.bridgeRequireApproval ? "checked" : ""} ${saving || bridgeBusy ? "disabled" : ""} />
            </label>
            <div class="setting-field-head">
              <label class="modal-desc" for="modal-bridge-token-input">配对密钥</label>
            </div>
            <div style="display: flex; gap: 6px; align-items: center;">
              <input id="modal-bridge-token-input" class="modal-input" type="text" readonly placeholder="点击「应用并启用」自动生成" value="${escapeHtml(savedBridgeToken)}" autocomplete="off" spellcheck="false" style="flex: 1 1 0; min-width: 0;" />
              <button id="modal-bridge-copy-token-btn" class="btn mini-test-btn" type="button" ${!savedBridgeToken || saving || bridgeBusy ? "disabled" : ""}>复制密钥</button>
              <button id="modal-bridge-regen-token-btn" class="btn mini-test-btn" type="button" ${saving || bridgeBusy ? "disabled" : ""}>重置密钥</button>
            </div>
            ${bridgeStatus?.lastError ? `<div class="modal-hint error-hint">${escapeHtml(bridgeStatus.lastError)}</div>` : ""}
            <div class="preset-chips">
              <button id="modal-bridge-apply-btn" class="btn primary" type="button" ${saving || bridgeBusy ? "disabled" : ""}>${bridgeBusy ? "应用中..." : modal.bridgeEnabled ? "应用并启用" : "保存配置"}</button>
              <button id="modal-bridge-open-ext-btn" class="btn mini-test-btn" type="button" ${saving || bridgeBusy ? "disabled" : ""}>一键准备扩展目录</button>
              <button id="modal-bridge-copy-chrome-url-btn" class="btn mini-test-btn" type="button" ${saving || bridgeBusy ? "disabled" : ""}>复制 chrome://extensions</button>
            </div>
            <div class="modal-hint">安装扩展：①点「一键准备扩展目录」②点「复制 chrome://extensions」在 Chrome/Edge 打开并开启开发者模式 ③把 browser-extension 文件夹拖进扩展页面或点「加载未打包的扩展程序」选中该文件夹，再把端口与配对密钥填入扩展。</div>
          </div>
          ${!isMobile ? `
          <div class="setting-field">
            <div class="setting-field-head">
              <label class="modal-desc" for="modal-max-warm-input">后台保活窗口上限</label>
            </div>
            <input id="modal-max-warm-input" class="modal-input" type="number" min="2" max="24" step="1" value="${escapeHtml(String(modal.maxWarmDesktopViews))}" ${saving ? "disabled" : ""} />
            <div class="modal-hint">同时保留的网页实例上限（2–24，默认 10），后台预热、悬停与群聊建页共用。调大立即补预热、增加内存占用；调小在下一轮回收超额的后台页。</div>
          </div>
          <div class="setting-field">
            <div class="setting-field-head">
              <label class="modal-desc" for="modal-idle-reclaim-input">后台空闲自动回收（分钟）</label>
            </div>
            <input id="modal-idle-reclaim-input" class="modal-input" type="number" min="0" max="180" step="1" value="${escapeHtml(String(modal.idleReclaimMins))}" ${saving ? "disabled" : ""} />
            <div class="modal-hint">超过此时长未使用的后台网页将自动释放；设为 0 表示不自动回收。</div>
          </div>
          ` : ""}
          ${!isMobile ? `
          <div class="setting-field">
            <div class="setting-field-head">
              <label class="modal-desc" for="modal-sync-interval-input">后台静默保活 / 额度检测间隔（分钟）</label>
            </div>
            <input id="modal-sync-interval-input" class="modal-input" type="number" min="0" max="120" step="1" value="${escapeHtml(String(modal.silentSyncIntervalMins))}" ${saving ? "disabled" : ""} />
            <div class="preset-chips">
              ${intervalPresets
                .map(
                  (p) =>
                    `<button class="preset-chip" data-sync-interval-preset="${p.val}" type="button" ${saving ? "disabled" : ""}>${escapeHtml(p.label)}</button>`
                )
                .join("")}
            </div>
            <div class="modal-hint">窗口切回与定时检查均受此间隔限制；设为 0 则仅手动刷新。</div>
          </div>
          <div class="setting-field">
            <div class="setting-field-head">
              <label class="modal-desc" for="modal-shortcut-input">全局呼出 / 隐藏快捷键</label>
              <span class="shortcut-status-pill ${state.globalShortcutActive ? "ok" : state.globalShortcutError ? "err" : ""}" title="${escapeHtml(statusText)}">${escapeHtml(state.globalShortcutActive ? "已生效" : state.globalShortcutError ? "注册失败" : "未启用")}</span>
            </div>
            <input id="modal-shortcut-input" class="modal-input" maxlength="80" placeholder="CommandOrControl+Shift+M（留空禁用）" value="${escapeHtml(modal.globalShortcut)}" autocomplete="off" spellcheck="false" ${saving ? "disabled" : ""} />
            <div class="preset-chips">
              ${shortcutPresets
                .map(
                  (p) =>
                    `<button class="preset-chip" data-shortcut-preset="${escapeHtml(p.val)}" type="button" ${saving ? "disabled" : ""}>${escapeHtml(p.label)}</button>`
                )
                .join("")}
            </div>
            ${state.globalShortcutError && !modal.error ? `<div class="modal-hint error-hint">${escapeHtml(state.globalShortcutError)}</div>` : `<div class="modal-hint">在任意应用中按下快捷键即可显示或隐藏主窗口；托盘菜单可完全退出。</div>`}
          </div>
          ` : ""}
          ${supportsProxy ? `
          <div class="setting-field">
            <div class="setting-field-head">
              <span class="modal-desc">手动代理池（排他优先）</span>
              <button id="settings-open-proxy-pool-btn" class="btn mini-test-btn" type="button" ${saving ? "disabled" : ""}>管理代理池 (${(state.proxyPools ?? []).length})</button>
            </div>
            <div class="modal-hint">也可在账号列表顶部工具栏直接点击「代理池」，支持 HTTP / HTTPS / SOCKS5（含账密）、现有独立代理收池与故障切换。</div>
          </div>
          ` : ""}
          ${!isMobile ? `
          <div class="setting-field">
            <label class="setting-row" for="modal-page-state-log-checkbox">
              <span class="setting-label">记录页面状态（Muse 头像/授权卡等）</span>
              <input id="modal-page-state-log-checkbox" class="setting-checkbox" type="checkbox" ${(state.settings.musePageStateLogEnabled ?? true) ? "checked" : ""} ${saving || modal.pageStateLogBusy ? "disabled" : ""} />
            </label>
            <div class="modal-hint">只保存在本机，记录页面状态变化与时间，不记录聊天内容、Cookie 或密钥。出现异常后点「复制最近记录」，内容已脱敏，可直接发来排查。开关即时生效。</div>
            <div class="preset-chips">
              <button id="modal-page-state-log-copy-btn" class="btn mini-test-btn" type="button" ${saving || modal.pageStateLogBusy ? "disabled" : ""}>复制最近记录</button>
              <button id="modal-page-state-log-clear-btn" class="btn mini-test-btn danger-outline" type="button" ${saving || modal.pageStateLogBusy ? "disabled" : ""}>${modal.pageStateLogConfirmClear ? "确认清空？" : "清空记录"}</button>
            </div>
            ${modal.pageStateLogHint ? `<div class="modal-hint" role="status">${escapeHtml(modal.pageStateLogHint)}</div>` : ""}
          </div>
          ` : ""}
          ${!isMobile ? `
          <div class="setting-field">
            <label class="setting-row" for="modal-proto-capture-checkbox">
              <span class="setting-label">协议接口抓包诊断（调试授权弹窗与上传）</span>
              <input id="modal-proto-capture-checkbox" class="setting-checkbox" type="checkbox" ${state.protocolCaptureEnabled ? "checked" : ""} ${saving ? "disabled" : ""} />
            </label>
            <div class="setting-field-head">
              <span class="modal-hint">开启后在右侧账号页面触发一次「允许/拒绝」或图片上传，再点击导出（自动脱敏 Cookie 与密钥）。</span>
              <button id="modal-export-proto-capture-btn" class="btn mini-test-btn" type="button" ${saving ? "disabled" : ""}>导出抓包</button>
            </div>
          </div>
          ` : ""}
          ${modal.error ? `<div id="modal-error-box" class="update-error-box" role="alert">${escapeHtml(modal.error)}</div>` : ""}
          </div>
          <div class="modal-footer">
            <button id="modal-cancel-btn" class="btn" type="button" ${saving ? "disabled" : ""}>取消</button>
            <button id="modal-confirm-btn" class="btn primary" type="button" ${saving ? "disabled" : ""}>${saving ? "保存中..." : "保存"}</button>
          </div>
        </div>
      </div>
    `;
  }
  if (modal.kind === "add" || modal.kind === "rename") {
    const creating = modal.kind === "add";
    const saving = Boolean(modal.saving);
    const proxyTesting = Boolean(modal.proxyTesting);
    const supportsProxy = supportsAccountProxy(platform);
    const title = creating
      ? `新增 ${escapeHtml(provider.shortName)} 账号`
      : "账号设置";
    const aliasPlaceholder = creating
      ? "备注名称（留空则自动获取登录邮箱）"
      : "备注名称（留空保留原备注）";
    const testRes = modal.proxyTestResult;
    const renameAcc = modal.kind === "rename" ? modal.account : null;
    const currentAcc = renameAcc
      ? (state.accounts.find(
          (a) => a.providerId === renameAcc.providerId && a.uuid === renameAcc.uuid
        ) ?? renameAcc)
      : null;
    const cookieInfo = currentAcc ? formatCookieExpiry(currentAcc) : null;
    // 自定义头像预览：草稿优先（"" 表示待恢复默认），否则用账号的自定义头像，再 fallback 平台头像
    const pendingCustomAvatar =
      modal.customAvatarDraft !== undefined ? modal.customAvatarDraft : currentAcc?.customAvatarUrl;
    const previewAvatarUrl =
      modal.customAvatarDraft !== undefined
        ? modal.customAvatarDraft || currentAcc?.avatarUrl || null
        : currentAcc?.customAvatarUrl || currentAcc?.avatarUrl || null;
    const hasCustomAvatar = Boolean(pendingCustomAvatar);
    const avatarBusy = Boolean(modal.customAvatarBusy);
    const pendingStillAvatar =
      modal.customStillAvatarDraft !== undefined
        ? modal.customStillAvatarDraft
        : currentAcc?.customStillAvatarUrl;
    const stillPreviewUrl =
      modal.customStillAvatarDraft !== undefined
        ? modal.customStillAvatarDraft || currentAcc?.avatarUrl || null
        : currentAcc?.customStillAvatarUrl || currentAcc?.avatarUrl || null;
    const hasStillAvatar = Boolean(pendingStillAvatar);
    const stillAvatarBusy = Boolean(modal.customStillAvatarBusy);
    return `
      <div class="${modalOverlayClass()}" role="dialog" aria-modal="true">
        <div class="modal-card">
          <div class="modal-title">${title}</div>
          <input id="modal-alias-input" class="modal-input" maxlength="60" placeholder="${aliasPlaceholder}" aria-label="备注名称" value="${escapeHtml(modal.draft)}" ${saving ? "disabled" : ""} />
          ${!creating && (currentAcc?.providerId === "muse" || currentAcc?.providerId === "hark" || currentAcc?.providerId === "today") ? `
            <label class="modal-desc">${currentAcc?.providerId === "muse" ? "主头像（左栏账号列表；可上传图片或 MP4 动态头像）" : "账号头像（Hark / Today 账号可自定义）"}</label>
            <div class="avatar-upload-row">
              ${previewAvatarUrl && currentAcc && isVideoAvatarUrl(previewAvatarUrl)
                ? (previewAvatarUrl.startsWith("data:video/mp4;base64,")
                    ? `<div class="avatar has-photo avatar-upload-preview"><video class="avatar-video" data-avatar-video-key="preview:${escapeHtml(currentAcc.providerId)}:${escapeHtml(currentAcc.uuid)}" data-avatar-video-marker="${escapeHtml(videoAvatarIdentity(previewAvatarUrl))}" src="${escapeHtml(previewAvatarUrl)}" muted loop autoplay playsinline preload="auto" aria-hidden="true" draggable="false"></video></div>`
                    : renderVideoAvatarHtml(currentAcc, "preview", "avatar-upload-preview"))
                : previewAvatarUrl
                  ? `<div class="avatar has-photo avatar-upload-preview"><img src="${escapeHtml(previewAvatarUrl)}" class="avatar-photo" alt="" draggable="false" /></div>`
                  : `<div class="avatar ${escapeHtml(currentAcc?.providerId ?? "hark")} avatar-upload-preview">${escapeHtml(currentAcc ? computeAvatarText(currentAcc) : "#")}</div>`}
              <div class="avatar-upload-actions">
                <button id="modal-avatar-upload-btn" class="btn" type="button" ${saving || avatarBusy ? "disabled" : ""}>${avatarBusy ? "处理中..." : "上传头像"}</button>
                <input id="modal-avatar-file-input" type="file" accept="${currentAcc?.providerId === "muse" ? "image/png,image/jpeg,image/webp,video/mp4,.mp4" : "image/png,image/jpeg,image/webp"}" hidden />
                ${hasCustomAvatar ? `<button id="modal-avatar-reset-btn" class="btn" type="button" ${saving || avatarBusy ? "disabled" : ""}>恢复默认</button>` : ""}
              </div>
            </div>
            <div class="modal-hint">${currentAcc?.providerId === "muse" ? "图片会压到 256px 以内；MP4 动态头像不超过 3MB 且只存本机、不进同步包。恢复默认后用回 Muse 平台头像或首字母。" : "图片会先压到 256px 以内再保存，只存在本机配置里，不会上传到任何服务器；恢复默认后用回平台头像或首字母。"}</div>
            ${currentAcc?.providerId === "muse" ? `
            <label class="modal-desc">静态头像（顶部置顶条等静态位置，单独上传）</label>
            <div class="avatar-upload-row">
              ${stillPreviewUrl
                ? `<div class="avatar has-photo avatar-upload-preview"><img src="${escapeHtml(stillPreviewUrl)}" class="avatar-photo" alt="" draggable="false" /></div>`
                : `<div class="avatar ${escapeHtml(currentAcc?.providerId ?? "muse")} avatar-upload-preview">${escapeHtml(currentAcc ? computeAvatarText(currentAcc) : "#")}</div>`}
              <div class="avatar-upload-actions">
                <button id="modal-still-avatar-upload-btn" class="btn" type="button" ${saving || stillAvatarBusy ? "disabled" : ""}>${stillAvatarBusy ? "处理中..." : "上传静态头像"}</button>
                <input id="modal-still-avatar-file-input" type="file" accept="image/png,image/jpeg,image/webp,video/mp4,video/webm,video/quicktime,.mp4,.webm,.mov,.m4v" hidden />
                ${hasStillAvatar ? `<button id="modal-still-avatar-reset-btn" class="btn" type="button" ${saving || stillAvatarBusy ? "disabled" : ""}>清除静态头像</button>` : ""}
              </div>
            </div>
            <div class="modal-hint">左栏用上面的动态头像，置顶条等位置用这张静态图；不传则回退平台头像。可传图片，或传视频自动取首帧当静态图（视频本体不保存）。压到 256px 以内，随 WebDAV 同步（加密）到另一台。</div>
            ` : ""}
          ` : ""}
          ${supportsProxy ? `
            <label class="modal-desc" for="modal-proxy-input">独立代理（HTTP / SOCKS5，留空使用系统网络）</label>
            <div class="proxy-input-row">
              <input id="modal-proxy-input" class="modal-input" maxlength="512" placeholder="http://127.0.0.1:7890 或 socks5://user:pass@ip:port" value="${escapeHtml(modal.proxyDraft)}" autocomplete="off" spellcheck="false" ${saving ? "disabled" : ""} />
              <button id="proxy-test-btn" class="btn mini-test-btn" type="button" ${saving || proxyTesting ? "disabled" : ""}>${proxyTesting ? "测速中..." : "测试连接"}</button>
            </div>
            ${testRes ? `<div id="proxy-test-result" class="proxy-test-box ${testRes.ok ? "ok" : "err"}">${escapeHtml(testRes.message)}</div>` : ""}
            <div class="modal-hint">作用于内嵌页面、协议直连与外部浏览器的 Muse 流量（更新检查不走此代理）；支持 Resin 粘性模板 <code>{account}</code>、<code>{provider}</code>、<code>{short_uuid}</code>。</div>
          ` : ""}
          <label class="modal-desc" for="modal-timezone-input">自定义时区（留空跟随系统）</label>
          <input id="modal-timezone-input" class="modal-input" maxlength="64" placeholder="IANA 时区（例如 America/New_York、Asia/Tokyo）" value="${escapeHtml(modal.timezoneDraft)}" autocomplete="off" spellcheck="false" ${saving ? "disabled" : ""} />
          <div class="preset-chips">
            ${TIMEZONE_PRESETS.map(
              (p) =>
                `<button class="preset-chip" data-timezone-preset="${escapeHtml(p.value)}" type="button" ${saving ? "disabled" : ""}>${escapeHtml(p.label)}</button>`
            ).join("")}
          </div>
          <div class="modal-hint">${platform === "windows" ? "通过 WebView2 原生接口按账号独立生效，留空则使用系统时区。" : "文档加载前注入该账号独立页面，支持夏令时，留空则使用系统时区。"}</div>
          ${!creating && (currentAcc?.providerId === "hark" || currentAcc?.providerId === "muse") ? `
            <label class="modal-check-row">
              <input id="modal-lightweight-toggle" class="setting-checkbox" type="checkbox" ${modal.lightweightChat ? "checked" : ""} ${saving ? "disabled" : ""} />
              <span>原生轻量单聊模式（直接用协议卡片对话并释放右侧 WebView 内存；遇到授权确认或复杂网页操作时可随时切回网页端）</span>
            </label>
          ` : ""}
          ${cookieInfo ? `<div class="cookie-detail-box ${cookieInfo.tone}" title="${escapeHtml(cookieInfo.tooltip)}"><span class="cookie-expiry-dot"></span><span>${escapeHtml(cookieInfo.detailText)}</span></div>` : ""}
          <div class="cookie-import-section">
            <label class="modal-desc" for="modal-cookie-import-input">${creating ? "导入 Cookie（可选，支持从 Chrome 等浏览器登录后粘贴）" : "导入 Cookie（支持从 Chrome 等浏览器登录后粘贴）"}</label>
            <textarea id="modal-cookie-import-input" class="modal-textarea compact-cookie-textarea" rows="3" placeholder="粘贴 Cookie 请求头（a=1; b=2）、Netscape cookies.txt 或浏览器导出的 JSON 数组..." ${saving ? "disabled" : ""}>${escapeHtml(modal.cookieDraft ?? "")}</textarea>
            ${creating ? `
              <div class="modal-hint">留空则创建后手动登录；粘贴 Cookie 后点击「创建并打开」将直接导入并登录。</div>
            ` : `
              <div class="cookie-import-actions">
                <span class="modal-hint">适用于 Google OAuth 无法在内置窗口直接登录的场景；导入后自动刷新当前账号。</span>
                <button id="modal-import-cookie-btn" class="btn mini-test-btn" type="button" ${saving || modal.cookieImporting ? "disabled" : ""}>${modal.cookieImporting ? "导入中..." : "导入 Cookie"}</button>
              </div>
            `}
          </div>
          ${modal.error ? `<div id="modal-error-box" class="update-error-box" role="alert">${escapeHtml(modal.error)}</div>` : ""}
          <div class="modal-footer">
            ${!creating ? `<button id="modal-clear-data-btn" class="btn danger-outline left-action" type="button" ${saving ? "disabled" : ""}>${modal.clearStillValid ? "仍然强制清理" : modal.confirmClear ? "确认清空？" : "清空登录缓存"}</button>` : ""}
            <button id="modal-cancel-btn" class="btn" type="button" ${saving ? "disabled" : ""}>取消</button>
            <button id="modal-confirm-btn" class="btn primary" type="button" ${saving ? "disabled" : ""}>${saving ? (creating ? "创建中..." : "保存中...") : (creating ? "创建并打开" : "保存")}</button>
          </div>
        </div>
      </div>
    `;
  }
  if (modal.kind === "group") {
    const gModal = modal;
    const editing = Boolean(gModal.group);
    const saving = Boolean(gModal.saving);
    const extAgents = state.externalAgents ?? [];
    const eligibleCount =
      state.accounts.filter((a) => isAccountGroupEligible(state, a)).length + extAgents.length;
    const activeAccountCount = state.accounts.filter(
      (a) => !isDormantProviderId(state, a.providerId)
    ).length;
    const ineligibleCount = activeAccountCount + extAgents.length - eligibleCount;
    const dormantMembers = editing
      ? gModal.selectedMembers.filter((m) => isDormantProviderId(state, m.providerId))
      : [];
    const dormantRetainedHtml =
      dormantMembers.length > 0
        ? `
          <div class="group-picker-section">
            <div class="group-picker-provider"><span>已移除平台成员（保留）</span></div>
            <div class="group-member-list">
              ${dormantMembers
                .map((m) => {
                  const meta = resolveMemberMeta(state, m);
                  return `
                    <button class="group-member-option selected" type="button" disabled title="平台已移除，当前版本不可用；成员与数据保留，不会被删除">
                      <span class="group-check-box">✓</span>
                      ${renderMemberAvatarNode(state, meta.acc, meta.alias, "mini", undefined, "group-picker")}
                      <span class="group-option-meta">
                        <span class="group-option-name">${escapeHtml(meta.alias)}</span>
                        <span class="group-option-sub">不可用（平台已移除，数据保留）</span>
                      </span>
                    </button>
                  `;
                })
                .join("")}
            </div>
          </div>
        `
        : "";
    const selectedActiveCount = gModal.selectedMembers.filter(
      (m) => !isDormantProviderId(state, m.providerId)
    ).length;

    const providerGroupsHtml = state.providers
      .filter((p) => p.enabled)
      .map((p) => {
        const accs = state.accounts.filter((a) => {
          if (a.providerId !== p.id) return false;
          if (isAccountGroupEligible(state, a)) return true;
          return Boolean(
            editing &&
              a.authState !== "logged_out" &&
              gModal.selectedMembers.some((m) => m.providerId === a.providerId && m.uuid === a.uuid)
          );
        });
        if (accs.length === 0) return "";
        return `
          <div class="group-picker-section">
            <div class="group-picker-provider">${renderProviderLogo(p, "group-picker-plogo")}<span>${escapeHtml(p.shortName)}</span></div>
            <div class="group-member-list">
              ${accs
                .map((acc) => {
                  const checked = gModal.selectedMembers.some(
                    (m) => m.providerId === acc.providerId && m.uuid === acc.uuid
                  );
                  const cookieHint = formatCookieExpiry(acc);
                  return `
                    <button
                      class="group-member-option ${checked ? "selected" : ""}"
                      data-toggle-group-member="1"
                      data-member-provider="${escapeHtml(acc.providerId)}"
                      data-member-uuid="${escapeHtml(acc.uuid)}"
                      type="button"
                      ${saving ? "disabled" : ""}
                    >
                      <span class="group-check-box">${checked ? "✓" : ""}</span>
                      ${renderMemberAvatarNode(state, acc, acc.alias, "mini", undefined, "group-picker")}
                      <span class="group-option-meta">
                        <span class="group-option-name">${escapeHtml(acc.alias)}</span>
                        ${cookieHint ? `<span class="group-option-sub">${escapeHtml(cookieHint.shortText)}</span>` : ""}
                      </span>
                    </button>
                  `;
                })
                .join("")}
            </div>
          </div>
        `;
      })
      .filter(Boolean)
      .join("");

    const extKindGroups: Array<{ kind: ExternalAgentKind; title: string; pid: "api" | "cli" }> = [
      { kind: "openai_api", title: "OpenAI API", pid: "api" },
      { kind: "local_cli", title: "本地 CLI", pid: "cli" },
    ];
    const externalGroupHtml = extKindGroups
      .map(({ kind, title, pid }) => {
        const list = extAgents.filter((e) => e.kind === kind);
        if (list.length === 0) return "";
        return `
          <div class="group-picker-section">
            <div class="group-picker-provider"><span>${escapeHtml(title)}</span><span class="group-provider-tag">直连</span></div>
            <div class="group-member-list">
              ${list
                .map((ext) => {
                  const checked = gModal.selectedMembers.some(
                    (m) => m.providerId === pid && m.uuid === ext.id
                  );
                  const sub =
                    ext.kind === "openai_api"
                      ? ext.model
                      : ext.command;
                  return `
                    <button
                      class="group-member-option ${checked ? "selected" : ""}"
                      data-toggle-group-member="1"
                      data-member-provider="${pid}"
                      data-member-uuid="${escapeHtml(ext.id)}"
                      type="button"
                      ${saving ? "disabled" : ""}
                    >
                      <span class="group-check-box">${checked ? "✓" : ""}</span>
                      ${renderMemberAvatarNode(state, undefined, ext.name, "mini", ext.kind)}
                      <span class="group-option-meta">
                        <span class="group-option-name">${escapeHtml(ext.name)}</span>
                        <span class="group-option-sub">${escapeHtml(sub)}</span>
                      </span>
                    </button>
                  `;
                })
                .join("")}
            </div>
          </div>
        `;
      })
      .filter(Boolean)
      .join("");

    const pickerContent = `${providerGroupsHtml}${externalGroupHtml}`;
    const hintText = formatGroupPickerHint(
      eligibleCount,
      ineligibleCount,
      gModal.selectedMembers.length,
      Boolean(pickerContent)
    );

    return `
      <div class="${modalOverlayClass()}" role="dialog" aria-modal="true">
        <div class="modal-card group-modal-card">
          <div class="modal-title">${editing ? `编辑「${escapeHtml(gModal.group!.name)}」` : "创建群聊"}</div>
          <input id="modal-group-name-input" class="modal-input" maxlength="32" placeholder="群聊名称（如：产品头脑风暴）" aria-label="群聊名称" value="${escapeHtml(gModal.nameDraft)}" ${saving ? "disabled" : ""} />
          <div class="group-picker-head-row">
            <div class="modal-desc">选择参与群聊的网页账号或 API / CLI 成员</div>
            <button id="open-external-agents-from-group-btn" class="mini-btn primary-text" type="button" ${saving ? "disabled" : ""}>+ 管理 API/CLI</button>
          </div>
          <div class="group-member-picker">
            ${pickerContent || dormantRetainedHtml ? `${pickerContent}${dormantRetainedHtml}` : `<div class="group-picker-empty">当前没有可用成员，可登录网页或点击右上角添加 API / CLI</div>`}
          </div>
          <div id="modal-group-hint" class="modal-hint">${escapeHtml(hintText)}</div>
          ${gModal.error ? `<div id="modal-error-box" class="update-error-box" role="alert">${escapeHtml(gModal.error)}</div>` : ""}
          <div class="modal-footer">
            <button id="modal-cancel-btn" class="btn" type="button" ${saving ? "disabled" : ""}>取消</button>
            <button id="modal-confirm-btn" class="btn primary" type="button" ${saving || selectedActiveCount === 0 ? "disabled" : ""}>${saving ? (editing ? "保存中..." : "创建中...") : (editing ? "保存" : "创建群聊")}</button>
          </div>
        </div>
      </div>
    `;
  }
  if (modal.kind === "group-knowledge") {
    const kModal = modal;
    const saving = Boolean(kModal.saving);
    const enabledCount = kModal.skillsDraft.filter((s) => s.enabled).length;
    const latestGroup = state.groupChats.find((g) => g.id === kModal.group.id) ?? kModal.group;

    let tabBody = "";
    if (kModal.tab === "context") {
      tabBody = `
        <div class="modal-desc">所有被 @ 唤醒的成员在首次进入或配置变更后自动增量同步此上下文，API / CLI 成员每轮自动携带。</div>
        <textarea
          id="modal-group-context-input"
          class="modal-textarea"
          rows="8"
          maxlength="8000"
          placeholder="例如：项目采用 Tauri + Rust + TypeScript；核心约束是低内存；当前正在排查…"
          ${saving ? "disabled" : ""}
        >${escapeHtml(kModal.contextDraft)}</textarea>
        <div class="modal-hint"><span id="modal-group-context-count">${kModal.contextDraft.length}</span>/8000 字符 · 也可点消息「沉淀上下文」或顶部「沉淀本轮结论」</div>
      `;
    } else if (kModal.tab === "skills") {
      const presetsHtml = GROUP_SKILL_PRESETS.map((p, idx) => {
        const added = kModal.skillsDraft.some((s) => s.name === p.name);
        return `<button class="skill-preset-chip" data-add-skill-preset="${idx}" type="button" ${saving || added ? "disabled" : ""}>${added ? `✓ ${escapeHtml(p.name)}` : `+ ${escapeHtml(p.name)}`}</button>`;
      }).join("");

      const skillsHtml =
        kModal.skillsDraft.length === 0
          ? `<div class="group-picker-empty">暂未添加共享技能，可点击上方预设或下方自定义添加。</div>`
          : kModal.skillsDraft
              .map(
                (s) => `
              <div class="skill-card ${s.enabled ? "" : "disabled"}">
                <div class="skill-card-head">
                  <label class="skill-toggle-label">
                    <input type="checkbox" data-toggle-skill-id="${escapeHtml(s.id)}" ${s.enabled ? "checked" : ""} ${saving ? "disabled" : ""} />
                    <span class="skill-card-name">${escapeHtml(s.name)}</span>
                  </label>
                  <div class="skill-card-ops">
                    <button class="mini-btn" data-edit-skill-id="${escapeHtml(s.id)}" type="button" ${saving ? "disabled" : ""}>编辑</button>
                    <button class="mini-btn danger-text" data-delete-skill-id="${escapeHtml(s.id)}" type="button" ${saving ? "disabled" : ""}>删除</button>
                  </div>
                </div>
                <div class="skill-card-desc">${escapeHtml(s.description || s.content)}</div>
              </div>
            `
              )
              .join("");

      tabBody = `
        <div class="skill-presets-row">
          <span class="skill-presets-label">预设：</span>
          ${presetsHtml}
        </div>
        <div class="skills-list">${skillsHtml}</div>
        <div class="skill-editor-box">
          <div class="skill-editor-title">${kModal.editingSkillId ? "编辑共享技能" : "添加自定义技能"}</div>
          <input id="modal-skill-name-input" class="modal-input" maxlength="48" placeholder="技能名称（如：代码审查规范）" value="${escapeHtml(kModal.skillNameDraft)}" ${saving ? "disabled" : ""} />
          <input id="modal-skill-desc-input" class="modal-input" maxlength="120" placeholder="简短说明（选填）" value="${escapeHtml(kModal.skillDescDraft)}" ${saving ? "disabled" : ""} />
          <textarea id="modal-skill-content-input" class="modal-textarea" rows="3" maxlength="2000" placeholder="输入注入给各 AI 成员的技能指令原文…" ${saving ? "disabled" : ""}>${escapeHtml(kModal.skillContentDraft)}</textarea>
          <div class="skill-editor-actions">
            ${kModal.editingSkillId ? `<button id="modal-skill-cancel-edit-btn" class="mini-btn" type="button" ${saving ? "disabled" : ""}>取消编辑</button>` : ""}
            <button id="modal-skill-save-btn" class="mini-btn primary-text" type="button" ${saving ? "disabled" : ""}>${kModal.editingSkillId ? "更新技能" : "+ 添加技能"}</button>
          </div>
        </div>
      `;
    } else if (kModal.tab === "roles") {
      const roleRowsHtml = latestGroup.members
        .map((m) => {
          const meta = resolveMemberMeta(state, m);
          const curRole =
            kModal.rolesDraft.find((r) => sameAccountKey(r.member, m))?.role ?? "";
          const rawBinding = !meta.isExternal
            ? (latestGroup.threadBindings ?? []).find((tb) => sameAccountKey(tb.member, m))
            : undefined;
          // muse://session-reset/<ts> 是重置标记，不是真绑定：
          // 按未绑定展示，下次群发新建专属会话后被真绑定覆盖。
          const binding =
            rawBinding && !rawBinding.threadUrl.startsWith("muse://session-reset/")
              ? rawBinding
              : undefined;
          let boundShort = "";
          if (binding) {
            try {
              const u = new URL(binding.threadUrl);
              boundShort = `${u.hostname}${u.pathname}`;
            } catch {
              boundShort = binding.threadUrl;
            }
          }
          // 文案按实际机制说：Muse 协议群发走群专属会话
          // （muse://session/<id> 绑定，首次自动创建），不落主聊；
          // 旧 https 绑定记录发送时忽略并覆盖。Hark 绑定的多半
          // 正是主聊天；通用网页成员在网址带会话号时才可能新开
          // 并绑定一个会话；API / CLI 无状态。
          const boundLabel =
            m.providerId === "muse"
              ? binding?.threadUrl.startsWith("muse://session/")
                ? "已绑定群聊专属会话（不落主聊）"
                : "旧会话绑定记录（下次群发自动换成群专属会话）"
              : m.providerId === "hark"
                ? "已绑定会话（通常为主聊天）"
                : "已绑定会话";
          const unboundLabel =
            m.providerId === "muse"
              ? "首次协议群发时自动创建并绑定群专属会话，不落主聊"
              : m.providerId === "hark"
                ? "使用账号主聊天（群聊消息会出现在日常聊天里）"
                : "首次发消息时尽量新开会话，网址带会话号才绑定得上";
          const bindingHtml = meta.dormant
            ? `<div class="role-thread-row"><span class="thread-unbound-tag">平台已移除，当前版本不可用；成员、角色与会话绑定保留</span></div>`
            : meta.isExternal
            ? `<div class="role-thread-row"><span class="thread-stateless-tag">无状态直连（每轮携带完整上下文）</span></div>`
            : binding
              ? `
                <div class="role-thread-row">
                  <span class="thread-bound-pill" title="${escapeHtml(binding.threadUrl)}">${boundLabel} · ${escapeHtml(boundShort)}</span>
                  <button class="mini-btn" data-reset-thread-provider="${escapeHtml(m.providerId)}" data-reset-thread-uuid="${escapeHtml(m.uuid)}" type="button" ${saving ? "disabled" : ""}>重置会话</button>
                </div>
              `
              : `<div class="role-thread-row"><span class="thread-unbound-tag">${unboundLabel}</span></div>`;

          return `
            <div class="role-row">
              <div class="role-member-meta">
                ${renderMemberAvatarNode(state, meta.acc, meta.alias, "mini", meta.ext?.kind, `group-roles:${latestGroup.id}`)}
                <span class="role-member-name">${escapeHtml(meta.alias)}</span>
                <span class="group-provider-tag">${escapeHtml(meta.providerShort)}</span>
              </div>
              <input
                class="modal-input role-input"
                maxlength="120"
                data-role-provider="${escapeHtml(m.providerId)}"
                data-role-uuid="${escapeHtml(m.uuid)}"
                placeholder="成员分工（如：前端性能优化与交互评审）"
                value="${escapeHtml(curRole)}"
                ${saving ? "disabled" : ""}
              />
              ${bindingHtml}
            </div>
          `;
        })
        .join("");

      tabBody = `
        <div class="modal-desc">配置各成员专属分工指令，并可查看/重置成员的会话绑定。Muse 协议群发使用群专属会话，不落主聊；Hark 群聊消息发在账号主聊天里。</div>
        <div class="role-list">${roleRowsHtml || `<div class="group-picker-empty">暂无成员</div>`}</div>
      `;
    } else {
      const snap = kModal.adaptersSnap;
      const chipsHtml = (snap?.adapters ?? [])
        .map(
          (a) =>
            `<span class="adapter-chip" title="${escapeHtml(a.hostPatterns.join(", "))}">${escapeHtml(a.name)} (${escapeHtml(a.id)})</span>`
        )
        .join("");
      tabBody = `
        <div class="modal-desc">声明式网站适配器（内置 Muse / Hark 规则，可按需热覆盖选择器）与 Fetch/SSE 只读挂钩协同工作。</div>
        <div class="adapter-chip-row">${chipsHtml || `<span class="modal-hint">正在读取规则…</span>`}</div>
        <div class="modal-hint">覆盖规则文件（保存即热生效，无需重编译）：<code>${escapeHtml(snap?.overridePath ?? "site_adapters.json")}</code></div>
        <textarea
          id="modal-adapters-json-input"
          class="modal-textarea code"
          rows="7"
          placeholder='可选：输入 JSON 数组覆盖内置规则，例如 [{"id":"muse","name":"Muse","hostPatterns":["muse.ai"],"composerSelectors":["textarea"]}]'
          ${saving ? "disabled" : ""}
        >${escapeHtml(kModal.adaptersJsonDraft)}</textarea>
        <div class="skill-editor-actions">
          <button id="modal-adapters-reset-btn" class="mini-btn" type="button" ${saving || !snap?.hasOverrides ? "disabled" : ""}>恢复内置默认</button>
        </div>
      `;
    }

    const confirmLabel =
      kModal.tab === "adapters"
        ? saving ? "保存中..." : "保存并热生效"
        : saving ? "保存中..." : "保存配置";

    return `
      <div class="${modalOverlayClass()}" role="dialog" aria-modal="true">
        <div class="modal-card group-knowledge-modal-card">
          <div class="modal-title">共享上下文 & 技能 · ${escapeHtml(latestGroup.name)}</div>
          <div class="knowledge-tabs">
            <button class="knowledge-tab ${kModal.tab === "context" ? "active" : ""}" data-knowledge-tab="context" type="button" ${saving ? "disabled" : ""}>共享上下文</button>
            <button class="knowledge-tab ${kModal.tab === "skills" ? "active" : ""}" data-knowledge-tab="skills" type="button" ${saving ? "disabled" : ""}>共享技能 (${enabledCount})</button>
            <button class="knowledge-tab ${kModal.tab === "roles" ? "active" : ""}" data-knowledge-tab="roles" type="button" ${saving ? "disabled" : ""}>分工 &amp; 会话</button>
            <button class="knowledge-tab ${kModal.tab === "adapters" ? "active" : ""}" data-knowledge-tab="adapters" type="button" ${saving ? "disabled" : ""}>站点规则${kModal.adaptersSnap?.hasOverrides ? " *" : ""}</button>
          </div>
          ${tabBody}
          ${kModal.error ? `<div id="modal-error-box" class="update-error-box" role="alert">${escapeHtml(kModal.error)}</div>` : ""}
          <div class="modal-footer">
            <button id="modal-cancel-btn" class="btn" type="button" ${saving ? "disabled" : ""}>取消</button>
            <button id="modal-confirm-btn" class="btn primary" type="button" ${saving ? "disabled" : ""}>${confirmLabel}</button>
          </div>
        </div>
      </div>
    `;
  }
  if (modal.kind === "external-agents") {
    const eModal = modal;
    const saving = Boolean(eModal.saving);
    const agents = state.externalAgents ?? [];
    const presetsHtml = EXTERNAL_AGENT_PRESETS.map(
      (p, idx) =>
        `<button class="skill-preset-chip" data-ext-preset-idx="${idx}" type="button" ${saving ? "disabled" : ""}>+ ${escapeHtml(p.label)}</button>`
    ).join("");
    const listHtml =
      agents.length === 0
        ? `<div class="group-picker-empty">暂未配置 API 或本地 CLI 成员，可点击下方预设或手动添加。</div>`
        : agents
            .map((ext) => {
              const desc =
                ext.kind === "openai_api"
                  ? `${ext.model} · ${ext.baseUrl}`
                  : `${ext.command} ${ext.args.join(" ")}`.trim();
              return `
                <div class="ext-agent-card">
                  <div class="ext-agent-main">
                    ${renderMemberAvatarNode(state, undefined, ext.name, "mini", ext.kind)}
                    <div class="ext-agent-meta">
                      <div class="ext-agent-name">${escapeHtml(ext.name)}</div>
                      <div class="ext-agent-sub">${escapeHtml(desc)}</div>
                    </div>
                  </div>
                  <div class="skill-card-ops">
                    <button class="mini-btn primary-text" data-ext-direct-id="${escapeHtml(ext.id)}" type="button" ${saving ? "disabled" : ""}>单聊</button>
                    <button class="mini-btn" data-edit-ext-id="${escapeHtml(ext.id)}" type="button" ${saving ? "disabled" : ""}>编辑</button>
                    <button class="mini-btn danger-text" data-delete-ext-id="${escapeHtml(ext.id)}" type="button" ${saving ? "disabled" : ""}>删除</button>
                  </div>
                </div>
              `;
            })
            .join("");

    const fieldsHtml =
      eModal.formKind === "openai_api"
        ? `
          <input id="ext-agent-url-input" class="modal-input" maxlength="260" placeholder="Base URL（例如 https://api.deepseek.com/v1 或 http://127.0.0.1:11434/v1）" value="${escapeHtml(eModal.baseUrlDraft)}" ${saving ? "disabled" : ""} />
          <input id="ext-agent-key-input" class="modal-input" maxlength="512" type="password" placeholder="API Key（本机 Ollama 可留空）" value="${escapeHtml(eModal.apiKeyDraft)}" ${saving ? "disabled" : ""} />
          <input id="ext-agent-model-input" class="modal-input" maxlength="120" placeholder="模型名称（例如 gpt-4o / deepseek-chat / qwen2.5:14b）" value="${escapeHtml(eModal.modelDraft)}" ${saving ? "disabled" : ""} />
        `
        : `
          <input id="ext-agent-cmd-input" class="modal-input" maxlength="260" placeholder="CLI 命令（例如 claude / codex）" value="${escapeHtml(eModal.commandDraft)}" ${saving ? "disabled" : ""} />
          <input id="ext-agent-args-input" class="modal-input" maxlength="400" placeholder="命令参数，空格分隔（例如 -p 或 exec {prompt}；无 {prompt} 时走 stdin）" value="${escapeHtml(eModal.argsDraft)}" ${saving ? "disabled" : ""} />
          <input id="ext-agent-workdir-input" class="modal-input" maxlength="260" placeholder="工作目录（选填，例如 /Users/name/project）" value="${escapeHtml(eModal.workdirDraft)}" ${saving ? "disabled" : ""} />
        `;

    return `
      <div class="${modalOverlayClass()}" role="dialog" aria-modal="true">
        <div class="modal-card group-knowledge-modal-card">
          <div class="modal-title">API / 本地 CLI 混合成员</div>
          <div class="modal-desc">配置直连 OpenAI 兼容接口或本地 CLI（如 Claude Code / Codex），与网页端账号混编入同一个群聊。</div>
          <div class="ext-agent-list">${listHtml}</div>
          <div class="skill-presets-row">
            <span class="skill-presets-label">快速填充：</span>
            ${presetsHtml}
          </div>
          <div class="skill-editor-box">
            <div class="ext-form-head">
              <span class="skill-editor-title">${eModal.editingId ? "编辑成员" : "新增直连成员"}</span>
              <div class="ext-kind-switch">
                <button class="mini-btn ${eModal.formKind === "openai_api" ? "primary-text" : ""}" data-ext-kind="openai_api" type="button" ${saving ? "disabled" : ""}>OpenAI API</button>
                <button class="mini-btn ${eModal.formKind === "local_cli" ? "primary-text" : ""}" data-ext-kind="local_cli" type="button" ${saving ? "disabled" : ""}>本地 CLI</button>
              </div>
            </div>
            <input id="ext-agent-name-input" class="modal-input" maxlength="40" placeholder="群聊显示名称（如：Claude-Code / DeepSeek）" value="${escapeHtml(eModal.nameDraft)}" ${saving ? "disabled" : ""} />
            ${fieldsHtml}
            <div class="skill-editor-actions">
              ${eModal.editingId ? `<button id="ext-agent-cancel-edit-btn" class="mini-btn" type="button" ${saving ? "disabled" : ""}>取消编辑</button>` : ""}
              <button id="ext-agent-save-btn" class="mini-btn primary-text" type="button" ${saving ? "disabled" : ""}>${saving ? "保存中..." : eModal.editingId ? "更新成员" : "+ 保存成员"}</button>
            </div>
          </div>
          ${eModal.error ? `<div id="modal-error-box" class="update-error-box" role="alert">${escapeHtml(eModal.error)}</div>` : ""}
          <div class="modal-footer">
            <button id="modal-cancel-btn" class="btn primary" type="button" ${saving ? "disabled" : ""}>完成</button>
          </div>
        </div>
      </div>
    `;
  }
  if (modal.kind === "delete-group") {
    return `
      <div class="${modalOverlayClass()}" role="dialog" aria-modal="true">
        <div class="modal-card">
          <div class="modal-title">删除群聊「${escapeHtml(modal.group.name)}」</div>
          <div class="modal-desc">将删除该群聊及本地群聊记录。各成员账号与原生网页历史不受影响。</div>
          <div class="modal-footer">
            <button id="modal-cancel-btn" class="btn" type="button">取消</button>
            <button id="modal-confirm-btn" class="btn danger" type="button">确认删除</button>
          </div>
        </div>
      </div>
    `;
  }
  if (modal.kind === "proxy-pool") {
    const ppModal = modal;
    const pools = state.proxyPools ?? [];
    const saving = Boolean(ppModal.saving);
    const testing = Boolean(ppModal.testing);
    const editing = Boolean(ppModal.poolId);
    const poolAccounts = state.accounts.filter(
      (a) => !isDormantProviderId(state, a.providerId)
    );
    const providerMap = new Map(state.providers.map((p) => [p.id, p.shortName]));
    // 列表按平台分组（Muse / Hark / Today 顺序），组内保持账号原顺序；休眠记录不进池管理。
    const groupAccounts = (accounts: AccountRecord[]) => {
      const groups = state.providers
        .map((p) => ({
          id: p.id as string,
          name: p.shortName,
          accounts: accounts.filter((a) => a.providerId === p.id),
        }))
        .filter((g) => g.accounts.length > 0);
      const known = new Set(groups.map((g) => g.id));
      for (const acc of accounts) {
        if (!known.has(acc.providerId)) {
          known.add(acc.providerId);
          groups.push({
            id: acc.providerId,
            name: providerMap.get(acc.providerId) ?? acc.providerId,
            accounts: accounts.filter((a) => a.providerId === acc.providerId),
          });
        }
      }
      return groups;
    };
    // 平台标签页：绑定与实际分配共用同一个切换，一次只看一个平台。
    const platformTabs = groupAccounts(poolAccounts);
    const activePlatform =
      platformTabs.find((g) => g.id === ppModal.platformTab)?.id ??
      platformTabs.find((g) => g.id === state.selectedProviderId)?.id ??
      platformTabs[0]?.id ??
      "";
    const tabPoolAccounts = poolAccounts.filter((a) => a.providerId === activePlatform);
    const migration = ppModal.migrationPreview;
    const hasIndependent = poolAccounts.some((a) => !a.proxyPoolId && a.proxyUrl);
    const migrationHtml =
      hasIndependent || migration
        ? `<div class="pool-assignment-panel pool-migration-panel">
            <div class="pool-label-row">
              <span class="modal-desc">把现有独立代理收进池（每号钉回原节点，不打乱出口）</span>
              <button id="pool-migration-preview-btn" class="btn mini-test-btn" type="button" ${saving ? "disabled" : ""}>${migration ? "重新预览" : "预览收池"}</button>
            </div>
            ${
              migration
                ? `<div class="modal-hint">${migration.accountCount} 个账号 → ${migration.nodeCount} 个去重节点；${migration.sharedAccountCount} 个账号原本就与他人共用（现状保留并标注），${migration.templatedAccountCount} 个模板会话；跳过空代理 ${migration.skippedEmpty}、已绑池 ${migration.skippedBound}。各账号时区不动，初始不探测不再平衡。</div>
                  ${
                    migration.invalidAccounts.length > 0
                      ? `<div class="update-error-box" role="alert">独立代理地址无效，整单不会执行：${escapeHtml(migration.invalidAccounts.join("、"))}</div>`
                      : ""
                  }
                  <div class="pool-assignment-list">
                    ${migration.rows
                      .map(
                        (row) => `<div class="pool-assignment-row pool-migration-row">
                          <span class="pool-acc-tag">${escapeHtml(providerMap.get(row.providerId) ?? row.providerId)}</span>
                          <span class="pool-assignment-name">${escapeHtml(row.alias)}</span>
                          <span class="pool-assignment-status">${escapeHtml(row.nodeLabel)}${row.templated ? " · 模板会话" : row.sharedWith.length > 0 ? ` · 钉住·共用 · 与 ${escapeHtml(row.sharedWith.join("、"))} 共用` : " · 钉住·独占"}${row.timezone ? ` · 时区 ${escapeHtml(row.timezone)}` : ""}</span>
                        </div>`
                      )
                      .join("")}
                  </div>
                  <div class="pool-assignment-actions">
                    <input id="pool-migration-name-input" class="modal-input" maxlength="40" value="${escapeHtml(ppModal.migrationNameDraft ?? "现有独立代理")}" ${saving ? "disabled" : ""} />
                    <button id="pool-migration-confirm-btn" class="btn primary" type="button" ${saving || migration.accountCount === 0 || migration.invalidAccounts.length > 0 ? "disabled" : ""}>确认收池</button>
                  </div>`
                : `<div class="modal-hint">先预览逐号原节点、共用与时区，确认后才建池；空代理和已绑池账号不碰。</div>`
            }
          </div>`
        : "";
    const savedPool = ppModal.poolId ? pools.find((p) => p.id === ppModal.poolId) : undefined;
    const savedNodes = savedPool
      ? (state.proxyPoolNodes ?? []).filter((n) => n.poolId === savedPool.id)
      : [];
    const boundAccounts = savedPool
      ? poolAccounts.filter((a) => a.proxyPoolId === savedPool.id)
      : [];
    const tabBoundAccounts = boundAccounts.filter((a) => a.providerId === activePlatform);
    // 共用汇总与历史（只算同平台；跨平台同节点不记录不标注）。
    const shareGroups = proxyShareGroups(state);
    const tempGroups = shareGroups.filter((g) => g.kind === "temporary");
    const pinnedGroups = shareGroups.filter((g) => g.kind === "pinned");
    const tempSharedCount = tempGroups.reduce((n, g) => n + g.members.length, 0);
    const pinnedSharedCount = pinnedGroups.reduce((n, g) => n + g.members.length, 0);
    const shareSummaryHtml = `<div class="pool-share-summary"><span class="pool-share-summary-temp">临时共用 ${tempSharedCount} 号 · ${tempGroups.length} 组</span><span class="pool-share-summary-pinned">钉住共用 ${pinnedSharedCount} 号 · ${pinnedGroups.length} 组</span></div>`;
    const shareHistory = [...(state.proxyShareHistory ?? [])]
      .sort((a, b) => b.startedAtMs - a.startedAtMs || b.endedAtMs - a.endedAtMs)
      .slice(0, 20);
    const shareHistoryHtml = `<div class="pool-share-history">
          <div class="pool-share-history-title">最近共用历史（同平台）</div>
          ${
            shareHistory.length === 0
              ? `<div class="modal-hint">暂无共用记录；出现临时/钉住共用后这里会留档。</div>`
              : `<div class="pool-share-history-list">${shareHistory
                  .map(
                    (h) => `<div class="pool-share-history-row">
                      <span class="pool-share-history-kind ${h.kind === "temporary" ? "is-temp" : "is-pinned"}">${h.kind === "temporary" ? "临时" : "钉住"}</span>
                      <span class="pool-share-history-main" title="${escapeHtml(`${providerMap.get(h.providerId) ?? h.providerId} · ${h.members.map((m) => m.alias).join("、")} · ${h.nodeLabel}`)}">${escapeHtml(providerMap.get(h.providerId) ?? h.providerId)} · ${escapeHtml(h.members.map((m) => m.alias).join("、"))} · ${escapeHtml(h.nodeLabel)}</span>
                      <span class="pool-share-history-time">${escapeHtml(formatLocalDateTime(h.startedAtMs))} → ${h.endedAtMs > 0 ? escapeHtml(formatLocalDateTime(h.endedAtMs)) : "进行中"}</span>
                    </div>`
                  )
                  .join("")}</div>`
          }
        </div>`;
    const assignmentHtml = savedPool
      ? `<div class="pool-assignment-panel pool-assignment-main">
          <div class="pool-label-row">
            <span class="modal-desc">实际分配（同平台排他；不同平台互不影响）</span>
            <button id="pool-recheck-btn" class="btn mini-test-btn" type="button" ${saving ? "disabled" : ""}>重新探测并分配</button>
          </div>
          ${shareSummaryHtml}
          ${
            ppModal.pendingForce
              ? proxyAssignmentPendingForceHtml(ppModal.pendingForce, saving)
              : ""
          }
          <div class="pool-assignment-list">
            ${
              tabBoundAccounts.length === 0
                ? `<div class="modal-hint">这个平台暂无已绑定账号；保存绑定后再看实际分配。</div>`
                : tabBoundAccounts
                    .map(
                      (acc) => `<div class="pool-assignment-row" data-assignment-provider="${escapeHtml(acc.providerId)}" data-assignment-uuid="${escapeHtml(acc.uuid)}">
                        <span class="pool-acc-tag">${escapeHtml(providerMap.get(acc.providerId) ?? acc.providerId)}</span>
                        <span class="pool-assignment-name" title="${escapeHtml(acc.alias)}">${escapeHtml(acc.alias)}</span>
                        <span class="pool-assignment-status ${accountShareStatusClass(state, acc)}" title="${escapeHtml(accountProxySummary(state, acc))}">${escapeHtml(accountProxyAssignmentStatus(state, acc))}</span>
                        <select class="modal-input pool-assignment-select" data-assignment-node ${saving || savedNodes.length === 0 ? "disabled" : ""}>
                          ${proxyAssignmentNodeOptionsHtml(state, acc, savedNodes, acc.proxyPoolNodeId)}
                        </select>
                        <button class="mini-btn" data-assignment-action="assign_node" type="button" ${saving || savedNodes.length === 0 ? "disabled" : ""}>改派</button>
                        <button class="mini-btn" data-assignment-action="share_node" type="button" ${saving || savedNodes.length === 0 ? "disabled" : ""} title="手工强制共用所选节点并钉住；有空闲节点也不会被自动拆走">共用</button>
                        <button class="mini-btn" data-assignment-action="return_auto" type="button" ${saving || (!acc.proxyAssignmentPinned && !acc.proxyHomeNodeFingerprint) ? "disabled" : ""} title="清掉钉住/原节点记忆，退回池自动分配">自动</button>
                      </div>`
                    )
                    .join("")
            }
          </div>
          ${shareHistoryHtml}
          <div class="modal-hint">钉住 = 收池原节点、手工改派或手工共用，不参与自动拆分/均衡；点「自动」退回池分配。节点坏了都会切换；钉住号会记住原节点，确认恢复且空闲后优先回去并恢复钉住，被占用不挤占。自动分配先主节点排他、共用到 2 号/节点，再挤才启用健康备用；主节点恢复后备用自动号空闲时迁回，全坏才报错，永不直连。</div>
        </div>`
      : `<div class="pool-assignment-panel pool-assignment-main pool-assignment-empty">
          <div class="modal-desc">实际分配</div>
          ${shareSummaryHtml}
          <div class="modal-hint">保存池并绑定账号后，这里会显示每号的节点、健康与同平台共用状态。</div>
          ${shareHistoryHtml}
        </div>`;
    return `
      <div class="${modalOverlayClass()}" role="dialog" aria-modal="true">
        <div class="modal-card proxy-pool-modal">
          <div class="pool-modal-head">
            <div class="modal-title">手动代理池（排他优先）</div>
            <button id="pool-close-btn" class="ghost-icon-btn" type="button" aria-label="关闭" ${saving ? "disabled" : ""}>✕</button>
          </div>
          <div class="pool-tabs-row">
            ${pools
              .map(
                (p) =>
                  `<button class="pool-tab-btn ${ppModal.poolId === p.id ? "active" : ""}" data-select-pool="${escapeHtml(p.id)}" type="button" ${saving ? "disabled" : ""}>${escapeHtml(p.name)} <span>(${p.proxies.length}${p.backupProxies?.length ? `+${p.backupProxies.length}备` : ""})</span></button>`
              )
              .join("")}
            <button id="pool-new-tab-btn" class="pool-tab-btn ${!ppModal.poolId ? "active" : ""}" type="button" ${saving ? "disabled" : ""}>+ 新建池</button>
          </div>
          <div class="pool-platform-tabs" role="tablist">
            ${platformTabs
              .map((g) => {
                const bound = boundAccounts.filter((a) => a.providerId === g.id).length;
                return `<button class="pool-platform-tab ${g.id === activePlatform ? "active" : ""}" data-pool-platform="${escapeHtml(g.id)}" type="button" role="tab" aria-selected="${g.id === activePlatform}" ${saving ? "disabled" : ""}>${escapeHtml(g.name)}<span>已绑 ${bound} / ${g.accounts.length}</span></button>`;
              })
              .join("")}
          </div>
          <div class="proxy-pool-workspace">
            <div class="proxy-pool-config">
              <div class="proxy-pool-col proxy-pool-nodes">
              <label class="modal-desc" for="pool-name-input">代理池名称</label>
              <input id="pool-name-input" class="modal-input" maxlength="40" placeholder="例如：美西住宅池" value="${escapeHtml(ppModal.nameDraft)}" ${saving ? "disabled" : ""} />
              <div class="pool-label-row">
                <label class="modal-desc" for="pool-proxies-input">节点列表（每行一条，支持端口区间）</label>
                <button id="pool-test-btn" class="btn mini-test-btn" type="button" ${saving || testing ? "disabled" : ""}>${testing ? "测速中..." : "全部测速"}</button>
              </div>
              <textarea id="pool-proxies-input" class="modal-input pool-textarea" rows="5" placeholder="http://{account}:TOKEN@127.0.0.1:2260&#10;http://127.0.0.1:17891-17895&#10;socks5://user:pass@1.2.3.4:1080" spellcheck="false" ${saving ? "disabled" : ""}>${escapeHtml(ppModal.proxiesDraft)}</textarea>
              ${
                ppModal.testResults && ppModal.testResults.length > 0
                  ? `<div class="pool-test-list">
                      ${ppModal.testResults
                        .map(
                          (r) =>
                            `<div class="pool-test-item ${r.ok ? "ok" : "err"}" title="${escapeHtml(r.message)}"><span class="pool-test-url">${escapeHtml(r.proxy)} · ${escapeHtml(r.providerName)}</span><span class="pool-test-detail">${r.ok ? `${r.latencyMs}ms` : escapeHtml(r.message)}</span></div>`
                        )
                        .join("")}
                    </div>`
                  : ""
              }
              <label class="modal-desc" for="pool-backup-proxies-input">备用节点（可选，平常不用；同平台主节点再挤就要超过 2 号/节点时才启用健康备用）</label>
              <textarea id="pool-backup-proxies-input" class="modal-input pool-textarea pool-backup-textarea" rows="3" placeholder="格式同主节点，支持端口区间与模板；一行一条" spellcheck="false" ${saving ? "disabled" : ""}>${escapeHtml(ppModal.backupProxiesDraft)}</textarea>
              <label class="modal-desc" for="pool-timezone-input">联动默认时区（可选）</label>
              <input id="pool-timezone-input" class="modal-input" maxlength="64" placeholder="如 America/Los_Angeles（新绑定账号自动应用）" value="${escapeHtml(ppModal.timezoneDraft)}" ${saving ? "disabled" : ""} />
              <div class="preset-chips">
                ${TIMEZONE_PRESETS.map(
                  (p) =>
                    `<button class="preset-chip" data-pool-timezone-preset="${escapeHtml(p.value)}" type="button" ${saving ? "disabled" : ""}>${escapeHtml(p.label)}</button>`
                ).join("")}
              </div>
              </div>
              <div class="proxy-pool-col proxy-pool-bindings">
              <div class="pool-label-row">
                <span class="modal-desc">批量绑定账号（已选 ${ppModal.selectedAccounts.length} / ${poolAccounts.length}）</span>
                <div class="pool-quick-actions">
                  <button id="pool-select-all-btn" class="mini-link-btn" type="button" ${saving ? "disabled" : ""}>全选</button>
                  <button id="pool-select-unassigned-btn" class="mini-link-btn" type="button" ${saving ? "disabled" : ""}>仅未配代理</button>
                  <button id="pool-clear-select-btn" class="mini-link-btn" type="button" ${saving ? "disabled" : ""}>清空</button>
                </div>
              </div>
              <div class="pool-account-list">
                ${
                  tabPoolAccounts.length === 0
                    ? `<div class="modal-hint">暂无可绑定账号</div>`
                    : tabPoolAccounts
                        .map((acc) => {
                          const checked = ppModal.selectedAccounts.some((k) => isSameKey(k, acc));
                          const pShort = providerMap.get(acc.providerId) ?? acc.providerId;
                          const otherPool =
                            acc.proxyPoolId && acc.proxyPoolId !== ppModal.poolId
                              ? pools.find((p) => p.id === acc.proxyPoolId)?.name
                              : null;
                          const badge = otherPool
                            ? `<span class="pool-acc-tag">池:${escapeHtml(otherPool)}</span>`
                            : acc.proxyUrl
                              ? `<span class="pool-acc-tag">独立代理</span>`
                              : "";
                          return `
                            <label class="pool-account-item ${checked ? "checked" : ""}">
                              <input type="checkbox" data-pool-account-provider="${escapeHtml(acc.providerId)}" data-pool-account-uuid="${escapeHtml(acc.uuid)}" ${checked ? "checked" : ""} ${saving ? "disabled" : ""} />
                              <span class="pool-acc-tag">${escapeHtml(pShort)}</span>
                              <span class="pool-acc-name">${escapeHtml(acc.alias)}</span>
                              ${badge}
                            </label>
                          `;
                        })
                        .join("")
                }
              </div>
              <details class="pool-help"><summary>节点模板与故障切换说明</summary><div class="modal-hint">支持端口区间与 Resin 粘性会话模板：用户名可用 <code>{account}</code>（自动派生为 <code>平台.账号ID</code>）、<code>{provider}</code>、<code>{short_uuid}</code>、<code>{alias}</code>。账号改绑时池里有它原代理会优先钉回原节点；故障先找空闲健康节点，无空闲自动临时共用负载最少的健康节点，全部不可用才拦截报错不走直连。排他与共用只在同平台内计算，Muse 与 Hark 可同时使用同一节点。</div></details>
              </div>
            </div>
            <div class="proxy-pool-results">
              ${migrationHtml}
              ${assignmentHtml}
            </div>
          </div>
          ${ppModal.error ? `<div id="modal-error-box" class="update-error-box" role="alert">${escapeHtml(ppModal.error)}</div>` : ""}
          <div class="modal-footer">
            ${editing ? `<button id="pool-delete-btn" class="btn danger-outline left-action" type="button" ${saving ? "disabled" : ""}>删除此池</button>` : ""}
            <button id="modal-cancel-btn" class="btn" type="button" ${saving ? "disabled" : ""}>取消</button>
            <button id="modal-confirm-btn" class="btn primary" type="button" ${saving ? "disabled" : ""}>${saving ? "保存中..." : "保存并应用"}</button>
          </div>
        </div>
      </div>
    `;
  }
  if (modal.kind === "direct-chat") {
    const directModal = modal;
    const modalPid = directModal.providerId ?? "";
    const fullscreenOverlay = isMobilePlatform(state.platform)
      ? "direct-fullscreen-overlay"
      : "";
    if (modalPid === "api" || modalPid === "cli") {
      const ext = (state.externalAgents ?? []).find((e) => e.id === directModal.uuid);
      if (!ext) return "";
      return `
        <div class="${modalOverlayClass()} ${fullscreenOverlay}" role="dialog" aria-modal="true">
          ${renderExternalDirectStageCard(state, ext, true)}
        </div>
      `;
    }
    const acc = state.accounts.find(
      (a) => a.providerId === modalPid && a.uuid === directModal.uuid
    );
    if (!acc || isDormantProviderId(state, acc.providerId)) return "";
    const accProvider = state.providers.find((p) => p.id === acc.providerId) ?? provider;
    const directOverlay =
      acc.authState === "authenticated" ? fullscreenOverlay : "";
    return `
      <div class="${modalOverlayClass()} ${directOverlay}" role="dialog" aria-modal="true">
        ${renderNativeDirectStageCard(state, accProvider, acc, true)}
      </div>
    `;
  }
  if (modal.kind === "clear-confirm") {
    const saving = Boolean(modal.saving);
    const stillValid = modal.stage === "still-valid";
    return `
      <div class="${modalOverlayClass()}" role="dialog" aria-modal="true">
        <div class="modal-card">
          <div class="modal-title">${stillValid ? "会话仍然有效" : `清理「${escapeHtml(modal.account.alias)}」并重登`}</div>
          <div class="modal-desc">${stillValid
            ? "检测到该账号当前会话仍然有效（服务端校验通过），已拦截清理以免丢失登录态。如确认要切换账号或清理重登，可仍然强制清理。"
            : "将清除该账号本机登录缓存（Cookie 与存储）并回到登录页，云端账号及历史对话不受影响。清理前会先只读校验会话，仍有效时会再拦一次。"}</div>
          ${modal.error ? `<div id="modal-error-box" class="update-error-box" role="alert">${escapeHtml(modal.error)}</div>` : ""}
          <div class="modal-footer">
            <button id="modal-cancel-btn" class="btn" type="button" ${saving ? "disabled" : ""}>取消</button>
            <button id="modal-confirm-btn" class="btn danger" type="button" ${saving ? "disabled" : ""}>${saving ? "清理中..." : stillValid ? "仍然强制清理" : "确认清理"}</button>
          </div>
        </div>
      </div>
    `;
  }
  if (modal.kind === "external-browser") {
    const saving = Boolean(modal.saving);
    if (modal.stale) {
      return `
      <div class="${modalOverlayClass()}" role="dialog" aria-modal="true">
        <div class="modal-card">
          <div class="modal-title">外部浏览器配置已更新</div>
          <div class="modal-desc">${escapeHtml(modal.stale.message)}</div>
          <div class="modal-desc">先不重启：保留旧浏览器（已置前），叠号内页不动。重启：优雅关闭旧浏览器后按新配置重开并重新注入登录。</div>
          ${modal.error ? `<div id="modal-error-box" class="update-error-box" role="alert">${escapeHtml(modal.error)}</div>` : ""}
          <div class="modal-footer">
            <button id="modal-cancel-btn" class="btn" type="button" ${saving ? "disabled" : ""}>先不重启</button>
            <button id="modal-confirm-btn" class="btn primary" type="button" ${saving ? "disabled" : ""}>${saving ? "重启中..." : "重启外部浏览器"}</button>
          </div>
        </div>
      </div>
    `;
    }
    return `
      <div class="${modalOverlayClass()}" role="dialog" aria-modal="true">
        <div class="modal-card">
          <div class="modal-title">外部浏览器打开「${escapeHtml(modal.account.alias)}」</div>
          <div class="modal-desc">用本机 Chrome 的独立配置打开该 Muse 账号，复用叠号里的登录。打开时会关闭叠号内该账号页面并暂停其预热。</div>
          <div class="modal-desc">Muse 走该账号节点；其余网站走系统代理（CVR 规则照常分流），无系统代理时直连。官方 Muse 扩展需在该配置里手动装一次。Google / Hark 登录走系统代理（CVR 日常出口），不走账号节点。</div>
          <div class="modal-hint">运行期间仅本机随机调试端口常开（无认证）；用完关闭该浏览器即可。</div>
          ${modal.error ? `<div id="modal-error-box" class="update-error-box" role="alert">${escapeHtml(modal.error)}</div>` : ""}
          <div class="modal-footer">
            <button id="modal-cancel-btn" class="btn" type="button" ${saving ? "disabled" : ""}>取消</button>
            <button id="modal-confirm-btn" class="btn primary" type="button" ${saving ? "disabled" : ""}>${saving ? "打开中..." : "打开外部浏览器"}</button>
          </div>
        </div>
      </div>
    `;
  }
  return `
    <div class="${modalOverlayClass()}" role="dialog" aria-modal="true">
      <div class="modal-card">
        <div class="modal-title">移除「${escapeHtml(modal.account.alias)}」</div>
        <div class="modal-desc">将关闭该视图并彻底清除本机独立浏览资料（Cookie 与存储）。云端账号及历史对话仍由官方保留。</div>
        <div class="modal-footer">
          <button id="modal-cancel-btn" class="btn" type="button">取消</button>
          <button id="modal-confirm-btn" class="btn danger" type="button">确认移除</button>
        </div>
      </div>
    </div>
  `;
}

function renderAccountRowHtml(
  state: ManagerSnapshot,
  acc: AccountRecord,
  idx: number,
  totalCount: number,
  isMobile: boolean,
  canReorder: boolean,
  supportsProxy: boolean,
  supportsCookieCopy: boolean
): string {
  const switchingKey = effectiveSwitchingKey(state);
  const switching = isSameKey(switchingKey, acc);
  const active = !switching && isSameKey(state.activeAccount, acc);
  const avatarText = computeAvatarText(acc);
  const isLoggedOut = acc.authState === "logged_out";
  const pageError = isLoggedOut ? null : findAccountPageError(state, acc);
  const hasPageError = Boolean(pageError);
  const errorSummary = hasPageError
    ? accountErrorSummaryParts(findAccountPageErrorRecord(state, acc))
    : null;
  const hasDetail = !isLoggedOut && !hasPageError && Boolean(acc.quotaDetail);

  const quotaState =
    isLoggedOut || hasPageError
      ? { status: "normal" as QuotaStatus, label: "", extraDepleted: false }
      : resolveQuotaState(acc);
  const {
    status: alertStatus,
    label: alertLabel,
    extraDepleted,
  } = quotaState;

  const isMac = navigator.userAgent.includes("Mac");
  const shortcutHint =
    !isMobile && state.settings.accountHotkeysEnabled !== false && idx < 9
      ? `<span class="shortcut-pill" title="快捷切号">${isMac ? "⌘" : "^"}${idx + 1}</span>`
      : "";
  const hasConfiguredProxy = Boolean(acc.proxyPoolId || acc.proxyUrl);
  const health = acc.proxyPoolId
    ? poolAccountHealth(state, acc)
    : proxyHealthMap.get(proxyHealthKey(acc.providerId, acc.uuid));
  let proxyBadgeHtml = "";
  if (supportsProxy) {
    let badgeClass = "";
    let badgeLabel = "";
    if (!hasConfiguredProxy) {
      badgeClass = "is-system";
      badgeLabel = "未配置独立代理（使用系统网络）";
    } else if (!health) {
      badgeClass = "is-pending";
      badgeLabel = `${accountProxySummary(state, acc)} · 检测中…`;
    } else if (health.ok) {
      const msText = typeof health.latencyMs === "number" ? `${health.latencyMs}ms` : "已连通";
      badgeClass = "is-ok";
      badgeLabel = acc.proxyPoolId
        ? health.message
        : `代理正常 · ${msText} (${redactProxyLabel(acc.proxyUrl)})`;
    } else {
      badgeClass = "is-err";
      badgeLabel = acc.proxyPoolId ? health.message : `代理异常 · ${health.message} (${redactProxyLabel(acc.proxyUrl)})`;
    }
    // 池账号的徽标本身就是换节点入口：尺寸与原徽标一模一样，卡片
    // 不变高不挤名字；非池账号仍只是状态图标，不给假入口。
    proxyBadgeHtml = acc.proxyPoolId
      ? `<button class="proxy-status-icon ${badgeClass} is-clickable" data-provider-id="${escapeHtml(acc.providerId)}" data-account-proxy-node-uuid="${escapeHtml(acc.uuid)}" title="${escapeHtml(`${badgeLabel} · 点击换节点`)}" aria-label="${escapeHtml(`换代理节点：${acc.alias}`)}" type="button" draggable="false">${ICON_PROXY_STATUS}</button>`
      : `<span class="proxy-status-icon ${badgeClass}" title="${escapeHtml(badgeLabel)}">${ICON_PROXY_STATUS}</span>`;
  }
  const shortTimezone = acc.timezone ? (acc.timezone.split("/").pop() ?? acc.timezone) : "";
  const timezoneBadgeHtml = acc.timezone
    ? `<span class="proxy-pill tz-pill" title="时区：${escapeHtml(acc.timezone)}">${escapeHtml(shortTimezone)}</span>`
    : "";
  // 临时共用小标记（只标同平台被挤去共用的号；主号/钉住不标，
  // 跨平台同节点不标），全文在 title。
  const tempSharedBadgeHtml =
    accountShareStatusClass(state, acc) === "is-temp-shared"
      ? `<span class="proxy-badge temp-shared-pill" title="${escapeHtml(accountProxySummary(state, acc))}">临时共用</span>`
      : "";
  const alertBadgeHtml = switching
    ? `<span class="loading-status-badge">加载中…</span>`
    : isLoggedOut
      ? `<span class="auth-status-badge">未登录</span>`
      : hasPageError
        ? `<span class="auth-status-badge error">状态异常</span>`
        : alertStatus !== "normal"
          ? `<span class="quota-warning-badge ${alertStatus}">${alertLabel}</span>`
          : "";

  let compactSubHtml = "";
  if (switching && !hasDetail && !hasPageError) {
    compactSubHtml = `<div class="account-sub loading-text"><span class="quota-label-text">正在加载…</span></div>`;
  } else if (isLoggedOut) {
    const loginHint = active
      ? isMobile
        ? "登录已失效，点击进入重新登录"
        : "登录已失效，请在右侧重新登录"
      : acc.autoAlias
        ? "尚未登录，点击前往登录"
        : "登录已失效，点击重新登录";
    compactSubHtml = `<div class="account-sub auth-logged-out"><span class="auth-dot-inline"></span><span class="quota-label-text">${loginHint}</span></div>`;
  } else if (hasPageError) {
    compactSubHtml = `<div class="account-sub auth-page-error"><span class="auth-dot-inline error"></span><span class="quota-label-text">${escapeHtml(pageError!)}</span><button class="inline-relogin-btn" data-provider-id="${escapeHtml(acc.providerId)}" data-relogin-uuid="${escapeHtml(acc.uuid)}" type="button">清理重登</button></div>`;
  }

  // 异常原因小字放卡片全宽区（异常卡本来就没有额度区，不挤正常卡）：
  // 不塞进 account-meta，悬停展开操作按钮时也不会被挤没。正文单行省略、
  // 时间/重试尾巴不收缩，完整一句在 title 和详情抽屉里。
  const errorSummaryHtml = errorSummary
    ? `<div class="account-error-summary" title="${escapeHtml(errorSummary.full)}"><span class="account-error-summary-text">${escapeHtml(errorSummary.text)}</span>${errorSummary.meta ? `<span class="account-error-summary-meta">${escapeHtml(errorSummary.meta)}</span>` : ""}</div>`
    : "";

  // 卡片体：有明细时用详情面板；无明细时也按同一骨架渲染（额度条 + 百分比 + 文案行），
  // 不退回迷你行，这样每张卡形状一致，明细同步到后直接补全，不跳变。
  // Today 用量来自探针调 api.todayai.cn/v1/pricing/status：有真实额度数据时显示额度区，
  // 还没拿到数据时不渲染（避免一直显示“正在同步额度…”）；Cookie 只在详情抽屉/账号设置里看。
  const hasQuotaSection = acc.providerId !== "today" || acc.quotaText != null || acc.quotaDetail != null;
  let cardBodyHtml = "";
  if (!isLoggedOut && !hasPageError && acc.quotaDetail) {
    cardBodyHtml = renderQuotaDetailPanel(acc.quotaDetail, alertStatus, extraDepleted);
  } else if (!isLoggedOut && !hasPageError && !switching && hasQuotaSection) {
    const fallbackLabel = acc.autoAlias
      ? "登录后自动同步额度"
      : "正在同步额度明细…";
    const quotaLabel = acc.quotaText ?? fallbackLabel;
    const pct =
      typeof acc.quotaPercent === "number"
        ? Math.max(0, Math.min(100, acc.quotaPercent))
        : null;
    const isEmpty =
      acc.quotaPercent === 0 || Boolean(acc.quotaText?.includes("用尽"));
    const isLow =
      !isEmpty &&
      ((typeof acc.quotaPercent === "number" && acc.quotaPercent <= 20) ||
        Boolean(acc.quotaText?.includes("偏低")));
    const statusCls = isEmpty ? "critical" : isLow ? "low" : "";
    const barHtml =
      pct !== null
        ? `<div class="quota-bar-track ${statusCls}"><div class="quota-bar-fill ${statusCls} ${pct > 0 ? "has-fill" : ""} qw-${pct}"></div></div>`
        : `<div class="quota-compact-spacer"></div>`;
    cardBodyHtml = `
      <div class="quota-compact-main">
        ${barHtml}
        ${pct !== null ? `<span class="quota-val ${statusCls}">${pct}%</span>` : ""}
      </div>
      <div class="quota-compact-meta">
        <span class="quota-sub-text">${escapeHtml(quotaLabel)}</span>
      </div>`;
  }

  const rowClass = [
    "account-row",
    hasDetail ? "has-detail" : "",
    active ? "active" : "",
    switching ? "switching" : "",
    isLoggedOut ? "logged-out" : "",
    hasPageError ? "has-page-error" : "",
    alertStatus !== "normal" ? `alert-${alertStatus}` : "",
  ]
    .filter(Boolean)
    .join(" ");

  const avatarClass = [
    "avatar",
    acc.autoAlias ? "pending-identity" : acc.providerId,
  ].join(" ");

  const rowAvatarUrl = resolveAccountAvatarUrl(acc);
  const avatarNodeHtml = isVideoAvatarUrl(acc.customAvatarUrl)
    ? renderVideoAvatarHtml(acc, "account")
    : rowAvatarUrl
      ? `<div class="avatar has-photo"><img src="${escapeHtml(rowAvatarUrl)}" class="avatar-photo" alt="" draggable="false" /></div>`
      : `<div class="${avatarClass}">${escapeHtml(avatarText)}</div>`;

  const showManualAliasHint =
    !isLoggedOut &&
    !hasPageError &&
    acc.authState === "authenticated" &&
    acc.autoAlias &&
    acc.alias === "已登录账号";

  return `
    <div class="${rowClass}" data-provider-id="${escapeHtml(acc.providerId)}" data-switch-uuid="${escapeHtml(acc.uuid)}" ${!isMobile && canReorder ? `draggable="true"` : ""}>
      <div class="account-header">
        <div class="avatar-wrap">
          ${avatarNodeHtml}
          ${switching ? `<span class="avatar-spinner"></span>` : ""}
          ${active ? `<span class="status-dot ${isLoggedOut ? "offline" : hasPageError ? "error" : ""}"></span>` : ""}
        </div>
        <div class="account-meta">
          <div class="account-alias-row">
            <span class="account-alias" title="${escapeHtml(acc.alias)}">${escapeHtml(acc.alias)}</span>
            ${proxyBadgeHtml}
            ${tempSharedBadgeHtml}
            ${(acc.providerId === "hark" || acc.providerId === "muse") && acc.lightweightChat ? `<span class="proxy-badge lightweight-pill" title="已开启原生轻量单聊">轻量</span>` : ""}
            ${shortcutHint}
            ${timezoneBadgeHtml}
            ${alertBadgeHtml}
          </div>
          ${showManualAliasHint ? `<div class="alias-manual-hint"><span>未获取到邮箱</span><button class="inline-rename-link" data-provider-id="${escapeHtml(acc.providerId)}" data-rename-uuid="${escapeHtml(acc.uuid)}" type="button">手动改名</button></div>` : ""}
          ${compactSubHtml}
        </div>
        <div class="row-ops">
          ${canReorder ? `
            <div class="reorder-stack">
              <button class="reorder-btn" data-move-uuid="${escapeHtml(acc.uuid)}" data-move-dir="up" title="上移" aria-label="上移" type="button" ${idx === 0 ? "disabled" : ""}>▲</button>
              <button class="reorder-btn" data-move-uuid="${escapeHtml(acc.uuid)}" data-move-dir="down" title="下移" aria-label="下移" type="button" ${idx === totalCount - 1 ? "disabled" : ""}>▼</button>
            </div>
          ` : ""}
          ${/* 侧栏不再放刷新按钮：桌面端顶栏已有“刷新网页”（同一 data-reload-uuid 绑定），
                 详情抽屉里也有“刷新账号页面”；原来这个按钮只在桌面端渲染，删了无处可惜。
                 轻量切换（⚡）桌面端也撤了：网页模式走顶栏的协议/网页切换，轻量模式
                 有原生界面的“切回网页端”，抽屉里也有切换入口；只留给移动端（没有顶栏）。 */ ""}
          ${isMobile && (acc.providerId === "hark" || acc.providerId === "muse") && (acc.authState === "authenticated" || acc.lightweightChat) ? `
            <button class="action-icon-btn lightweight-toggle-btn ${acc.lightweightChat ? "active" : ""}" data-provider-id="${escapeHtml(acc.providerId)}" data-toggle-lightweight-uuid="${escapeHtml(acc.uuid)}" data-lightweight-enabled="${acc.lightweightChat ? "1" : "0"}" title="${acc.lightweightChat ? "当前为原生轻量单聊，点击切回网页端" : "开启原生轻量单聊（省内存防遮挡）"}" aria-label="切换原生轻量单聊" type="button">${ICON_BOLT}</button>
          ` : ""}
          ${supportsCookieCopy ? `
            <button class="action-icon-btn copy-cookie-btn" data-provider-id="${escapeHtml(acc.providerId)}" data-copy-cookie-uuid="${escapeHtml(acc.uuid)}" data-copy-label="复制 Cookie" aria-label="复制 Cookie" type="button">
              <span class="copy-cookie-icon" aria-hidden="true"></span>
            </button>
          ` : ""}
          ${!isMobile ? `<button class="action-icon-btn pin-toggle-btn ${desktopPinnedIds.has(`acc:${acc.providerId}:${acc.uuid}`) ? "active" : ""}" data-desktop-pin-id="${escapeHtml(`acc:${acc.providerId}:${acc.uuid}`)}" title="${desktopPinnedIds.has(`acc:${acc.providerId}:${acc.uuid}`) ? "取消置顶（收起左栏时顶部快捷切号）" : "置顶（收起左栏时顶部快捷切号）"}" aria-label="置顶该账号" type="button">${ICON_PIN}</button>` : ""}
          ${!isMobile && state.activeAccount && !active && !usesNativeDirectStage(acc) && !usesNativeDirectStage(findAccountRecord(state, state.activeAccount)) ? `<button class="action-icon-btn split-open-btn ${state.splitAccount?.providerId === acc.providerId && state.splitAccount?.uuid === acc.uuid ? "active" : ""}" data-provider-id="${escapeHtml(acc.providerId)}" data-split-uuid="${escapeHtml(acc.uuid)}" title="与当前账号分屏显示" aria-label="分屏显示该账号" type="button">${ICON_SPLIT}</button>` : ""}
          <button class="action-icon-btn" data-provider-id="${escapeHtml(acc.providerId)}" data-rename-uuid="${escapeHtml(acc.uuid)}" title="账号设置" type="button">${ICON_EDIT}</button>
          <button class="action-icon-btn danger" data-provider-id="${escapeHtml(acc.providerId)}" data-remove-uuid="${escapeHtml(acc.uuid)}" title="从本机移除" type="button">${ICON_TRASH}</button>
        </div>
      </div>
      ${errorSummaryHtml}
      ${cardBodyHtml}
    </div>
  `;
}

function renderNoticeBarHtml(state: ManagerSnapshot): string {
  const notice = localNotice ?? state.notice;
  return notice
    ? `
      <div class="notice-bar">
        <span>${escapeHtml(notice)}</span>
        <button id="dismiss-notice-btn" class="notice-close" type="button" title="关闭提示">✕</button>
      </div>
    `
    : "";
}

function renderConflictsHtml(state: ManagerSnapshot): string {
  return state.conflicts
    .map(
      (c) => `
      <div class="conflict-box">
        <div>检测到 UUID 归属冲突（${escapeHtml(c.uuid.slice(0, 8))}…），请选择保留归属服务：</div>
        <div class="conflict-actions">
          ${c.providers
            .map(
              (pid) =>
                `<button class="mini-btn" data-resolve-uuid="${escapeHtml(c.uuid)}" data-resolve-provider="${escapeHtml(pid)}" type="button">归属 ${escapeHtml(pid.toUpperCase())}</button>`
            )
            .join("")}
        </div>
      </div>
    `
    )
    .join("");
}

function renderMobileQuickMenu(state: ManagerSnapshot): string {
  if (!mobileQuickMenuOpen) return "";
  const enabledProviders = state.providers.filter((p) => p.enabled);
  return `
    <div id="mobile-quick-backdrop" class="mobile-quick-backdrop"></div>
    <div class="mobile-quick-menu" role="menu">
      <button class="mobile-quick-item" data-quick-action="create-group" type="button">${ICON_GROUP}<span>发起群聊</span></button>
      ${enabledProviders
        .map(
          (p) =>
            `<button class="mobile-quick-item" data-quick-add-provider="${escapeHtml(p.id)}" type="button">${renderProviderLogo(p, "mobile-quick-logo")}<span>新增 ${escapeHtml(p.shortName)} 账号</span></button>`
        )
        .join("")}
      <button class="mobile-quick-item" data-quick-action="external" type="button">${ICON_USER_PLUS}<span>API / CLI 成员</span></button>
      <button class="mobile-quick-item" data-quick-action="sync" type="button">${ICON_SYNC}<span>多端加密同步</span></button>
    </div>
  `;
}

function renderMobileMessagesTab(state: ManagerSnapshot): string {
  const noticeHtml = renderNoticeBarHtml(state);
  const conflictsHtml = renderConflictsHtml(state);

  type ImEntry = {
    sortMs: number;
    hasHistory: boolean;
    html: string;
  };
  const entries: ImEntry[] = [];

  for (const g of state.groupChats) {
    const active = state.activeGroupId === g.id;
    const hasNeedsAuth = groupHasNeedsAuth(g);
    const isStreaming = g.messages.some(
      (m) => m.status === "queued" || m.status === "sending" || m.status === "streaming"
    );
    const lastMsg = g.messages[g.messages.length - 1];
    const lastSenderName = lastMsg ? resolveGroupMessageSenderName(state, lastMsg) : "";
    const preview = lastMsg
      ? lastMsg.status === "needs_auth"
        ? `[待授权] ${lastSenderName}`
        : lastMsg.role === "user"
          ? `我: ${lastMsg.content}`
          : lastMsg.status === "queued"
            ? `${lastSenderName}: 排队等待回复…`
            : lastMsg.content
              ? `${lastSenderName}: ${lastMsg.content}`
              : `${lastSenderName} 正在回复…`
      : `${g.members.length} 位成员 · 点击开始群聊`;
    const timeText = lastMsg ? formatShortTime(lastMsg.createdAtMs) : "";
    const avatarStack = g.members
      .slice(0, 3)
      .map((m) => {
        const meta = resolveMemberMeta(state, m);
        return renderMemberAvatarNode(
          state,
          meta.acc,
          meta.alias || "成员",
          "group-mini-avatar",
          meta.ext?.kind,
          `mobile-group-msg:${g.id}`
        );
      })
      .join("");

    entries.push({
      sortMs: lastMsg?.createdAtMs ?? 0,
      hasHistory: Boolean(lastMsg),
      html: `
        <div class="im-chat-row ${active ? "active" : ""}" data-select-group-id="${escapeHtml(g.id)}">
          <div class="group-avatar-stack">
            ${avatarStack || `<div class="avatar custom group-mini-avatar">群</div>`}
          </div>
          <div class="im-chat-main">
            <div class="im-chat-top">
              <span class="im-chat-name">${escapeHtml(g.name)}</span>
              <span class="group-count-pill">群 · ${g.members.length}人</span>
              ${hasNeedsAuth ? `<span class="quota-warning-badge low">待授权</span>` : isStreaming ? `<span class="loading-status-badge">回复中</span>` : ""}
              ${timeText ? `<span class="im-chat-time">${timeText}</span>` : ""}
            </div>
            <div class="im-chat-preview">${escapeHtml(preview)}</div>
          </div>
        </div>
      `,
    });
  }

  for (const chat of state.directChats ?? []) {
    const pid = chat.providerId;
    if (!pid || isDormantProviderId(state, pid)) continue;
    const lastMsg = chat.messages[chat.messages.length - 1];
    if (!lastMsg) continue;
    const preview =
      lastMsg.role === "user"
        ? `我: ${lastMsg.content}`
        : lastMsg.content.trim() || (lastMsg.status === "error" ? `[失败] ${lastMsg.error ?? "发送失败"}` : "正在回复…");
    const timeText = formatShortTime(lastMsg.createdAtMs);

    if (pid === "api" || pid === "cli") {
      const ext = (state.externalAgents ?? []).find((e) => e.id === chat.accountUuid);
      if (!ext) continue;
      entries.push({
        sortMs: lastMsg.createdAtMs,
        hasHistory: true,
        html: `
          <div class="im-chat-row" data-mobile-ext-chat-id="${escapeHtml(ext.id)}">
            <div class="avatar-wrap">${renderMemberAvatarNode(state, undefined, ext.name, "", ext.kind)}</div>
            <div class="im-chat-main">
              <div class="im-chat-top">
                <span class="im-chat-name">${escapeHtml(ext.name)}</span>
                <span class="group-count-pill">${ext.kind === "openai_api" ? "API" : "CLI"}</span>
                <span class="im-chat-time">${timeText}</span>
              </div>
              <div class="im-chat-preview">${escapeHtml(preview)}</div>
            </div>
          </div>
        `,
      });
      continue;
    }

    const acc = state.accounts.find((a) => a.providerId === pid && a.uuid === chat.accountUuid);
    if (!acc) continue;
    const pInfo = state.providers.find((p) => p.id === acc.providerId);
    const chatAvatarUrl = resolveStillAvatarUrl(acc);
    const avatarNode = isVideoAvatarUrl(acc.customAvatarUrl)
      ? renderMemberAvatarNode(state, acc, acc.alias, "", undefined, "mobile-chat")
      : chatAvatarUrl
      ? `<div class="avatar has-photo"><img src="${escapeHtml(chatAvatarUrl)}" class="avatar-photo" alt="" draggable="false" /></div>`
      : `<div class="avatar ${acc.autoAlias ? "pending-identity" : acc.providerId}">${escapeHtml(computeAvatarText(acc))}</div>`;

    entries.push({
      sortMs: lastMsg.createdAtMs,
      hasHistory: true,
      html: `
        <div class="im-chat-row" data-provider-id="${escapeHtml(acc.providerId)}" data-switch-uuid="${escapeHtml(acc.uuid)}">
          <div class="avatar-wrap">${avatarNode}</div>
          <div class="im-chat-main">
            <div class="im-chat-top">
              <span class="im-chat-name">${escapeHtml(acc.alias)}</span>
              ${pInfo ? `<span class="group-count-pill">${escapeHtml(pInfo.shortName)}</span>` : ""}
              <span class="im-chat-time">${timeText}</span>
            </div>
            <div class="im-chat-preview">${escapeHtml(preview)}</div>
          </div>
        </div>
      `,
    });
  }

  entries.sort((a, b) => {
    if (a.hasHistory !== b.hasHistory) return a.hasHistory ? -1 : 1;
    return b.sortMs - a.sortMs;
  });

  const bodyHtml =
    entries.length === 0
      ? `
        <div class="empty-list">
          <div class="empty-icon-circle">${ICON_GROUP}</div>
          <div>暂无最近对话</div>
          <div>可在「联系人」分组中选择账号开始私聊，或点击右上角 + 发起多账号群聊</div>
          <div class="im-empty-actions">
            <button id="mobile-goto-contacts-btn" class="btn" type="button">前往联系人分组</button>
            <button id="create-group-btn" class="btn primary" type="button">+ 发起群聊</button>
          </div>
        </div>
      `
      : `<div class="im-chat-list">${entries.map((e) => e.html).join("")}</div>`;

  return `
    <div class="mobile-im-header">
      <div class="mobile-im-title">消息</div>
      <div class="mobile-im-header-actions">
        <button id="mobile-quick-menu-btn" class="ghost-icon-btn mobile-plus-btn" type="button" title="快捷菜单" aria-label="快捷菜单">${ICON_PLUS}</button>
      </div>
      ${renderMobileQuickMenu(state)}
    </div>
    ${noticeHtml}
    ${conflictsHtml}
    <div class="mobile-im-scroll">${bodyHtml}</div>
  `;
}

function renderMobileContactsTab(state: ManagerSnapshot): string {
  const noticeHtml = renderNoticeBarHtml(state);
  const conflictsHtml = renderConflictsHtml(state);
  const query = mobileContactQuery.trim().toLowerCase();
  const forceExpand = query.length > 0;
  const enabledProviders = state.providers.filter((p) => p.enabled);

  const filteredGroups = query
    ? state.groupChats.filter((g) => g.name.toLowerCase().includes(query))
    : state.groupChats;
  const groupsCollapsed = !forceExpand && mobileCollapsedGroups.has("groups");
  const groupsHtml = `
    <div class="qq-section">
      <div class="qq-section-head" data-toggle-qq-group="groups">
        <span class="qq-chevron ${groupsCollapsed ? "collapsed" : ""}">▾</span>
        <span class="qq-section-icon">${ICON_GROUP}</span>
        <span class="qq-section-title">我的群聊</span>
        <span class="qq-section-count">${filteredGroups.length}</span>
        <button id="create-group-btn" class="qq-head-add-btn" type="button" title="创建群聊" aria-label="创建群聊">${ICON_PLUS}</button>
      </div>
      ${
        groupsCollapsed
          ? ""
          : `<div class="qq-section-body">
              ${
                filteredGroups.length === 0
                  ? `<div class="qq-empty-hint">${query ? "无匹配群聊" : "暂无群聊，点击右侧 + 创建"}</div>`
                  : filteredGroups
                      .map((g) => {
                        const active = state.activeGroupId === g.id;
                        const hasNeedsAuth = groupHasNeedsAuth(g);
                        const avatarStack = g.members
                          .slice(0, 3)
                          .map((m) => {
                            const meta = resolveMemberMeta(state, m);
                            return renderMemberAvatarNode(
                              state,
                              meta.acc,
                              meta.alias || "成员",
                              "group-mini-avatar",
                              meta.ext?.kind,
                              `mobile-group-contact:${g.id}`
                            );
                          })
                          .join("");
                        return `
                          <div class="group-row qq-group-item ${active ? "active" : ""}" data-select-group-id="${escapeHtml(g.id)}">
                            <div class="group-avatar-stack">
                              ${avatarStack || `<div class="avatar custom group-mini-avatar">群</div>`}
                            </div>
                            <div class="group-row-meta">
                              <div class="group-row-top">
                                <span class="account-alias">${escapeHtml(g.name)}</span>
                                <span class="group-count-pill">${g.members.length}人</span>
                                ${hasNeedsAuth ? `<span class="quota-warning-badge low">待授权</span>` : ""}
                              </div>
                            </div>
                            <div class="row-ops">
                              <button class="action-icon-btn" data-edit-group-id="${escapeHtml(g.id)}" title="编辑群成员与名称" type="button">${ICON_EDIT}</button>
                              <button class="action-icon-btn danger" data-delete-group-id="${escapeHtml(g.id)}" title="删除群聊" type="button">${ICON_TRASH}</button>
                            </div>
                          </div>
                        `;
                      })
                      .join("")
              }
            </div>`
      }
    </div>
  `;

  const providerSectionsHtml = enabledProviders
    .map((p) => {
      const groupKey = `provider:${p.id}`;
      const allProviderAccs = state.accounts.filter((a) => a.providerId === p.id);
      const filteredAccs = query
        ? allProviderAccs.filter(
            (a) =>
              a.alias.toLowerCase().includes(query) ||
              (a.quotaText ?? "").toLowerCase().includes(query)
          )
        : allProviderAccs;
      if (query && filteredAccs.length === 0) return "";
      const collapsed = !forceExpand && mobileCollapsedGroups.has(groupKey);
      const authedCount = allProviderAccs.filter((a) => a.authState === "authenticated").length;
      const countText =
        allProviderAccs.length > 0 ? `${authedCount}/${allProviderAccs.length}` : "0";
      return `
        <div class="qq-section">
          <div class="qq-section-head" data-toggle-qq-group="${escapeHtml(groupKey)}">
            <span class="qq-chevron ${collapsed ? "collapsed" : ""}">▾</span>
            <span class="qq-section-logo">${renderProviderLogo(p, "qq-logo-img")}</span>
            <span class="qq-section-title">${escapeHtml(p.name)}</span>
            <span class="qq-section-count">${countText}</span>
            <button class="qq-head-add-btn" data-quick-add-provider="${escapeHtml(p.id)}" type="button" title="新增 ${escapeHtml(p.shortName)} 账号" aria-label="新增账号">${ICON_PLUS}</button>
          </div>
          ${
            collapsed
              ? ""
              : `<div class="qq-section-body">
                  ${
                    filteredAccs.length === 0
                      ? `<div class="qq-empty-hint">暂无账号，点击右侧 + 新增</div>`
                      : filteredAccs
                          .map((acc, idx) =>
                            renderAccountRowHtml(
                              state,
                              acc,
                              idx,
                              filteredAccs.length,
                              true,
                              false,
                              false,
                              false
                            )
                          )
                          .join("")
                  }
                </div>`
          }
        </div>
      `;
    })
    .join("");

  const extAgents = state.externalAgents ?? [];
  const filteredExts = query
    ? extAgents.filter(
        (e) =>
          e.name.toLowerCase().includes(query) ||
          (e.model ?? "").toLowerCase().includes(query)
      )
    : extAgents;
  const extCollapsed = !forceExpand && mobileCollapsedGroups.has("external");
  const extSectionHtml =
    query && filteredExts.length === 0
      ? ""
      : `
        <div class="qq-section">
          <div class="qq-section-head" data-toggle-qq-group="external">
            <span class="qq-chevron ${extCollapsed ? "collapsed" : ""}">▾</span>
            <span class="qq-section-icon">${ICON_USER_PLUS}</span>
            <span class="qq-section-title">API / CLI 成员</span>
            <span class="qq-section-count">${filteredExts.length}</span>
            <button id="manage-external-agents-btn" class="qq-head-manage-btn" type="button">管理</button>
          </div>
          ${
            extCollapsed
              ? ""
              : `<div class="qq-section-body">
                  ${
                    filteredExts.length === 0
                      ? `<div class="qq-empty-hint">暂无外部成员，点击「管理」添加 OpenAI API</div>`
                      : filteredExts
                          .map(
                            (ext) => `
                            <div class="im-chat-row qq-ext-item" data-mobile-ext-chat-id="${escapeHtml(ext.id)}">
                              <div class="avatar-wrap">${renderMemberAvatarNode(state, undefined, ext.name, "", ext.kind)}</div>
                              <div class="im-chat-main">
                                <div class="im-chat-top">
                                  <span class="im-chat-name">${escapeHtml(ext.name)}</span>
                                  <span class="group-count-pill">${ext.kind === "openai_api" ? "API" : "CLI"}</span>
                                </div>
                                <div class="im-chat-preview">${escapeHtml(ext.kind === "openai_api" ? `${ext.model} · ${ext.baseUrl}` : `${ext.command} ${ext.args.join(" ")}`.trim())}</div>
                              </div>
                            </div>
                          `
                          )
                          .join("")
                  }
                </div>`
          }
        </div>
      `;

  return `
    <div class="mobile-im-header">
      <div class="mobile-im-title">联系人</div>
      <div class="mobile-im-header-actions">
        <button id="mobile-quick-menu-btn" class="ghost-icon-btn mobile-plus-btn" type="button" title="快捷菜单" aria-label="快捷菜单">${ICON_PLUS}</button>
      </div>
      ${renderMobileQuickMenu(state)}
    </div>
    <div class="mobile-search-bar">
      <span class="mobile-search-icon">${ICON_SEARCH}</span>
      <input id="mobile-contact-search" class="mobile-search-input" type="search" placeholder="搜索账号或群聊…" value="${escapeHtml(mobileContactQuery)}" />
      ${mobileContactQuery ? `<button id="mobile-contact-search-clear" class="mini-link-btn" type="button">清空</button>` : ""}
    </div>
    ${noticeHtml}
    ${conflictsHtml}
    <div class="mobile-im-scroll">
      <div class="qq-group-list">
        ${groupsHtml}
        ${providerSectionsHtml}
        ${extSectionHtml}
      </div>
    </div>
  `;
}

function renderMobileMeTab(state: ManagerSnapshot): string {
  const hasUpdate = Boolean(updateState.result?.hasUpdate);
  const supportsPool = state.platform === "ios" || supportsAccountProxy(state.platform);
  const poolCount = (state.proxyPools ?? []).length;
  const extCount = (state.externalAgents ?? []).length;

  return `
    <div class="mobile-im-header">
      <div class="mobile-im-title">我的</div>
    </div>
    ${renderNoticeBarHtml(state)}
    <div class="mobile-im-scroll">
      <div class="me-scroll-content">
        <div class="me-profile-card">
          <img src="/logos/app-logo.svg" alt="叠号" class="me-profile-logo" draggable="false" />
          <div class="me-profile-meta">
            <div class="me-profile-name">叠号</div>
            <div class="me-profile-sub">${state.accounts.filter((a) => !isDormantProviderId(state, a.providerId)).length} 个账号${state.accounts.some((a) => isDormantProviderId(state, a.providerId)) ? ` · ${state.accounts.filter((a) => isDormantProviderId(state, a.providerId)).length} 个已移除平台保留` : ""} · ${state.groupChats.length} 个群聊 · ${extCount} 个 API/CLI</div>
          </div>
        </div>

        <div class="me-section-title">账号与协作</div>
        <div class="me-section">
          <button id="sync-btn" class="me-cell" type="button">
            <span class="me-cell-icon">${ICON_SYNC}</span>
            <span class="me-cell-main">
              <span class="me-cell-label">多端加密同步</span>
              <span class="me-cell-sub">局域网 / WebDAV / 文件导入导出</span>
            </span>
            <span class="me-cell-arrow">›</span>
          </button>
          <button id="manage-external-agents-btn" class="me-cell" type="button">
            <span class="me-cell-icon">${ICON_USER_PLUS}</span>
            <span class="me-cell-main">
              <span class="me-cell-label">API / CLI 外部成员</span>
              <span class="me-cell-sub">OpenAI 兼容接口成员管理</span>
            </span>
            <span class="me-cell-val">${extCount}</span>
            <span class="me-cell-arrow">›</span>
          </button>
          <button id="create-group-btn" class="me-cell" type="button">
            <span class="me-cell-icon">${ICON_GROUP}</span>
            <span class="me-cell-main">
              <span class="me-cell-label">发起多账号群聊</span>
              <span class="me-cell-sub">多模型并行 / 评审 / A2A 接力</span>
            </span>
            <span class="me-cell-arrow">›</span>
          </button>
          ${
            supportsPool
              ? `
                <button id="proxy-pool-btn" class="me-cell" type="button">
                  <span class="me-cell-icon">${ICON_PROXY_STATUS}</span>
                  <span class="me-cell-main">
                    <span class="me-cell-label">代理池管理</span>
                    <span class="me-cell-sub">为协议请求与账号分配代理池</span>
                  </span>
                  <span class="me-cell-val">${poolCount}</span>
                  <span class="me-cell-arrow">›</span>
                </button>
              `
              : ""
          }
        </div>

        <div class="me-section-title">偏好与系统</div>
        <div class="me-section">
          <button id="settings-btn" class="me-cell" type="button">
            <span class="me-cell-icon">${ICON_SETTINGS}</span>
            <span class="me-cell-main">
              <span class="me-cell-label">应用设置</span>
              <span class="me-cell-sub">${supportsPool ? "自动审批 · 协议直连 · 代理池" : "自动审批 · 协议直连"}</span>
            </span>
            <span class="me-cell-arrow">›</span>
          </button>
          <button id="theme-toggle-btn" class="me-cell" type="button">
            <span class="me-cell-icon">${themeIcon(themeMode)}</span>
            <span class="me-cell-main">
              <span class="me-cell-label">外观主题</span>
            </span>
            <span class="me-cell-val">${themeLabel(themeMode)}</span>
            <span class="me-cell-arrow">›</span>
          </button>
          <button id="check-update-btn" class="me-cell" type="button">
            <span class="me-cell-icon">${ICON_UPDATE}</span>
            <span class="me-cell-main">
              <span class="me-cell-label">检查更新</span>
            </span>
            ${hasUpdate ? `<span class="me-update-badge">v${escapeHtml(updateState.result!.latestVersion)}</span>` : ""}
            <span class="me-cell-arrow">›</span>
          </button>
        </div>
      </div>
    </div>
  `;
}

function renderMiddleContent(state: ManagerSnapshot, provider: ProviderInfo): string {
  const providerAccounts = state.accounts.filter((a) => a.providerId === provider.id);
  const isMobile = isMobilePlatform(state.platform);
  const supportsProxy = supportsAccountProxy(state.platform);
  const supportsCookieCopy = supportsProxy || isMobile;
  const canReorder = providerAccounts.length > 1 && state.conflicts.length === 0;

  const noticeHtml = renderNoticeBarHtml(state);
  const conflictsHtml = renderConflictsHtml(state);

  const hasUpdate = Boolean(updateState.result?.hasUpdate);
  const mobileSyncBtn = isMobile
    ? `<button id="sync-btn" class="ghost-icon-btn" type="button" title="多端加密同步">${ICON_SYNC}</button>`
    : "";
  const mobileThemeBtn = isMobile
    ? `<button id="theme-toggle-btn" class="ghost-icon-btn" type="button" title="主题：${themeLabel(themeMode)}（点击切换）">${themeIcon(themeMode)}</button>`
    : "";
  const mobileSettingsBtn = isMobile
    ? `<button id="settings-btn" class="ghost-icon-btn" type="button" title="应用设置">${ICON_SETTINGS}</button>`
    : "";
  const mobileUpdateBtn = isMobile
    ? `<button id="check-update-btn" class="ghost-icon-btn update-trigger-btn ${hasUpdate ? "has-update" : ""}" type="button" title="${hasUpdate ? `发现新版本 v${escapeHtml(updateState.result!.latestVersion)}` : "检查更新"}">${ICON_UPDATE}${hasUpdate ? `<span class="update-dot"></span>` : ""}</button>`
    : "";

  const poolCount = (state.proxyPools ?? []).length;
  const headerBtnHtml = provider.enabled
    ? `
      ${mobileSyncBtn}
      ${mobileThemeBtn}
      ${mobileSettingsBtn}
      ${mobileUpdateBtn}
      ${!isMobile ? `<button id="sync-all-btn" class="ghost-icon-btn" type="button" title="刷新已就绪账号额度">${ICON_REFRESH}</button>` : ""}
      <button id="open-site-btn" class="ghost-icon-btn" type="button" title="在浏览器中打开 ${escapeHtml(provider.shortName)} 官网">${ICON_EXTERNAL}</button>
      <button id="add-account-btn" class="icon-btn primary" type="button">+ 新增</button>
    `
    : `${mobileSyncBtn}${mobileThemeBtn}${mobileSettingsBtn}${mobileUpdateBtn}<button id="open-site-btn" class="icon-btn primary" type="button">打开官网 ${ICON_EXTERNAL}</button>`;

  // 单账号也显示三按钮与多账号对齐，避免只剩整条代理池；0 账号空列表不显示。
  const showSmartTools = provider.enabled && providerAccounts.length >= 1 && state.conflicts.length === 0;
  const showPoolTool = provider.enabled && supportsProxy && state.conflicts.length === 0;
  const listToolbarHtml =
    showSmartTools || showPoolTool
      ? `
        <div class="list-toolbar">
          ${
            showSmartTools
              ? `
            <button id="smart-switch-btn" class="toolbar-chip" type="button" title="${"切换到剩余可用额度最多的账号"}">
              ${ICON_BOLT}<span>余量最多</span>
            </button>
            <button id="sort-quota-btn" class="toolbar-chip" type="button" title="${"按剩余可用额度从高到低排序"}">
              ${ICON_SORT}<span>按额度</span>
            </button>
          `
              : ""
          }
          ${
            showPoolTool
              ? `<button id="proxy-pool-btn" class="toolbar-chip" type="button" title="手动代理池：排他优先，无空闲临时共用"><span>代理池${poolCount > 0 ? ` (${poolCount})` : ""}</span></button>`
              : ""
          }
        </div>
      `
      : "";

  let listBody = "";
  if (!provider.enabled) {
    listBody = `
      <div class="empty-list">
        <div class="empty-icon-circle">${renderProviderLogo(provider)}</div>
        <div><strong>${escapeHtml(provider.name)}</strong> 暂未开放内嵌会话</div>
        <div>待核验官方网页直登路径与嵌入条款后启用，可点击右上角访问官网。</div>
      </div>
    `;
  } else if (providerAccounts.length === 0) {
    listBody = `
      <div class="empty-list">
        <div class="empty-icon-circle">${ICON_USER_PLUS}</div>
        <div>暂无 ${escapeHtml(provider.shortName)} 账号</div>
        <div>点击右上角「+ 新增」创建独立登录环境</div>
      </div>
    `;
  } else {
    listBody = providerAccounts
      .map((acc, idx) =>
        renderAccountRowHtml(
          state,
          acc,
          idx,
          providerAccounts.length,
          isMobile,
          canReorder,
          supportsProxy,
          supportsCookieCopy
        )
      )
      .join("");
  }

  return `
    <div class="column-header">
      <div class="provider-title-wrap">
        <span class="provider-title">${escapeHtml(provider.name)}</span>
        ${
          !provider.enabled
            ? `<span class="status-pill">${escapeHtml(provider.statusText)}</span>`
            : providerAccounts.length > 0
              ? `<span class="count-badge">${providerAccounts.length}</span>`
              : ""
        }
      </div>
      <div class="header-actions">${headerBtnHtml}</div>
    </div>
    ${listToolbarHtml}
    ${noticeHtml}
    ${conflictsHtml}
    <div class="account-list">${listBody}</div>
    ${renderDownloadToast()}
    ${renderModal(state, provider)}
  `;
}

function renderDownloadToast(): string {
  if (!downloadToast) return "";
  const isStarted = downloadToast.status === "started";
  const isDone = downloadToast.status === "completed";
  const isFail = downloadToast.status === "failed";
  const label = isStarted
    ? `正在下载：${downloadToast.filename}`
    : isDone
      ? `下载完成：${downloadToast.filename}`
      : `下载失败：${downloadToast.filename}${downloadToast.error ? `（${downloadToast.error}）` : ""}`;
  return `
    <div id="download-toast" class="download-toast ${isFail ? "error" : isDone ? "success" : ""}" role="status" aria-live="polite">
      <span class="download-toast-text" title="${escapeHtml(label)}">${escapeHtml(label)}</span>
      ${isDone ? `<button id="download-reveal-btn" class="download-toast-action" data-download-id="${downloadToast.id}" type="button">在文件夹中显示</button>` : ""}
      <button id="download-close-btn" class="download-toast-close" type="button" aria-label="关闭下载提示">✕</button>
    </div>
  `;
}

function usesNativeDirectStage(acc: AccountRecord | undefined): boolean {
  if (!acc || acc.authState !== "authenticated") return false;
  return (
    (acc.providerId === "hark" || acc.providerId === "muse") && Boolean(acc.lightweightChat)
  );
}

type DirectShellConfig = {
  providerId: ProviderId;
  uuid: string;
  displayName: string;
  avatarHtml: string;
  badgeHtml: string;
  subHtml: string;
  extraHeaderActionsHtml: string;
  drawerHtml?: string;
  emptyTitle: string;
  emptyDesc: string;
  isModal: boolean;
  canSwitchWebView: boolean;
  logoutBtnHtml?: string;
};

async function copyTextWithFlash(text: string, btn: HTMLElement | null, doneLabel = "已复制"): Promise<void> {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    if (btn) {
      const prev = btn.textContent;
      btn.textContent = doneLabel;
      setTimeout(() => {
        if (btn.isConnected && prev !== null) {
          btn.textContent = prev;
        }
      }, 1200);
    }
  } catch {
    // ignore clipboard failures in restricted views
  }
}

function formatConversationMarkdown(title: string, messages: GroupChatMessage[]): string {
  const exportedAt = new Date().toLocaleString("zh-CN");
  const lines: string[] = [`# ${title}`, "", `> 导出时间：${exportedAt}`, ""];
  for (const m of messages) {
    const timeStr = new Date(m.createdAtMs).toLocaleString("zh-CN");
    const who = m.role === "user" ? "我" : m.senderName || "助手";
    lines.push(`### ${who}（${timeStr}）`, "");
    if (m.replyQuote) {
      const quotedWho = m.replyQuote.role === "user" ? "我" : m.replyQuote.senderName || "成员";
      const quoteMedia = groupMediaLabelsSummary(m.replyQuote.mediaLabels ?? []);
      const quoteText =
        groupQuoteSummaryText(m.replyQuote.text) ||
        (quoteMedia ? `（纯媒体回复：${quoteMedia}，引用只带标注）` : "");
      lines.push(`> 引用 ${quotedWho}：${quoteText}`, "");
    }
    if (m.content.trim()) {
      lines.push(cleanMuseWidgetMarkersForCopy(m.content), "");
    }
    if ((m.attachments ?? []).length > 0) {
      const localIds = new Set(snapshot?.groupAttachmentLocalIds ?? []);
      for (const att of m.attachments ?? []) {
        lines.push(
          `- 群附件：${att.name}（${formatAttachmentSize(att.size)}，${att.mimeType}${localIds.has(att.id) ? "" : "，本体不在本机"}）`
        );
      }
      lines.push("");
    }
    if ((m.media ?? []).length > 0) {
      for (const att of m.media ?? []) {
        lines.push(`- 附件：${att.name || att.kind} (${att.url})`);
      }
      lines.push("");
    }
    if (m.error) {
      lines.push(`> 状态说明：${m.error}`, "");
    }
    lines.push("---", "");
  }
  return lines.join("\n");
}

async function exportConversationMarkdown(
  filename: string,
  title: string,
  messages: GroupChatMessage[],
  onStatus?: (msg: string) => void
): Promise<void> {
  if (messages.length === 0) return;
  const content = formatConversationMarkdown(title, messages);
  try {
    const res = await invoke<{
      filename: string;
      savedPath: string | null;
      downloadId: number | null;
    }>("export_chat_markdown", { filename, content });
    if (res.savedPath) {
      if (snapshot) {
        snapshot.notice = `已导出至：${res.savedPath}`;
        rerenderPreservingScroll();
      }
      return;
    }
    const blob = new Blob([content], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = res.filename || filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    await navigator.clipboard.writeText(content).catch(() => {});
    if (snapshot) {
      snapshot.notice = "已导出 Markdown（并复制到剪贴板）";
      rerenderPreservingScroll();
    }
  } catch (err) {
    onStatus?.(String(err));
  }
}

function renderDirectChatShell(state: ManagerSnapshot, cfg: DirectShellConfig): string {
  const directChat: DirectChatRecord | undefined = (state.directChats ?? []).find(
    (c) => c.providerId === cfg.providerId && c.accountUuid === cfg.uuid
  );
  const allMessages = directChat?.messages ?? [];
  const q = directSearchQuery.trim().toLowerCase();
  const messages = q
    ? allMessages.filter(
        (m) =>
          m.content.toLowerCase().includes(q) ||
          (m.senderName ?? "").toLowerCase().includes(q)
      )
    : allMessages;
  const draftKey = `${cfg.providerId}:${cfg.uuid}`;
  const draftVal = directDrafts[draftKey] ?? "";
  const attached = directAttachedFiles[draftKey] ?? [];
  const supportsBinaryUpload =
    cfg.providerId === "hark" || cfg.providerId === "muse";
  const hasBusyMsg = allMessages.some(
    (m) => m.status === "sending" || m.status === "streaming" || m.status === "queued"
  );

  const isMobile = isMobilePlatform(state.platform);
  let prevDirectMsgMs: number | null = null;
  const msgsHtml =
    allMessages.length === 0
      ? `
        <div class="group-empty-chat">
          <div class="group-empty-title">${escapeHtml(cfg.emptyTitle)}</div>
          <div class="group-empty-desc">${escapeHtml(cfg.emptyDesc)}</div>
        </div>
      `
      : messages.length === 0
        ? `
          <div class="group-empty-chat">
            <div class="group-empty-title">未找到匹配消息</div>
            <div class="group-empty-desc">关键词「${escapeHtml(directSearchQuery)}」无命中结果。</div>
          </div>
        `
        : messages
            .map((msg) => {
              const showTimeDivider = shouldShowChatTimeDivider(prevDirectMsgMs, msg.createdAtMs);
              prevDirectMsgMs = msg.createdAtMs;
              const timeDividerHtml = showTimeDivider
                ? `<div class="chat-time-divider"><span>${escapeHtml(formatChatDividerTime(msg.createdAtMs))}</span></div>`
                : "";
              if (msg.role === "user") {
                const userMedia = msg.media ?? [];
                const userMediaHtml =
                  userMedia.length > 0
                    ? `<div class="direct-user-media">
                        ${userMedia
                          .map((m) =>
                            m.kind === "image" && m.url
                              ? `<img class="direct-user-img" src="${escapeHtml(m.url)}" alt="${escapeHtml(m.name || "图片")}" loading="lazy" />`
                              : `<span class="direct-user-file-pill">${escapeHtml(m.name || "附件")}</span>`
                          )
                          .join("")}
                      </div>`
                    : "";
                return `
                  ${timeDividerHtml}
                  <div class="group-msg user">
                    <div class="group-msg-user-col">
                      <div class="group-bubble user">
                        ${userMediaHtml}
                        ${msg.content.trim() ? `<div class="group-msg-text md-rendered">${renderMessageTextWithMentions(msg.content, [])}</div>` : ""}
                      </div>
                      ${msg.content.trim() ? `<div class="chat-msg-actions user"><button class="mini-link-btn" data-copy-direct-msg-id="${escapeHtml(msg.id)}" type="button">复制</button></div>` : ""}
                    </div>
                    ${renderUserAvatarHtml()}
                  </div>
                `;
              }
              const statusPill =
                msg.status === "sending"
                  ? `<span class="group-status-pill sending">思考中…</span>`
                  : msg.status === "streaming"
                    ? `<span class="group-status-pill streaming">输入中…</span>`
                    : msg.status === "waiting_approval"
                      ? `<span class="group-status-pill warn">待授权确认</span>`
                      : msg.status === "needs_auth"
                        ? `<span class="group-status-pill warn">需重新授权</span>`
                        : msg.status === "error"
                          ? `<span class="group-status-pill err">发送失败</span>`
                          : "";
              const mediaItems = msg.media ?? [];
              const mediaHtml =
                mediaItems.length > 0
                  ? `<div class="group-msg-media">
                      ${mediaItems
                        .map((m) => {
                          if (m.kind === "image") {
                            return `<a class="group-media-img-link" href="${escapeHtml(m.url)}" target="_blank" rel="noopener noreferrer"><img class="group-media-img" src="${escapeHtml(m.url)}" alt="${escapeHtml(m.name || "生成图片")}" loading="lazy" /></a>`;
                          }
                          if (m.kind === "video") {
                            return renderGroupMediaVideoHtml(m.url);
                          }
                          return `<a class="group-media-file" href="${escapeHtml(m.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(m.name || "查看附件")}</a>`;
                        })
                        .join("")}
                    </div>`
                  : "";
              const bodyContent =
                msg.content.trim() || mediaHtml
                  ? `${msg.content.trim() ? `<div class="group-msg-text md-rendered">${renderMessageTextWithMentions(msg.content, [])}</div>` : ""}${mediaHtml}`
                  : msg.status === "sending"
                    ? `<div class="group-msg-pending">已建立连接，正在思考…</div>`
                    : msg.status === "streaming"
                      ? `<div class="group-msg-pending">正在输入回复内容…</div>`
                      : "";
              const approvalHtml =
                msg.status === "waiting_approval" && msg.pendingApproval
                  ? `<div class="direct-approval-card">
                      <div class="direct-approval-title">需要授权确认</div>
                      <div class="direct-approval-summary">${escapeHtml(msg.pendingApproval.summary)}</div>
                      ${msg.pendingApproval.options.length === 0 ? `<div class="direct-approval-summary">未能解析到服务端给出的可选项，已停止自动处理，请切回网页端确认。</div>` : ""}
                      <div class="direct-approval-actions">
                        ${msg.pendingApproval.options
                          .map(
                            (opt) =>
                              `<button class="btn mini-test-btn direct-approve-action-btn ${opt.destructive ? "danger-outline" : "primary"}" data-approve-msg-id="${escapeHtml(msg.id)}" data-approve-decision="${escapeHtml(opt.decision)}" type="button" ${directStageBusy ? "disabled" : ""}>${escapeHtml(opt.label)}</button>`
                          )
                          .join("")}
                        ${cfg.canSwitchWebView ? `<button class="btn mini-test-btn direct-switch-webview-btn" type="button" ${directStageBusy ? "disabled" : ""}>切回网页端处理</button>` : ""}
                      </div>
                    </div>`
                  : "";
              const errHtml =
                msg.status === "error" || msg.status === "needs_auth"
                  ? `<div class="group-error-box">
                      ${msg.error ? `<span>${escapeHtml(msg.error)}</span>` : ""}
                      <div class="direct-error-inline-actions">
                        <button class="btn mini-test-btn" data-direct-retry-msg-id="${escapeHtml(msg.id)}" type="button" ${directStageBusy ? "disabled" : ""}>重试</button>
                        ${cfg.canSwitchWebView ? `<button class="btn mini-test-btn direct-switch-webview-btn" type="button" ${directStageBusy ? "disabled" : ""}>切回网页端处理</button>` : ""}
                      </div>
                    </div>`
                  : "";
              const cancelBtnHtml =
                msg.status === "sending" || msg.status === "streaming" || msg.status === "queued"
                  ? `<button class="mini-link-btn" data-direct-cancel-msg-id="${escapeHtml(msg.id)}" type="button">停止</button>`
                  : "";
              const copyBtnHtml = msg.content.trim()
                ? `<button class="mini-link-btn" data-copy-direct-msg-id="${escapeHtml(msg.id)}" type="button">复制</button>`
                : "";
              const metaParts = [
                !isMobile ? `<span class="group-msg-name">${escapeHtml(cfg.displayName)}</span>` : "",
                statusPill,
                cancelBtnHtml,
              ]
                .filter(Boolean)
                .join("");
              return `
                ${timeDividerHtml}
                <div class="group-msg assistant">
                  <div class="group-msg-avatar">${cfg.avatarHtml}</div>
                  <div class="group-msg-main">
                    ${metaParts ? `<div class="group-msg-meta">${metaParts}</div>` : ""}
                    <div class="group-bubble assistant ${msg.status === "needs_auth" || msg.status === "waiting_approval" ? "needs-auth" : msg.status === "error" ? "has-error" : ""}">
                      ${bodyContent}
                      ${approvalHtml}
                      ${errHtml}
                    </div>
                    ${copyBtnHtml ? `<div class="chat-msg-actions assistant">${copyBtnHtml}</div>` : ""}
                  </div>
                </div>
              `;
            })
            .join("");

  const canNewTopic = allMessages.length > 0 || Boolean(directChat?.threadUrl);
  const wrapTag = cfg.isModal ? "div" : "main";
  const wrapClass = cfg.isModal
    ? "modal-card direct-modal"
    : "group-chat-stage direct-stage";
  const attachRowHtml =
    attached.length > 0
      ? `<div class="direct-attach-row">${attached
          .map(
            (f, idx) =>
              `<span class="direct-attach-chip">${f.previewDataUrl ? `<img class="direct-attach-thumb" src="${escapeHtml(f.previewDataUrl)}" alt="" />` : ""}<span>${escapeHtml(f.name)}</span><button class="direct-attach-remove" data-remove-attach-idx="${idx}" type="button" aria-label="移除附件">×</button></span>`
          )
          .join("")}</div>`
      : "";
  const fileAcceptAttr = supportsBinaryUpload
    ? ""
    : ' accept=".txt,.md,.markdown,.json,.yaml,.yml,.toml,.xml,.csv,.log,.ts,.tsx,.js,.jsx,.rs,.py,.go,.java,.kt,.swift,.c,.cpp,.h,.css,.scss,.html,.sql,.sh,.zsh,.env,.conf,.ini"';
  const attachTitle = supportsBinaryUpload
    ? "附加图片、文件或文本代码（最多 3 个，单文件 ≤ 8MB）"
    : "附加文本、代码或文档文件（最多 3 个，文本 ≤ 60KB，文档 ≤ 8MB）";
  const inputPlaceholder = isMobile
    ? `给 ${cfg.displayName} 发消息…`
    : supportsBinaryUpload
      ? `给 ${cfg.displayName} 发消息（支持图片/文件拖入或粘贴截图，Enter 发送，Shift+Enter 换行）`
      : `给 ${cfg.displayName} 发消息（支持拖入代码/文本文件，Enter 发送，Shift+Enter 换行）`;

  return `
    <${wrapTag} class="${wrapClass}" data-direct-provider="${escapeHtml(cfg.providerId)}" data-direct-uuid="${escapeHtml(cfg.uuid)}">
      <div class="group-chat-header direct-header">
        <div class="direct-identity">
          ${!isMobile && !cfg.isModal ? renderDesktopPaneToggleGroup(state) : ""}
          ${isMobile && cfg.isModal ? `<button id="modal-cancel-btn" class="ghost-icon-btn mobile-chat-back-btn" type="button" aria-label="返回">←</button>` : ""}
          ${cfg.avatarHtml}
          <div class="direct-title-col">
            <div class="direct-title-row">
              <span class="direct-name">${escapeHtml(cfg.displayName)}</span>
              ${cfg.badgeHtml}
            </div>
            <div class="direct-sub">${cfg.subHtml}</div>
          </div>
        </div>
        <div class="group-header-actions direct-actions">
          <button id="direct-search-toggle-btn" class="btn ${directSearchOpen ? "primary" : ""}" type="button" title="搜索当前对话">${ICON_SEARCH}</button>
          <button id="direct-export-md-btn" class="btn" type="button" title="导出为 Markdown" ${allMessages.length === 0 ? "disabled" : ""}>${ICON_EXPORT}</button>
          <button id="direct-new-topic-btn" class="btn" type="button" ${!canNewTopic || directStageBusy ? "disabled" : ""}>新对话</button>
          ${cfg.extraHeaderActionsHtml}
          <button id="direct-goto-group-btn" class="btn" type="button" ${directStageBusy ? "disabled" : ""}>群聊</button>
          ${cfg.logoutBtnHtml ?? ""}
          ${cfg.isModal && !isMobile ? `<button id="modal-cancel-btn" class="ghost-icon-btn" type="button" aria-label="关闭">✕</button>` : ""}
        </div>
      </div>
      ${
        directSearchOpen
          ? `<div class="chat-search-bar">
              <input id="direct-search-input" class="chat-search-input" placeholder="搜索当前对话消息内容…" value="${escapeHtml(directSearchQuery)}" />
              ${q ? `<span class="chat-search-count">匹配 ${messages.length} / ${allMessages.length}</span>` : ""}
              <button id="direct-search-clear-btn" class="mini-link-btn" type="button">关闭</button>
            </div>`
          : ""
      }
      ${cfg.drawerHtml ?? ""}
      ${directStageError ? `<div class="update-error-box direct-err" role="alert">${escapeHtml(directStageError)}</div>` : ""}
      <div class="group-messages" data-chat-scroll-key="direct:${escapeHtml(cfg.providerId)}:${escapeHtml(cfg.uuid)}">${msgsHtml}</div>
      <div class="group-composer direct-composer">
        ${attachRowHtml}
        <input id="direct-file-input" type="file"${fileAcceptAttr} multiple hidden />
        <div class="group-input-row">
          <button id="direct-attach-btn" class="btn direct-attach-btn" type="button" title="${escapeHtml(attachTitle)}" ${directSending ? "disabled" : ""}>+</button>
          <textarea
            id="direct-input"
            class="group-chat-input"
            rows="${isMobile ? 1 : 2}"
            maxlength="20000"
            placeholder="${escapeHtml(inputPlaceholder)}"
          >${escapeHtml(draftVal)}</textarea>
          ${
            hasBusyMsg
              ? `<button id="direct-stop-btn" class="btn danger-outline group-send-btn" type="button" data-stop-msg-id="${escapeHtml(allMessages.slice().reverse().find((m) => m.status === "sending" || m.status === "streaming" || m.status === "queued")?.id ?? "")}">停止</button>`
              : `<button id="direct-send-btn" class="btn primary group-send-btn" type="button" ${directSending ? "disabled" : ""}>${directSending ? "发送中…" : "发送"}</button>`
          }
        </div>
      </div>
    </${wrapTag}>
  `;
}

function renderExternalDirectStageCard(
  state: ManagerSnapshot,
  ext: ExternalAgentRecord,
  isModal: boolean
): string {
  const pid: ProviderId = ext.kind === "openai_api" ? "api" : "cli";
  const badgeHtml = `<span class="direct-proto-pill ok">${ext.kind === "openai_api" ? "OpenAI API 直连" : "本地 CLI 直连"}</span>`;
  const subLabel =
    ext.kind === "openai_api"
      ? `${ext.model} · ${ext.baseUrl}`
      : `${ext.command} ${ext.args.join(" ")}`.trim();
  const avatarHtml = renderMemberAvatarNode(state, undefined, ext.name, "mini", ext.kind);
  return renderDirectChatShell(state, {
    providerId: pid,
    uuid: ext.id,
    displayName: ext.name,
    avatarHtml,
    badgeHtml,
    subHtml: `<span>${escapeHtml(subLabel)}</span>`,
    extraHeaderActionsHtml: `<button id="ext-direct-edit-btn" class="btn" type="button" ${directStageBusy ? "disabled" : ""}>配置</button>`,
    emptyTitle: `${ext.name} 单聊已就绪`,
    emptyDesc:
      ext.kind === "openai_api"
        ? "直接与该 OpenAI 兼容接口流式对话，支持多轮上下文、Markdown 渲染与文件附件。"
        : "直接调用本地 CLI 成员对话（桌面端支持实时输出与停止中断）。",
    isModal,
    canSwitchWebView: false,
  });
}

// 原生单聊卡片：仅用于已登录的 Hark / Muse 轻量协议账号。
// 调用方保证 authState === "authenticated"（见 usesNativeDirectStage 及 direct-chat 弹窗的调用点）。
function renderNativeDirectStageCard(
  state: ManagerSnapshot,
  provider: ProviderInfo,
  acc: AccountRecord,
  isModal: boolean
): string {
  const cookieInfo = formatCookieExpiry(acc, true);
  const routePillHtml = renderStageRoutePill(state, acc);
  const authBadge = `<span class="direct-proto-pill ok">轻量协议模式</span>`;

  const headerAvatarUrl = resolveStillAvatarUrl(acc);
  const headerAvatar = isVideoAvatarUrl(acc.customAvatarUrl)
    ? renderMemberAvatarNode(
        state,
        acc,
        acc.alias,
        "direct-head-avatar",
        undefined,
        isModal ? "direct-header-modal" : "direct-header"
      )
    : headerAvatarUrl
    ? `<img src="${escapeHtml(headerAvatarUrl)}" alt="" class="direct-avatar" />`
    : `<div class="direct-logo">${renderProviderLogo(provider)}</div>`;
  const quotaLabel = acc.quotaDetail
    ? [
        acc.quotaDetail.planLabel,
        acc.quotaDetail.planSubtext || acc.quotaDetail.planValue,
        acc.quotaDetail.extraValue ? `额外 ${acc.quotaDetail.extraValue}` : "",
      ]
        .filter(Boolean)
        .join(" · ")
    : acc.quotaText && acc.quotaText !== "协议已连接"
      ? acc.quotaText
      : "";
  const quotaTitle = acc.quotaDetail?.extraSubtext || quotaLabel;
  const subHtml = [
    cookieInfo
      ? `<span class="direct-sub-pill ${cookieInfo.tone}" title="${escapeHtml(cookieInfo.detailText)}">${escapeHtml(cookieInfo.shortText)}</span>`
      : "",
    quotaLabel
      ? `<span class="direct-sub-pill" title="${escapeHtml(quotaTitle)}">${escapeHtml(quotaLabel)}</span>`
      : "",
    routePillHtml,
  ]
    .filter(Boolean)
    .join("");
  const extraActions = `
    <button id="direct-refresh-status-btn" class="btn" type="button" ${directStageBusy ? "disabled" : ""}>${directStageBusy ? "校验中..." : "刷新"}</button>
    <button id="direct-switch-webview-btn" class="btn" type="button" ${directStageBusy ? "disabled" : ""}>切回网页端</button>
  `;

  return renderDirectChatShell(state, {
    providerId: acc.providerId,
    uuid: acc.uuid,
    displayName: acc.alias,
    avatarHtml: headerAvatar,
    badgeHtml: authBadge,
    subHtml,
    extraHeaderActionsHtml: extraActions,
    emptyTitle: `${provider.shortName} 原生轻量单聊已就绪`,
    emptyDesc:
      "当前已关闭右侧网页视图以节省内存并避免跳转遮挡；涉及授权确认或复杂网页操作时，可随时点击右上角「切回网页端」。",
    isModal,
    canSwitchWebView: true,
  });
}

// v0.4.0 renderDesktopPaneToggleGroup 降维版：双栏两个按钮（导航/列表）合并为一个“左栏”
// 总开关，data-toggle-desktop-pane="left"，作用在旧结构 .service-rail + .middle-column 上。
// 收起左栏时的顶部置顶区：置顶账号头像一排贴在左栏开关右侧，
// 点击快捷切号。置顶入口在账号行悬停图钉与详情抽屉，状态存
// localStorage（同步包不带本机 UI 偏好，双机各自置顶）。
function renderPinnedAccountStrip(state: ManagerSnapshot): string {
  // 常驻预渲染，显隐由 applyDesktopSidebarWidthDom 按逻辑状态同帧
  // 切换 is-hidden；这里只给初始类，防首帧闪现。
  const hidden =
    desktopLeftPaneLayout.leftVisible &&
    desktopLeftPaneAnimation?.phase !== "expand-pending";
  const pinned = [...desktopPinnedIds]
    .filter((id) => id.startsWith("acc:"))
    .map((id) => {
      const rest = id.slice(4);
      const sep = rest.indexOf(":");
      if (sep < 0) return undefined;
      return state.accounts.find(
        (a) => a.providerId === rest.slice(0, sep) && a.uuid === rest.slice(sep + 1)
      );
    })
    .filter((a): a is AccountRecord => Boolean(a) && !isDormantProviderId(state, a!.providerId));
  if (pinned.length === 0) return "";
  const items = pinned
    .map((acc) => {
      const active = isSameKey(state.activeAccount, acc);
      const switching = isSameKey(effectiveSwitchingKey(state), acc);
      const isSplit =
        state.splitAccount?.providerId === acc.providerId &&
        state.splitAccount?.uuid === acc.uuid;
      const presence = resolveAccountPresence(state, acc);
      const prov = state.providers.find((p) => p.id === acc.providerId);
      const quota = acc.quotaText ? ` · ${acc.quotaText}` : "";
      const title = `${acc.alias}（${prov?.shortName ?? acc.providerId}）· ${presence.label}${quota}${isSplit ? " · 分屏副窗" : ""}`;
      const avatarUrl = resolveStillAvatarUrl(acc);
      const avatarHtml = avatarUrl
        ? `<img src="${escapeHtml(avatarUrl)}" alt="" class="wx-pinned-avatar-img" draggable="false" />`
        : `<span class="wx-pinned-avatar-fallback ${acc.autoAlias ? "pending-identity" : escapeHtml(acc.providerId)}">${escapeHtml(computeAvatarText(acc))}</span>`;
      return `
        <button class="wx-pinned-item ${active ? "active" : ""} ${isSplit ? "is-split" : ""}"
          data-provider-id="${escapeHtml(acc.providerId)}" data-switch-uuid="${escapeHtml(acc.uuid)}"
          title="${escapeHtml(title)}" aria-label="切换到 ${escapeHtml(acc.alias)}" type="button">
          <span class="wx-pinned-avatar">${avatarHtml}</span>
          <span class="wx-pinned-dot ${presence.state}" aria-hidden="true"></span>
          ${switching ? `<span class="wx-pinned-spinner" aria-hidden="true"></span>` : ""}
        </button>`;
    })
    .join("");
  return `<div class="wx-pinned-strip${hidden ? " is-hidden" : ""}" role="group" aria-label="置顶账号快捷切换">${items}</div>`;
}

function renderDesktopPaneToggleGroup(state?: ManagerSnapshot): string {
  return `
    <div class="wx-pane-toggle-group" role="group" aria-label="侧栏折叠控制">
      <button class="wx-pane-toggle-btn ${desktopLeftPaneLayout.leftVisible ? "active" : ""}" data-toggle-desktop-pane="left" title="${desktopLeftPaneLayout.leftVisible ? "收起左侧栏" : "展开左侧栏"}" type="button">
        <svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2"/><line x1="11.5" y1="3" x2="11.5" y2="21"/></svg>
        <span>左栏</span>
      </button>
      ${state ? renderPinnedAccountStrip(state) : ""}
    </div>
  `;
}

function renderWindowsCaptionControls(platform: ManagerSnapshot["platform"]): string {
  if (platform !== "windows") return "";
  return `
    <div class="wx-win-controls">
      <button id="win-minimize-btn" class="wx-win-btn" title="最小化" aria-label="最小化" type="button">${ICON_WIN_MIN}</button>
      <button id="win-maximize-btn" class="wx-win-btn" title="最大化 / 还原" aria-label="最大化" type="button">${ICON_WIN_MAX}</button>
      <button id="win-close-btn" class="wx-win-btn close" title="关闭" aria-label="关闭" type="button">${ICON_WIN_CLOSE}</button>
    </div>
  `;
}

// v0.4.0 renderDesktopDetailDrawer 精简版：只保留与抽屉开关直接相关的最小渲染。
// 删掉的部分：群成员网格及调整按钮、群共享上下文之外的群操作（导出/清空/删除，
// v0.3.0 里对应按钮是 #group-export-md-btn / #group-clear-msgs-btn，不在抽屉里）、
// 额度详情面板 renderQuotaDetailPanel（只留 quotaText 一行）、
// xiaodou 专属按钮（v0.3.0 无 xiaodou）。
// 留下的按钮全部复用 v0.3.0 已有绑定：data-desktop-pin-id / data-rename-uuid /
// data-toggle-lightweight-uuid / data-copy-cookie-uuid / data-reload-uuid /
// data-relogin-uuid / data-remove-uuid，另加 #drawer-group-edit-btn / #drawer-ext-edit-btn
// 两个新绑定（见 bindEvents）。
function renderDesktopDetailDrawer(
  state: ManagerSnapshot,
  _provider: ProviderInfo,
  isGroupsView: boolean
): string {
  const closeHeader = `
    <div class="wx-drawer-header">
      <span>详情信息</span>
      <button id="desktop-drawer-close-btn" class="wx-drawer-close" title="收起详情" type="button">×</button>
    </div>
  `;

  if (isGroupsView) {
    const group =
      state.groupChats.find((g) => g.id === state.activeGroupId) ??
      state.groupChats[0] ??
      null;
    if (!group) return "";
    const modeLabel =
      group.workflowMode === "review"
        ? "串行交叉评审"
        : group.workflowMode === "a2a_relay"
          ? "接力协同 (A2A)"
          : "并行广播";
    return `
      <aside class="wx-detail-drawer">
        ${closeHeader}
        <div class="wx-drawer-body">
          <div class="wx-drawer-card">
            <div class="wx-drawer-title-row">
              <span class="wx-drawer-name">${escapeHtml(group.name)}</span>
              <span class="wx-brand-tag group">${escapeHtml(modeLabel)}</span>
            </div>
            <div class="wx-drawer-kv"><span>成员数量</span><strong>${group.members.length} 个</strong></div>
            <div class="wx-drawer-kv"><span>消息总数</span><strong>${group.messages.length} 条</strong></div>
            <div class="wx-drawer-kv"><span>共享技能</span><strong>${group.sharedSkills.filter((s) => s.enabled).length} 启用</strong></div>
          </div>
          ${
            group.sharedContext.trim()
              ? `<div class="wx-drawer-section-title">共享上下文</div>
                 <div class="wx-drawer-context-box">${escapeHtml(group.sharedContext.trim())}</div>`
              : ""
          }
          <div class="wx-drawer-section-title">群操作</div>
          <div class="wx-drawer-actions">
            <button id="drawer-group-edit-btn" class="wx-drawer-btn" type="button">编辑群名与成员</button>
            <button class="wx-drawer-btn" data-desktop-pin-id="${escapeHtml(`group:${group.id}`)}" type="button">${desktopPinnedIds.has(`group:${group.id}`) ? "取消置顶群聊" : "置顶该群聊"}</button>
          </div>
        </div>
      </aside>
    `;
  }

  if (!state.activeAccount) return "";
  if (isExternalProviderId(state.activeAccount.providerId)) {
    const ext = findExternalAgent(state, state.activeAccount);
    if (!ext) return "";
    const pinId = `ext:${ext.id}`;
    return `
      <aside class="wx-detail-drawer">
        ${closeHeader}
        <div class="wx-drawer-body">
          <div class="wx-drawer-card">
            <div class="wx-drawer-title-row">
              <span class="wx-drawer-name">${escapeHtml(ext.name)}</span>
              <span class="wx-brand-tag ext">${ext.kind === "openai_api" ? "OpenAI API" : "本地 CLI"}</span>
            </div>
            ${
              ext.kind === "openai_api"
                ? `<div class="wx-drawer-kv"><span>模型</span><strong>${escapeHtml(ext.model || "-")}</strong></div>
                   <div class="wx-drawer-kv"><span>接口地址</span><strong>${escapeHtml(ext.baseUrl || "-")}</strong></div>`
                : `<div class="wx-drawer-kv"><span>命令</span><strong>${escapeHtml(ext.command)}</strong></div>
                   <div class="wx-drawer-kv"><span>工作目录</span><strong>${escapeHtml(ext.workdir || "默认")}</strong></div>`
            }
          </div>
          <div class="wx-drawer-section-title">智能体操作</div>
          <div class="wx-drawer-actions">
            <button class="wx-drawer-btn" data-desktop-pin-id="${escapeHtml(pinId)}" type="button">${desktopPinnedIds.has(pinId) ? "取消置顶" : "置顶会话"}</button>
            <button id="drawer-ext-edit-btn" class="wx-drawer-btn" type="button">编辑直连配置</button>
          </div>
        </div>
      </aside>
    `;
  }

  const acc = findAccountRecord(state, state.activeAccount);
  if (!acc || isDormantProviderId(state, acc.providerId)) return "";
  const prov = state.providers.find((p) => p.id === acc.providerId);
  const cookieExp = formatCookieExpiry(acc);
  const pinId = `acc:${acc.providerId}:${acc.uuid}`;
  const lightweight = usesNativeDirectStage(acc);
  const presence = resolveAccountPresence(state, acc);
  const errorSummary = accountErrorSummaryParts(
    findAccountPageErrorRecord(state, acc)
  );
  const canToggleLightweight =
    (acc.providerId === "hark" || acc.providerId === "muse") &&
    (acc.authState === "authenticated" || Boolean(acc.lightweightChat));

  return `
    <aside class="wx-detail-drawer">
      ${closeHeader}
      <div class="wx-drawer-body">
        <div class="wx-drawer-card">
          <div class="wx-drawer-title-row">
            <span class="wx-drawer-name">${escapeHtml(acc.alias)}</span>
            <span class="wx-brand-tag">${escapeHtml(prov?.shortName ?? acc.providerId)}</span>
          </div>
          <div class="wx-drawer-kv"><span>运行模式</span><strong>${lightweight ? "⚡ 轻量原生协议" : "网页隔离模式"}</strong></div>
          <div class="wx-drawer-kv"><span>账号状态</span><strong class="${presence.state === "offline" || presence.state === "limited" ? "text-warn" : ""}">${escapeHtml(presence.label)}${presence.resetText ? ` (${escapeHtml(presence.resetText)})` : ""}</strong></div>
          ${errorSummary ? `<div class="wx-drawer-error-summary"><span>异常原因</span><strong>${escapeHtml(errorSummary.full)}</strong></div>` : ""}
          ${cookieExp ? `<div class="wx-drawer-kv"><span>Cookie</span><strong class="${cookieExp.tone === "critical" || cookieExp.tone === "expired" ? "text-warn" : ""}" title="${escapeHtml(cookieExp.tooltip)}">${escapeHtml(cookieExp.shortText)}</strong></div>` : ""}
          ${acc.quotaText ? `<div class="wx-drawer-kv"><span>可用额度</span><strong>${escapeHtml(acc.quotaText)}</strong></div>` : ""}
        </div>

        <div class="wx-drawer-section-title">网络与环境隔离</div>
        <div class="wx-drawer-card">
          <div class="wx-drawer-kv"><span>代理路由</span><strong>${escapeHtml(accountProxySummary(state, acc))}</strong></div>
          <div class="wx-drawer-kv"><span>伪装时区</span><strong>${escapeHtml(acc.timezone || "跟随系统")}</strong></div>
        </div>

        <div class="wx-drawer-section-title">快捷操作</div>
        <div class="wx-drawer-actions">
          <button class="wx-drawer-btn" data-desktop-pin-id="${escapeHtml(pinId)}" type="button">${desktopPinnedIds.has(pinId) ? "取消置顶" : "置顶该账号"}</button>
          <button class="wx-drawer-btn" data-provider-id="${escapeHtml(acc.providerId)}" data-rename-uuid="${escapeHtml(acc.uuid)}" type="button">编辑名称 / 代理 / Cookie</button>
          ${acc.proxyPoolId ? `<button class="wx-drawer-btn" data-provider-id="${escapeHtml(acc.providerId)}" data-account-proxy-node-uuid="${escapeHtml(acc.uuid)}" type="button">换代理节点</button>` : ""}
          ${
            canToggleLightweight
              ? `<button class="wx-drawer-btn" data-provider-id="${escapeHtml(acc.providerId)}" data-toggle-lightweight-uuid="${escapeHtml(acc.uuid)}" data-lightweight-enabled="${lightweight ? "1" : "0"}" type="button">${lightweight ? "切换网页隔离模式" : "切换轻量原生对话"}</button>`
              : ""
          }
          ${
            (supportsAccountProxy(state.platform) || isMobilePlatform(state.platform))
              ? `<button class="wx-drawer-btn" data-provider-id="${escapeHtml(acc.providerId)}" data-copy-cookie-uuid="${escapeHtml(acc.uuid)}" type="button">复制 Cookie</button>`
              : ""
          }
          <button class="wx-drawer-btn" data-provider-id="${escapeHtml(acc.providerId)}" data-reload-uuid="${escapeHtml(acc.uuid)}" type="button">刷新账号页面</button>
          ${
            acc.providerId === "muse" && state.platform === "windows"
              ? `<button class="wx-drawer-btn" data-provider-id="${escapeHtml(acc.providerId)}" data-external-browser-uuid="${escapeHtml(acc.uuid)}" type="button">外部浏览器打开</button>`
              : ""
          }
          <button class="wx-drawer-btn" data-provider-id="${escapeHtml(acc.providerId)}" data-relogin-uuid="${escapeHtml(acc.uuid)}" type="button">清理会话并重登</button>
          <button class="wx-drawer-btn danger" data-provider-id="${escapeHtml(acc.providerId)}" data-remove-uuid="${escapeHtml(acc.uuid)}" type="button">移除该账号</button>
        </div>
      </div>
    </aside>
  `;
}

// v0.4.0 renderDesktopStageArea 适配版：v0.3.0 原有 renderRightStage /
// renderGroupRightStage 不动（仍返回 <main class="right-placeholder">，与 v0.4.0
// 嵌套在 .wx-stage-primary 里的写法一致），只是在外层包一层 .wx-stage 舞台：
// 网页隔离账号走带 52px 顶栏（.wx-stage-header）的分支，其余走原生/占位分支。
// 差异：hasTopHeader 按 v0.3.0 既有的头类名判断（direct-header / group-chat-header，
// v0.4.0 的 wx-direct-header / wx-group-header 在 v0.3.0 里不存在）。
// 分屏顶栏控件：未分屏时是「分屏」按钮+账号选择浮层；分屏中显示
// 副账号名与退出按钮。仅网页账号页顶栏出现，群聊/轻量/设置不受影响。
function renderSplitHeaderControl(state: ManagerSnapshot, activeAcc: AccountRecord): string {
  const splitAcc = findAccountRecord(state, state.splitAccount ?? null);
  if (splitAcc && splitAcc.uuid !== activeAcc.uuid) {
    return `
      <span class="wx-split-chip" title="分屏副窗：${escapeHtml(splitAcc.alias)}">
        ${ICON_SPLIT}<span class="wx-split-chip-name">${escapeHtml(splitAcc.alias)}</span>
        <button id="split-exit-btn" class="wx-split-exit" type="button" title="退出分屏" aria-label="退出分屏">✕</button>
      </span>`;
  }
  const candidates = state.accounts.filter(
    (a) =>
      !(a.providerId === activeAcc.providerId && a.uuid === activeAcc.uuid) &&
      !usesNativeDirectStage(a) &&
      !isDormantProviderId(state, a.providerId) &&
      state.providers.some((p) => p.id === a.providerId && p.enabled)
  );
  // 按平台分组排列（providers 顺序即 Muse/Hark/Today），组内保持
  // accounts 原有顺序，不再混排。
  const candidateGroups = state.providers
    .filter((p) => p.enabled)
    .map((p) => ({ provider: p, accounts: candidates.filter((a) => a.providerId === p.id) }))
    .filter((g) => g.accounts.length > 0);
  const picker = splitPickerOpen
    ? `
      <div id="split-picker-backdrop" class="wx-split-picker-backdrop"></div>
      <div class="wx-split-picker" role="menu" aria-label="选择分屏副账号">
        <div class="wx-split-picker-title">与「${escapeHtml(activeAcc.alias)}」分屏</div>
        ${
          candidates.length === 0
            ? `<div class="wx-split-picker-empty">没有可分屏的网页账号</div>`
            : candidateGroups
                .map(
                  (g) => `
                  <div class="wx-split-picker-group">${escapeHtml(g.provider.shortName)}</div>
                  ${g.accounts
                    .map((a) => {
                      const presence = resolveAccountPresence(state, a);
                      const url = resolveStillAvatarUrl(a);
                      const avatar = url
                        ? `<img src="${escapeHtml(url)}" alt="" class="wx-pinned-avatar-img" draggable="false" />`
                        : `<span class="wx-pinned-avatar-fallback ${a.autoAlias ? "pending-identity" : escapeHtml(a.providerId)}">${escapeHtml(computeAvatarText(a))}</span>`;
                      return `
                    <button class="wx-split-picker-item" data-provider-id="${escapeHtml(a.providerId)}" data-split-uuid="${escapeHtml(a.uuid)}" type="button" role="menuitem">
                      <span class="wx-pinned-avatar">${avatar}</span>
                      <span class="wx-split-picker-name">${escapeHtml(a.alias)}</span>
                      <span class="wx-split-picker-meta">${escapeHtml(presence.label)}${a.quotaText ? ` · ${escapeHtml(a.quotaText)}` : ""}</span>
                    </button>`;
                    })
                    .join("")}`
                )
                .join("")
        }
      </div>`
    : "";
  return `
    <span class="wx-split-control">
      <button id="split-open-btn" class="wx-hdr-btn ${splitPickerOpen ? "active" : ""}" type="button" title="双账号分屏显示">${ICON_SPLIT}<span>分屏</span></button>
      ${picker}
    </span>`;
}

// 分屏挂载洞：两张原生网页盖住左右洞，中间 8px 条带留给分隔手柄
// （与后端 DESKTOP_SPLIT_DIVIDER_WIDTH 一致）。比例用 flex-grow 表达，
// 拖拽时 JS 直接改 grow 并推后端 bounds，DOM 与原生窗同帧对齐。
function renderSplitMountHoles(state: ManagerSnapshot): string {
  const splitAcc = findAccountRecord(state, state.splitAccount ?? null);
  const activeAcc = findAccountRecord(state, state.activeAccount);
  if (!splitAcc || !activeAcc || splitAcc.uuid === activeAcc.uuid) {
    return `<div class="wx-webview-mount-hole"></div>`;
  }
  const ratio = Math.max(0.2, Math.min(0.8, state.splitRatio ?? desktopSplitRatio));
  const leftGrow = Math.round(ratio * 1000);
  const rightGrow = 1000 - leftGrow;
  return `
    <div class="wx-webview-mount-hole wx-split-hole-left" style="flex:${leftGrow} 1 0"></div>
    <div id="wx-split-divider" class="wx-split-divider" title="拖拽调节分屏比例（双击恢复均分）" role="separator" aria-orientation="vertical"></div>
    <div class="wx-webview-mount-hole wx-split-hole-right" style="flex:${rightGrow} 1 0"></div>`;
}

function renderDesktopStageArea(
  state: ManagerSnapshot,
  provider: ProviderInfo,
  isGroupsView: boolean
): string {
  const drawerOpen = canShowDesktopDrawer();
  const activeAcc = !isGroupsView ? findAccountRecord(state, state.activeAccount) : undefined;
  const activeExt = !isGroupsView ? findExternalAgent(state, state.activeAccount) : undefined;
  const activeGroup = isGroupsView
    ? (state.groupChats.find((g) => g.id === state.activeGroupId) ?? state.groupChats[0])
    : undefined;
  const isWebViewStage =
    !isGroupsView &&
    Boolean(activeAcc) &&
    !usesNativeDirectStage(activeAcc) &&
    !effectiveSwitchingKey(state) &&
    state.conflicts.length === 0;
  const winControls = renderWindowsCaptionControls(state.platform);

  if (isWebViewStage && activeAcc) {
    const prov = state.providers.find((p) => p.id === activeAcc.providerId) ?? provider;
    const quotaState = resolveQuotaState(activeAcc);
    const presence = resolveAccountPresence(state, activeAcc);
    const routePillHtml = renderStageRoutePill(state, activeAcc);
    const supportsLightweight =
      (activeAcc.providerId === "hark" || activeAcc.providerId === "muse") &&
      (activeAcc.authState === "authenticated" || Boolean(activeAcc.lightweightChat));
    const modeHtml = supportsLightweight
      ? `
        <div class="wx-mode-seg" role="group" aria-label="对话模式切换">
          <button class="wx-mode-opt" data-provider-id="${escapeHtml(activeAcc.providerId)}" data-toggle-lightweight-uuid="${escapeHtml(activeAcc.uuid)}" data-lightweight-enabled="0" title="切换到轻量原生协议对话" type="button">⚡ 协议</button>
          <span class="wx-mode-opt active">网页</span>
        </div>
      `
      : `<span class="wx-stage-mode-pill webview">网页隔离</span>`;
    return `
      <main class="wx-stage wx-stage-webview">
        <header class="wx-stage-header${activeAcc.providerId === "hark" ? " is-hark" : ""}" data-wx-drag="1">
          <div class="wx-stage-title-wrap">
            ${renderDesktopPaneToggleGroup(state)}
            <span class="wx-hdr-presence ${presence.state}" title="${escapeHtml(presence.label)}"></span>
            <span class="wx-stage-title">${escapeHtml(activeAcc.alias)}</span>
            <span class="wx-brand-tag">${escapeHtml(prov.shortName)}</span>
            ${modeHtml}
            ${
              presence.state === "limited"
                ? `<button class="wx-limit-switch-btn" data-smart-switch-provider="${escapeHtml(activeAcc.providerId)}" type="button" title="当前账号已达限额，点击智能切到有余量的账号">已限额${presence.resetText ? ` · ${escapeHtml(presence.resetText)}` : ""} · 智能切号</button>`
                : activeAcc.quotaText
                  ? `<span class="wx-stage-quota-pill ${quotaState.status}">${escapeHtml(activeAcc.quotaText)}</span>`
                  : ""
            }
            ${routePillHtml}
          </div>
          <div class="wx-stage-actions">
            <button class="wx-hdr-btn icon-only" data-provider-id="${escapeHtml(activeAcc.providerId)}" data-reload-uuid="${escapeHtml(activeAcc.uuid)}" type="button" title="刷新网页">${ICON_REFRESH}</button>
            ${
              activeAcc.providerId === "muse" && state.platform === "windows"
                ? `<button class="wx-hdr-btn icon-only" data-provider-id="${escapeHtml(activeAcc.providerId)}" data-external-browser-uuid="${escapeHtml(activeAcc.uuid)}" type="button" title="外部浏览器打开" aria-label="外部浏览器打开">${ICON_BROWSER_WINDOW}</button>
                   <button class="wx-hdr-btn icon-only" data-hidden-browser-uuid="${escapeHtml(activeAcc.uuid)}" type="button" title="隐藏打开浏览器：该账号 Chrome 藏任务栏打开，点按钮带前台，切号互不占任务栏" aria-label="隐藏打开浏览器">${ICON_BROWSER_HIDDEN}</button>
                   <button class="wx-hdr-btn icon-only" data-close-hidden-browser-uuid="${escapeHtml(activeAcc.uuid)}" type="button" title="关闭隐藏浏览器：关掉该账号藏任务栏的 Chrome" aria-label="关闭隐藏浏览器">✕</button>`
                : ""
            }
            ${renderSplitHeaderControl(state, activeAcc)}
            <button id="desktop-drawer-toggle-btn" class="wx-hdr-btn icon-only ${drawerOpen ? "active" : ""}" type="button" title="${drawerOpen ? "收起详情面板" : "展开详情面板"}">${ICON_MORE_DOTS}</button>
            ${winControls}
          </div>
        </header>
        <div class="wx-stage-split">
          ${renderSplitMountHoles(state)}
          ${drawerOpen ? renderDesktopDetailDrawer(state, provider, false) : ""}
        </div>
      </main>
    `;
  }

  const hasTarget = isGroupsView ? Boolean(activeGroup) : Boolean(activeAcc || activeExt);
  const stageBodyHtml = isGroupsView ? renderGroupRightStage(state) : renderRightStage(state, provider);
  const hasTopHeader =
    stageBodyHtml.includes("direct-header") || stageBodyHtml.includes("group-chat-header");
  return `
    <main class="wx-stage">
      <div class="wx-stage-split">
        <div class="wx-stage-primary">
          ${hasTopHeader ? "" : `<div class="wx-pane-toggle-floating">${renderDesktopPaneToggleGroup(state)}</div>`}
          ${stageBodyHtml}
          ${winControls}
          ${
            hasTarget && state.conflicts.length === 0
              ? `<button id="desktop-drawer-toggle-btn" class="wx-drawer-corner-btn ${drawerOpen ? "active" : ""}" type="button" title="${drawerOpen ? "收起详情面板" : "展开详情面板"}">${ICON_MORE_DOTS}</button>`
              : ""
          }
        </div>
        ${drawerOpen && hasTarget && state.conflicts.length === 0 ? renderDesktopDetailDrawer(state, provider, isGroupsView) : ""}
      </div>
    </main>
  `;
}

function renderRightStage(state: ManagerSnapshot, provider: ProviderInfo): string {
  const switchingKey = effectiveSwitchingKey(state);
  const switchingAcc = switchingKey
    ? state.accounts.find(
        (a) => a.providerId === switchingKey.providerId && a.uuid === switchingKey.uuid
      )
    : undefined;

  if (switchingKey) {
    const targetName = switchingAcc?.alias ?? provider.shortName;
    return `
      <main class="right-placeholder">
        <div class="stage-card">
          <div class="stage-logo-orbit">
            <span class="stage-orbit-ring"></span>
            <div class="stage-logo-tile">${renderProviderLogo(provider)}</div>
          </div>
          <div class="placeholder-title">正在加载「${escapeHtml(targetName)}」</div>
          <div class="placeholder-desc">首次打开正在渲染 ${escapeHtml(provider.shortName)} 页面，加载完成后再次切换将瞬间直达…</div>
          <div class="progress-track"><div class="progress-bar"></div></div>
        </div>
      </main>
    `;
  }

  if (state.activeAccount?.providerId === "api" || state.activeAccount?.providerId === "cli") {
    const activeExt = (state.externalAgents ?? []).find(
      (e) => e.id === state.activeAccount?.uuid
    );
    if (activeExt) {
      return renderExternalDirectStageCard(state, activeExt, false);
    }
  }

  if (state.selectedProviderId === "hark") {
    const activeHark = state.accounts.find(
      (a) => a.providerId === "hark" && a.uuid === state.activeAccount?.uuid
    );
    if (activeHark && state.harkBrowserWaitingUuid === activeHark.uuid) {
      return `
        <main class="right-placeholder">
          <div class="stage-card auth-stage-card" data-hark-uuid="${escapeHtml(activeHark.uuid)}">
            <div>
              <div class="stage-logo-tile">${renderProviderLogo(provider)}</div>
            </div>
            <div class="placeholder-title">正在等待系统浏览器完成授权…</div>
            <div class="placeholder-desc">请在默认浏览器中选择登录账号，授权完成后将自动同步会话并返回「叠号」。</div>
            <div class="progress-track"><div class="progress-bar"></div></div>
            ${harkStageError ? `<div class="update-error-box" role="alert">${escapeHtml(harkStageError)}</div>` : ""}
            <div class="stage-actions">
              <button id="hark-cancel-waiting-btn" class="btn primary" type="button" ${harkStageBusy ? "disabled" : ""}>返回登录页</button>
              <button id="hark-reopen-browser-btn" class="btn" type="button" ${harkStageBusy ? "disabled" : ""}>重新打开默认浏览器</button>
            </div>
          </div>
        </main>
      `;
    }
  }

  if (
    (provider.id === "hark" || provider.id === "muse") &&
    state.activeAccount?.providerId === provider.id
  ) {
    const activeAcc = state.accounts.find(
      (a) => a.providerId === provider.id && a.uuid === state.activeAccount?.uuid
    );
    if (usesNativeDirectStage(activeAcc)) {
      return renderNativeDirectStageCard(state, provider, activeAcc!, false);
    }
  }

  if (!provider.enabled) {
    return `
      <main class="right-placeholder">
        <div class="stage-card">
          <div class="stage-logo-tile">${renderProviderLogo(provider)}</div>
          <div class="placeholder-title">${escapeHtml(provider.name)} · 待接入</div>
          <div class="placeholder-desc">首版暂未启用应用内嵌会话。访问官网不会覆盖上次已打开的账号记录。</div>
          <button id="stage-open-site-btn" class="btn primary" type="button">打开 ${escapeHtml(provider.shortName)} 官网</button>
        </div>
      </main>
    `;
  }

  return `
    <main class="right-placeholder">
      <div class="stage-card">
        <div class="stage-logo-tile">${renderProviderLogo(provider)}</div>
        <div class="placeholder-title">${escapeHtml(provider.name)}</div>
        <div class="placeholder-desc">从左侧选择一个账号进入对话，或新建账号开启独立隔离登录。</div>
        <button id="stage-add-btn" class="btn primary" type="button">+ 新增 ${escapeHtml(provider.shortName)} 账号</button>
      </div>
    </main>
  `;
}

async function openCreateGroupModal(state: ManagerSnapshot): Promise<void> {
  await setModal({
    kind: "group",
    nameDraft: `群聊 ${state.groupChats.length + 1}`,
    selectedMembers: [],
  });
}

async function openEditGroupModal(group: GroupChatRecord): Promise<void> {
  await setModal({
    kind: "group",
    group,
    nameDraft: group.name,
    selectedMembers: group.members.map((m) => ({ providerId: m.providerId, uuid: m.uuid })),
  });
}

async function openGroupKnowledgeModal(
  group: GroupChatRecord,
  tab: "context" | "skills" | "roles" | "adapters" = "context"
): Promise<void> {
  await setModal({
    kind: "group-knowledge",
    group,
    tab,
    contextDraft: group.sharedContext ?? "",
    skillsDraft: (group.sharedSkills ?? []).map((s) => ({ ...s })),
    rolesDraft: (group.memberRoles ?? []).map((r) => ({
      member: { ...r.member },
      role: r.role,
    })),
    skillNameDraft: "",
    skillDescDraft: "",
    skillContentDraft: "",
    editingSkillId: null,
    adaptersSnap: null,
    adaptersJsonDraft: "",
    adaptersLoaded: false,
  });
}

async function openExternalAgentsModal(editAgent?: ExternalAgentRecord): Promise<void> {
  await setModal({
    kind: "external-agents",
    editingId: editAgent?.id ?? null,
    formKind: editAgent?.kind ?? "openai_api",
    nameDraft: editAgent?.name ?? "",
    baseUrlDraft: editAgent?.baseUrl ?? "",
    apiKeyDraft: editAgent?.apiKey ?? "",
    modelDraft: editAgent?.model ?? "",
    commandDraft: editAgent?.command ?? "",
    argsDraft: editAgent ? editAgent.args.join(" ") : "",
    workdirDraft: editAgent?.workdir ?? "",
  });
}

function isAsciiWordChar(ch: string | undefined): boolean {
  return Boolean(ch && /^[A-Za-z0-9_]$/.test(ch));
}

const ALL_MENTION_KEYWORDS = ["全体成员", "所有人", "全体", "all"];

function memberProviderTag(providerId: string): string {
  if (providerId === "muse") return "Muse";
  if (providerId === "hark") return "Hark";
  if (providerId === "today") return "Today";
  if (providerId === "api") return "API";
  if (providerId === "cli") return "CLI";
  return "已移除";
}

function scanTextMentions<T extends { alias: string; providerShort?: string; key?: AccountKey }>(
  text: string,
  members: T[]
): Array<{ start: number; end: number; isAll: boolean; member?: T }> {
  const tokenEntries: Array<{ token: string; member: T }> = [];
  for (const m of members) {
    const trimmed = m.alias.trim();
    if (!trimmed) continue;
    const tag = m.providerShort ?? (m.key ? memberProviderTag(m.key.providerId) : "");
    if (tag) {
      tokenEntries.push({ token: `${trimmed}(${tag})`, member: m });
      tokenEntries.push({ token: `${tag}:${trimmed}`, member: m });
    }
    tokenEntries.push({ token: trimmed, member: m });
  }
  tokenEntries.sort((a, b) => b.token.length - a.token.length);
  const hits: Array<{ start: number; end: number; isAll: boolean; member?: T }> = [];
  let i = 0;
  while (i < text.length) {
    if (text[i] !== "@" || (i > 0 && isAsciiWordChar(text[i - 1]))) {
      i += 1;
      continue;
    }
    const rest = text.slice(i + 1);
    const restLower = rest.toLowerCase();
    let matched = false;
    for (const kw of ALL_MENTION_KEYWORDS) {
      if (restLower.startsWith(kw)) {
        const after = rest[kw.length];
        if (!isAsciiWordChar(after)) {
          hits.push({ start: i, end: i + 1 + kw.length, isAll: true });
          i += 1 + kw.length;
          matched = true;
          break;
        }
      }
    }
    if (matched) continue;
    for (const item of tokenEntries) {
      const alias = item.token;
      if (restLower.startsWith(alias.toLowerCase())) {
        const after = rest[alias.length];
        const lastAliasChar = alias[alias.length - 1];
        if (!(isAsciiWordChar(lastAliasChar) && isAsciiWordChar(after))) {
          hits.push({ start: i, end: i + 1 + alias.length, isAll: false, member: item.member });
          i += 1 + alias.length;
          matched = true;
          break;
        }
      }
    }
    if (!matched) {
      i += 1;
    }
  }
  return hits;
}

function extractComposerAtMentions(
  text: string,
  members: Array<{ key: AccountKey; alias: string; providerShort?: string }>
): { hasMention: boolean; isAll: boolean; targets: AccountKey[]; labels: string[] } {
  const hits = scanTextMentions(text, members);
  if (hits.length === 0) {
    return { hasMention: false, isAll: false, targets: [], labels: [] };
  }
  if (hits.some((h) => h.isAll)) {
    return { hasMention: true, isAll: true, targets: [], labels: ["全体成员"] };
  }
  const aliasCounts = new Map<string, number>();
  for (const m of members) {
    const k = m.alias.trim().toLowerCase();
    aliasCounts.set(k, (aliasCounts.get(k) ?? 0) + 1);
  }
  const targets: AccountKey[] = [];
  const labels: string[] = [];
  for (const h of hits) {
    if (h.member && !targets.some((t) => sameAccountKey(t, h.member!.key))) {
      targets.push(h.member.key);
      const dup = (aliasCounts.get(h.member.alias.trim().toLowerCase()) ?? 0) > 1;
      const tag = h.member.providerShort ?? memberProviderTag(h.member.key.providerId);
      labels.push(dup ? `${h.member.alias}(${tag})` : h.member.alias);
    }
  }
  return { hasMention: targets.length > 0, isAll: false, targets, labels };
}

function renderPlainTextWithMentions(content: string, memberAliases: string[]): string {
  const hits = scanTextMentions(
    content,
    memberAliases.map((alias) => ({ alias }))
  );
  if (hits.length === 0) {
    return escapeHtml(content);
  }
  let out = "";
  let cursor = 0;
  for (const hit of hits) {
    if (hit.start > cursor) {
      out += escapeHtml(content.slice(cursor, hit.start));
    }
    out += `<span class="group-mention-tag">${escapeHtml(content.slice(hit.start, hit.end))}</span>`;
    cursor = hit.end;
  }
  if (cursor < content.length) {
    out += escapeHtml(content.slice(cursor));
  }
  return out;
}

function renderInlineMarkdown(text: string, memberAliases: string[]): string {
  const codeSegments = text.split(/(`[^`\n]+`)/g);
  return codeSegments
    .map((seg) => {
      if (seg.startsWith("`") && seg.endsWith("`") && seg.length >= 2) {
        return `<code class="md-inline-code">${escapeHtml(seg.slice(1, -1))}</code>`;
      }
      const linkSegments = seg.split(/(\[[^\]\n]+\]\(https?:\/\/[^\s)]+\))/g);
      return linkSegments
        .map((part) => {
          const lm = /^\[([^\]\n]+)\]\((https?:\/\/[^\s)]+)\)$/.exec(part);
          if (lm) {
            return `<a class="md-link" href="${escapeHtml(lm[2])}" target="_blank" rel="noopener noreferrer">${renderPlainTextWithMentions(lm[1], memberAliases)}</a>`;
          }
          const urlSegments = part.split(/(https?:\/\/[^\s<>\]"']+)/g);
          return urlSegments
            .map((uSeg) => {
              if (/^https?:\/\//i.test(uSeg)) {
                let cleanUrl = uSeg;
                let tail = "";
                const punctMatch = /([.,;:!?。，；：！？】）》」』>]+)$/.exec(cleanUrl);
                if (punctMatch) {
                  cleanUrl = cleanUrl.slice(0, -punctMatch[1].length);
                  tail = punctMatch[1];
                }
                while (cleanUrl.endsWith(")")) {
                  const opens = (cleanUrl.match(/\(/g) ?? []).length;
                  const closes = (cleanUrl.match(/\)/g) ?? []).length;
                  if (closes > opens) {
                    cleanUrl = cleanUrl.slice(0, -1);
                    tail = ")" + tail;
                  } else {
                    break;
                  }
                }
                if (/^https?:\/\/\S+$/i.test(cleanUrl)) {
                  return `<a class="md-link" href="${escapeHtml(cleanUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(cleanUrl)}</a>${escapeHtml(tail)}`;
                }
              }
              let html = renderPlainTextWithMentions(uSeg, memberAliases);
              html = html.replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>");
              html = html.replace(/~~([^~\n]+)~~/g, "<del>$1</del>");
              html = html.replace(/(^|[^*])\*([^*\n]+)\*(?!\*)/g, "$1<em>$2</em>");
              return html;
            })
            .join("");
        })
        .join("");
    })
    .join("");
}

function renderMarkdownBlocks(segment: string, memberAliases: string[]): string {
  const lines = segment.split("\n");
  const out: string[] = [];
  let i = 0;
  const isTableRow = (s: string) => /^\s*\|.+\|\s*$/.test(s);
  const isTableSep = (s: string) => /^\s*\|?[\s:|-]+\|\s*$/.test(s);

  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      i++;
      continue;
    }
    if (/^\s*(?:-{3,}|_{3,}|\*{3,})\s*$/.test(line)) {
      out.push(`<hr class="md-hr" />`);
      i++;
      continue;
    }
    const hm = /^\s*(#{1,6})\s+(.+?)\s*$/.exec(line);
    if (hm) {
      const level = hm[1].length;
      out.push(`<h${level} class="md-h md-h${level}">${renderInlineMarkdown(hm[2], memberAliases)}</h${level}>`);
      i++;
      continue;
    }
    if (i + 1 < lines.length && isTableRow(line) && isTableSep(lines[i + 1])) {
      const parseRow = (r: string) =>
        r
          .trim()
          .replace(/^\|/, "")
          .replace(/\|$/, "")
          .split("|")
          .map((c) => c.trim());
      const headers = parseRow(line);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && isTableRow(lines[i])) {
        rows.push(parseRow(lines[i]));
        i++;
      }
      out.push(
        `<div class="md-table-wrap"><table class="md-table"><thead><tr>${headers
          .map((h) => `<th>${renderInlineMarkdown(h, memberAliases)}</th>`)
          .join("")}</tr></thead><tbody>${rows
          .map(
            (r) =>
              `<tr>${headers
                .map((_, idx) => `<td>${renderInlineMarkdown(r[idx] ?? "", memberAliases)}</td>`)
                .join("")}</tr>`
          )
          .join("")}</tbody></table></div>`
      );
      continue;
    }
    if (/^\s*>\s?/.test(line)) {
      const qLines: string[] = [];
      while (i < lines.length && /^\s*>\s?/.test(lines[i])) {
        qLines.push(lines[i].replace(/^\s*>\s?/, ""));
        i++;
      }
      out.push(`<blockquote class="md-quote">${renderInlineMarkdown(qLines.join("\n"), memberAliases)}</blockquote>`);
      continue;
    }
    if (/^\s*[-*+]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*[-*+]\s+/, ""));
        i++;
      }
      out.push(
        `<ul class="md-list">${items
          .map((it) => `<li>${renderInlineMarkdown(it, memberAliases)}</li>`)
          .join("")}</ul>`
      );
      continue;
    }
    if (/^\s*\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*\d+\.\s+/, ""));
        i++;
      }
      out.push(
        `<ol class="md-list">${items
          .map((it) => `<li>${renderInlineMarkdown(it, memberAliases)}</li>`)
          .join("")}</ol>`
      );
      continue;
    }
    const pLines: string[] = [];
    while (
      i < lines.length &&
      lines[i].trim() &&
      !/^\s*(?:#{1,6}\s+\S|>\s?|[-*+]\s+|\d+\.\s+|(?:-{3,}|_{3,}|\*{3,})\s*$)/.test(lines[i]) &&
      !(i + 1 < lines.length && isTableRow(lines[i]) && isTableSep(lines[i + 1]))
    ) {
      pLines.push(lines[i]);
      i++;
    }
    // 防死循环（上游 v0.9.10）：「# 」这类只有标记没有正文的行不匹配
    // 标题分支、又被段落循环的排除正则挡住时 pLines 为空、i 不前进，
    // 旧代码会在此无限循环卡死渲染。兜底把该行当普通段落吃掉。
    if (pLines.length === 0) {
      pLines.push(lines[i]);
      i++;
    }
    out.push(`<p class="md-p">${renderInlineMarkdown(pLines.join("\n"), memberAliases)}</p>`);
  }
  return out.join("");
}

/** Muse widget 残留占位符剥离（流式进度里未解析的
 * [[hatch_widget:id]] 与无闭合残片都不该露给用户）。 */
function stripMuseWidgetPlaceholders(text: string): string {
  return text
    .replace(/\[\[hatch_widget:[^\]]*\]\]/g, "")
    .replace(/\[\[hatch_widget:[^\s\]]*/g, "");
}

/** 复制/导出文本去标记：选项块保留 "- 选项" 行，只去
 * [[muse_options]] 包裹与 widget 占位符。 */
function cleanMuseWidgetMarkersForCopy(text: string): string {
  return stripMuseWidgetPlaceholders(text)
    .replace(/\[\[\/?muse_options\]\]\n?/g, "")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function renderMuseOptionsBlock(block: string): string {
  const options = block
    .split("\n")
    .map((line) => line.trim().replace(/^-\s+/, "").trim())
    .filter(Boolean);
  if (options.length === 0) return "";
  return `<div class="muse-options">${options
    .map(
      (opt) =>
        `<button class="muse-choice-btn" data-muse-choice-text="${escapeHtml(opt)}" type="button">${escapeHtml(opt)}</button>`
    )
    .join("")}</div>`;
}

// 已完成消息 Markdown 缓存（上游 v0.9.16 适配）：key = content 本体 +
// memberAliases 签名（同 id 改 content、别名改名都不会 stale），
// LRU 上限淘汰；流式/进行中消息不进缓存，避免半成品污染。
const MARKDOWN_CACHE_MAX_ENTRIES = 256;
const MARKDOWN_CACHE_MAX_CONTENT_CHARS = 20000;
const markdownRenderCache = new Map<string, string>();

function renderMessageTextWithMentions(
  content: string,
  memberAliases: string[],
  cacheable = false
): string {
  if (!cacheable || content.length > MARKDOWN_CACHE_MAX_CONTENT_CHARS) {
    return renderMessageTextWithMentionsUncached(content, memberAliases);
  }
  const key = `${memberAliases.join("\u0001")}\u0000${content}`;
  const hit = markdownRenderCache.get(key);
  if (hit !== undefined) {
    // LRU：命中后移到队尾。
    markdownRenderCache.delete(key);
    markdownRenderCache.set(key, hit);
    return hit;
  }
  const html = renderMessageTextWithMentionsUncached(content, memberAliases);
  markdownRenderCache.set(key, html);
  while (markdownRenderCache.size > MARKDOWN_CACHE_MAX_ENTRIES) {
    const oldest = markdownRenderCache.keys().next().value;
    if (oldest === undefined) break;
    markdownRenderCache.delete(oldest);
  }
  return html;
}

function renderMessageTextWithMentionsUncached(content: string, memberAliases: string[]): string {
  const normalized = stripMuseWidgetPlaceholders(content.replace(/\r\n/g, "\n"));
  const optionsRegex = /\[\[muse_options\]\]\n([\s\S]*?)\n\[\[\/muse_options\]\]/g;
  let out = "";
  let cursor = 0;
  let match: RegExpExecArray | null;
  while ((match = optionsRegex.exec(normalized)) !== null) {
    if (match.index > cursor) {
      out += renderMessageMarkdownWithMentions(normalized.slice(cursor, match.index), memberAliases);
    }
    out += renderMuseOptionsBlock(match[1]);
    cursor = match.index + match[0].length;
  }
  if (cursor === 0) {
    return renderMessageMarkdownWithMentions(normalized, memberAliases);
  }
  if (cursor < normalized.length) {
    out += renderMessageMarkdownWithMentions(normalized.slice(cursor), memberAliases);
  }
  return out;
}

function renderMessageMarkdownWithMentions(content: string, memberAliases: string[]): string {
  const normalized = content.replace(/\r\n/g, "\n");
  const fenceRegex = /```([a-zA-Z0-9_.+-]*)[ \t]*\n([\s\S]*?)```/g;
  let out = "";
  let cursor = 0;
  let match: RegExpExecArray | null;
  while ((match = fenceRegex.exec(normalized)) !== null) {
    if (match.index > cursor) {
      out += renderMarkdownBlocks(normalized.slice(cursor, match.index), memberAliases);
    }
    const lang = match[1]?.trim() || "text";
    const code = match[2].replace(/\n$/, "");
    out += `<div class="md-code-block"><div class="md-code-head"><span class="md-code-lang">${escapeHtml(lang)}</span><button class="md-copy-code-btn" type="button">复制代码</button></div><pre class="md-pre"><code>${escapeHtml(code)}</code></pre></div>`;
    cursor = match.index + match[0].length;
  }
  const tail = normalized.slice(cursor);
  const openMatch = /```([a-zA-Z0-9_.+-]*)[ \t]*\n([\s\S]*)$/.exec(tail);
  if (openMatch) {
    const before = tail.slice(0, openMatch.index);
    if (before) {
      out += renderMarkdownBlocks(before, memberAliases);
    }
    const lang = openMatch[1]?.trim() || "text";
    const code = openMatch[2];
    out += `<div class="md-code-block"><div class="md-code-head"><span class="md-code-lang">${escapeHtml(lang)}</span><button class="md-copy-code-btn" type="button">复制代码</button></div><pre class="md-pre"><code>${escapeHtml(code)}</code></pre></div>`;
  } else if (tail) {
    out += renderMarkdownBlocks(tail, memberAliases);
  }
  return out || renderPlainTextWithMentions(content, memberAliases);
}

function formatReviewStageChain(labels: string[]): string {
  if (labels.length < 2) return "";
  return labels
    .map((label, idx) => {
      const stage =
        idx === 0
          ? "初稿"
          : idx === labels.length - 1 && labels.length >= 3
            ? "综合定稿"
            : "交叉评审";
      return `${label}（${stage}）`;
    })
    .join(" → ");
}

function formatComposerHintText(
  draft: string,
  selectedTargets: AccountKey[],
  members: Array<{ key: AccountKey; alias: string; categoryId: string }>,
  workflowMode: GroupWorkflowMode = "parallel",
  maxRelayHops = 2,
  selectedAutoChannels: Array<{ id: string; label: string }> = []
): string {
  const inline = extractComposerAtMentions(draft, members);
  const modeSuffix =
    workflowMode === "review"
      ? " · 评审流（初稿 → 评审 → 定稿）"
      : workflowMode === "a2a_relay"
        ? ` · A2A接力（最多 ${maxRelayHops} 跳）`
        : "";
  if (inline.hasMention) {
    if (inline.isAll) {
      return `检测到 @全体成员：将按排队限流向全员转发${modeSuffix}`;
    }
    const inlineCats = new Set(
      inline.targets
        .map((tk) => members.find((m) => sameAccountKey(m.key, tk))?.categoryId)
        .filter((x): x is string => Boolean(x))
    );
    const extraAuto = selectedAutoChannels.filter((c) => !inlineCats.has(c.id));
    if (workflowMode === "review") {
      const reviewLabels = [
        ...inline.labels.map((l) => `@${l}`),
        ...extraAuto.map((c) => `${c.label}(自动)`),
      ];
      if (reviewLabels.length >= 2) {
        return `检测到正文 @，评审流顺序：${formatReviewStageChain(reviewLabels)}`;
      }
    }
    if (extraAuto.length > 0) {
      return `检测到正文 @${inline.labels.join("、@")}：将同时转发给 ${extraAuto
        .map((c) => `${c.label}(自动选号)`)
        .join("、")}${modeSuffix}`;
    }
    return `检测到正文 @${inline.labels.join("、@")}：将仅转发给被提及成员${modeSuffix}`;
  }
  const hasExplicit = selectedTargets.length > 0;
  const hasAuto = selectedAutoChannels.length > 0;
  if (hasExplicit || hasAuto) {
    const parts: string[] = [];
    for (const t of selectedTargets) {
      parts.push(
        `@${members.find((m) => sameAccountKey(m.key, t))?.alias ?? t.uuid.slice(0, 6)}`
      );
    }
    for (const ac of selectedAutoChannels) {
      parts.push(`${ac.label}(自动按额度选号)`);
    }
    if (workflowMode === "review" && parts.length >= 2) {
      return `评审流顺序：${formatReviewStageChain(parts)}`;
    }
    return `仅向 ${parts.join("、")} 发送${modeSuffix}`;
  }
  if (workflowMode === "review") {
    return "评审流模式：按成员顺序串行执行（初稿 → 交叉评审 → 综合定稿）；按顺序点选上方成员或在正文按顺序 @ 可自定义先后顺序";
  }
  if (workflowMode === "a2a_relay") {
    return `A2A 接力模式：成员回复正文包含 @成员 将自动触发下一跳（上限 ${maxRelayHops} 跳）`;
  }
  return "向全体成员发送（输入 @ 可点名，Enter 发送，Shift+Enter 换行）";
}

/**
 * 带附件发送前明说谁真收到、谁只看文字。目标口径与后端一致到
 * 前端能知的程度：正文 @ 优先于芯片、@全体 全员、自动选号只知
 * 渠道。Muse / Hark 协议真送（协议未开且没开轻量单聊的会整回合
 * 报错，不降级网页）；Today / API / CLI 只收文字，提示词里也会
 * 明说没看到文件。API 无统一文件协议且模型视觉能力未知、CLI 无
 * 标准附件参数，最小版都不假装能送。
 */
function formatGroupAttachmentWarning(
  state: ManagerSnapshot,
  group: GroupChatRecord,
  draft: string,
  selectedTargets: AccountKey[],
  selectedAutoChannels: Array<{ id: string; label: string }>,
  workflowMode: GroupWorkflowMode
): string {
  const entries = group.members.map((key) => ({ key, meta: resolveMemberMeta(state, key) }));
  const eligible = entries.filter((e) => !e.meta.loggedOut && !e.meta.pageError);
  const composerMembers = entries.map((e) => ({
    key: e.key,
    alias: e.meta.alias,
    providerShort: memberProviderTag(e.key.providerId),
    categoryId: resolveMemberCategory(state, e.key).id,
  }));
  const inline = extractComposerAtMentions(draft, composerMembers);
  let targets: typeof eligible;
  let autoChannels = selectedAutoChannels;
  if (inline.isAll) {
    targets = eligible;
    autoChannels = [];
  } else if (inline.hasMention) {
    targets = eligible.filter((e) => inline.targets.some((t) => sameAccountKey(t, e.key)));
    const conflictCats = new Set(
      inline.targets.map((t) => resolveMemberCategory(state, t).id)
    );
    autoChannels = autoChannels.filter((c) => !conflictCats.has(c.id));
  } else if (selectedTargets.length > 0 || autoChannels.length > 0) {
    targets = eligible.filter((e) => selectedTargets.some((t) => sameAccountKey(t, e.key)));
  } else {
    targets = eligible;
  }

  const protocolEnabled = state.settings.enableProtocolTransport ?? true;
  const textOnly: string[] = [];
  const protocolOff: string[] = [];
  for (const { key, meta } of targets) {
    if (key.providerId === "muse" || key.providerId === "hark") {
      if (!protocolEnabled && !meta.acc?.lightweightChat) protocolOff.push(meta.alias);
    } else {
      textOnly.push(`${meta.alias}(${meta.providerShort})`);
    }
  }
  for (const channel of autoChannels) {
    if (channel.id === "muse" || channel.id === "hark") {
      if (!protocolEnabled) protocolOff.push(`${channel.label}(自动)`);
    } else {
      textOnly.push(`${channel.label}(自动)`);
    }
  }

  const parts = ["附件只真送给 Muse / Hark 协议成员，协议失败时该成员整回合报错、不降级纯文字"];
  if (textOnly.length > 0) parts.push(`收不到附件（只看文字）：${textOnly.join("、")}`);
  if (protocolOff.length > 0) parts.push(`协议未开将报错：${protocolOff.join("、")}`);
  if (workflowMode === "a2a_relay") parts.push("A2A 接力跳不重传附件，只在提示词里说明");
  if (workflowMode === "review") parts.push("评审每一棒的协议成员都会带原附件");
  return parts.join("；");
}

/** 用户气泡的附件清单：名/大小/类型，本机图片可缩略，缺失明说。 */
function renderGroupUserAttachments(state: ManagerSnapshot, msg: GroupChatMessage): string {
  const attachments = msg.attachments ?? [];
  if (attachments.length === 0) return "";
  const localIds = new Set(state.groupAttachmentLocalIds ?? []);
  return `<div class="group-user-attachments">${attachments
    .map((att: GroupUserAttachment) => {
      const present = localIds.has(att.id);
      const cached = groupAttachmentThumbCache.get(att.id);
      const thumbHtml =
        present && att.mimeType.startsWith("image/")
          ? `<img class="group-user-attachment-thumb" data-group-attachment-thumb="${escapeHtml(att.id)}" alt="" ${cached ? `src="${escapeHtml(cached)}"` : "hidden"} />`
          : "";
      return `<span class="group-user-attachment${present ? "" : " missing"}" title="${escapeHtml(present ? att.name : `${att.name}（本体不在本机：可能来自另一台设备或已被缓存淘汰）`)}">${thumbHtml}<span class="group-user-attachment-name">${escapeHtml(att.name)}</span><span class="group-user-attachment-meta">${escapeHtml(formatAttachmentSize(att.size))} · ${escapeHtml(att.mimeType)}${present ? "" : " · 本体不在本机"}</span></span>`;
    })
    .join("")}</div>`;
}

function renderGroupMiddleContent(state: ManagerSnapshot, provider: ProviderInfo): string {
  const noticeHtml = renderNoticeBarHtml(state);

  const extCount = (state.externalAgents ?? []).length;

  const listBody =
    state.groupChats.length === 0
      ? `
        <div class="empty-list">
          <div class="empty-icon-circle">${ICON_GROUP}</div>
          <div>暂无群聊</div>
          <div>点击右上角「+ 创建群聊」，可混编网页账号与 API / CLI 成员协同对话</div>
        </div>
      `
      : state.groupChats
          .map((g) => {
            const active = state.activeGroupId === g.id;
            const hasNeedsAuth = groupHasNeedsAuth(g);
            const isStreaming = g.messages.some(
              (m) => m.status === "queued" || m.status === "sending" || m.status === "streaming"
            );
            const lastMsg = g.messages[g.messages.length - 1];
            const lastSenderName = lastMsg
              ? resolveGroupMessageSenderName(state, lastMsg)
              : "";
            const preview = lastMsg
              ? lastMsg.status === "needs_auth"
                ? `[待授权] ${lastSenderName}`
                : lastMsg.role === "user"
                  ? `我: ${lastMsg.content}`
                  : lastMsg.status === "queued"
                    ? `${lastSenderName}: 排队等待回复…`
                    : lastMsg.content
                      ? `${lastSenderName}: ${lastMsg.content}`
                      : `${lastSenderName} 正在回复…`
              : `${g.members.length} 位成员 · 点击开始群聊`;

            const avatarStack = g.members
              .slice(0, 3)
              .map((m) => {
                const meta = resolveMemberMeta(state, m);
                return renderMemberAvatarNode(
                  state,
                  meta.acc,
                  meta.alias || "成员",
                  "group-mini-avatar",
                  meta.ext?.kind,
                  `group-row:${g.id}`
                );
              })
              .join("");

            return `
              <div class="group-row ${active ? "active" : ""}" data-select-group-id="${escapeHtml(g.id)}">
                <div class="group-avatar-stack">
                  ${avatarStack || `<div class="avatar custom group-mini-avatar">群</div>`}
                </div>
                <div class="group-row-meta">
                  <div class="group-row-top">
                    <span class="account-alias">${escapeHtml(g.name)}</span>
                    <span class="group-count-pill">${g.members.length}人</span>
                    ${hasNeedsAuth ? `<span class="quota-warning-badge low">待授权</span>` : isStreaming ? `<span class="loading-status-badge">回复中</span>` : ""}
                  </div>
                  <div class="group-row-preview">${escapeHtml(preview)}</div>
                </div>
                <div class="row-ops">
                  <button class="action-icon-btn" data-edit-group-id="${escapeHtml(g.id)}" title="编辑群成员与名称" type="button">${ICON_EDIT}</button>
                  <button class="action-icon-btn danger" data-delete-group-id="${escapeHtml(g.id)}" title="删除群聊" type="button">${ICON_TRASH}</button>
                </div>
              </div>
            `;
          })
          .join("");

  return `
    <div class="column-header">
      <div class="provider-title-wrap">
        <span class="provider-title">多账号群聊</span>
        ${state.groupChats.length > 0 ? `<span class="count-badge">${state.groupChats.length}</span>` : ""}
      </div>
      <div class="header-actions">
        ${isMobilePlatform(state.platform) ? `<button id="settings-btn" class="ghost-icon-btn" type="button" title="应用设置">${ICON_SETTINGS}</button>` : ""}
        <button id="manage-external-agents-btn" class="icon-btn ext-header-btn" type="button" title="管理直连 OpenAI API 与本地 CLI 成员">API/CLI${extCount > 0 ? ` (${extCount})` : ""}</button>
        <button id="create-group-btn" class="icon-btn primary" type="button">+ 创建群聊</button>
      </div>
    </div>
    ${noticeHtml}
    <div class="account-list">${listBody}</div>
    ${renderDownloadToast()}
    ${renderModal(state, provider)}
  `;
}

function getLatestRoundCompletedReplies(
  state: ManagerSnapshot,
  group: GroupChatRecord
): { userText: string; replies: Array<{ speaker: string; text: string }> } | null {
  let lastUserIdx = -1;
  for (let i = group.messages.length - 1; i >= 0; i -= 1) {
    if (group.messages[i].role === "user") {
      lastUserIdx = i;
      break;
    }
  }
  if (lastUserIdx < 0) return null;
  const replies = group.messages
    .slice(lastUserIdx + 1)
    .filter((m) => m.role === "assistant" && m.status === "done" && m.content.trim().length > 0)
    .map((m) => ({
      speaker: resolveGroupMessageSenderName(state, m),
      text: m.content.trim(),
    }));
  if (replies.length === 0) return null;
  return { userText: group.messages[lastUserIdx].content.trim(), replies };
}

function renderGroupRightStage(state: ManagerSnapshot): string {
  // 上游 v0.9.8：activeGroupId 为空/失效时回退首群，乐观切换瞬间
  // 不闪「创建群聊」占位页。
  const activeGroup =
    (state.activeGroupId
      ? state.groupChats.find((g) => g.id === state.activeGroupId)
      : undefined) ?? state.groupChats[0];

  if (!activeGroup) {
    return `
      <main class="right-placeholder">
        <div class="stage-card">
          <div class="stage-logo-tile group-stage-icon">${ICON_GROUP}</div>
          <div class="placeholder-title">创建你的跨服务 AI 群聊</div>
          <div class="placeholder-desc">支持 Muse / Hark / Today 账号与 OpenAI API / 本地 CLI 混编入群，内置并行、评审流与 A2A 接力。Muse 成员在群专属会话里回复，Hark 在账号主聊天里回复。已移除平台的旧成员会保留显示但不可用。</div>
          <div class="stage-card-actions">
            <button id="stage-create-group-btn" class="btn primary" type="button">+ 创建群聊</button>
          </div>
        </div>
      </main>
    `;
  }

  const workflowMode: GroupWorkflowMode = activeGroup.workflowMode ?? "parallel";
  const maxRelayHops = activeGroup.maxRelayHops ?? 2;
  const draftVal = groupDrafts[activeGroup.id] ?? "";
  const groupRelayActive = activeGroup.messages.some(
    (m) =>
      m.role === "assistant" &&
      (m.status === "queued" ||
        m.status === "sending" ||
        m.status === "streaming" ||
        m.status === "waiting_approval")
  );
  const selectedTargets = (groupTargets[activeGroup.id] ?? []).filter((t) =>
    activeGroup.members.some((m) => sameAccountKey(m, t))
  );
  const memberEntries = activeGroup.members.map((m) => {
    const meta = resolveMemberMeta(state, m);
    const isNeedsAuth = activeGroup.messages.some(
      (msg) =>
        msg.status === "needs_auth" && msg.sender && sameAccountKey(msg.sender, m)
    );
    const isBusy = activeGroup.messages.some(
      (msg) =>
        (msg.status === "queued" || msg.status === "sending" || msg.status === "streaming") &&
        msg.sender &&
        sameAccountKey(msg.sender, m)
    );
    const hasBinding = !meta.isExternal && Boolean(
      (activeGroup.threadBindings ?? []).some(
        (tb) =>
          sameAccountKey(tb.member, m) &&
          !tb.threadUrl.startsWith("muse://session-reset/")
      )
    );
    return {
      key: m,
      isExternal: meta.isExternal,
      acc: meta.acc,
      ext: meta.ext,
      providerShort: meta.providerShort,
      alias: meta.alias,
      loggedOut: meta.loggedOut,
      dormant: meta.dormant,
      warm: meta.warm,
      isNeedsAuth,
      isBusy,
      hasBinding,
    };
  });

  const targetCategories = groupByMemberCategory(
    state,
    memberEntries.filter((m) => !m.loggedOut)
  );
  const explicitTargetCats = new Set(
    selectedTargets.map((t) => resolveMemberCategory(state, t).id)
  );
  const selectedAutoIds = (groupAutoChannels[activeGroup.id] ?? []).filter(
    (catId) =>
      !explicitTargetCats.has(catId) &&
      targetCategories.some((c) => c.id === catId && c.items.length >= 2)
  );
  if ((groupAutoChannels[activeGroup.id] ?? []).length !== selectedAutoIds.length) {
    groupAutoChannels[activeGroup.id] = selectedAutoIds;
  }
  const selectedAutoChannels = selectedAutoIds
    .map((id) => {
      const cat = targetCategories.find((c) => c.id === id);
      return cat ? { id: cat.id, label: cat.label } : null;
    })
    .filter((x): x is { id: string; label: string } => Boolean(x));

  const groupAliasCounts = new Map<string, number>();
  for (const m of memberEntries) {
    const k = m.alias.trim().toLowerCase();
    groupAliasCounts.set(k, (groupAliasCounts.get(k) ?? 0) + 1);
  }
  const memberAliases = memberEntries.flatMap((m) => {
    const tag = memberProviderTag(m.key.providerId);
    return [`${m.alias}(${tag})`, `${tag}:${m.alias}`, m.alias];
  });
  const composerMembers = memberEntries.map((m) => ({
    key: m.key,
    alias: m.alias,
    providerShort: memberProviderTag(m.key.providerId),
    categoryId: resolveMemberCategory(state, m.key).id,
  }));
  const targetHint = formatComposerHintText(
    draftVal,
    selectedTargets,
    composerMembers,
    workflowMode,
    maxRelayHops,
    selectedAutoChannels
  );
  // 待引用消息可能已被清空/同步挤掉：渲染时失联就静默放下引用条，
  // 不让发送带着指着空气的 id（后端还有一层降级）。
  const pendingReplyMsg = groupReplyTo[activeGroup.id]
    ? activeGroup.messages.find(
        (m) => m.id === groupReplyTo[activeGroup.id] && groupMessageQuotable(m)
      )
    : undefined;
  if (groupReplyTo[activeGroup.id] && !pendingReplyMsg) {
    delete groupReplyTo[activeGroup.id];
  }
  const groupAttached = groupAttachedFiles[activeGroup.id] ?? [];
  const groupAttachError = groupAttachErrors[activeGroup.id] ?? "";
  const groupAttachmentWarning =
    groupAttached.length > 0
      ? formatGroupAttachmentWarning(
          state,
          activeGroup,
          draftVal,
          selectedTargets,
          selectedAutoChannels,
          workflowMode
        )
      : "";
  const knowledgeCount =
    (activeGroup.sharedContext?.trim() ? 1 : 0) +
    (activeGroup.sharedSkills ?? []).filter((s) => s.enabled).length;
  const canPinRound = Boolean(getLatestRoundCompletedReplies(state, activeGroup));

  const groupQ = groupSearchQuery.trim().toLowerCase();
  const visibleGroupMessages = groupQ
    ? activeGroup.messages.filter(
        (m) =>
          m.content.toLowerCase().includes(groupQ) ||
          (m.senderName ?? "").toLowerCase().includes(groupQ) ||
          (m.attachments ?? []).some((a) => a.name.toLowerCase().includes(groupQ)) ||
          (m.media ?? []).some((a) => (a.name ?? "").toLowerCase().includes(groupQ))
      )
    : activeGroup.messages;

  let prevGroupMsgMs: number | null = null;
  const msgsHtml =
    activeGroup.messages.length === 0
      ? `
        <div class="group-empty-chat">
          <div class="group-empty-title">群聊已就绪</div>
          <div class="group-empty-desc">可在下方切换「并行」「评审流」或「A2A 接力」协作模式；输入 @ 可模糊点名。Muse 成员在群专属会话里回复（不进日常主聊），Hark 成员在账号主聊天里回复。</div>
        </div>
      `
      : visibleGroupMessages.length === 0
        ? `
          <div class="group-empty-chat">
            <div class="group-empty-title">未找到匹配消息</div>
            <div class="group-empty-desc">关键词「${escapeHtml(groupSearchQuery)}」无命中结果。</div>
          </div>
        `
        : visibleGroupMessages
            .map((msg: GroupChatMessage) => {
            const showTimeDivider = shouldShowChatTimeDivider(prevGroupMsgMs, msg.createdAtMs);
            prevGroupMsgMs = msg.createdAtMs;
            const timeDividerHtml = showTimeDivider
              ? `<div class="chat-time-divider"><span>${escapeHtml(formatChatDividerTime(msg.createdAtMs))}</span></div>`
              : "";
            if (msg.role === "user") {
              // 正文已 @ 到成员/全体时不再重复一行 @目标（上游是粗判
              // !content.includes("@")，邮箱等也会误藏；hybrid 用现成的
              // scanTextMentions 精确判，改过名的旧 @ 仍显示目标行）。
              const targetSummary =
                scanTextMentions(
                  msg.content,
                  memberAliases.map((alias) => ({ alias }))
                ).length === 0 &&
                msg.targets.length > 0 &&
                msg.targets.length < activeGroup.members.length
                  ? `<div class="group-msg-targets">@${msg.targets
                      .map((t) => {
                        const meta = resolveMemberMeta(state, t);
                        const isDup =
                          (groupAliasCounts.get(meta.alias.trim().toLowerCase()) ?? 0) > 1;
                        return isDup
                          ? `${meta.alias}(${memberProviderTag(t.providerId)})`
                          : meta.alias;
                      })
                      .map(escapeHtml)
                      .join(" · @")}</div>`
                  : "";
              return `
                ${timeDividerHtml}
                <div class="group-msg user">
                  <div class="group-msg-user-col">
                    <div class="group-bubble user">
                      ${targetSummary}
                      ${msg.replyQuote ? `<div class="group-quote-block"><span class="group-quote-name">${escapeHtml(groupQuoteDisplayName(state, msg.replyQuote))}</span><span class="group-quote-text">${escapeHtml(groupQuoteSummaryText(msg.replyQuote.text) || (groupMediaLabelsSummary(msg.replyQuote.mediaLabels ?? []) ? `纯媒体回复：${groupMediaLabelsSummary(msg.replyQuote.mediaLabels ?? [])}` : ""))}</span>${(msg.replyQuote.attachmentNames ?? []).length > 0 ? `<span class="group-quote-attachments">原消息附有 ${(msg.replyQuote.attachmentNames ?? []).map(escapeHtml).join("、")}（引用只带文字）</span>` : ""}${(msg.replyQuote.mediaLabels ?? []).length > 0 ? `<span class="group-quote-attachments">原消息附有 ${escapeHtml(groupMediaLabelsSummary(msg.replyQuote.mediaLabels ?? []))}（引用只带标注，未附本体）</span>` : ""}</div>` : ""}
                      <div class="group-msg-text md-rendered">${renderMessageTextWithMentions(msg.content, memberAliases, true)}</div>
                      ${renderGroupUserAttachments(state, msg)}
                      <div class="group-save-ctx-wrap">
                        <button class="group-pin-icon-btn" data-quote-msg-id="${escapeHtml(msg.id)}" data-tooltip="引用回复" aria-label="引用回复" type="button">${ICON_QUOTE}</button>
                        <button class="group-pin-icon-btn" data-copy-group-msg-id="${escapeHtml(msg.id)}" data-tooltip="复制消息" aria-label="复制消息" type="button">${ICON_COPY}</button>
                        <button class="group-pin-icon-btn" data-pin-msg-id="${escapeHtml(msg.id)}" data-tooltip="沉淀到共享上下文" aria-label="沉淀到共享上下文" type="button">${ICON_PIN}</button>
                      </div>
                    </div>
                  </div>
                  ${renderUserAvatarHtml()}
                </div>
              `;
            }

            const senderKey = msg.sender;
            const meta = senderKey ? resolveMemberMeta(state, senderKey) : null;
            const senderDisplayName = resolveGroupMessageSenderName(state, msg);
            const jumpAttrs = senderKey && !meta?.dormant
              ? meta?.isExternal
                ? `data-open-ext-agent-id="${escapeHtml(senderKey.uuid)}"`
                : `data-jump-provider="${escapeHtml(senderKey.providerId)}" data-jump-uuid="${escapeHtml(senderKey.uuid)}"`
              : "";
            const statusPill =
              msg.status === "queued"
                ? `<span class="group-status-pill queued">候场中</span>`
                : msg.status === "sending"
                  ? `<span class="group-status-pill sending">思考中…</span>`
                  : msg.status === "streaming"
                    ? `<span class="group-status-pill streaming">输入中…</span>`
                    : msg.status === "waiting_approval"
                      ? `<span class="group-status-pill warn">待授权确认</span>`
                      : msg.status === "needs_auth"
                        ? `<span class="group-status-pill warn">需重新登录</span>`
                      : msg.status === "error"
                        ? `<span class="group-status-pill err">发送受阻</span>`
                        : "";
            const stagePill = msg.stageLabel
              ? `<span class="group-stage-pill">${escapeHtml(msg.stageLabel)}</span>`
              : "";

            const mediaItems = msg.media ?? [];
            const mediaHtml =
              mediaItems.length > 0
                ? `<div class="group-msg-media">
                    ${mediaItems
                      .map((m) => {
                        if (m.kind === "image") {
                          return `<a class="group-media-img-link" href="${escapeHtml(m.url)}" target="_blank" rel="noopener noreferrer" title="${escapeHtml(m.name || "点击查看大图")}"><img class="group-media-img" src="${escapeHtml(m.url)}" alt="${escapeHtml(m.name || "生成图片")}" loading="lazy" /></a>`;
                        }
                        if (m.kind === "video") {
                          return renderGroupMediaVideoHtml(m.url);
                        }
                        return `<a class="group-media-file" href="${escapeHtml(m.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(m.name || "查看附件")}</a>`;
                      })
                      .join("")}
                  </div>`
                : "";

            const bodyContent =
              msg.content.trim() || mediaHtml
                ? `${msg.content.trim() ? `<div class="group-msg-text md-rendered">${renderMessageTextWithMentions(msg.content, memberAliases, msg.status !== "queued" && msg.status !== "sending" && msg.status !== "streaming" && msg.status !== "waiting_approval")}</div>` : ""}${mediaHtml}`
                : msg.status === "queued"
                  ? `<div class="group-msg-pending">正在协调成员次序，稍后接入发言…</div>`
                  : msg.status === "sending"
                    ? `<div class="group-msg-pending">已收到问题，正在组织思路…</div>`
                    : msg.status === "streaming"
                      ? `<div class="group-msg-pending">正在输入回复内容…</div>`
                      : "";

            const canSyncReply = Boolean(
              senderKey &&
                !meta?.isExternal &&
                !meta?.dormant &&
                msg.status !== "queued" &&
                msg.status !== "sending" &&
                msg.status !== "streaming"
            );
            const isSyncing = syncingMsgIds.has(msg.id);
            const syncBtnHtml = canSyncReply
              ? `<button class="group-pin-icon-btn ${isSyncing ? "is-spinning" : ""}" data-sync-msg-id="${escapeHtml(msg.id)}" data-tooltip="同步最新回复（不重发）" aria-label="同步最新回复" type="button" ${isSyncing ? "disabled" : ""}>${ICON_REFRESH}</button>`
              : "";
            const pinBtnHtml = msg.content.trim()
              ? `<button class="group-pin-icon-btn" data-pin-msg-id="${escapeHtml(msg.id)}" data-tooltip="沉淀到共享上下文" aria-label="沉淀到共享上下文" type="button">${ICON_PIN}</button>`
              : "";
            const copyBtnHtml = msg.content.trim()
              ? `<button class="group-pin-icon-btn" data-copy-group-msg-id="${escapeHtml(msg.id)}" data-tooltip="复制消息" aria-label="复制消息" type="button">${ICON_COPY}</button>`
              : "";
            const quoteBtnHtml =
              groupMessageQuotable(msg) &&
              msg.status !== "queued" &&
              msg.status !== "sending" &&
              msg.status !== "streaming"
                ? `<button class="group-pin-icon-btn" data-quote-msg-id="${escapeHtml(msg.id)}" data-tooltip="引用回复" aria-label="引用回复" type="button">${ICON_QUOTE}</button>`
                : "";
            const pinHoverAction =
              quoteBtnHtml || syncBtnHtml || pinBtnHtml || copyBtnHtml
                ? `<div class="group-save-ctx-wrap ${isSyncing ? "is-active" : ""}">${quoteBtnHtml}${copyBtnHtml}${syncBtnHtml}${pinBtnHtml}</div>`
                : "";

            const authCard =
              msg.status === "waiting_approval" && msg.pendingApproval
                ? `
                  <div class="direct-approval-card">
                    <div class="direct-approval-title">需要授权确认</div>
                    <div class="direct-approval-summary">${escapeHtml(msg.pendingApproval.summary)}</div>
                    <div class="group-error-ops">
                      ${senderKey ? `<button class="mini-btn warn-btn" type="button" ${jumpAttrs}>前往该账号处理 →</button>` : ""}
                      ${canSyncReply ? `<button class="mini-btn" data-sync-msg-id="${escapeHtml(msg.id)}" type="button" ${isSyncing ? "disabled" : ""}>${isSyncing ? "同步中…" : "同步回复"}</button>` : ""}
                    </div>
                  </div>
                `
                : msg.status === "needs_auth"
                ? `
                  <div class="group-auth-card">
                    <span>${escapeHtml(msg.error || "检测到安全授权弹窗，请切到该账号确认后重试")}</span>
                    <div class="group-error-ops">
                      <button class="mini-btn primary-text" data-retry-msg-id="${escapeHtml(msg.id)}" type="button">重试</button>
                      ${canSyncReply ? `<button class="mini-btn" data-sync-msg-id="${escapeHtml(msg.id)}" type="button" ${isSyncing ? "disabled" : ""}>${isSyncing ? "同步中…" : "同步回复"}</button>` : ""}
                      ${senderKey ? `<button class="mini-btn warn-btn" type="button" ${jumpAttrs}>前往该账号授权 →</button>` : ""}
                    </div>
                  </div>
                `
                : msg.status === "error" && msg.error
                  ? `
                    <div class="group-error-box">
                      <span>${escapeHtml(msg.error)}</span>
                      <div class="group-error-ops">
                        <button class="mini-btn primary-text" data-retry-msg-id="${escapeHtml(msg.id)}" type="button">重试</button>
                        ${canSyncReply ? `<button class="mini-btn" data-sync-msg-id="${escapeHtml(msg.id)}" type="button" ${isSyncing ? "disabled" : ""}>${isSyncing ? "同步中…" : "同步回复"}</button>` : ""}
                        ${senderKey ? `<button class="mini-btn" type="button" ${jumpAttrs}>${meta?.isExternal ? "检查配置" : "前往查看"}</button>` : ""}
                      </div>
                    </div>
                  `
                  : "";

            return `
              ${timeDividerHtml}
              <div class="group-msg assistant">
                <button class="group-msg-avatar-btn" type="button" title="${meta?.dormant ? `「${escapeHtml(senderDisplayName)}」所属平台已移除，数据保留、当前不可用` : meta?.isExternal ? `点击编辑「${escapeHtml(senderDisplayName)}」配置` : `点击切换到「${escapeHtml(senderDisplayName)}」原生会话页`}" ${jumpAttrs} ${meta?.dormant ? "disabled" : ""}>
                  ${renderMemberAvatarNode(state, meta?.acc, senderDisplayName, "", meta?.ext?.kind, `group-msg:${activeGroup.id}:${msg.id}`)}
                </button>
                <div class="group-msg-col">
                  <div class="group-msg-head">
                    <span class="group-msg-name">${escapeHtml(senderDisplayName)}</span>
                    ${meta ? `<span class="group-provider-tag">${escapeHtml(meta.providerShort)}</span>` : ""}
                    ${msg.autoRoutedChannel ? `<span class="group-auto-pill" title="由渠道按剩余额度自动选号">自动选号</span>` : ""}
                    ${stagePill}
                    ${statusPill}
                  </div>
                  <div class="group-bubble assistant ${msg.status === "needs_auth" ? "needs-auth" : msg.status === "error" ? "has-error" : ""}">
                    ${bodyContent}
                    ${authCard}
                    ${pinHoverAction}
                  </div>
                </div>
              </div>
            `;
          })
          .join("");

  return `
    <main class="group-chat-stage">
      <div class="group-chat-header">
        <div class="group-header-main">
          <div class="group-header-title-row">
            ${!isMobilePlatform(state.platform) ? renderDesktopPaneToggleGroup(state) : ""}
            ${isMobilePlatform(state.platform) ? `<button id="mobile-group-back-btn" class="ghost-icon-btn mobile-group-back-btn" type="button" title="返回群聊列表">←</button>` : ""}
            <h2 class="group-chat-title">${escapeHtml(activeGroup.name)}</h2>
            <span class="count-badge">${activeGroup.members.length} 位成员</span>
          </div>
          <div class="group-member-bar">
            ${groupByMemberCategory(state, memberEntries)
              .map(
                (cat) => `
                  <div class="member-category-group">
                    <span class="member-category-badge" title="${escapeHtml(cat.label)}" aria-label="${escapeHtml(cat.label)}">${renderCategoryIcon(state, cat)}</span>
                    ${cat.items
                      .map((m) => {
                        const chipAttrs = m.dormant
                          ? ""
                          : m.isExternal
                            ? `data-open-ext-agent-id="${escapeHtml(m.key.uuid)}"`
                            : `data-jump-provider="${escapeHtml(m.key.providerId)}" data-jump-uuid="${escapeHtml(m.key.uuid)}"`;
                        // 同角色页的口径：Muse 绑定是群专属会话，
                        // Hark 绑定通常是主聊天，别混为一谈。
                        const bindingNote =
                          m.key.providerId === "muse"
                            ? "已绑定群聊专属会话（不落主聊）"
                            : m.key.providerId === "hark"
                              ? "已绑定会话（通常为主聊天）"
                              : "已绑定会话";
                        const chipTitle = m.dormant
                          ? `「${escapeHtml(m.alias)}」所属平台已移除，当前版本不可用；成员与数据保留，发送时将跳过并提示`
                          : m.isExternal
                            ? `点击编辑「${escapeHtml(m.alias)}」直连配置`
                          : m.hasBinding
                            ? `${bindingNote} · 点击进入「${escapeHtml(m.alias)}」(${escapeHtml(cat.label)}) 页面`
                            : `点击进入「${escapeHtml(m.alias)}」(${escapeHtml(cat.label)}) 原生会话页`;
                        return `
                          <button
                            class="group-member-chip ${m.isNeedsAuth ? "warn" : m.isBusy ? "busy" : m.loggedOut ? "offline" : m.warm ? "warm" : ""}"
                            ${chipAttrs}
                            title="${chipTitle}"
                            type="button"
                            ${m.dormant ? "disabled" : ""}
                          >
                            <span class="group-chip-dot"></span>
                            <span class="group-chip-name">${escapeHtml(m.alias)}</span>
                            ${m.dormant ? `<span class="group-chip-provider">已移除</span>` : m.hasBinding ? `<span class="group-chip-provider">会话</span>` : ""}
                          </button>
                        `;
                      })
                      .join("")}
                  </div>
                `
              )
              .join("")}
          </div>
        </div>
        <div class="group-header-actions">
          ${newTopicConfirmGroupId === activeGroup.id
            ? `
              <div class="new-topic-confirm">
                <span class="new-topic-confirm-label">开启新话题：</span>
                <button id="group-new-topic-keep-btn" class="btn primary" type="button" title="清空群聊记录与会话绑定，保留共享上下文与技能；Muse 下次群发会新建群专属会话，Hark 仍在账号主聊天里回复">保留共享上下文</button>
                <button id="group-new-topic-clean-btn" class="btn" type="button" title="清空群聊记录、会话绑定与共享上下文（技能与角色保留）；Muse 下次群发会新建群专属会话，Hark 仍在账号主聊天里回复">全部清空</button>
                <button id="group-new-topic-cancel-btn" class="btn" type="button">取消</button>
              </div>
            `
            : `
          <button id="group-search-toggle-btn" class="btn ${groupSearchOpen ? "primary" : ""}" type="button" title="搜索群聊消息">${ICON_SEARCH}</button>
          <button id="group-export-md-btn" class="btn" type="button" title="导出为 Markdown" ${activeGroup.messages.length === 0 ? "disabled" : ""}>${ICON_EXPORT}</button>
          <button id="group-new-topic-btn" class="btn" type="button" title="清空群聊记录与会话绑定，开始新话题；Muse 下次群发新建群专属会话，Hark 仍在主聊天里回复，旧消息不会消失">新话题</button>
          ${canPinRound ? `<button id="group-pin-round-btn" class="btn knowledge-btn" type="button" title="将最近一轮各成员完成回复浓缩追加至共享上下文">${ICON_PIN}<span>沉淀本轮结论</span></button>` : ""}
          <button id="group-knowledge-btn" class="btn knowledge-btn" type="button">共享上下文 &amp; 技能${knowledgeCount > 0 ? `<span class="count-badge">${knowledgeCount}</span>` : ""}</button>
          <button id="group-edit-members-btn" class="btn" type="button">编辑成员</button>
          <button id="group-clear-msgs-btn" class="btn" type="button" ${activeGroup.messages.length === 0 ? "disabled" : ""}>清空记录</button>
            `}
        </div>
      </div>
      ${
        groupSearchOpen
          ? `<div class="chat-search-bar">
              <input id="group-search-input" class="chat-search-input" placeholder="搜索当前群聊消息内容或成员名称…" value="${escapeHtml(groupSearchQuery)}" />
              ${groupQ ? `<span class="chat-search-count">匹配 ${visibleGroupMessages.length} / ${activeGroup.messages.length}</span>` : ""}
              <button id="group-search-clear-btn" class="mini-link-btn" type="button">关闭</button>
            </div>`
          : ""
      }
      <div class="group-messages" data-chat-scroll-key="group:${escapeHtml(activeGroup.id)}">${msgsHtml}</div>
      <div class="group-composer">
        <div class="group-workflow-bar">
          <div class="workflow-mode-group">
            <span class="workflow-label">模式</span>
            <button class="workflow-mode-btn ${workflowMode === "parallel" ? "active" : ""}" data-workflow-mode="parallel" type="button">并行</button>
            <button class="workflow-mode-btn ${workflowMode === "review" ? "active" : ""}" data-workflow-mode="review" type="button">评审流</button>
            <button class="workflow-mode-btn ${workflowMode === "a2a_relay" ? "active" : ""}" data-workflow-mode="a2a_relay" type="button">A2A接力</button>
          </div>
          <div class="workflow-hops-group">
            <button id="group-mutual-view-btn" class="workflow-hop-btn ${activeGroup.mutualViewEnabled !== false ? "active" : ""}" type="button" title="开启时，成员每轮会收到此前提问与他人回复的摘录（Muse / Hark 只补没看过的，Today / API / CLI 每轮带最近几条）；本轮同时生成的回复互相看不到。引用内容与评审前稿、A2A 触发消息不受此开关影响">成员互看</button>
          </div>
          ${workflowMode === "a2a_relay" ? `
            <div class="workflow-hops-group">
              <span class="workflow-label">接力上限</span>
              <button class="workflow-hop-btn ${maxRelayHops === 1 ? "active" : ""}" data-relay-hops="1" type="button">1跳</button>
              <button class="workflow-hop-btn ${maxRelayHops === 2 ? "active" : ""}" data-relay-hops="2" type="button">2跳</button>
              <button class="workflow-hop-btn ${maxRelayHops === 3 ? "active" : ""}" data-relay-hops="3" type="button">3跳</button>
            </div>
          ` : ""}
        </div>
        <div class="group-target-chips grouped">
          <button class="group-target-chip ${selectedTargets.length === 0 && selectedAutoIds.length === 0 ? "active" : ""}" data-group-target="all" type="button">全体成员</button>
          ${targetCategories
            .map((cat) => {
              const allCatSelected =
                cat.items.length > 0 &&
                cat.items.every((m) => selectedTargets.some((t) => sameAccountKey(t, m.key)));
              const isAutoActive = selectedAutoIds.includes(cat.id);
              const autoBtnHtml =
                cat.items.length >= 2
                  ? `<button
                      class="group-target-chip target-auto-chip ${isAutoActive ? "active" : ""}"
                      data-group-target-auto="${escapeHtml(cat.id)}"
                      title="${escapeHtml(cat.label)} 按剩余额度自动轮换选号（与该类具体 @ 互斥）"
                      type="button"
                    >自动</button>`
                  : "";
              return `
                <div class="target-category-group">
                  <button
                    class="target-category-badge ${allCatSelected || isAutoActive ? "active" : ""}"
                    data-group-target-cat="${escapeHtml(cat.id)}"
                    title="${escapeHtml(cat.label)} · 点击全选或取消该类全部成员"
                    aria-label="${escapeHtml(cat.label)}"
                    type="button"
                  >${renderCategoryIcon(state, cat)}</button>
                  <div class="target-category-items">
                    ${autoBtnHtml}
                    ${cat.items
                      .map((m) => {
                        const selectedIdx = selectedTargets.findIndex((t) =>
                          sameAccountKey(t, m.key)
                        );
                        const activeTarget = selectedIdx >= 0;
                        const orderPrefix =
                          workflowMode === "review" && activeTarget
                            ? `${selectedIdx + 1}·`
                            : "";
                        return `
                          <button
                            class="group-target-chip ${activeTarget ? "active" : ""}"
                            data-group-target-provider="${escapeHtml(m.key.providerId)}"
                            data-group-target-uuid="${escapeHtml(m.key.uuid)}"
                            type="button"
                          >${orderPrefix}@${escapeHtml(m.alias)}</button>
                        `;
                      })
                      .join("")}
                  </div>
                </div>
              `;
            })
            .join("")}
        </div>
        <div id="group-target-hint" class="group-composer-hint">${escapeHtml(targetHint)}</div>
        ${pendingReplyMsg ? `
        <div class="group-reply-bar">
          <span class="group-reply-bar-label">引用</span>
          <span class="group-quote-name">${escapeHtml(pendingReplyMsg.role === "user" ? "我" : resolveGroupMessageSenderName(state, pendingReplyMsg))}</span>
          <span class="group-reply-bar-text">${escapeHtml(groupQuoteSummaryText(pendingReplyMsg.content) || (groupMediaLabelsSummary(groupMessageMediaLabels(pendingReplyMsg)) ? `纯媒体回复：${groupMediaLabelsSummary(groupMessageMediaLabels(pendingReplyMsg))}` : ""))}${(pendingReplyMsg.attachments ?? []).length > 0 ? `（原消息附有 ${(pendingReplyMsg.attachments ?? []).map((a) => escapeHtml(a.name)).join("、")}，引用只带文字）` : ""}${(pendingReplyMsg.media ?? []).length > 0 ? `（原消息附有 ${escapeHtml(groupMediaLabelsSummary(groupMessageMediaLabels(pendingReplyMsg)))}，引用只带标注，未附本体）` : ""}</span>
          <button id="group-reply-cancel-btn" class="group-reply-cancel-btn" type="button" title="取消引用" aria-label="取消引用">×</button>
        </div>` : ""}
        ${groupAttached.length > 0 ? `<div class="direct-attach-row group-attach-row">${groupAttached.map((f, idx) => `<span class="direct-attach-chip" title="${escapeHtml(f.name)}">${f.previewDataUrl ? `<img class="direct-attach-thumb" src="${escapeHtml(f.previewDataUrl)}" alt="" />` : ""}<span class="group-attach-name">${escapeHtml(f.name)}</span><span class="group-attach-size">${escapeHtml(formatAttachmentSize(f.size))}</span><button class="direct-attach-remove" data-remove-group-attach-idx="${idx}" type="button" aria-label="移除附件">×</button></span>`).join("")}</div>` : ""}
        ${groupAttachmentWarning ? `<div id="group-attachment-warning" class="group-attachment-warning" role="note">${escapeHtml(groupAttachmentWarning)}</div>` : ""}
        ${groupAttachError ? `<div class="group-attach-error" role="alert">${escapeHtml(groupAttachError)}</div>` : ""}
        <input id="group-file-input" type="file" multiple hidden />
        <div class="group-input-wrap">
          <div id="group-mention-menu" class="group-mention-menu" hidden></div>
          <div class="group-input-row">
            <button id="group-attach-btn" class="btn direct-attach-btn" type="button" title="附加文件（最多 3 个，单文件 ≤ 8MB；只真送给 Muse / Hark 协议成员）" ${groupSending ? "disabled" : ""}>+</button>
            <textarea
              id="group-chat-input"
              class="group-chat-input"
              rows="${isMobilePlatform(state.platform) ? 1 : 2}"
              maxlength="4000"
              placeholder="${isMobilePlatform(state.platform) ? "输入消息，@ 可点名成员…" : "输入消息，输入 @ 可唤起成员点名（Enter 发送，Shift+Enter 换行）"}"
            >${escapeHtml(draftVal)}</textarea>
            ${groupRelayActive ? `<button id="group-stop-btn" class="btn danger-outline group-send-btn" type="button" title="停止接力/评审后续棒与自动换号；在途请求可能仍在服务端完成，不会重发">停止</button>` : ""}
            <button id="group-send-btn" class="btn primary group-send-btn" type="button" ${groupSending ? "disabled" : ""}>${groupSending ? "发送中…" : "发送"}</button>
          </div>
        </div>
      </div>
    </main>
  `;
}

function render(): void {
  const root = document.querySelector<HTMLElement>("#app");
  if (!root || !snapshot) return;
  if (snapshotCoalesceTimer !== null) {
    window.clearTimeout(snapshotCoalesceTimer);
    snapshotCoalesceTimer = null;
  }
  // render IME 守卫（上游 v0.9.8）：组合中且焦点还在编辑框时，任何
  // 来源的 render 都先挂起（不止 state-changed），避免 innerHTML 重建
  // 打断拼音/候选；组合结束由 finishComposition 补渲染。若焦点已不在
  // 编辑框，说明组合标志卡死，清掉后正常渲染。
  if (imeComposing) {
    const ae = document.activeElement;
    const isEditing =
      ae instanceof HTMLInputElement ||
      ae instanceof HTMLTextAreaElement ||
      (ae instanceof HTMLElement && ae.isContentEditable);
    if (isEditing) {
      pendingRenderAfterComposition = true;
      return;
    }
    imeComposing = false;
    pendingRenderAfterComposition = false;
  }
  observeSelectedProviderForProxyHealth(snapshot);
  const preservedAvatarVideos = collectAvatarVideos(root);
  // 消息视频保活（上游 v0.9.8）：全量 innerHTML 重建会销毁正在播放的
  // <video>（进度/播放状态全丢、还要重新加载）。先按 data-video-key
  // 收起旧节点（同 url 多条消息用队列一一对应），重建后换回。
  const preservedVideos = new Map<string, HTMLVideoElement[]>();
  root.querySelectorAll<HTMLVideoElement>("video.group-media-video[data-video-key]").forEach((v) => {
    const vk = v.dataset.videoKey;
    if (!vk || !v.getAttribute("src")) return;
    const queue = preservedVideos.get(vk);
    if (queue) queue.push(v);
    else preservedVideos.set(vk, [v]);
  });
  saveChatMessageScrollPositions();

  const focusedInput = document.activeElement;
  const preservedInputIds = new Set([
    "modal-alias-input",
    "modal-proxy-input",
    "modal-timezone-input",
    "modal-shortcut-input",
    "modal-group-name-input",
    "modal-group-context-input",
    "modal-skill-name-input",
    "modal-skill-desc-input",
    "modal-skill-content-input",
    "modal-adapters-json-input",
    "ext-agent-name-input",
    "ext-agent-url-input",
    "ext-agent-key-input",
    "ext-agent-model-input",
    "ext-agent-cmd-input",
    "ext-agent-args-input",
    "ext-agent-workdir-input",
    "group-chat-input",
    "group-search-input",
    "direct-input",
    "direct-search-input",
    "mobile-contact-search",
  ]);
  const accountInputSelection =
    (focusedInput instanceof HTMLInputElement || focusedInput instanceof HTMLTextAreaElement) &&
    preservedInputIds.has(focusedInput.id)
      ? {
          id: focusedInput.id,
          start: focusedInput.selectionStart,
          end: focusedInput.selectionEnd,
          direction: focusedInput.selectionDirection,
        }
      : null;

  const provider = currentProvider(snapshot);
  const isMobile = isMobilePlatform(snapshot.platform);
  const isGroupsView = viewMode === "groups";
  const anyGroupNeedsAuth = snapshot.groupChats.some(groupHasNeedsAuth);
  const hasAppUpdate = Boolean(updateState.result?.hasUpdate);
  const showMobileGroupStage =
    isMobile &&
    isGroupsView &&
    !mobileGroupListOpen &&
    Boolean(snapshot.activeGroupId && snapshot.groupChats.some((g) => g.id === snapshot!.activeGroupId));

  if (isMobile) {
    if (showMobileGroupStage) {
      root.innerHTML = `
        <div class="mobile-shell">
          ${renderGroupRightStage(snapshot)}
          ${renderDownloadToast()}
          ${renderModal(snapshot, provider)}
        </div>
      `;
    } else {
      const mobileBodyHtml =
        mobileTab === "messages"
          ? renderMobileMessagesTab(snapshot)
          : mobileTab === "me"
            ? renderMobileMeTab(snapshot)
            : renderMobileContactsTab(snapshot);
      root.innerHTML = `
        <div class="mobile-shell mobile-im-shell">
          <div class="mobile-im-body">${mobileBodyHtml}</div>
          <nav class="mobile-bottom-nav" aria-label="主导航">
            <button class="mobile-nav-item ${mobileTab === "messages" ? "active" : ""}" data-mobile-tab="messages" type="button">
              <span class="mobile-nav-icon">${ICON_GROUP}${anyGroupNeedsAuth ? `<span class="warn-dot" aria-hidden="true"></span>` : ""}</span>
              <span class="mobile-nav-label">消息</span>
            </button>
            <button class="mobile-nav-item ${mobileTab === "contacts" ? "active" : ""}" data-mobile-tab="contacts" type="button">
              <span class="mobile-nav-icon">${ICON_CONTACTS}</span>
              <span class="mobile-nav-label">联系人</span>
            </button>
            <button class="mobile-nav-item ${mobileTab === "me" ? "active" : ""}" data-mobile-tab="me" type="button">
              <span class="mobile-nav-icon">${ICON_ME}${hasAppUpdate ? `<span class="update-dot" aria-hidden="true"></span>` : ""}</span>
              <span class="mobile-nav-label">我的</span>
            </button>
          </nav>
          ${renderDownloadToast()}
          ${renderModal(snapshot, provider)}
        </div>
      `;
    }
  } else {
    root.innerHTML = `
      <div class="desktop-shell ${snapshot.platform === "windows" ? "is-windows" : snapshot.platform === "macos" ? "is-macos" : ""}">
        <aside class="service-rail">
          <div class="rail-brand" title="叠号 · AI 助手账号切换器">
            <img src="/logos/app-logo.svg" alt="叠号" class="rail-brand-img" draggable="false" />
          </div>
          <div class="rail-divider"></div>
          <div class="rail-providers">
            <button id="group-chat-rail-btn" class="rail-btn ${isGroupsView ? "active" : ""}" title="多账号群聊（桌面端）" type="button">
              <div class="rail-logo-box rail-group-icon">${ICON_GROUP}${anyGroupNeedsAuth ? `<span class="warn-dot" aria-hidden="true"></span>` : ""}</div>
              <span class="rail-label">群聊</span>
            </button>
            <div class="rail-divider"></div>
            ${snapshot.providers
              .map(
                (p) => `
                <button class="rail-btn ${!isGroupsView && p.id === provider.id ? "active" : ""} ${!p.enabled ? "disabled" : ""}" data-provider="${escapeHtml(p.id)}" title="${escapeHtml(p.name)}" type="button">
                  <div class="rail-logo-box">${renderProviderLogo(p, "rail-logo-img")}</div>
                  <span class="rail-label">${escapeHtml(p.shortName)}</span>
                  ${!p.enabled ? `<span class="rail-pending-tag">待接入</span>` : ""}
                </button>
              `
              )
              .join("")}
          </div>
          <div class="rail-footer">
            <button
              id="sync-btn"
              class="rail-util-btn"
              title="跨设备多端加密同步"
              type="button"
            >
              ${ICON_SYNC}
              <span class="rail-util-label">同步</span>
            </button>
            <button
              id="settings-btn"
              class="rail-util-btn ${snapshot.globalShortcutError ? "has-warn" : ""}"
              title="${snapshot.globalShortcutError ? escapeHtml(snapshot.globalShortcutError) : "托盘常驻与全局快捷键设置"}"
              type="button"
            >
              ${ICON_SETTINGS}
              <span class="rail-util-label">设置</span>
              ${snapshot.globalShortcutError ? `<span class="warn-dot" aria-hidden="true"></span>` : ""}
            </button>
            <button
              id="theme-toggle-btn"
              class="rail-util-btn"
              title="外观主题：${themeLabel(themeMode)}（点击切换）"
              type="button"
            >
              ${themeIcon(themeMode)}
              <span class="rail-util-label">${themeLabel(themeMode)}</span>
            </button>
            <button
              id="check-update-btn"
              class="rail-util-btn ${updateState.result?.hasUpdate ? "has-update" : ""}"
              title="${updateState.result?.hasUpdate ? `发现新版本 v${escapeHtml(updateState.result.latestVersion)}（点击更新）` : "检查更新"}"
              type="button"
            >
              ${ICON_UPDATE}
              <span class="rail-util-label">${updateState.result?.hasUpdate ? "新版本" : "更新"}</span>
              ${updateState.result?.hasUpdate ? `<span class="update-dot" aria-hidden="true"></span>` : ""}
            </button>
          </div>
        </aside>
        <section class="middle-column">
          ${isGroupsView ? renderGroupMiddleContent(snapshot, provider) : renderMiddleContent(snapshot, provider)}
          <div id="wx-left-resizer" class="wx-col-resizer wx-left-resizer" title="拖拽缩放左侧栏宽度（双击恢复默认，拖至最左收起）"></div>
        </section>
        ${renderDesktopStageArea(snapshot, provider, isGroupsView)}
      </div>
    `;
    applyDesktopSidebarDom();
  }

  restoreAvatarVideos(preservedAvatarVideos);
  if (preservedVideos.size > 0) {
    root.querySelectorAll<HTMLVideoElement>("video.group-media-video[data-video-key]").forEach((newVideo) => {
      const vk = newVideo.dataset.videoKey;
      if (!vk) return;
      const queue = preservedVideos.get(vk);
      const oldVideo = queue?.shift();
      if (!oldVideo) return;
      if (newVideo.style.width) oldVideo.style.width = newVideo.style.width;
      if (newVideo.style.height) oldVideo.style.height = newVideo.style.height;
      newVideo.replaceWith(oldVideo);
    });
  }
  hydrateGroupAttachmentThumbs();
  bindEvents(snapshot, provider);
  if (accountInputSelection) {
    const input = document.querySelector<HTMLInputElement | HTMLTextAreaElement>(
      `#${accountInputSelection.id}`
    );
    input?.focus({ preventScroll: true });
    input?.setSelectionRange(
      accountInputSelection.start,
      accountInputSelection.end,
      accountInputSelection.direction ?? undefined
    );
  }
  restoreChatMessageScrollPositions();
  shouldAnimateModal = false;
}

function bindEvents(state: ManagerSnapshot, provider: ProviderInfo): void {
  const openSyncModal = async () => {
    if (modal.kind !== "none") return;
    let savedRelay = "";
    try {
      savedRelay = localStorage.getItem("maam_sync_relay_url") || "";
    } catch {
    }
    await setModal({
      kind: "sync",
      tab: state.settings.webdav?.autoSyncEnabled ? "webdav" : "lan",
      includeProxy: state.settings.webdav?.autoIncludeProxy ?? false,
      selectedAccountKeys: state.accounts.map((a) => `${a.providerId}:${a.uuid}`),
      accountPickerExpanded: false,
      relayEnabled: false,
      relayUrlDraft: savedRelay || snapshot?.officialRelayUrl || "",
      lanSharePassDraft: "",
      lanShareInfo: null,
      lanPullAddrDraft: "",
      lanPullPassDraft: "",
      webdavUrlDraft: state.settings.webdav?.url ?? "",
      webdavUserDraft: state.settings.webdav?.username ?? "",
      webdavPassDraft: state.settings.webdav?.password ?? "",
      webdavFilenameDraft: state.settings.webdav?.filename || "maam-sync.maam",
      webdavSyncPassDraft: state.settings.webdav?.syncPassphrase ?? "",
      webdavHint: undefined,
      webdavAutoEnabled: state.settings.webdav?.autoSyncEnabled ?? false,
      webdavAutoIntervalMins: state.settings.webdav?.autoPullIntervalMins ?? 15,
      fileExportPassDraft: "",
      fileExportResult: null,
      fileImportJsonDraft: "",
      fileImportPassDraft: "",
      importSummary: null,
    });
  };

  const openAddModalForProvider = async (targetPid: ProviderId) => {
    await setModal({
      kind: "add",
      providerId: targetPid,
      draft: "",
      proxyDraft: "",
      timezoneDraft: "",
      cookieDraft: "",
    });
  };

  const openAccountSession = async (targetPid: ProviderId, uuid: string) => {
    setSplitPickerOpen(false);
    if (modal.kind !== "none" || state.conflicts.length > 0) return;
    if (
      state.activeAccount?.providerId === targetPid &&
      state.activeAccount?.uuid === uuid &&
      !isMobilePlatform(state.platform)
    ) {
      return;
    }
    const targetAccount = state.accounts.find(
      (a) => a.providerId === targetPid && a.uuid === uuid
    );
    const alreadyWarm = state.warmAccounts.some(
      (k) => k.providerId === targetPid && k.uuid === uuid
    );
    if (usesNativeDirectStage(targetAccount)) {
      directStageError = "";
    }
    if (alreadyWarm || usesNativeDirectStage(targetAccount)) {
      // 热切即时反馈：只补丁行样式不整页渲染；随后快照渲染自然纠正。
      document.querySelectorAll<HTMLElement>("[data-switch-uuid]").forEach((el) => {
        el.classList.toggle(
          "active",
          el.dataset.switchUuid === uuid && el.dataset.providerId === targetPid
        );
      });
    }
    const ok = await callCommand(
      "switch_account",
      { providerId: targetPid, uuid },
      alreadyWarm || usesNativeDirectStage(targetAccount)
        ? null
        : { providerId: targetPid, uuid }
    );
    if (ok && isMobilePlatform(state.platform)) {
      const refreshed = snapshot?.accounts.find(
        (a) => a.providerId === targetPid && a.uuid === uuid
      );
      if (usesNativeDirectStage(refreshed)) {
        await setModal({ kind: "direct-chat", providerId: targetPid, uuid });
      }
    }
  };

  const openExternalDirectSession = async (ext: ExternalAgentRecord) => {
    const pid: ProviderId = ext.kind === "openai_api" ? "api" : "cli";
    directStageError = "";
    viewMode = "provider";
    const ok = await callCommand("switch_account", { providerId: pid, uuid: ext.id }, null);
    if (ok) {
      await setModal({ kind: "direct-chat", providerId: pid, uuid: ext.id });
    }
  };

  document.querySelectorAll<HTMLElement>("[data-mobile-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const next = btn.dataset.mobileTab as MobileTab | undefined;
      if (!next || mobileTab === next) return;
      mobileTab = next;
      mobileQuickMenuOpen = false;
      mobileGroupListOpen = true;
      render();
    });
  });

  document.querySelectorAll<HTMLElement>("[data-toggle-qq-group]").forEach((head) => {
    head.addEventListener("click", () => {
      const groupKey = head.dataset.toggleQqGroup;
      if (!groupKey) return;
      if (mobileCollapsedGroups.has(groupKey)) {
        mobileCollapsedGroups.delete(groupKey);
      } else {
        mobileCollapsedGroups.add(groupKey);
      }
      saveCollapsedMobileGroups();
      rerenderPreservingScroll();
    });
  });

  document.querySelector("#mobile-quick-menu-btn")?.addEventListener("click", (ev) => {
    ev.stopPropagation();
    mobileQuickMenuOpen = !mobileQuickMenuOpen;
    rerenderPreservingScroll();
  });

  document.querySelector("#mobile-quick-backdrop")?.addEventListener("click", () => {
    mobileQuickMenuOpen = false;
    rerenderPreservingScroll();
  });

  document.querySelectorAll<HTMLElement>("[data-quick-add-provider]").forEach((btn) => {
    btn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      const targetPid = btn.dataset.quickAddProvider as ProviderId | undefined;
      mobileQuickMenuOpen = false;
      if (!targetPid) return;
      await openAddModalForProvider(targetPid);
    });
  });

  document.querySelectorAll<HTMLElement>("[data-quick-action]").forEach((btn) => {
    btn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      const action = btn.dataset.quickAction;
      mobileQuickMenuOpen = false;
      if (action === "create-group") {
        await openCreateGroupModal(state);
      } else if (action === "external") {
        await openExternalAgentsModal();
      } else if (action === "sync") {
        await openSyncModal();
      }
    });
  });

  const mobileSearchInput = document.querySelector<HTMLInputElement>("#mobile-contact-search");
  mobileSearchInput?.addEventListener("input", () => {
    mobileContactQuery = mobileSearchInput.value;
    rerenderPreservingScroll();
  });

  document.querySelector("#mobile-contact-search-clear")?.addEventListener("click", () => {
    mobileContactQuery = "";
    rerenderPreservingScroll();
  });

  document.querySelector("#mobile-goto-contacts-btn")?.addEventListener("click", () => {
    mobileTab = "contacts";
    render();
  });

  document.querySelectorAll<HTMLElement>("[data-mobile-ext-chat-id]").forEach((row) => {
    row.addEventListener("click", async () => {
      if (modal.kind !== "none") return;
      const eid = row.dataset.mobileExtChatId;
      const ext = (state.externalAgents ?? []).find((e) => e.id === eid);
      if (ext) {
        await openExternalDirectSession(ext);
      }
    });
  });

  // ---- 桌面抽屉 / 左栏折叠缩放 / 顶栏拖拽与窗口控制（v0.4.0 移植，降维到单栏） ----
  document.querySelector("#desktop-drawer-toggle-btn")?.addEventListener("click", () => {
    void setDesktopDrawerOpen(!desktopDrawerOpen);
  });

  document.querySelector("#desktop-drawer-close-btn")?.addEventListener("click", () => {
    void setDesktopDrawerOpen(false);
  });

  document.querySelectorAll<HTMLElement>("[data-desktop-pin-id]").forEach((btn) => {
    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      const itemId = btn.dataset.desktopPinId;
      if (!itemId) return;
      toggleDesktopPin(itemId);
      rerenderPreservingScroll();
    });
  });

  // ---- 双账号分屏：顶栏开关/选择/退出 + 分隔条拖拽 ----
  document.querySelector("#split-open-btn")?.addEventListener("click", (ev) => {
    ev.stopPropagation();
    setSplitPickerOpen(!splitPickerOpen);
    rerenderPreservingScroll();
  });
  document.querySelector("#split-picker-backdrop")?.addEventListener("click", (ev) => {
    ev.stopPropagation();
    setSplitPickerOpen(false);
    rerenderPreservingScroll();
  });
  document.querySelector("#split-exit-btn")?.addEventListener("click", async (ev) => {
    ev.stopPropagation();
    setSplitPickerOpen(false);
    await callCommand("set_split_view", { providerId: null, uuid: null, ratio: desktopSplitRatio, ratioOnly: false, settle: true });
  });
  document.querySelectorAll<HTMLElement>("[data-split-uuid]").forEach((btn) => {
    btn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      const uuid = btn.dataset.splitUuid;
      if (!uuid) return;
      const targetPid = resolveElementProviderId(btn, provider.id);
      setSplitPickerOpen(false);
      // 已是副窗再点行内分屏按钮 = 退出分屏（开关语义）。
      const isCurrentSplit =
        state.splitAccount?.providerId === targetPid && state.splitAccount?.uuid === uuid;
      await callCommand("set_split_view", {
        providerId: isCurrentSplit ? null : targetPid,
        uuid: isCurrentSplit ? null : uuid,
        ratio: desktopSplitRatio,
        ratioOnly: false,
        settle: true,
      });
    });
  });
  const splitDivider = document.querySelector<HTMLElement>("#wx-split-divider");
  if (splitDivider) {
    splitDivider.addEventListener("dblclick", (ev) => {
      ev.preventDefault();
      desktopSplitRatio = 0.5;
      saveDesktopSplitRatio();
      pushSplitRatioToBackend(0.5, true);
      rerenderPreservingScroll();
    });
    splitDivider.addEventListener("pointerdown", (ev) => {
      if (ev.button !== 0 || modal.kind !== "none") return;
      const stageSplit = splitDivider.parentElement;
      if (!stageSplit) return;
      ev.preventDefault();
      ev.stopPropagation();
      // 几何在按下时量一次并缓存：pointermove 里逐帧 querySelector +
      // getBoundingClientRect 会强制同步布局，是拖动卡顿的一部分。
      const rect = stageSplit.getBoundingClientRect();
      const drawerW = stageSplit.querySelector(".wx-detail-drawer")?.getBoundingClientRect().width ?? 0;
      const usable = rect.width - drawerW - 8;
      if (usable <= 0) return;
      const leftHole = stageSplit.querySelector<HTMLElement>(".wx-split-hole-left");
      const rightHole = stageSplit.querySelector<HTMLElement>(".wx-split-hole-right");
      splitDivider.setPointerCapture(ev.pointerId);
      splitDivider.classList.add("dragging");
      document.body.classList.add("wx-col-resizing");
      splitDividerDragging = true;
      let rafPending = false;
      let lastGrow = -1;
      let lastPushedRatio = desktopSplitRatio;
      const applyRatio = (clientX: number) => {
        desktopSplitRatio = Math.max(0.2, Math.min(0.8, (clientX - rect.left) / usable));
        const grow = Math.round(desktopSplitRatio * 1000);
        if (grow !== lastGrow) {
          lastGrow = grow;
          if (leftHole) leftHole.style.flex = `${grow} 1 0`;
          if (rightHole) rightHole.style.flex = `${1000 - grow} 1 0`;
        }
        // 后端 bounds 按帧推（rAF 合并 + 在飞合并只留最新），
        // 位移不足半像素不值得让两个 WebView2 重排一次。
        if (!rafPending && Math.abs(desktopSplitRatio - lastPushedRatio) * usable >= 0.5) {
          rafPending = true;
          requestAnimationFrame(() => {
            rafPending = false;
            lastPushedRatio = desktopSplitRatio;
            pushSplitRatioToBackend(desktopSplitRatio, false);
          });
        }
      };
      const handleMove = (mv: PointerEvent) => applyRatio(mv.clientX);
      let finished = false;
      const handleUp = () => {
        if (finished) return;
        finished = true;
        window.removeEventListener("blur", handleUp);
        splitDivider.classList.remove("dragging");
        document.body.classList.remove("wx-col-resizing");
        splitDivider.removeEventListener("pointermove", handleMove);
        splitDivider.removeEventListener("pointerup", handleUp);
        splitDivider.removeEventListener("pointercancel", handleUp);
        splitDivider.removeEventListener("lostpointercapture", handleUp);
        splitDividerDragging = false;
        saveDesktopSplitRatio();
        pushSplitRatioToBackend(desktopSplitRatio, true);
        if (pendingRenderAfterSplitDrag) {
          pendingRenderAfterSplitDrag = false;
          rerenderPreservingScroll();
        }
      };
      splitDivider.addEventListener("pointermove", handleMove);
      splitDivider.addEventListener("pointerup", handleUp);
      splitDivider.addEventListener("pointercancel", handleUp);
      // 重渲染换掉手柄/失焦时解冻兜底，防两窗永久 inert。
      splitDivider.addEventListener("lostpointercapture", handleUp);
      window.addEventListener("blur", handleUp);
    });
  }

  document.querySelectorAll<HTMLButtonElement>("[data-toggle-desktop-pane]").forEach((btn) => {
    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      const pane = btn.dataset.toggleDesktopPane;
      if (pane !== "left") return;
      void setDesktopLeftPaneVisible(!desktopLeftPaneLayout.leftVisible);
    });
  });

  // v0.4.0 attachColResizer 降维版：只有一个手柄 #wx-left-resizer，拖的是左栏总宽
  // （不再分 rail/list 两个 onMove）。双击恢复默认 380，拖至阈值以下收起左栏。
  const attachColResizer = (
    el: HTMLElement | null,
    onMove: (dx: number, startWidth: number) => void,
    onReset: () => void
  ) => {
    if (!el) return;
    el.addEventListener("dblclick", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      cancelDesktopLeftPaneAnimation();
      onReset();
      saveDesktopLeftPaneLayout();
      // 双击复位瞬间：先发后端完整 layout，再同帧写 DOM 终态。
      void syncDesktopLeftPaneWidthToBackend(true);
      applyDesktopSidebarDom();
      syncDesktopDrawerIfNeeded();
    });
    el.addEventListener("pointerdown", (ev) => {
      if (ev.button !== 0 || modal.kind !== "none") return;
      ev.preventDefault();
      ev.stopPropagation();
      cancelDesktopLeftPaneAnimation();
      applyDesktopSidebarDom();
      el.setPointerCapture(ev.pointerId);
      el.classList.add("dragging");
      document.body.classList.add("wx-col-resizing");
      const startX = ev.clientX;
      const startWidth = desktopLeftPaneLayout.leftWidth;
      const handleMove = (mv: PointerEvent) => {
        onMove(mv.clientX - startX, startWidth);
        applyDesktopSidebarDom();
        void syncDesktopLeftPaneWidthToBackend(false);
      };
      const handleUp = () => {
        window.removeEventListener("blur", handleUp);
        el.classList.remove("dragging");
        document.body.classList.remove("wx-col-resizing");
        el.removeEventListener("pointermove", handleMove);
        el.removeEventListener("pointerup", handleUp);
        el.removeEventListener("pointercancel", handleUp);
        saveDesktopLeftPaneLayout();
        applyDesktopSidebarDom();
        void syncDesktopLeftPaneWidthToBackend(true);
        syncDesktopDrawerIfNeeded();
      };
      el.addEventListener("pointermove", handleMove);
      el.addEventListener("pointerup", handleUp);
      el.addEventListener("pointercancel", handleUp);
      // pointerup 丢失/失焦兜底解冻，防账号页永久 inert。
      window.addEventListener("blur", handleUp);
    });
  };

  attachColResizer(
    document.querySelector<HTMLElement>("#wx-left-resizer"),
    (dx, startWidth) => {
      const raw = startWidth + dx;
      if (raw < DESKTOP_LEFT_PANE_COLLAPSE_THRESHOLD) {
        desktopLeftPaneLayout.leftVisible = false;
      } else {
        desktopLeftPaneLayout.leftVisible = true;
        desktopLeftPaneLayout.leftWidth = Math.max(
          DESKTOP_LEFT_PANE_MIN_W,
          Math.min(DESKTOP_LEFT_PANE_MAX_W, Math.round(raw))
        );
      }
    },
    () => {
      desktopLeftPaneLayout.leftVisible = true;
      desktopLeftPaneLayout.leftWidth = DESKTOP_LEFT_PANE_DEFAULT_W;
    }
  );

  // 顶栏/舞台头拖拽（data-wx-drag，只有一层）：按住移动超过阈值才进原生
  // 拖拽，轻点什么都不做——最大化时轻点不会被原生拖拽还原成小窗，松手后
  // 也没有迟到的拖拽请求能把窗口带走。双击自己判定：两次干净单击、间隔
  // 短、位置基本相同才算，只 toggle 一次；快速点不同位置或点完拖动都不算。
  document.querySelectorAll<HTMLElement>("[data-wx-drag]").forEach((el) => {
    el.addEventListener("mousedown", (ev) => {
      if (isMobilePlatform(state.platform) || ev.button !== 0 || modal.kind !== "none") return;
      const target = ev.target as HTMLElement | null;
      if (
        target?.closest(
          "button, a, input, textarea, select, [role='button'], [role='menu'], .wx-search-box, .wx-mode-seg, .wx-pane-toggle-group, .wx-col-resizer"
        )
      ) {
        return;
      }
      ev.stopPropagation();
      const startX = ev.screenX;
      const startY = ev.screenY;
      const startedAt = performance.now();
      const last = titleBarLastClick;
      titleBarLastClick = null;
      if (
        last &&
        startedAt - last.at <= 400 &&
        Math.hypot(startX - last.x, startY - last.y) <= 6
      ) {
        void invoke("window_control", { action: "toggle_maximize" }).catch(() => {});
        return;
      }
      let dragStarted = false;
      const cleanup = () => {
        window.removeEventListener("mousemove", onMove, true);
        window.removeEventListener("mouseup", onUp, true);
        window.removeEventListener("blur", onUp);
      };
      const onMove = (mv: MouseEvent) => {
        if ((mv.buttons & 1) === 0) {
          cleanup();
          return;
        }
        if (Math.hypot(mv.screenX - startX, mv.screenY - startY) < 5) return;
        dragStarted = true;
        cleanup();
        void invoke("window_control", { action: "start_dragging" }).catch(() => {});
      };
      const onUp = () => {
        cleanup();
        // Only a short, movement-free press can be half of a double-click.
        if (!dragStarted && performance.now() - startedAt <= 500) {
          titleBarLastClick = { at: performance.now(), x: startX, y: startY };
        }
      };
      window.addEventListener("mousemove", onMove, true);
      window.addEventListener("mouseup", onUp, true);
      window.addEventListener("blur", onUp);
    });
  });

  document.querySelector("#win-minimize-btn")?.addEventListener("click", () => {
    void invoke("window_control", { action: "minimize" }).catch(() => {});
  });
  document.querySelector("#win-maximize-btn")?.addEventListener("click", () => {
    void invoke("window_control", { action: "toggle_maximize" }).catch(() => {});
  });
  document.querySelector("#win-close-btn")?.addEventListener("click", () => {
    void invoke("window_control", { action: "close" }).catch(() => {});
  });

  document.querySelector("#drawer-group-edit-btn")?.addEventListener("click", async () => {
    const g =
      state.groupChats.find((x) => x.id === state.activeGroupId) ??
      state.groupChats[0];
    if (g) await openEditGroupModal(g);
  });

  document.querySelector("#drawer-ext-edit-btn")?.addEventListener("click", async () => {
    const ext = findExternalAgent(state, state.activeAccount);
    if (ext) await openExternalAgentsModal(ext);
  });

  document.querySelector("#group-chat-rail-btn")?.addEventListener("click", async () => {
    if (viewMode === "groups") {
      if (isMobilePlatform(state.platform) && !mobileGroupListOpen) {
        mobileGroupListOpen = true;
        render();
      }
      return;
    }
    if (modal.kind !== "none") {
      await setModal({ kind: "none" });
    }
    viewMode = "groups";
    mobileGroupListOpen = isMobilePlatform(state.platform) && !state.activeGroupId;
    const targetId = state.activeGroupId ?? state.groupChats[0]?.id ?? null;
    // 群聊乐观切换（上游 v0.9.8）：先本地切到目标群并渲染，不等后端
    // 快照回来才换页；callCommand 随后以服务端快照为准校正。busy 时
    // callCommand 不发 IPC，跳过乐观改快照以免与后端状态分叉。
    if (targetId && !busy && snapshot) {
      snapshot = { ...snapshot, activeGroupId: targetId, activeAccount: null };
    }
    render();
    restoreScrollPosition();
    await callCommand("select_group_chat", { groupId: targetId });
  });

  document.querySelector("#mobile-group-back-btn")?.addEventListener("click", () => {
    mobileGroupListOpen = true;
    render();
  });

  document.querySelectorAll<HTMLElement>("[data-provider]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const nextId = btn.dataset.provider as ProviderId;
      if (!nextId || (viewMode === "provider" && nextId === state.selectedProviderId)) return;
      if (modal.kind !== "none") {
        await setModal({ kind: "none" });
      }
      viewMode = "provider";
      await callCommand("select_provider", { providerId: nextId });
    });
  });

  const handleOpenCreateGroup = async (ev: Event) => {
    ev.stopPropagation();
    await openCreateGroupModal(state);
  };
  document.querySelector("#create-group-btn")?.addEventListener("click", handleOpenCreateGroup);
  document.querySelector("#stage-create-group-btn")?.addEventListener("click", handleOpenCreateGroup);

  const handleOpenExternalAgents = async (ev: Event) => {
    ev.stopPropagation();
    await openExternalAgentsModal();
  };
  document
    .querySelector("#manage-external-agents-btn")
    ?.addEventListener("click", handleOpenExternalAgents);
  document
    .querySelector("#open-external-agents-from-group-btn")
    ?.addEventListener("click", handleOpenExternalAgents);

  document.querySelectorAll<HTMLElement>("[data-open-ext-agent-id]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (modal.kind !== "none") return;
      const eid = btn.dataset.openExtAgentId;
      const ext = (state.externalAgents ?? []).find((a) => a.id === eid);
      if (ext) {
        await openExternalAgentsModal(ext);
      }
    });
  });

  document.querySelectorAll<HTMLElement>("[data-edit-group-id]").forEach((btn) => {
    btn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      const gid = btn.dataset.editGroupId;
      const g = state.groupChats.find((x) => x.id === gid);
      if (g) {
        await openEditGroupModal(g);
      }
    });
  });

  document.querySelectorAll<HTMLElement>("[data-delete-group-id]").forEach((btn) => {
    btn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      const gid = btn.dataset.deleteGroupId;
      const g = state.groupChats.find((x) => x.id === gid);
      if (g) {
        await setModal({ kind: "delete-group", group: g });
      }
    });
  });

  document.querySelectorAll<HTMLElement>("[data-select-group-id]").forEach((row) => {
    row.addEventListener("click", async () => {
      if (modal.kind !== "none") return;
      const gid = row.dataset.selectGroupId;
      if (!gid) return;
      // 群聊乐观切换（上游 v0.9.8，适配 hybrid：无 desktopTab/分栏/
      // 未读计数）：点击即本地切群渲染，select_group_chat 后台校正。
      // 只有已在群视图、无激活账号且点的就是当前群时才原地重渲染；
      // 从账号视图点当前群也要真正切过去（旧代码会误判已选中）。
      const wasGroupsView = viewMode === "groups";
      const prevActiveGroupId = state.activeGroupId;
      const hadActiveAccount = Boolean(state.activeAccount);
      viewMode = "groups";
      if (isMobilePlatform(state.platform)) {
        mobileQuickMenuOpen = false;
      }
      mobileGroupListOpen = false;
      if (wasGroupsView && !hadActiveAccount && gid === prevActiveGroupId) {
        render();
        return;
      }
      if (!busy && snapshot) {
        snapshot = { ...snapshot, activeGroupId: gid, activeAccount: null };
      }
      forceChatScrollBottomKeys.add(`group:${gid}`);
      render();
      restoreScrollPosition();
      await callCommand("select_group_chat", { groupId: gid });
    });
  });

  document.querySelector("#group-knowledge-btn")?.addEventListener("click", async () => {
    const activeGroup = state.activeGroupId
      ? state.groupChats.find((g) => g.id === state.activeGroupId)
      : undefined;
    if (activeGroup) {
      await openGroupKnowledgeModal(activeGroup);
    }
  });

  document.querySelectorAll<HTMLButtonElement>("[data-pin-msg-id]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (modal.kind !== "none" || !state.activeGroupId) return;
      const msgId = btn.dataset.pinMsgId;
      const activeGroup = state.groupChats.find((g) => g.id === state.activeGroupId);
      const msg = activeGroup?.messages.find((m) => m.id === msgId);
      if (!msg || !msg.content.trim()) return;
      const prefix =
        msg.role === "user"
          ? "[用户]"
          : `[${resolveGroupMessageSenderName(state, msg)}]`;
      await callCommand("append_group_shared_context", {
        groupId: state.activeGroupId,
        snippet: `${prefix}: ${msg.content.trim()}`,
      });
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-retry-msg-id]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (modal.kind !== "none" || !state.activeGroupId) return;
      const msgId = btn.dataset.retryMsgId;
      if (!msgId) return;
      await callCommand("retry_group_message", {
        groupId: state.activeGroupId,
        msgId,
      });
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-sync-msg-id]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (modal.kind !== "none" || !state.activeGroupId || busy) return;
      const msgId = btn.dataset.syncMsgId;
      if (!msgId || syncingMsgIds.has(msgId)) return;
      syncingMsgIds.add(msgId);
      rerenderPreservingScroll();
      try {
        await callCommand("sync_group_message_reply", {
          groupId: state.activeGroupId,
          msgId,
        });
      } finally {
        syncingMsgIds.delete(msgId);
        rerenderPreservingScroll();
      }
    });
  });

  document.querySelector("#group-edit-members-btn")?.addEventListener("click", async () => {
    const activeGroup = state.activeGroupId
      ? state.groupChats.find((g) => g.id === state.activeGroupId)
      : undefined;
    if (activeGroup) {
      await openEditGroupModal(activeGroup);
    }
  });

  document.querySelector("#group-clear-msgs-btn")?.addEventListener("click", async () => {
    if (!state.activeGroupId) return;
    delete groupReplyTo[state.activeGroupId];
    delete groupAttachedFiles[state.activeGroupId];
    delete groupAttachErrors[state.activeGroupId];
    await callCommand("clear_group_messages", { groupId: state.activeGroupId });
  });

  document.querySelector("#group-search-toggle-btn")?.addEventListener("click", () => {
    groupSearchOpen = !groupSearchOpen;
    if (!groupSearchOpen) {
      groupSearchQuery = "";
    }
    rerenderPreservingScroll();
    if (groupSearchOpen) {
      document.querySelector<HTMLInputElement>("#group-search-input")?.focus();
    }
  });

  document.querySelector<HTMLInputElement>("#group-search-input")?.addEventListener("input", (ev) => {
    groupSearchQuery = (ev.currentTarget as HTMLInputElement).value;
    rerenderPreservingScroll();
  });

  document.querySelector("#group-search-clear-btn")?.addEventListener("click", () => {
    groupSearchOpen = false;
    groupSearchQuery = "";
    rerenderPreservingScroll();
  });

  document.querySelector("#group-export-md-btn")?.addEventListener("click", () => {
    const activeGroup = state.activeGroupId
      ? state.groupChats.find((g) => g.id === state.activeGroupId)
      : undefined;
    if (!activeGroup) return;
    void exportConversationMarkdown(
      `${activeGroup.name}.md`,
      `群聊：${activeGroup.name}`,
      activeGroup.messages
    );
  });

  document.querySelectorAll<HTMLButtonElement>("[data-copy-group-msg-id]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const mid = btn.dataset.copyGroupMsgId;
      const activeGroup = state.activeGroupId
        ? state.groupChats.find((g) => g.id === state.activeGroupId)
        : undefined;
      const msg = activeGroup?.messages.find((m) => m.id === mid);
      if (msg?.content) {
        void copyTextWithFlash(cleanMuseWidgetMarkersForCopy(msg.content), null);
      }
    });
  });

  // Muse widget 选项按钮：填入当前群聊/直聊输入框（保留已
  // 输入的 @点名等前缀），由用户确认后发送，不直接代发——
  // 群里直接代发会误发全体成员。
  document.querySelectorAll<HTMLButtonElement>("[data-muse-choice-text]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const choice = btn.dataset.museChoiceText ?? "";
      if (!choice) return;
      const scrollKey = btn
        .closest<HTMLElement>("[data-chat-scroll-key]")
        ?.dataset.chatScrollKey;
      const input = scrollKey?.startsWith("direct:")
        ? document.querySelector<HTMLTextAreaElement>("#direct-input")
        : document.querySelector<HTMLTextAreaElement>("#group-chat-input") ??
          document.querySelector<HTMLTextAreaElement>("#direct-input");
      if (!input) return;
      const cur = input.value;
      input.value = cur.trim() ? `${cur.replace(/\s+$/, "")} ${choice}` : choice;
      input.dispatchEvent(new Event("input", { bubbles: true }));
      input.focus();
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-quote-msg-id]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const gid = state.activeGroupId;
      const mid = btn.dataset.quoteMsgId;
      if (!gid || !mid) return;
      groupReplyTo[gid] = mid;
      rerenderPreservingScroll();
      document.querySelector<HTMLTextAreaElement>("#group-chat-input")?.focus();
    });
  });

  document.querySelector("#group-reply-cancel-btn")?.addEventListener("click", () => {
    if (!state.activeGroupId) return;
    delete groupReplyTo[state.activeGroupId];
    rerenderPreservingScroll();
    document.querySelector<HTMLTextAreaElement>("#group-chat-input")?.focus();
  });

  document.querySelector("#group-mutual-view-btn")?.addEventListener("click", async () => {
    if (modal.kind !== "none" || !state.activeGroupId) return;
    const activeGroup = state.groupChats.find((g) => g.id === state.activeGroupId);
    if (!activeGroup) return;
    await callCommand("update_group_workflow", {
      groupId: activeGroup.id,
      workflowMode: activeGroup.workflowMode ?? "parallel",
      maxRelayHops: activeGroup.maxRelayHops ?? 2,
      mutualViewEnabled: activeGroup.mutualViewEnabled === false,
    });
  });

  document.querySelectorAll<HTMLButtonElement>(".md-copy-code-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const codeEl = btn.closest(".md-code-block")?.querySelector("code");
      if (codeEl?.textContent) {
        void copyTextWithFlash(codeEl.textContent, btn);
      }
    });
  });

  document.querySelector("#group-new-topic-btn")?.addEventListener("click", () => {
    if (modal.kind !== "none" || !state.activeGroupId) return;
    newTopicConfirmGroupId = state.activeGroupId;
    rerenderPreservingScroll();
  });

  document.querySelector("#group-new-topic-cancel-btn")?.addEventListener("click", () => {
    newTopicConfirmGroupId = null;
    rerenderPreservingScroll();
  });

  const startNewTopic = async (keepSharedContext: boolean) => {
    const gid = state.activeGroupId;
    newTopicConfirmGroupId = null;
    if (!gid) return;
    groupDrafts[gid] = "";
    groupTargets[gid] = [];
    groupAutoChannels[gid] = [];
    delete groupReplyTo[gid];
    delete groupAttachedFiles[gid];
    delete groupAttachErrors[gid];
    await callCommand("start_group_new_topic", { groupId: gid, keepSharedContext });
  };

  document.querySelector("#group-new-topic-keep-btn")?.addEventListener("click", () => {
    void startNewTopic(true);
  });

  document.querySelector("#group-new-topic-clean-btn")?.addEventListener("click", () => {
    void startNewTopic(false);
  });

  document.querySelector("#group-pin-round-btn")?.addEventListener("click", async () => {
    if (modal.kind !== "none" || !state.activeGroupId) return;
    const activeGroup = state.groupChats.find((g) => g.id === state.activeGroupId);
    if (!activeGroup) return;
    const round = getLatestRoundCompletedReplies(state, activeGroup);
    if (!round) return;
    const head = round.userText
      ? `已有结论（议题：${round.userText.replace(/\s+/g, " ").slice(0, 80)}）`
      : "已有结论";
    const lines = round.replies.map(
      (r, i) => `- 观点${i + 1}: ${r.text.replace(/\s+/g, " ").slice(0, 280)}`
    );
    const snippet = `${head}\n${lines.join("\n")}`.slice(0, 1800);
    await callCommand("append_group_shared_context", {
      groupId: state.activeGroupId,
      snippet,
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-workflow-mode]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (modal.kind !== "none" || !state.activeGroupId) return;
      const mode = btn.dataset.workflowMode as GroupWorkflowMode | undefined;
      const activeGroup = state.groupChats.find((g) => g.id === state.activeGroupId);
      if (!mode || !activeGroup || (activeGroup.workflowMode ?? "parallel") === mode) return;
      await callCommand("update_group_workflow", {
        groupId: activeGroup.id,
        workflowMode: mode,
        maxRelayHops: activeGroup.maxRelayHops ?? 2,
        mutualViewEnabled: null,
      });
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-relay-hops]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (modal.kind !== "none" || !state.activeGroupId) return;
      const hops = Number(btn.dataset.relayHops ?? "2");
      const activeGroup = state.groupChats.find((g) => g.id === state.activeGroupId);
      if (!activeGroup || !Number.isFinite(hops) || (activeGroup.maxRelayHops ?? 2) === hops) {
        return;
      }
      await callCommand("update_group_workflow", {
        groupId: activeGroup.id,
        workflowMode: activeGroup.workflowMode ?? "a2a_relay",
        maxRelayHops: hops,
        mutualViewEnabled: null,
      });
    });
  });

  document.querySelectorAll<HTMLElement>("[data-jump-provider]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (modal.kind !== "none") return;
      const pid = btn.dataset.jumpProvider;
      const uuid = btn.dataset.jumpUuid;
      if (!pid || !uuid) return;
      viewMode = "provider";
      const alreadyWarm = state.warmAccounts.some(
        (k) => k.providerId === pid && k.uuid === uuid
      );
      const ok = await callCommand(
        "switch_account",
        { providerId: pid, uuid },
        alreadyWarm ? null : { providerId: pid, uuid }
      );
      if (ok && isMobilePlatform(state.platform)) {
        const refreshed = snapshot?.accounts.find(
          (a) => a.providerId === pid && a.uuid === uuid
        );
        if (usesNativeDirectStage(refreshed)) {
          await setModal({ kind: "direct-chat", providerId: pid as ProviderId, uuid });
        }
      }
    });
  });

  document.querySelector('[data-group-target="all"]')?.addEventListener("click", () => {
    if (!state.activeGroupId) return;
    groupTargets[state.activeGroupId] = [];
    groupAutoChannels[state.activeGroupId] = [];
    rerenderPreservingScroll();
  });

  document.querySelectorAll<HTMLElement>("[data-group-target-auto]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const gid = state.activeGroupId;
      const catId = btn.dataset.groupTargetAuto;
      if (!gid || !catId) return;
      const currentAuto = [...(groupAutoChannels[gid] ?? [])];
      const idx = currentAuto.indexOf(catId);
      if (idx >= 0) {
        currentAuto.splice(idx, 1);
      } else {
        currentAuto.push(catId);
        // Same-channel mutual exclusion: enabling channel auto clears any @account in that channel
        groupTargets[gid] = (groupTargets[gid] ?? []).filter(
          (t) => resolveMemberCategory(state, t).id !== catId
        );
      }
      groupAutoChannels[gid] = currentAuto;
      rerenderPreservingScroll();
    });
  });

  document.querySelectorAll<HTMLElement>("[data-group-target-cat]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const gid = state.activeGroupId;
      const catId = btn.dataset.groupTargetCat;
      if (!gid || !catId) return;
      const activeGroup = state.groupChats.find((g) => g.id === gid);
      if (!activeGroup) return;
      const catMembers = activeGroup.members.filter((m) => {
        const meta = resolveMemberMeta(state, m);
        return !meta.loggedOut && resolveMemberCategory(state, m).id === catId;
      });
      if (catMembers.length === 0) return;
      const current = [...(groupTargets[gid] ?? [])];
      const allSelected = catMembers.every((cm) =>
        current.some((cur) => sameAccountKey(cur, cm))
      );
      if (allSelected) {
        groupTargets[gid] = current.filter(
          (cur) => !catMembers.some((cm) => sameAccountKey(cur, cm))
        );
      } else {
        for (const cm of catMembers) {
          if (!current.some((cur) => sameAccountKey(cur, cm))) {
            current.push({ providerId: cm.providerId, uuid: cm.uuid });
          }
        }
        groupTargets[gid] = current;
        groupAutoChannels[gid] = (groupAutoChannels[gid] ?? []).filter((c) => c !== catId);
      }
      rerenderPreservingScroll();
    });
  });

  document.querySelectorAll<HTMLElement>("[data-group-target-provider]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const gid = state.activeGroupId;
      const pid = btn.dataset.groupTargetProvider;
      const uuid = btn.dataset.groupTargetUuid;
      if (!gid || !pid || !uuid) return;
      const current = [...(groupTargets[gid] ?? [])];
      const idx = current.findIndex((k) => k.providerId === pid && k.uuid === uuid);
      if (idx >= 0) {
        current.splice(idx, 1);
      } else {
        current.push({ providerId: pid, uuid });
        const catId = resolveMemberCategory(state, { providerId: pid, uuid }).id;
        groupAutoChannels[gid] = (groupAutoChannels[gid] ?? []).filter((c) => c !== catId);
      }
      groupTargets[gid] = current;
      rerenderPreservingScroll();
    });
  });

  const submitGroupMessage = async () => {
    const gid = state.activeGroupId;
    if (!gid || groupSending) return;
    const raw = (groupDrafts[gid] ?? "").trim();
    const pendingFiles = [...(groupAttachedFiles[gid] ?? [])];
    if (!raw && pendingFiles.length === 0) return;
    const group = state.groupChats.find((g) => g.id === gid);
    const chosen = (groupTargets[gid] ?? []).filter((t) =>
      group?.members.some((m) => sameAccountKey(m, t))
    );
    const membersForMention = (group?.members ?? []).map((m) => ({
      key: m,
      alias: resolveMemberMeta(state, m).alias,
      providerShort: memberProviderTag(m.providerId),
    }));
    const inline = extractComposerAtMentions(raw, membersForMention);
    let chosenAutoChannels: string[] = [];
    if (!inline.isAll) {
      const explicitForConflict = inline.hasMention ? inline.targets : chosen;
      const conflictCats = new Set(
        explicitForConflict.map((t) => resolveMemberCategory(state, t).id)
      );
      chosenAutoChannels = (groupAutoChannels[gid] ?? []).filter(
        (catId) =>
          !conflictCats.has(catId) &&
          (group?.members ?? []).some((m) => {
            const meta = resolveMemberMeta(state, m);
            return !meta.loggedOut && resolveMemberCategory(state, m).id === catId;
          })
      );
      groupAutoChannels[gid] = chosenAutoChannels;
    }
    const replyToId =
      groupReplyTo[gid] &&
      group?.messages.some((m) => m.id === groupReplyTo[gid] && m.content.trim())
        ? groupReplyTo[gid]
        : null;
    groupSending = true;
    forceChatScrollBottomKeys.add(`group:${gid}`);
    groupDrafts[gid] = "";
    delete groupReplyTo[gid];
    delete groupAttachedFiles[gid];
    delete groupAttachErrors[gid];
    render();
    restoreScrollPosition();
    let ok = false;
    try {
      ok = await callCommand("send_group_message", {
        groupId: gid,
        content: raw,
        targetMembers: chosen.length > 0 ? chosen : null,
        autoChannels: chosenAutoChannels.length > 0 ? chosenAutoChannels : null,
        replyToId,
        attachments:
          pendingFiles.length > 0
            ? pendingFiles.map(
                (f): GroupUploadAttachment => ({
                  name: f.name,
                  mimeType: f.mimeType,
                  dataBase64: f.dataBase64,
                  size: f.size,
                  thumbnailBase64: f.thumbnailBase64 ?? null,
                })
              )
            : null,
      });
      if (ok) {
        forceChatScrollBottomKeys.add(`group:${gid}`);
      }
    } finally {
      groupSending = false;
      if (!ok) {
        if (!groupDrafts[gid]) {
          groupDrafts[gid] = raw;
          if (replyToId && !groupReplyTo[gid]) {
            groupReplyTo[gid] = replyToId;
          }
        }
        if (pendingFiles.length > 0 && !(groupAttachedFiles[gid]?.length)) {
          groupAttachedFiles[gid] = pendingFiles;
        }
      }
      render();
      restoreScrollPosition();
    }
  };

  const groupInputEl = document.querySelector<HTMLTextAreaElement>("#group-chat-input");
  if (groupInputEl && state.activeGroupId) {
    const activeGid = state.activeGroupId;
    const activeGroup = state.groupChats.find((g) => g.id === activeGid);
    const mentionMenuEl = document.querySelector<HTMLElement>("#group-mention-menu");
    const targetHintEl = document.querySelector<HTMLElement>("#group-target-hint");

    type MentionCandidate = { label: string; sub: string; insert: string; groupLabel?: string };
    const composerAliasCounts = new Map<string, number>();
    for (const m of activeGroup?.members ?? []) {
      const a = resolveMemberMeta(state, m).alias.trim().toLowerCase();
      composerAliasCounts.set(a, (composerAliasCounts.get(a) ?? 0) + 1);
    }
    const composerMembers = (activeGroup?.members ?? []).map((m) => ({
      key: m,
      alias: resolveMemberMeta(state, m).alias,
      providerShort: memberProviderTag(m.providerId),
      categoryId: resolveMemberCategory(state, m).id,
    }));
    const activeWorkflowMode: GroupWorkflowMode = activeGroup?.workflowMode ?? "parallel";
    const activeRelayHops = activeGroup?.maxRelayHops ?? 2;
    const composerCategories = activeGroup
      ? groupByMemberCategory(
          state,
          activeGroup.members
            .filter((m) => !resolveMemberMeta(state, m).loggedOut)
            .map((m) => ({ key: m }))
        )
      : [];
    const mentionCandidates: MentionCandidate[] = activeGroup
      ? [
          {
            label: "全体成员",
            sub: "向全部有效成员转发",
            insert: "全体成员",
          },
          ...groupByMemberCategory(
            state,
            activeGroup.members.map((m) => ({ key: m }))
          ).flatMap((cat) =>
            cat.items.map(({ key: m }) => {
              const meta = resolveMemberMeta(state, m);
              const tag = memberProviderTag(m.providerId);
              const isDupAlias =
                (composerAliasCounts.get(meta.alias.trim().toLowerCase()) ?? 0) > 1;
              const roleText = (activeGroup.memberRoles ?? []).find((r) =>
                sameAccountKey(r.member, m)
              )?.role;
              return {
                label: isDupAlias ? `${meta.alias}(${tag})` : meta.alias,
                sub: meta.dormant
                  ? `${cat.label} · 不可用（数据保留）`
                  : meta.loggedOut
                    ? `${cat.label} · 未登录`
                  : meta.pageError
                    ? `${cat.label} · 状态异常`
                    : roleText
                      ? `${cat.label} · ${roleText}`
                      : cat.label,
                insert: isDupAlias ? `${meta.alias}(${tag})` : meta.alias,
                groupLabel: cat.label,
              };
            })
          ),
        ]
      : [];

    let filteredMentions: MentionCandidate[] = [];
    let activeMentionStart = -1;
    let activeMentionIdx = 0;

    const findActiveAtQuery = (
      val: string,
      cursor: number
    ): { start: number; query: string } | null => {
      const before = val.slice(0, cursor);
      for (let i = before.length - 1; i >= 0; i -= 1) {
        const ch = before[i];
        if (/\s/.test(ch)) return null;
        if (ch === "@") {
          if (i > 0 && isAsciiWordChar(before[i - 1])) return null;
          return { start: i, query: before.slice(i + 1) };
        }
      }
      return null;
    };

    const syncInlineMentionAutoExclusion = () => {
      if (!activeGroup) return;
      const inline = extractComposerAtMentions(groupInputEl.value, composerMembers);
      if (!inline.hasMention) return;
      const prevAuto = groupAutoChannels[activeGid] ?? [];
      if (prevAuto.length === 0) return;

      let nextAuto = prevAuto;
      if (inline.isAll) {
        nextAuto = [];
      } else {
        const conflictCats = new Set(
          inline.targets.map((t) => resolveMemberCategory(state, t).id)
        );
        nextAuto = prevAuto.filter((catId) => !conflictCats.has(catId));
      }

      if (nextAuto.length !== prevAuto.length) {
        groupAutoChannels[activeGid] = nextAuto;
        const removed = prevAuto.filter((c) => !nextAuto.includes(c));
        for (const catId of removed) {
          document
            .querySelector(`[data-group-target-auto="${CSS.escape(catId)}"]`)
            ?.classList.remove("active");
          const catInfo = composerCategories.find((c) => c.id === catId);
          const allSelected = Boolean(
            catInfo &&
              catInfo.items.length > 0 &&
              catInfo.items.every((m) =>
                (groupTargets[activeGid] ?? []).some((t) => sameAccountKey(t, m.key))
              )
          );
          if (!allSelected) {
            document
              .querySelector(`[data-group-target-cat="${CSS.escape(catId)}"]`)
              ?.classList.remove("active");
          }
        }
        const validSelected = (groupTargets[activeGid] ?? []).filter((t) =>
          activeGroup.members.some((m) => sameAccountKey(m, t))
        );
        if (validSelected.length === 0 && nextAuto.length === 0) {
          document.querySelector('[data-group-target="all"]')?.classList.add("active");
        }
      }
    };

    const updateComposerHint = () => {
      if (!targetHintEl || !activeGroup) return;
      const validSelected = (groupTargets[activeGid] ?? []).filter((t) =>
        activeGroup.members.some((m) => sameAccountKey(m, t))
      );
      const validAutoLabels = (groupAutoChannels[activeGid] ?? [])
        .map((id) => {
          const cat = composerCategories.find((c) => c.id === id);
          return cat ? { id: cat.id, label: cat.label } : null;
        })
        .filter((x): x is { id: string; label: string } => Boolean(x));
      targetHintEl.textContent = formatComposerHintText(
        groupInputEl.value,
        validSelected,
        composerMembers,
        activeWorkflowMode,
        activeRelayHops,
        validAutoLabels
      );
      const warningEl = document.querySelector<HTMLElement>("#group-attachment-warning");
      if (warningEl) {
        warningEl.textContent = formatGroupAttachmentWarning(
          state,
          activeGroup,
          groupInputEl.value,
          validSelected,
          validAutoLabels,
          activeWorkflowMode
        );
      }
    };

    const hideMentionMenu = () => {
      filteredMentions = [];
      activeMentionStart = -1;
      activeMentionIdx = 0;
      if (mentionMenuEl) {
        mentionMenuEl.hidden = true;
        mentionMenuEl.innerHTML = "";
      }
    };

    const applyMentionCandidate = (idx: number) => {
      const picked = filteredMentions[idx];
      if (!picked || activeMentionStart < 0) return;
      const cursor = groupInputEl.selectionStart ?? groupInputEl.value.length;
      const val = groupInputEl.value;
      const inserted = `@${picked.insert} `;
      const nextVal = val.slice(0, activeMentionStart) + inserted + val.slice(cursor);
      groupInputEl.value = nextVal;
      groupDrafts[activeGid] = nextVal;
      autoResizeComposerTextarea(groupInputEl);
      const nextCursor = activeMentionStart + inserted.length;
      groupInputEl.setSelectionRange(nextCursor, nextCursor);
      hideMentionMenu();
      syncInlineMentionAutoExclusion();
      updateComposerHint();
    };

    const renderMentionMenu = () => {
      if (!mentionMenuEl || filteredMentions.length === 0) {
        hideMentionMenu();
        return;
      }
      if (activeMentionIdx >= filteredMentions.length) activeMentionIdx = 0;
      if (activeMentionIdx < 0) activeMentionIdx = filteredMentions.length - 1;
      let prevGroup = "";
      mentionMenuEl.innerHTML = filteredMentions
        .map((c, i) => {
          let headerHtml = "";
          if (c.groupLabel && c.groupLabel !== prevGroup) {
            prevGroup = c.groupLabel;
            headerHtml = `<div class="group-mention-group-title">${escapeHtml(c.groupLabel)}</div>`;
          }
          return `
            ${headerHtml}
            <button
              class="group-mention-item ${i === activeMentionIdx ? "active" : ""}"
              data-mention-idx="${i}"
              type="button"
            >
              <span class="group-mention-item-label">@${escapeHtml(c.label)}</span>
              <span class="group-mention-item-sub">${escapeHtml(c.sub)}</span>
            </button>
          `;
        })
        .join("");
      mentionMenuEl.hidden = false;
      mentionMenuEl.querySelectorAll<HTMLButtonElement>("[data-mention-idx]").forEach((btn) => {
        btn.addEventListener("mousedown", (ev) => {
          ev.preventDefault();
          const idx = Number(btn.dataset.mentionIdx ?? "-1");
          if (idx >= 0) applyMentionCandidate(idx);
        });
      });
      mentionMenuEl
        .querySelector<HTMLElement>(".group-mention-item.active")
        ?.scrollIntoView({ block: "nearest" });
    };

    const syncMentionMenu = () => {
      if (!mentionMenuEl || mentionCandidates.length === 0) {
        hideMentionMenu();
        return;
      }
      const cursor = groupInputEl.selectionStart ?? groupInputEl.value.length;
      const activeAt = findActiveAtQuery(groupInputEl.value, cursor);
      if (!activeAt) {
        hideMentionMenu();
        return;
      }
      const q = activeAt.query.trim().toLowerCase();
      const matched = mentionCandidates.filter(
        (c) =>
          !q ||
          c.label.toLowerCase().includes(q) ||
          c.sub.toLowerCase().includes(q)
      );
      if (matched.length === 0) {
        hideMentionMenu();
        return;
      }
      activeMentionStart = activeAt.start;
      filteredMentions = matched;
      activeMentionIdx = 0;
      renderMentionMenu();
    };

    autoResizeComposerTextarea(groupInputEl);
    groupInputEl.addEventListener("input", () => {
      groupDrafts[activeGid] = groupInputEl.value;
      autoResizeComposerTextarea(groupInputEl);
      syncInlineMentionAutoExclusion();
      updateComposerHint();
      syncMentionMenu();
    });
    groupInputEl.addEventListener("click", () => {
      syncMentionMenu();
    });
    groupInputEl.addEventListener("blur", () => {
      window.setTimeout(hideMentionMenu, 120);
    });
    groupInputEl.addEventListener("keydown", (ev) => {
      if (mentionMenuEl && !mentionMenuEl.hidden && filteredMentions.length > 0) {
        if (ev.key === "ArrowDown") {
          ev.preventDefault();
          activeMentionIdx = (activeMentionIdx + 1) % filteredMentions.length;
          renderMentionMenu();
          return;
        }
        if (ev.key === "ArrowUp") {
          ev.preventDefault();
          activeMentionIdx =
            (activeMentionIdx - 1 + filteredMentions.length) % filteredMentions.length;
          renderMentionMenu();
          return;
        }
        if ((ev.key === "Enter" && !isImeComposingKeyEvent(ev)) || ev.key === "Tab") {
          ev.preventDefault();
          applyMentionCandidate(activeMentionIdx);
          return;
        }
        if (ev.key === "Escape") {
          ev.preventDefault();
          ev.stopPropagation();
          hideMentionMenu();
          return;
        }
      }
      if (ev.key === "Enter" && !isImeComposingKeyEvent(ev) && (!ev.shiftKey || ev.metaKey || ev.ctrlKey)) {
        ev.preventDefault();
        void submitGroupMessage();
      }
    });

    // 群附件托盘：与单聊同一套选择/拖拽/粘贴与限额，但所有文件
    // 都按本体上传，文本不内联正文。错误可见，不只写控制台。
    const appendGroupFiles = async (files: FileList | File[] | null) => {
      if (!files || files.length === 0) return;
      delete groupAttachErrors[activeGid];
      const current = [...(groupAttachedFiles[activeGid] ?? [])];
      for (const file of Array.from(files)) {
        if (current.length >= ATTACHMENT_MAX_FILES) {
          groupAttachErrors[activeGid] = "单次最多附加 3 个文件";
          break;
        }
        if (file.size > ATTACHMENT_MAX_BYTES) {
          groupAttachErrors[activeGid] = `文件「${file.name}」超过 8MB 限制`;
          continue;
        }
        const mime = await resolveFileMime(file);
        try {
          const { base64 } = await readFileAsBase64(file);
          if (!base64 && file.size > 0) throw new Error("empty_read");
          const thumbnailBase64 = await makeImageThumbnailBase64(file, mime);
          current.push({
            name: file.name || `file-${Date.now()}.bin`,
            mimeType: mime,
            size: file.size,
            dataBase64: base64,
            thumbnailBase64,
            previewDataUrl: thumbnailBase64
              ? `data:image/jpeg;base64,${thumbnailBase64}`
              : undefined,
          });
        } catch {
          groupAttachErrors[activeGid] = `读取文件「${file.name}」失败`;
        }
      }
      groupAttachedFiles[activeGid] = current;
      rerenderPreservingScroll();
      document.querySelector<HTMLTextAreaElement>("#group-chat-input")?.focus();
    };
    document.querySelector("#group-attach-btn")?.addEventListener("click", () => {
      document.querySelector<HTMLInputElement>("#group-file-input")?.click();
    });
    document.querySelector<HTMLInputElement>("#group-file-input")?.addEventListener("change", (ev) => {
      const input = ev.currentTarget as HTMLInputElement;
      void appendGroupFiles(input.files);
      input.value = "";
    });
    document
      .querySelectorAll<HTMLButtonElement>("[data-remove-group-attach-idx]")
      .forEach((btn) => {
        btn.addEventListener("click", () => {
          const idx = Number(btn.dataset.removeGroupAttachIdx ?? "-1");
          const arr = groupAttachedFiles[activeGid] ?? [];
          if (idx >= 0 && idx < arr.length) {
            arr.splice(idx, 1);
            groupAttachedFiles[activeGid] = arr;
            delete groupAttachErrors[activeGid];
            rerenderPreservingScroll();
          }
        });
      });
    groupInputEl.addEventListener("dragover", (e) => {
      e.preventDefault();
    });
    groupInputEl.addEventListener("drop", (e) => {
      if (e.dataTransfer?.files?.length) {
        e.preventDefault();
        void appendGroupFiles(e.dataTransfer.files);
      }
    });
    groupInputEl.addEventListener("paste", (e) => {
      const cd = e.clipboardData;
      if (!cd) return;
      const pasted: File[] = [];
      if (cd.files?.length) {
        pasted.push(...Array.from(cd.files));
      } else if (cd.items?.length) {
        for (const item of Array.from(cd.items)) {
          if (item.kind === "file") {
            const f = item.getAsFile();
            if (f) pasted.push(f);
          }
        }
      }
      if (pasted.length > 0) {
        e.preventDefault();
        void appendGroupFiles(pasted);
      }
    });
  }

  document.querySelector("#group-send-btn")?.addEventListener("click", () => {
    void submitGroupMessage();
  });

  document.querySelector("#group-stop-btn")?.addEventListener("click", async () => {
    if (!state.activeGroupId) return;
    await callCommand("stop_group_relay", { groupId: state.activeGroupId });
  });

  document.querySelector("#theme-toggle-btn")?.addEventListener("click", () => {
    cycleThemeMode();
  });

  document.querySelector("#settings-btn")?.addEventListener("click", async () => {
    if (modal.kind !== "none") return;
    const bridge = state.settings.browserBridge;
    const settingsModal = {
      kind: "settings" as const,
      minimizeToTray: state.settings.minimizeToTray,
      globalShortcut: state.settings.globalShortcut,
      autoApprove: Boolean(state.settings.autoApprove),
      isolateSameProxyKeepAlive: state.settings.isolateSameProxyKeepAlive ?? true,
      silentSyncIntervalMins: state.settings.silentSyncIntervalMins ?? 15,
      enableProtocolTransport: state.settings.enableProtocolTransport ?? true,
      maxWarmDesktopViews: state.settings.maxWarmDesktopViews ?? 10,
      idleReclaimMins: state.settings.idleReclaimMins ?? 10,
      accountHotkeysEnabled: state.settings.accountHotkeysEnabled ?? true,
      bridgeEnabled: bridge?.enabled ?? false,
      bridgePort: bridge?.port ?? 17865,
      bridgeMaxSteps: bridge?.maxAgentSteps ?? 12,
      bridgeRequireApproval: bridge?.requireApprovalForSensitive ?? true,
      bridgeStatus: null as BrowserBridgeStatus | null,
    };
    await setModal(settingsModal);
    try {
      const status = await invoke<BrowserBridgeStatus>("get_browser_bridge_status");
      if ((modal as ModalMode) === settingsModal) {
        settingsModal.bridgeStatus = status;
        // 只补丁状态药丸，不为一行状态再全量渲染整个应用；
        // 有错误详情要多出一行提示时才走完整渲染。
        const pill = document.querySelector<HTMLElement>("#modal-bridge-status-pill");
        if (pill && !status.lastError) {
          pill.textContent = status.running
            ? `监听中 · ${status.connectedClients} 个扩展已连接`
            : "未启用";
          pill.className = `shortcut-status-pill ${status.running ? "ok" : ""}`;
          pill.title = pill.textContent;
        } else {
          render();
        }
      }
    } catch {
      // 状态读不到也不影响设置本身
    }
  });

  document.querySelector("#sync-btn")?.addEventListener("click", () => {
    void openSyncModal();
  });

  document.querySelector("#sync-account-picker-toggle")?.addEventListener("click", () => {
    if (modal.kind !== "sync") return;
    modal.accountPickerExpanded = !modal.accountPickerExpanded;
    render();
  });

  document.querySelector("#sync-account-select-all")?.addEventListener("click", () => {
    if (modal.kind !== "sync") return;
    modal.selectedAccountKeys = state.accounts.map((a) => `${a.providerId}:${a.uuid}`);
    modal.error = undefined;
    render();
  });

  document.querySelector("#sync-account-select-none")?.addEventListener("click", () => {
    if (modal.kind !== "sync") return;
    modal.selectedAccountKeys = [];
    modal.error = undefined;
    render();
  });

  document.querySelectorAll<HTMLInputElement>(".sync-account-pick-cb").forEach((cb) => {
    cb.addEventListener("change", (ev) => {
      if (modal.kind !== "sync") return;
      const el = ev.currentTarget as HTMLInputElement;
      const key = (el.dataset.accountKey || "").trim();
      if (!key) return;
      const lower = key.toLowerCase();
      const next = modal.selectedAccountKeys.filter((k) => k.toLowerCase() !== lower);
      if (el.checked) {
        next.push(key);
      }
      modal.selectedAccountKeys = next;
      modal.error = undefined;
      const countEl = document.querySelector("#sync-account-picker-count");
      if (countEl) {
        const set = new Set(next.map((k) => k.toLowerCase()));
        const total = state.accounts.length;
        const selected = state.accounts.filter((a) =>
          set.has(`${a.providerId}:${a.uuid}`.toLowerCase())
        ).length;
        countEl.textContent =
          selected === total ? `同步 / 导出账号：全部 ${total} 个` : `同步 / 导出账号：已选 ${selected} / ${total} 个`;
      }
    });
  });

  document.querySelector<HTMLInputElement>("#sync-include-proxy-toggle")?.addEventListener("change", (ev) => {
    if (modal.kind !== "sync") return;
    modal.includeProxy = Boolean((ev.currentTarget as HTMLInputElement).checked);
    modal.error = undefined;
    modal.copyHint = undefined;
  });

  document.querySelector<HTMLInputElement>("#sync-relay-toggle")?.addEventListener("change", (ev) => {
    if (modal.kind !== "sync") return;
    modal.relayEnabled = Boolean((ev.currentTarget as HTMLInputElement).checked);
    modal.error = undefined;
    modal.copyHint = undefined;
    render();
  });

  document.querySelector<HTMLInputElement>("#sync-relay-url")?.addEventListener("input", (ev) => {
    if (modal.kind !== "sync") return;
    const val = (ev.currentTarget as HTMLInputElement).value;
    modal.relayUrlDraft = val;
    try {
      const trimmed = val.trim();
      if (trimmed) {
        localStorage.setItem("maam_sync_relay_url", trimmed);
      } else {
        localStorage.removeItem("maam_sync_relay_url");
      }
    } catch {
    }
    modal.error = undefined;
  });

  document.querySelector("#sync-tab-lan")?.addEventListener("click", () => {
    if (modal.kind !== "sync") return;
    modal.tab = "lan";
    modal.error = undefined;
    modal.copyHint = undefined;
    modal.webdavHint = undefined;
    render();
  });

  document.querySelector("#sync-tab-webdav")?.addEventListener("click", () => {
    if (modal.kind !== "sync") return;
    modal.tab = "webdav";
    modal.error = undefined;
    modal.copyHint = undefined;
    modal.webdavHint = undefined;
    render();
  });

  document.querySelector("#sync-tab-file")?.addEventListener("click", () => {
    if (modal.kind !== "sync") return;
    modal.tab = "file";
    modal.error = undefined;
    modal.copyHint = undefined;
    modal.webdavHint = undefined;
    render();
  });

  document.querySelector<HTMLInputElement>("#sync-webdav-url")?.addEventListener("input", (ev) => {
    if (modal.kind !== "sync") return;
    modal.webdavUrlDraft = (ev.currentTarget as HTMLInputElement).value;
    modal.error = undefined;
    modal.webdavHint = undefined;
  });

  document.querySelector<HTMLInputElement>("#sync-webdav-user")?.addEventListener("input", (ev) => {
    if (modal.kind !== "sync") return;
    modal.webdavUserDraft = (ev.currentTarget as HTMLInputElement).value;
    modal.error = undefined;
  });

  document.querySelector<HTMLInputElement>("#sync-webdav-pass")?.addEventListener("input", (ev) => {
    if (modal.kind !== "sync") return;
    modal.webdavPassDraft = (ev.currentTarget as HTMLInputElement).value;
    modal.error = undefined;
  });

  document.querySelector<HTMLInputElement>("#sync-webdav-filename")?.addEventListener("input", (ev) => {
    if (modal.kind !== "sync") return;
    modal.webdavFilenameDraft = (ev.currentTarget as HTMLInputElement).value;
    modal.error = undefined;
  });

  document.querySelector<HTMLInputElement>("#sync-webdav-sync-pass")?.addEventListener("input", (ev) => {
    if (modal.kind !== "sync") return;
    modal.webdavSyncPassDraft = (ev.currentTarget as HTMLInputElement).value;
    modal.error = undefined;
  });

  document.querySelector("#sync-webdav-test-btn")?.addEventListener("click", async () => {
    const cur = modal;
    if (cur.kind !== "sync" || cur.webdavTestBusy) return;
    cur.webdavTestBusy = true;
    cur.error = undefined;
    cur.webdavHint = undefined;
    render();
    try {
      const res = await invoke<WebDavTestResult>("test_webdav_sync", {
        url: cur.webdavUrlDraft.trim(),
        username: cur.webdavUserDraft.trim(),
        password: cur.webdavPassDraft,
        filename: cur.webdavFilenameDraft.trim() || null,
      });
      if (modal === cur) {
        cur.webdavHint = res.message;
      }
    } catch (err) {
      if (modal === cur) cur.error = String(err);
    } finally {
      if (modal === cur) {
        cur.webdavTestBusy = false;
        render();
      }
    }
  });

  document.querySelector("#sync-webdav-push-btn")?.addEventListener("click", async () => {
    const cur = modal;
    if (cur.kind !== "sync" || cur.webdavPushBusy || cur.webdavPullBusy) return;
    if ((snapshot?.accounts.length ?? 0) > 0 && cur.selectedAccountKeys.length === 0) {
      cur.error = "请至少选择一个要同步的账号";
      render();
      return;
    }
    cur.webdavPushBusy = true;
    cur.error = undefined;
    cur.webdavHint = undefined;
    cur.importSummary = null;
    cur.importWarning = null;
    render();
    try {
      // 全选传 null 走全量合并流程；子集后端 payload 级合并保留远端。
      const allSelected =
        (snapshot?.accounts.length ?? 0) > 0 &&
        cur.selectedAccountKeys.length >= (snapshot?.accounts.length ?? 0);
      const res = await invoke<WebDavPushResult>("push_webdav_sync", {
        url: cur.webdavUrlDraft.trim(),
        username: cur.webdavUserDraft.trim(),
        password: cur.webdavPassDraft,
        filename: cur.webdavFilenameDraft.trim() || null,
        passphrase: cur.webdavSyncPassDraft,
        includeProxy: cur.includeProxy,
        accountKeys: allSelected ? null : cur.selectedAccountKeys,
      });
      if (modal === cur) {
        const kb = Math.max(1, Math.round(res.sizeBytes / 1024));
        cur.webdavHint = res.mergedRemote
          ? `已加密上传选中的 ${res.accountCount} 个账号（含 ${res.cookieAccountCount} 个登录态，约 ${kb} KB）至 WebDAV；远端文件共 ${res.totalAccountCount ?? res.accountCount} 个账号，未选内容已保留`
          : `已加密上传 ${res.accountCount} 个账号（含 ${res.cookieAccountCount} 个登录态，约 ${kb} KB）至 WebDAV`;
      }
    } catch (err) {
      if (modal === cur) cur.error = String(err);
    } finally {
      if (modal === cur) {
        cur.webdavPushBusy = false;
        render();
      }
    }
  });

  document.querySelector("#sync-webdav-pull-btn")?.addEventListener("click", async () => {
    const cur = modal;
    if (cur.kind !== "sync" || cur.webdavPullBusy || cur.webdavPushBusy) return;
    cur.webdavPullBusy = true;
    cur.error = undefined;
    cur.webdavHint = undefined;
    cur.importSummary = null;
    cur.importWarning = null;
    render();
    try {
      const res = await invoke<ImportSyncBundleResponse>("pull_webdav_sync", {
        url: cur.webdavUrlDraft.trim(),
        username: cur.webdavUserDraft.trim(),
        password: cur.webdavPassDraft,
        filename: cur.webdavFilenameDraft.trim() || null,
        passphrase: cur.webdavSyncPassDraft,
        includeProxy: cur.includeProxy,
      });
      snapshot = res.snapshot;
      syncViewModeFromSnapshot(snapshot);
      if (modal === cur) {
        cur.importSummary = res.summary;
        cur.importWarning = res.warning ?? null;
      }
    } catch (err) {
      if (modal === cur) cur.error = String(err);
    } finally {
      if (modal === cur) {
        cur.webdavPullBusy = false;
        render();
      }
    }
  });

  document.querySelector<HTMLInputElement>("#sync-webdav-auto-toggle")?.addEventListener("change", (ev) => {
    if (modal.kind !== "sync") return;
    modal.webdavAutoEnabled = (ev.currentTarget as HTMLInputElement).checked;
    modal.error = undefined;
  });

  document.querySelector<HTMLSelectElement>("#sync-webdav-auto-interval")?.addEventListener("change", (ev) => {
    if (modal.kind !== "sync") return;
    modal.webdavAutoIntervalMins = Number((ev.currentTarget as HTMLSelectElement).value) || 15;
  });

  document.querySelector("#sync-webdav-auto-save-btn")?.addEventListener("click", async () => {
    const cur = modal;
    if (cur.kind !== "sync" || cur.webdavAutoSaving) return;
    cur.webdavAutoSaving = true;
    cur.error = undefined;
    cur.webdavHint = undefined;
    render();
    try {
      const snap = await invoke<ManagerSnapshot>("update_webdav_auto_sync", {
        url: cur.webdavUrlDraft.trim(),
        username: cur.webdavUserDraft.trim(),
        password: cur.webdavPassDraft,
        filename: cur.webdavFilenameDraft.trim() || null,
        passphrase: cur.webdavSyncPassDraft,
        enabled: cur.webdavAutoEnabled,
        pullIntervalMins: cur.webdavAutoIntervalMins,
        includeProxy: cur.includeProxy,
      });
      snapshot = snap;
      syncViewModeFromSnapshot(snapshot);
      if (modal === cur) {
        cur.webdavHint = cur.webdavAutoEnabled
          ? "自动同步已开启，正在拉取远端数据"
          : "自动同步已关闭";
      }
    } catch (err) {
      if (modal === cur) cur.error = String(err);
    } finally {
      if (modal === cur) {
        cur.webdavAutoSaving = false;
        render();
      }
    }
  });

  document.querySelector<HTMLInputElement>("#sync-lan-share-pass")?.addEventListener("input", (ev) => {
    if (modal.kind !== "sync") return;
    modal.lanSharePassDraft = (ev.currentTarget as HTMLInputElement).value;
    modal.error = undefined;
  });

  document.querySelector<HTMLInputElement>("#sync-lan-pull-addr")?.addEventListener("input", (ev) => {
    if (modal.kind !== "sync") return;
    const val = (ev.currentTarget as HTMLInputElement).value;
    modal.lanPullAddrDraft = val;
    const hashIdx = val.indexOf("#");
    if (val.trim().startsWith("maam-sync://") && hashIdx > 0) {
      const addrPart = val.slice(0, hashIdx).trim();
      const frag = val.slice(hashIdx + 1).trim();
      if (frag) {
        try {
          modal.lanPullAddrDraft = addrPart;
          modal.lanPullPassDraft = decodeURIComponent(frag);
          (ev.currentTarget as HTMLInputElement).value = modal.lanPullAddrDraft;
          const passEl = document.querySelector<HTMLInputElement>("#sync-lan-pull-pass");
          if (passEl) passEl.value = modal.lanPullPassDraft;
        } catch {
        }
      }
    }
    modal.error = undefined;
  });

  document.querySelector<HTMLInputElement>("#sync-lan-pull-pass")?.addEventListener("input", (ev) => {
    if (modal.kind !== "sync") return;
    modal.lanPullPassDraft = (ev.currentTarget as HTMLInputElement).value;
    modal.error = undefined;
  });

  document.querySelector<HTMLInputElement>("#sync-file-export-pass")?.addEventListener("input", (ev) => {
    if (modal.kind !== "sync") return;
    modal.fileExportPassDraft = (ev.currentTarget as HTMLInputElement).value;
    modal.error = undefined;
  });

  document.querySelector<HTMLInputElement>("#sync-file-import-pass")?.addEventListener("input", (ev) => {
    if (modal.kind !== "sync") return;
    modal.fileImportPassDraft = (ev.currentTarget as HTMLInputElement).value;
    modal.error = undefined;
  });

  document.querySelector<HTMLTextAreaElement>("#sync-file-import-json")?.addEventListener("input", (ev) => {
    if (modal.kind !== "sync") return;
    modal.fileImportJsonDraft = (ev.currentTarget as HTMLTextAreaElement).value;
    modal.error = undefined;
  });

  document.querySelector<HTMLInputElement>("#sync-file-picker")?.addEventListener("change", async (ev) => {
    const cur = modal;
    if (cur.kind !== "sync") return;
    const inputEl = ev.currentTarget as HTMLInputElement;
    const file = inputEl.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      if (modal !== cur) return;
      cur.fileImportFileName = file.name;
      cur.fileImportJsonDraft = text;
      cur.error = undefined;
      render();
    } catch (err) {
      if (modal !== cur) return;
      cur.error = `读取备份文件失败: ${String(err)}`;
      render();
    }
  });

  document.querySelector("#sync-lan-start-btn")?.addEventListener("click", async () => {
    const cur = modal;
    if (cur.kind !== "sync" || cur.lanShareBusy) return;
    if ((snapshot?.accounts.length ?? 0) > 0 && cur.selectedAccountKeys.length === 0) {
      cur.error = "请至少选择一个要同步的账号";
      render();
      return;
    }
    cur.lanShareBusy = true;
    cur.error = undefined;
    cur.copyHint = undefined;
    render();
    try {
      const info = cur.relayEnabled
        ? await invoke<LanSyncShareInfo>("start_relay_sync_share", {
            relayUrl: cur.relayUrlDraft.trim() || null,
            includeProxy: cur.includeProxy,
            accountKeys: cur.selectedAccountKeys,
          })
        : await invoke<LanSyncShareInfo>("start_lan_sync_share", {
            passphrase: cur.lanSharePassDraft.trim() || null,
            includeProxy: cur.includeProxy,
            accountKeys: cur.selectedAccountKeys,
          });
      if (modal === cur) {
        cur.lanShareInfo = info;
      }
    } catch (err) {
      if (modal === cur) cur.error = String(err);
    } finally {
      if (modal === cur) {
        cur.lanShareBusy = false;
        render();
      }
    }
  });

  document.querySelector("#sync-lan-stop-btn")?.addEventListener("click", async () => {
    const cur = modal;
    if (cur.kind !== "sync") return;
    await invoke("stop_lan_sync_share").catch(() => {});
    if (modal === cur) {
      cur.lanShareInfo = null;
      cur.copyHint = undefined;
      render();
    }
  });

  document.querySelector("#sync-lan-copy-uri-btn")?.addEventListener("click", async () => {
    const cur = modal;
    if (cur.kind !== "sync" || !cur.lanShareInfo) return;
    try {
      await navigator.clipboard.writeText(cur.lanShareInfo.syncUri);
      cur.copyHint = "已复制同步串（可在另一台设备地址栏直接粘贴）";
    } catch {
      cur.copyHint = "复制失败，请手动抄录地址与口令";
    }
    render();
  });

  document.querySelector("#sync-lan-scan-btn")?.addEventListener("click", async () => {
    const cur = modal;
    if (cur.kind !== "sync" || cur.lanScanBusy || cur.lanPullBusy) return;
    cur.lanScanBusy = true;
    cur.error = undefined;
    cur.copyHint = undefined;
    cur.importSummary = null;
    render();
    try {
      const scanned = await invoke<ScanQrResult>("scan_sync_qr_code");
      if (modal !== cur || scanned.cancelled) return;
      const raw = (scanned.content || "").trim();
      if (!raw) {
        cur.error = "未识别到有效的同步二维码内容";
        return;
      }
      let parsedAddr = raw;
      let parsedPass = cur.lanPullPassDraft.trim();
      const hashIdx = raw.indexOf("#");
      if (hashIdx > 0) {
        parsedAddr = raw.slice(0, hashIdx).trim();
        const frag = raw.slice(hashIdx + 1).trim();
        if (frag) {
          try {
            parsedPass = decodeURIComponent(frag);
          } catch {
            parsedPass = frag;
          }
        }
      }
      cur.lanPullAddrDraft = parsedAddr;
      if (parsedPass) {
        cur.lanPullPassDraft = parsedPass;
      }
      if (!parsedPass) {
        cur.copyHint = "已识别同步地址，请补充输入口令后点击「拉取并合并」";
        return;
      }
      cur.lanPullBusy = true;
      render();
      const res = await invoke<ImportSyncBundleResponse>("pull_lan_sync_share", {
        address: parsedAddr,
        passphrase: parsedPass,
        includeProxy: cur.includeProxy,
      });
      snapshot = res.snapshot;
      syncViewModeFromSnapshot(snapshot);
      if (modal === cur) {
        cur.importSummary = res.summary;
      }
    } catch (err) {
      if (modal === cur) cur.error = String(err);
    } finally {
      if (modal === cur) {
        cur.lanScanBusy = false;
        cur.lanPullBusy = false;
        render();
      }
    }
  });

  document.querySelector("#sync-lan-pull-btn")?.addEventListener("click", async () => {
    const cur = modal;
    if (cur.kind !== "sync" || cur.lanPullBusy) return;
    cur.lanPullBusy = true;
    cur.error = undefined;
    cur.importSummary = null;
    render();
    try {
      const res = await invoke<ImportSyncBundleResponse>("pull_lan_sync_share", {
        address: cur.lanPullAddrDraft.trim(),
        passphrase: cur.lanPullPassDraft.trim(),
        includeProxy: cur.includeProxy,
      });
      snapshot = res.snapshot;
      syncViewModeFromSnapshot(snapshot);
      if (modal === cur) {
        cur.importSummary = res.summary;
      }
    } catch (err) {
      if (modal === cur) cur.error = String(err);
    } finally {
      if (modal === cur) {
        cur.lanPullBusy = false;
        render();
      }
    }
  });

  document.querySelector("#sync-file-export-btn")?.addEventListener("click", async () => {
    const cur = modal;
    if (cur.kind !== "sync" || cur.fileExportBusy) return;
    if ((snapshot?.accounts.length ?? 0) > 0 && cur.selectedAccountKeys.length === 0) {
      cur.error = "请至少选择一个要同步的账号";
      render();
      return;
    }
    cur.fileExportBusy = true;
    cur.error = undefined;
    cur.copyHint = undefined;
    render();
    try {
      const res = await invoke<ExportSyncBundleResponse>("export_sync_bundle", {
        passphrase: cur.fileExportPassDraft,
        includeProxy: cur.includeProxy,
        accountKeys: cur.selectedAccountKeys,
      });
      if (modal === cur) {
        cur.fileExportResult = res;
      }
    } catch (err) {
      if (modal === cur) cur.error = String(err);
    } finally {
      if (modal === cur) {
        cur.fileExportBusy = false;
        render();
      }
    }
  });

  document.querySelector("#sync-file-reveal-btn")?.addEventListener("click", async () => {
    if (modal.kind !== "sync" || modal.fileExportResult?.downloadId == null) return;
    await invoke("reveal_downloaded_file", {
      downloadId: modal.fileExportResult.downloadId,
    }).catch(() => {});
  });

  document.querySelector("#sync-file-download-btn")?.addEventListener("click", () => {
    if (modal.kind !== "sync" || !modal.fileExportResult) return;
    const res = modal.fileExportResult;
    const blob = new Blob([res.bundleJson], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = res.filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  document.querySelector("#sync-file-copy-btn")?.addEventListener("click", async () => {
    const cur = modal;
    if (cur.kind !== "sync" || !cur.fileExportResult) return;
    try {
      await navigator.clipboard.writeText(cur.fileExportResult.bundleJson);
      cur.copyHint = "已复制密文备份内容";
    } catch {
      cur.copyHint = "复制失败，请点击保存 .maam 文件";
    }
    render();
  });

  document.querySelector("#sync-file-import-btn")?.addEventListener("click", async () => {
    const cur = modal;
    if (cur.kind !== "sync" || cur.fileImportBusy) return;
    cur.fileImportBusy = true;
    cur.error = undefined;
    cur.importSummary = null;
    render();
    try {
      const res = await invoke<ImportSyncBundleResponse>("import_sync_bundle", {
        bundleJson: cur.fileImportJsonDraft,
        passphrase: cur.fileImportPassDraft,
        includeProxy: cur.includeProxy,
      });
      snapshot = res.snapshot;
      syncViewModeFromSnapshot(snapshot);
      if (modal === cur) {
        cur.importSummary = res.summary;
      }
    } catch (err) {
      if (modal === cur) cur.error = String(err);
    } finally {
      if (modal === cur) {
        cur.fileImportBusy = false;
        render();
      }
    }
  });

  const openProxyPoolModal = async () => {
    const pools = state.proxyPools ?? [];
    const firstPool: ProxyPool | undefined = pools[0];
    const selectedAccounts = firstPool
      ? state.accounts
          .filter((a) => a.proxyPoolId === firstPool.id && !isDormantProviderId(state, a.providerId))
          .map((a) => ({ providerId: a.providerId, uuid: a.uuid }))
      : [];
    await setModal({
      kind: "proxy-pool",
      poolId: firstPool ? firstPool.id : null,
      nameDraft: firstPool ? firstPool.name : "默认代理池",
      proxiesDraft: firstPool ? firstPool.proxies.join("\n") : "",
      backupProxiesDraft: firstPool ? (firstPool.backupProxies ?? []).join("\n") : "",
      timezoneDraft: firstPool?.timezone ?? "",
      selectedAccounts,
    });
  };

  document.querySelector("#proxy-pool-btn")?.addEventListener("click", openProxyPoolModal);
  document.querySelector("#settings-open-proxy-pool-btn")?.addEventListener("click", openProxyPoolModal);

  if (modal.kind === "proxy-pool") {
    const ppModal = modal;
    const closePoolModal = async () => {
      if (modal.kind !== "proxy-pool" || modal.saving) return;
      await setModal({ kind: "none" });
    };
    document.querySelector("#pool-close-btn")?.addEventListener("click", closePoolModal);
    document.querySelectorAll<HTMLButtonElement>("[data-pool-platform]").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (modal.kind !== "proxy-pool" || modal.saving) return;
        modal.platformTab = btn.dataset.poolPlatform;
        render();
      });
    });
    // 点遮罩（弹窗卡片之外）关闭；其它弹窗没有这个约定，只给代理池加。
    document
      .querySelector<HTMLElement>(".inline-modal")
      ?.addEventListener("mousedown", (ev) => {
        if (ev.target === ev.currentTarget) void closePoolModal();
      });
    document.querySelectorAll<HTMLButtonElement>("[data-select-pool]").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (modal.kind !== "proxy-pool" || modal.saving) return;
        const pid = btn.dataset.selectPool;
        const found = (state.proxyPools ?? []).find((p) => p.id === pid);
        if (!found) return;
        modal = {
          kind: "proxy-pool",
          poolId: found.id,
          nameDraft: found.name,
          proxiesDraft: found.proxies.join("\n"),
          backupProxiesDraft: (found.backupProxies ?? []).join("\n"),
          timezoneDraft: found.timezone ?? "",
          selectedAccounts: state.accounts
            .filter((a) => a.proxyPoolId === found.id && !isDormantProviderId(state, a.providerId))
            .map((a) => ({ providerId: a.providerId, uuid: a.uuid })),
        };
        render();
      });
    });

    document.querySelector("#pool-new-tab-btn")?.addEventListener("click", () => {
      if (modal.kind !== "proxy-pool" || modal.saving) return;
      modal = {
        kind: "proxy-pool",
        poolId: null,
        nameDraft: `代理池 ${(state.proxyPools ?? []).length + 1}`,
        proxiesDraft: "",
        backupProxiesDraft: "",
        timezoneDraft: "",
        selectedAccounts: [],
      };
      render();
    });

    document.querySelector<HTMLInputElement>("#pool-name-input")?.addEventListener("input", (e) => {
      if (modal.kind === "proxy-pool") {
        modal.nameDraft = (e.currentTarget as HTMLInputElement).value;
      }
    });
    document.querySelector<HTMLTextAreaElement>("#pool-proxies-input")?.addEventListener("input", (e) => {
      if (modal.kind === "proxy-pool") {
        modal.proxiesDraft = (e.currentTarget as HTMLTextAreaElement).value;
        modal.testResults = undefined;
      }
    });
    document.querySelector<HTMLTextAreaElement>("#pool-backup-proxies-input")?.addEventListener("input", (e) => {
      if (modal.kind === "proxy-pool") {
        modal.backupProxiesDraft = (e.currentTarget as HTMLTextAreaElement).value;
        modal.testResults = undefined;
      }
    });
    document.querySelector<HTMLInputElement>("#pool-timezone-input")?.addEventListener("input", (e) => {
      if (modal.kind === "proxy-pool") {
        modal.timezoneDraft = (e.currentTarget as HTMLInputElement).value;
      }
    });
    document.querySelectorAll<HTMLButtonElement>("[data-pool-timezone-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (modal.kind !== "proxy-pool") return;
        modal.timezoneDraft = btn.dataset.poolTimezonePreset ?? "";
        render();
      });
    });

    document.querySelector("#pool-select-all-btn")?.addEventListener("click", () => {
      if (modal.kind !== "proxy-pool") return;
      modal.selectedAccounts = state.accounts
        .filter((a) => !isDormantProviderId(state, a.providerId))
        .map((a) => ({
          providerId: a.providerId,
          uuid: a.uuid,
        }));
      render();
    });
    document.querySelector("#pool-select-unassigned-btn")?.addEventListener("click", () => {
      if (modal.kind !== "proxy-pool") return;
      modal.selectedAccounts = state.accounts
        .filter((a) => !a.proxyPoolId && !a.proxyUrl && !isDormantProviderId(state, a.providerId))
        .map((a) => ({ providerId: a.providerId, uuid: a.uuid }));
      render();
    });
    document.querySelector("#pool-clear-select-btn")?.addEventListener("click", () => {
      if (modal.kind !== "proxy-pool") return;
      modal.selectedAccounts = [];
      render();
    });

    document.querySelectorAll<HTMLInputElement>("[data-pool-account-uuid]").forEach((cb) => {
      cb.addEventListener("change", () => {
        if (modal.kind !== "proxy-pool") return;
        const uuid = cb.dataset.poolAccountUuid ?? "";
        const pid = (cb.dataset.poolAccountProvider as ProviderId) || provider.id;
        const key: AccountKey = { providerId: pid, uuid };
        if (cb.checked) {
          if (!modal.selectedAccounts.some((k) => k.providerId === key.providerId && k.uuid === key.uuid)) {
            modal.selectedAccounts = [...modal.selectedAccounts, key];
          }
        } else {
          modal.selectedAccounts = modal.selectedAccounts.filter(
            (k) => !(k.providerId === key.providerId && k.uuid === key.uuid)
          );
        }
        render();
      });
    });

    document.querySelector("#pool-test-btn")?.addEventListener("click", async () => {
      if (modal.kind !== "proxy-pool" || modal.testing) return;
      const lines = `${ppModal.proxiesDraft}\n${ppModal.backupProxiesDraft}`.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      // 测哪些平台：已选账号涉及的平台；没选账号就测当前标签平台。
      const testProviderIds = [
        ...new Set(ppModal.selectedAccounts.map((k) => k.providerId)),
      ].filter((pid) => state.providers.some((p) => p.id === pid));
      if (testProviderIds.length === 0) {
        const tab = ppModal.platformTab;
        testProviderIds.push(
          tab && state.providers.some((p) => p.id === tab) ? (tab as ProviderId) : provider.id
        );
      }
      modal.testing = true;
      modal.error = undefined;
      render();
      try {
        const res = await invoke<ProxyPoolNodeTestResult[]>("test_proxy_pool", {
          providerIds: testProviderIds,
          rawProxies: lines,
        });
        if (modal.kind === "proxy-pool") {
          modal.testResults = res;
        }
      } catch (err) {
        if (modal.kind === "proxy-pool") {
          modal.error = String(err);
        }
      } finally {
        if (modal.kind === "proxy-pool") {
          modal.testing = false;
          render();
        }
      }
    });


    document.querySelector("#pool-migration-preview-btn")?.addEventListener("click", async () => {
      if (modal.kind !== "proxy-pool" || modal.saving) return;
      modal.saving = true;
      modal.error = undefined;
      render();
      try {
        const preview = await invoke<ExistingProxyMigrationPreview>(
          "preview_existing_proxy_migration"
        );
        if (modal.kind === "proxy-pool") {
          modal.migrationPreview = preview;
          modal.migrationNameDraft = modal.migrationNameDraft ?? "现有独立代理";
        }
      } catch (err) {
        if (modal.kind === "proxy-pool") modal.error = String(err);
      } finally {
        if (modal.kind === "proxy-pool") {
          modal.saving = false;
          render();
        }
      }
    });
    document
      .querySelector<HTMLInputElement>("#pool-migration-name-input")
      ?.addEventListener("input", (e) => {
        if (modal.kind === "proxy-pool") {
          modal.migrationNameDraft = (e.currentTarget as HTMLInputElement).value;
        }
      });
    document.querySelector("#pool-migration-confirm-btn")?.addEventListener("click", async () => {
      if (modal.kind !== "proxy-pool" || modal.saving || !modal.migrationPreview) return;
      const beforeIds = new Set((state.proxyPools ?? []).map((p) => p.id));
      modal.saving = true;
      modal.error = undefined;
      render();
      try {
        snapshot = await invoke<ManagerSnapshot>("migrate_existing_proxies_to_pool", {
          name: modal.migrationNameDraft?.trim() || "现有独立代理",
        });
        syncViewModeFromSnapshot(snapshot);
        const created = (snapshot.proxyPools ?? []).find((p) => !beforeIds.has(p.id));
        if (modal.kind === "proxy-pool" && created) {
          modal.poolId = created.id;
          modal.nameDraft = created.name;
          modal.proxiesDraft = created.proxies.join("\n");
          modal.backupProxiesDraft = (created.backupProxies ?? []).join("\n");
          modal.timezoneDraft = created.timezone ?? "";
          modal.selectedAccounts = snapshot.accounts
            .filter((a) => a.proxyPoolId === created.id && !isDormantProviderId(state, a.providerId))
            .map((a) => ({ providerId: a.providerId, uuid: a.uuid }));
          modal.migrationPreview = null;
          modal.pendingForce = null;
        }
      } catch (err) {
        if (modal.kind === "proxy-pool") modal.error = String(err);
      } finally {
        if (modal.kind === "proxy-pool") {
          modal.saving = false;
          render();
        }
      }
    });

    const runProxyAssignment = (
      action: string,
      providerId: ProviderId | null,
      uuid: string | null,
      nodeId: string | null,
      force: boolean
    ) => runProxyAssignmentAction(ppModal, action, providerId, uuid, nodeId, force);
    document.querySelector("#pool-recheck-btn")?.addEventListener("click", async () => {
      await runProxyAssignment("recheck", null, null, null, false);
    });
    document.querySelectorAll<HTMLButtonElement>("[data-assignment-action]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const row = btn.closest<HTMLElement>("[data-assignment-uuid]");
        const select = row?.querySelector<HTMLSelectElement>("[data-assignment-node]");
        if (!row || !select) return;
        await runProxyAssignment(
          btn.dataset.assignmentAction ?? "",
          (row.dataset.assignmentProvider as ProviderId) || provider.id,
          row.dataset.assignmentUuid ?? "",
          select.value,
          false
        );
      });
    });
    bindProxyAssignmentPendingButtons(ppModal);

    document.querySelector("#pool-delete-btn")?.addEventListener("click", async () => {
      if (modal.kind !== "proxy-pool" || !modal.poolId || modal.saving) return;
      modal.saving = true;
      render();
      const ok = await callCommand("delete_proxy_pool", { poolId: modal.poolId });
      if (ok) {
        await setModal({ kind: "none" });
      } else if (modal.kind === "proxy-pool") {
        modal.saving = false;
        render();
      }
    });
  }

  // 账号卡代理徽标 / 详情抽屉的换节点入口。走 setModal 同一条路，
  // 原生 webview 会被 set_modal_active 隐藏，弹窗不会被网页盖住。
  document
    .querySelectorAll<HTMLButtonElement>("[data-account-proxy-node-uuid]")
    .forEach((btn) => {
      btn.addEventListener("click", async (ev) => {
        ev.stopPropagation();
        if (modal.kind !== "none") return;
        const uuid = btn.dataset.accountProxyNodeUuid;
        const targetPid = resolveElementProviderId(btn, provider.id);
        const acc = state.accounts.find(
          (a) => a.providerId === targetPid && a.uuid === uuid
        );
        if (!acc?.proxyPoolId) return;
        await setModal({
          kind: "account-proxy-node",
          providerId: acc.providerId,
          uuid: acc.uuid,
          selectedNodeId: acc.proxyPoolNodeId ?? null,
        });
      });
    });

  if (modal.kind === "account-proxy-node") {
    const nodeModal = modal;
    const closeNodeModal = async () => {
      if (modal !== nodeModal || nodeModal.saving) return;
      await setModal({ kind: "none" });
    };
    document
      .querySelectorAll<HTMLButtonElement>("[data-account-proxy-node-close]")
      .forEach((btn) => btn.addEventListener("click", closeNodeModal));
    document
      .querySelector<HTMLElement>(".inline-modal")
      ?.addEventListener("mousedown", (ev) => {
        if (ev.target === ev.currentTarget) void closeNodeModal();
      });
    document
      .querySelector<HTMLSelectElement>("#account-proxy-node-select")
      ?.addEventListener("change", (ev) => {
        if (modal !== nodeModal || nodeModal.saving) return;
        nodeModal.selectedNodeId = (ev.currentTarget as HTMLSelectElement).value || null;
        // 换了所选节点，上一节点的冲突确认/报错就过期了。
        nodeModal.pendingForce = null;
        nodeModal.error = undefined;
        rerenderPreservingScroll();
        document
          .querySelector<HTMLSelectElement>("#account-proxy-node-select")
          ?.focus({ preventScroll: true });
      });
    document
      .querySelectorAll<HTMLButtonElement>("[data-account-proxy-node-action]")
      .forEach((btn) => {
        btn.addEventListener("click", async () => {
          if (modal !== nodeModal || nodeModal.saving) return;
          const select = document.querySelector<HTMLSelectElement>(
            "#account-proxy-node-select"
          );
          const action = btn.dataset.accountProxyNodeAction ?? "";
          await runProxyAssignmentAction(
            nodeModal,
            action,
            nodeModal.providerId,
            nodeModal.uuid,
            select ? select.value : nodeModal.selectedNodeId,
            false,
            action !== "clear_pairing_blocks"
          );
        });
      });
    bindProxyAssignmentPendingButtons(nodeModal, true);
  }

  // v0.4.0 从 #smart-switch-btn 内联逻辑抽出的函数：按目标 provider 切到余量最多账号。
  // 顶栏限额按钮（data-smart-switch-provider）与原按钮共用。
  const handleSmartSwitchProvider = async (targetPid: ProviderId) => {
    if (modal.kind !== "none" || state.conflicts.length > 0) return;
    const candidates = state.accounts.filter((a) => a.providerId === targetPid);
    if (candidates.length === 0) return;
    const ranked = [...candidates]
      .filter((a) => scoreAccountAvailability(a, findAccountPageError(state, a)).available)
      .sort((a, b) => compareAccountAvailability(a, b, state));
    const best = ranked[0];
    if (!best) {
      if (snapshot) {
        snapshot = { ...snapshot, notice: "暂无可用在线账号，请先登录或等待同步" };
        rerenderPreservingScroll();
      }
      return;
    }
    if (isSameKey(state.activeAccount, best)) {
      if (snapshot) {
        snapshot = {
          ...snapshot,
          notice: "当前账号已是可用余量最多的账号",
        };
        rerenderPreservingScroll();
      }
      return;
    }
    const alreadyWarm = state.warmAccounts.some(
      (k) => k.providerId === best.providerId && k.uuid === best.uuid
    );
    await callCommand(
      "switch_account",
      { providerId: best.providerId, uuid: best.uuid },
      alreadyWarm ? null : { providerId: best.providerId, uuid: best.uuid }
    );
  };

  document.querySelector("#smart-switch-btn")?.addEventListener("click", async () => {
    await handleSmartSwitchProvider(provider.id);
  });

  document.querySelectorAll<HTMLElement>("[data-smart-switch-provider]").forEach((btn) => {
    btn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      const targetPid = (btn.dataset.smartSwitchProvider as ProviderId) || provider.id;
      await handleSmartSwitchProvider(targetPid);
    });
  });

  document.querySelector("#sort-quota-btn")?.addEventListener("click", async () => {
    if (modal.kind !== "none" || state.conflicts.length > 0) return;
    const candidates = state.accounts.filter((a) => a.providerId === provider.id);
    if (candidates.length <= 1) {
      if (snapshot) {
        snapshot = { ...snapshot, notice: "只有一个账号，无需按额度排序" };
        rerenderPreservingScroll();
      }
      return;
    }
    const sorted = [...candidates].sort((a, b) => compareAccountAvailability(a, b, state));
    const orderedUuids = sorted.map((a) => a.uuid);
    const changed = orderedUuids.some((u, idx) => u !== candidates[idx].uuid);
    if (!changed) {
      if (snapshot) {
        snapshot = {
          ...snapshot,
          notice: "当前已是按可用余量降序排列",
        };
        rerenderPreservingScroll();
      }
      return;
    }
    await callCommand("reorder_accounts", {
      providerId: provider.id,
      orderedUuids,
    });
  });

  const openOfficial = async () => {
    await callCommand("open_official_site", { providerId: provider.id });
  };
  document.querySelector("#open-site-btn")?.addEventListener("click", openOfficial);
  document.querySelector("#stage-open-site-btn")?.addEventListener("click", openOfficial);

  document.querySelector("#sync-all-btn")?.addEventListener("click", async () => {
    const btn = document.querySelector("#sync-all-btn");
    btn?.classList.add("spinning");
    try {
      await callCommand("trigger_quota_sync");
    } finally {
      setTimeout(() => btn?.classList.remove("spinning"), 650);
    }
  });

  const openAddModal = async () => {
    await setModal({ kind: "add", providerId: provider.id, draft: "", proxyDraft: "", timezoneDraft: "", cookieDraft: "" });
  };
  document.querySelector("#add-account-btn")?.addEventListener("click", openAddModal);
  document.querySelector("#stage-add-btn")?.addEventListener("click", openAddModal);

  const directChatModal = modal.kind === "direct-chat" ? modal : null;
  const activeDirectTarget = (() => {
    if (directChatModal) {
      const pid = directChatModal.providerId ?? "";
      if (pid === "api" || pid === "cli") {
        const ext = (state.externalAgents ?? []).find((e) => e.id === directChatModal.uuid);
        return ext
          ? {
              providerId: pid as ProviderId,
              uuid: ext.id,
              displayName: ext.name,
              isExternal: true,
              externalAgent: ext,
            }
          : null;
      }
      const acc = state.accounts.find((a) => a.providerId === pid && a.uuid === directChatModal.uuid);
      return acc
        ? {
            providerId: acc.providerId,
            uuid: acc.uuid,
            displayName: acc.alias,
            isExternal: false,
            account: acc,
          }
        : null;
    }
    if (!state.activeAccount) return null;
    if (state.activeAccount.providerId === "api" || state.activeAccount.providerId === "cli") {
      const ext = (state.externalAgents ?? []).find((e) => e.id === state.activeAccount?.uuid);
      return ext
        ? {
            providerId: state.activeAccount.providerId,
            uuid: ext.id,
            displayName: ext.name,
            isExternal: true,
            externalAgent: ext,
          }
        : null;
    }
    const candidate = state.accounts.find(
      (a) =>
        a.providerId === state.activeAccount?.providerId &&
        a.uuid === state.activeAccount?.uuid
    );
    if (!candidate) return null;
    if (usesNativeDirectStage(candidate)) {
      return {
        providerId: candidate.providerId,
        uuid: candidate.uuid,
        displayName: candidate.alias,
        isExternal: false,
        account: candidate,
      };
    }
    return null;
  })();

  if (activeDirectTarget) {
    const activeDirectUuid = activeDirectTarget.uuid;
    const activeDirectPid = activeDirectTarget.providerId;
    const activeDraftKey = `${activeDirectPid}:${activeDirectUuid}`;
    const runDirectStageAction = async (fn: () => Promise<void>) => {
      if (directStageBusy) return;
      directStageBusy = true;
      directStageError = "";
      rerenderPreservingScroll();
      try {
        await fn();
      } catch (err) {
        directStageError = String(err);
      } finally {
        directStageBusy = false;
        rerenderPreservingScroll();
      }
    };

    document.querySelector("#direct-search-toggle-btn")?.addEventListener("click", () => {
      directSearchOpen = !directSearchOpen;
      if (!directSearchOpen) {
        directSearchQuery = "";
      }
      rerenderPreservingScroll();
      if (directSearchOpen) {
        document.querySelector<HTMLInputElement>("#direct-search-input")?.focus();
      }
    });
    document.querySelector<HTMLInputElement>("#direct-search-input")?.addEventListener("input", (ev) => {
      directSearchQuery = (ev.currentTarget as HTMLInputElement).value;
      rerenderPreservingScroll();
    });
    document.querySelector("#direct-search-clear-btn")?.addEventListener("click", () => {
      directSearchOpen = false;
      directSearchQuery = "";
      rerenderPreservingScroll();
    });
    document.querySelector("#direct-export-md-btn")?.addEventListener("click", () => {
      const chat = (state.directChats ?? []).find(
        (c) => c.providerId === activeDirectPid && c.accountUuid === activeDirectUuid
      );
      if (!chat || chat.messages.length === 0) return;
      void exportConversationMarkdown(
        `${activeDirectTarget.displayName}-对话记录.md`,
        `${activeDirectTarget.displayName} 单聊记录`,
        chat.messages,
        (err) => {
          directStageError = err;
          rerenderPreservingScroll();
        }
      );
    });
    document.querySelectorAll<HTMLButtonElement>("[data-copy-direct-msg-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const mid = btn.dataset.copyDirectMsgId;
        const chat = (state.directChats ?? []).find(
          (c) => c.providerId === activeDirectPid && c.accountUuid === activeDirectUuid
        );
        const msg = chat?.messages.find((m) => m.id === mid);
        if (msg?.content) {
          void copyTextWithFlash(cleanMuseWidgetMarkersForCopy(msg.content), btn);
        }
      });
    });
    document.querySelector("#ext-direct-edit-btn")?.addEventListener("click", async () => {
      if (activeDirectTarget.externalAgent) {
        await openExternalAgentsModal(activeDirectTarget.externalAgent);
      }
    });

    const readFileBase64 = readFileAsBase64;

    const appendDirectFiles = async (files: FileList | File[] | null) => {
      if (!files || files.length === 0) return;
      const canBinary =
        activeDirectPid === "hark" || activeDirectPid === "muse";
      // 文档类附件（docx/xlsx/pdf 等）后端会提取文本，非二进制成员
      // 也可附 8MB 以内文档；纯文本仍走 60KB 文本通道。
      const isDocFile = (name: string) =>
        /\.(docx?|xlsx?|xlsb|ods|pdf|csv|tsv)$/i.test(name || "");
      const maxSizeFor = (file: File) =>
        canBinary || isDocFile(file.name) ? 8 * 1024 * 1024 : 60 * 1024;
      const current = directAttachedFiles[activeDraftKey] ?? [];
      for (const file of Array.from(files)) {
        if (current.length >= 3) {
          directStageError = "单次最多附加 3 个文件";
          break;
        }
        if (file.size > maxSizeFor(file)) {
          directStageError = `文件「${file.name}」超过 ${maxSizeFor(file) > 60 * 1024 ? "8MB" : "60KB"} 限制`;
          continue;
        }
        const mime = await resolveFileMime(file);
        const isImg = mime.startsWith("image/");
        try {
          if (isImg && canBinary) {
            const { dataUrl, base64 } = await readFileBase64(file);
            current.push({
              name: file.name || `image-${Date.now()}.png`,
              mimeType: mime,
              size: file.size,
              isBinary: true,
              dataBase64: base64,
              previewDataUrl: file.size <= 4 * 1024 * 1024 ? dataUrl : undefined,
            });
            continue;
          }
          if (file.size <= 60 * 1024 && !isImg) {
            const text = await file.text();
            if (!text.includes("\u0000")) {
              current.push({
                name: file.name,
                mimeType: mime,
                size: file.size,
                isBinary: false,
                textContent: text,
              });
              continue;
            }
          }
          if (!canBinary && !isDocFile(file.name)) {
            directStageError = `「${file.name}」为二进制文件，当前仅支持代码/文本/文档附件`;
            continue;
          }
          const { base64 } = await readFileBase64(file);
          current.push({
            name: file.name || `file-${Date.now()}.bin`,
            mimeType: mime,
            size: file.size,
            isBinary: true,
            dataBase64: base64,
          });
        } catch {
          directStageError = `读取文件「${file.name}」失败`;
        }
      }
      directAttachedFiles[activeDraftKey] = current;
      rerenderPreservingScroll();
    };
    document.querySelector("#direct-attach-btn")?.addEventListener("click", () => {
      document.querySelector<HTMLInputElement>("#direct-file-input")?.click();
    });
    document.querySelector<HTMLInputElement>("#direct-file-input")?.addEventListener("change", (ev) => {
      const input = ev.currentTarget as HTMLInputElement;
      void appendDirectFiles(input.files);
      input.value = "";
    });
    document.querySelectorAll<HTMLButtonElement>("[data-remove-attach-idx]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.dataset.removeAttachIdx ?? "-1");
        const arr = directAttachedFiles[activeDraftKey] ?? [];
        if (idx >= 0 && idx < arr.length) {
          arr.splice(idx, 1);
          directAttachedFiles[activeDraftKey] = arr;
          rerenderPreservingScroll();
        }
      });
    });

    document.querySelector("#direct-refresh-status-btn")?.addEventListener("click", () => {
      void runDirectStageAction(async () => {
        snapshot = await invoke<ManagerSnapshot>("reload_account", {
          providerId: activeDirectPid,
          uuid: activeDirectUuid,
        });
      });
    });

    const switchBackToWebView = async () => {
      if (modal.kind === "direct-chat") {
        await setModal({ kind: "none" });
      }
      await runDirectStageAction(async () => {
        snapshot = await invoke<ManagerSnapshot>("set_account_lightweight_chat", {
          providerId: activeDirectPid,
          uuid: activeDirectUuid,
          enabled: false,
        });
      });
    };

    document.querySelector("#direct-switch-webview-btn")?.addEventListener("click", () => {
      void switchBackToWebView();
    });
    document.querySelectorAll<HTMLButtonElement>(".direct-switch-webview-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        void switchBackToWebView();
      });
    });

    const cancelDirectMsg = (msgId: string) => {
      if (!msgId) return;
      void runDirectStageAction(async () => {
        snapshot = await invoke<ManagerSnapshot>("cancel_direct_message", {
          providerId: activeDirectPid,
          uuid: activeDirectUuid,
          msgId,
        });
      });
    };
    document.querySelector("#direct-stop-btn")?.addEventListener("click", (ev) => {
      const msgId = (ev.currentTarget as HTMLButtonElement).dataset.stopMsgId ?? "";
      cancelDirectMsg(msgId);
    });
    document.querySelectorAll<HTMLButtonElement>("[data-direct-cancel-msg-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        cancelDirectMsg(btn.dataset.directCancelMsgId ?? "");
      });
    });
    document.querySelectorAll<HTMLButtonElement>("[data-direct-retry-msg-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const msgId = btn.dataset.directRetryMsgId ?? "";
        if (!msgId) return;
        void runDirectStageAction(async () => {
          snapshot = await invoke<ManagerSnapshot>("retry_direct_message", {
            providerId: activeDirectPid,
            uuid: activeDirectUuid,
            msgId,
          });
        });
      });
    });
    document.querySelectorAll<HTMLButtonElement>("[data-approve-msg-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const msgId = btn.dataset.approveMsgId ?? "";
        const decision = btn.dataset.approveDecision ?? "";
        if (!msgId || !decision) return;
        void runDirectStageAction(async () => {
          snapshot = await invoke<ManagerSnapshot>("resolve_direct_approval", {
            providerId: activeDirectPid,
            uuid: activeDirectUuid,
            msgId,
            decision,
          });
        });
      });
    });

    document.querySelector("#direct-goto-group-btn")?.addEventListener("click", async () => {
      if (modal.kind === "direct-chat") {
        await setModal({ kind: "none" });
      }
      if (isMobilePlatform(state.platform)) {
        mobileTab = "messages";
        mobileGroupListOpen = true;
      }
      viewMode = "groups";
      rerenderPreservingScroll();
    });

    const directInput = document.querySelector<HTMLTextAreaElement>("#direct-input");
    const submitDirect = async () => {
      if (directSending || document.querySelector("#direct-stop-btn")) return;
      const baseText = (directDrafts[activeDraftKey] ?? directInput?.value ?? "").trim();
      const files = directAttachedFiles[activeDraftKey] ?? [];
      if (!baseText && files.length === 0) return;
      const textFiles = files.filter((f) => !f.isBinary && f.textContent != null);
      const binFiles = files.filter((f) => f.isBinary && f.dataBase64);
      const attachBlock = textFiles
        .map((f) => {
          const ext = f.name.includes(".") ? f.name.split(".").pop()?.toLowerCase() ?? "text" : "text";
          return `[附件: ${f.name}]\n\`\`\`${ext}\n${(f.textContent ?? "").trimEnd()}\n\`\`\``;
        })
        .join("\n\n");
      const text = [baseText, attachBlock].filter(Boolean).join("\n\n");
      const uploadAttachments: DirectUploadAttachment[] = binFiles.map((f) => ({
        name: f.name,
        mimeType: f.mimeType,
        dataBase64: f.dataBase64!,
        size: f.size,
      }));
      const directScrollKey = `direct:${activeDirectPid}:${activeDirectUuid}`;
      directSending = true;
      directStageError = "";
      forceChatScrollBottomKeys.add(directScrollKey);
      rerenderPreservingScroll();
      try {
        snapshot = await invoke<ManagerSnapshot>("send_direct_message", {
          providerId: activeDirectPid,
          uuid: activeDirectUuid,
          content: text,
          attachments: uploadAttachments.length > 0 ? uploadAttachments : undefined,
        });
        forceChatScrollBottomKeys.add(directScrollKey);
        directDrafts[activeDraftKey] = "";
        directAttachedFiles[activeDraftKey] = [];
      } catch (err) {
        directStageError = String(err);
      } finally {
        directSending = false;
        rerenderPreservingScroll();
      }
    };

    directInput?.addEventListener("input", () => {
      directDrafts[activeDraftKey] = directInput.value;
    });
    directInput?.addEventListener("dragover", (e) => {
      e.preventDefault();
    });
    directInput?.addEventListener("drop", (e) => {
      if (e.dataTransfer?.files?.length) {
        e.preventDefault();
        void appendDirectFiles(e.dataTransfer.files);
      }
    });
    directInput?.addEventListener("paste", (e) => {
      const cd = e.clipboardData;
      if (!cd) return;
      const pasted: File[] = [];
      if (cd.files?.length) {
        pasted.push(...Array.from(cd.files));
      } else if (cd.items?.length) {
        for (const item of Array.from(cd.items)) {
          if (item.kind === "file") {
            const f = item.getAsFile();
            if (f) pasted.push(f);
          }
        }
      }
      if (pasted.length > 0 && (activeDirectPid === "hark" || activeDirectPid === "muse")) {
        e.preventDefault();
        void appendDirectFiles(pasted);
      }
    });
    directInput?.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey && !isImeComposingKeyEvent(e)) {
        e.preventDefault();
        void submitDirect();
      }
    });
    document.querySelector("#direct-send-btn")?.addEventListener("click", () => {
      void submitDirect();
    });
    document.querySelector("#direct-new-topic-btn")?.addEventListener("click", () => {
      void runDirectStageAction(async () => {
        snapshot = await invoke<ManagerSnapshot>("clear_direct_chat", {
          providerId: activeDirectPid,
          uuid: activeDirectUuid,
        });
      });
    });
  }

  const activeHarkUuid =
    provider.id === "hark" && state.activeAccount?.providerId === "hark"
      ? state.activeAccount.uuid
      : null;

  if (activeHarkUuid) {
    const runHarkStageAction = async (fn: () => Promise<void>) => {
      if (harkStageBusy) return;
      harkStageBusy = true;
      harkStageError = "";
      rerenderPreservingScroll();
      try {
        await fn();
      } catch (err) {
        harkStageError = String(err);
      } finally {
        harkStageBusy = false;
        rerenderPreservingScroll();
      }
    };

    document.querySelector("#hark-reopen-browser-btn")?.addEventListener("click", () => {
      void runHarkStageAction(async () => {
        snapshot = await invoke<ManagerSnapshot>("reopen_hark_browser_login", {
          uuid: activeHarkUuid,
        });
      });
    });

    document.querySelector("#hark-cancel-waiting-btn")?.addEventListener("click", () => {
      void runHarkStageAction(async () => {
        snapshot = await invoke<ManagerSnapshot>("cancel_hark_browser_waiting", {
          uuid: activeHarkUuid,
        });
      });
    });
  }

  document.querySelector("#dismiss-notice-btn")?.addEventListener("click", async () => {
    if (localNotice !== null) {
      localNotice = null;
      if (localNoticeTimer !== null) {
        window.clearTimeout(localNoticeTimer);
        localNoticeTimer = null;
      }
      render();
      return;
    }
    await callCommand("dismiss_notice");
  });

  const toastEl = document.querySelector("#download-toast");
  if (toastEl) {
    toastEl.addEventListener("mouseenter", () => {
      clearDownloadToastTimer();
    });
    toastEl.addEventListener("mouseleave", () => {
      scheduleDownloadToastDismiss();
    });
  }
  document.querySelector<HTMLButtonElement>("#download-reveal-btn")?.addEventListener("click", async (ev) => {
    const rawId = (ev.currentTarget as HTMLButtonElement).dataset.downloadId;
    const downloadId = rawId ? Number(rawId) : NaN;
    if (!Number.isFinite(downloadId)) return;
    try {
      await invoke<void>("reveal_downloaded_file", { downloadId });
    } catch (err) {
      if (snapshot) {
        snapshot = { ...snapshot, notice: String(err) };
        rerenderPreservingScroll();
      }
    }
  });
  document.querySelector("#download-close-btn")?.addEventListener("click", () => {
    clearDownloadToastTimer();
    downloadToast = null;
    rerenderPreservingScroll();
  });

  document.querySelector("#check-update-btn")?.addEventListener("click", async () => {
    if (modal.kind !== "none") return;
    await setModal({ kind: "update" });
    const stale =
      !updateState.result ||
      (!updateState.result.hasUpdate && Date.now() - updateState.lastCheckedAt > 5 * 60 * 1000);
    if (stale && !updateState.checking && !updateState.installing) {
      await runCheckForUpdates(false);
    }
  });

  document.querySelector("#update-recheck-btn")?.addEventListener("click", async () => {
    await runCheckForUpdates(false);
  });

  document.querySelector("#update-install-btn")?.addEventListener("click", async () => {
    await runDownloadAndInstall();
  });

  document.querySelector("#update-open-page-btn")?.addEventListener("click", async () => {
    const pageUrl = updateState.result?.releasePageUrl;
    if (!pageUrl) return;
    try {
      await invoke("open_external_url", { url: pageUrl });
    } catch (err) {
      updateState.error = String(err);
      rerenderPreservingScroll();
    }
  });

  document.querySelectorAll<HTMLElement>("[data-resolve-uuid]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const uuid = btn.dataset.resolveUuid;
      const keepProviderId = btn.dataset.resolveProvider;
      if (uuid && keepProviderId) {
        await callCommand("resolve_uuid_conflict", { keepProviderId, uuid });
      }
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-copy-cookie-uuid]").forEach((button) => {
    let feedbackTimer: number | undefined;
    button.addEventListener("click", async (event) => {
      event.stopPropagation();
      const uuid = button.dataset.copyCookieUuid;
      if (!uuid) return;
      const targetPid = resolveElementProviderId(button, provider.id);
      const copyKey = `${targetPid}:${uuid}`;
      if (copyingCookies.has(copyKey)) return;
      copyingCookies.add(copyKey);
      window.clearTimeout(feedbackTimer);
      button.classList.remove("copied");
      button.dataset.copyLabel = "复制中…";
      try {
        await invoke<void>("copy_account_cookie", { providerId: targetPid, uuid });
        button.dataset.copyLabel = "已复制 Cookie";
        button.classList.add("copied");
        feedbackTimer = window.setTimeout(() => {
          button.classList.remove("copied");
          button.dataset.copyLabel = "复制 Cookie";
        }, 1800);
      } catch (err) {
        button.dataset.copyLabel = "复制 Cookie";
        if (snapshot) {
          snapshot = { ...snapshot, notice: String(err) };
          rerenderPreservingScroll();
        }
      } finally {
        copyingCookies.delete(copyKey);
      }
    });
  });

  document.querySelectorAll<HTMLElement>("[data-reload-uuid]").forEach((btn) => {
    btn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      const uuid = btn.dataset.reloadUuid;
      if (!uuid) return;
      const targetPid = resolveElementProviderId(btn, provider.id);
      const isActive =
        snapshot?.activeAccount?.providerId === targetPid &&
        snapshot?.activeAccount?.uuid === uuid;
      const optimistic = isActive ? { providerId: targetPid, uuid } : null;
      await callCommand("reload_account", { providerId: targetPid, uuid }, optimistic);
    });
  });


  document.querySelectorAll<HTMLElement>("[data-hidden-browser-uuid]").forEach((btn) => {
    btn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      const uuid = btn.dataset.hiddenBrowserUuid;
      if (!uuid) return;
      showLocalNotice("正在隐藏打开浏览器…");
      render();
      try {
        const message = await invoke<string>("open_hidden_external_browser", {
          providerId: "muse",
          uuid,
        });
        showLocalNotice(message);
      } catch (err) {
        showLocalNotice(`隐藏打开浏览器失败：${String(err)}`);
      }
      render();
    });
  });


  document.querySelectorAll<HTMLElement>("[data-close-hidden-browser-uuid]").forEach((btn) => {
    btn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      const uuid = btn.dataset.closeHiddenBrowserUuid;
      if (!uuid) return;
      showLocalNotice("正在关闭隐藏浏览器…");
      render();
      try {
        const message = await invoke<string>("close_hidden_external_browser", { providerId: "muse", uuid });
        showLocalNotice(message);
      } catch (err) {
        showLocalNotice(`关闭隐藏浏览器失败：${String(err)}`);
      }
      render();
    });
  });

  document.querySelectorAll<HTMLElement>("[data-external-browser-uuid]").forEach((btn) => {
    btn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      const uuid = btn.dataset.externalBrowserUuid;
      const targetPid = resolveElementProviderId(btn, provider.id);
      const acc = state.accounts.find((a) => a.providerId === targetPid && a.uuid === uuid);
      // 渲染已限定 Muse + Windows，这里再核一次，免得旧 DOM 误触发。
      if (acc && acc.providerId === "muse" && state.platform === "windows") {
        await setModal({ kind: "external-browser", account: acc });
      }
    });
  });

  document.querySelectorAll<HTMLElement>("[data-relogin-uuid]").forEach((btn) => {
    btn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      const uuid = btn.dataset.reloginUuid;
      if (!uuid) return;
      const targetPid = resolveElementProviderId(btn, provider.id);
      const acc = state.accounts.find((a) => a.providerId === targetPid && a.uuid === uuid);
      if (!acc) return;
      // 清理不可逆：先确认弹窗，确认后后端探活拦截（上游 v0.9.14）。
      await setModal({ kind: "clear-confirm", account: acc, stage: "confirm" });
    });
  });

  document.querySelectorAll<HTMLElement>("[data-rename-uuid]").forEach((btn) => {
    btn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      const uuid = btn.dataset.renameUuid;
      const targetPid = resolveElementProviderId(btn, provider.id);
      const acc = state.accounts.find((a) => a.providerId === targetPid && a.uuid === uuid);
      if (acc) {
        await setModal({
          kind: "rename",
          account: acc,
          draft: acc.autoAlias ? "" : acc.alias,
          proxyDraft: acc.proxyUrl ?? "",
          timezoneDraft: acc.timezone ?? "",
          cookieDraft: "",
          lightweightChat: Boolean(acc.lightweightChat),
        });
      }
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-toggle-lightweight-uuid]").forEach((btn) => {
    btn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      const uuid = btn.dataset.toggleLightweightUuid;
      if (!uuid) return;
      const targetPid = resolveElementProviderId(btn, provider.id);
      const enabled = btn.dataset.lightweightEnabled !== "1";
      directStageError = "";
      await callCommand("set_account_lightweight_chat", {
        providerId: targetPid,
        uuid,
        enabled,
      });
    });
  });

  document.querySelectorAll<HTMLElement>("[data-remove-uuid]").forEach((btn) => {
    btn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      const uuid = btn.dataset.removeUuid;
      const targetPid = resolveElementProviderId(btn, provider.id);
      const acc = state.accounts.find((a) => a.providerId === targetPid && a.uuid === uuid);
      if (acc) {
        await setModal({ kind: "remove", account: acc });
      }
    });
  });

  document.querySelectorAll<HTMLElement>(".row-ops").forEach((ops) => {
    ops.addEventListener("click", (ev) => {
      ev.stopPropagation();
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-move-uuid]").forEach((btn) => {
    btn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      if (modal.kind !== "none" || state.conflicts.length > 0) return;
      const uuid = btn.dataset.moveUuid;
      const dir = btn.dataset.moveDir;
      if (!uuid || (dir !== "up" && dir !== "down")) return;
      const ordered = state.accounts
        .filter((a) => a.providerId === provider.id)
        .map((a) => a.uuid);
      const idx = ordered.indexOf(uuid);
      if (idx === -1) return;
      const targetIdx = dir === "up" ? idx - 1 : idx + 1;
      if (targetIdx < 0 || targetIdx >= ordered.length) return;
      [ordered[idx], ordered[targetIdx]] = [ordered[targetIdx], ordered[idx]];
      await callCommand("reorder_accounts", {
        providerId: provider.id,
        orderedUuids: ordered,
      });
    });
  });

  document.querySelectorAll<HTMLElement>("[data-switch-uuid]").forEach((row) => {
    row.addEventListener("dragstart", (ev) => {
      if (isMobilePlatform(state.platform) || modal.kind !== "none" || state.conflicts.length > 0 || busy) {
        ev.preventDefault();
        return;
      }
      const uuid = row.dataset.switchUuid;
      if (!uuid) {
        ev.preventDefault();
        return;
      }
      draggingAccountUuid = uuid;
      if (ev.dataTransfer) {
        ev.dataTransfer.effectAllowed = "move";
        ev.dataTransfer.setData("text/plain", uuid);
      }
      requestAnimationFrame(() => row.classList.add("dragging"));
    });

    row.addEventListener("dragover", (ev) => {
      if (!draggingAccountUuid) return;
      const targetUuid = row.dataset.switchUuid;
      if (!targetUuid || targetUuid === draggingAccountUuid) return;
      ev.preventDefault();
      if (ev.dataTransfer) {
        ev.dataTransfer.dropEffect = "move";
      }
      const rect = row.getBoundingClientRect();
      const insertBefore = ev.clientY < rect.top + rect.height / 2;
      row.classList.toggle("drag-over-top", insertBefore);
      row.classList.toggle("drag-over-bottom", !insertBefore);
    });

    row.addEventListener("dragleave", (ev) => {
      if (row.contains(ev.relatedTarget as Node | null)) return;
      row.classList.remove("drag-over-top", "drag-over-bottom");
    });

    row.addEventListener("drop", async (ev) => {
      if (!draggingAccountUuid) return;
      ev.preventDefault();
      ev.stopPropagation();
      const srcUuid = draggingAccountUuid;
      const targetUuid = row.dataset.switchUuid;
      const insertBefore = row.classList.contains("drag-over-top");
      row.classList.remove("drag-over-top", "drag-over-bottom");
      if (!targetUuid || targetUuid === srcUuid) return;
      const ordered = state.accounts
        .filter((a) => a.providerId === provider.id)
        .map((a) => a.uuid);
      const fromIdx = ordered.indexOf(srcUuid);
      if (fromIdx === -1) return;
      ordered.splice(fromIdx, 1);
      const toIdx = ordered.indexOf(targetUuid);
      if (toIdx === -1) return;
      ordered.splice(insertBefore ? toIdx : toIdx + 1, 0, srcUuid);
      draggingAccountUuid = null;
      await callCommand("reorder_accounts", {
        providerId: provider.id,
        orderedUuids: ordered,
      });
    });

    row.addEventListener("dragend", () => {
      draggingAccountUuid = null;
      document
        .querySelectorAll<HTMLElement>(".account-row.dragging, .account-row.drag-over-top, .account-row.drag-over-bottom")
        .forEach((el) => {
          el.classList.remove("dragging", "drag-over-top", "drag-over-bottom");
        });
    });

    let hoverPrewarmTimer: number | undefined;
    const cancelHoverPrewarm = () => {
      if (hoverPrewarmTimer !== undefined) {
        window.clearTimeout(hoverPrewarmTimer);
        hoverPrewarmTimer = undefined;
      }
    };
    row.addEventListener("pointerenter", () => {
      const uuid = row.dataset.switchUuid;
      if (!uuid || isMobilePlatform(state.platform)) return;
      const targetPid = resolveElementProviderId(row, provider.id);
      cancelHoverPrewarm();
      hoverPrewarmTimer = window.setTimeout(() => {
        hoverPrewarmTimer = undefined;
        const cur = snapshot;
        if (!cur || busy || modal.kind !== "none" || cur.conflicts.length > 0) return;
        if (cur.activeAccount?.providerId === targetPid && cur.activeAccount?.uuid === uuid) return;
        if (cur.warmAccounts.some((k) => k.providerId === targetPid && k.uuid === uuid)) return;
        const acc = cur.accounts.find((a) => a.providerId === targetPid && a.uuid === uuid);
        // 休眠记录无入口，悬停永不预热。
        if (!acc || acc.lightweightChat || isDormantProviderId(cur, acc.providerId)) return;
        // 裸 invoke：不占 busy、不触发渲染；后端再查上限/并发/同代理隔离。
        void invoke("prewarm_account", { providerId: targetPid, uuid }).catch(() => {});
      }, 260);
    });
    row.addEventListener("pointerleave", cancelHoverPrewarm);
    row.addEventListener("pointerdown", cancelHoverPrewarm);

    row.addEventListener("click", async () => {
      const uuid = row.dataset.switchUuid;
      if (!uuid) return;
      const targetPid = resolveElementProviderId(row, provider.id);
      await openAccountSession(targetPid, uuid);
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-shortcut-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (modal.kind !== "settings" || modal.saving) return;
      modal.globalShortcut = btn.dataset.shortcutPreset ?? "";
      modal.error = undefined;
      render();
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-timezone-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if ((modal.kind !== "add" && modal.kind !== "rename") || modal.saving) return;
      modal.timezoneDraft = btn.dataset.timezonePreset ?? "";
      modal.error = undefined;
      render();
    });
  });

  document.querySelector("#proxy-test-btn")?.addEventListener("click", async () => {
    const currentModal = modal;
    if (currentModal.kind !== "add" && currentModal.kind !== "rename") return;
    if (currentModal.saving || currentModal.proxyTesting) return;
    const pid =
      currentModal.kind === "add" ? currentModal.providerId : currentModal.account.providerId;
    currentModal.proxyTesting = true;
    currentModal.proxyTestResult = null;
    currentModal.error = undefined;
    render();
    try {
      const res = await invoke<ProxyTestResult>("test_account_proxy", {
        providerId: pid,
        proxyUrl: currentModal.proxyDraft.trim(),
        uuid: currentModal.kind === "rename" ? currentModal.account.uuid : null,
      });
      if (modal === currentModal) {
        currentModal.proxyTestResult = res;
      }
    } catch (err) {
      if (modal === currentModal) {
        currentModal.error = String(err);
      }
    } finally {
      currentModal.proxyTesting = false;
      if (modal === currentModal) {
        render();
      }
    }
  });

  document.querySelector("#modal-avatar-upload-btn")?.addEventListener("click", () => {
    if (modal.kind !== "rename" || modal.saving || modal.customAvatarBusy) return;
    document.querySelector<HTMLInputElement>("#modal-avatar-file-input")?.click();
  });

  document
    .querySelector<HTMLInputElement>("#modal-avatar-file-input")
    ?.addEventListener("change", async (ev) => {
      const input = ev.currentTarget as HTMLInputElement;
      const file = input.files?.[0];
      input.value = "";
      if (!file) return;
      const currentModal = modal;
      if (currentModal.kind !== "rename" || currentModal.saving || currentModal.customAvatarBusy) {
        return;
      }
      const isMuse = currentModal.account.providerId === "muse";
      const resolvedMime = await resolveFileMime(file);
      const isImage = ["image/png", "image/jpeg", "image/webp"].includes(resolvedMime);
      const isMp4 = isMuse && resolvedMime === "video/mp4";
      if (!isImage && !isMp4) {
        currentModal.error = isMuse
          ? "仅支持 PNG / JPG / WebP 图片或 MP4 动态头像"
          : "仅支持 PNG / JPG / WebP 图片";
        render();
        return;
      }
      if (isMp4 && file.size > MAX_MP4_AVATAR_BYTES) {
        currentModal.error = "MP4 动态头像不能超过 3MB";
        render();
        return;
      }
      if (isImage && file.size > 10 * 1024 * 1024) {
        currentModal.error = "图片太大了（超过 10MB）";
        render();
        return;
      }
      currentModal.customAvatarBusy = true;
      currentModal.error = undefined;
      render();
      try {
        const dataUrl = isMp4
          ? await readMp4AvatarToDataUrl(file)
          : await downscaleAvatarImageToDataUrl(file);
        if (modal === currentModal) {
          currentModal.customAvatarDraft = dataUrl;
        }
      } catch (err) {
        if (modal === currentModal) {
          currentModal.error = err instanceof Error ? err.message : String(err);
        }
      } finally {
        if (modal === currentModal) {
          currentModal.customAvatarBusy = false;
          render();
        }
      }
    });

  document.querySelector("#modal-avatar-reset-btn")?.addEventListener("click", () => {
    if (modal.kind !== "rename" || modal.saving || modal.customAvatarBusy) return;
    modal.customAvatarDraft = "";
    modal.error = undefined;
    render();
  });

  document.querySelector("#modal-still-avatar-upload-btn")?.addEventListener("click", () => {
    if (modal.kind !== "rename" || modal.saving || modal.customStillAvatarBusy) return;
    document.querySelector<HTMLInputElement>("#modal-still-avatar-file-input")?.click();
  });

  document
    .querySelector<HTMLInputElement>("#modal-still-avatar-file-input")
    ?.addEventListener("change", async (ev) => {
      const input = ev.currentTarget as HTMLInputElement;
      const file = input.files?.[0];
      input.value = "";
      if (!file) return;
      const currentModal = modal;
      if (currentModal.kind !== "rename" || currentModal.saving || currentModal.customStillAvatarBusy) {
        return;
      }
      const resolvedMime = await resolveFileMime(file);
      const isImage = ["image/png", "image/jpeg", "image/webp"].includes(resolvedMime);
      const isVideo = resolvedMime.startsWith("video/");
      if (!isImage && !isVideo) {
        currentModal.error = "静态头像仅支持 PNG / JPG / WebP 图片，或 MP4 / WebM 视频（自动取首帧）";
        render();
        return;
      }
      if (isImage && file.size > 10 * 1024 * 1024) {
        currentModal.error = "图片太大了（超过 10MB）";
        render();
        return;
      }
      if (isVideo && file.size > 50 * 1024 * 1024) {
        currentModal.error = "视频太大了（超过 50MB），取首帧请换个小一点的文件";
        render();
        return;
      }
      currentModal.customStillAvatarBusy = true;
      currentModal.error = undefined;
      render();
      try {
        const dataUrl = isVideo
          ? await extractVideoFirstFrameToDataUrl(file)
          : await downscaleAvatarImageToDataUrl(file);
        if (modal === currentModal) {
          currentModal.customStillAvatarDraft = dataUrl;
        }
      } catch (err) {
        if (modal === currentModal) {
          currentModal.error = err instanceof Error ? err.message : String(err);
        }
      } finally {
        if (modal === currentModal) {
          currentModal.customStillAvatarBusy = false;
          render();
        }
      }
    });

  document.querySelector("#modal-still-avatar-reset-btn")?.addEventListener("click", () => {
    if (modal.kind !== "rename" || modal.saving || modal.customStillAvatarBusy) return;
    modal.customStillAvatarDraft = "";
    modal.error = undefined;
    render();
  });

  document.querySelector("#modal-clear-data-btn")?.addEventListener("click", async () => {
    const currentModal = modal;
    if (currentModal.kind !== "rename" || currentModal.saving) return;
    if (!currentModal.confirmClear) {
      currentModal.confirmClear = true;
      render();
      return;
    }
    currentModal.error = undefined;
    currentModal.saving = true;
    render();
    const { result, error } = await runClearAccountData(
      currentModal.account.providerId,
      currentModal.account.uuid,
      Boolean(currentModal.clearStillValid)
    );
    currentModal.saving = false;
    if (modal !== currentModal) return;
    if (result === "cleared") {
      await setModal({ kind: "none" });
    } else if (result === "still-valid") {
      // 探活拦截：按钮切「仍然强制清理」逃生口，文案说明原因。
      currentModal.clearStillValid = true;
      currentModal.error = error;
      render();
    } else {
      currentModal.confirmClear = false;
      currentModal.clearStillValid = false;
      currentModal.error = error;
      render();
    }
  });

  document.querySelector<HTMLInputElement>("#modal-tray-checkbox")?.addEventListener("change", (ev) => {
    if (modal.kind === "settings") {
      modal.minimizeToTray = (ev.currentTarget as HTMLInputElement).checked;
    }
  });

  document.querySelector<HTMLInputElement>("#modal-auto-approve-checkbox")?.addEventListener("change", (ev) => {
    if (modal.kind === "settings") {
      modal.autoApprove = (ev.currentTarget as HTMLInputElement).checked;
    }
  });

  document.querySelector<HTMLInputElement>("#modal-isolate-proxy-checkbox")?.addEventListener("change", (ev) => {
    if (modal.kind === "settings") {
      modal.isolateSameProxyKeepAlive = (ev.currentTarget as HTMLInputElement).checked;
    }
  });
  document.querySelector<HTMLInputElement>("#modal-account-hotkeys-checkbox")?.addEventListener("change", (ev) => {
    if (modal.kind === "settings") {
      modal.accountHotkeysEnabled = (ev.currentTarget as HTMLInputElement).checked;
    }
  });
  document.querySelector<HTMLInputElement>("#modal-protocol-transport-checkbox")?.addEventListener("change", (ev) => {
    if (modal.kind === "settings") {
      modal.enableProtocolTransport = (ev.currentTarget as HTMLInputElement).checked;
    }
  });
  document.querySelector<HTMLInputElement>("#modal-bridge-enabled-checkbox")?.addEventListener("change", (ev) => {
    if (modal.kind === "settings") {
      modal.bridgeEnabled = (ev.currentTarget as HTMLInputElement).checked;
      render();
    }
  });
  document.querySelector<HTMLInputElement>("#modal-bridge-port-input")?.addEventListener("input", (ev) => {
    if (modal.kind === "settings") {
      const parsed = Number.parseInt((ev.currentTarget as HTMLInputElement).value, 10);
      modal.bridgePort = Number.isFinite(parsed)
        ? Math.min(65535, Math.max(1024, parsed))
        : 17865;
    }
  });
  document.querySelector<HTMLInputElement>("#modal-bridge-steps-input")?.addEventListener("input", (ev) => {
    if (modal.kind === "settings") {
      const parsed = Number.parseInt((ev.currentTarget as HTMLInputElement).value, 10);
      modal.bridgeMaxSteps = Number.isFinite(parsed)
        ? Math.min(30, Math.max(1, parsed))
        : 12;
    }
  });
  document.querySelector<HTMLInputElement>("#modal-bridge-approval-checkbox")?.addEventListener("change", (ev) => {
    if (modal.kind === "settings") {
      modal.bridgeRequireApproval = (ev.currentTarget as HTMLInputElement).checked;
    }
  });
  document.querySelector("#modal-bridge-apply-btn")?.addEventListener("click", () => {
    void applyBridgeConfig(false);
  });
  document.querySelector("#modal-bridge-regen-token-btn")?.addEventListener("click", () => {
    void applyBridgeConfig(true);
  });
  document.querySelector("#modal-bridge-copy-token-btn")?.addEventListener("click", async () => {
    const token = snapshot?.settings.browserBridge?.token ?? "";
    if (!token) return;
    try {
      await navigator.clipboard.writeText(token);
      if (snapshot) snapshot.notice = "配对密钥已复制";
      render();
    } catch {
      if (modal.kind === "settings") {
        modal.error = "复制失败，请手动选中密钥复制";
        render();
      }
    }
  });
  document.querySelector("#modal-bridge-open-ext-btn")?.addEventListener("click", async () => {
    if (modal.kind !== "settings" || modal.bridgeBusy) return;
    modal.bridgeBusy = true;
    render();
    try {
      const dir = await invoke<string>("open_browser_extension_dir");
      await navigator.clipboard.writeText(dir);
      if (snapshot) {
        snapshot.notice = `已定位 browser-extension 文件夹（路径已复制，可直接拖进 Chrome 扩展页）：${dir}`;
      }
    } catch (err) {
      if (modal.kind === "settings") {
        modal.error = String(err);
      }
    } finally {
      if (modal.kind === "settings") {
        modal.bridgeBusy = false;
      }
      render();
    }
  });
  document.querySelector("#modal-bridge-copy-chrome-url-btn")?.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText("chrome://extensions");
      if (snapshot) snapshot.notice = "已复制 chrome://extensions，在 Chrome/Edge 地址栏粘贴打开";
      render();
    } catch {
      if (modal.kind === "settings") {
        modal.error = "复制失败，请手动输入 chrome://extensions";
        render();
      }
    }
  });
  document.querySelector<HTMLInputElement>("#modal-max-warm-input")?.addEventListener("input", (ev) => {
    if (modal.kind === "settings") {
      const parsed = Number.parseInt((ev.currentTarget as HTMLInputElement).value, 10);
      modal.maxWarmDesktopViews = Number.isFinite(parsed)
        ? Math.min(24, Math.max(2, parsed))
        : 10;
    }
  });
  document.querySelector<HTMLInputElement>("#modal-idle-reclaim-input")?.addEventListener("input", (ev) => {
    if (modal.kind === "settings") {
      const parsed = Number.parseInt((ev.currentTarget as HTMLInputElement).value, 10);
      modal.idleReclaimMins = Number.isFinite(parsed)
        ? Math.min(180, Math.max(0, parsed))
        : 10;
    }
  });
  document.querySelector<HTMLInputElement>("#modal-page-state-log-checkbox")?.addEventListener("change", async (ev) => {
    const currentModal = modal;
    if (currentModal.kind !== "settings" || currentModal.saving || currentModal.pageStateLogBusy) return;
    const enabled = (ev.currentTarget as HTMLInputElement).checked;
    currentModal.error = undefined;
    currentModal.pageStateLogHint = undefined;
    currentModal.pageStateLogConfirmClear = false;
    // 即时生效，不等弹窗「保存」；失败（含全局 busy 早退）时重渲染把勾选还原成 snapshot 的真实值，
    // 错误信息由 callCommand 白名单写进本弹窗。
    const ok = await callCommand("set_muse_page_state_log_enabled", { enabled });
    if (!ok && modal === currentModal) {
      rerenderPreservingScroll();
    }
  });
  document.querySelector("#modal-page-state-log-copy-btn")?.addEventListener("click", async () => {
    const currentModal = modal;
    if (currentModal.kind !== "settings" || currentModal.saving || currentModal.pageStateLogBusy) return;
    currentModal.error = undefined;
    currentModal.pageStateLogHint = undefined;
    currentModal.pageStateLogConfirmClear = false;
    currentModal.pageStateLogBusy = true;
    rerenderPreservingScroll();
    try {
      const res = await invoke<MusePageStateLogExport>("get_muse_page_state_log_recent");
      if (modal !== currentModal) return;
      if (res.entryCount === 0 || !res.text) {
        // 无记录时不碰剪贴板，免得把用户原来复制的内容冲掉
        currentModal.pageStateLogHint = "暂无记录";
      } else {
        try {
          await navigator.clipboard.writeText(res.text);
        } catch {
          if (modal === currentModal) {
            currentModal.error = "复制失败，请重试";
          }
          return;
        }
        if (modal === currentModal) {
          currentModal.pageStateLogHint = res.truncated
            ? `已复制最近 ${res.entryCount} 条记录（记录较多，更早的已截断）`
            : `已复制最近 ${res.entryCount} 条记录`;
        }
      }
    } catch (err) {
      if (modal === currentModal) {
        currentModal.error = String(err);
      }
    } finally {
      if (modal === currentModal) {
        currentModal.pageStateLogBusy = false;
        rerenderPreservingScroll();
      }
    }
  });
  document.querySelector("#modal-page-state-log-clear-btn")?.addEventListener("click", async () => {
    const currentModal = modal;
    if (currentModal.kind !== "settings" || currentModal.saving || currentModal.pageStateLogBusy) return;
    if (!currentModal.pageStateLogConfirmClear) {
      currentModal.pageStateLogConfirmClear = true;
      currentModal.pageStateLogHint = undefined;
      rerenderPreservingScroll();
      return;
    }
    currentModal.error = undefined;
    currentModal.pageStateLogBusy = true;
    rerenderPreservingScroll();
    try {
      const res = await invoke<{ removedCount: number }>("clear_muse_page_state_log");
      if (modal === currentModal) {
        currentModal.pageStateLogHint = `已清空 ${res.removedCount} 条`;
      }
    } catch (err) {
      if (modal === currentModal) {
        currentModal.error = String(err);
      }
    } finally {
      if (modal === currentModal) {
        currentModal.pageStateLogBusy = false;
        currentModal.pageStateLogConfirmClear = false;
        rerenderPreservingScroll();
      }
    }
  });
  document.querySelector<HTMLInputElement>("#modal-proto-capture-checkbox")?.addEventListener("change", async (ev) => {
    const enabled = (ev.currentTarget as HTMLInputElement).checked;
    await callCommand("set_protocol_capture_enabled", { enabled });
  });
  document.querySelector("#modal-export-proto-capture-btn")?.addEventListener("click", async () => {
    if (modal.kind !== "settings" || modal.saving) return;
    modal.saving = true;
    modal.error = undefined;
    render();
    try {
      const res = await invoke<{
        filename: string;
        savedPath: string | null;
        appDataPath: string;
        entryCount: number;
        scriptHintCount: number;
      }>("export_protocol_capture");
      if (snapshot) {
        snapshot.notice = `已导出抓包（${res.entryCount} 条请求/帧，${res.scriptHintCount} 条脚本线索）：${res.savedPath || res.appDataPath}`;
      }
      await setModal({ kind: "none" });
    } catch (err) {
      if (modal.kind === "settings") {
        modal.error = String(err);
      }
    } finally {
      if (modal.kind === "settings") {
        modal.saving = false;
        render();
      }
    }
  });

  document.querySelector<HTMLInputElement>("#modal-sync-interval-input")?.addEventListener("input", (ev) => {
    if (modal.kind === "settings") {
      const parsed = Number.parseInt((ev.currentTarget as HTMLInputElement).value, 10);
      modal.silentSyncIntervalMins = Number.isFinite(parsed)
        ? Math.min(120, Math.max(0, parsed))
        : 0;
    }
  });

  document.querySelectorAll<HTMLElement>("[data-sync-interval-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (modal.kind !== "settings" || modal.saving) return;
      const parsed = Number.parseInt(btn.dataset.syncIntervalPreset ?? "15", 10);
      modal.silentSyncIntervalMins = Number.isFinite(parsed)
        ? Math.min(120, Math.max(0, parsed))
        : 15;
      const input = document.querySelector<HTMLInputElement>("#modal-sync-interval-input");
      if (input) input.value = String(modal.silentSyncIntervalMins);
    });
  });

  document.querySelector<HTMLTextAreaElement>("#modal-cookie-import-input")?.addEventListener("input", (ev) => {
    if (modal.kind === "add" || modal.kind === "rename") {
      modal.cookieDraft = (ev.currentTarget as HTMLTextAreaElement).value;
      if (modal.error) {
        modal.error = undefined;
        document.querySelector("#modal-error-box")?.remove();
      }
    }
  });

  document.querySelector("#modal-import-cookie-btn")?.addEventListener("click", async () => {
    const currentModal = modal;
    if (currentModal.kind !== "rename" || currentModal.saving || currentModal.cookieImporting) return;
    const raw = (currentModal.cookieDraft ?? "").trim();
    if (!raw) {
      currentModal.error = "请先粘贴要导入的 Cookie 内容";
      render();
      return;
    }
    currentModal.error = undefined;
    currentModal.saving = true;
    currentModal.cookieImporting = true;
    render();
    let imported = false;
    try {
      imported = await callCommand("import_account_cookies", {
        providerId: currentModal.account.providerId,
        uuid: currentModal.account.uuid,
        rawCookies: raw,
      });
    } finally {
      currentModal.saving = false;
      currentModal.cookieImporting = false;
      if (modal === currentModal && !imported) {
        render();
      }
    }
    if (imported && modal === currentModal) {
      await setModal({ kind: "none" });
    }
  });

  document.querySelectorAll<HTMLButtonElement>("[data-toggle-group-member]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (modal.kind !== "group" || modal.saving) return;
      const pid = btn.dataset.memberProvider;
      const uuid = btn.dataset.memberUuid;
      if (!pid || !uuid) return;
      const idx = modal.selectedMembers.findIndex(
        (m) => m.providerId === pid && m.uuid === uuid
      );
      let nowChecked = false;
      if (idx >= 0) {
        modal.selectedMembers.splice(idx, 1);
        nowChecked = false;
      } else {
        if (modal.selectedMembers.length >= 30) {
          modal.error = "单个群聊最多支持 30 个成员";
          rerenderPreservingScroll();
          return;
        }
        modal.selectedMembers.push({ providerId: pid, uuid });
        nowChecked = true;
      }
      modal.error = undefined;
      btn.classList.toggle("selected", nowChecked);
      const checkBoxEl = btn.querySelector<HTMLElement>(".group-check-box");
      if (checkBoxEl) {
        checkBoxEl.textContent = nowChecked ? "✓" : "";
      }
      const hintEl = document.querySelector<HTMLElement>("#modal-group-hint");
      if (hintEl) {
        const extCount = (state.externalAgents ?? []).length;
        const eligibleCount =
          state.accounts.filter((a) => isAccountGroupEligible(state, a)).length + extCount;
        const ineligibleCount =
          state.accounts.filter((a) => !isDormantProviderId(state, a.providerId)).length +
          extCount -
          eligibleCount;
        hintEl.textContent = formatGroupPickerHint(
          eligibleCount,
          ineligibleCount,
          modal.selectedMembers.length,
          true
        );
      }
      const confirmBtn = document.querySelector<HTMLButtonElement>("#modal-confirm-btn");
      if (confirmBtn) {
        confirmBtn.disabled =
          modal.selectedMembers.filter((m) => !isDormantProviderId(state, m.providerId))
            .length === 0;
      }
      document.querySelector("#modal-error-box")?.remove();
    });
  });

  const commitKnowledgeSkillDraft = (
    kModal: Extract<ModalMode, { kind: "group-knowledge" }>
  ): boolean => {
    const name = kModal.skillNameDraft.trim();
    const desc = kModal.skillDescDraft.trim();
    const content = kModal.skillContentDraft.trim();
    if (!name || !content) {
      kModal.error = !name ? "请填写技能名称" : "请填写技能指令内容";
      return false;
    }
    if (kModal.editingSkillId) {
      const idx = kModal.skillsDraft.findIndex((s) => s.id === kModal.editingSkillId);
      if (idx >= 0) {
        kModal.skillsDraft[idx] = {
          ...kModal.skillsDraft[idx],
          name,
          description: desc,
          content,
        };
      }
    } else {
      if (kModal.skillsDraft.length >= 30) {
        kModal.error = "单个群聊最多支持 30 个共享技能";
        return false;
      }
      kModal.skillsDraft.push({
        id: `skill_${Date.now()}_${kModal.skillsDraft.length}`,
        name,
        description: desc,
        content,
        enabled: true,
      });
    }
    kModal.skillNameDraft = "";
    kModal.skillDescDraft = "";
    kModal.skillContentDraft = "";
    kModal.editingSkillId = null;
    kModal.error = undefined;
    return true;
  };

  document.querySelectorAll<HTMLButtonElement>("[data-knowledge-tab]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (modal.kind !== "group-knowledge" || modal.saving) return;
      const nextTab = btn.dataset.knowledgeTab as
        | "context"
        | "skills"
        | "roles"
        | "adapters"
        | undefined;
      if (nextTab && modal.tab !== nextTab) {
        modal.tab = nextTab;
        modal.error = undefined;
        render();
        if (nextTab === "adapters" && !modal.adaptersLoaded) {
          const currentModal = modal;
          try {
            const snap = await invoke<SiteAdaptersSnapshot>("get_site_adapters");
            if (modal === currentModal) {
              currentModal.adaptersSnap = snap;
              currentModal.adaptersJsonDraft = snap.overrideJson ?? "";
              currentModal.adaptersLoaded = true;
              render();
            }
          } catch (err) {
            if (modal === currentModal) {
              currentModal.error = String(err);
              currentModal.adaptersLoaded = true;
              render();
            }
          }
        }
      }
    });
  });

  const contextInputEl = document.querySelector<HTMLTextAreaElement>("#modal-group-context-input");
  contextInputEl?.addEventListener("input", () => {
    if (modal.kind !== "group-knowledge") return;
    modal.contextDraft = contextInputEl.value;
    const countEl = document.querySelector<HTMLElement>("#modal-group-context-count");
    if (countEl) {
      countEl.textContent = String(contextInputEl.value.length);
    }
    if (modal.error) {
      modal.error = undefined;
      document.querySelector("#modal-error-box")?.remove();
    }
  });

  document.querySelectorAll<HTMLButtonElement>("[data-add-skill-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (modal.kind !== "group-knowledge" || modal.saving) return;
      const idx = Number(btn.dataset.addSkillPreset ?? "-1");
      const preset = GROUP_SKILL_PRESETS[idx];
      if (!preset) return;
      if (modal.skillsDraft.some((s) => s.name === preset.name)) return;
      if (modal.skillsDraft.length >= 30) {
        modal.error = "单个群聊最多支持 30 个共享技能";
        render();
        return;
      }
      modal.skillsDraft.push({
        id: `skill_${Date.now()}_${idx}`,
        name: preset.name,
        description: preset.description,
        content: preset.content,
        enabled: true,
      });
      modal.error = undefined;
      render();
    });
  });

  document.querySelectorAll<HTMLInputElement>("[data-toggle-skill-id]").forEach((cb) => {
    cb.addEventListener("change", () => {
      if (modal.kind !== "group-knowledge" || modal.saving) return;
      const sid = cb.dataset.toggleSkillId;
      const target = modal.skillsDraft.find((s) => s.id === sid);
      if (target) {
        target.enabled = cb.checked;
        modal.error = undefined;
        render();
      }
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-edit-skill-id]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (modal.kind !== "group-knowledge" || modal.saving) return;
      const sid = btn.dataset.editSkillId;
      const target = modal.skillsDraft.find((s) => s.id === sid);
      if (!target) return;
      modal.editingSkillId = target.id;
      modal.skillNameDraft = target.name;
      modal.skillDescDraft = target.description;
      modal.skillContentDraft = target.content;
      modal.error = undefined;
      render();
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-delete-skill-id]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (modal.kind !== "group-knowledge" || modal.saving) return;
      const sid = btn.dataset.deleteSkillId;
      modal.skillsDraft = modal.skillsDraft.filter((s) => s.id !== sid);
      if (modal.editingSkillId === sid) {
        modal.editingSkillId = null;
        modal.skillNameDraft = "";
        modal.skillDescDraft = "";
        modal.skillContentDraft = "";
      }
      modal.error = undefined;
      render();
    });
  });

  document
    .querySelectorAll<HTMLInputElement | HTMLTextAreaElement>(
      "#modal-skill-name-input, #modal-skill-desc-input, #modal-skill-content-input"
    )
    .forEach((el) => {
      el.addEventListener("input", () => {
        if (modal.kind !== "group-knowledge") return;
        if (el.id === "modal-skill-name-input") modal.skillNameDraft = el.value;
        else if (el.id === "modal-skill-desc-input") modal.skillDescDraft = el.value;
        else modal.skillContentDraft = el.value;
        if (modal.error) {
          modal.error = undefined;
          document.querySelector("#modal-error-box")?.remove();
        }
      });
    });

  document.querySelector("#modal-skill-save-btn")?.addEventListener("click", () => {
    if (modal.kind !== "group-knowledge" || modal.saving) return;
    commitKnowledgeSkillDraft(modal);
    render();
  });

  document.querySelector("#modal-skill-cancel-edit-btn")?.addEventListener("click", () => {
    if (modal.kind !== "group-knowledge" || modal.saving) return;
    modal.editingSkillId = null;
    modal.skillNameDraft = "";
    modal.skillDescDraft = "";
    modal.skillContentDraft = "";
    modal.error = undefined;
    render();
  });

  document.querySelectorAll<HTMLInputElement>("[data-role-provider]").forEach((input) => {
    input.addEventListener("input", () => {
      if (modal.kind !== "group-knowledge") return;
      const pid = input.dataset.roleProvider;
      const uuid = input.dataset.roleUuid;
      if (!pid || !uuid) return;
      const key: AccountKey = { providerId: pid, uuid };
      const existing = modal.rolesDraft.find((r) => sameAccountKey(r.member, key));
      if (existing) {
        existing.role = input.value;
      } else {
        modal.rolesDraft.push({ member: key, role: input.value });
      }
      if (modal.error) {
        modal.error = undefined;
        document.querySelector("#modal-error-box")?.remove();
      }
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-reset-thread-provider]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (modal.kind !== "group-knowledge" || modal.saving) return;
      const providerId = btn.dataset.resetThreadProvider;
      const uuid = btn.dataset.resetThreadUuid;
      if (!providerId || !uuid) return;
      const currentModal = modal;
      currentModal.saving = true;
      currentModal.error = undefined;
      render();
      try {
        await callCommand("reset_group_thread_binding", {
          groupId: currentModal.group.id,
          member: { providerId, uuid },
        });
      } finally {
        currentModal.saving = false;
        render();
      }
    });
  });

  const adaptersJsonEl = document.querySelector<HTMLTextAreaElement>("#modal-adapters-json-input");
  adaptersJsonEl?.addEventListener("input", () => {
    if (modal.kind !== "group-knowledge") return;
    modal.adaptersJsonDraft = adaptersJsonEl.value;
    if (modal.error) {
      modal.error = undefined;
      document.querySelector("#modal-error-box")?.remove();
    }
  });

  document.querySelector("#modal-adapters-reset-btn")?.addEventListener("click", async () => {
    if (modal.kind !== "group-knowledge" || modal.saving) return;
    const currentModal = modal;
    currentModal.saving = true;
    currentModal.error = undefined;
    render();
    try {
      const snap = await invoke<SiteAdaptersSnapshot>("reset_site_adapter_overrides");
      if (modal === currentModal) {
        currentModal.adaptersSnap = snap;
        currentModal.adaptersJsonDraft = snap.overrideJson ?? "";
      }
    } catch (err) {
      if (modal === currentModal) {
        currentModal.error = String(err);
      }
    } finally {
      currentModal.saving = false;
      render();
    }
  });

  document.querySelectorAll<HTMLButtonElement>("[data-ext-kind]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (modal.kind !== "external-agents" || modal.saving) return;
      const nextKind = btn.dataset.extKind as ExternalAgentKind | undefined;
      if (nextKind && modal.formKind !== nextKind) {
        modal.formKind = nextKind;
        modal.error = undefined;
        render();
      }
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-ext-preset-idx]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (modal.kind !== "external-agents" || modal.saving) return;
      const idx = Number(btn.dataset.extPresetIdx ?? "-1");
      const preset = EXTERNAL_AGENT_PRESETS[idx];
      if (!preset) return;
      modal.formKind = preset.kind;
      modal.nameDraft = preset.name;
      modal.baseUrlDraft = preset.baseUrl ?? "";
      modal.modelDraft = preset.model ?? "";
      modal.commandDraft = preset.command ?? "";
      modal.argsDraft = preset.args ?? "";
      modal.error = undefined;
      render();
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-ext-direct-id]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (modal.kind !== "external-agents" || modal.saving) return;
      const eid = btn.dataset.extDirectId;
      const ext = (state.externalAgents ?? []).find((a) => a.id === eid);
      if (!ext) return;
      const pid: ProviderId = ext.kind === "openai_api" ? "api" : "cli";
      directStageError = "";
      viewMode = "provider";
      await setModal({ kind: "none" });
      const ok = await callCommand("switch_account", { providerId: pid, uuid: ext.id }, null);
      if (ok && isMobilePlatform(state.platform)) {
        await setModal({ kind: "direct-chat", providerId: pid, uuid: ext.id });
      }
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-edit-ext-id]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (modal.kind !== "external-agents" || modal.saving) return;
      const eid = btn.dataset.editExtId;
      const ext = (state.externalAgents ?? []).find((a) => a.id === eid);
      if (!ext) return;
      modal.editingId = ext.id;
      modal.formKind = ext.kind;
      modal.nameDraft = ext.name;
      modal.baseUrlDraft = ext.baseUrl;
      modal.apiKeyDraft = ext.apiKey;
      modal.modelDraft = ext.model;
      modal.commandDraft = ext.command;
      modal.argsDraft = ext.args.join(" ");
      modal.workdirDraft = ext.workdir ?? "";
      modal.error = undefined;
      render();
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-delete-ext-id]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (modal.kind !== "external-agents" || modal.saving) return;
      const eid = btn.dataset.deleteExtId;
      if (!eid) return;
      const currentModal = modal;
      currentModal.saving = true;
      currentModal.error = undefined;
      render();
      try {
        const deleted = await callCommand("delete_external_agent", { id: eid });
        if (deleted && modal === currentModal && currentModal.editingId === eid) {
          currentModal.editingId = null;
          currentModal.nameDraft = "";
          currentModal.baseUrlDraft = "";
          currentModal.apiKeyDraft = "";
          currentModal.modelDraft = "";
          currentModal.commandDraft = "";
          currentModal.argsDraft = "";
          currentModal.workdirDraft = "";
        }
      } finally {
        currentModal.saving = false;
        render();
      }
    });
  });

  document.querySelector("#ext-agent-cancel-edit-btn")?.addEventListener("click", () => {
    if (modal.kind !== "external-agents" || modal.saving) return;
    modal.editingId = null;
    modal.nameDraft = "";
    modal.baseUrlDraft = "";
    modal.apiKeyDraft = "";
    modal.modelDraft = "";
    modal.commandDraft = "";
    modal.argsDraft = "";
    modal.workdirDraft = "";
    modal.error = undefined;
    render();
  });

  document
    .querySelector<HTMLInputElement>("#modal-lightweight-toggle")
    ?.addEventListener("change", (ev) => {
      if (modal.kind !== "rename") return;
      modal.lightweightChat = (ev.target as HTMLInputElement).checked;
    });

  document
    .querySelectorAll<HTMLInputElement>(
      "#ext-agent-name-input, #ext-agent-url-input, #ext-agent-key-input, #ext-agent-model-input, #ext-agent-cmd-input, #ext-agent-args-input, #ext-agent-workdir-input"
    )
    .forEach((input) => {
      input.addEventListener("input", () => {
        if (modal.kind !== "external-agents") return;
        if (input.id === "ext-agent-name-input") modal.nameDraft = input.value;
        else if (input.id === "ext-agent-url-input") modal.baseUrlDraft = input.value;
        else if (input.id === "ext-agent-key-input") modal.apiKeyDraft = input.value;
        else if (input.id === "ext-agent-model-input") modal.modelDraft = input.value;
        else if (input.id === "ext-agent-cmd-input") modal.commandDraft = input.value;
        else if (input.id === "ext-agent-args-input") modal.argsDraft = input.value;
        else if (input.id === "ext-agent-workdir-input") modal.workdirDraft = input.value;
        if (modal.error) {
          modal.error = undefined;
          document.querySelector("#modal-error-box")?.remove();
        }
      });
    });

  document.querySelector("#ext-agent-save-btn")?.addEventListener("click", async () => {
    if (modal.kind !== "external-agents" || modal.saving) return;
    const currentModal = modal;
    currentModal.saving = true;
    currentModal.error = undefined;
    render();
    try {
      const args = currentModal.argsDraft.trim()
        ? currentModal.argsDraft.trim().split(/\s+/)
        : [];
      const saved = await callCommand("upsert_external_agent", {
        id: currentModal.editingId,
        kind: currentModal.formKind,
        name: currentModal.nameDraft.trim(),
        baseUrl: currentModal.baseUrlDraft.trim(),
        apiKey: currentModal.apiKeyDraft.trim(),
        model: currentModal.modelDraft.trim(),
        command: currentModal.commandDraft.trim(),
        args,
        workdir: currentModal.workdirDraft.trim() || null,
      });
      if (saved && modal === currentModal) {
        currentModal.editingId = null;
        currentModal.nameDraft = "";
        currentModal.baseUrlDraft = "";
        currentModal.apiKeyDraft = "";
        currentModal.modelDraft = "";
        currentModal.commandDraft = "";
        currentModal.argsDraft = "";
        currentModal.workdirDraft = "";
      }
    } finally {
      currentModal.saving = false;
      render();
    }
  });

  document
    .querySelectorAll<HTMLInputElement>(
      "#modal-alias-input, #modal-proxy-input, #modal-timezone-input, #modal-shortcut-input, #modal-group-name-input"
    )
    .forEach((input) => {
      input.addEventListener("input", () => {
        if (modal.kind === "add" || modal.kind === "rename") {
          if (input.id === "modal-proxy-input") {
            modal.proxyDraft = input.value;
            modal.proxyTestResult = null;
            document.querySelector("#proxy-test-result")?.remove();
          } else if (input.id === "modal-timezone-input") {
            modal.timezoneDraft = input.value;
          } else {
            modal.draft = input.value;
          }
          if (modal.error) {
            modal.error = undefined;
            document.querySelector("#modal-error-box")?.remove();
          }
        } else if (modal.kind === "group") {
          modal.nameDraft = input.value;
          if (modal.error) {
            modal.error = undefined;
            document.querySelector("#modal-error-box")?.remove();
          }
        } else if (modal.kind === "settings") {
          modal.globalShortcut = input.value;
          if (modal.error) {
            modal.error = undefined;
            document.querySelector("#modal-error-box")?.remove();
          }
        }
      });
      input.addEventListener("keydown", async (ev) => {
        if (ev.key === "Enter" && !isImeComposingKeyEvent(ev)) {
          ev.preventDefault();
          document.querySelector<HTMLButtonElement>("#modal-confirm-btn")?.click();
        } else if (ev.key === "Escape") {
          if (
            (modal.kind === "add" ||
              modal.kind === "rename" ||
              modal.kind === "group" ||
              modal.kind === "settings") &&
            modal.saving
          ) {
            return;
          }
          ev.preventDefault();
          ev.stopPropagation();
          await setModal({ kind: "none" });
        }
      });
    });

  document.querySelector("#modal-cancel-btn")?.addEventListener("click", async () => {
    if (modal.kind === "update" && updateState.installing) return;
    if (
      modal.kind === "sync" &&
      (modal.lanShareBusy ||
        modal.lanPullBusy ||
        modal.lanScanBusy ||
        modal.fileExportBusy ||
        modal.fileImportBusy)
    ) {
      return;
    }
    if (
      (modal.kind === "add" ||
        modal.kind === "rename" ||
        modal.kind === "group" ||
        modal.kind === "group-knowledge" ||
        modal.kind === "external-agents" ||
        modal.kind === "external-browser" ||
        modal.kind === "settings") &&
      modal.saving
    ) {
      return;
    }
    await setModal({ kind: "none" });
  });

  document.querySelector("#modal-confirm-btn")?.addEventListener("click", async () => {
    const currentModal = modal;
    if (currentModal.kind === "add" || currentModal.kind === "rename") {
      if (currentModal.saving) return;
      const supportsProxy = supportsAccountProxy(state.platform);
      const alias = currentModal.draft.trim();
      const proxyUrl = supportsProxy ? currentModal.proxyDraft.trim() : undefined;
      const timezone = currentModal.timezoneDraft.trim();
      currentModal.error = undefined;
      currentModal.saving = true;
      render();
      let saved = false;
      try {
        const rawCookies = (currentModal.cookieDraft ?? "").trim();
        saved = currentModal.kind === "add"
          ? await callCommand("add_account", {
            providerId: currentModal.providerId,
            alias,
            proxyUrl,
            timezone,
            rawCookies: rawCookies || undefined,
          })
          : await callCommand("rename_account", {
            providerId: currentModal.account.providerId,
            uuid: currentModal.account.uuid,
            alias,
            proxyUrl,
            timezone,
            // undefined = 未动（不传），"" = 恢复默认，data URL = 新头像
            customAvatarUrl: currentModal.customAvatarDraft ?? undefined,
            customStillAvatarUrl: currentModal.customStillAvatarDraft ?? undefined,
          });
        if (
          saved &&
          currentModal.kind === "rename" &&
          (currentModal.account.providerId === "hark" ||
            currentModal.account.providerId === "muse") &&
          Boolean(currentModal.lightweightChat) !== Boolean(currentModal.account.lightweightChat)
        ) {
          saved = await callCommand("set_account_lightweight_chat", {
            providerId: currentModal.account.providerId,
            uuid: currentModal.account.uuid,
            enabled: Boolean(currentModal.lightweightChat),
          });
        }
      } finally {
        currentModal.saving = false;
        if (modal === currentModal && !saved) {
          render();
        }
      }
      if (saved && modal === currentModal) {
        await setModal({ kind: "none" });
      }
    } else if (currentModal.kind === "settings") {
      if (currentModal.saving) return;
      currentModal.error = undefined;
      currentModal.saving = true;
      render();
      let saved = false;
      try {
        saved = await callCommand("update_app_settings", {
          minimizeToTray: currentModal.minimizeToTray,
          globalShortcut: currentModal.globalShortcut.trim(),
          autoApprove: currentModal.autoApprove,
          isolateSameProxyKeepAlive: currentModal.isolateSameProxyKeepAlive,
          silentSyncIntervalMins: currentModal.silentSyncIntervalMins,
          enableProtocolTransport: currentModal.enableProtocolTransport,
          maxWarmDesktopViews: currentModal.maxWarmDesktopViews,
          idleReclaimMins: currentModal.idleReclaimMins,
          accountHotkeysEnabled: currentModal.accountHotkeysEnabled,
        });
        if (saved) {
          const savedBridge = state.settings.browserBridge;
          const bridgePort = Math.min(
            65535,
            Math.max(1024, Math.floor(currentModal.bridgePort) || 17865)
          );
          const bridgeSteps = Math.min(
            30,
            Math.max(1, Math.floor(currentModal.bridgeMaxSteps) || 12)
          );
          const bridgeChanged =
            (savedBridge?.enabled ?? false) !== currentModal.bridgeEnabled ||
            (savedBridge?.port ?? 17865) !== bridgePort ||
            (savedBridge?.maxAgentSteps ?? 12) !== bridgeSteps ||
            (savedBridge?.requireApprovalForSensitive ?? true) !==
              currentModal.bridgeRequireApproval;
          if (bridgeChanged) {
            try {
              const res = await invoke<BrowserBridgeUpdateResponse>(
                "update_browser_bridge_config",
                {
                  enabled: currentModal.bridgeEnabled,
                  port: bridgePort,
                  maxAgentSteps: bridgeSteps,
                  requireApprovalForSensitive: currentModal.bridgeRequireApproval,
                  regenerateToken: false,
                }
              );
              snapshot = res.snapshot;
              syncViewModeFromSnapshot(snapshot);
              if (modal === currentModal) {
                currentModal.bridgeStatus = res.status;
              }
            } catch (err) {
              saved = false;
              if (modal === currentModal) {
                currentModal.error = String(err);
              } else if (snapshot) {
                snapshot = { ...snapshot, notice: String(err) };
              }
            }
          }
        }
      } finally {
        currentModal.saving = false;
        if (modal === currentModal && !saved) {
          render();
        }
      }
      if (saved && modal === currentModal) {
        await setModal({ kind: "none" });
      }
    } else if (currentModal.kind === "group") {
      if (currentModal.saving) return;
      currentModal.error = undefined;
      currentModal.saving = true;
      render();
      let saved = false;
      try {
        if (currentModal.group) {
          saved = await callCommand("update_group_chat", {
            groupId: currentModal.group.id,
            name: currentModal.nameDraft.trim(),
            members: currentModal.selectedMembers,
          });
        } else {
          viewMode = "groups";
          saved = await callCommand("create_group_chat", {
            name: currentModal.nameDraft.trim(),
            members: currentModal.selectedMembers,
          });
        }
      } finally {
        currentModal.saving = false;
        if (modal === currentModal && !saved) {
          render();
        }
      }
      if (saved && modal === currentModal) {
        await setModal({ kind: "none" });
      }
    } else if (currentModal.kind === "group-knowledge") {
      if (currentModal.saving) return;
      if (currentModal.tab === "adapters") {
        currentModal.saving = true;
        currentModal.error = undefined;
        render();
        let saved = false;
        try {
          const snap = await invoke<SiteAdaptersSnapshot>("save_site_adapter_overrides", {
            rawJson: currentModal.adaptersJsonDraft,
          });
          if (modal === currentModal) {
            currentModal.adaptersSnap = snap;
            currentModal.adaptersJsonDraft = snap.overrideJson ?? "";
            saved = true;
          }
        } catch (err) {
          if (modal === currentModal) {
            currentModal.error = String(err);
          }
        } finally {
          currentModal.saving = false;
          if (modal === currentModal && !saved) {
            render();
          }
        }
        if (saved && modal === currentModal) {
          await setModal({ kind: "none" });
        }
        return;
      }
      if (currentModal.skillNameDraft.trim() || currentModal.skillContentDraft.trim()) {
        if (!commitKnowledgeSkillDraft(currentModal)) {
          render();
          return;
        }
      }
      currentModal.saving = true;
      currentModal.error = undefined;
      render();
      let saved = false;
      try {
        saved = await callCommand("update_group_knowledge", {
          groupId: currentModal.group.id,
          sharedContext: currentModal.contextDraft.trim(),
          sharedSkills: currentModal.skillsDraft,
          memberRoles: currentModal.rolesDraft
            .map((r) => ({ member: r.member, role: r.role.trim() }))
            .filter((r) => r.role.length > 0),
        });
      } finally {
        currentModal.saving = false;
        if (modal === currentModal && !saved) {
          render();
        }
      }
      if (saved && modal === currentModal) {
        await setModal({ kind: "none" });
      }
    } else if (currentModal.kind === "delete-group") {
      await setModal({ kind: "none" });
      await callCommand("delete_group_chat", { groupId: currentModal.group.id });
    } else if (currentModal.kind === "proxy-pool") {
      if (currentModal.saving) return;
      const lines = currentModal.proxiesDraft
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      const backupLines = currentModal.backupProxiesDraft
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      currentModal.error = undefined;
      currentModal.saving = true;
      render();
      let saved = false;
      try {
        saved = await callCommand("save_proxy_pool", {
          id: currentModal.poolId,
          name: currentModal.nameDraft.trim(),
          rawProxies: lines,
          rawBackupProxies: backupLines,
          timezone: currentModal.timezoneDraft.trim() || null,
          accountKeys: currentModal.selectedAccounts,
        });
      } finally {
        currentModal.saving = false;
        if (modal === currentModal && !saved) {
          render();
        }
      }
      if (saved && modal === currentModal) {
        await setModal({ kind: "none" });
        void refreshProxyHealth(provider.id, true);
      }
    } else if (currentModal.kind === "external-browser") {
      if (currentModal.saving) return;
      currentModal.error = undefined;
      currentModal.saving = true;
      render();
      try {
        const result = await invoke<ExternalBrowserOpenResult>(
          "open_account_external_browser",
          {
            providerId: currentModal.account.providerId,
            uuid: currentModal.account.uuid,
            restart: Boolean(currentModal.stale),
          }
        );
        currentModal.saving = false;
        if (result.status === "stale") {
          // 旧配置仍在生效：弹窗切 stale 视图选先不重启/重启，
          // 此时后端没关内页、旧浏览器已置前。
          if (modal === currentModal) {
            currentModal.stale = {
              message: result.message,
              browserName: result.browserName,
            };
            render();
          }
        } else {
          if (modal === currentModal) {
            await setModal({ kind: "none" });
          }
          if (snapshot) {
            snapshot = { ...snapshot, notice: result.message };
            rerenderPreservingScroll();
          }
        }
      } catch (err) {
        currentModal.saving = false;
        if (modal === currentModal) {
          currentModal.error = String(err);
          render();
        } else if (snapshot) {
          snapshot = { ...snapshot, notice: String(err) };
          rerenderPreservingScroll();
        }
      }
    } else if (currentModal.kind === "clear-confirm") {
      if (currentModal.saving) return;
      currentModal.saving = true;
      currentModal.error = undefined;
      render();
      const { result, error } = await runClearAccountData(
        currentModal.account.providerId,
        currentModal.account.uuid,
        currentModal.stage === "still-valid"
      );
      if (modal !== currentModal) return;
      currentModal.saving = false;
      if (result === "cleared") {
        await setModal({ kind: "none" });
      } else if (result === "still-valid") {
        currentModal.stage = "still-valid";
        render();
      } else {
        currentModal.error = error;
        render();
      }
    } else if (currentModal.kind === "remove") {
      await setModal({ kind: "none" });
      await callCommand("remove_account", {
        providerId: currentModal.account.providerId,
        uuid: currentModal.account.uuid,
      });
    }
  });

  bindChatMessageScrollTracking();
}

function groupModalVisualSignature(s: ManagerSnapshot): string {
  return JSON.stringify({
    selectedProviderId: s.selectedProviderId,
    activeGroupId: s.activeGroupId,
    notice: s.notice,
    conflicts: s.conflicts,
    providers: s.providers.map((p) => [p.id, p.enabled, p.shortName]),
    accounts: s.accounts.map((a) => [
      a.providerId,
      a.uuid,
      a.alias,
      a.authState,
      a.avatarUrl,
      a.customAvatarUrl,
      a.customStillAvatarUrl ? `${a.customStillAvatarUrl.length}:${a.customStillAvatarUrl.slice(-16)}` : null,
      a.cookieExpiresAtMs,
      a.cookieSessionOnly,
    ]),
    accountErrors: s.accountErrors,
    externalAgents: (s.externalAgents ?? []).map((e) => [
      e.id,
      e.kind,
      e.name,
      e.model,
      e.command,
    ]),
    groupChats: s.groupChats.map((g) => {
      const lastMsg = g.messages[g.messages.length - 1];
      return [
        g.id,
        g.name,
        g.members.length,
        g.messages.length,
        lastMsg ? [lastMsg.id, lastMsg.status, lastMsg.content.length] : null,
      ];
    }),
  });
}

async function bootstrap(): Promise<void> {
  document.addEventListener(
    "compositionstart",
    () => {
      imeComposing = true;
    },
    true
  );
  const finishComposition = (): void => {
    if (!imeComposing) return;
    imeComposing = false;
    lastCompositionEndMs = Date.now();
    if (pendingRenderAfterComposition) {
      pendingRenderAfterComposition = false;
      // 上游用 queueMicrotask；这里延到下一任务，确保 compositionend 后
      // 的最终 input 事件先把草稿写回 groupDrafts/directDrafts，再重渲染。
      window.setTimeout(() => {
        if (imeComposing) {
          pendingRenderAfterComposition = true;
          return;
        }
        // hybrid 的 render() 只恢复聊天区滚动，列表滚动靠 save/restore 包一层。
        rerenderPreservingScroll();
      }, 0);
    }
  };
  document.addEventListener("compositionend", finishComposition, true);
  document.addEventListener("focusout", finishComposition, true);
  // 上游 v0.9.9：compositionend 丢失时 imeComposing 卡死，后续按键若
  // 已不在组合中（isComposing=false 且非 229/Process），说明组合早已
  // 结束，主动 finish 恢复渲染。finishComposition 会记 lastCompositionEndMs，
  // 本次 Enter 仍被 isImeComposingKeyEvent 的 120ms 窗口挡住，不会误发。
  document.addEventListener(
    "keydown",
    (ev) => {
      if (imeComposing && !ev.isComposing && ev.keyCode !== 229 && ev.key !== "Process") {
        finishComposition();
      }
    },
    true
  );

  await listen<ManagerSnapshot>("manager-state-changed", (event) => {
    const prevSnapshot = snapshot;
    const nextSnapshot = event.payload;
    if (imeComposing) {
      const ae = document.activeElement;
      if (!ae || (ae.tagName !== "INPUT" && ae.tagName !== "TEXTAREA")) {
        imeComposing = false;
        pendingRenderAfterComposition = false;
      }
    }
    if (
      modal.kind === "group" &&
      !modal.saving &&
      prevSnapshot &&
      groupModalVisualSignature(prevSnapshot) === groupModalVisualSignature(nextSnapshot)
    ) {
      snapshot = nextSnapshot;
      syncViewModeFromSnapshot(snapshot);
      if (snapshot.activeAccount || !snapshot.switchingAccount) {
        optimisticSwitching = null;
      }
      return;
    }
    if (imeComposing) {
      // 组合中只收快照不重渲染；compositionend/focusout 时补渲染。
      // 上游另有「群聊输入聚焦时只换消息区」的局部重渲染，需抽
      // renderGroupMessagesHtml 等重构，本轮不搬（组合期流式文字会
      // 暂停刷新，选完词即追上）。
      snapshot = nextSnapshot;
      syncViewModeFromSnapshot(snapshot);
      if (snapshot.activeAccount || !snapshot.switchingAccount) {
        optimisticSwitching = null;
      }
      pendingRenderAfterComposition = true;
      return;
    }
    if (!snapshotRenderQueued && snapshotCoalesceTimer === null) {
      saveScrollPosition();
    }
    snapshot = nextSnapshot;
    syncViewModeFromSnapshot(snapshot);
    if (snapshot.activeAccount || !snapshot.switchingAccount) {
      optimisticSwitching = null;
    }
    // 同帧多次回推只渲染最后一份；群聊进行中合并到 120ms，
    // modal/notice/审批卡/切账号立即 flush。
    scheduleSnapshotRender(
      groupChatInProgress(nextSnapshot) &&
        !snapshotNeedsImmediateRender(prevSnapshot, nextSnapshot)
    );
  });

  await listen<DownloadNoticeEvent>("download-event", (event) => {
    downloadToast = event.payload;
    clearDownloadToastTimer();
    rerenderPreservingScroll();
    scheduleDownloadToastDismiss();
  });

  await listen<UpdateProgressEvent>("update-progress", (event) => {
    const evt = event.payload;
    updateState.progress = evt;
    if (evt.stage === "error") {
      updateState.error = evt.message;
    }
    if (modal.kind !== "update") {
      return;
    }
    const barEl = document.querySelector<HTMLElement>("#update-progress-bar");
    const textEl = document.querySelector<HTMLElement>("#update-progress-text");
    const pctEl = document.querySelector<HTMLElement>("#update-progress-pct");
    if (barEl && textEl && pctEl && lastRenderedUpdateStage === evt.stage && evt.stage !== "error") {
      textEl.textContent = evt.message;
      pctEl.textContent = formatProgressSummary(evt);
      if (evt.percent === null) {
        barEl.classList.add("indeterminate");
        barEl.style.width = "";
      } else {
        barEl.classList.remove("indeterminate");
        barEl.style.width = `${Math.max(0, Math.min(100, evt.percent))}%`;
      }
      return;
    }
    lastRenderedUpdateStage = evt.stage;
    rerenderPreservingScroll();
  });

  // 上游 v0.9.10 可编辑元素焦点守卫：右侧账号页抢走 Win32 键盘
  // 焦点时，点管理页输入框 DOM 里看似聚焦却打不了字。点击可编辑
  // 元素（200ms 节流）请后端把原生焦点送回 manager，回来后若
  // activeElement 不是该元素再补一次 focus({preventScroll})。
  let lastEditableFocusInvokeMs = 0;
  document.addEventListener(
    "pointerdown",
    (ev) => {
      // v0.9.11：document 已有焦点时不请后端，避免焦点抖动。
      if (document.hasFocus()) return;
      const target = ev.target as HTMLElement | null;
      const editable = target?.closest<HTMLElement>(
        "input, textarea, [contenteditable]"
      );
      if (!editable) return;
      const now = Date.now();
      if (now - lastEditableFocusInvokeMs < 200) return;
      lastEditableFocusInvokeMs = now;
      void invoke("focus_manager_webview")
        .then(() => {
          if (document.hasFocus() && document.activeElement !== editable && editable.isConnected) {
            editable.focus({ preventScroll: true });
          }
        })
        .catch(() => {});
    },
    true
  );

  document.addEventListener("click", (ev) => {
    const target = ev.target as HTMLElement | null;
    const anchor = target?.closest<HTMLAnchorElement>("a.md-link[href], a.group-media-file[href], a.group-media-img-link[href]");
    if (!anchor) return;
    const href = anchor.getAttribute("href") ?? "";
    if (/^https?:\/\//i.test(href)) {
      ev.preventDefault();
      void invoke("open_external_url", { url: href });
    }
  });

  window.addEventListener("keydown", async (ev) => {
    if (modal.kind !== "none") {
      if (
        ev.key === "Escape" &&
        !(modal.kind === "add" && modal.saving) &&
        !(modal.kind === "rename" && modal.saving) &&
        !(modal.kind === "group" && modal.saving) &&
        !(modal.kind === "group-knowledge" && modal.saving) &&
        !(modal.kind === "external-agents" && modal.saving) &&
        !(modal.kind === "external-browser" && modal.saving) &&
        !(modal.kind === "settings" && modal.saving) &&
        !(modal.kind === "proxy-pool" && modal.saving) &&
        !(modal.kind === "account-proxy-node" && modal.saving) &&
        !(
          modal.kind === "sync" &&
          (modal.lanShareBusy ||
            modal.lanPullBusy ||
            modal.lanScanBusy ||
            modal.fileExportBusy ||
            modal.fileImportBusy)
        ) &&
        !(modal.kind === "update" && updateState.installing)
      ) {
        ev.preventDefault();
        await setModal({ kind: "none" });
      }
      return;
    }
    if (splitPickerOpen && ev.key === "Escape") {
      ev.preventDefault();
      setSplitPickerOpen(false);
      rerenderPreservingScroll();
      return;
    }
    const target = ev.target as HTMLElement | null;
    if (
      target &&
      (target.tagName === "INPUT" ||
        target.tagName === "TEXTAREA" ||
        target.isContentEditable)
    ) {
      return;
    }
    if (snapshot?.settings.accountHotkeysEnabled === false) return;
    if ((ev.metaKey || ev.ctrlKey) && !ev.shiftKey && !ev.altKey) {
      const digit = parseInt(ev.key, 10);
      if (!isNaN(digit) && digit >= 1 && digit <= 9) {
        ev.preventDefault();
        if (!snapshot) return;
        const providerAccounts = snapshot.accounts.filter(
          (a) => a.providerId === snapshot!.selectedProviderId
        );
        const targetAcc = providerAccounts[digit - 1];
        if (targetAcc && !isSameKey(snapshot.activeAccount, targetAcc)) {
          const alreadyWarm = snapshot.warmAccounts.some(
            (k) =>
              k.providerId === targetAcc.providerId && k.uuid === targetAcc.uuid
          );
          await callCommand(
            "switch_account",
            { providerId: targetAcc.providerId, uuid: targetAcc.uuid },
            alreadyWarm ? null : { providerId: targetAcc.providerId, uuid: targetAcc.uuid }
          );
        }
        return;
      }
      if (
        ev.key === "ArrowUp" ||
        ev.key === "ArrowDown" ||
        ev.key === "[" ||
        ev.key === "]"
      ) {
        ev.preventDefault();
        if (!snapshot) return;
        const providerAccounts = snapshot.accounts.filter(
          (a) => a.providerId === snapshot!.selectedProviderId
        );
        if (providerAccounts.length <= 1) return;
        const curIdx = providerAccounts.findIndex((a) =>
          isSameKey(snapshot!.activeAccount, a)
        );
        const delta = ev.key === "ArrowUp" || ev.key === "[" ? -1 : 1;
        const nextIdx =
          (curIdx + delta + providerAccounts.length) % providerAccounts.length;
        const targetAcc = providerAccounts[nextIdx];
        if (targetAcc && !isSameKey(snapshot.activeAccount, targetAcc)) {
          const alreadyWarm = snapshot.warmAccounts.some(
            (k) =>
              k.providerId === targetAcc.providerId && k.uuid === targetAcc.uuid
          );
          await callCommand(
            "switch_account",
            { providerId: targetAcc.providerId, uuid: targetAcc.uuid },
            alreadyWarm ? null : { providerId: targetAcc.providerId, uuid: targetAcc.uuid }
          );
        }
      }
    }
  });

  snapshot = await invoke<ManagerSnapshot>("get_manager_state");
  syncViewModeFromSnapshot(snapshot);
  render();
  void syncDesktopLeftPaneWidthToBackend(true);
  if (!isMobilePlatform(snapshot.platform)) {
    pushSplitRatioToBackend(desktopSplitRatio, true);
  }
  let lastDesktopDrawerEligible = canShowDesktopDrawer();
  window.addEventListener("resize", () => {
    if (!snapshot || isMobilePlatform(snapshot.platform)) return;
    const nextEligible = canShowDesktopDrawer();
    if (nextEligible !== lastDesktopDrawerEligible) {
      lastDesktopDrawerEligible = nextEligible;
      rerenderPreservingScroll();
    }
  });
  void refreshProxyHealth(snapshot.selectedProviderId);
  setTimeout(() => {
    void runCheckForUpdates(true);
  }, 3000);
  window.setInterval(() => {
    void maybeAutoCheckForUpdates();
  }, 30 * 60 * 1000);
  window.addEventListener("focus", () => {
    void maybeAutoCheckForUpdates();
  });
  window.addEventListener("online", () => {
    void maybeAutoCheckForUpdates();
  });
  document.addEventListener("visibilitychange", () => {
    document.querySelectorAll<HTMLVideoElement>("video.avatar-video").forEach((video) => {
      syncAvatarVideoPlayback(video);
    });
    if (document.visibilityState === "visible") {
      void maybeAutoCheckForUpdates();
    }
  });
}

void bootstrap();
