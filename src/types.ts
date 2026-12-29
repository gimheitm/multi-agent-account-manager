export type ProviderId = string;
export type AuthState = "unknown" | "authenticated" | "logged_out";
export type ThemeMode = "system" | "light" | "dark";

export interface AccountKey {
  providerId: ProviderId;
  uuid: string;
}

export interface ProviderInfo {
  id: ProviderId;
  name: string;
  shortName: string;
  enabled: boolean;
  statusText: string;
  entryUrl: string;
  homepageUrl: string;
  callbackOrigins: string[];
  verifiedMethods: string[];
}

export interface WebDavConfig {
  url: string;
  username: string;
  password: string;
  filename: string;
  autoSyncEnabled?: boolean;
  syncPassphrase?: string;
  autoPullIntervalMins?: number;
  autoIncludeProxy?: boolean;
  lastSyncAtMs?: number;
  lastRemoteExportedAtMs?: number;
  lastSyncStatus?: string;
}

export interface BrowserBridgeConfig {
  enabled: boolean;
  port: number;
  token: string;
  maxAgentSteps: number;
  requireApprovalForSensitive: boolean;
}

export interface BrowserBridgeStatus {
  supported: boolean;
  enabled: boolean;
  running: boolean;
  port: number;
  connectedClients: number;
  lastError: string | null;
  extensionDir: string | null;
}

export interface BrowserBridgeUpdateResponse {
  snapshot: ManagerSnapshot;
  status: BrowserBridgeStatus;
}

export interface AppSettings {
  minimizeToTray: boolean;
  globalShortcut: string;
  autoApprove: boolean;
  isolateSameProxyKeepAlive: boolean;
  silentSyncIntervalMins: number;
  enableProtocolTransport?: boolean;
  browserBridge?: BrowserBridgeConfig;
  maxWarmDesktopViews?: number;
  // 保活上限一次性迁移标记（后端写，前端不改）
  maxWarmLimitMigrated?: boolean;
  idleReclaimMins?: number;
  accountHotkeysEnabled?: boolean;
  // Muse 页面状态观测日志（本机排查用）；缺省按开启处理
  musePageStateLogEnabled?: boolean;
  webdav?: WebDavConfig;
}

export interface MusePageStateLogExport {
  text: string;
  entryCount: number;
  truncated: boolean;
  oldestAtMs: number | null;
  newestAtMs: number | null;
}

export interface ProxyTestResult {
  ok: boolean;
  latencyMs: number;
  statusCode: number | null;
  targetHost: string;
  usedProxy: boolean;
  message: string;
  exitIp?: string | null;
  exitLocation?: string | null;
}

export interface QuotaDetail {
  planLabel: string;
  planValue: string;
  planSubtext: string | null;
  planUsedPercent: number | null;
  extraLabel: string | null;
  extraValue: string | null;
  extraSubtext: string | null;
  extraUsedPercent: number | null;
}

export interface ProxyPool {
  id: string;
  name: string;
  proxies: string[];
  backupProxies?: string[];
  timezone: string | null;
  updatedAtMs?: number;
}

export interface ProxyNodeHealth {
  providerId?: ProviderId | null;
  fingerprint: string;
  ok: boolean;
  latencyMs: number | null;
  checkedAtMs: number;
  cooldownUntilMs: number;
  message: string;
}

export interface ProxyPoolNodeView {
  poolId: string;
  nodeId: string;
  fingerprint: string;
  label: string;
  templated: boolean;
  backup?: boolean;
}

export interface ExistingProxyMigrationRow {
  providerId: ProviderId;
  uuid: string;
  alias: string;
  nodeLabel: string;
  templated: boolean;
  sharedWith: string[];
  timezone: string | null;
}

export interface ExistingProxyMigrationPreview {
  accountCount: number;
  nodeCount: number;
  sharedAccountCount: number;
  templatedAccountCount: number;
  skippedEmpty: number;
  skippedBound: number;
  invalidAccounts: string[];
  rows: ExistingProxyMigrationRow[];
}

export type ProxyShareKind = "temporary" | "pinned";

export interface ProxyShareMember {
  uuid: string;
  alias: string;
}

/** 同平台共用历史一段；endedAtMs=0 表示仍在共用。跨平台不记录。 */
export interface ProxyShareHistoryEntry {
  providerId: ProviderId;
  fingerprint: string;
  nodeLabel: string;
  members: ProxyShareMember[];
  kind: ProxyShareKind;
  startedAtMs: number;
  endedAtMs: number;
}

export interface ProxyPairingBlock {
  fingerprint: string;
  blockedUntilMs: number;
  updatedAtMs: number;
  manualOverride: boolean;
}

export interface AccountRecord {
  providerId: ProviderId;
  uuid: string;
  alias: string;
  createdAtMs: number;
  autoAlias: boolean;
  proxyUrl: string | null;
  proxyPoolId?: string | null;
  proxyPoolNodeId?: string | null;
  proxyNodeFingerprint?: string | null;
  proxyAssignmentShared?: boolean;
  proxyAssignmentPinned?: boolean;
  proxyAssignedAtMs?: number;
  proxyHomeNodeId?: string | null;
  proxyHomeNodeFingerprint?: string | null;
  proxyHomeShared?: boolean;
  proxyHomeAssignedAtMs?: number;
  proxyPairingBlocks?: ProxyPairingBlock[];
  timezone: string | null;
  avatarUrl: string | null;
  customAvatarUrl: string | null;
  // 双头像静态图（置顶条等静态场景）；旧快照可能缺失
  customStillAvatarUrl?: string | null;
  quotaText: string | null;
  quotaPercent: number | null;
  quotaDetail: QuotaDetail | null;
  authState: AuthState;
  cookieExpiresAtMs: number | null;
  cookieSessionOnly: boolean;
  lightweightChat?: boolean;
}

export interface ConflictItem {
  uuid: string;
  providers: ProviderId[];
}

export type GroupReplyStatus =
  | "queued"
  | "sending"
  | "streaming"
  | "waiting_approval"
  | "done"
  | "needs_auth"
  | "error";

export interface GroupSharedSkill {
  id: string;
  name: string;
  description: string;
  content: string;
  enabled: boolean;
}

export interface GroupMemberRole {
  member: AccountKey;
  role: string;
}

export type GroupWorkflowMode = "parallel" | "review" | "a2a_relay";

export interface GroupThreadBinding {
  member: AccountKey;
  threadUrl: string;
  updatedAtMs: number;
}

export type ExternalAgentKind = "openai_api" | "local_cli";

export interface ExternalAgentRecord {
  id: string;
  kind: ExternalAgentKind;
  name: string;
  baseUrl: string;
  apiKey: string;
  model: string;
  command: string;
  args: string[];
  workdir: string | null;
  createdAtMs: number;
}

export interface SiteAdapterConfig {
  id: string;
  name: string;
  hostPatterns: string[];
  composerSelectors: string[];
  sendButtonSelectors: string[];
  stopButtonSelectors: string[];
  messageListSelectors: string[];
  assistantMessageSelectors: string[];
  newChatSelectors: string[];
  newChatUrl: string | null;
  threadUrlPatterns: string[];
  transientStatusWords: string[];
  chatApiPatterns: string[];
  preferEnterSubmit: boolean;
  asyncAgent?: boolean;
}

export interface SiteAdaptersSnapshot {
  adapters: SiteAdapterConfig[];
  overridePath: string;
  hasOverrides: boolean;
  overrideJson: string;
}

export interface GroupMediaAttachment {
  kind: "image" | "video" | "file" | string;
  url: string;
  mimeType?: string | null;
  name?: string | null;
}

export interface DirectApprovalOption {
  label: string;
  decision: string;
  destructive: boolean;
}

export interface DirectApprovalRequest {
  provider: string;
  approvalId: string;
  conversationId?: string | null;
  dispatchId?: string | null;
  displayHint?: string | null;
  messageRevision?: number | null;
  summary: string;
  options: DirectApprovalOption[];
}

export interface DirectUploadAttachment {
  name: string;
  mimeType: string;
  dataBase64: string;
  size: number;
}

/** 媒体标注：只记 kind/mime/名字，故意没有 url——引用/互看只标注不带本体。 */
export interface GroupMediaLabel {
  kind: "image" | "video" | "file" | string;
  mimeType?: string | null;
  name?: string | null;
}

export interface GroupReplyQuote {
  sender?: AccountKey | null;
  senderName: string;
  role: string;
  text: string;
  /** 被引消息的附件名；引用只带文字，文件未随引用附上。 */
  attachmentNames?: string[];
  /** 被引消息的媒体标注（纯图/视频回复靠它引用；永不带 media.url）。 */
  mediaLabels?: GroupMediaLabel[];
}

/** 群附件元数据（本体只在本机 media_cache，快照/同步都只有这一份）。 */
export interface GroupUserAttachment {
  id: string;
  name: string;
  mimeType: string;
  size: number;
}

/** 前端上传传输结构；base64 只活在这一跳。 */
export interface GroupUploadAttachment {
  name: string;
  mimeType: string;
  dataBase64: string;
  size: number;
  thumbnailBase64?: string | null;
}

export interface GroupMemberDelivery {
  member: AccountKey;
  messageIds: string[];
}

export interface GroupChatMessage {
  id: string;
  role: "user" | "assistant" | string;
  sender: AccountKey | null;
  senderName: string;
  content: string;
  createdAtMs: number;
  status: GroupReplyStatus;
  targets: AccountKey[];
  error: string | null;
  stageLabel?: string | null;
  hopDepth?: number;
  autoRoutedChannel?: string | null;
  media?: GroupMediaAttachment[];
  pendingApproval?: DirectApprovalRequest | null;
  replyToId?: string | null;
  replyQuote?: GroupReplyQuote | null;
  attachments?: GroupUserAttachment[];
}

export interface GroupChatRecord {
  id: string;
  name: string;
  members: AccountKey[];
  createdAtMs: number;
  messages: GroupChatMessage[];
  sharedContext: string;
  sharedSkills: GroupSharedSkill[];
  memberRoles: GroupMemberRole[];
  workflowMode?: GroupWorkflowMode;
  maxRelayHops?: number;
  threadBindings?: GroupThreadBinding[];
  mutualViewEnabled?: boolean;
  memberDeliveries?: GroupMemberDelivery[];
}

export interface DirectChatRecord {
  providerId?: ProviderId | null;
  accountUuid: string;
  threadUrl?: string | null;
  messages: GroupChatMessage[];
}

export interface AccountPageError {
  providerId: ProviderId;
  uuid: string;
  message: string;
  /** 后端脱敏后的人话原因（如「VM 唤醒接口返回 503」）；无则前端不占位。 */
  summary?: string | null;
  summaryAtMs?: number | null;
  /** 已自动重试次数。 */
  retries: number;
}

export interface ManagerSnapshot {
  platform: string;
  providers: ProviderInfo[];
  accounts: AccountRecord[];
  selectedProviderId: ProviderId;
  activeAccount: AccountKey | null;
  switchingAccount: AccountKey | null;
  warmAccounts: AccountKey[];
  lastCommitted: AccountKey | null;
  pendingCleanup: AccountKey[];
  conflicts: ConflictItem[];
  notice: string | null;
  modalActive: boolean;
  settings: AppSettings;
  globalShortcutActive: boolean;
  globalShortcutError: string | null;
  groupChats: GroupChatRecord[];
  activeGroupId: string | null;
  externalAgents: ExternalAgentRecord[];
  directChats?: DirectChatRecord[];
  proxyPools?: ProxyPool[];
  proxyNodeHealth?: ProxyNodeHealth[];
  proxyPoolNodes?: ProxyPoolNodeView[];
  proxyShareHistory?: ProxyShareHistoryEntry[];
  accountErrors?: AccountPageError[];
  harkBrowserWaitingUuid?: string | null;
  officialRelayUrl?: string | null;
  protocolCaptureEnabled?: boolean;
  /** 本体在本机的群附件 id；缩略图按需懒加载，不进快照。 */
  groupAttachmentLocalIds?: string[];
  /** 双账号分屏副账号；null/缺省 = 单账号。 */
  splitAccount?: AccountKey | null;
  /** 分屏左窗比例 0.2–0.8。 */
  splitRatio?: number;
}

export interface UpdateCheckResult {
  currentVersion: string;
  latestVersion: string;
  hasUpdate: boolean;
  releaseNotes: string;
  pubDate: string | null;
  downloadUrl: string | null;
  sha256: string | null;
  filename: string | null;
  size: number | null;
  releasePageUrl: string;
  currentCommit: string | null;
  currentBuildTime: string;
  latestCommit: string | null;
}

export interface UpdateProgressEvent {
  stage: string;
  downloaded: number;
  total: number | null;
  percent: number | null;
  message: string;
}

export interface InstallUpdateOutcome {
  status: string;
  message: string;
}

export interface DownloadNoticeEvent {
  id: number;
  filename: string;
  status: "started" | "completed" | "failed";
  error?: string | null;
}

export interface ExportSyncBundleResponse {
  filename: string;
  savedPath: string | null;
  downloadId: number | null;
  bundleJson: string;
  accountCount: number;
  cookieAccountCount: number;
}

export interface SyncImportSummary {
  addedAccounts: number;
  updatedAccounts: number;
  importedCookieAccounts: number;
  skippedCookieAccounts: number;
  mergedGroups: number;
  mergedExternalAgents: number;
}

export interface ImportSyncBundleResponse {
  snapshot: ManagerSnapshot;
  summary: SyncImportSummary;
  /** 手动拉取时远端比本机已知的还旧的提示（不阻断合并）。 */
  warning?: string | null;
}

export interface ExternalBrowserOpenResult {
  status: "opened" | "already_running" | "stale";
  message: string;
  browserName: string;
}

export interface LanSyncShareInfo {
  mode?: "lan" | "relay";
  relayUrl?: string | null;
  address: string;
  passphrase: string;
  syncUri: string;
  qrSvg: string;
  expiresAtMs: number;
  maxDownloads: number;
  accountCount: number;
  cookieAccountCount: number;
}

export interface ScanQrResult {
  content: string;
  cancelled: boolean;
}

export interface WebDavTestResult {
  ok: boolean;
  remoteUrl: string;
  fileExists: boolean;
  message: string;
}

export interface WebDavPushResult {
  remoteUrl: string;
  /** 本次选中的账号数（子集推送时不是文件里的总数）。 */
  accountCount: number;
  cookieAccountCount: number;
  sizeBytes: number;
  /** 合并后远端文件里的账号总数。 */
  totalAccountCount?: number;
  /** 子集推送且远端已有数据被保留合并。 */
  mergedRemote?: boolean;
}
