//! 代理池纯逻辑：全局节点指纹、同平台排他一号一节点分配、临时共用、同步合并。
//!
//! 语义（Boss 批准）：
//! - 冲突只在同平台内计算（平台 + 全局稳定指纹，跨池）：Muse 与
//!   Hark 可同时排他使用同一节点，互不占用、挤占或计入对方负载。
//! - 同平台排他优先：一个物理节点先只给该平台一个主号；
//!   节点不足时超额账号自动共用负载最少的健康节点（尽量均衡、最多差
//!   1 个、粘性），不长期不可用、不直连。3 号只有节点 4 健康时三号
//!   共用 4；恢复后共用号自动拆回排他，主号不乱迁。无任何可用节点
//!   才待分配。已知坏（冷却中）永不分配；健康优先，未知次之。
//! - 分配节点变坏时同轮 failover 到空闲节点，次选均衡共用，不挤占。
//! - 备用节点平常不用：自动分配先主节点排他、再共用到同平台
//!   2 号/主节点，再挤就要 3 号一节点时才启用已确认健康的备用
//!   （备用内同样排他优先、再共用到 2）；备用也不够时宁可超 2
//!   均衡挤健康节点，也不让账号不可用。主节点恢复出容量后，
//!   备用上的自动号空闲时迁回；活动页延迟，钉住号不自动迁。
//! - 手工共用/抢占仍是逃生口：手工共用会钉住所选节点，即使另有空闲
//!   节点也不被自动拆分/均衡挪走，直到退回自动或节点确认不可用；
//!   只有池自动产生的临时共用才在有空闲可用节点时自动回排他。
//! - 钉住节点确认不可用被释放时记住原节点（老家）。它对该平台
//!   重新确认健康且空闲后，原账号排在普通分配前面认领并恢复钉住；
//!   活动中的账号延迟但保留该节点，被合法占用时不挤占。
//! - 模板节点（{account}/{uuid} 等）按账号展开会话，视为
//!   会话隔离、可多号使用，但排在物理节点之后分配。
//!
//! 指纹边界：指纹 = 协议+服务器+端口+凭据。同服务器不同账密、
//! 不同域名同 IP、多节点同出口 IP 无法靠指纹识别，不承诺出口唯一。

use crate::storage::{
  proxy_pairing_blocked, sanitize_proxy_share_history, upsert_proxy_pairing_block, AccountRecord,
  ProxyNodeHealth, ProxyPairingBlock, ProxyPool, ProxyPoolTombstone, ProxyShareHistoryEntry,
  ProxyShareKind, ProxyShareMember,
};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolNode {
  pub pool_id: String,
  pub node_id: String,
  pub fingerprint: String,
  pub label: String,
  pub templated: bool,
  /// true=备用节点；同一指纹同时出现在主/备列表时按主节点算。
  pub backup: bool,
  /// 规范化 URL（模板未展开）。
  pub manual_url: String,
}

fn sha256_hex(input: &str) -> String {
  let mut hasher = Sha256::new();
  hasher.update(input.as_bytes());
  format!("{:x}", hasher.finalize())
}

fn unescape_braces(s: &str) -> String {
  s.replace("%7B", "{")
    .replace("%7b", "{")
    .replace("%7D", "}")
    .replace("%7d", "}")
}

fn percent_decode(s: &str) -> String {
  let bytes = s.as_bytes();
  let mut out = Vec::with_capacity(bytes.len());
  let mut i = 0;
  while i < bytes.len() {
    if bytes[i] == b'%' && i + 2 < bytes.len() {
      if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
        out.push(v);
        i += 3;
        continue;
      }
    }
    out.push(bytes[i]);
    i += 1;
  }
  String::from_utf8_lossy(&out).to_string()
}

pub fn is_templated_proxy(raw: &str) -> bool {
  let lower = unescape_braces(raw).to_ascii_lowercase();
  // {provider} 单独出现不是每号会话，仍按物理节点排他。
  ["{account}", "{uuid}", "{short_uuid}", "{alias}"]
  .iter()
  .any(|p| lower.contains(p))
}

fn canonical_manual(scheme: &str, host: &str, port: u16, user: &str, pass: &str) -> String {
  let scheme = match scheme {
    "socks5h" | "socks" | "socket5" => "socks5",
    other => other,
  };
  format!(
    "manual|{}|{}|{}|{}|{}",
    scheme,
    host.trim_matches(['[', ']']).to_ascii_lowercase(),
    port,
    unescape_braces(user),
    unescape_braces(pass)
  )
}

pub fn manual_fingerprint(raw_url: &str) -> String {
  if let Ok(parsed) = url::Url::parse(raw_url.trim()) {
    if let (Some(host), Some(port)) = (parsed.host_str(), parsed.port_or_known_default()) {
      return sha256_hex(&canonical_manual(
        parsed.scheme(),
        host,
        port,
        &percent_decode(parsed.username()),
        &percent_decode(parsed.password().unwrap_or_default()),
      ));
    }
  }
  sha256_hex(&format!("manual-raw|{}", raw_url.trim()))
}

pub fn manual_node_id(raw_url: &str) -> String {
  format!("manual:{}", &manual_fingerprint(raw_url)[..16])
}

/// UI/日志用：只留 scheme://host:port，绝不带账密。
pub fn redact_proxy_url(raw_url: &str) -> String {
  if let Ok(parsed) = url::Url::parse(raw_url.trim()) {
    if let (Some(host), Some(port)) = (parsed.host_str(), parsed.port_or_known_default()) {
      return format!("{}://{}:{}", parsed.scheme(), host, port);
    }
  }
  "代理节点".to_string()
}

/// 池内手动节点（主节点在前、备用在后），按指纹去重；同节点
/// 同时填在两边时只保留主节点身份，避免平常被当备用绕开。
pub fn pool_nodes(pool: &ProxyPool) -> Vec<PoolNode> {
  let mut out = Vec::new();
  let mut seen = HashSet::new();
  for (raw, backup) in pool
    .proxies
    .iter()
    .map(|raw| (raw, false))
    .chain(pool.backup_proxies.iter().map(|raw| (raw, true)))
  {
    let fp = manual_fingerprint(raw);
    if !seen.insert(fp.clone()) {
      continue;
    }
    out.push(PoolNode {
      pool_id: pool.id.clone(),
      node_id: manual_node_id(raw),
      fingerprint: fp,
      label: redact_proxy_url(raw),
      templated: is_templated_proxy(raw),
      backup,
      manual_url: raw.clone(),
    });
  }
  out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthState {
  Healthy,
  Unknown,
  /// 已知坏且冷却未到期。
  Cooldown,
}

pub fn health_state(
  health: &[ProxyNodeHealth],
  provider_id: &str,
  fingerprint: &str,
  now_ms: u64,
) -> HealthState {
  // 无 providerId 的旧全局记录不属于任何平台，按未知处理（加载层
  // 也会丢弃；这里再挡一层，纯逻辑直接喂旧数据也不误用）。
  match health.iter().find(|h| {
    h.fingerprint == fingerprint
      && h.provider_id.as_ref().is_some_and(|p| p.as_str() == provider_id)
  }) {
    None => HealthState::Unknown,
    Some(h) if h.ok => HealthState::Healthy,
    Some(h) if h.cooldown_until_ms > now_ms => HealthState::Cooldown,
    // 冷却到期但还没重探：按未知处理（周期任务会先重探再分配）。
    Some(_) => HealthState::Unknown,
  }
}

/// 占用/负载键：节点指纹仍跨池全局识别，但冲突只在同一平台内成立。
type NodeKey = (String, String);

fn node_key(provider_id: &str, fingerprint: &str) -> NodeKey {
  (provider_id.to_string(), fingerprint.to_string())
}

fn account_node_key(a: &AccountRecord, fingerprint: &str) -> NodeKey {
  node_key(a.provider_id.as_str(), fingerprint)
}

fn node_loads(accounts: &[AccountRecord]) -> HashMap<NodeKey, usize> {
  let mut loads = HashMap::new();
  for a in accounts {
    if a.provider_id.is_dormant() {
      continue;
    }
    if let Some(fp) = &a.proxy_node_fingerprint {
      *loads.entry(account_node_key(a, fp)).or_insert(0) += 1;
    }
  }
  loads
}

fn account_sort_key(a: &AccountRecord) -> (String, String) {
  (a.provider_id.as_str().to_string(), a.uuid.clone())
}

fn clear_assignment(a: &mut AccountRecord) {
  a.proxy_pool_node_id = None;
  a.proxy_node_fingerprint = None;
  a.proxy_assignment_shared = false;
  a.proxy_assignment_pinned = false;
}

pub fn clear_home_node(a: &mut AccountRecord) {
  a.proxy_home_node_id = None;
  a.proxy_home_node_fingerprint = None;
  a.proxy_home_shared = false;
  a.proxy_home_assigned_at_ms = 0;
}

fn record_home_node(a: &mut AccountRecord) {
  if a.proxy_assignment_pinned && a.proxy_node_fingerprint.is_some() {
    a.proxy_home_node_id = a.proxy_pool_node_id.clone();
    a.proxy_home_node_fingerprint = a.proxy_node_fingerprint.clone();
    a.proxy_home_shared = a.proxy_assignment_shared;
    a.proxy_home_assigned_at_ms = a.proxy_assigned_at_ms;
  }
}

fn set_assignment(a: &mut AccountRecord, node: &PoolNode, shared: bool, now_ms: u64) {
  a.proxy_pool_node_id = Some(node.node_id.clone());
  a.proxy_node_fingerprint = Some(node.fingerprint.clone());
  a.proxy_assignment_shared = shared;
  a.proxy_assignment_pinned = false;
  a.proxy_assigned_at_ms = now_ms;
}

/// 同平台排他占用的 (平台, 指纹) -> 账号下标（模板/临时共用不占）。
pub fn exclusive_occupancy(
  accounts: &[AccountRecord],
  pools: &[ProxyPool],
) -> HashMap<NodeKey, usize> {
  let mut map = HashMap::new();
  for (idx, a) in accounts.iter().enumerate() {
    if a.proxy_assignment_shared || a.provider_id.is_dormant() {
      continue;
    }
    let (Some(pool_id), Some(fp)) = (&a.proxy_pool_id, &a.proxy_node_fingerprint) else {
      continue;
    };
    let Some(pool) = pools.iter().find(|p| &p.id == pool_id) else {
      continue;
    };
    if !pool_nodes(pool)
      .iter()
      .any(|n| &n.fingerprint == fp && !n.templated)
    {
      continue;
    }
    map.entry(account_node_key(a, fp)).or_insert(idx);
  }
  map
}

fn current_pool_node(
  a: &AccountRecord,
  nodes_by_pool: &HashMap<String, Vec<PoolNode>>,
) -> Option<PoolNode> {
  let nodes = nodes_by_pool.get(a.proxy_pool_id.as_deref()?)?;
  a.proxy_pool_node_id
    .as_deref()
    .and_then(|id| nodes.iter().find(|n| n.node_id == id))
    .or_else(|| {
      a.proxy_node_fingerprint
        .as_deref()
        .and_then(|fp| nodes.iter().find(|n| n.fingerprint == fp))
    })
    .cloned()
}

fn home_pool_node(
  a: &AccountRecord,
  nodes_by_pool: &HashMap<String, Vec<PoolNode>>,
) -> Option<PoolNode> {
  let nodes = nodes_by_pool.get(a.proxy_pool_id.as_deref()?)?;
  // 指纹为主：指纹在场却找不到就是节点已删/凭据已换，不拿旧 id 猜。
  if let Some(fp) = a.proxy_home_node_fingerprint.as_deref() {
    return nodes.iter().find(|n| n.fingerprint == fp).cloned();
  }
  a.proxy_home_node_id
    .as_deref()
    .and_then(|id| nodes.iter().find(|n| n.node_id == id))
    .cloned()
}

fn is_bound_account(a: &AccountRecord, nodes_by_pool: &HashMap<String, Vec<PoolNode>>) -> bool {
  // 休眠（已移除/未知平台）账号不参与分配/占用，分配字段原样保留供回滚。
  !a.provider_id.is_dormant()
    && a.proxy_pool_id
    .as_deref()
    .is_some_and(|pid| nodes_by_pool.contains_key(pid))
}

fn node_load(accounts: &[AccountRecord], provider_id: &str, fingerprint: &str) -> usize {
  node_loads(accounts)
    .get(&node_key(provider_id, fingerprint))
    .copied()
    .unwrap_or(0)
}

fn current_node_load(accounts: &[AccountRecord], idx: usize) -> usize {
  accounts[idx]
    .proxy_node_fingerprint
    .as_deref()
    .map(|fp| node_load(accounts, accounts[idx].provider_id.as_str(), fp))
    .unwrap_or(0)
}

/// 自动分配可用性：主节点健康/未知都可（既有语义）；备用必须已
/// 探测确认健康，未知备用不抢先启用（保存/手动重探会全探，周期
/// 任务也会探未知节点，确认后再进入分配）。
fn automatic_node_usable(
  node: &PoolNode,
  provider_id: &str,
  health: &[ProxyNodeHealth],
  now_ms: u64,
  pairing_blocks: &[ProxyPairingBlock],
) -> bool {
  // 本号曾 VM 令牌 401 的节点只对本号暂时避开；他号/他平台不受影响。
  if proxy_pairing_blocked(pairing_blocks, &node.fingerprint, now_ms) {
    return false;
  }
  let state = health_state(health, provider_id, &node.fingerprint, now_ms);
  if node.backup {
    state == HealthState::Healthy
  } else {
    state != HealthState::Cooldown
  }
}

fn pick_free_node(
  accounts: &[AccountRecord],
  nodes: &[PoolNode],
  provider_id: &str,
  health: &[ProxyNodeHealth],
  now_ms: u64,
  backup: bool,
  allow_template: bool,
  reserved_homes: &HashSet<NodeKey>,
  pairing_blocks: &[ProxyPairingBlock],
) -> Option<PoolNode> {
  let templated_options: &[bool] = if allow_template { &[false, true] } else { &[false] };
  templated_options.iter().find_map(|&templated| {
    [HealthState::Healthy, HealthState::Unknown]
      .iter()
      .find_map(|&want| {
        nodes
          .iter()
          .find(|n| {
            n.backup == backup
              && n.templated == templated
              && automatic_node_usable(n, provider_id, health, now_ms, pairing_blocks)
              && health_state(health, provider_id, &n.fingerprint, now_ms) == want
              && (templated
                || (node_load(accounts, provider_id, &n.fingerprint) == 0
                  && !reserved_homes.contains(&node_key(provider_id, &n.fingerprint))))
          })
          .cloned()
      })
  })
}

/// 挑共用物理节点：健康候选优先于未知，同档负载最少、再按列表顺序。
/// `backup=None` 时主备一起看（超额收尾）；`max_load` 限制加入前负载。
fn pick_shared_node(
  accounts: &[AccountRecord],
  nodes: &[PoolNode],
  provider_id: &str,
  health: &[ProxyNodeHealth],
  now_ms: u64,
  backup: Option<bool>,
  max_load: Option<usize>,
  exclude_fingerprint: Option<&str>,
  pairing_blocks: &[ProxyPairingBlock],
) -> Option<PoolNode> {
  let candidates: Vec<(usize, &PoolNode, usize)> = nodes
    .iter()
    .enumerate()
    .filter(|(_, n)| {
      !n.templated
        && backup.is_none_or(|want| n.backup == want)
        && automatic_node_usable(n, provider_id, health, now_ms, pairing_blocks)
        && exclude_fingerprint != Some(n.fingerprint.as_str())
    })
    .map(|(i, n)| (i, n, node_load(accounts, provider_id, &n.fingerprint)))
    .filter(|(_, _, load)| *load > 0 && max_load.is_none_or(|max| *load <= max))
    .collect();
  let healthy: Vec<_> = candidates
    .iter()
    .filter(|(_, n, _)| {
        health_state(health, provider_id, &n.fingerprint, now_ms) == HealthState::Healthy
      })
    .copied()
    .collect();
  let pool = if healthy.is_empty() { &candidates } else { &healthy };
  pool
    .iter()
    .min_by_key(|(i, _, load)| (*load, *i))
    .map(|(_, n, _)| (*n).clone())
}

fn sort_account_indices(accounts: &[AccountRecord], indices: &mut [usize]) {
  indices.sort_by(|&x, &y| account_sort_key(&accounts[x]).cmp(&account_sort_key(&accounts[y])));
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RebalanceReport {
  pub changed: bool,
  pub assigned: usize,
  pub waiting: usize,
}

/// 跨池、同平台排他再平衡。`release_bad=false` 用于手工改派后（不立刻推翻
/// 用户刚选的节点），周期/保存路径用 true。
pub fn rebalance(
  accounts: &mut [AccountRecord],
  pools: &[ProxyPool],
  health: &[ProxyNodeHealth],
  now_ms: u64,
  release_bad: bool,
) -> RebalanceReport {
  rebalance_deferring(accounts, pools, health, now_ms, release_bad, &HashSet::new())
}

/// 同 `rebalance`，但 `busy_indices`（活动页/群聊回合进行中的账号）
/// 只要当前节点还可用，就不因空闲拆分或均衡被中途迁走；切走后的
/// 周期再平衡或下次打开前再拆。当前节点确认不可用时仍立即 failover
/// 到空闲节点，无空闲则临时共用负载最少的健康节点，全坏才待分配。
pub fn rebalance_deferring(
  accounts: &mut [AccountRecord],
  pools: &[ProxyPool],
  health: &[ProxyNodeHealth],
  now_ms: u64,
  release_bad: bool,
  busy_indices: &HashSet<usize>,
) -> RebalanceReport {
  rebalance_deferring_group(
    accounts,
    pools,
    health,
    now_ms,
    release_bad,
    busy_indices,
    &HashSet::new(),
  )
}

/// `group_busy_indices` 是 `busy_indices` 的群聊回合子集：普通活动页
/// 上的坏配对可以当场释放换节点（错误页随后重建），群聊回合进行中
/// 绝不硬切，只记记录、回合结束后的再平衡再处理。
pub fn rebalance_deferring_group(
  accounts: &mut [AccountRecord],
  pools: &[ProxyPool],
  health: &[ProxyNodeHealth],
  now_ms: u64,
  release_bad: bool,
  busy_indices: &HashSet<usize>,
  group_busy_indices: &HashSet<usize>,
) -> RebalanceReport {
  let before: Vec<_> = accounts
    .iter()
    .map(|a| {
      (
        a.proxy_pool_node_id.clone(),
        a.proxy_node_fingerprint.clone(),
        a.proxy_assignment_shared,
        a.proxy_assignment_pinned,
        a.proxy_home_node_id.clone(),
        a.proxy_home_node_fingerprint.clone(),
        a.proxy_home_shared,
        a.proxy_home_assigned_at_ms,
      )
    })
    .collect();
  let nodes_by_pool: HashMap<String, Vec<PoolNode>> =
    pools.iter().map(|p| (p.id.clone(), pool_nodes(p))).collect();

  // 1) 校验现有分配与老家：池没了保留绑定但清分配/老家（解析层
  //    报错）；当前节点按 id 优先、指纹次之，老家指纹为主。普通保存
  //    只要节点指纹还在就不会误清；删节点/换凭据则清失效老家。
  for a in accounts.iter_mut() {
    if a.provider_id.is_dormant() {
      continue;
    }
    let Some(pool_id) = a.proxy_pool_id.clone() else {
      clear_assignment(a);
      clear_home_node(a);
      continue;
    };
    let Some(nodes) = nodes_by_pool.get(&pool_id) else {
      clear_assignment(a);
      clear_home_node(a);
      continue;
    };
    if a.proxy_home_node_id.is_some() || a.proxy_home_node_fingerprint.is_some() {
      let home = if let Some(fp) = a.proxy_home_node_fingerprint.as_deref() {
        nodes.iter().find(|n| n.fingerprint == fp)
      } else {
        a.proxy_home_node_id
          .as_deref()
          .and_then(|id| nodes.iter().find(|n| n.node_id == id))
      };
      match home {
        Some(node) => {
          a.proxy_home_node_id = Some(node.node_id.clone());
          a.proxy_home_node_fingerprint = Some(node.fingerprint.clone());
        }
        None => clear_home_node(a),
      }
    }
    if a.proxy_pool_node_id.is_none() {
      a.proxy_node_fingerprint = None;
      a.proxy_assignment_shared = false;
      a.proxy_assignment_pinned = false;
      continue;
    }
    let found = a
      .proxy_pool_node_id
      .as_deref()
      .and_then(|id| nodes.iter().find(|n| n.node_id == id))
      .or_else(|| {
        a.proxy_node_fingerprint
          .as_deref()
          .and_then(|fp| nodes.iter().find(|n| n.fingerprint == fp))
      });
    match found {
      Some(node) => {
        let node = node.clone();
        a.proxy_pool_node_id = Some(node.node_id);
        a.proxy_node_fingerprint = Some(node.fingerprint);
        // 当前钉住就是最新意图：同节点已到家，异节点是同步留下的旧老家。
        if a.proxy_assignment_pinned {
          clear_home_node(a);
        }
      }
      None => clear_assignment(a),
    }
  }

  // 2) 已知坏释放（排他与临时共用都释放；同轮 failover/待分配）。
  if release_bad {
    for a in accounts.iter_mut() {
      if a.provider_id.is_dormant() {
        continue;
      }
      if let Some(fp) = a.proxy_node_fingerprint.clone() {
        if health_state(health, a.provider_id.as_str(), &fp, now_ms) == HealthState::Cooldown {
          // 只有确认不可用才记老家；自动临时节点再坏时保留原老家。
          record_home_node(a);
          clear_assignment(a);
        }
      }
    }
  }

  // 2.5) 本号坏配对释放：独立于 release_bad（手工动作后的再平衡也
  //      不能把刚确认的坏配对留着；手工强选已转墓碑，不在此列）。
  //      群聊回合进行中不硬切。钉住号记老家，避开过期后可认领回去。
  for (idx, a) in accounts.iter_mut().enumerate() {
    if a.provider_id.is_dormant() || group_busy_indices.contains(&idx) {
      continue;
    }
    if let Some(fp) = a.proxy_node_fingerprint.clone() {
      if proxy_pairing_blocked(&a.proxy_pairing_blocks, &fp, now_ms) {
        record_home_node(a);
        clear_assignment(a);
      }
    }
  }

  // 3) 排他冲突确定性裁决：assigned_at 新者胜，平局 (provider,uuid)
  //    小者胜——双机同输入得同结果。败者待分配（同轮可补其它空闲）。
  let mut by_key: HashMap<NodeKey, Vec<usize>> = HashMap::new();
  for (idx, a) in accounts.iter().enumerate() {
    if a.proxy_assignment_shared || a.provider_id.is_dormant() {
      continue;
    }
    let (Some(pool_id), Some(fp)) = (&a.proxy_pool_id, &a.proxy_node_fingerprint) else {
      continue;
    };
    if nodes_by_pool
      .get(pool_id)
      .is_some_and(|ns| ns.iter().any(|n| &n.fingerprint == fp && n.templated))
    {
      continue;
    }
    by_key.entry(account_node_key(a, fp)).or_default().push(idx);
  }
  for (_, mut idxs) in by_key {
    if idxs.len() < 2 {
      continue;
    }
    idxs.sort_by(|&x, &y| {
      accounts[y]
        .proxy_assignment_pinned
        .cmp(&accounts[x].proxy_assignment_pinned)
        .then_with(|| {
          accounts[y]
            .proxy_assigned_at_ms
            .cmp(&accounts[x].proxy_assigned_at_ms)
        })
        .then_with(|| account_sort_key(&accounts[x]).cmp(&account_sort_key(&accounts[y])))
    });
    for &loser in &idxs[1..] {
      clear_assignment(&mut accounts[loser]);
    }
  }

  // 3.5) 共用节点的主号离开后，确定性晋升一个共用号为排他主号。
  {
    let occupied = exclusive_occupancy(accounts, pools);
    let mut shared_by_key: HashMap<NodeKey, Vec<usize>> = HashMap::new();
    for (idx, a) in accounts.iter().enumerate() {
      if a.proxy_assignment_shared && !a.provider_id.is_dormant() {
        if let Some(fp) = &a.proxy_node_fingerprint {
          let key = account_node_key(a, fp);
          if !occupied.contains_key(&key) {
            shared_by_key.entry(key).or_default().push(idx);
          }
        }
      }
    }
    for (_, mut idxs) in shared_by_key {
      idxs.sort_by(|&x, &y| account_sort_key(&accounts[x]).cmp(&account_sort_key(&accounts[y])));
      accounts[idxs[0]].proxy_assignment_shared = false;
    }
  }

  // 4) 自动分配阈值（同平台）：主节点排他 → 主节点共用到 2 号/节点
  //    → 已确认健康的备用排他 → 备用共用到 2 → 仍不够才超 2 均衡。
  //    钉住号一概不自动迁；活动页/群聊中的自动号只要还有节点也延迟，
  //    空闲后的周期再平衡再处理。待分配号即使忙也要先给节点。
  let movable_auto = |accounts: &[AccountRecord], idx: usize| {
    is_bound_account(&accounts[idx], &nodes_by_pool)
      && !accounts[idx].proxy_assignment_pinned
      && !busy_indices.contains(&idx)
      && accounts[idx].proxy_pool_node_id.is_some()
  };
  let is_waiting = |accounts: &[AccountRecord], idx: usize| {
    is_bound_account(&accounts[idx], &nodes_by_pool)
      && accounts[idx].proxy_pool_node_id.is_none()
  };

  // 4.0) 老家优先认领：原钉住节点对本平台确认健康（未知不算）且
  //      空闲时，排在待分配/备用迁回/临时拆分前面。活动页有可用
  //      当前节点时不硬切，但把健康老家保留下来，免得本轮被别人抢走；
  //      已被同平台合法占用则不挤、不强共用。模板会话可多号回家。
  let mut reserved_homes: HashSet<NodeKey> = HashSet::new();
  {
    let mut groups: HashMap<NodeKey, Vec<usize>> = HashMap::new();
    for idx in 0..accounts.len() {
      if !is_bound_account(&accounts[idx], &nodes_by_pool)
        || accounts[idx].proxy_assignment_pinned
      {
        continue;
      }
      let Some(node) = home_pool_node(&accounts[idx], &nodes_by_pool) else {
        continue;
      };
      if health_state(health, accounts[idx].provider_id.as_str(), &node.fingerprint, now_ms)
        != HealthState::Healthy
        || proxy_pairing_blocked(
          &accounts[idx].proxy_pairing_blocks,
          &node.fingerprint,
          now_ms,
        )
      {
        // 老家正是本号暂时避开的节点：不认领也不保留名额，过期后再说。
        continue;
      }
      if node.templated {
        let at_home =
          accounts[idx].proxy_node_fingerprint.as_deref() == Some(node.fingerprint.as_str());
        if !busy_indices.contains(&idx) || accounts[idx].proxy_pool_node_id.is_none() || at_home {
          set_assignment(&mut accounts[idx], &node, false, now_ms);
          accounts[idx].proxy_assignment_pinned = true;
          clear_home_node(&mut accounts[idx]);
        }
        continue;
      }
      groups
        .entry(account_node_key(&accounts[idx], &node.fingerprint))
        .or_default()
        .push(idx);
    }
    let mut keys: Vec<_> = groups.keys().cloned().collect();
    keys.sort();
    for key in keys {
      let mut idxs = groups.remove(&key).unwrap_or_default();
      let occupants: Vec<usize> = accounts
        .iter()
        .enumerate()
        .filter(|(_, a)| {
          a.provider_id.as_str() == key.0
            && a.proxy_node_fingerprint.as_deref() == Some(key.1.as_str())
        })
        .map(|(i, _)| i)
        .collect();
      // 有别人、或多号正挤着，都是合法占用：等空闲，不挤占。
      if occupants.len() > 1
        || occupants.first().is_some_and(|i| !idxs.contains(i))
      {
        continue;
      }
      // 确定性裁决：已独占在老家者、原独占/主号、较新钉住、账号键。
      idxs.sort_by(|&x, &y| {
        occupants
          .contains(&y)
          .cmp(&occupants.contains(&x))
          .then_with(|| accounts[x].proxy_home_shared.cmp(&accounts[y].proxy_home_shared))
          .then_with(|| {
            accounts[y]
              .proxy_home_assigned_at_ms
              .cmp(&accounts[x].proxy_home_assigned_at_ms)
          })
          .then_with(|| account_sort_key(&accounts[x]).cmp(&account_sort_key(&accounts[y])))
      });
      let winner = idxs[0];
      let Some(node) = home_pool_node(&accounts[winner], &nodes_by_pool) else {
        continue;
      };
      let at_home =
        accounts[winner].proxy_node_fingerprint.as_deref() == Some(node.fingerprint.as_str());
      if busy_indices.contains(&winner)
        && accounts[winner].proxy_pool_node_id.is_some()
        && !at_home
      {
        reserved_homes.insert(key);
        continue;
      }
      set_assignment(&mut accounts[winner], &node, false, now_ms);
      accounts[winner].proxy_assignment_pinned = true;
      clear_home_node(&mut accounts[winner]);
    }
  }

  // 4.1) 主节点空闲排他：待分配、备用上的自动号（恢复迁回）、
  //      主节点临时共用号。共用号只拆到真正空闲的物理节点，
  //      不被模板会话勾走（既有语义）。
  {
    let mut order: Vec<usize> = (0..accounts.len())
      .filter(|&i| {
        is_waiting(accounts, i)
          || (movable_auto(accounts, i)
            && current_pool_node(&accounts[i], &nodes_by_pool)
              .is_some_and(|n| n.backup || accounts[i].proxy_assignment_shared))
      })
      .collect();
    order.sort_by(|&x, &y| {
      let rank = |i: usize| {
        if is_waiting(accounts, i) {
          0
        } else if current_pool_node(&accounts[i], &nodes_by_pool).is_some_and(|n| n.backup) {
          1
        } else {
          2
        }
      };
      rank(x)
        .cmp(&rank(y))
        .then_with(|| account_sort_key(&accounts[x]).cmp(&account_sort_key(&accounts[y])))
    });
    for idx in order {
      let current = current_pool_node(&accounts[idx], &nodes_by_pool);
      let waiting = is_waiting(accounts, idx);
      if !waiting
        && !(movable_auto(accounts, idx)
          && current
            .as_ref()
            .is_some_and(|n| n.backup || accounts[idx].proxy_assignment_shared))
      {
        continue;
      }
      let Some(nodes) = accounts[idx]
        .proxy_pool_id
        .as_deref()
        .and_then(|pid| nodes_by_pool.get(pid))
      else {
        continue;
      };
      let shared_main =
        current.as_ref().is_some_and(|n| !n.backup) && accounts[idx].proxy_assignment_shared;
      if let Some(node) = pick_free_node(
        accounts,
        nodes,
        accounts[idx].provider_id.as_str(),
        health,
        now_ms,
        false,
        !shared_main,
        &reserved_homes,
        &accounts[idx].proxy_pairing_blocks,
      ) {
        set_assignment(&mut accounts[idx], &node, false, now_ms);
      }
    }
  }

  // 4.2) 主节点共用到 2：待分配、备用自动号（主节点还有 2 号内容量
  //      就迁回，不继续占备用）、主节点上已超 2 的临时共用号。
  {
    let mut order: Vec<usize> = (0..accounts.len())
      .filter(|&i| {
        is_waiting(accounts, i)
          || (movable_auto(accounts, i)
            && current_pool_node(&accounts[i], &nodes_by_pool).is_some_and(|n| {
              n.backup
                || (accounts[i].proxy_assignment_shared && current_node_load(accounts, i) > 2)
            }))
      })
      .collect();
    sort_account_indices(accounts, &mut order);
    for idx in order {
      let current = current_pool_node(&accounts[idx], &nodes_by_pool);
      let eligible = is_waiting(accounts, idx)
        || (movable_auto(accounts, idx)
          && current.as_ref().is_some_and(|n| {
            n.backup
              || (accounts[idx].proxy_assignment_shared && current_node_load(accounts, idx) > 2)
          }));
      if !eligible {
        continue;
      }
      let Some(nodes) = accounts[idx]
        .proxy_pool_id
        .as_deref()
        .and_then(|pid| nodes_by_pool.get(pid))
      else {
        continue;
      };
      if let Some(node) = pick_shared_node(
        accounts,
        nodes,
        accounts[idx].provider_id.as_str(),
        health,
        now_ms,
        Some(false),
        Some(1),
        current.as_ref().map(|n| n.fingerprint.as_str()),
        &accounts[idx].proxy_pairing_blocks,
      ) {
        set_assignment(&mut accounts[idx], &node, true, now_ms);
      }
    }
  }

  // 4.3) 到这里再挤主节点就要 3 号一节点：启用已确认健康的备用，
  //      备用内排他优先。备用临时共用号有空闲备用也拆回排他。
  {
    let mut order: Vec<usize> = (0..accounts.len())
      .filter(|&i| {
        is_waiting(accounts, i)
          || (movable_auto(accounts, i)
            && accounts[i].proxy_assignment_shared
            && current_pool_node(&accounts[i], &nodes_by_pool).is_some_and(|n| {
              n.backup || current_node_load(accounts, i) > 2
            }))
      })
      .collect();
    sort_account_indices(accounts, &mut order);
    for idx in order {
      let current = current_pool_node(&accounts[idx], &nodes_by_pool);
      let waiting = is_waiting(accounts, idx);
      let eligible = waiting
        || (movable_auto(accounts, idx)
          && accounts[idx].proxy_assignment_shared
          && current
            .as_ref()
            .is_some_and(|n| n.backup || current_node_load(accounts, idx) > 2));
      if !eligible {
        continue;
      }
      let Some(nodes) = accounts[idx]
        .proxy_pool_id
        .as_deref()
        .and_then(|pid| nodes_by_pool.get(pid))
      else {
        continue;
      };
      let shared_backup =
        current.as_ref().is_some_and(|n| n.backup) && accounts[idx].proxy_assignment_shared;
      if let Some(node) = pick_free_node(
        accounts,
        nodes,
        accounts[idx].provider_id.as_str(),
        health,
        now_ms,
        true,
        !shared_backup,
        &reserved_homes,
        &accounts[idx].proxy_pairing_blocks,
      ) {
        set_assignment(&mut accounts[idx], &node, false, now_ms);
      }
    }
  }

  // 4.4) 备用共用到 2：待分配与仍超 2 的临时共用号。
  {
    let mut order: Vec<usize> = (0..accounts.len())
      .filter(|&i| {
        is_waiting(accounts, i)
          || (movable_auto(accounts, i)
            && accounts[i].proxy_assignment_shared
            && current_node_load(accounts, i) > 2)
      })
      .collect();
    sort_account_indices(accounts, &mut order);
    for idx in order {
      let eligible = is_waiting(accounts, idx)
        || (movable_auto(accounts, idx)
          && accounts[idx].proxy_assignment_shared
          && current_node_load(accounts, idx) > 2);
      if !eligible {
        continue;
      }
      let Some(nodes) = accounts[idx]
        .proxy_pool_id
        .as_deref()
        .and_then(|pid| nodes_by_pool.get(pid))
      else {
        continue;
      };
      let current = current_pool_node(&accounts[idx], &nodes_by_pool);
      if let Some(node) = pick_shared_node(
        accounts,
        nodes,
        accounts[idx].provider_id.as_str(),
        health,
        now_ms,
        Some(true),
        Some(1),
        current.as_ref().map(|n| n.fingerprint.as_str()),
        &accounts[idx].proxy_pairing_blocks,
      ) {
        set_assignment(&mut accounts[idx], &node, true, now_ms);
      }
    }
  }

  // 5) 备用也全坏/不够：待分配号宁可超 2 挤负载最少的可用节点
  //    （主健康/未知、备用仅健康），不长期不可用；全坏才待分配报错。
  {
    let mut waiting: Vec<usize> =
      (0..accounts.len()).filter(|&i| is_waiting(accounts, i)).collect();
    sort_account_indices(accounts, &mut waiting);
    for idx in waiting {
      let Some(nodes) = accounts[idx]
        .proxy_pool_id
        .as_deref()
        .and_then(|pid| nodes_by_pool.get(pid))
      else {
        continue;
      };
      if let Some(node) = pick_shared_node(
        accounts,
        nodes,
        accounts[idx].provider_id.as_str(),
        health,
        now_ms,
        None,
        None,
        None,
        &accounts[idx].proxy_pairing_blocks,
      ) {
        set_assignment(&mut accounts[idx], &node, true, now_ms);
      }
    }
  }

  // 6) 超额均衡收尾：只挪已超 2 的自动临时共用号，且负载差 >1 才挪
  //    （例如主 4 / 备 2 挪成 3/3）；2 号内的粘性分配绝不因备用
  //    空着就被均衡勾走。钉住与活动中的号不碰。
  for _ in 0..accounts.len().saturating_mul(2) {
    let mut shared: Vec<usize> = (0..accounts.len())
      .filter(|&i| {
        movable_auto(accounts, i)
          && accounts[i].proxy_assignment_shared
          && current_node_load(accounts, i) > 2
      })
      .collect();
    sort_account_indices(accounts, &mut shared);
    let mut moved = false;
    for idx in shared {
      let Some(nodes) = accounts[idx]
        .proxy_pool_id
        .as_deref()
        .and_then(|pid| nodes_by_pool.get(pid))
      else {
        continue;
      };
      let current = current_pool_node(&accounts[idx], &nodes_by_pool);
      let current_load = current_node_load(accounts, idx);
      if let Some(node) = pick_shared_node(
        accounts,
        nodes,
        accounts[idx].provider_id.as_str(),
        health,
        now_ms,
        None,
        None,
        current.as_ref().map(|n| n.fingerprint.as_str()),
        &accounts[idx].proxy_pairing_blocks,
      ) {
        let target_load =
          node_load(accounts, accounts[idx].provider_id.as_str(), &node.fingerprint);
        if current_load > target_load + 1 {
          set_assignment(&mut accounts[idx], &node, true, now_ms);
          moved = true;
          break;
        }
      }
    }
    if !moved {
      break;
    }
  }

  let mut report = RebalanceReport::default();
  for (i, a) in accounts.iter().enumerate() {
    if before[i]
      != (
        a.proxy_pool_node_id.clone(),
        a.proxy_node_fingerprint.clone(),
        a.proxy_assignment_shared,
        a.proxy_assignment_pinned,
        a.proxy_home_node_id.clone(),
        a.proxy_home_node_fingerprint.clone(),
        a.proxy_home_shared,
        a.proxy_home_assigned_at_ms,
      )
    {
      report.changed = true;
    }
    let bound_exclusive = a
      .proxy_pool_id
      .as_deref()
      .and_then(|pid| pools.iter().find(|p| p.id == pid))
      .is_some();
    if bound_exclusive {
      if a.proxy_pool_node_id.is_some() {
        report.assigned += 1;
      } else {
        report.waiting += 1;
      }
    }
  }
  report
}

fn record_manual_override(a: &mut AccountRecord, fingerprint: &str, now_ms: u64) {
  // 只有手工选回一个正在避开的节点才写覆盖墓碑。普通手工钉住
  // 不预先豁免：以后真确认 VM 401 时仍应自动避开，不能卡死。
  if !proxy_pairing_blocked(&a.proxy_pairing_blocks, fingerprint, now_ms) {
    return;
  }
  upsert_proxy_pairing_block(
    &mut a.proxy_pairing_blocks,
    ProxyPairingBlock {
      fingerprint: fingerprint.to_string(),
      blocked_until_ms: 0,
      updated_at_ms: now_ms,
      manual_override: true,
    },
    now_ms,
  );
}

/// 清除本号全部生效中的暂时避开：逐条转手工墓碑（同步不复活），
/// 返回清除条数。不动当前分配，调用方随后 rebalance 补分配。
pub fn clear_pairing_blocks(a: &mut AccountRecord, now_ms: u64) -> usize {
  let active: Vec<String> = a
    .proxy_pairing_blocks
    .iter()
    .filter(|b| !b.manual_override && b.blocked_until_ms > now_ms)
    .map(|b| b.fingerprint.clone())
    .collect();
  for fp in &active {
    record_manual_override(a, fp, now_ms);
  }
  active.len()
}

/// 手工改派/抢占。占用且未确认时报错并点名占用者；force 时挤掉对方
/// （对方随后由调用方 rebalance 补空闲或待分配），返回被挤账号别名。
pub fn assign_specific(
  accounts: &mut [AccountRecord],
  pools: &[ProxyPool],
  health: &[ProxyNodeHealth],
  account_idx: usize,
  node_id: &str,
  force: bool,
  now_ms: u64,
) -> Result<Option<String>, String> {
  let pool_id = accounts[account_idx]
    .proxy_pool_id
    .clone()
    .ok_or_else(|| "账号未绑定代理池".to_string())?;
  let pool = pools
    .iter()
    .find(|p| p.id == pool_id)
    .ok_or_else(|| "代理池已不存在".to_string())?;
  let node = pool_nodes(pool)
    .into_iter()
    .find(|n| n.node_id == node_id)
    .ok_or_else(|| "节点不存在或已停用".to_string())?;
  // 冷却节点明确拒绝：不查的话改完立刻被 rebalance 迁走，
  // 用户只会看到选了没生效（与手工共用同口径，按本平台健康）。
  if health_state(health, accounts[account_idx].provider_id.as_str(), &node.fingerprint, now_ms)
    == HealthState::Cooldown
  {
    return Err("该节点已知不可用（冷却中），不能改派；等冷却结束重探健康后再选".to_string());
  }
  let mut evicted = None;
  if !node.templated {
    let key = account_node_key(&accounts[account_idx], &node.fingerprint);
    if let Some(&occupant) = exclusive_occupancy(accounts, pools).get(&key) {
      if occupant != account_idx {
        if !force {
          return Err(format!(
            "节点已被「{}」排他占用；确认抢占后对方将待分配或改用其它空闲节点",
            accounts[occupant].alias
          ));
        }
        evicted = Some(accounts[occupant].alias.clone());
        clear_assignment(&mut accounts[occupant]);
      }
    }
  }
  set_assignment(&mut accounts[account_idx], &node, false, now_ms);
  accounts[account_idx].proxy_assignment_pinned = true;
  clear_home_node(&mut accounts[account_idx]);
  // 只有指定节点真选成功才转手工墓碑；上面的拒绝路径不清记录。
  record_manual_override(&mut accounts[account_idx], &node.fingerprint, now_ms);
  Ok(evicted)
}

/// 手工强制共用所选节点（未指定时选健康优先的可用节点）。
/// 与池自动产生的临时共用不同，这里必须尊重用户选择：同平台已有
/// 排他主号时落为「钉住·共用」，同平台空闲（或模板会话）时落为
/// 钉住的非共用分配。rebalance 的自动拆分与均衡都跳过钉住号，
/// 所以即使池里另有空闲节点也不会把这次选择拆走；节点冷却仍拒绝，
/// 节点之后确认不可用时仍按既有语义释放并 failover。
pub fn share_manually(
  accounts: &mut [AccountRecord],
  pools: &[ProxyPool],
  health: &[ProxyNodeHealth],
  account_idx: usize,
  node_id: Option<&str>,
  now_ms: u64,
) -> Result<String, String> {
  let pool_id = accounts[account_idx]
    .proxy_pool_id
    .clone()
    .ok_or_else(|| "账号未绑定代理池".to_string())?;
  let pool = pools
    .iter()
    .find(|p| p.id == pool_id)
    .ok_or_else(|| "代理池已不存在".to_string())?;
  let nodes = pool_nodes(pool);
  let specified = node_id.is_some();
  let node = match node_id {
    Some(id) => nodes.into_iter().find(|n| n.node_id == id),
    None => [HealthState::Healthy, HealthState::Unknown]
      .iter()
      .find_map(|&want| {
        nodes
          .iter()
          .find(|n| {
            !proxy_pairing_blocked(
              &accounts[account_idx].proxy_pairing_blocks,
              &n.fingerprint,
              now_ms,
            ) && health_state(
              health,
              accounts[account_idx].provider_id.as_str(),
              &n.fingerprint,
              now_ms,
            ) == want
          })
          .cloned()
      }),
  }
  .ok_or_else(|| "本池没有可共用的可用节点（全部冷却）".to_string())?;
  if health_state(health, accounts[account_idx].provider_id.as_str(), &node.fingerprint, now_ms)
    == HealthState::Cooldown
  {
    return Err("该节点已知不可用（冷却中），不能共用".to_string());
  }
  let key = account_node_key(&accounts[account_idx], &node.fingerprint);
  let shared = !node.templated
    && exclusive_occupancy(accounts, pools)
      .get(&key)
      .is_some_and(|&occupant| occupant != account_idx);
  let label = node.label.clone();
  set_assignment(&mut accounts[account_idx], &node, shared, now_ms);
  accounts[account_idx].proxy_assignment_pinned = true;
  clear_home_node(&mut accounts[account_idx]);
  if specified {
    record_manual_override(&mut accounts[account_idx], &node.fingerprint, now_ms);
  }
  Ok(label)
}

/// 退回自动分配：只清手工/收池钉住，不先把账号打成待分配。
/// 调用方随后 rebalance：原钉住共用有空闲就拆回排他、无空闲按
/// 临时共用均衡；原钉住独占则成为自动独占并保持粘性，避免无谓换出口。
pub fn return_to_automatic(
  accounts: &mut [AccountRecord],
  account_idx: usize,
) -> Result<(), String> {
  if accounts[account_idx].proxy_pool_id.is_none() {
    return Err("账号未绑定代理池".to_string());
  }
  accounts[account_idx].proxy_assignment_pinned = false;
  clear_home_node(&mut accounts[account_idx]);
  Ok(())
}

/// 账号改绑池时，若目标池里有它原来的代理（独立代理或旧池分配节点，
/// 按全局指纹认），就钉回原节点：节点已被别人排他占用时如实共用，
/// 模板节点按账号会话。返回是否钉住；池里没有原代理时不做任何分配，
/// 交给正常排他/均衡逻辑。
pub fn pin_original_proxy(
  accounts: &mut [AccountRecord],
  pools: &[ProxyPool],
  account_idx: usize,
  original_url: &str,
  now_ms: u64,
) -> bool {
  let Some(pool_id) = accounts[account_idx].proxy_pool_id.clone() else {
    return false;
  };
  let Some(pool) = pools.iter().find(|p| p.id == pool_id) else {
    return false;
  };
  let fingerprint = manual_fingerprint(original_url);
  let Some(node) = pool_nodes(pool)
    .into_iter()
    .find(|n| n.fingerprint == fingerprint)
  else {
    return false;
  };
  if proxy_pairing_blocked(&accounts[account_idx].proxy_pairing_blocks, &node.fingerprint, now_ms)
  {
    return false;
  }
  let key = account_node_key(&accounts[account_idx], &node.fingerprint);
  let shared = !node.templated
    && exclusive_occupancy(accounts, pools)
      .get(&key)
      .is_some_and(|&occupant| occupant != account_idx);
  set_assignment(&mut accounts[account_idx], &node, shared, now_ms);
  accounts[account_idx].proxy_assignment_pinned = true;
  clear_home_node(&mut accounts[account_idx]);
  true
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExistingProxyMigrationEntry {
  pub account_idx: usize,
  /// 账号原来的独立代理（调用方已校验/规范化）；只进池本体，不进预览。
  pub proxy_url: String,
  pub node_label: String,
  pub fingerprint: String,
  pub templated: bool,
  /// 分配层面的同平台共用标记（同平台同节点第一个是主号，其余为 true）。
  pub assignment_shared: bool,
  /// 同平台同一物理节点上的其它账号下标（模板会话隔离，恒为空）。
  pub peer_indices: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExistingProxyMigrationPlan {
  /// 去重后的节点 URL（按账号原有顺序首次出现）。
  pub proxies: Vec<String>,
  pub entries: Vec<ExistingProxyMigrationEntry>,
  pub skipped_empty: usize,
  pub skipped_bound: usize,
}

/// 「把现有独立代理收进池」计划：只收未绑池且配了独立代理的账号，
/// 空代理与已绑池账号原样跳过；同 URL/同指纹去重，同平台共用现状
/// 如实保留（跨池同平台已被排他占用的节点也记共用；跨平台不记）；
/// 模板代理保留模板本身，
/// 按账号展开会话。纯函数不改账号，预览与执行共用同一份计划。
pub fn plan_existing_proxy_migration(
  accounts: &[AccountRecord],
  existing_pools: &[ProxyPool],
) -> ExistingProxyMigrationPlan {
  let mut skipped_empty = 0;
  let mut skipped_bound = 0;
  let mut eligible: Vec<(usize, String)> = Vec::new();
  for (idx, account) in accounts.iter().enumerate() {
    if account.proxy_pool_id.is_some() {
      skipped_bound += 1;
      continue;
    }
    match account
      .proxy_url
      .as_deref()
      .map(str::trim)
      .filter(|s| !s.is_empty())
    {
      Some(raw) => eligible.push((idx, raw.to_string())),
      None => skipped_empty += 1,
    }
  }

  let mut proxies = Vec::new();
  let mut seen = HashSet::new();
  for (_, raw) in &eligible {
    if seen.insert(manual_fingerprint(raw)) {
      proxies.push(raw.clone());
    }
  }

  // 已有池的排他占用先占名额；迁移账号按原有顺序，第一个是主号。
  let mut claimed: HashSet<NodeKey> =
    exclusive_occupancy(accounts, existing_pools).into_keys().collect();
  let fingerprints: Vec<String> = eligible
    .iter()
    .map(|(_, raw)| manual_fingerprint(raw))
    .collect();
  let mut entries = Vec::new();
  for (pos, (idx, raw)) in eligible.iter().enumerate() {
    let fingerprint = fingerprints[pos].clone();
    let templated = is_templated_proxy(raw);
    let key = account_node_key(&accounts[*idx], &fingerprint);
    let assignment_shared = if templated {
      false
    } else if claimed.contains(&key) {
      true
    } else {
      claimed.insert(key);
      false
    };
    let peer_indices = if templated {
      Vec::new()
    } else {
      let mut peers: Vec<usize> = eligible
        .iter()
        .enumerate()
        .filter(|(other_pos, (other_idx, _))| {
          *other_idx != *idx
            && accounts[*other_idx].provider_id == accounts[*idx].provider_id
            && fingerprints[*other_pos] == fingerprint
        })
        .map(|(_, (other_idx, _))| *other_idx)
        .collect();
      // 已绑池且同平台正用同一物理节点的账号也算共用对象，预览不藏。
      for (other_idx, other) in accounts.iter().enumerate() {
        if other_idx != *idx
          && other.provider_id == accounts[*idx].provider_id
          && other.proxy_pool_id.is_some()
          && other.proxy_node_fingerprint.as_deref() == Some(fingerprint.as_str())
          && !peers.contains(&other_idx)
        {
          peers.push(other_idx);
        }
      }
      peers
    };
    entries.push(ExistingProxyMigrationEntry {
      account_idx: *idx,
      proxy_url: raw.clone(),
      node_label: redact_proxy_url(raw),
      fingerprint,
      templated,
      assignment_shared,
      peer_indices,
    });
  }

  ExistingProxyMigrationPlan {
    proxies,
    entries,
    skipped_empty,
    skipped_bound,
  }
}

/// 执行收池计划：新建池、逐账号钉回它原来的节点。账号时区等其它
/// 字段一概不动，池时区留空（不拿池时区覆盖各账号自己的）。
/// 不做健康探测/再平衡——初始出口与迁移前逐号一致。
pub fn apply_existing_proxy_migration(
  accounts: &mut [AccountRecord],
  plan: &ExistingProxyMigrationPlan,
  pool_id: String,
  name: String,
  now_ms: u64,
) -> Result<ProxyPool, String> {
  if plan.entries.is_empty() || plan.proxies.is_empty() {
    return Err("没有可收进池的独立代理（账号均为空代理或已绑池）".to_string());
  }
  let pool = ProxyPool {
    id: pool_id,
    name,
    proxies: plan.proxies.clone(),
    backup_proxies: Vec::new(),
    timezone: None,
    updated_at_ms: now_ms,
  };
  let nodes = pool_nodes(&pool);
  if plan
    .entries
    .iter()
    .any(|e| !nodes.iter().any(|n| n.fingerprint == e.fingerprint))
  {
    return Err("迁移计划与节点列表不一致，已中止".to_string());
  }
  for entry in &plan.entries {
    let node = nodes
      .iter()
      .find(|n| n.fingerprint == entry.fingerprint)
      .ok_or_else(|| "迁移计划与节点列表不一致，已中止".to_string())?;
    let account = &mut accounts[entry.account_idx];
    account.proxy_pool_id = Some(pool.id.clone());
    account.proxy_url = None;
    set_assignment(account, node, entry.assignment_shared, now_ms);
    account.proxy_assignment_pinned = true;
    clear_home_node(account);
  }
  Ok(pool)
}


/// 当前同平台共用组（历史采集与 UI 汇总同源口径）：组键 = 平台 +
/// 节点指纹，只算绑池账号；跨平台同节点互不影响、不成组；模板
/// 会话节点按号隔离、不成组。started_hint_ms = 组内共用成员
/// proxy_assigned_at_ms 的最小值（无共用成员时取全体最小值，
/// 都缺失为 0），只作种子记录的起始参考。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyShareGroup {
  pub provider_id: crate::providers::ProviderId,
  pub fingerprint: String,
  pub node_label: String,
  pub members: Vec<ProxyShareMember>,
  pub kind: ProxyShareKind,
  pub started_hint_ms: u64,
}

impl ProxyShareGroup {
  fn matches_entry(&self, e: &ProxyShareHistoryEntry) -> bool {
    e.provider_id == self.provider_id
      && e.fingerprint == self.fingerprint
      && e.kind == self.kind
      && e.members.iter().map(|m| &m.uuid).collect::<Vec<_>>()
        == self.members.iter().map(|m| &m.uuid).collect::<Vec<_>>()
  }
}

pub fn proxy_share_groups(
  accounts: &[AccountRecord],
  pools: &[ProxyPool],
) -> Vec<ProxyShareGroup> {
  // 指纹 -> (脱敏标签, 是否模板)。同指纹多池出现时标签一致
  // （只含 scheme/host/port）；任一处是模板就按模板算。
  let mut node_info: HashMap<String, (String, bool)> = HashMap::new();
  for pool in pools {
    for node in pool_nodes(pool) {
      let slot = node_info
        .entry(node.fingerprint)
        .or_insert_with(|| (node.label.clone(), node.templated));
      slot.1 = slot.1 || node.templated;
    }
  }
  let mut grouped: std::collections::BTreeMap<
    (String, String),
    Vec<&AccountRecord>,
  > = std::collections::BTreeMap::new();
  for acc in accounts {
    if acc.provider_id.is_dormant() || acc.proxy_pool_id.is_none() {
      continue;
    }
    let Some(fp) = acc.proxy_node_fingerprint.as_deref() else {
      continue;
    };
    if node_info.get(fp).is_some_and(|(_, templated)| *templated) {
      continue;
    }
    grouped
      .entry((acc.provider_id.as_str().to_string(), fp.to_string()))
      .or_default()
      .push(acc);
  }
  let mut out = Vec::new();
  for ((_, fingerprint), members) in grouped {
    if members.len() < 2 {
      continue;
    }
    // 种类：有临时共用成员就是临时组；否则有钉住共用成员或全体
    // 钉住是钉住组；多个自动主号挤在一起（再平衡前的瞬态）算临时。
    let kind = if members
      .iter()
      .any(|a| a.proxy_assignment_shared && !a.proxy_assignment_pinned)
    {
      ProxyShareKind::Temporary
    } else if members
      .iter()
      .any(|a| a.proxy_assignment_shared && a.proxy_assignment_pinned)
      || members.iter().all(|a| a.proxy_assignment_pinned)
    {
      ProxyShareKind::Pinned
    } else {
      ProxyShareKind::Temporary
    };
    let started_hint_ms = members
      .iter()
      .filter(|a| a.proxy_assignment_shared && a.proxy_assigned_at_ms > 0)
      .map(|a| a.proxy_assigned_at_ms)
      .min()
      .or_else(|| {
        members
          .iter()
          .map(|a| a.proxy_assigned_at_ms)
          .filter(|t| *t > 0)
          .min()
      })
      .unwrap_or(0);
    let mut member_list: Vec<ProxyShareMember> = members
      .iter()
      .map(|a| ProxyShareMember {
        uuid: a.uuid.to_ascii_lowercase(),
        alias: a.alias.clone(),
      })
      .collect();
    member_list.sort_by(|a, b| a.uuid.cmp(&b.uuid));
    member_list.dedup_by(|a, b| a.uuid == b.uuid);
    if member_list.len() < 2 {
      continue;
    }
    out.push(ProxyShareGroup {
      provider_id: members[0].provider_id.clone(),
      node_label: node_info
        .get(&fingerprint)
        .map(|(label, _)| label.clone())
        .unwrap_or_else(|| "代理节点".to_string()),
      fingerprint,
      members: member_list,
      kind,
      started_hint_ms,
    });
  }
  out
}

/// 共用历史对账：before = 变更前共用组，after = 变更后共用组。
/// 进行中条目与 after 某组完全一致（组键+成员+种类）就续着
/// （只刷新别名/标签）；对不上就关旧（ended=now）；after 里没有
/// 进行中条目的组开新。开新起始：该组变更前已存在（种子/导入/
/// 手工动作在再平衡前已改分配）用 started_hint，纯新组用 now。
/// 返回历史是否变化。调用方负责在同一把锁内落盘。
pub fn reconcile_proxy_share_history(
  history: &mut Vec<ProxyShareHistoryEntry>,
  before: &[ProxyShareGroup],
  after: &[ProxyShareGroup],
  now_ms: u64,
) -> bool {
  let original = history.clone();
  for entry in history.iter_mut() {
    if entry.ended_at_ms != 0 {
      continue;
    }
    match after.iter().find(|g| g.matches_entry(entry)) {
      Some(group) => {
        entry.members = group.members.clone();
        if group.node_label != "代理节点" {
          entry.node_label = group.node_label.clone();
        }
      }
      None => {
        entry.ended_at_ms = now_ms.max(entry.started_at_ms);
      }
    }
  }
  for group in after {
    let has_open = history
      .iter()
      .any(|e| e.ended_at_ms == 0 && group.matches_entry(e));
    if has_open {
      continue;
    }
    let existed_before = before.iter().any(|g| {
      g.provider_id == group.provider_id
        && g.fingerprint == group.fingerprint
        && g.kind == group.kind
        && g.members.iter().map(|m| &m.uuid).collect::<Vec<_>>()
          == group.members.iter().map(|m| &m.uuid).collect::<Vec<_>>()
    });
    let mut started = if existed_before && group.started_hint_ms > 0 {
      group.started_hint_ms.min(now_ms)
    } else {
      now_ms
    };
    // 同组刚在同一毫秒关旧又开新：起始错开 1ms，免得清洗去重
    // 把两段并成一段。
    if history.iter().any(|e| {
      e.ended_at_ms != 0 && e.started_at_ms == started && group.matches_entry(e)
    }) {
      started = started.saturating_add(1);
    }
    history.push(ProxyShareHistoryEntry {
      provider_id: group.provider_id.clone(),
      fingerprint: group.fingerprint.clone(),
      node_label: group.node_label.clone(),
      members: group.members.clone(),
      kind: group.kind,
      started_at_ms: started,
      ended_at_ms: 0,
    });
  }
  *history = sanitize_proxy_share_history(std::mem::take(history), now_ms);
  *history != original
}

/// 池同步合并：墓碑先行（deleted_at >= updated_at 才删，删后重建更新的
/// 池可活），同 id 按 updated_at LWW，平局按序列化内容确定性取大，
/// 双机同输入同结果。返回是否改变本地。
pub fn merge_proxy_pools(
  local_pools: &mut Vec<ProxyPool>,
  local_tombstones: &mut Vec<ProxyPoolTombstone>,
  incoming_pools: Vec<ProxyPool>,
  incoming_tombstones: Vec<ProxyPoolTombstone>,
) -> bool {
  let before_pools = local_pools.clone();
  let before_tombs = local_tombstones.clone();
  for tomb in incoming_tombstones {
    match local_tombstones
      .iter_mut()
      .find(|t| t.pool_id == tomb.pool_id)
    {
      Some(existing) => {
        existing.deleted_at_ms = existing.deleted_at_ms.max(tomb.deleted_at_ms)
      }
      None => local_tombstones.push(tomb),
    }
  }
  for pool in incoming_pools {
    if pool.id.trim().is_empty() {
      continue;
    }
    match local_pools.iter_mut().find(|p| p.id == pool.id) {
      Some(existing) => {
        let take = pool.updated_at_ms > existing.updated_at_ms
          || (pool.updated_at_ms == existing.updated_at_ms
            && serde_json::to_string(&pool).unwrap_or_default()
              > serde_json::to_string(&*existing).unwrap_or_default());
        if take {
          *existing = pool;
        }
      }
      None => local_pools.push(pool),
    }
  }
  let tombs = local_tombstones.clone();
  local_pools.retain(|p| {
    !tombs
      .iter()
      .any(|t| t.pool_id == p.id && t.deleted_at_ms >= p.updated_at_ms)
  });
  // 墓碑只留最近 64 条，防无限涨。
  local_tombstones.sort_by(|a, b| b.deleted_at_ms.cmp(&a.deleted_at_ms));
  local_tombstones.truncate(64);
  *local_pools != before_pools || *local_tombstones != before_tombs
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::providers::ProviderId;

  fn pool(id: &str, proxies: &[&str]) -> ProxyPool {
    ProxyPool {
      id: id.to_string(),
      name: id.to_string(),
      proxies: proxies.iter().map(|s| s.to_string()).collect(),
      backup_proxies: Vec::new(),
      timezone: None,
      updated_at_ms: 1,
    }
  }

  fn pool_with_backup(id: &str, proxies: &[&str], backup: &[&str]) -> ProxyPool {
    let mut p = pool(id, proxies);
    p.backup_proxies = backup.iter().map(|s| s.to_string()).collect();
    p
  }

  fn account(uuid: &str, pool_id: &str) -> AccountRecord {
    AccountRecord {
      provider_id: ProviderId::muse(),
      uuid: uuid.to_string(),
      alias: uuid.to_string(),
      created_at_ms: 1,
      auto_alias: false,
      proxy_url: None,
      proxy_pool_id: Some(pool_id.to_string()),
      proxy_pool_node_id: None,
      proxy_node_fingerprint: None,
      proxy_assignment_shared: false,
      proxy_assignment_pinned: false,
      proxy_assigned_at_ms: 0,
      proxy_home_node_id: None,
      proxy_home_node_fingerprint: None,
      proxy_home_shared: false,
      proxy_home_assigned_at_ms: 0,
      proxy_pairing_blocks: Vec::new(),
      timezone: None,
      avatar_url: None,
      custom_avatar_url: None,
        custom_still_avatar_url: None,
        custom_still_avatar_updated_at_ms: 0,
      quota_text: None,
      quota_percent: None,
      quota_detail: None,
      auth_state: Default::default(),
      cookie_expires_at_ms: None,
      cookie_session_only: false,
      lightweight_chat: false,
      gemini_web_experiment: None,
      gemini_web_experiment_updated_at_ms: 0,
      auth_updated_at_ms: 0,
      preserved_extra: Default::default(),
    }
  }

  fn account_as(provider_id: ProviderId, uuid: &str, pool_id: &str) -> AccountRecord {
    let mut a = account(uuid, pool_id);
    a.provider_id = provider_id;
    a
  }

  fn health(url: &str, ok: bool, cooldown_until_ms: u64) -> ProxyNodeHealth {
    health_as(ProviderId::muse(), url, ok, cooldown_until_ms)
  }

  fn health_as(
    provider_id: ProviderId,
    url: &str,
    ok: bool,
    cooldown_until_ms: u64,
  ) -> ProxyNodeHealth {
    ProxyNodeHealth {
      provider_id: Some(provider_id),
      fingerprint: manual_fingerprint(url),
      ok,
      latency_ms: ok.then_some(50),
      checked_at_ms: 1_000,
      cooldown_until_ms,
      message: String::new(),
    }
  }

  const N1: &str = "http://u:p@198.51.100.1:8001";
  const N2: &str = "http://u:p@198.51.100.2:8002";
  const N3: &str = "http://u:p@198.51.100.3:8003";
  const N4: &str = "http://u:p@198.51.100.4:8004";

  #[test]
  fn three_accounts_only_node4_healthy() {
    let pools = vec![pool("p", &[N1, N2, N3, N4])];
    let mut accounts = vec![account("a1", "p"), account("a2", "p"), account("a3", "p")];
    let bad = vec![
      health(N1, false, 10_000),
      health(N2, false, 10_000),
      health(N3, false, 10_000),
      health(N4, true, 0),
    ];
    let r = rebalance(&mut accounts, &pools, &bad, 5_000, true);
    // 只有一个健康节点：三号都可用、自动共用 4（一主两共用）。
    assert_eq!((r.assigned, r.waiting), (3, 0));
    assert!(accounts.iter().all(|a| {
      a.proxy_node_fingerprint.as_deref() == Some(manual_fingerprint(N4).as_str())
    }));
    assert_eq!(accounts.iter().filter(|a| !a.proxy_assignment_shared).count(), 1);
    assert!(!accounts[0].proxy_assignment_shared);
    // 无任何可用节点才待分配。
    let all_bad: Vec<_> = [N1, N2, N3, N4].iter().map(|n| health(n, false, 10_000)).collect();
    let mut none = vec![account("a1", "p")];
    assert_eq!(rebalance(&mut none, &pools, &all_bad, 5_000, true).waiting, 1);
    // 半小时后 1-3 恢复：共用号自动拆回排他，主号在 4 不迁。
    let good = vec![
      health(N1, true, 0),
      health(N2, true, 0),
      health(N3, true, 0),
      health(N4, true, 0),
    ];
    let r = rebalance(&mut accounts, &pools, &good, 2_000_000, true);
    assert_eq!((r.assigned, r.waiting), (3, 0));
    assert_eq!(
      accounts[0].proxy_node_fingerprint.as_deref(),
      Some(manual_fingerprint(N4).as_str())
    );
    let fps: HashSet<_> = accounts
      .iter()
      .filter_map(|a| a.proxy_node_fingerprint.clone())
      .collect();
    assert_eq!(fps.len(), 3);
  }

  #[test]
  fn cross_pool_fingerprint_exclusive() {
    // 同一节点不同写法（大小写/socks5h）归一，跨池只能一号。
    assert_eq!(
      manual_fingerprint("HTTP://u:p@198.51.100.1:8001"),
      manual_fingerprint(N1)
    );
    let pools = vec![pool("p1", &[N1]), pool("p2", &[N1, N2])];
    let mut accounts = vec![account("a1", "p1"), account("a2", "p2")];
    let r = rebalance(&mut accounts, &pools, &[health(N1, true, 0)], 5_000, true);
    assert_eq!((r.assigned, r.waiting), (2, 0));
    assert_ne!(
      accounts[0].proxy_node_fingerprint,
      accounts[1].proxy_node_fingerprint
    );
  }

  #[test]
  fn automatic_temp_share_returns_to_exclusive_when_free() {
    let pools = vec![pool("p", &[N1, N2])];
    let mut accounts = vec![account("a1", "p"), account("a2", "p")];
    let one_bad = vec![health(N1, true, 0), health(N2, false, 10_000)];
    rebalance(&mut accounts, &pools, &one_bad, 5_000, true);
    assert!(accounts[1].proxy_assignment_shared); // 自动共用
    assert!(!accounts[1].proxy_assignment_pinned);
    assert_eq!(
      accounts[0].proxy_node_fingerprint,
      accounts[1].proxy_node_fingerprint
    );
    let good = vec![health(N1, true, 0), health(N2, true, 0)];
    rebalance(&mut accounts, &pools, &good, 20_000, true);
    assert!(!accounts[1].proxy_assignment_shared);
    assert_eq!(
      accounts[1].proxy_node_fingerprint.as_deref(),
      Some(manual_fingerprint(N2).as_str())
    );
  }

  #[test]
  fn manual_share_is_pinned_until_returned_to_automatic() {
    let pools = vec![pool("p", &[N1, N2, N3])];
    let good = vec![health(N1, true, 0), health(N2, true, 0), health(N3, true, 0)];
    let mut accounts = vec![account("a1", "p"), account("a2", "p")];
    rebalance(&mut accounts, &pools, &good, 5_000, true);
    assert_eq!(
      accounts[0].proxy_node_fingerprint.as_deref(),
      Some(manual_fingerprint(N1).as_str())
    );
    assert_eq!(
      accounts[1].proxy_node_fingerprint.as_deref(),
      Some(manual_fingerprint(N2).as_str())
    );

    // N2/N3 都空闲也必须尊重手工选择：钉住共用 a1 的 N1，
    // 紧接着的 rebalance 和之后的周期 rebalance 都不能拆走或均衡挪走。
    share_manually(
      &mut accounts,
      &pools,
      &good,
      1,
      Some(&manual_node_id(N1)),
      5_100,
    )
    .unwrap();
    rebalance(&mut accounts, &pools, &good, 5_200, false);
    rebalance(&mut accounts, &pools, &good, 20_000, true);
    assert!(accounts[1].proxy_assignment_shared);
    assert!(accounts[1].proxy_assignment_pinned);
    assert_eq!(
      accounts[1].proxy_node_fingerprint.as_deref(),
      Some(manual_fingerprint(N1).as_str())
    );
    assert!(!accounts[0].proxy_assignment_shared);

    // 退回自动只清钉住；随后 rebalance 立即把临时共用拆到空闲节点。
    return_to_automatic(&mut accounts, 1).unwrap();
    rebalance(&mut accounts, &pools, &good, 21_000, true);
    assert!(!accounts[1].proxy_assignment_shared);
    assert!(!accounts[1].proxy_assignment_pinned);
    assert_eq!(
      accounts[1].proxy_node_fingerprint.as_deref(),
      Some(manual_fingerprint(N2).as_str())
    );

    // 所选节点同平台空闲时不是假共用，而是钉住独占。
    share_manually(
      &mut accounts,
      &pools,
      &good,
      1,
      Some(&manual_node_id(N3)),
      22_000,
    )
    .unwrap();
    rebalance(&mut accounts, &pools, &good, 22_100, true);
    assert!(!accounts[1].proxy_assignment_shared);
    assert!(accounts[1].proxy_assignment_pinned);
    assert_eq!(
      accounts[1].proxy_node_fingerprint.as_deref(),
      Some(manual_fingerprint(N3).as_str())
    );
  }

  #[test]
  fn manual_share_rejects_cooldown_without_changing_assignment() {
    let pools = vec![pool("p", &[N1, N2])];
    let health = vec![health(N1, true, 0), health(N2, false, 10_000)];
    let mut accounts = vec![account("a1", "p"), account("a2", "p")];
    rebalance(&mut accounts, &pools, &health, 5_000, true);
    let before = (
      accounts[1].proxy_pool_node_id.clone(),
      accounts[1].proxy_node_fingerprint.clone(),
      accounts[1].proxy_assignment_shared,
      accounts[1].proxy_assignment_pinned,
    );
    let err = share_manually(
      &mut accounts,
      &pools,
      &health,
      1,
      Some(&manual_node_id(N2)),
      5_100,
    )
    .unwrap_err();
    assert!(err.contains("冷却"), "{err}");
    assert_eq!(
      before,
      (
        accounts[1].proxy_pool_node_id.clone(),
        accounts[1].proxy_node_fingerprint.clone(),
        accounts[1].proxy_assignment_shared,
        accounts[1].proxy_assignment_pinned,
      )
    );
  }

  #[test]
  fn manual_conflict_blocked_then_force_evicts() {
    let pools = vec![pool("p", &[N1])];
    let mut accounts = vec![account("a1", "p"), account("a2", "p")];
    rebalance(&mut accounts, &pools, &[], 5_000, true);
    let node_id = manual_node_id(N1);
    let err = assign_specific(&mut accounts, &pools, &[], 1, &node_id, false, 6_000).unwrap_err();
    assert!(err.contains("a1"), "{err}");
    let evicted = assign_specific(&mut accounts, &pools, &[], 1, &node_id, true, 6_000).unwrap();
    assert_eq!(evicted.as_deref(), Some("a1"));
    assert!(accounts[0].proxy_pool_node_id.is_none());
  }

  #[test]
  fn sync_conflict_deterministic_and_tombstone() {
    let pools = vec![pool("p", &[N1, N2])];
    let mk = || {
      let mut a = vec![account("a1", "p"), account("a2", "p")];
      for (i, at) in [(0, 100), (1, 200)] {
        a[i].proxy_pool_node_id = Some(manual_node_id(N1));
        a[i].proxy_node_fingerprint = Some(manual_fingerprint(N1));
        a[i].proxy_assigned_at_ms = at;
      }
      a
    };
    let (mut x, mut y) = (mk(), mk());
    y.reverse(); // 双机账号顺序不同也同结果
    rebalance(&mut x, &pools, &[], 5_000, true);
    rebalance(&mut y, &pools, &[], 5_000, true);
    let fp = |v: &[AccountRecord], u: &str| {
      v.iter()
        .find(|a| a.uuid == u)
        .and_then(|a| a.proxy_node_fingerprint.clone())
    };
    assert_eq!(fp(&x, "a2"), Some(manual_fingerprint(N1))); // 新者胜
    assert_eq!(fp(&x, "a1"), fp(&y, "a1"));
    assert_eq!(fp(&x, "a2"), fp(&y, "a2"));

    let mut local = vec![pool("p", &[N1])];
    let mut tombs = Vec::new();
    assert!(merge_proxy_pools(
      &mut local,
      &mut tombs,
      vec![],
      vec![ProxyPoolTombstone {
        pool_id: "p".to_string(),
        deleted_at_ms: 2,
      }],
    ));
    assert!(local.is_empty());
    // 旧池再同步不复活；更新的重建可以。
    merge_proxy_pools(&mut local, &mut tombs, vec![pool("p", &[N1])], vec![]);
    assert!(local.is_empty());
    let mut rebuilt = pool("p", &[N2]);
    rebuilt.updated_at_ms = 3;
    merge_proxy_pools(&mut local, &mut tombs, vec![rebuilt], vec![]);
    assert_eq!(local.len(), 1);
  }


  #[test]
  fn excess_sharing_balanced_and_sticky() {
    let pools = vec![pool("p", &[N1, N2])];
    let mut accounts: Vec<_> = (1..=5).map(|i| account(&format!("a{i}"), "p")).collect();
    let good = vec![health(N1, true, 0), health(N2, true, 0)];
    rebalance(&mut accounts, &pools, &good, 5_000, true);
    let loads = node_loads(&accounts);
    let mut counts: Vec<_> = loads.values().copied().collect();
    counts.sort();
    assert_eq!(counts, vec![2, 3]); // 最多差 1
    let before: Vec<_> = accounts.iter().map(|a| a.proxy_node_fingerprint.clone()).collect();
    rebalance(&mut accounts, &pools, &good, 6_000, true);
    let after: Vec<_> = accounts.iter().map(|a| a.proxy_node_fingerprint.clone()).collect();
    assert_eq!(before, after); // 粘性不乱跳
  }

  #[test]
  fn migration_preserves_every_existing_exit() {
    const TEMPLATE: &str = "http://{account}:token@198.51.100.9:9000";
    let mut a1 = account("a1", "unused");
    a1.proxy_pool_id = None;
    a1.proxy_url = Some(N1.to_string());
    a1.timezone = Some("Asia/Tokyo".to_string());
    let mut a2 = account("a2", "unused");
    a2.proxy_pool_id = None;
    // 同一节点不同写法：去重且共用现状保留。
    a2.proxy_url = Some("HTTP://u:p@198.51.100.1:8001".to_string());
    a2.timezone = Some("America/New_York".to_string());
    let mut a3 = account("a3", "unused");
    a3.proxy_pool_id = None;
    a3.proxy_url = Some(N1.to_string());
    let mut a4 = account("a4", "unused");
    a4.proxy_pool_id = None;
    a4.proxy_url = Some(N2.to_string());
    let mut a5 = account("a5", "unused");
    a5.proxy_pool_id = None;
    a5.proxy_url = Some(TEMPLATE.to_string());
    let mut a6 = account("a6", "unused");
    a6.proxy_pool_id = None;
    a6.proxy_url = Some(TEMPLATE.to_string());
    let mut empty = account("a7", "unused");
    empty.proxy_pool_id = None;
    let bound = account("a8", "old");
    let old_pool = pool("old", &[N3]);
    let mut accounts = vec![a1, a2, a3, a4, a5, a6, empty, bound];
    let original: Vec<Option<String>> =
      accounts.iter().map(|a| a.proxy_url.clone()).collect();

    let plan = plan_existing_proxy_migration(&accounts, &[old_pool.clone()]);
    assert_eq!(plan.proxies.len(), 3); // N1 / N2 / 模板
    assert_eq!(plan.entries.len(), 6);
    assert_eq!((plan.skipped_empty, plan.skipped_bound), (1, 1));
    assert!(!plan.entries[0].assignment_shared);
    assert!(plan.entries[1].assignment_shared);
    assert_eq!(plan.entries[1].peer_indices, vec![0, 2]);
    assert!(plan.entries[4].templated && plan.entries[4].peer_indices.is_empty());

    let migrated = apply_existing_proxy_migration(
      &mut accounts,
      &plan,
      "migrated".to_string(),
      "现有独立代理".to_string(),
      10_000,
    )
    .unwrap();
    assert_eq!(migrated.timezone, None);
    for (idx, account) in accounts.iter().enumerate().take(6) {
      assert_eq!(account.proxy_pool_id.as_deref(), Some("migrated"));
      assert!(account.proxy_url.is_none());
      assert!(account.proxy_assignment_pinned);
      assert_eq!(
        account.proxy_node_fingerprint.as_deref(),
        Some(manual_fingerprint(original[idx].as_deref().unwrap()).as_str()),
        "账号 {idx} 出口必须与迁移前一致"
      );
    }
    assert_eq!(accounts[0].timezone.as_deref(), Some("Asia/Tokyo"));
    assert_eq!(accounts[1].timezone.as_deref(), Some("America/New_York"));
    assert!(accounts[6].proxy_pool_id.is_none() && accounts[6].proxy_url.is_none());
    assert_eq!(accounts[7].proxy_pool_id.as_deref(), Some("old"));

    // 负载 3/1 且有模板：健康再平衡也不能均衡/拆分挪走钉住的原出口。
    let pools = vec![old_pool, migrated];
    let good = vec![
      health(N1, true, 0),
      health(N2, true, 0),
      health(N3, true, 0),
      health(TEMPLATE, true, 0),
    ];
    rebalance(&mut accounts, &pools, &good, 20_000, true);
    for idx in 0..3 {
      assert_eq!(
        accounts[idx].proxy_node_fingerprint.as_deref(),
        Some(manual_fingerprint(N1).as_str())
      );
    }
    assert_eq!(
      accounts[3].proxy_node_fingerprint.as_deref(),
      Some(manual_fingerprint(N2).as_str())
    );

    // 原节点确认不可用时钉住不挡 failover，且不直连。
    let n1_bad = vec![
      health(N1, false, 90_000),
      health(N2, true, 0),
      health(TEMPLATE, true, 0),
    ];
    rebalance(&mut accounts, &pools, &n1_bad, 30_000, true);
    assert!(accounts[0].proxy_pool_node_id.is_some());
    assert_ne!(
      accounts[0].proxy_node_fingerprint.as_deref(),
      Some(manual_fingerprint(N1).as_str())
    );
    assert!(!accounts[0].proxy_assignment_pinned);
  }

  #[test]
  fn rebinding_pins_original_node_even_when_free_node_exists() {
    let pools = vec![pool("p", &[N1, N2])];
    let mut accounts = vec![account("a1", "p"), account("a2", "p"), account("a3", "p")];
    assert!(pin_original_proxy(&mut accounts, &pools, 0, N1, 5_000));
    // a2 原来就和 a1 共用 N1：池里有空闲 N2 也先钉原节点。
    assert!(pin_original_proxy(&mut accounts, &pools, 1, N1, 5_000));
    assert!(accounts[1].proxy_assignment_shared);
    assert!(accounts[1].proxy_assignment_pinned);
    // 原代理不在池里：不硬钉，交正常分配。
    assert!(!pin_original_proxy(&mut accounts, &pools, 2, N3, 5_000));
    let good = vec![health(N1, true, 0), health(N2, true, 0)];
    rebalance(&mut accounts, &pools, &good, 6_000, true);
    assert_eq!(
      accounts[1].proxy_node_fingerprint.as_deref(),
      Some(manual_fingerprint(N1).as_str())
    );
    assert_eq!(
      accounts[2].proxy_node_fingerprint.as_deref(),
      Some(manual_fingerprint(N2).as_str())
    );
  }

  #[test]
  fn active_temporary_share_is_not_moved_until_idle() {
    let pools = vec![pool("p", &[N1, N2])];
    let mut accounts = vec![account("a1", "p"), account("a2", "p")];
    // N2 先坏：a2 自动临时共用 N1，不不可用。
    let one_bad = vec![health(N1, true, 0), health(N2, false, 10_000)];
    rebalance(&mut accounts, &pools, &one_bad, 5_000, true);
    assert!(accounts[1].proxy_assignment_shared);
    // N2 恢复但 a2 正在用：不中途迁走。
    let good = vec![health(N1, true, 0), health(N2, true, 0)];
    let busy: HashSet<usize> = [1].into_iter().collect();
    rebalance_deferring(&mut accounts, &pools, &good, 20_000, true, &busy);
    assert!(accounts[1].proxy_assignment_shared);
    assert_eq!(
      accounts[1].proxy_node_fingerprint.as_deref(),
      Some(manual_fingerprint(N1).as_str())
    );
    // 空闲/下次打开前再平衡：自动拆回排他 N2。
    rebalance(&mut accounts, &pools, &good, 21_000, true);
    assert!(!accounts[1].proxy_assignment_shared);
    assert_eq!(
      accounts[1].proxy_node_fingerprint.as_deref(),
      Some(manual_fingerprint(N2).as_str())
    );
    // 正在用时当前节点确认不可用：仍立即 failover 临时共用，不直连。
    let n2_bad = vec![health(N1, true, 0), health(N2, false, 90_000)];
    rebalance_deferring(&mut accounts, &pools, &n2_bad, 30_000, true, &busy);
    assert!(accounts[1].proxy_assignment_shared);
    assert_eq!(
      accounts[1].proxy_node_fingerprint.as_deref(),
      Some(manual_fingerprint(N1).as_str())
    );
  }
  #[test]
  fn cross_platform_same_nodes_are_exclusive_and_loads_are_separate() {
    let pools = vec![pool("p", &[N1, N2])];
    let mut accounts = vec![
      account("m1", "p"),
      account("m2", "p"),
      account("m3", "p"),
      account_as(ProviderId::hark(), "h1", "p"),
      account_as(ProviderId::hark(), "h2", "p"),
    ];
    let good = vec![health(N1, true, 0), health(N2, true, 0)];
    rebalance(&mut accounts, &pools, &good, 5_000, true);

    // Muse 三号对两节点必有一号同平台共用；Hark 两号仍各自排他，
    // Muse 的占用和负载不能把 Hark 挤成共用。
    assert_eq!(
      accounts[..3]
        .iter()
        .filter(|a| a.proxy_assignment_shared)
        .count(),
      1
    );
    assert!(accounts[3..].iter().all(|a| !a.proxy_assignment_shared));
    assert_ne!(
      accounts[3].proxy_node_fingerprint,
      accounts[4].proxy_node_fingerprint
    );
    let loads = node_loads(&accounts);
    assert_eq!(loads.values().sum::<usize>(), 5);
    assert!(loads
      .iter()
      .filter(|((provider, _), _)| provider == "hark")
      .all(|(_, &load)| load == 1));

    // 手工改派到另一平台已排他的节点也不冲突、不挤人。
    let muse_node = accounts[0].proxy_pool_node_id.clone().unwrap();
    assert_eq!(
      assign_specific(&mut accounts, &pools, &[], 3, &muse_node, false, 6_000).unwrap(),
      None
    );
    assert_eq!(
      accounts[0].proxy_node_fingerprint,
      accounts[3].proxy_node_fingerprint
    );
  }

  #[test]
  fn legacy_cross_platform_shared_label_converges_without_moving() {
    let pools = vec![pool("p", &[N1, N2])];
    let mut accounts = vec![
      account("m1", "p"),
      account_as(ProviderId::hark(), "h1", "p"),
    ];
    for a in &mut accounts {
      a.proxy_pool_node_id = Some(manual_node_id(N1));
      a.proxy_node_fingerprint = Some(manual_fingerprint(N1));
      a.proxy_assignment_pinned = true;
    }
    // 旧全局语义下 Hark 被标成共用；即使 N2 空闲，升级也只改标签，
    // 原出口和钉住状态都不动。
    accounts[1].proxy_assignment_shared = true;
    let good = vec![health(N1, true, 0), health(N2, true, 0)];
    rebalance(&mut accounts, &pools, &good, 5_000, true);
    assert!(accounts.iter().all(|a| {
      a.proxy_node_fingerprint.as_deref() == Some(manual_fingerprint(N1).as_str())
        && !a.proxy_assignment_shared
        && a.proxy_assignment_pinned
    }));
  }

  #[test]
  fn migration_does_not_record_cross_platform_sharing() {
    let mut muse = account("m1", "unused");
    muse.proxy_pool_id = None;
    muse.proxy_url = Some(N1.to_string());
    let mut hark = account_as(ProviderId::hark(), "h1", "unused");
    hark.proxy_pool_id = None;
    hark.proxy_url = Some(N1.to_string());
    let plan = plan_existing_proxy_migration(&[muse, hark], &[]);
    assert_eq!(plan.proxies.len(), 1);
    assert!(plan
      .entries
      .iter()
      .all(|e| !e.assignment_shared && e.peer_indices.is_empty()));
  }
  #[test]
  fn backup_only_when_main_would_exceed_two_per_node() {
    let pools = vec![pool_with_backup("p", &[N1], &[N2])];
    let good = vec![health(N1, true, 0), health(N2, true, 0)];
    let fp = |a: &AccountRecord| a.proxy_node_fingerprint.clone();
    // 2 号：主节点共用到 2，备用平常不用。
    let mut two = vec![account("a1", "p"), account("a2", "p")];
    rebalance(&mut two, &pools, &good, 5_000, true);
    assert!(two.iter().all(|a| fp(a) == Some(manual_fingerprint(N1))));
    // 跨平台各 2 号也一样：阈值同平台算，备用仍不用。
    let mut cross = vec![
      account("a1", "p"),
      account("a2", "p"),
      account_as(ProviderId::hark(), "h1", "p"),
      account_as(ProviderId::hark(), "h2", "p"),
    ];
    rebalance(&mut cross, &pools, &good, 5_000, true);
    assert!(cross.iter().all(|a| fp(a) == Some(manual_fingerprint(N1))));
    // 3 号再挤就要 3 号一主节点：启用健康备用，备用内排他。
    let mut three = vec![account("a1", "p"), account("a2", "p"), account("a3", "p")];
    rebalance(&mut three, &pools, &good, 5_000, true);
    assert_eq!(three.iter().filter(|a| fp(a) == Some(manual_fingerprint(N1))).count(), 2);
    assert_eq!(fp(&three[2]), Some(manual_fingerprint(N2)));
    assert!(!three[2].proxy_assignment_shared);
    // 4 号：备用也共用到 2。
    let mut four = vec![
      account("a1", "p"),
      account("a2", "p"),
      account("a3", "p"),
      account("a4", "p"),
    ];
    rebalance(&mut four, &pools, &good, 5_000, true);
    assert_eq!(four.iter().filter(|a| fp(a) == Some(manual_fingerprint(N1))).count(), 2);
    assert_eq!(four.iter().filter(|a| fp(a) == Some(manual_fingerprint(N2))).count(), 2);
    // 备用未知（未确认健康）不抢先启用；备用全坏也一样，宁可主节点超 2。
    for health in [
      vec![health(N1, true, 0)],
      vec![health(N1, true, 0), health(N2, false, 10_000)],
    ] {
      let mut a = vec![account("a1", "p"), account("a2", "p"), account("a3", "p")];
      let r = rebalance(&mut a, &pools, &health, 5_000, true);
      assert_eq!((r.assigned, r.waiting), (3, 0));
      assert!(a.iter().all(|x| fp(x) == Some(manual_fingerprint(N1))));
    }
    // 备用不够：5 号超 2 均衡挤（3/2），账号不不可用；全坏才待分配。
    let mut five: Vec<_> = (1..=5).map(|i| account(&format!("a{i}"), "p")).collect();
    let r = rebalance(&mut five, &pools, &good, 5_000, true);
    assert_eq!((r.assigned, r.waiting), (5, 0));
    assert_eq!(five.iter().filter(|a| fp(a) == Some(manual_fingerprint(N1))).count(), 3);
    assert_eq!(five.iter().filter(|a| fp(a) == Some(manual_fingerprint(N2))).count(), 2);
    let all_bad = vec![health(N1, false, 10_000), health(N2, false, 10_000)];
    assert_eq!(rebalance(&mut five, &pools, &all_bad, 6_000, true).waiting, 5);
  }

  #[test]
  fn backup_failover_recovers_to_main_when_idle_and_pinned_stays() {
    let pools = vec![pool_with_backup("p", &[N1, N2], &[N3])];
    let good = vec![health(N1, true, 0), health(N2, true, 0), health(N3, true, 0)];
    let mut accounts: Vec<_> = (1..=4).map(|i| account(&format!("a{i}"), "p")).collect();
    rebalance(&mut accounts, &pools, &good, 5_000, true);
    assert!(accounts
      .iter()
      .all(|a| a.proxy_node_fingerprint.as_deref() != Some(manual_fingerprint(N3).as_str())));
    // N2 坏：剩一个主节点已 2 号，掉下来的两号进备用（排他+共用）。
    let n2_bad = vec![health(N1, true, 0), health(N2, false, 10_000), health(N3, true, 0)];
    rebalance(&mut accounts, &pools, &n2_bad, 6_000, true);
    let on_backup: Vec<usize> = accounts
      .iter()
      .enumerate()
      .filter(|(_, a)| a.proxy_node_fingerprint.as_deref() == Some(manual_fingerprint(N3).as_str()))
      .map(|(i, _)| i)
      .collect();
    assert_eq!(on_backup.len(), 2);
    // N2 恢复但备用号正在用（busy）：不硬切；空闲后周期再平衡迁回主节点。
    let busy: HashSet<usize> = on_backup.iter().copied().collect();
    rebalance_deferring(&mut accounts, &pools, &good, 20_000, true, &busy);
    assert!(on_backup.iter().all(|&i| {
      accounts[i].proxy_node_fingerprint.as_deref() == Some(manual_fingerprint(N3).as_str())
    }));
    rebalance(&mut accounts, &pools, &good, 21_000, true);
    assert!(accounts
      .iter()
      .all(|a| a.proxy_node_fingerprint.as_deref() != Some(manual_fingerprint(N3).as_str())));
    assert_eq!(
      accounts
        .iter()
        .filter(|a| a.proxy_node_fingerprint.as_deref() == Some(manual_fingerprint(N2).as_str()))
        .count(),
      2
    );
    // 手工钉在备用：主节点有容量也不自动迁回。
    let mut pinned = vec![account("a1", "p"), account("a2", "p")];
    rebalance(&mut pinned, &pools, &good, 5_000, true);
    share_manually(&mut pinned, &pools, &good, 1, Some(&manual_node_id(N3)), 5_100).unwrap();
    rebalance(&mut pinned, &pools, &good, 20_000, true);
    assert!(pinned[1].proxy_assignment_pinned);
    assert_eq!(
      pinned[1].proxy_node_fingerprint.as_deref(),
      Some(manual_fingerprint(N3).as_str())
    );
  }

  #[test]
  fn per_platform_health_only_moves_the_bad_platform() {
    let pools = vec![pool("p", &[N1, N2])];
    let mut accounts = vec![
      account("m1", "p"),
      account_as(ProviderId::hark(), "h1", "p"),
    ];
    for a in &mut accounts {
      a.proxy_pool_node_id = Some(manual_node_id(N1));
      a.proxy_node_fingerprint = Some(manual_fingerprint(N1));
      a.proxy_assignment_pinned = true;
    }
    // 同一节点 Muse 通、Hark 不通；两号都在用（busy）也只迁 Hark，
    // Muse 出口和钉住都不动，Hark 钉住清掉。
    let health = vec![
      health(N1, true, 0),
      health(N2, true, 0),
      health_as(ProviderId::hark(), N1, false, 90_000),
      health_as(ProviderId::hark(), N2, true, 0),
    ];
    let busy: HashSet<usize> = [0, 1].into_iter().collect();
    rebalance_deferring(&mut accounts, &pools, &health, 5_000, true, &busy);
    assert_eq!(
      accounts[0].proxy_node_fingerprint.as_deref(),
      Some(manual_fingerprint(N1).as_str())
    );
    assert!(accounts[0].proxy_assignment_pinned);
    assert_eq!(
      accounts[1].proxy_node_fingerprint.as_deref(),
      Some(manual_fingerprint(N2).as_str())
    );
    assert!(!accounts[1].proxy_assignment_pinned);
  }

  #[test]
  fn all_bad_for_one_platform_waits_without_touching_the_other() {
    let pools = vec![pool("p", &[N1, N2])];
    let mut accounts = vec![
      account("m1", "p"),
      account_as(ProviderId::hark(), "h1", "p"),
    ];
    let health = vec![
      health(N1, true, 0),
      health(N2, true, 0),
      health_as(ProviderId::hark(), N1, false, 90_000),
      health_as(ProviderId::hark(), N2, false, 90_000),
    ];
    let r = rebalance(&mut accounts, &pools, &health, 5_000, true);
    assert_eq!((r.assigned, r.waiting), (1, 1));
    assert!(accounts[0].proxy_pool_node_id.is_some());
    assert!(accounts[1].proxy_pool_node_id.is_none());
  }

  #[test]
  fn backup_activates_only_on_own_platform_health() {
    let pools = vec![pool_with_backup("p", &[N1], &[N2])];
    let mut accounts: Vec<_> = (1..=3)
      .map(|i| account_as(ProviderId::hark(), &format!("h{i}"), "p"))
      .collect();
    // 备用只对 Muse 确认健康：Hark 视角未知，不启用，宁可主节点超 2。
    let muse_only = vec![
      health_as(ProviderId::hark(), N1, true, 0),
      health(N2, true, 0),
    ];
    rebalance(&mut accounts, &pools, &muse_only, 5_000, true);
    assert!(accounts.iter().all(|a| {
      a.proxy_node_fingerprint.as_deref() == Some(manual_fingerprint(N1).as_str())
    }));
    // Hark 自己探到备用健康后才启用。
    let hark_good = vec![
      health_as(ProviderId::hark(), N1, true, 0),
      health_as(ProviderId::hark(), N2, true, 0),
    ];
    rebalance(&mut accounts, &pools, &hark_good, 6_000, true);
    assert_eq!(
      accounts
        .iter()
        .filter(|a| a.proxy_node_fingerprint.as_deref() == Some(manual_fingerprint(N2).as_str()))
        .count(),
      1
    );
  }

  #[test]
  fn legacy_global_health_is_never_platform_health() {
    let legacy = |url: &str, ok: bool, cooldown: u64| ProxyNodeHealth {
      provider_id: None,
      ..health(url, ok, cooldown)
    };
    // 旧全局坏记录不能把任何平台的号迁走，旧全局健康也不能启用备用。
    assert_eq!(
      health_state(&[legacy(N1, false, 90_000)], "hark", &manual_fingerprint(N1), 5_000),
      HealthState::Unknown
    );
    let pools = vec![pool_with_backup("p", &[N1], &[N2])];
    let mut accounts: Vec<_> = (1..=3)
      .map(|i| account_as(ProviderId::hark(), &format!("h{i}"), "p"))
      .collect();
    accounts[0].proxy_pool_node_id = Some(manual_node_id(N1));
    accounts[0].proxy_node_fingerprint = Some(manual_fingerprint(N1));
    accounts[0].proxy_assignment_pinned = true;
    let old = vec![legacy(N1, false, 90_000), legacy(N2, true, 0)];
    rebalance(&mut accounts, &pools, &old, 5_000, true);
    assert!(accounts.iter().all(|a| {
      a.proxy_node_fingerprint.as_deref() == Some(manual_fingerprint(N1).as_str())
    }));
    assert!(accounts[0].proxy_assignment_pinned);
  }

  fn place(a: &mut AccountRecord, url: &str, shared: bool, pinned: bool) {
    a.proxy_pool_node_id = Some(manual_node_id(url));
    a.proxy_node_fingerprint = Some(manual_fingerprint(url));
    a.proxy_assignment_shared = shared;
    a.proxy_assignment_pinned = pinned;
    a.proxy_assigned_at_ms = 1_000;
  }
  fn remember(a: &mut AccountRecord, url: &str, shared: bool) {
    a.proxy_home_node_id = Some(manual_node_id(url));
    a.proxy_home_node_fingerprint = Some(manual_fingerprint(url));
    a.proxy_home_shared = shared;
    a.proxy_home_assigned_at_ms = 1_000;
  }
  fn at(a: &AccountRecord, url: &str) -> bool {
    a.proxy_node_fingerprint.as_deref() == Some(manual_fingerprint(url).as_str())
  }

  #[test]
  fn pinned_home_returns_from_temp_share_and_other_exclusive() {
    let pools = vec![pool("p", &[N1, N2])];
    let mut accounts = vec![account("a1", "p"), account("a2", "p")];
    place(&mut accounts[0], N1, false, false);
    place(&mut accounts[1], N2, false, true);
    rebalance(&mut accounts, &pools, &[health(N1,true,0),health(N2,false,90_000)], 5_000, true);
    assert!(at(&accounts[1], N1) && accounts[1].proxy_assignment_shared);
    assert_eq!(accounts[1].proxy_home_node_fingerprint.as_deref(), Some(manual_fingerprint(N2).as_str()));
    rebalance(&mut accounts, &pools, &[health(N1,true,0),health(N2,true,0)], 20_000, true);
    assert!(at(&accounts[1], N2) && accounts[1].proxy_assignment_pinned && !accounts[1].proxy_assignment_shared);
    assert!(accounts[1].proxy_home_node_fingerprint.is_none());

    let pools = vec![pool("p", &[N1, N2, N3])];
    let mut accounts = vec![account("a1", "p")];
    place(&mut accounts[0], N1, false, true);
    rebalance(&mut accounts, &pools, &[health(N1,false,90_000),health(N2,true,0),health(N3,true,0)], 5_000, true);
    assert!(at(&accounts[0], N2) && !accounts[0].proxy_assignment_shared);
    rebalance(&mut accounts, &pools, &[health(N1,true,0),health(N2,true,0),health(N3,true,0)], 20_000, true);
    assert!(at(&accounts[0], N1) && accounts[0].proxy_assignment_pinned);
  }

  #[test]
  fn home_beats_waiting_and_busy_home_is_reserved() {
    let pools = vec![pool("p", &[N1, N2, N3])];
    let good = [health(N1,true,0),health(N2,true,0),health(N3,true,0)];
    let make = || {
      let mut v = vec![account("a1","p"),account("a2","p"),account("a3","p")];
      place(&mut v[1], N1, false, false);
      place(&mut v[2], N1, true, false);
      remember(&mut v[2], N2, false);
      v
    };
    let mut accounts = make();
    rebalance(&mut accounts, &pools, &good, 5_000, true);
    assert!(at(&accounts[2], N2) && accounts[2].proxy_assignment_pinned);
    assert!(at(&accounts[0], N3));

    let mut accounts = make();
    rebalance_deferring(&mut accounts, &pools, &good, 5_000, true, &HashSet::from([2]));
    assert!(at(&accounts[2], N1), "活动页不硬切");
    assert!(at(&accounts[0], N3), "等待号不能抢保留的老家");
    rebalance(&mut accounts, &pools, &good, 6_000, true);
    assert!(at(&accounts[2], N2) && accounts[2].proxy_assignment_pinned);
  }

  #[test]
  fn occupied_or_unknown_home_is_not_forced_and_same_home_is_deterministic() {
    let pools = vec![pool("p", &[N1, N2])];
    let mut accounts = vec![account("a1","p"),account("a2","p"),account("a3","p")];
    place(&mut accounts[0], N1, false, false);
    place(&mut accounts[1], N1, true, false); remember(&mut accounts[1], N2, false);
    place(&mut accounts[2], N2, false, false);
    rebalance(&mut accounts, &pools, &[health(N1,true,0),health(N2,true,0)], 5_000, true);
    assert!(at(&accounts[1], N1) && accounts[1].proxy_home_node_fingerprint.is_some());
    assert!(at(&accounts[2], N2));
    // 未知不回家。
    accounts[2].proxy_pool_node_id = None; accounts[2].proxy_node_fingerprint = None;
    accounts.truncate(2);
    rebalance(&mut accounts, &pools, &[health(N1,true,0)], 6_000, true);
    // 普通临时拆分可用未知主节点，但不能冒充确认恢复而恢复钉住。
    assert!(!accounts[1].proxy_assignment_pinned);

    // 原主号与钉住共用号同老家：主号先回，共用号保留老家等空闲。
    let mut accounts = vec![account("a1","p"),account("a2","p")];
    place(&mut accounts[0], N1, false, true);
    place(&mut accounts[1], N1, true, true);
    rebalance(&mut accounts, &pools, &[health(N1,false,90_000),health(N2,true,0)], 5_000, true);
    rebalance(&mut accounts, &pools, &[health(N1,true,0),health(N2,true,0)], 20_000, true);
    assert!(at(&accounts[0], N1) && accounts[0].proxy_assignment_pinned);
    assert!(at(&accounts[1], N2) && accounts[1].proxy_home_node_fingerprint.is_some());
  }

  #[test]
  fn manual_intent_clears_home_and_platforms_are_isolated() {
    let pools = vec![pool("p", &[N1, N2, N3])];
    let mut accounts = vec![account("a1","p")];
    place(&mut accounts[0], N2, false, false); remember(&mut accounts[0], N1, false);
    assign_specific(&mut accounts, &pools, &[], 0, &manual_node_id(N3), false, 5_000).unwrap();
    assert!(accounts[0].proxy_home_node_fingerprint.is_none() && accounts[0].proxy_assignment_pinned);
    remember(&mut accounts[0], N1, false);
    return_to_automatic(&mut accounts, 0).unwrap();
    assert!(accounts[0].proxy_home_node_fingerprint.is_none());

    let pools = vec![pool("p", &[N1, N2])];
    let mut accounts = vec![account("m1","p"), account_as(ProviderId::hark(), "h1", "p")];
    place(&mut accounts[0], N1, false, true);
    place(&mut accounts[1], N1, false, true);
    let hark_bad = [health(N1,true,0),health(N2,true,0),health_as(ProviderId::hark(),N1,false,90_000),health_as(ProviderId::hark(),N2,true,0)];
    rebalance(&mut accounts, &pools, &hark_bad, 5_000, true);
    assert!(at(&accounts[0], N1) && accounts[0].proxy_assignment_pinned);
    assert!(at(&accounts[1], N2));
    let good = [health(N1,true,0),health(N2,true,0),health_as(ProviderId::hark(),N1,true,0),health_as(ProviderId::hark(),N2,true,0)];
    rebalance(&mut accounts, &pools, &good, 20_000, true);
    assert!(at(&accounts[1], N1) && accounts[1].proxy_assignment_pinned, "跨平台占用不挡回家");
  }

  #[test]
  fn legacy_account_without_home_fields_stays_without_home() {
    let a: AccountRecord = serde_json::from_value(serde_json::json!({
      "providerId": "muse", "uuid": "a1", "alias": "a1", "createdAtMs": 1,
      "proxyPoolId": "p", "proxyPoolNodeId": manual_node_id(N1),
      "proxyNodeFingerprint": manual_fingerprint(N1), "proxyAssignmentShared": true
    })).unwrap();
    assert!(a.proxy_home_node_id.is_none() && a.proxy_home_node_fingerprint.is_none());
    assert!(!a.proxy_home_shared && a.proxy_home_assigned_at_ms == 0);
  }

  fn block(a: &mut AccountRecord, url: &str) {
    a.proxy_pairing_blocks.push(ProxyPairingBlock {
      fingerprint: manual_fingerprint(url),
      blocked_until_ms: 1_000_000,
      updated_at_ms: 1_000,
      manual_override: false,
    });
  }

  #[test]
  fn pairing_block_excludes_only_that_account_and_platform() {
    let pools = vec![pool("p", &[N1, N2])];
    let good = [health(N1,true,0),health(N2,true,0),health_as(ProviderId::hark(),N1,true,0),health_as(ProviderId::hark(),N2,true,0)];
    let mut accounts = vec![account("a1","p"), account("a2","p"), account_as(ProviderId::hark(),"h1","p")];
    block(&mut accounts[0], N1);
    rebalance(&mut accounts, &pools, &good, 5_000, true);
    assert!(at(&accounts[0], N2), "本号避开");
    assert!(at(&accounts[1], N1), "同平台他号不受影响");
    assert!(at(&accounts[2], N1), "他平台不受影响");
    // 备用：主节点全被本号避开时可用健康备用，不直连不待分配。
    let pools = vec![pool_with_backup("p", &[N1], &[N2])];
    let mut accounts = vec![account("a1","p")];
    block(&mut accounts[0], N1);
    rebalance(&mut accounts, &pools, &[health(N1,true,0),health(N2,true,0)], 5_000, true);
    assert!(at(&accounts[0], N2));
    // 无替代：待分配，绝不回退坏配对。
    let pools = vec![pool("p", &[N1])];
    let mut accounts = vec![account("a1","p")];
    block(&mut accounts[0], N1);
    let r = rebalance(&mut accounts, &pools, &[health(N1,true,0)], 5_000, true);
    assert_eq!((r.assigned, r.waiting), (0, 1));
    assert!(accounts[0].proxy_node_fingerprint.is_none());
  }

  #[test]
  fn pairing_block_releases_current_records_home_and_defers_group() {
    let pools = vec![pool("p", &[N1, N2])];
    let good = [health(N1,true,0),health(N2,true,0)];
    let mut accounts = vec![account("a1","p")];
    place(&mut accounts[0], N1, false, true);
    block(&mut accounts[0], N1);
    // 群聊回合中不硬切（release_bad=false 也一样延后）。
    rebalance_deferring_group(&mut accounts, &pools, &good, 5_000, false, &HashSet::from([0]), &HashSet::from([0]));
    assert!(at(&accounts[0], N1));
    // 回合结束：独立于 release_bad 释放，钉住号记老家。
    rebalance(&mut accounts, &pools, &good, 6_000, false);
    assert!(at(&accounts[0], N2));
    assert_eq!(accounts[0].proxy_home_node_fingerprint.as_deref(), Some(manual_fingerprint(N1).as_str()));
    // 避开期内老家不认领；过期后确认健康可回家。
    rebalance(&mut accounts, &pools, &good, 7_000, true);
    assert!(at(&accounts[0], N2));
    rebalance(&mut accounts, &pools, &good, 1_000_001, true);
    assert!(at(&accounts[0], N1) && accounts[0].proxy_assignment_pinned);
  }

  #[test]
  fn pairing_manual_override_clear_and_failure_paths() {
    let pools = vec![pool("p", &[N1, N2])];
    // 手工指定成功转墓碑；之后再平衡不推翻。
    let mut accounts = vec![account("a1","p")];
    block(&mut accounts[0], N1);
    assign_specific(&mut accounts, &pools, &[], 0, &manual_node_id(N1), false, 5_000).unwrap();
    assert!(accounts[0].proxy_pairing_blocks.iter().all(|b| b.manual_override));
    rebalance(&mut accounts, &pools, &[health(N1,true,0),health(N2,true,0)], 6_000, true);
    assert!(at(&accounts[0], N1) && accounts[0].proxy_assignment_pinned);
    // 手工失败（冷却）不清记录。
    let mut accounts = vec![account("a1","p")];
    block(&mut accounts[0], N1);
    assert!(assign_specific(&mut accounts, &pools, &[health(N1,false,90_000)], 0, &manual_node_id(N1), false, 5_000).is_err());
    assert!(proxy_pairing_blocked(&accounts[0].proxy_pairing_blocks, &manual_fingerprint(N1), 5_000));
    // 未指定共用与原节点钉回都避开；清除转墓碑后可再选。
    share_manually(&mut accounts, &pools, &[health(N1,true,0),health(N2,true,0)], 0, None, 5_000).unwrap();
    assert!(at(&accounts[0], N2));
    assert!(!pin_original_proxy(&mut accounts, &pools, 0, N1, 5_000));
    assert_eq!(clear_pairing_blocks(&mut accounts[0], 6_000), 1);
    assert!(accounts[0].proxy_pairing_blocks.iter().all(|b| b.manual_override));
    assert!(pin_original_proxy(&mut accounts, &pools, 0, N1, 6_000));
  }
  #[test]
  fn share_history_reconcile_open_close_and_cross_platform() {
    let pools = vec![pool("p", &[N1, N2])];
    // 跨平台同节点不成组；同平台两号共用成临时组。
    let mut accounts = vec![
      account("a1", "p"),
      account("a2", "p"),
      account_as(ProviderId::hark(), "b1", "p"),
    ];
    place(&mut accounts[0], N1, false, false);
    place(&mut accounts[1], N1, true, false);
    place(&mut accounts[2], N1, false, false);
    let groups = proxy_share_groups(&accounts, &pools);
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].kind, ProxyShareKind::Temporary);
    assert_eq!(groups[0].members.len(), 2);
    assert!(!groups[0].node_label.contains('@'));
    // 种子：变更前已存在，用共用成员 assigned_at（place 写 1000）。
    let mut history = Vec::new();
    assert!(reconcile_proxy_share_history(&mut history, &groups, &groups, 5_000));
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].started_at_ms, 1_000);
    assert_eq!(history[0].ended_at_ms, 0);
    // 无变化再对账不重复开条。
    assert!(!reconcile_proxy_share_history(&mut history, &groups, &groups, 6_000));
    assert_eq!(history.len(), 1);
    // 拆回排他：关旧。
    place(&mut accounts[1], N2, false, false);
    let after = proxy_share_groups(&accounts, &pools);
    assert!(after.is_empty());
    assert!(reconcile_proxy_share_history(&mut history, &groups, &after, 7_000));
    assert_eq!(history[0].ended_at_ms, 7_000);
    // 手工钉住共用：新开钉住组，起始为 now（变更前不存在）。
    place(&mut accounts[1], N1, true, true);
    let pinned = proxy_share_groups(&accounts, &pools);
    assert_eq!(pinned[0].kind, ProxyShareKind::Pinned);
    assert!(reconcile_proxy_share_history(&mut history, &after, &pinned, 8_000));
    assert_eq!(history.len(), 2);
    assert_eq!(history[1].kind, ProxyShareKind::Pinned);
    assert_eq!(history[1].started_at_ms, 8_000);
    // 成员变化关旧开新。
    accounts.push(account("a3", "p"));
    place(&mut accounts[3], N1, true, true);
    let bigger = proxy_share_groups(&accounts, &pools);
    assert!(reconcile_proxy_share_history(&mut history, &pinned, &bigger, 9_000));
    assert_eq!(history.len(), 3);
    assert_eq!(history[1].ended_at_ms, 9_000);
    assert_eq!(history[2].members.len(), 3);
    assert_eq!(history[2].ended_at_ms, 0);
  }
}
