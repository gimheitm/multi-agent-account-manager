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
//! - 手工临时共用/抢占仍是逃生口；有空闲可用节点时共用自动回排他。
//! - 模板节点（{account}/{uuid} 等）按账号展开会话，视为
//!   会话隔离、可多号使用，但排在物理节点之后分配。
//!
//! 指纹边界：指纹 = 协议+服务器+端口+凭据。同服务器不同账密、
//! 不同域名同 IP、多节点同出口 IP 无法靠指纹识别，不承诺出口唯一。

use crate::storage::{
  AccountRecord, ProxyNodeHealth, ProxyPool, ProxyPoolTombstone,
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

/// 池内手动节点，按指纹去重。
pub fn pool_nodes(pool: &ProxyPool) -> Vec<PoolNode> {
  let mut out = Vec::new();
  let mut seen = HashSet::new();
  for raw in &pool.proxies {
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

pub fn health_state(health: &[ProxyNodeHealth], fingerprint: &str, now_ms: u64) -> HealthState {
  match health.iter().find(|h| h.fingerprint == fingerprint) {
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
    if a.proxy_assignment_shared {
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
  let before: Vec<(Option<String>, Option<String>, bool, bool)> = accounts
    .iter()
    .map(|a| {
      (
        a.proxy_pool_node_id.clone(),
        a.proxy_node_fingerprint.clone(),
        a.proxy_assignment_shared,
        a.proxy_assignment_pinned,
      )
    })
    .collect();
  let nodes_by_pool: HashMap<String, Vec<PoolNode>> =
    pools.iter().map(|p| (p.id.clone(), pool_nodes(p))).collect();

  // 1) 校验现有分配：池没了保留绑定但清分配（解析层报错）；节点按 id 优先、指纹次之。
  for a in accounts.iter_mut() {
    let Some(pool_id) = a.proxy_pool_id.clone() else {
      clear_assignment(a);
      continue;
    };
    let Some(_pool) = pools.iter().find(|p| p.id == pool_id) else {
      clear_assignment(a);
      continue;
    };
    if a.proxy_pool_node_id.is_none() {
      continue;
    }
    let nodes = &nodes_by_pool[&pool_id];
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
      }
      None => clear_assignment(a),
    }
  }

  // 2) 已知坏释放（排他与临时共用都释放；同轮 failover/待分配）。
  if release_bad {
    for a in accounts.iter_mut() {
      if let Some(fp) = &a.proxy_node_fingerprint {
        if health_state(health, fp, now_ms) == HealthState::Cooldown {
          clear_assignment(a);
        }
      }
    }
  }

  // 3) 排他冲突确定性裁决：assigned_at 新者胜，平局 (provider,uuid)
  //    小者胜——双机同输入得同结果。败者待分配（同轮可补其它空闲）。
  let mut by_key: HashMap<NodeKey, Vec<usize>> = HashMap::new();
  for (idx, a) in accounts.iter().enumerate() {
    if a.proxy_assignment_shared {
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
      if a.proxy_assignment_shared {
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

  // 4) 给待分配 + 共用找空闲节点（共用有空闲自动回排他）。
  //    顺序确定性：待分配在前、共用在后，各按 (provider,uuid)。
  let mut occupied: HashSet<NodeKey> = exclusive_occupancy(accounts, pools).into_keys().collect();
  let mut order: Vec<usize> = (0..accounts.len())
    .filter(|&i| {
      let a = &accounts[i];
      a.proxy_pool_id
        .as_deref()
        .and_then(|pid| pools.iter().find(|p| p.id == pid))
        .is_some()
        && (a.proxy_pool_node_id.is_none()
          || (a.proxy_assignment_shared
            && !a.proxy_assignment_pinned
            && !busy_indices.contains(&i)))
    })
    .collect();
  order.sort_by(|&x, &y| {
    accounts[x]
      .proxy_assignment_shared
      .cmp(&accounts[y].proxy_assignment_shared)
      .then_with(|| account_sort_key(&accounts[x]).cmp(&account_sort_key(&accounts[y])))
  });
  for idx in order {
    let pool_id = accounts[idx].proxy_pool_id.clone().unwrap_or_default();
    let Some(nodes) = nodes_by_pool.get(&pool_id) else {
      continue;
    };
    // 物理健康 > 物理未知 > 模板（健康/未知）；已知坏永不分。
    // 已共用的号只拆到真正空闲的物理节点，不被模板会话勾走。
    let provider_id = accounts[idx].provider_id.as_str().to_string();
    let templated_options: &[bool] = if accounts[idx].proxy_assignment_shared {
      &[false]
    } else {
      &[false, true]
    };
    let pick = templated_options.iter().find_map(|&templated| {
      [HealthState::Healthy, HealthState::Unknown]
        .iter()
        .find_map(|&want| {
          nodes.iter().find(|n| {
            n.templated == templated
              && (templated || !occupied.contains(&node_key(&provider_id, &n.fingerprint)))
              && health_state(health, &n.fingerprint, now_ms) == want
          })
        })
    });
    if let Some(node) = pick.cloned() {
      if !node.templated {
        occupied.insert(node_key(&provider_id, &node.fingerprint));
      }
      set_assignment(&mut accounts[idx], &node, false, now_ms);
    }
    // 无空闲：共用保持共用（粘性）；待分配下一步自动均衡共用。
  }

  // 5) failover 无空闲/超额：自动临时共用负载最少的健康节点
  //    （无健康才用未知），不让账号不可用；全池冷却才待分配报错。
  let mut waiting: Vec<usize> = (0..accounts.len())
    .filter(|&i| {
      accounts[i].proxy_pool_node_id.is_none()
        && accounts[i]
          .proxy_pool_id
          .as_deref()
          .is_some_and(|pid| nodes_by_pool.contains_key(pid))
    })
    .collect();
  waiting.sort_by(|&x, &y| account_sort_key(&accounts[x]).cmp(&account_sort_key(&accounts[y])));
  for idx in waiting {
    let pool_id = accounts[idx].proxy_pool_id.clone().unwrap_or_default();
    let nodes = &nodes_by_pool[&pool_id];
    let usable: Vec<&PoolNode> = nodes
      .iter()
      .filter(|n| {
        !n.templated && health_state(health, &n.fingerprint, now_ms) != HealthState::Cooldown
      })
      .collect();
    let healthy: Vec<&PoolNode> = usable
      .iter()
      .copied()
      .filter(|n| health_state(health, &n.fingerprint, now_ms) == HealthState::Healthy)
      .collect();
    let candidates = if healthy.is_empty() { &usable } else { &healthy };
    let loads = node_loads(accounts);
    let provider_id = accounts[idx].provider_id.as_str();
    if let Some(node) = candidates
      .iter()
      .enumerate()
      .min_by_key(|(i, n)| {
        (
          loads
            .get(&node_key(provider_id, &n.fingerprint))
            .copied()
            .unwrap_or(0),
          *i,
        )
      })
      .map(|(_, n)| (*n).clone())
    {
      set_assignment(&mut accounts[idx], &node, true, now_ms);
    }
  }

  // 6) 均衡收尾：只在负载差 >1 时挪共用号（粘性不乱跳）。跨池绑定
  //    约束下未必全局差 <=1，但单池内保证。
  for _ in 0..accounts.len().saturating_mul(2) {
    let loads = node_loads(accounts);
    let mut moved = false;
    let mut shared: Vec<usize> = (0..accounts.len())
      .filter(|&i| {
        accounts[i].proxy_assignment_shared
          && !accounts[i].proxy_assignment_pinned
          && !busy_indices.contains(&i)
      })
      .collect();
    shared.sort_by(|&x, &y| account_sort_key(&accounts[x]).cmp(&account_sort_key(&accounts[y])));
    for idx in shared {
      let Some(pool_id) = accounts[idx].proxy_pool_id.clone() else { continue };
      let Some(nodes) = nodes_by_pool.get(&pool_id) else { continue };
      let provider_id = accounts[idx].provider_id.as_str().to_string();
      let current = accounts[idx]
        .proxy_node_fingerprint
        .as_ref()
        .map(|fp| {
          loads
            .get(&node_key(&provider_id, fp))
            .copied()
            .unwrap_or(0)
        })
        .unwrap_or(0);
      let best = nodes
        .iter()
        .filter(|n| {
          !n.templated && health_state(health, &n.fingerprint, now_ms) != HealthState::Cooldown
        })
        .enumerate()
        .min_by_key(|(i, n)| {
          (
            loads
              .get(&node_key(&provider_id, &n.fingerprint))
              .copied()
              .unwrap_or(0),
            *i,
          )
        })
        .map(|(_, n)| n.clone());
      if let Some(node) = best {
        let min_load = loads
          .get(&node_key(&provider_id, &node.fingerprint))
          .copied()
          .unwrap_or(0);
        if current > min_load + 1
          && accounts[idx].proxy_node_fingerprint.as_deref() != Some(node.fingerprint.as_str())
        {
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

/// 手工改派/抢占。占用且未确认时报错并点名占用者；force 时挤掉对方
/// （对方随后由调用方 rebalance 补空闲或待分配），返回被挤账号别名。
pub fn assign_specific(
  accounts: &mut [AccountRecord],
  pools: &[ProxyPool],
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
  Ok(evicted)
}

/// 一键临时共用：选本池一个已被排他占用且未已知坏的节点（健康优先），
/// 或调用方指定的节点。无可用节点时明确报错，不直连。
pub fn share_temporarily(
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
  let node = match node_id {
    Some(id) => nodes.into_iter().find(|n| n.node_id == id),
    None => [HealthState::Healthy, HealthState::Unknown]
      .iter()
      .find_map(|&want| {
        nodes
          .iter()
          .find(|n| health_state(health, &n.fingerprint, now_ms) == want)
          .cloned()
      }),
  }
  .ok_or_else(|| "本池没有可临时共用的可用节点（全部冷却）".to_string())?;
  if health_state(health, &node.fingerprint, now_ms) == HealthState::Cooldown {
    return Err("该节点已知不可用（冷却中），不能临时共用".to_string());
  }
  let label = node.label.clone();
  set_assignment(&mut accounts[account_idx], &node, true, now_ms);
  Ok(label)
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
  let key = account_node_key(&accounts[account_idx], &node.fingerprint);
  let shared = !node.templated
    && exclusive_occupancy(accounts, pools)
      .get(&key)
      .is_some_and(|&occupant| occupant != account_idx);
  set_assignment(&mut accounts[account_idx], &node, shared, now_ms);
  accounts[account_idx].proxy_assignment_pinned = true;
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
  }
  Ok(pool)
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
      timezone: None,
      updated_at_ms: 1,
    }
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
      timezone: None,
      avatar_url: None,
      custom_avatar_url: None,
      quota_text: None,
      quota_percent: None,
      quota_detail: None,
      auth_state: Default::default(),
      cookie_expires_at_ms: None,
      cookie_session_only: false,
      lightweight_chat: false,
      auth_updated_at_ms: 0,
    }
  }

  fn account_as(provider_id: ProviderId, uuid: &str, pool_id: &str) -> AccountRecord {
    let mut a = account(uuid, pool_id);
    a.provider_id = provider_id;
    a
  }

  fn health(url: &str, ok: bool, cooldown_until_ms: u64) -> ProxyNodeHealth {
    ProxyNodeHealth {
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
  fn temp_share_returns_to_exclusive_when_free() {
    let pools = vec![pool("p", &[N1, N2])];
    let mut accounts = vec![account("a1", "p"), account("a2", "p")];
    let one_bad = vec![health(N1, true, 0), health(N2, false, 10_000)];
    rebalance(&mut accounts, &pools, &one_bad, 5_000, true);
    assert!(accounts[1].proxy_assignment_shared); // 自动共用
    share_temporarily(&mut accounts, &pools, &one_bad, 1, None, 5_100).unwrap();
    assert!(accounts[1].proxy_assignment_shared);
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
  fn manual_conflict_blocked_then_force_evicts() {
    let pools = vec![pool("p", &[N1])];
    let mut accounts = vec![account("a1", "p"), account("a2", "p")];
    rebalance(&mut accounts, &pools, &[], 5_000, true);
    let node_id = manual_node_id(N1);
    let err = assign_specific(&mut accounts, &pools, 1, &node_id, false, 6_000).unwrap_err();
    assert!(err.contains("a1"), "{err}");
    let evicted = assign_specific(&mut accounts, &pools, 1, &node_id, true, 6_000).unwrap();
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
      assign_specific(&mut accounts, &pools, 3, &muse_node, false, 6_000).unwrap(),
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
}
