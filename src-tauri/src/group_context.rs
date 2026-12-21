//! 群聊一期「成员互看 + 引用回复」的纯逻辑：头尾截断、历史选择、
//! 已投递集合的记录/修剪/并集、引用快照。提示词拼装在
//! session_manager，这里不碰锁、不碰 IO，方便单测把语义钉死。
//!
//! 投递语义（自设计，不用上游的内存游标）：
//! - 只有 Muse / Hark 有持久已投递集合。两者群聊都走账号主聊天、
//!   会话在服务端，两台机器看到同一份会话，所以集合按成员取并集
//!   同步是正确的；跳轮、失败重试、交替发送也不会像时间游标那样
//!   漏投或整段重投。
//! - Today 线程各机独立、API/CLI 每轮无会话，都不参与持久投递：
//!   每轮按最近 N 条重灌（Today 会在自己线程里看到重复的近况，
//!   提示词只称「上文纪要」、不谎称都是没看过的；换来的是没有跨机脏状态、
//!   线程重置/新话题后也不会因为旧集合而漏看）。
//! - 积压超过上限时取最近 N 条、更旧的明确标记为已跳过并在提示词
//!   里注明条数，绝不一轮滴几条旧的、让时序错乱。
//! - 集合只在回合真正成功后才写（调用方负责）；失败、未发送、
//!   已发送待确认都不记，宁可下一轮重复一小段，也不漏。

use crate::storage::{
  AccountKey, GroupChatMessage, GroupChatRecord, GroupMemberDelivery, GroupReplyQuote,
  GroupReplyStatus,
};
use std::collections::HashSet;

/// 每轮泛互看最多带几条（用户提问与他人回复合算，按消息时序）。
pub const MUTUAL_MAX_MESSAGES: usize = 6;
/// 引用存在时无会话成员（Today/API/CLI）的泛互看条数：他们没有
/// 自己的会话记忆，完全抑制就只剩引用本身；有会话成员则整轮推迟
/// 泛互看（不标记、下一轮按时序补），见 session_manager。
pub const MUTUAL_QUOTE_STATELESS_MAX_MESSAGES: usize = 3;
pub const MUTUAL_ASSISTANT_CHAR_LIMIT: usize = 400;
pub const MUTUAL_USER_CHAR_LIMIT: usize = 240;
/// 问题点名某成员时，其最近回复的加长摘录上限与最多人数。
pub const MENTION_EXCERPT_CHAR_LIMIT: usize = 1200;
pub const MENTION_MAX_MEMBERS: usize = 2;
/// 被引消息进提示词（也是快照落盘）的字数上限。
pub const QUOTE_CHAR_LIMIT: usize = 2000;

const TRUNCATE_MARKER: &str = "…（中间已省略）…";

/// 头尾保留截断（按 char 计，省略标记计入上限）。AI 回复的结论
/// 常在尾部、问题与前提在头部，只取开头会把最要紧的一半丢掉。
pub fn truncate_head_tail(text: &str, max_chars: usize) -> String {
  let total = text.chars().count();
  if total <= max_chars {
    return text.to_string();
  }
  let marker_chars = TRUNCATE_MARKER.chars().count();
  if max_chars <= marker_chars {
    return text.chars().take(max_chars).collect();
  }
  let budget = max_chars - marker_chars;
  let head_chars = budget.div_ceil(2);
  let tail_chars = budget - head_chars;
  let head: String = text.chars().take(head_chars).collect();
  let tail: String = text.chars().skip(total - tail_chars).collect();
  format!("{head}{TRUNCATE_MARKER}{tail}")
}

/// 是否有跨机共享的服务端会话（决定是否参与持久投递）。
pub fn has_persistent_delivery(member: &AccountKey) -> bool {
  member.provider_id.is_muse() || member.provider_id.is_hark()
}

pub fn delivered_ids_for(group: &GroupChatRecord, member: &AccountKey) -> HashSet<String> {
  group
    .member_deliveries
    .iter()
    .find(|d| &d.member == member)
    .map(|d| d.message_ids.iter().cloned().collect())
    .unwrap_or_default()
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct HistorySelection {
  /// 本轮要注入的消息 id，按记录时序。
  pub selected_ids: Vec<String>,
  /// 积压超限被明确跳过的更旧消息 id（成功后与 selected 一起记
  /// 入投递集合；无会话成员不记录，此字段只用于计数说明）。
  pub skipped_ids: Vec<String>,
}

/// 在 `messages`（调用方已按回合语义切好截止点）里挑历史：
/// 已完成的非空消息；用户提问算（跳轮的人需要知道问过什么），
/// 自己的回复默认不算（已在自己会话里；无会话的 API/CLI 传
/// `include_own` 保留，否则他们连自己说过什么都不知道）。
/// `delivered` 为 Some 时只挑未投递过的。`max == 0` 表示本轮
/// 推迟（引用轮），什么都不挑、也不跳过任何一条。
pub fn select_history(
  messages: &[GroupChatMessage],
  member: &AccountKey,
  delivered: Option<&HashSet<String>>,
  include_own: bool,
  max: usize,
) -> HistorySelection {
  if max == 0 {
    return HistorySelection::default();
  }
  let candidates: Vec<String> = messages
    .iter()
    .filter(|m| m.status == GroupReplyStatus::Done && !m.content.trim().is_empty())
    .filter(|m| {
      m.role == "user" || include_own || m.sender.as_ref() != Some(member)
    })
    .filter(|m| delivered.is_none_or(|set| !set.contains(&m.id)))
    .map(|m| m.id.clone())
    .collect();
  if candidates.len() <= max {
    return HistorySelection {
      selected_ids: candidates,
      skipped_ids: Vec::new(),
    };
  }
  let split = candidates.len() - max;
  HistorySelection {
    skipped_ids: candidates[..split].to_vec(),
    selected_ids: candidates[split..].to_vec(),
  }
}

/// 某成员最近一条已完成回复（点名摘录用；即使已投递过也给，
/// 用户当次点名要的是细节，泛互看的 400 字摘录不够）。
pub fn latest_reply_of<'a>(
  messages: &'a [GroupChatMessage],
  member: &AccountKey,
) -> Option<&'a GroupChatMessage> {
  messages.iter().rev().find(|m| {
    m.role != "user"
      && m.sender.as_ref() == Some(member)
      && m.status == GroupReplyStatus::Done
      && !m.content.trim().is_empty()
  })
}

/// 修剪投递集合到「当前成员 × 当前记录里的消息」，并按消息时序 /
/// 成员键定序（同步指纹稳定）。120 条上限挤掉的消息、已退群成员、
/// 非 Muse/Hark 的条目都在这里消失；清空/新话题后消息为空，
/// 集合随之清空。
pub fn prune_member_deliveries(group: &mut GroupChatRecord) {
  let message_ids: Vec<&str> = group.messages.iter().map(|m| m.id.as_str()).collect();
  let mut out: Vec<GroupMemberDelivery> = Vec::new();
  for delivery in std::mem::take(&mut group.member_deliveries) {
    // 休眠（已移除平台）成员的投递集合原样保留供回滚，不因
    // 平台删除被修剪掉；新投递只记 Muse/Hark（record_delivery）。
    if (!has_persistent_delivery(&delivery.member) && !delivery.member.provider_id.is_dormant())
      || !group.members.contains(&delivery.member)
      || out.iter().any(|d| d.member == delivery.member)
    {
      continue;
    }
    let have: HashSet<&str> = delivery.message_ids.iter().map(String::as_str).collect();
    let kept: Vec<String> = message_ids
      .iter()
      .filter(|id| have.contains(**id))
      .map(|id| (*id).to_string())
      .collect();
    if !kept.is_empty() {
      out.push(GroupMemberDelivery {
        member: delivery.member,
        message_ids: kept,
      });
    }
  }
  out.sort_by(|a, b| {
    (a.member.provider_id.as_str(), &a.member.uuid)
      .cmp(&(b.member.provider_id.as_str(), &b.member.uuid))
  });
  group.member_deliveries = out;
}

/// 把一批 id 记入成员的投递集合并修剪；返回是否真有变化。
/// 只许在回合成功后调用（语义见模块头）。不在记录里的 id
/// （如本轮被 120 条上限挤掉的）会被修剪掉，不会留悬空条目。
pub fn record_delivery(
  group: &mut GroupChatRecord,
  member: &AccountKey,
  ids: &[String],
) -> bool {
  if !has_persistent_delivery(member) || ids.is_empty() {
    return false;
  }
  let before = group.member_deliveries.clone();
  match group
    .member_deliveries
    .iter_mut()
    .find(|d| &d.member == member)
  {
    Some(entry) => entry.message_ids.extend(ids.iter().cloned()),
    None => group.member_deliveries.push(GroupMemberDelivery {
      member: member.clone(),
      message_ids: ids.to_vec(),
    }),
  }
  prune_member_deliveries(group);
  group.member_deliveries != before
}

/// 同步合并：投递集合按成员取并集。调用方须在消息合并（水位 +
/// 120 条）与成员名单定版之后调用，修剪才有正确口径。并集只会
/// 让成员「少看重复的」，不会漏：被记入集合的都确实成功送达过
/// 同一个服务端会话。
pub fn union_member_deliveries(
  group: &mut GroupChatRecord,
  incoming: Vec<GroupMemberDelivery>,
) {
  for delivery in incoming {
    match group
      .member_deliveries
      .iter_mut()
      .find(|d| d.member == delivery.member)
    {
      Some(entry) => entry.message_ids.extend(delivery.message_ids),
      None => group.member_deliveries.push(delivery),
    }
  }
  prune_member_deliveries(group);
}

/// 发送当下给被引消息留快照。正文先裁到引用预算再落盘，
/// 同步包不会因为引用长回复而膨胀。
pub fn make_reply_quote(msg: &GroupChatMessage) -> GroupReplyQuote {
  GroupReplyQuote {
    sender: msg.sender.clone(),
    sender_name: msg.sender_name.trim().chars().take(80).collect(),
    role: if msg.role == "user" {
      "user".to_string()
    } else {
      "assistant".to_string()
    },
    text: truncate_head_tail(msg.content.trim(), QUOTE_CHAR_LIMIT),
    // 引用只带文字；附件名进快照是为了明说文件没随引用附上。
    attachment_names: msg
      .attachments
      .iter()
      .take(crate::group_attachments::MAX_GROUP_USER_ATTACHMENTS)
      .map(|a| crate::group_attachments::sanitize_attachment_name(&a.name))
      .collect(),
  }
}

/// 加载/导入时清洗引用快照：外来数据不能塞超长正文或怪角色。
/// 正文为空的快照没有意义，整条丢弃（reply_to_id 由调用方一并清）。
pub fn sanitize_reply_quote(quote: GroupReplyQuote) -> Option<GroupReplyQuote> {
  let text = truncate_head_tail(quote.text.trim(), QUOTE_CHAR_LIMIT);
  if text.is_empty() {
    return None;
  }
  Some(GroupReplyQuote {
    sender: quote.sender,
    sender_name: quote.sender_name.trim().chars().take(80).collect(),
    role: if quote.role == "user" {
      "user".to_string()
    } else {
      "assistant".to_string()
    },
    text,
    attachment_names: quote
      .attachment_names
      .iter()
      .take(crate::group_attachments::MAX_GROUP_USER_ATTACHMENTS)
      .map(|n| crate::group_attachments::sanitize_attachment_name(n))
      .collect(),
  })
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::providers::ProviderId;

  fn key(provider: ProviderId, uuid: &str) -> AccountKey {
    AccountKey {
      provider_id: provider,
      uuid: uuid.to_string(),
    }
  }

  fn msg(id: &str, role: &str, sender: Option<AccountKey>, content: &str) -> GroupChatMessage {
    GroupChatMessage {
      id: id.to_string(),
      role: role.to_string(),
      sender,
      sender_name: String::new(),
      content: content.to_string(),
      created_at_ms: 0,
      status: GroupReplyStatus::Done,
      targets: Vec::new(),
      error: None,
      stage_label: None,
      hop_depth: 0,
      auto_routed_channel: None,
      media: Vec::new(),
      pending_approval: None,
      updated_at_ms: 0,
      reply_to_id: None,
      reply_quote: None,
      attachments: Vec::new(),
    }
  }

  fn group(members: Vec<AccountKey>, messages: Vec<GroupChatMessage>) -> GroupChatRecord {
    GroupChatRecord {
      id: "g1".to_string(),
      name: "群".to_string(),
      members,
      created_at_ms: 0,
      messages,
      shared_context: String::new(),
      shared_skills: Vec::new(),
      member_roles: Vec::new(),
      workflow_mode: Default::default(),
      max_relay_hops: 2,
      thread_bindings: Vec::new(),
      metadata_updated_at_ms: 0,
      messages_cleared_at_ms: 0,
      mutual_view_enabled: true,
      member_deliveries: Vec::new(),
    }
  }

  #[test]
  fn truncate_head_tail_keeps_both_ends_within_budget() {
    assert_eq!(truncate_head_tail("短", 400), "短");
    let long = format!("{}中间{}", "头".repeat(500), "尾".repeat(500));
    let cut = truncate_head_tail(&long, 400);
    assert_eq!(cut.chars().count(), 400);
    assert!(cut.starts_with("头头头"));
    assert!(cut.ends_with("尾尾尾"));
    assert!(cut.contains("…（中间已省略）…"));
    // 上限小到放不下标记时退化为硬裁，绝不超限。
    assert_eq!(truncate_head_tail(&long, 5).chars().count(), 5);
    // 多字节不切坏。
    let emoji = "哀".repeat(3000);
    assert_eq!(truncate_head_tail(&emoji, 2000).chars().count(), 2000);
  }

  #[test]
  fn select_history_undelivered_recent_with_explicit_skip() {
    let me = key(ProviderId::muse(), "me");
    let other = key(ProviderId::hark(), "other");
    let mut messages = Vec::new();
    for i in 0..10 {
      messages.push(msg(
        &format!("a{i}"),
        "assistant",
        Some(other.clone()),
        "回复",
      ));
    }
    messages.push(msg("mine", "assistant", Some(me.clone()), "我自己的"));
    messages.push(msg("u1", "user", None, "提问"));
    let mut failed = msg("bad", "assistant", Some(other.clone()), "失败残文");
    failed.status = GroupReplyStatus::Error;
    messages.push(failed);
    messages.push(msg("empty", "assistant", Some(other.clone()), "  "));

    let delivered: HashSet<String> = ["a0".to_string(), "a9".to_string()].into();
    let sel = select_history(&messages, &me, Some(&delivered), false, 6);
    // 未投递候选 a1..a8 + u1 共 9 条：取最近 6、更旧 3 条明确跳过，
    // 自己的/失败的/空的都不算，顺序保持时序。
    assert_eq!(sel.selected_ids, vec!["a4", "a5", "a6", "a7", "a8", "u1"]);
    assert_eq!(sel.skipped_ids, vec!["a1", "a2", "a3"]);

    // max=0 是推迟不是跳过：下一轮还能按时序整段补。
    assert_eq!(
      select_history(&messages, &me, Some(&delivered), false, 0),
      HistorySelection::default()
    );

    // 无会话成员不看集合、保留自己的回复。
    let api = key(ProviderId::api(), "me");
    let sel = select_history(&messages, &api, None, true, 3);
    assert_eq!(sel.selected_ids, vec!["a9", "mine", "u1"]);
  }

  #[test]
  fn delivery_record_prune_and_union() {
    let me = key(ProviderId::muse(), "me");
    let other = key(ProviderId::hark(), "other");
    let today = key(ProviderId::today(), "today");
    let messages = vec![
      msg("m1", "user", None, "一"),
      msg("m2", "assistant", Some(other.clone()), "二"),
      msg("m3", "assistant", Some(other.clone()), "三"),
    ];
    let mut g = group(vec![me.clone(), other.clone(), today.clone()], messages);

    // Today 不参与持久投递；悬空 id 不留；重复记录无变化。
    assert!(!record_delivery(&mut g, &today, &["m1".to_string()]));
    assert!(record_delivery(
      &mut g,
      &me,
      &["m2".to_string(), "gone".to_string(), "m1".to_string()]
    ));
    assert_eq!(g.member_deliveries[0].message_ids, vec!["m1", "m2"]);
    assert!(!record_delivery(&mut g, &me, &["m1".to_string()]));

    // 并集：对方多投了 m3、还带了已退群成员与 Today 条目，后两者被修剪。
    union_member_deliveries(
      &mut g,
      vec![
        GroupMemberDelivery {
          member: me.clone(),
          message_ids: vec!["m3".to_string()],
        },
        GroupMemberDelivery {
          member: key(ProviderId::muse(), "left"),
          message_ids: vec!["m1".to_string()],
        },
        GroupMemberDelivery {
          member: today.clone(),
          message_ids: vec!["m1".to_string()],
        },
      ],
    );
    assert_eq!(g.member_deliveries.len(), 1);
    assert_eq!(g.member_deliveries[0].message_ids, vec!["m1", "m2", "m3"]);

    // 120 条上限/清空把消息拿掉后集合跟着缩。
    g.messages.drain(..2);
    prune_member_deliveries(&mut g);
    assert_eq!(g.member_deliveries[0].message_ids, vec!["m3"]);
    g.messages.clear();
    prune_member_deliveries(&mut g);
    assert!(g.member_deliveries.is_empty());
  }

  #[test]
  fn reply_quote_snapshot_and_sanitize() {
    let other = key(ProviderId::hark(), "other");
    let long = msg("m1", "assistant", Some(other), &"长".repeat(5000));
    let quote = make_reply_quote(&long);
    assert_eq!(quote.text.chars().count(), QUOTE_CHAR_LIMIT);
    assert_eq!(quote.role, "assistant");

    let dirty = GroupReplyQuote {
      sender: None,
      sender_name: "名".repeat(200),
      role: "system".to_string(),
      text: "x".repeat(9000),
      attachment_names: vec!["../秘密.xlsx".to_string()],
    };
    let clean = sanitize_reply_quote(dirty).unwrap();
    assert_eq!(clean.text.chars().count(), QUOTE_CHAR_LIMIT);
    assert_eq!(clean.sender_name.chars().count(), 80);
    assert_eq!(clean.role, "assistant");
    assert_eq!(clean.attachment_names, vec!["秘密.xlsx"]);
    assert!(sanitize_reply_quote(GroupReplyQuote {
      sender: None,
      sender_name: String::new(),
      role: "user".to_string(),
      text: "   ".to_string(),
      attachment_names: Vec::new(),
    })
    .is_none());
  }
}
