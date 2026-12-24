//! 群聊二期「用户附件」的本机缓存与纯逻辑。
//!
//! 本体只落 `media_cache/` 下的独立文件（文件名是后端生成的 UUID，
//! 原文件名永远不进路径），accounts.json / ManagerSnapshot / 同步包里
//! 只有元数据（id/文件名/类型/大小），base64 只在前端上传传输与协议
//! 发送当下短暂存在。图片缩略图是前端 canvas 压的小 JPEG，同样落
//! 独立文件、按需经命令懒加载，不进快照（快照在流式期间高频克隆，
//! 塞缩略图会把 IPC 体积乘上图片张数）。
//!
//! 缓存有界：无引用本体（删群/清空/新话题/120 条挤出/同步墓碑后）
//! 在维护时直接清掉——维护只在 inner 锁内跑、附件写入也在同一把锁
//! 内完成，不存在「文件写了、消息还没入记录」的在途窗口；仍超
//! 400 个 / 300MiB 时按消息时间从最旧的已引用本体开始淘汰，本轮
//! 刚发的受保护。淘汰/缺失不是静默的：气泡按快照里的本机存在集
//! 显示「本体不在本机」，发送当下淘汰了还会进 notice。

use crate::protocol_client::DirectUploadAttachment;
use crate::storage::{GroupChatMessage, GroupChatRecord, GroupUserAttachment};
use base64::Engine as _;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub const MAX_GROUP_USER_ATTACHMENTS: usize = 3;
pub const MAX_GROUP_USER_ATTACHMENT_BYTES: u64 = 8 * 1024 * 1024;
pub const GROUP_ATTACHMENT_CACHE_MAX_FILES: usize = 400;
pub const GROUP_ATTACHMENT_CACHE_MAX_BYTES: u64 = 300 * 1024 * 1024;
/// 前端缩略图（最长边 240 的 JPEG）体积上限；超了就当没有缩略图，
/// 不拦发送。64KiB 对这个尺寸绰绰有余。
const MAX_THUMBNAIL_BYTES: usize = 64 * 1024;
const THUMB_SUFFIX: &str = ".thumb.jpg";

/// 前端上传传输结构。`data_base64` 只活在这一跳：后端解码落盘后
/// 记录里只剩 [`GroupUserAttachment`] 元数据。
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupUploadAttachment {
  pub name: String,
  pub mime_type: String,
  pub data_base64: String,
  /// 前端报的大小，后端按解码后字节重新量，不采信。
  #[serde(default)]
  #[allow(dead_code)]
  pub size: u64,
  #[serde(default)]
  pub thumbnail_base64: Option<String>,
}

pub struct PreparedGroupAttachment {
  pub metadata: GroupUserAttachment,
  pub bytes: Vec<u8>,
  pub thumbnail: Option<Vec<u8>>,
}

/// 文件名只作元数据与上传名，永不进本机路径；仍按 basename 清洗：
/// 去掉任何目录段与控制字符，`..` 之类退化成默认名，长度封顶，
/// 免得同步来的怪名字污染提示词、气泡或服务端上传名。
pub fn sanitize_attachment_name(raw: &str) -> String {
  let base = raw
    .rsplit(['/', '\\'])
    .next()
    .unwrap_or("")
    .chars()
    .filter(|c| !c.is_control())
    .collect::<String>();
  let trimmed = base.trim();
  if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
    return "attachment".to_string();
  }
  trimmed.chars().take(120).collect()
}

/// MIME 只认 `token/token`（参数段丢弃）；认不出来一律
/// application/octet-stream，不让外来数据把怪字符串塞进协议请求头。
pub fn sanitize_mime_type(raw: &str) -> String {
  let main = raw
    .split(';')
    .next()
    .unwrap_or("")
    .trim()
    .to_ascii_lowercase();
  let valid_token = |t: &str| {
    !t.is_empty()
      && t.len() <= 64
      && t
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "!#$&^_.+-".contains(c))
  };
  match main.split_once('/') {
    Some((kind, sub)) if valid_token(kind) && valid_token(sub) => format!("{kind}/{sub}"),
    _ => "application/octet-stream".to_string(),
  }
}

/// 附件 id 必须是 UUID，统一成小写连字符形。缓存路径只由它拼，
/// 这一关过了就不存在路径穿越（`../`、绝对路径、带扩展名都进不来）。
pub fn canonical_attachment_id(raw: &str) -> Option<String> {
  Uuid::parse_str(raw.trim())
    .ok()
    .map(|id| id.hyphenated().to_string())
}

/// 清洗一条消息的附件元数据：最多 3 个、id 合法且不重复、大小在
/// 单文件上限内。落盘加载与同步导入共用；注意这与媒体清洗是两条
/// 独立字段，data URL 体积预算永远剔不到附件元数据头上。
pub fn sanitize_group_user_attachments(list: Vec<GroupUserAttachment>) -> Vec<GroupUserAttachment> {
  let mut out: Vec<GroupUserAttachment> = Vec::new();
  for att in list {
    if out.len() >= MAX_GROUP_USER_ATTACHMENTS {
      break;
    }
    let Some(id) = canonical_attachment_id(&att.id) else {
      continue;
    };
    if att.size > MAX_GROUP_USER_ATTACHMENT_BYTES || out.iter().any(|a| a.id == id) {
      continue;
    }
    out.push(GroupUserAttachment {
      id,
      name: sanitize_attachment_name(&att.name),
      mime_type: sanitize_mime_type(&att.mime_type),
      size: att.size,
    });
  }
  out
}

/// 附件只挂在用户消息上；成员回复带进来的附件字段（外来数据）整条清掉。
pub fn sanitize_message_attachments(msg: &mut GroupChatMessage) {
  if msg.role == "user" {
    msg.attachments = sanitize_group_user_attachments(std::mem::take(&mut msg.attachments));
  } else {
    msg.attachments.clear();
  }
}

/// 同 id 消息合并时附件元数据的并集。附件在发送当下定版、之后不可
/// 变，正常情况两边要么相同、要么一边是旧版丢了字段的空列表——
/// 并集保证旧版（或同戳完整度裁决）不会把元数据抹掉。两边都有且
/// 互不包含只可能是数据损坏，按 id 定序收敛，两台算出同一份。
pub fn union_attachment_metadata(
  a: &[GroupUserAttachment],
  b: &[GroupUserAttachment],
) -> Vec<GroupUserAttachment> {
  let a = sanitize_group_user_attachments(a.to_vec());
  let b = sanitize_group_user_attachments(b.to_vec());
  if a.is_empty() {
    return b;
  }
  if b.is_empty() || a == b {
    return a;
  }
  let a_ids: HashSet<&str> = a.iter().map(|x| x.id.as_str()).collect();
  let b_ids: HashSet<&str> = b.iter().map(|x| x.id.as_str()).collect();
  if b_ids.is_subset(&a_ids) {
    return a;
  }
  if a_ids.is_subset(&b_ids) {
    return b;
  }
  let mut by_id: BTreeMap<String, GroupUserAttachment> = BTreeMap::new();
  for att in a.into_iter().chain(b) {
    match by_id.get(&att.id) {
      Some(existing)
        if (&existing.name, &existing.mime_type, existing.size)
          <= (&att.name, &att.mime_type, att.size) => {}
      _ => {
        by_id.insert(att.id.clone(), att);
      }
    }
  }
  by_id
    .into_values()
    .take(MAX_GROUP_USER_ATTACHMENTS)
    .collect()
}

/// 校验并解码前端上传：个数/单文件大小后端重新量（不信前端报的
/// size），base64 先按长度粗筛再解码，免得超大字符串先占一遍内存。
/// 缩略图坏了只丢缩略图，不拦本体。
pub fn prepare_uploads(
  uploads: Vec<GroupUploadAttachment>,
) -> Result<Vec<PreparedGroupAttachment>, String> {
  if uploads.len() > MAX_GROUP_USER_ATTACHMENTS {
    return Err(format!("单次最多附加 {MAX_GROUP_USER_ATTACHMENTS} 个文件"));
  }
  let max_b64_len = ((MAX_GROUP_USER_ATTACHMENT_BYTES as usize + 2) / 3) * 4 + 4;
  let mut out = Vec::with_capacity(uploads.len());
  for upload in uploads {
    let name = sanitize_attachment_name(&upload.name);
    let declared_mime = sanitize_mime_type(&upload.mime_type);
    let encoded = upload.data_base64.trim();
    if encoded.len() > max_b64_len {
      return Err(format!("文件「{name}」超过 8MB 限制"));
    }
    let bytes = base64::engine::general_purpose::STANDARD
      .decode(encoded)
      .map_err(|_| format!("文件「{name}」数据无效，请重新选择"))?;
    if bytes.len() as u64 > MAX_GROUP_USER_ATTACHMENT_BYTES {
      return Err(format!("文件「{name}」超过 8MB 限制"));
    }
    // 前端 file.type 缺失/octet-stream/明显不符时以文件头为准：
    // octet-stream 的真图片不再当普通 file 存元数据。
    let mime_type = crate::mime_sniff::resolve_mime(Some(&declared_mime), &bytes);
    let thumbnail = upload
      .thumbnail_base64
      .as_deref()
      .filter(|_| mime_type.starts_with("image/") && mime_type != "image/svg+xml")
      .filter(|raw| raw.trim().len() <= MAX_THUMBNAIL_BYTES * 4 / 3 + 4)
      .and_then(|raw| {
        base64::engine::general_purpose::STANDARD
          .decode(raw.trim())
          .ok()
      })
      .filter(|b| {
        !b.is_empty() && b.len() <= MAX_THUMBNAIL_BYTES && b.starts_with(&[0xFF, 0xD8, 0xFF])
      });
    out.push(PreparedGroupAttachment {
      metadata: GroupUserAttachment {
        id: Uuid::new_v4().hyphenated().to_string(),
        name,
        mime_type,
        size: bytes.len() as u64,
      },
      bytes,
      thumbnail,
    });
  }
  Ok(out)
}

pub fn media_cache_dir(app_data_dir: &Path) -> PathBuf {
  app_data_dir.join("media_cache")
}

fn body_path(dir: &Path, id: &str) -> Option<PathBuf> {
  canonical_attachment_id(id).map(|id| dir.join(id))
}

fn thumb_path(dir: &Path, id: &str) -> Option<PathBuf> {
  canonical_attachment_id(id).map(|id| dir.join(format!("{id}{THUMB_SUFFIX}")))
}

fn write_file_atomic(dest: &Path, bytes: &[u8]) -> Result<(), String> {
  let tmp = dest.with_file_name(format!(".upload-{}.tmp", Uuid::new_v4().simple()));
  let result = (|| -> Result<(), String> {
    let mut file = fs::File::create(&tmp).map_err(|e| format!("写入附件缓存失败: {e}"))?;
    file
      .write_all(bytes)
      .map_err(|e| format!("写入附件缓存失败: {e}"))?;
    file
      .sync_all()
      .map_err(|e| format!("写入附件缓存失败: {e}"))?;
    drop(file);
    fs::rename(&tmp, dest).map_err(|e| format!("写入附件缓存失败: {e}"))
  })();
  if result.is_err() {
    let _ = fs::remove_file(&tmp);
  }
  result
}

pub fn remove_attachment_files(dir: &Path, id: &str) {
  if let Some(path) = body_path(dir, id) {
    let _ = fs::remove_file(path);
  }
  if let Some(path) = thumb_path(dir, id) {
    let _ = fs::remove_file(path);
  }
}

/// 把本轮附件全部落盘；任一本体失败就回滚本轮已写的文件并报错，
/// 调用方此时还没把消息入记录，不会留下「消息在、本体缺一半」。
/// 缩略图写失败只丢缩略图。
pub fn write_prepared(dir: &Path, prepared: &[PreparedGroupAttachment]) -> Result<(), String> {
  if prepared.is_empty() {
    return Ok(());
  }
  fs::create_dir_all(dir).map_err(|e| format!("创建附件缓存目录失败: {e}"))?;
  for item in prepared {
    let Some(dest) = body_path(dir, &item.metadata.id) else {
      continue;
    };
    if let Err(err) = write_file_atomic(&dest, &item.bytes) {
      for other in prepared {
        remove_attachment_files(dir, &other.metadata.id);
      }
      return Err(err);
    }
    if let Some(thumb) = &item.thumbnail {
      if let Some(thumb_dest) = thumb_path(dir, &item.metadata.id) {
        let _ = write_file_atomic(&thumb_dest, thumb);
      }
    }
  }
  Ok(())
}

/// 按元数据读回本体，拼成协议上传结构。本体缺失（另一台同步来的、
/// 已被淘汰）或体积对不上（缓存损坏）都明确报错并点名文件，绝不
/// 退化成纯文字发送还假装成功。
pub fn load_upload_attachments(
  dir: &Path,
  metadata: &[GroupUserAttachment],
) -> Result<Vec<DirectUploadAttachment>, String> {
  let mut missing: Vec<String> = Vec::new();
  let mut out = Vec::with_capacity(metadata.len());
  for att in metadata {
    let bytes = body_path(dir, &att.id).and_then(|p| fs::read(p).ok());
    let Some(bytes) = bytes else {
      missing.push(att.name.clone());
      continue;
    };
    if bytes.len() as u64 != att.size || bytes.len() as u64 > MAX_GROUP_USER_ATTACHMENT_BYTES {
      return Err(format!(
        "附件「{}」的本机缓存已损坏（体积与记录不符），未发送；请重新发送该文件",
        att.name
      ));
    }
    let mut direct = DirectUploadAttachment {
      name: att.name.clone(),
      // 旧记录可能把图片存成 octet-stream；读回本体时按文件头
      // 纠正，协议成员拿到的是真 MIME（内联图片判定才成立）。
      mime_type: crate::mime_sniff::resolve_mime(Some(&att.mime_type), &bytes),
      data_base64: base64::engine::general_purpose::STANDARD.encode(&bytes),
      size: bytes.len(),
      extracted_text: None,
    };
    // 文档类附件预提取文本：拿不到文件本体的成员（Today/API/CLI/休眠
    // 内联）靠它看内容；协议成员照常真送本体。
    direct.extracted_text = crate::doc_extract::extract_attachment_text(&direct);
    out.push(direct);
  }
  if !missing.is_empty() {
    return Err(format!(
      "附件本体不在本机（{}；可能来自另一台设备或已被缓存淘汰），未发送；请在原设备重试，或重新发送该文件",
      missing.join("、")
    ));
  }
  Ok(out)
}

pub fn read_thumbnail_data_url(dir: &Path, id: &str) -> Option<String> {
  let bytes = fs::read(thumb_path(dir, id)?).ok()?;
  if bytes.is_empty()
    || bytes.len() > MAX_THUMBNAIL_BYTES
    || !bytes.starts_with(&[0xFF, 0xD8, 0xFF])
  {
    return None;
  }
  Some(format!(
    "data:image/jpeg;base64,{}",
    base64::engine::general_purpose::STANDARD.encode(&bytes)
  ))
}

/// 全部群里仍被引用的附件 id → 引用它的最新消息时间（淘汰按它排）。
pub fn referenced_attachments(groups: &[GroupChatRecord]) -> HashMap<String, u64> {
  let mut out: HashMap<String, u64> = HashMap::new();
  for group in groups {
    for msg in &group.messages {
      for att in &msg.attachments {
        if let Some(id) = canonical_attachment_id(&att.id) {
          let entry = out.entry(id).or_insert(0);
          *entry = (*entry).max(msg.created_at_ms);
        }
      }
    }
  }
  out
}

#[derive(Debug, Clone)]
pub struct CacheEntry {
  pub id: String,
  /// 本体 + 缩略图。
  pub bytes: u64,
  /// None = 无引用。
  pub referenced_at_ms: Option<u64>,
  pub protected: bool,
}

/// 淘汰计划（纯逻辑）：无引用全清；仍超个数/体积上限时按消息时间
/// 从最旧的已引用开始删，受保护的（本轮刚发）永远跳过——近期附件
/// 天然排在最后，除非缓存里只剩近期且仍超限，那时也只动其中最旧的。
pub fn plan_cache_eviction(
  entries: &[CacheEntry],
  max_files: usize,
  max_bytes: u64,
) -> Vec<String> {
  let mut remove: Vec<String> = entries
    .iter()
    .filter(|e| e.referenced_at_ms.is_none() && !e.protected)
    .map(|e| e.id.clone())
    .collect();
  let mut kept: Vec<&CacheEntry> = entries
    .iter()
    .filter(|e| e.referenced_at_ms.is_some() || e.protected)
    .collect();
  let mut total: u64 = kept.iter().map(|e| e.bytes).sum();
  kept.sort_by(|a, b| {
    (a.referenced_at_ms.unwrap_or(0), &a.id).cmp(&(b.referenced_at_ms.unwrap_or(0), &b.id))
  });
  let mut count = kept.len();
  for entry in kept {
    if count <= max_files && total <= max_bytes {
      break;
    }
    if entry.protected {
      continue;
    }
    remove.push(entry.id.clone());
    count -= 1;
    total = total.saturating_sub(entry.bytes);
  }
  remove
}

#[derive(Debug, Default)]
pub struct CacheMaintenance {
  /// 维护后本体仍在本机的附件 id（进快照，气泡据此显示缺失态）。
  pub present_ids: HashSet<String>,
  pub evicted_referenced: usize,
  pub removed_unreferenced: usize,
}

/// 扫一遍缓存目录并执行淘汰计划。只认自己写的文件名（UUID 本体、
/// `<uuid>.thumb.jpg`、上传临时文件），目录里的其他文件不动。
/// 调用方须持有 inner 锁（与附件写入互斥，临时文件才敢直接清）。
pub fn maintain_cache(
  dir: &Path,
  groups: &[GroupChatRecord],
  protected: &HashSet<String>,
) -> CacheMaintenance {
  let referenced = referenced_attachments(groups);
  let mut bodies: HashMap<String, u64> = HashMap::new();
  let mut thumbs: HashMap<String, u64> = HashMap::new();
  let Ok(read_dir) = fs::read_dir(dir) else {
    return CacheMaintenance::default();
  };
  for entry in read_dir.flatten() {
    let name = entry.file_name().to_string_lossy().to_string();
    let Ok(meta) = entry.metadata() else {
      continue;
    };
    if !meta.is_file() {
      continue;
    }
    if name.starts_with(".upload-") && name.ends_with(".tmp") {
      let _ = fs::remove_file(entry.path());
    } else if let Some(id) = name
      .strip_suffix(THUMB_SUFFIX)
      .and_then(canonical_attachment_id)
    {
      if name == format!("{id}{THUMB_SUFFIX}") {
        thumbs.insert(id, meta.len());
      }
    } else if let Some(id) = canonical_attachment_id(&name) {
      if name == id {
        bodies.insert(id, meta.len());
      }
    }
  }
  // 孤儿缩略图（本体已不在）没有展示价值，直接清。
  for id in thumbs.keys().filter(|id| !bodies.contains_key(*id)) {
    if let Some(path) = thumb_path(dir, id) {
      let _ = fs::remove_file(path);
    }
  }
  let entries: Vec<CacheEntry> = bodies
    .iter()
    .map(|(id, bytes)| CacheEntry {
      id: id.clone(),
      bytes: bytes + thumbs.get(id).copied().unwrap_or(0),
      referenced_at_ms: referenced.get(id).copied(),
      protected: protected.contains(id),
    })
    .collect();
  let remove = plan_cache_eviction(
    &entries,
    GROUP_ATTACHMENT_CACHE_MAX_FILES,
    GROUP_ATTACHMENT_CACHE_MAX_BYTES,
  );
  let mut maintenance = CacheMaintenance::default();
  let remove_set: HashSet<&str> = remove.iter().map(String::as_str).collect();
  for entry in &entries {
    if remove_set.contains(entry.id.as_str()) {
      remove_attachment_files(dir, &entry.id);
      if entry.referenced_at_ms.is_some() {
        maintenance.evicted_referenced += 1;
      } else {
        maintenance.removed_unreferenced += 1;
      }
    } else {
      maintenance.present_ids.insert(entry.id.clone());
    }
  }
  maintenance
}

/// 提示词/气泡共用的附件清单文字（只含文件名，永不含本机路径）。
pub fn attachment_name_list(metadata: &[GroupUserAttachment]) -> String {
  metadata
    .iter()
    .map(|a| format!("「{}」", a.name))
    .collect::<Vec<_>>()
    .join("、")
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::storage::GroupReplyStatus;

  fn att(id: &str, name: &str, size: u64) -> GroupUserAttachment {
    GroupUserAttachment {
      id: id.to_string(),
      name: name.to_string(),
      mime_type: "text/plain".to_string(),
      size,
    }
  }

  const ID1: &str = "00000000-0000-4000-8000-000000000001";
  const ID2: &str = "00000000-0000-4000-8000-000000000002";
  const ID3: &str = "00000000-0000-4000-8000-000000000003";
  const ID4: &str = "00000000-0000-4000-8000-000000000004";

  #[test]
  fn sanitize_names_mime_ids_and_caps() {
    assert_eq!(sanitize_attachment_name("../../etc/passwd"), "passwd");
    assert_eq!(
      sanitize_attachment_name("C:\\Users\\x\\报告.xlsx"),
      "报告.xlsx"
    );
    assert_eq!(sanitize_attachment_name(".."), "attachment");
    assert_eq!(sanitize_attachment_name("a\u{0}b\n.txt"), "ab.txt");
    assert_eq!(
      sanitize_attachment_name(&"长".repeat(300)).chars().count(),
      120
    );

    assert_eq!(sanitize_mime_type("Image/PNG; charset=x"), "image/png");
    assert_eq!(sanitize_mime_type("not a mime"), "application/octet-stream");
    assert_eq!(
      sanitize_mime_type("text/plain\r\nX-Evil: 1"),
      "application/octet-stream"
    );

    // 路径穿越 id 进不来；大小写 UUID 收敛；重复/超限/超个数都剔。
    assert!(canonical_attachment_id("../accounts.json").is_none());
    assert!(canonical_attachment_id(&format!("{ID1}/x")).is_none());
    let cleaned = sanitize_group_user_attachments(vec![
      att(&ID1.to_uppercase(), "a.txt", 10),
      att(ID1, "dup.txt", 10),
      att("../../evil", "evil", 10),
      att(ID2, "big.bin", MAX_GROUP_USER_ATTACHMENT_BYTES + 1),
      att(ID2, "b.txt", 20),
      att(ID3, "c.txt", 30),
      att(ID4, "d.txt", 40),
    ]);
    assert_eq!(
      cleaned.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(),
      vec![ID1, ID2, ID3]
    );
  }

  #[test]
  fn prepare_uploads_remeasures_and_rejects() {
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let ok = prepare_uploads(vec![GroupUploadAttachment {
      name: "dir/图.png".to_string(),
      mime_type: "image/png".to_string(),
      data_base64: b64(b"png-bytes"),
      size: 999, // 前端报的大小不作数
      thumbnail_base64: Some(b64(&[0xFF, 0xD8, 0xFF, 0x00])),
    }])
    .unwrap();
    assert_eq!(ok[0].metadata.name, "图.png");
    assert_eq!(ok[0].metadata.size, 9);
    assert!(ok[0].thumbnail.is_some());

    // octet-stream / 写错声明的真图片按文件头纠正，不当 file 存。
    let png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2];
    let corrected = prepare_uploads(vec![GroupUploadAttachment {
      name: "x.bin".to_string(),
      mime_type: "application/octet-stream".to_string(),
      data_base64: b64(&png),
      size: 10,
      thumbnail_base64: None,
    }])
    .unwrap();
    assert_eq!(corrected[0].metadata.mime_type, "image/png");
    assert!(canonical_attachment_id(&ok[0].metadata.id).is_some());

    // 坏缩略图只丢缩略图；坏本体/超个数整轮报错。
    let bad_thumb = prepare_uploads(vec![GroupUploadAttachment {
      name: "图.png".to_string(),
      mime_type: "image/png".to_string(),
      data_base64: b64(b"x"),
      size: 1,
      thumbnail_base64: Some(b64(b"<script>")),
    }])
    .unwrap();
    assert!(bad_thumb[0].thumbnail.is_none());
    assert!(prepare_uploads(vec![GroupUploadAttachment {
      name: "x".to_string(),
      mime_type: String::new(),
      data_base64: "!!!not-base64!!!".to_string(),
      size: 0,
      thumbnail_base64: None,
    }])
    .is_err());
    let four: Vec<_> = (0..4)
      .map(|i| GroupUploadAttachment {
        name: format!("f{i}"),
        mime_type: String::new(),
        data_base64: b64(b"x"),
        size: 1,
        thumbnail_base64: None,
      })
      .collect();
    assert!(prepare_uploads(four).is_err());
    // 超 8MiB 的 base64 在解码前就按长度拒掉。
    assert!(prepare_uploads(vec![GroupUploadAttachment {
      name: "big".to_string(),
      mime_type: String::new(),
      data_base64: "A".repeat(((MAX_GROUP_USER_ATTACHMENT_BYTES as usize + 2) / 3) * 4 + 8),
      size: 0,
      thumbnail_base64: None,
    }])
    .is_err());
  }

  #[test]
  fn union_keeps_metadata_against_legacy_empty() {
    let full = vec![att(ID1, "a.txt", 10), att(ID2, "b.txt", 20)];
    assert_eq!(union_attachment_metadata(&full, &[]), full);
    assert_eq!(union_attachment_metadata(&[], &full), full);
    assert_eq!(union_attachment_metadata(&full, &full), full);
    // 互不包含（损坏数据）两边算出同一份。
    let x = vec![att(ID1, "a.txt", 10), att(ID3, "c.txt", 30)];
    let y = vec![att(ID2, "b.txt", 20), att(ID3, "c.txt", 30)];
    assert_eq!(
      union_attachment_metadata(&x, &y),
      union_attachment_metadata(&y, &x)
    );
    assert_eq!(union_attachment_metadata(&x, &y).len(), 3);
  }

  #[test]
  fn eviction_clears_unreferenced_then_oldest_keeps_recent_and_protected() {
    let entry = |id: &str, bytes: u64, at: Option<u64>, protected: bool| CacheEntry {
      id: id.to_string(),
      bytes,
      referenced_at_ms: at,
      protected,
    };
    let entries = vec![
      entry(ID1, 100, None, false),
      entry(ID2, 100, Some(10), false),
      entry(ID3, 100, Some(20), false),
      entry(ID4, 100, Some(30), true),
    ];
    // 未超限：只清无引用。
    assert_eq!(plan_cache_eviction(&entries, 400, 1_000_000), vec![ID1]);
    // 个数超限：删最旧的已引用，近期与受保护留下。
    assert_eq!(plan_cache_eviction(&entries, 2, 1_000_000), vec![ID1, ID2]);
    // 体积超限同理；受保护的哪怕最旧也不删。
    let mut old_protected = entries.clone();
    old_protected[3].referenced_at_ms = Some(1);
    assert_eq!(
      plan_cache_eviction(&old_protected, 400, 250),
      vec![ID1, ID2]
    );
  }

  #[test]
  fn cache_roundtrip_missing_body_and_maintenance() {
    let dir = std::env::temp_dir().join(format!("maam-group-att-{}", Uuid::new_v4()));
    let cache = media_cache_dir(&dir);
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let prepared = prepare_uploads(vec![GroupUploadAttachment {
      name: "数据.xlsx".to_string(),
      mime_type: "application/octet-stream".to_string(),
      data_base64: b64(b"sheet-bytes"),
      size: 11,
      thumbnail_base64: None,
    }])
    .unwrap();
    write_prepared(&cache, &prepared).unwrap();
    let metadata = vec![prepared[0].metadata.clone()];
    let loaded = load_upload_attachments(&cache, &metadata).unwrap();
    assert_eq!(loaded[0].name, "数据.xlsx");
    assert_eq!(
      base64::engine::general_purpose::STANDARD
        .decode(&loaded[0].data_base64)
        .unwrap(),
      b"sheet-bytes"
    );

    // 本体缺失明确报错点名，绝不返回空列表冒充纯文字。
    let missing = load_upload_attachments(&cache, &[att(ID1, "另一台的.pdf", 10)]).unwrap_err();
    assert!(missing.contains("本体不在本机") && missing.contains("另一台的.pdf"));

    // 维护：无引用本体清掉并从存在集消失；被引用的留下。
    let orphan = maintain_cache(&cache, &[], &HashSet::new());
    assert_eq!(orphan.removed_unreferenced, 1);
    assert!(orphan.present_ids.is_empty());
    write_prepared(&cache, &prepared).unwrap();
    let group = GroupChatRecord {
      id: "g".to_string(),
      name: "群".to_string(),
      members: Vec::new(),
      created_at_ms: 0,
      messages: vec![GroupChatMessage {
        id: "m".to_string(),
        role: "user".to_string(),
        sender: None,
        sender_name: String::new(),
        content: "看附件".to_string(),
        created_at_ms: 100,
        status: GroupReplyStatus::Done,
        targets: Vec::new(),
        error: None,
        stage_label: None,
        hop_depth: 0,
        auto_routed_channel: None,
        media: Vec::new(),
        pending_approval: None,
        updated_at_ms: 100,
        reply_to_id: None,
        reply_quote: None,
        attachments: metadata.clone(),
      }],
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
    };
    let kept = maintain_cache(&cache, &[group], &HashSet::new());
    assert!(kept.present_ids.contains(&metadata[0].id));
    assert_eq!(kept.evicted_referenced, 0);
    let _ = fs::remove_dir_all(&dir);
  }
}
