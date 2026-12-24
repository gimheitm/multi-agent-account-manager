//! magic-bytes MIME 判定：声明的 MIME 缺失 / 是 octet-stream 这类
//! 「不知道」占位 / 与文件头明显不符时，以文件头为准。
//!
//! 背景：协议层抓图偶有 octet-stream 的 Content-Type、前端
//! `file.type` 在部分 Windows 关联下为空、抓取失败兜底曾写死
//! image/png——结果是真 JPEG 被标 png、真图片被当普通 file。
//! 这里只认强签名（文件头字节），不靠扩展名猜；认不出来就
//! 返回 None，调用方保留原声明，绝不编一个。
//!
//! SVG 是文本格式、最容易误判：只有根元素确实是 `<svg`（允许
//! BOM / XML 声明 / 注释 / DOCTYPE 前缀）才判 image/svg+xml，
//! HTML 页面里内嵌的 `<svg>`、正文里提到 svg 都不算。

/// 按文件头判 MIME。`bytes` 至少给前几十字节；SVG 判定会扫
/// 前 1KiB 找根元素。认不出来返回 None。
pub fn sniff_mime(bytes: &[u8]) -> Option<&'static str> {
  if bytes.is_empty() {
    return None;
  }
  // 图片
  if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
    return Some("image/png");
  }
  if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
    return Some("image/jpeg");
  }
  if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
    return Some("image/gif");
  }
  if bytes.starts_with(b"BM") && bytes.len() >= 14 {
    // BMP 头后 4 字节是文件大小、再 4 字节保留为 0；只凭 "BM"
    // 两字母误判率太高（文本文件也可能以 BM 开头）。
    let reserved = &bytes[6..10];
    if reserved.iter().all(|&b| b == 0) {
      return Some("image/bmp");
    }
  }
  if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) || bytes.starts_with(&[0x00, 0x00, 0x02, 0x00]) {
    return Some("image/x-icon");
  }
  if bytes.starts_with(b"II*\0") || bytes.starts_with(b"MM\0*") {
    return Some("image/tiff");
  }
  // RIFF 容器：WEBP / WAVE / AVI 靠 form type 区分。
  if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" {
    return match &bytes[8..12] {
      b"WEBP" => Some("image/webp"),
      b"WAVE" => Some("audio/wav"),
      b"AVI " => Some("video/x-msvideo"),
      _ => None,
    };
  }
  // ISO-BMFF（mp4/mov/m4a/m4v/avif/heic…）：靠 ftyp 品牌区分，
  // 不能一律 video/mp4——qt 是 .mov、M4A 是音频、avif/heic 是图。
  if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
    return sniff_ftyp(bytes);
  }
  // EBML：webm 与 matroska 同头，扫 DocType 字符串区分；
  // 扫不到就只给容器级判定，resolve 时不覆盖具体的 webm 声明。
  if bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
    let head = &bytes[..bytes.len().min(4096)];
    if contains(head, b"webm") {
      return Some("video/webm");
    }
    if contains(head, b"matroska") {
      return Some("video/x-matroska");
    }
    return Some("video/x-matroska");
  }
  // 音频
  if bytes.starts_with(b"ID3")
    || bytes.starts_with(&[0xFF, 0xFB])
    || bytes.starts_with(&[0xFF, 0xF3])
    || bytes.starts_with(&[0xFF, 0xF2])
  {
    return Some("audio/mpeg");
  }
  if bytes.starts_with(b"fLaC") {
    return Some("audio/flac");
  }
  if bytes.starts_with(b"OggS") {
    // ogg 可能是 vorbis/opus/theora，容器级判定即可，
    // resolve 时不覆盖具体的 audio/ogg、video/ogg 声明。
    return Some("application/ogg");
  }
  // 文档 / 压缩
  if bytes.starts_with(b"%PDF-") {
    return Some("application/pdf");
  }
  if bytes.starts_with(b"PK\x03\x04")
    || bytes.starts_with(b"PK\x05\x06")
    || bytes.starts_with(b"PK\x07\x08")
  {
    // docx/xlsx/pptx/epub 都是 zip 容器，文件头分不出来；
    // resolve 时具体的 OOXML 声明优先于这个容器判定。
    return Some("application/zip");
  }
  if bytes.starts_with(&[0x1F, 0x8B]) {
    return Some("application/gzip");
  }
  if bytes.starts_with(b"Rar!\x1A\x07") {
    return Some("application/vnd.rar");
  }
  if bytes.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
    return Some("application/x-7z-compressed");
  }
  if bytes.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
    // OLE 复合文档：doc/xls/ppt 同头，resolve 时具体声明优先。
    return Some("application/x-ole-storage");
  }
  if is_svg_root(bytes) {
    return Some("image/svg+xml");
  }
  None
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
  haystack
    .windows(needle.len())
    .any(|window| window == needle)
}

/// ftyp 品牌 → MIME。先看 major brand，认不出再扫 compatible
/// brands（有些文件 major 是通用 isom、靠 compatible 标 M4A/qt）。
fn sniff_ftyp(bytes: &[u8]) -> Option<&'static str> {
  let brand_mime = |brand: &[u8]| -> Option<&'static str> {
    Some(match brand {
      b"qt  " => "video/quicktime",
      b"M4A " | b"M4B " | b"M4P " => "audio/mp4",
      b"M4V " | b"M4VH" | b"M4VP" => "video/x-m4v",
      b"avif" | b"avis" => "image/avif",
      b"heic" | b"heix" | b"hevc" | b"hevx" => "image/heic",
      b"heif" | b"mif1" | b"mif2" | b"msf1" => "image/heif",
      b"3gp4" | b"3gp5" | b"3gp6" | b"3gp7" | b"3gpp" => "video/3gpp",
      b"3g2a" | b"3g2b" | b"3g2c" => "video/3gpp2",
      b"isom" | b"iso2" | b"iso3" | b"iso4" | b"iso5" | b"iso6" | b"avc1" | b"mp41" | b"mp42"
      | b"dash" | b"iso8" | b"iso9" => "video/mp4",
      _ => return None,
    })
  };
  if let Some(mime) = brand_mime(&bytes[8..12]) {
    // major 是通用 mp4 品牌时，compatible 里若有更具体的
    // M4A/qt/avif 等，以具体者为准。
    if mime == "video/mp4" {
      if let Some(specific) = compatible_brand_mime(bytes, &brand_mime) {
        if specific != "video/mp4" {
          return Some(specific);
        }
      }
    }
    return Some(mime);
  }
  // major 认不出：扫 compatible；全认不出就不判（不猜 mp4）。
  compatible_brand_mime(bytes, &brand_mime)
}

fn compatible_brand_mime(
  bytes: &[u8],
  brand_mime: &dyn Fn(&[u8]) -> Option<&'static str>,
) -> Option<&'static str> {
  // ftyp box 大小在前 4 字节（大端）；异常时退化为扫前 64 字节。
  let box_size = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
  let end = if box_size >= 16 && box_size <= bytes.len() {
    box_size
  } else {
    bytes.len().min(64)
  };
  let mut offset = 16; // size(4) + ftyp(4) + major(4) + minor(4)
  while offset + 4 <= end {
    if let Some(mime) = brand_mime(&bytes[offset..offset + 4]) {
      return Some(mime);
    }
    offset += 4;
  }
  None
}

/// 根元素是 `<svg` 才算 SVG：跳过 BOM、空白、XML 声明、注释、
/// DOCTYPE；出现 `<html` 或其他根标签直接否。只看前 1KiB，
/// 正文深处内嵌的 `<svg>` 不算（那是 HTML 文档）。
fn is_svg_root(bytes: &[u8]) -> bool {
  let head = &bytes[..bytes.len().min(1024)];
  let Ok(text) = std::str::from_utf8(head) else {
    return false;
  };
  let mut rest = text.trim_start_matches('\u{feff}').trim_start();
  loop {
    if let Some(stripped) = rest.strip_prefix("<?") {
      match stripped.find("?>") {
        Some(end) => rest = stripped[end + 2..].trim_start(),
        None => return false,
      }
    } else if let Some(stripped) = rest.strip_prefix("<!--") {
      match stripped.find("-->") {
        Some(end) => rest = stripped[end + 3..].trim_start(),
        None => return false,
      }
    } else if rest.len() >= 9 && rest[..9].eq_ignore_ascii_case("<!doctype") {
      match rest.find('>') {
        Some(end) => rest = rest[end + 1..].trim_start(),
        None => return false,
      }
    } else {
      break;
    }
  }
  // 根标签名必须是 svg，后面跟空白、>、/ 或属性；带命名空间
  // 前缀的 <svg:svg 也认。
  let Some(after_lt) = rest.strip_prefix('<') else {
    return false;
  };
  let name_end = after_lt
    .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
    .unwrap_or(after_lt.len());
  let tag = &after_lt[..name_end];
  tag.eq_ignore_ascii_case("svg")
    || tag
      .rsplit(':')
      .next()
      .is_some_and(|local| local.eq_ignore_ascii_case("svg") && tag.contains(':'))
}

/// 声明 MIME 归一化：去参数、小写、别名收敛。空/非法返回 None。
pub fn normalize_declared_mime(raw: Option<&str>) -> Option<String> {
  let main = raw?
    .split(';')
    .next()
    .unwrap_or("")
    .trim()
    .to_ascii_lowercase();
  let (kind, sub) = main.split_once('/')?;
  let valid = |t: &str| {
    !t.is_empty()
      && t.len() <= 64
      && t
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "!#$&^_.+-".contains(c))
  };
  if !valid(kind) || !valid(sub) {
    return None;
  }
  Some(
    match main.as_str() {
      "image/jpg" | "image/pjpeg" => "image/jpeg",
      "audio/x-m4a" | "audio/m4a" => "audio/mp4",
      "audio/x-wav" | "audio/wave" => "audio/wav",
      "audio/mp3" => "audio/mpeg",
      "video/mov" => "video/quicktime",
      "image/x-png" => "image/png",
      "image/vnd.microsoft.icon" => "image/x-icon",
      other => other,
    }
    .to_string(),
  )
}

/// 「不知道」占位：缺失、octet-stream、通配。这类声明不携带
/// 信息，文件头判出什么就用什么。
fn is_generic_mime(mime: &str) -> bool {
  matches!(
    mime,
    "application/octet-stream"
      | "binary/octet-stream"
      | "application/x-unknown"
      | "application/unknown"
      | "*/*"
  )
}

/// 容器级判定不能覆盖的具体声明：zip 头分不出 docx/xlsx，
/// OLE 头分不出 doc/xls，ogg 头分不出音频/视频，EBML 头在
/// DocType 缺失时分不出 webm/matroska。
fn container_keeps_declared(sniffed: &str, declared: &str) -> bool {
  match sniffed {
    "application/zip" => {
      declared.contains("wordprocessingml")
        || declared.contains("spreadsheetml")
        || declared.contains("presentationml")
        || matches!(
          declared,
          "application/epub+zip"
            | "application/java-archive"
            | "application/vnd.oasis.opendocument.text"
            | "application/vnd.oasis.opendocument.spreadsheet"
            | "application/vnd.oasis.opendocument.presentation"
        )
    }
    "application/x-ole-storage" => matches!(
      declared,
      "application/msword" | "application/vnd.ms-excel" | "application/vnd.ms-powerpoint"
    ),
    "application/ogg" => matches!(declared, "audio/ogg" | "video/ogg" | "audio/opus"),
    "video/x-matroska" => declared == "video/webm",
    _ => false,
  }
}

/// 综合判定：文件头强签名优先于缺失/占位/明显不符的声明；
/// 文件头认不出时保留归一化声明；两者都没有才 octet-stream。
/// 容器级判定（zip/OLE/ogg/EBML）不覆盖更具体的同容器声明。
pub fn resolve_mime(declared: Option<&str>, bytes: &[u8]) -> String {
  let declared = normalize_declared_mime(declared).filter(|m| !is_generic_mime(m));
  match (sniff_mime(bytes), declared) {
    (Some(sniffed), Some(declared)) => {
      if sniffed == declared || container_keeps_declared(sniffed, &declared) {
        declared
      } else {
        // 明显不符（声明 png 实为 jpeg、声明 image 实为 mp4…）：
        // 以文件头为准，不让错误声明把图片当 file 或反之。
        sniffed.to_string()
      }
    }
    (Some(sniffed), None) => sniffed.to_string(),
    (None, Some(declared)) => declared,
    (None, None) => "application/octet-stream".to_string(),
  }
}

/// 由 MIME 推媒体 kind（image/video/file）；octet-stream 等
/// 非媒体一律 file，调用方应先 resolve_mime 再推。
pub fn media_kind_for_mime(mime: &str) -> &'static str {
  let mime = mime.trim().to_ascii_lowercase();
  if mime.starts_with("image/") {
    "image"
  } else if mime.starts_with("video/") {
    "video"
  } else {
    "file"
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn ftyp(major: &[u8; 4], compatible: &[&[u8; 4]]) -> Vec<u8> {
    let size = 16 + compatible.len() * 4;
    let mut bytes = (size as u32).to_be_bytes().to_vec();
    bytes.extend_from_slice(b"ftyp");
    bytes.extend_from_slice(major);
    bytes.extend_from_slice(&[0, 0, 0, 0]);
    for brand in compatible {
      bytes.extend_from_slice(*brand);
    }
    bytes
  }

  #[test]
  fn sniff_images_and_octet_stream_resolution() {
    let png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0];
    let jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10];
    assert_eq!(sniff_mime(&png), Some("image/png"));
    assert_eq!(sniff_mime(&jpeg), Some("image/jpeg"));
    // octet-stream 图片不再当 file。
    assert_eq!(
      resolve_mime(Some("application/octet-stream"), &png),
      "image/png"
    );
    assert_eq!(media_kind_for_mime("image/png"), "image");
    // 缺失声明同理。
    assert_eq!(resolve_mime(None, &jpeg), "image/jpeg");
    assert_eq!(resolve_mime(Some(""), &jpeg), "image/jpeg");
    // 写死 image/png 兜底遇上真 JPEG：以文件头为准。
    assert_eq!(resolve_mime(Some("image/png"), &jpeg), "image/jpeg");
    // 声明与文件头一致时保留；参数段丢弃、别名收敛。
    assert_eq!(
      resolve_mime(Some("Image/JPG; charset=x"), &jpeg),
      "image/jpeg"
    );
    // 文件头认不出时保留声明；都没有才 octet-stream。
    assert_eq!(resolve_mime(Some("text/plain"), b"hello"), "text/plain");
    assert_eq!(resolve_mime(None, b"hello"), "application/octet-stream");
    assert_eq!(
      resolve_mime(Some("not a mime"), b"hello"),
      "application/octet-stream"
    );
    // webp 靠 RIFF form type，WAVE 不误判成图。
    let mut webp = b"RIFF\x24\x00\x00\x00WEBP".to_vec();
    webp.extend_from_slice(b"VP8 ");
    assert_eq!(sniff_mime(&webp), Some("image/webp"));
    assert_eq!(
      sniff_mime(b"RIFF\x24\x00\x00\x00WAVEfmt "),
      Some("audio/wav")
    );
    // "BM" 开头的文本不误判 BMP。
    assert_eq!(sniff_mime(b"BM report text here...."), None);
  }

  #[test]
  fn ftyp_brands_distinguish_mov_m4a_m4v_avif() {
    assert_eq!(sniff_mime(&ftyp(b"qt  ", &[])), Some("video/quicktime"));
    assert_eq!(sniff_mime(&ftyp(b"M4A ", &[])), Some("audio/mp4"));
    assert_eq!(sniff_mime(&ftyp(b"M4V ", &[])), Some("video/x-m4v"));
    assert_eq!(sniff_mime(&ftyp(b"avif", &[])), Some("image/avif"));
    assert_eq!(sniff_mime(&ftyp(b"heic", &[])), Some("image/heic"));
    assert_eq!(
      sniff_mime(&ftyp(b"isom", &[b"isom", b"avc1"])),
      Some("video/mp4")
    );
    // major 通用、compatible 更具体时以具体为准。
    assert_eq!(sniff_mime(&ftyp(b"isom", &[b"M4A "])), Some("audio/mp4"));
    assert_eq!(
      sniff_mime(&ftyp(b"mp42", &[b"qt  "])),
      Some("video/quicktime")
    );
    // 全认不出的品牌不猜。
    assert_eq!(sniff_mime(&ftyp(b"zzzz", &[b"yyyy"])), None);
    // 声明 video/mp4 实为 .mov / M4A：品牌说了算。
    assert_eq!(
      resolve_mime(Some("video/mp4"), &ftyp(b"qt  ", &[])),
      "video/quicktime"
    );
    assert_eq!(
      resolve_mime(Some("video/mp4"), &ftyp(b"M4A ", &[])),
      "audio/mp4"
    );
    assert_eq!(media_kind_for_mime("audio/mp4"), "file");
  }

  #[test]
  fn svg_only_when_root_element() {
    assert_eq!(
      sniff_mime(b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"),
      Some("image/svg+xml")
    );
    assert_eq!(
      sniff_mime(b"<?xml version=\"1.0\"?>\n<!-- c -->\n<svg viewBox=\"0 0 1 1\"/>"),
      Some("image/svg+xml")
    );
    assert_eq!(
      sniff_mime("\u{feff}<svg/>".as_bytes()),
      Some("image/svg+xml")
    );
    // HTML 内嵌 svg 不是 SVG 文件；正文提到 svg 更不是。
    assert_eq!(
      sniff_mime(b"<!DOCTYPE html><html><body><svg></svg></body></html>"),
      None
    );
    assert_eq!(sniff_mime(b"the <svg> tag is nice"), None);
    assert_eq!(sniff_mime(b"<svgfoo/>"), None);
    // 声明 png 实为 SVG：纠正为 svg（下游 sanitize 会拒收，
    // 总好过把脚本当 png 塞进 data URL）。
    assert_eq!(
      resolve_mime(Some("image/png"), b"<svg xmlns=\"x\"/>"),
      "image/svg+xml"
    );
  }

  #[test]
  fn container_sniff_keeps_specific_declared() {
    let zip = b"PK\x03\x04rest";
    assert_eq!(
      resolve_mime(
        Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        zip
      ),
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    );
    assert_eq!(
      resolve_mime(Some("application/octet-stream"), zip),
      "application/zip"
    );
    let ole = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    assert_eq!(
      resolve_mime(Some("application/msword"), &ole),
      "application/msword"
    );
    assert_eq!(
      resolve_mime(Some("application/pdf"), b"%PDF-1.7"),
      "application/pdf"
    );
    // 声明 pdf 实为 png：明显不符，以文件头为准。
    let png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    assert_eq!(resolve_mime(Some("application/pdf"), &png), "image/png");
  }
}
