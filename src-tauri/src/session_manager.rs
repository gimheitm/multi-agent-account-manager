use crate::group_transport;
use crate::group_transport::ResolvedMemberTransport;
use crate::platform::{self, current_platform_name, ProxyTestResult};
use crate::providers::{
  all_provider_infos, classify_top_level_url, resolve_provider, NavigationDecision, ProviderId,
  ProviderInfo, ProviderSpec,
};
#[cfg(desktop)]
use crate::providers::is_verified_callback_origin;
#[cfg(desktop)]
use crate::site_adapters::SiteAdapterConfig;
use crate::site_adapters::{self, SiteAdaptersSnapshot};
use crate::storage::GroupChatMessage;
use crate::storage::GroupThreadBinding;
use crate::storage::{
  detect_conflicts, load_or_migrate_store, normalize_idle_reclaim_mins,
  normalize_max_warm_desktop_views, normalize_uuid, now_ms, save_store_atomic, AccountKey,
  AccountRecord, AccountsStoreFile, AppSettings, AuthState, ConflictItem, DirectChatRecord,
  DirectApprovalRequest, ExternalAgentKind, ExternalAgentRecord, GroupChatRecord, GroupMediaAttachment,
  GroupMemberRole, GroupReplyStatus, GroupSharedSkill, GroupWorkflowMode, ProxyNodeHealth,
  ProxyPool, ProxyPoolTombstone, QuotaDetail,
};
use serde::Serialize;
#[cfg(desktop)]
use std::collections::VecDeque;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
#[cfg(desktop)]
use tauri::Manager;
use tauri::{AppHandle, Emitter};
use tokio::sync::Mutex;
use url::Url;
use uuid::Uuid;

pub const APP_TITLE: &str = "叠号";
const MAX_GROUP_MEMBERS: usize = 30;
const GROUP_SHARED_CONTEXT_PROMPT_CHAR_LIMIT: usize = 3000;
/// 本轮 A2A 接力已认领的 (跳数, 成员)：同一跳内每位成员最多被触发一次，
/// 跨跳可以再次被 @（总跳数仍受 max_relay_hops 上限约束）。
type GroupA2aRelayClaims = Arc<std::sync::Mutex<HashSet<(u8, AccountKey)>>>;
const REVIEW_INLINE_CHAR_LIMIT: usize = 1200;
const REVIEW_FALLBACK_CHAR_LIMIT: usize = 4500;
#[cfg_attr(not(desktop), allow(dead_code))]
const AUTO_ROUTE_STICKY_MAX_USED_PCT: u8 = 85;
#[cfg_attr(not(desktop), allow(dead_code))]
const AUTO_ROUTE_COOLDOWN_MS: u64 = 120_000;
const LEFT_PANE_WIDTH: f64 = 380.0;
#[cfg(desktop)]
const DESKTOP_WEBVIEW_TOP_OFFSET: f64 = 52.0;
#[cfg(desktop)]
const DESKTOP_RIGHT_DRAWER_WIDTH: f64 = 258.0;
#[cfg(desktop)]
const GROUP_MAX_CONCURRENT_WORKERS: usize = 6;
#[cfg(desktop)]
const MAX_CONCURRENT_PREWARMS: usize = 2;

#[cfg(desktop)]
const PROTOCOL_CAPTURE_INIT_JS: &str = r#"(() => {
  try {
    if (window.__maamProtoCaptureInstalled) return;
    window.__maamProtoCaptureInstalled = true;
    window.__maamProtoCaptureLogs = window.__maamProtoCaptureLogs || [];
    window.__maamProtoScriptHints = window.__maamProtoScriptHints || [];
    const SENSITIVE_KEY_RE = /(cookie|authorization|x-csrf-token|csrf|password|passwd|apikey|api_key|secret|\btoken\b|session_token|refresh_token|access_token|jwt|bearer)/i;
    const SENSITIVE_URL_RE = /\/secrets(?:\/|\?|$)/i;
    const IGNORE_URL_RE = /google-analytics|googletagmanager|\/_mp\/|\/cdn-cgi\/rum|\/otlp\/|\/pixel\/|\/_next\/static\/|\/assets\/|\.(?:js|css|png|jpg|jpeg|svg|gif|webp|woff2?|ico|map)(?:\?|$)/i;
    const redactVal = (val, depth = 0) => {
      if (depth > 4 || val == null) return val;
      if (Array.isArray(val)) return val.slice(0, 20).map((x) => redactVal(x, depth + 1));
      if (typeof val === 'object') {
        const out = {};
        for (const [k, v] of Object.entries(val)) {
          out[k] = SENSITIVE_KEY_RE.test(k) ? '***REDACTED***' : redactVal(v, depth + 1);
        }
        return out;
      }
      return typeof val === 'string' && val.length > 800 ? val.slice(0, 800) + '…' : val;
    };
    const summarizeBody = (body) => {
      if (body == null) return null;
      try {
        if (typeof body === 'string') {
          const trimmed = body.trim();
          if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
            return redactVal(JSON.parse(trimmed));
          }
          return trimmed.slice(0, 2500);
        }
        if (typeof FormData !== 'undefined' && body instanceof FormData) {
          const fields = [];
          for (const [k, v] of body.entries()) {
            if (typeof File !== 'undefined' && v instanceof File) {
              fields.push({ key: k, kind: 'file', fileName: v.name, mime: v.type, size: v.size });
            } else {
              fields.push({ key: k, kind: 'text', value: String(v).slice(0, 400) });
            }
          }
          return { formData: fields };
        }
        if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) {
          return { searchParams: body.toString().slice(0, 2000) };
        }
        if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) {
          return { binaryBytes: body.byteLength };
        }
        if (typeof Blob !== 'undefined' && body instanceof Blob) {
          return { blobBytes: body.size, mime: body.type || '' };
        }
      } catch (_) {}
      return String(body).slice(0, 600);
    };
    const pushLog = (entry) => {
      if (window.__maamProtoCapture !== true) return;
      try {
        const arr = window.__maamProtoCaptureLogs || (window.__maamProtoCaptureLogs = []);
        arr.push(Object.assign({ ts: Date.now(), page: location.href.slice(0, 180) }, entry));
        if (arr.length > 150) arr.shift();
      } catch (_) {}
    };
    window.__maamProtoCaptureReset = () => {
      window.__maamProtoCaptureLogs = [];
      window.__maamProtoScriptHints = [];
    };

    // 抓包网络钩子（fetch/XHR/WebSocket）只在诊断开启的页面加载时安装：
    // 平时不包装、不改 prototype，审批/上传/聊天推送走原生路径。开启诊断
    // 后需刷新账号页（重建 webview 时标志才为 true），与开启提示语义一致；
    // 已打开页面不会中途补装，避免半路换掉站点已捕获的 fetch/WebSocket。
    window.__maamInstallProtoCaptureHooks = () => {
      if (window.__maamProtoCaptureHooksInstalled) return;
      window.__maamProtoCaptureHooksInstalled = true;

      if (typeof window.fetch === 'function') {
        const prevFetch = window.fetch.bind(window);
        window.fetch = function(input, init) {
          const p = prevFetch(input, init);
          try {
            if (window.__maamProtoCapture === true) {
              const url = typeof input === 'string' ? input : (input && input.url ? String(input.url) : '');
              if (url && !IGNORE_URL_RE.test(url)) {
                const method = ((init && init.method) || (input && input.method) || 'GET').toUpperCase();
                const isSensitiveUrl = SENSITIVE_URL_RE.test(url);
                const reqBody = isSensitiveUrl ? '***REDACTED***' : summarizeBody(init && init.body);
                p.then((resp) => {
                  try {
                    if (!resp || resp.bodyUsed) return;
                    const ct = (resp.headers && resp.headers.get && (resp.headers.get('content-type') || '')) || '';
                    if (isSensitiveUrl) {
                      pushLog({ kind: 'fetch', method, url: url.slice(0, 320), reqBody, status: resp.status, ct, resBody: '***REDACTED***' });
                    } else if (resp.clone && !ct.includes('event-stream') && !ct.includes('ndjson') && (ct.includes('json') || ct.includes('text') || !ct)) {
                      resp.clone().text().then((txt) => {
                        let resPreview = txt.slice(0, 2500);
                        if (ct.includes('json')) {
                          try { resPreview = redactVal(JSON.parse(txt)); } catch (_) {}
                        }
                        pushLog({ kind: 'fetch', method, url: url.slice(0, 320), reqBody, status: resp.status, ct, resBody: resPreview });
                      }).catch(() => {
                        pushLog({ kind: 'fetch', method, url: url.slice(0, 320), reqBody, status: resp.status, ct });
                      });
                    } else {
                      pushLog({ kind: 'fetch', method, url: url.slice(0, 320), reqBody, status: resp.status, ct });
                    }
                  } catch (_) {}
                }).catch((err) => {
                  pushLog({ kind: 'fetch_err', method, url: url.slice(0, 320), reqBody, error: String(err).slice(0, 240) });
                });
              }
            }
          } catch (_) {}
          return p;
        };
      }

      if (typeof XMLHttpRequest !== 'undefined' && XMLHttpRequest.prototype) {
        const origOpen = XMLHttpRequest.prototype.open;
        const origSend = XMLHttpRequest.prototype.send;
        XMLHttpRequest.prototype.open = function(method, url) {
          try {
            this.__maamCap = { method: String(method || 'GET').toUpperCase(), url: String(url || '') };
          } catch (_) {}
          return origOpen.apply(this, arguments);
        };
        XMLHttpRequest.prototype.send = function(body) {
          try {
            if (window.__maamProtoCapture === true && this.__maamCap && !IGNORE_URL_RE.test(this.__maamCap.url)) {
              const isSensitiveUrl = SENSITIVE_URL_RE.test(this.__maamCap.url);
              const meta = { kind: 'xhr', method: this.__maamCap.method, url: this.__maamCap.url.slice(0, 320), reqBody: isSensitiveUrl ? '***REDACTED***' : summarizeBody(body) };
              this.addEventListener('loadend', () => {
                try {
                  let resPreview = '';
                  if (isSensitiveUrl) {
                    resPreview = '***REDACTED***';
                  } else if (typeof this.responseText === 'string') {
                    resPreview = this.responseText.slice(0, 2500);
                  }
                  pushLog(Object.assign({}, meta, { status: this.status, resBody: resPreview }));
                } catch (_) {}
              }, { once: true });
            }
          } catch (_) {}
          return origSend.apply(this, arguments);
        };
      }

      // Muse 实时通道是二进制 Noise WS：抓包诊断没开启时不包 Proxy、
      // 不改 prototype.send，避免无收益地站在审批/聊天推送路径上。
      // 诊断开启后刷新账号页，本脚本会带着 true 重新安装。
      const captureHost = (location.hostname || '').toLowerCase();
      const skipCaptureWs = ['muse.ai', 'metaaivm.com', 'ecto1usercontent.com', 'metaaiusercontent.com', 'hatch.ai', 'meta.ai', 'meta.com'].some((d) => captureHost === d || captureHost.endsWith('.' + d))
        && window.__maamProtoCapture !== true;
      if (!skipCaptureWs && typeof window.WebSocket === 'function') {
        const PrevWS = window.WebSocket;
        const origWsSend = PrevWS.prototype.send;
        PrevWS.prototype.send = function(data) {
          try {
            if (window.__maamProtoCapture === true) {
              const url = String(this.url || '').slice(0, 200);
              if (!IGNORE_URL_RE.test(url)) {
                if (typeof data === 'string') {
                  pushLog({ kind: 'ws_send', url, text: data.slice(0, 2500) });
                } else if (data && (data instanceof ArrayBuffer || ArrayBuffer.isView(data))) {
                  const bytes = data instanceof ArrayBuffer ? new Uint8Array(data) : new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
                  let bin = '';
                  const take = Math.min(bytes.length, 96);
                  for (let i = 0; i < take; i++) bin += String.fromCharCode(bytes[i]);
                  pushLog({ kind: 'ws_send', url, bytes: bytes.length, b64Head: btoa(bin) });
                }
              }
            }
          } catch (_) {}
          return origWsSend.apply(this, arguments);
        };
        window.WebSocket = new Proxy(PrevWS, {
          construct(target, args, newTarget) {
            const ws = Reflect.construct(target, args, newTarget);
            try {
              const url = String((args && args[0]) || '').slice(0, 200);
              if (!IGNORE_URL_RE.test(url)) {
                ws.addEventListener('message', (ev) => {
                  if (window.__maamProtoCapture !== true) return;
                  if (typeof ev.data === 'string') {
                    pushLog({ kind: 'ws_recv', url, text: ev.data.slice(0, 2500) });
                  } else if (ev.data instanceof ArrayBuffer) {
                    pushLog({ kind: 'ws_recv', url, bytes: ev.data.byteLength });
                  }
                });
              }
            } catch (_) {}
            return ws;
          }
        });
      }
    };
    if (window.__maamProtoCapture === true) {
      window.__maamInstallProtoCaptureHooks();
    }

    document.addEventListener('click', (e) => {
      if (window.__maamProtoCapture !== true) return;
      try {
        const el = e.target && e.target.closest ? e.target.closest('button, [role="button"], [role="dialog"] *') : null;
        if (!el) return;
        const txt = ((el.innerText || el.textContent || el.getAttribute && el.getAttribute('aria-label')) || '').replace(/\s+/g, ' ').trim().slice(0, 120);
        if (/允许|拒绝|批准|授权|上传|图片|文件|allow|approve|deny|reject|upload|attach|file|image/i.test(txt)) {
          pushLog({ kind: 'ui_click', text: txt, tag: el.tagName });
        }
      } catch (_) {}
    }, true);

    window.__maamScanCaptureScripts = async () => {
      window.__maamProtoScanDone = false;
      const out = [];
      try {
        const KW = /(?:egress\.approval|\/egress\/|approval\.decide|allow_once|allow_always|\/chat\/stream|\/chat\/subscribe|fs\.raw|\/fs\/|\/files\/upload|\/messages\/tool-response|fileUpload|uploadUrl|upload_url|attachments?\/upload|presign|createUpload|uploadAttachment|uploadImage)/gi;
        const urlSet = new Set();
        const addUrl = (u) => {
          if (!u || typeof u !== 'string') return;
          if (u.startsWith(location.origin) || u.includes('/_next/static/') || u.includes('/assets/') || u.includes('assets.hark.com')) {
            urlSet.add(u);
          }
        };
        document.querySelectorAll('script[src]').forEach((s) => addUrl(s.src));
        try {
          performance.getEntriesByType('resource').forEach((r) => {
            if (r && /\.js(\?|$)/i.test(r.name || '')) addUrl(r.name);
          });
        } catch (_) {}
        const scripts = Array.from(urlSet).slice(0, 200);
        window.__maamProtoScripts = scripts.map((s) => s.replace(location.origin, ''));
        for (let i = 0; i < scripts.length && out.length < 160; i += 10) {
          const batch = scripts.slice(i, i + 10);
          await Promise.all(batch.map(async (src) => {
            if (out.length >= 160) return;
            try {
              const txt = await fetch(src, { cache: 'force-cache' }).then((r) => r.text());
              KW.lastIndex = 0;
              let m;
              let perScript = 0;
              while ((m = KW.exec(txt)) !== null && perScript < 6 && out.length < 160) {
                const start = Math.max(0, m.index - 260);
                const end = Math.min(txt.length, m.index + 520);
                out.push({ script: src.replace(location.origin, ''), match: m[0], snippet: txt.slice(start, end) });
                perScript++;
                KW.lastIndex = Math.max(KW.lastIndex, m.index + 240);
              }
            } catch (_) {}
          }));
        }
      } catch (_) {}
      finally {
        window.__maamProtoScriptHints = out;
        window.__maamProtoScanDone = true;
      }
    };
  } catch (_) {}
})();"#;

#[cfg(desktop)]
const BACKGROUND_RAF_INIT_JS: &str = r#"(() => {
  try {
    if (window.__maamRafInstalled) return;
    // Today 的侧栏收放动画会被 RAF 劫持卡住（浏览器里是原生 RAF）。
    // Muse 也先恢复原生做单一变量对照：隐藏假帧/编号转接疑似卡住其动画层
    // （头像变白/错位、附件预览隐形但可发送），尚未证实；需要时可随时撤掉 Muse 判断回退。
    const rafHost = (location.hostname || '').toLowerCase();
    if (rafHost === 'todayai.cn' || rafHost.endsWith('.todayai.cn')) return;
    if (rafHost === 'muse.ai' || rafHost.endsWith('.muse.ai')) return;
    // Gemini 网页实验同样先用原生 RAF，避免动画层被劫持干扰实验判断。
    if (rafHost === 'gemini.google.com') return;
    window.__maamRafInstalled = true;
    const origRaf = window.requestAnimationFrame ? window.requestAnimationFrame.bind(window) : null;
    const origCancel = window.cancelAnimationFrame ? window.cancelAnimationFrame.bind(window) : null;
    if (!origRaf) return;
    let nextId = 1;
    const timers = new Map();
    const natives = new Map();
    window.requestAnimationFrame = (cb) => {
      if (typeof cb !== 'function') return 0;
      const id = nextId++;
      if (document.visibilityState !== 'hidden') {
        const nid = origRaf((ts) => {
          natives.delete(id);
          cb(ts);
        });
        natives.set(id, nid);
        return id;
      }
      const tid = setTimeout(() => {
        timers.delete(id);
        cb(performance.now());
      }, 32);
      timers.set(id, tid);
      return id;
    };
    window.cancelAnimationFrame = (id) => {
      if (timers.has(id)) {
        clearTimeout(timers.get(id));
        timers.delete(id);
      } else if (natives.has(id)) {
        const nid = natives.get(id);
        natives.delete(id);
        if (origCancel) origCancel(nid);
      } else if (origCancel) {
        origCancel(id);
      }
    };
  } catch (_) {}
})()"#;

// Emoji 字体兜底：部分 Windows/WebView2 系统 emoji 字体缺新字形，账号页会显示豆腐块。
// 只给含 emoji 的元素追加远程 Noto Color Emoji 子集，不打包字体文件，也不改站点正文字体。
#[cfg(desktop)]
const EMOJI_FALLBACK_INIT_JS: &str = r#"(() => {
  try {
    if (window.__maamEmojiFallbackInstalled) return;
    window.__maamEmojiFallbackInstalled = true;

    const CSS_URL = 'https://fonts.googleapis.com/css2?family=Noto+Color+Emoji&display=swap';
    const EMOJI_RE = /[\u{1F000}-\u{1FAFF}\u{2600}-\u{27BF}\u{2300}-\u{23FF}\u{2B00}-\u{2BFF}\u{203C}\u{2049}\u{3030}\u{303D}\u{3297}\u{3299}]/u;
    const GENERIC_FAMILIES = new Set([
      'serif', 'sans-serif', 'monospace', 'cursive', 'fantasy', 'system-ui',
      'ui-serif', 'ui-sans-serif', 'ui-monospace', 'ui-rounded', 'emoji', 'math', 'fangsong'
    ]);
    const SKIP_SELECTOR = 'textarea,input,select,script,style,noscript,svg,math,[contenteditable]:not([contenteditable="false"])';
    const pendingRoots = new Set();
    const pendingCodepoints = new Set();
    const loadedSubsets = new Set();
    const loadingSubsets = new Set();
    let cssPromise = null;
    let scanTimer = 0;
    let fontTimer = 0;
    let fallbackLinkAdded = false;

    const splitFamilies = (value) => {
      const parts = [];
      let current = '';
      let quote = '';
      for (const ch of String(value || '')) {
        if (quote) {
          current += ch;
          if (ch === quote) quote = '';
        } else if (ch === '"' || ch === "'") {
          quote = ch;
          current += ch;
        } else if (ch === ',') {
          if (current.trim()) parts.push(current.trim());
          current = '';
        } else {
          current += ch;
        }
      }
      if (current.trim()) parts.push(current.trim());
      return parts;
    };

    const normalizeFamily = (value) => value.trim().replace(/^['"]|['"]$/g, '').toLowerCase();

    const withEmojiFallback = (value) => {
      const parts = splitFamilies(value);
      const existing = new Set(parts.map(normalizeFamily));
      const additions = ['Noto Color Emoji', 'Segoe UI Emoji', 'Apple Color Emoji']
        .filter((name) => !existing.has(name.toLowerCase()))
        .map((name) => '"' + name + '"');
      if (!additions.length) return value;
      let insertAt = parts.length;
      while (insertAt > 0 && GENERIC_FAMILIES.has(normalizeFamily(parts[insertAt - 1]))) {
        insertAt -= 1;
      }
      parts.splice(insertAt, 0, ...additions);
      return parts.join(', ');
    };

    const addFallbackLink = () => {
      if (fallbackLinkAdded || !document.head) return;
      fallbackLinkAdded = true;
      const link = document.createElement('link');
      link.id = '__maam-emoji-fallback-link';
      link.rel = 'stylesheet';
      link.href = CSS_URL;
      document.head.appendChild(link);
    };

    const rangeMatches = (range, codepoint) => {
      if (!range) return true;
      return range.split(',').some((token) => {
        const match = token.trim().match(/^U\+([0-9A-F?]+)(?:-([0-9A-F]+))?$/i);
        if (!match) return false;
        if (match[1].includes('?')) {
          const low = parseInt(match[1].replace(/\?/g, '0'), 16);
          const high = parseInt(match[1].replace(/\?/g, 'F'), 16);
          return codepoint >= low && codepoint <= high;
        }
        const low = parseInt(match[1], 16);
        const high = match[2] ? parseInt(match[2], 16) : low;
        return codepoint >= low && codepoint <= high;
      });
    };

    const parseFontBlocks = (css) => {
      const blocks = [];
      const matches = String(css || '').match(/@font-face\s*{[^}]+}/g) || [];
      for (const block of matches) {
        const urlMatch = block.match(/url\((https:[^)]+)\)/i);
        if (!urlMatch) continue;
        const rangeMatch = block.match(/unicode-range\s*:\s*([^;]+)/i);
        blocks.push({
          css: block,
          url: urlMatch[1].replace(/^['"]|['"]$/g, ''),
          range: rangeMatch ? rangeMatch[1].trim() : ''
        });
      }
      return blocks;
    };

    const fetchFontBlocks = () => {
      if (!cssPromise) {
        cssPromise = fetch(CSS_URL, { credentials: 'omit', cache: 'force-cache' })
          .then((response) => {
            if (!response.ok) throw new Error('emoji font css ' + response.status);
            return response.text();
          })
          .then(parseFontBlocks)
          .catch((error) => {
            cssPromise = null;
            throw error;
          });
      }
      return cssPromise;
    };

    const toBase64 = (buffer) => {
      const bytes = new Uint8Array(buffer);
      let binary = '';
      for (let i = 0; i < bytes.length; i += 0x8000) {
        binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
      }
      return btoa(binary);
    };

    const appendFontCss = (css) => {
      let style = document.getElementById('__maam-emoji-fallback-style');
      if (!style) {
        style = document.createElement('style');
        style.id = '__maam-emoji-fallback-style';
        (document.head || document.documentElement).appendChild(style);
      }
      style.textContent += css;
    };

    const loadNeededSubsets = async () => {
      const codepoints = Array.from(pendingCodepoints);
      pendingCodepoints.clear();
      if (!codepoints.length) return;
      try {
        const blocks = await fetchFontBlocks();
        const selected = blocks.filter((block) =>
          !loadedSubsets.has(block.url) &&
          !loadingSubsets.has(block.url) &&
          codepoints.some((codepoint) => rangeMatches(block.range, codepoint))
        );
        await Promise.all(selected.map(async (block) => {
          loadingSubsets.add(block.url);
          try {
            const response = await fetch(block.url, { credentials: 'omit', cache: 'force-cache' });
            if (!response.ok) throw new Error('emoji font subset ' + response.status);
            const dataUrl = 'data:font/woff2;base64,' + toBase64(await response.arrayBuffer());
            appendFontCss(block.css.replace(block.url, dataUrl));
            loadedSubsets.add(block.url);
          } catch (_) {
            addFallbackLink();
          } finally {
            loadingSubsets.delete(block.url);
          }
        }));
      } catch (_) {
        addFallbackLink();
      }
      if (pendingCodepoints.size) queueFontLoad();
    };

    const queueFontLoad = () => {
      if (fontTimer) return;
      fontTimer = setTimeout(() => {
        fontTimer = 0;
        loadNeededSubsets();
      }, 120);
    };

    const collectCodepoints = (text) => {
      for (const ch of String(text || '')) {
        if (EMOJI_RE.test(ch)) {
          pendingCodepoints.add(ch.codePointAt(0));
          pendingCodepoints.add(0x200d);
          pendingCodepoints.add(0xfe0f);
        }
      }
    };

    const applyToElement = (element, text) => {
      if (!element) return;
      if (element.closest && element.closest(SKIP_SELECTOR)) return;
      collectCodepoints(text);
      if (element.dataset.maamEmojiFallback === '1') {
        queueFontLoad();
        return;
      }
      const computed = window.getComputedStyle(element).fontFamily;
      element.style.setProperty('font-family', withEmojiFallback(computed), 'important');
      element.dataset.maamEmojiFallback = '1';
      queueFontLoad();
    };

    const scan = (root, budget) => {
      if (!root) return;
      if (root.nodeType === Node.TEXT_NODE) {
        if (EMOJI_RE.test(root.nodeValue || '')) applyToElement(root.parentElement, root.nodeValue);
        return;
      }
      if (root.nodeType !== Node.ELEMENT_NODE && root.nodeType !== Node.DOCUMENT_NODE) return;
      if (root.id === '__maam-emoji-fallback-style' || root.id === '__maam-emoji-fallback-link') return;
      const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
      let visited = 0;
      let node = walker.nextNode();
      while (node && visited < budget) {
        visited += 1;
        if (EMOJI_RE.test(node.nodeValue || '')) {
          applyToElement(node.parentElement, node.nodeValue);
        }
        node = walker.nextNode();
      }
    };

    const queueScan = (root) => {
      if (!root) return;
      pendingRoots.add(root);
      if (scanTimer) return;
      scanTimer = setTimeout(() => {
        scanTimer = 0;
        const roots = Array.from(pendingRoots);
        pendingRoots.clear();
        roots.forEach((item) => scan(item, 3000));
      }, 200);
    };

    const start = () => {
      if (!document.documentElement) return;
      scan(document.body || document.documentElement, 8000);
      if (typeof MutationObserver !== 'function') return;
      const observer = new MutationObserver((mutations) => {
        for (const mutation of mutations) {
          if (mutation.type === 'characterData') {
            queueScan(mutation.target);
          } else {
            mutation.addedNodes.forEach((node) => {
              if (node.id !== '__maam-emoji-fallback-style' &&
                  node.id !== '__maam-emoji-fallback-link') {
                queueScan(node);
              }
            });
          }
        }
      });
      observer.observe(document.documentElement, {
        childList: true,
        characterData: true,
        subtree: true
      });
    };

    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', start, { once: true });
    } else {
      start();
    }
  } catch (_) {}
})();"#;

// 链接弹窗顶栏：弹窗是无边框窗口，里面装的是外部网页（不是应用自己的前端），
// 所以顶栏不能靠 React 画，只能由初始化脚本注入一条 52px 的固定顶栏，样式跟主窗口
// 的 .wx-stage-header（浅色 #f5f5f5）保持一致。窗口按钮走 window_control（弹窗只能管自己）。
// 滚动区不能只靠注入样式表的 html/body 规则：Meta 这类站点自己的样式能压过
// 低特异性的 html{overflow:hidden !important}（真机截图里视口滚动条仍从窗口
// 最顶端画起、顶栏 right:0 还停在滚动条槽左边，正是视口在滚）。所以布局用
// inline !important 写死（压过任何样式表），body 做成顶栏以下的固定滚动盒，
// 并用 MutationObserver 守着 style 被站点脚本改回去。body 带 transform，
// 页面自己的 fixed 元素（页头/模态）便以 body 盒为基准，不再钻到顶栏底下；
// 顶栏本身挂在 documentElement 上，不受 body 的 transform 与裁剪影响。
const POPUP_TOPBAR_INIT_JS: &str = r#"(() => {
  try {
    if (window !== window.top) return;
    if (window.__maamPopupTopbarInstalled) return;
    window.__maamPopupTopbarInstalled = true;
    var BAR_H = 52;
    var setImp = function (el, prop, val) {
      if (el.style.getPropertyValue(prop) !== val || el.style.getPropertyPriority(prop) !== 'important') {
        el.style.setProperty(prop, val, 'important');
      }
    };
    var applyLayout = function () {
      try {
        var de = document.documentElement;
        // 视口不滚：否则经典滚动条按整个窗口高画，压在顶栏右侧。
        if (de) setImp(de, 'overflow', 'hidden');
        var b = document.body;
        if (!b) return;
        // 值都写浏览器规范化后的形态（0px/translateZ(0px)），守卫比对时不误判、不自触发。
        var props = {
          'position': 'fixed',
          'top': BAR_H + 'px',
          'left': '0px',
          'right': '0px',
          'bottom': '0px',
          'margin': '0px',
          'height': 'auto',
          'min-height': '0px',
          'max-height': 'none',
          'overflow': 'auto',
          'box-sizing': 'border-box',
          'transform': 'translateZ(0px)'
        };
        for (var k in props) setImp(b, k, props[k]);
      } catch (_) {}
    };
    var guardedBody = null;
    var layoutObserver = null;
    var guardLayout = function () {
      try {
        if (typeof MutationObserver !== 'function') return;
        if (!layoutObserver) {
          layoutObserver = new MutationObserver(function () { applyLayout(); });
          if (document.documentElement) {
            layoutObserver.observe(document.documentElement, { attributes: true, attributeFilter: ['style'] });
          }
        }
        // SPA 换掉 body 时重新守新 body。
        if (document.body && document.body !== guardedBody) {
          guardedBody = document.body;
          layoutObserver.observe(guardedBody, { attributes: true, attributeFilter: ['style'] });
        }
      } catch (_) {}
    };
    var getInvoke = function () {
      try {
        if (window.__TAURI__ && window.__TAURI__.core && typeof window.__TAURI__.core.invoke === 'function') {
          return window.__TAURI__.core.invoke;
        }
      } catch (_) {}
      return null;
    };
    var callWin = function (action) {
      var inv = getInvoke();
      if (inv) {
        try {
          var p = inv('window_control', { action: action });
          if (p && typeof p.catch === 'function') p.catch(function () {});
          return;
        } catch (_) {}
      }
      if (action === 'close') {
        try { nativeClose.call(window); } catch (_) {}
      }
    };
    var nativeClose = window.close;
    // 页面自己的关闭按钮通常调 window.close()，Tauri webview 默认不响应，转到窗口控制。
    try { window.close = function () { callWin('close'); }; } catch (_) {}
    var setTitle = function (bar) {
      try {
        var t = (document.title || '').trim();
        if (!t) t = (location.hostname || '新窗口');
        var el = bar.querySelector('.__maam-popup-title');
        if (el) el.textContent = t;
      } catch (_) {}
    };
    var build = function () {
      try {
        if (!document.body) return;
        applyLayout();
        guardLayout();
        if (document.getElementById('__maam-popup-topbar')) return;
        var st = document.createElement('style');
        st.textContent = '#__maam-popup-topbar{position:fixed;top:0;left:0;right:0;height:52px;z-index:2147483647;display:flex;align-items:center;gap:12px;padding:0 8px 0 16px;background:#f5f5f5;border-bottom:1px solid #e5e5e5;color:#111111;font-family:system-ui,-apple-system,\'Segoe UI\',sans-serif;font-size:14px;user-select:none;-webkit-user-select:none;box-sizing:border-box;}#__maam-popup-topbar .__maam-popup-title{flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-weight:600;}#__maam-popup-topbar .__maam-popup-btns{flex:0 0 auto;display:flex;align-items:center;gap:2px;}#__maam-popup-topbar button{width:32px;height:32px;border:0;background:transparent;color:#111111;font-size:14px;line-height:1;cursor:pointer;border-radius:6px;padding:0;}#__maam-popup-topbar button:hover{background:rgba(0,0,0,0.08);}#__maam-popup-topbar button.__maam-popup-close:hover{background:#e81123;color:#ffffff;}';
        (document.head || document.documentElement).appendChild(st);
        var bar = document.createElement('div');
        bar.id = '__maam-popup-topbar';
        var titleSpan = document.createElement('span');
        titleSpan.className = '__maam-popup-title';
        bar.appendChild(titleSpan);
        var btns = document.createElement('div');
        btns.className = '__maam-popup-btns';
        var mkBtn = function (label, action, cls) {
          var b = document.createElement('button');
          b.type = 'button';
          b.textContent = label;
          if (cls) b.className = cls;
          b.addEventListener('click', function (e) { e.stopPropagation(); callWin(action); });
          b.addEventListener('mousedown', function (e) { e.stopPropagation(); });
          return b;
        };
        btns.appendChild(mkBtn('\u2014', 'minimize', ''));
        btns.appendChild(mkBtn('\u25a2', 'toggle_maximize', ''));
        btns.appendChild(mkBtn('\u2715', 'close', '__maam-popup-close'));
        bar.appendChild(btns);
        // 挂在 html 上：body 是带 transform 的滚动盒，顶栏放进去会被裁剪/偏移。
        (document.documentElement || document.body).appendChild(bar);
        setTitle(bar);
        // Same rules as the main title bar: a plain click does nothing
        // (no native drag, so a maximized popup is not restored by a tap
        // and no late drag can carry it off-screen); dragging starts only
        // after ~5px with the button still down; double-click is two clean
        // clicks in quick succession at basically the same spot, once.
        var lastBarClick = null;
        bar.addEventListener('mousedown', function (e) {
          if (e.button !== 0) return;
          if (e.target && e.target.closest && e.target.closest('button')) return;
          e.stopPropagation();
          var startX = e.screenX, startY = e.screenY;
          var startedAt = Date.now();
          var last = lastBarClick;
          lastBarClick = null;
          if (last && startedAt - last.at <= 400 &&
              Math.hypot(startX - last.x, startY - last.y) <= 6) {
            callWin('toggle_maximize');
            return;
          }
          var dragStarted = false;
          var cleanup = function () {
            window.removeEventListener('mousemove', onMove, true);
            window.removeEventListener('mouseup', onUp, true);
            window.removeEventListener('blur', onUp);
          };
          var onMove = function (mv) {
            if ((mv.buttons & 1) === 0) { cleanup(); return; }
            if (Math.hypot(mv.screenX - startX, mv.screenY - startY) < 5) return;
            dragStarted = true;
            cleanup();
            callWin('start_dragging');
          };
          var onUp = function () {
            cleanup();
            if (!dragStarted && Date.now() - startedAt <= 500) {
              lastBarClick = { at: Date.now(), x: startX, y: startY };
            }
          };
          window.addEventListener('mousemove', onMove, true);
          window.addEventListener('mouseup', onUp, true);
          window.addEventListener('blur', onUp);
        });
        try {
          var titleEl = document.querySelector('title');
          if (titleEl && typeof MutationObserver === 'function') {
            new MutationObserver(function () { setTitle(bar); }).observe(titleEl, { childList: true, characterData: true, subtree: true });
          }
        } catch (_) {}
      } catch (_) {}
    };
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', build, { once: true });
    } else {
      build();
    }
    window.addEventListener('load', build, { once: true });
    try {
      if (document.documentElement && typeof MutationObserver === 'function') {
        new MutationObserver(function () { build(); }).observe(document.documentElement, { childList: true });
      }
    } catch (_) {}
  } catch (_) {}
})()"#;

#[cfg(desktop)]
const LOGIN_CAPTURE_INIT_JS: &str = r#"(() => {
  try {
    if (location.protocol !== 'https:') return;
    if (window !== window.top) return;
    const initHost = (location.hostname || '').toLowerCase();
    const isPrimaryHost = initHost === 'muse.ai' || initHost.endsWith('.muse.ai') || initHost === 'app.hark.com' || initHost.endsWith('.hark.com');
    const origFetch = window.fetch;
    const authCheck = window.__maamAuthCheck || {
      status: 'unknown',
      reason: '',
      checkedAt: 0,
      inflight: false,
      inflightSince: 0,
      seq: 0
    };
    window.__maamAuthCheck = authCheck;
    const pageErrors = window.__maamPageErrors || [];
    window.__maamPageErrors = pageErrors;
    const pushPageErr = (kind, raw) => {
      try {
        const s = String(raw || '').replace(/\s+/g, ' ').trim().slice(0, 320);
        if (!s) return;
        pageErrors.push({ t: Date.now(), k: kind, m: s });
        if (pageErrors.length > 12) pageErrors.splice(0, pageErrors.length - 12);
        // 页面状态日志只收分类枚举：原文在观测脚本内分类后即丢。
        if (typeof window.__maamObsError === 'function') window.__maamObsError(kind, s);
      } catch (_) {}
    };
    try {
      window.addEventListener('error', (ev) => {
        try {
          const t = ev && ev.target;
          if (t && t.tagName && typeof window.__maamObsResource === 'function') {
            window.__maamObsResource(t.tagName, t.src || t.href || '');
          }
        } catch (_) {}
        pushPageErr('error', (ev && ev.message) || (ev && ev.error && ev.error.stack) || 'script error');
      }, true);
      window.addEventListener('unhandledrejection', (ev) => {
        const r = ev ? ev.reason : '';
        pushPageErr('rej', (r && (r.stack || r.message)) || r);
      });
      if (console && typeof console.error === 'function' && !console.__maamErrHooked) {
        const origConsoleErr = console.error.bind(console);
        console.__maamErrHooked = true;
        console.error = function(...args) {
          try {
            const msg = args.map((a) => {
              if (typeof a === 'string') return a;
              if (a && typeof a === 'object') return a.message || a.stack || JSON.stringify(a);
              return String(a);
            }).join(' ');
            pushPageErr('console', msg);
          } catch (_) {}
          return origConsoleErr(...args);
        };
      }
    } catch (_) {}
    const markAuthInvalid = (reason) => {
      authCheck.status = 'invalid';
      authCheck.reason = String(reason || 'unauthorized');
      authCheck.checkedAt = Date.now();
      window.__maamQuota = null;
      window.__maamQuotaDetail = null;
      try {
        localStorage.removeItem('__maam_cached_quota__');
        localStorage.removeItem('__maam_cached_quota_detail_v2__');
      } catch (_) {}
    };
    const markAuthOk = () => {
      authCheck.status = 'ok';
      authCheck.reason = '';
      authCheck.checkedAt = Date.now();
    };
    const BAD_EMAIL_RE = /^(?:support|privacy|help|legal|press|noreply|no-reply|info|security|contact|abuse|feedback|sales|terms|hello|team|admin|postmaster|notifications)@/i;
    const EMAIL_STRICT_RE = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
    const PROVIDER_EMAIL_RE = /@(?:[a-z0-9-]+\.)?(?:muse\.ai|hark\.com|meta\.com|facebook\.com)$/i;
    const BAD_NAME_RE = /^(?:Meta|Muse|Hark|Button|Settings|Profile|Account|User|Avatar|Loading|Unknown|Hatch|Home|Chat|New Chat|Log in|Sign up|待登录账号|已登录账号|通用|设置)$/i;
    const isGoodEmail = (s) => {
      if (typeof s !== 'string') return false;
      const clean = s.trim().toLowerCase();
      return EMAIL_STRICT_RE.test(clean) && !BAD_EMAIL_RE.test(clean) && !clean.endsWith('@example.com') && !clean.endsWith('@sentry.io') && !clean.endsWith('@wixpress.com');
    };
    const recordApiEmail = (raw) => {
      if (!isGoodEmail(raw)) return;
      const clean = raw.trim().toLowerCase();
      if (!window.__maamApiEmail || (PROVIDER_EMAIL_RE.test(window.__maamApiEmail) && !PROVIDER_EMAIL_RE.test(clean))) {
        window.__maamApiEmail = clean;
      }
    };
    const recordApiName = (raw) => {
      if (typeof raw !== 'string') return;
      const clean = raw.replace(/\s+/g, ' ').trim();
      if (clean.length < 2 || clean.length > 60) return;
      if (/^https?:\/\//i.test(clean) || /^\d+$/.test(clean) || BAD_NAME_RE.test(clean)) return;
      if (!window.__maamApiName) {
        window.__maamApiName = clean;
      }
    };
    window.__maamRecordApiEmail = recordApiEmail;
    window.__maamRecordApiName = recordApiName;
    if (initHost === 'app.hark.com' || initHost.endsWith('.hark.com')) {
      try {
        if (document.documentElement && !document.documentElement.style.backgroundColor) {
          document.documentElement.style.backgroundColor = '#171d2f';
        }
      } catch (_) {}
    }
    const setQuota = (text, pct) => {
      if (!text) return;
      const cleanPct = typeof pct === 'number' && Number.isFinite(pct)
        ? Math.max(0, Math.min(100, Math.round(pct)))
        : null;
      const obj = { text: String(text).slice(0, 48), pct: cleanPct };
      window.__maamQuota = obj;
      try { localStorage.setItem('__maam_cached_quota__', JSON.stringify(obj)); } catch (_) {}
    };
    const saveDetail = (detail) => {
      if (!detail || !detail.planLabel) return;
      window.__maamQuotaDetail = detail;
      try { localStorage.setItem('__maam_cached_quota_detail_v2__', JSON.stringify(detail)); } catch (_) {}
      const rem = typeof detail.planUsedPercent === 'number'
        ? Math.max(0, Math.min(100, 100 - detail.planUsedPercent))
        : null;
      setQuota(detail.planValue || detail.planLabel, rem);
    };
    const formatHarkReset = (iso) => {
      if (!iso || typeof iso !== 'string') return null;
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return null;
      const pad = (n) => String(n).padStart(2, '0');
      const hhmm = pad(d.getHours()) + ':' + pad(d.getMinutes());
      const now = new Date();
      const todayStart = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
      const targetStart = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
      const diffDays = Math.round((targetStart - todayStart) / 86400000);
      if (diffDays === 0) return '今天 ' + hhmm + ' 重置';
      if (diffDays === 1) return '明天 ' + hhmm + ' 重置';
      if (d.getFullYear() === now.getFullYear()) {
        return (d.getMonth() + 1) + '月' + d.getDate() + '日 ' + hhmm + ' 重置';
      }
      return d.getFullYear() + '年' + (d.getMonth() + 1) + '月' + d.getDate() + '日 ' + hhmm + ' 重置';
    };
    const mapHarkSub = (node) => {
      if (!(location.hostname || '').toLowerCase().endsWith('hark.com')) return null;
      if (!node || typeof node !== 'object') return null;
      const meters = (node.meters && typeof node.meters === 'object' ? (node.meters.harkTokens || node.meters) : null)
        || (node.harkTokens && typeof node.harkTokens === 'object' ? node.harkTokens : null)
        || (('dailyLimit' in node || 'poolLimit' in node) ? node : null);
      if (meters && typeof meters === 'object' && (typeof meters.dailyLimit === 'number' || typeof meters.poolLimit === 'number')) {
        const rawPlan = (node.plan && typeof node.plan === 'object' && typeof node.plan.name === 'string' && node.plan.name.trim())
          || (typeof node.planName === 'string' && node.planName.trim())
          || (typeof node.plan === 'string' && node.plan.trim())
          || '';
        const shortPlan = rawPlan.replace(/^hark\s+/i, '').trim();
        const hasDaily = typeof meters.dailyLimit === 'number' && meters.dailyLimit > 0 && typeof meters.dailyUsed === 'number';
        const hasMonthly = typeof meters.poolLimit === 'number' && meters.poolLimit > 0 && typeof meters.poolUsed === 'number';
        if (hasDaily || hasMonthly) {
          const dailyPct = hasDaily ? Math.max(0, Math.min(100, Math.round((meters.dailyUsed / meters.dailyLimit) * 100))) : null;
          const monthlyPct = hasMonthly ? Math.max(0, Math.min(100, Math.round((meters.poolUsed / meters.poolLimit) * 100))) : null;
          if (hasDaily) {
            return {
              planLabel: shortPlan ? (shortPlan + ' · 每日') : '每日上限',
              planValue: '已使用 ' + dailyPct + '%',
              planSubtext: formatHarkReset(meters.dailyResetsAt),
              planUsedPercent: dailyPct,
              extraLabel: hasMonthly ? '每月上限' : null,
              extraValue: hasMonthly ? ('已使用 ' + monthlyPct + '%') : null,
              extraSubtext: hasMonthly ? formatHarkReset(meters.poolResetsAt) : null,
              extraUsedPercent: monthlyPct
            };
          }
          return {
            planLabel: shortPlan ? (shortPlan + ' · 每月') : '每月上限',
            planValue: '已使用 ' + monthlyPct + '%',
            planSubtext: formatHarkReset(meters.poolResetsAt),
            planUsedPercent: monthlyPct,
            extraLabel: null,
            extraValue: null,
            extraSubtext: null,
            extraUsedPercent: null
          };
        }
      }
      const u = node.usage || node.billing || node.credits || node.subscription || node;
      if (!u || typeof u !== 'object' || 'page' in u || 'items' in u || 'messages' in u) return null;
      const rem = u.remaining ?? u.remaining_credits ?? u.remainingCredits ?? u.credits_remaining ?? u.creditsRemaining ?? u.balance ?? u.creditBalance ?? u.left;
      const tot = u.total ?? u.limit ?? u.total_credits ?? u.totalCredits ?? u.max ?? u.allowance;
      const used = u.used ?? u.used_credits ?? u.usedCredits ?? u.consumed;
      const planName = u.plan_name || u.planName || u.plan || node.plan_name || node.planName || node.plan || (typeof node.tier === 'string' ? node.tier : null) || (typeof u.name === 'string' ? u.name : null) || 'Hark 额度';
      if (typeof rem === 'number' || typeof used === 'number') {
        let usedPct = null;
        let planVal = '';
        if (typeof tot === 'number' && tot > 0) {
          const actualUsed = typeof used === 'number' ? used : (tot - (typeof rem === 'number' ? rem : 0));
          usedPct = Math.max(0, Math.min(100, Math.round((actualUsed / tot) * 100)));
          planVal = '已使用 ' + usedPct + '%';
        } else if (typeof rem === 'number') {
          planVal = '剩余 ' + rem;
        }
        const resetsAt = u.resets_at ?? u.resetsAt;
        return {
          planLabel: String(planName),
          planValue: planVal,
          planSubtext: resetsAt ? ('将在 ' + new Date(resetsAt).toLocaleDateString() + ' 重置') : (u.period ? ('周期: ' + u.period) : null),
          planUsedPercent: usedPct,
          extraLabel: null,
          extraValue: null,
          extraSubtext: null,
          extraUsedPercent: null
        };
      }
      return null;
    };
    const mapSub = (node) => {
      if (!node || typeof node !== 'object') return null;
      const harkRes = mapHarkSub(node);
      if (harkRes) return harkRes;
      const s = (node.subscription && typeof node.subscription === 'object' && node.subscription.usage)
        ? node.subscription
        : node;
      const u = s.usage;
      if (!u || typeof u !== 'object') return null;
      if (!('state' in u) && !('percentUsed' in u) && !('percent_used' in u) && !('quotaStatus' in u) && !('quota_status' in u)) {
        return null;
      }
      const subType = s.subscriptionType || s.subscription_type || '';
      const tierName = (s.tier && typeof s.tier.name === 'string' && s.tier.name.trim()) || '';
      const planLabel = (typeof s.usageRowLabel === 'string' && s.usageRowLabel.trim())
        || (typeof s.usage_row_label === 'string' && s.usage_row_label.trim())
        || tierName
        || (subType === 'PAID' ? '订阅版' : subType === 'COMPLIMENTARY' ? '赠送版' : subType === 'FREE' ? '免费版' : '基础额度');
      const rawPct = typeof u.percentUsed === 'number' ? u.percentUsed : u.percent_used;
      const qStatus = u.quotaStatus || u.quota_status || '';
      let planUsedPercent = null;
      if (u.state !== 'UNLIMITED' && typeof rawPct === 'number' && Number.isFinite(rawPct)) {
        planUsedPercent = Math.max(0, Math.min(100, Math.round(rawPct)));
      } else if (qStatus === 'DEPLETED') {
        planUsedPercent = 100;
      }
      const rawVal = (typeof s.usageRowValueLabel === 'string' && s.usageRowValueLabel.trim())
        || (typeof s.usage_row_value_label === 'string' && s.usage_row_value_label.trim())
        || '';
      const planValue = rawVal
        || (u.state === 'UNLIMITED' ? '无限额度'
          : planUsedPercent !== null ? ('已使用 ' + planUsedPercent + '%')
          : qStatus === 'DEPLETED' ? '已用尽'
          : qStatus === 'LOW' ? '额度偏低'
          : '额度充足');
      let planSubtext = (typeof s.statusSubtitle === 'string' && s.statusSubtitle.trim())
        || (typeof s.status_subtitle === 'string' && s.status_subtitle.trim())
        || (typeof s.usageRowFooter === 'string' && s.usageRowFooter.trim())
        || (typeof s.usage_row_footer === 'string' && s.usage_row_footer.trim())
        || null;
      if (!planSubtext) {
        const rawReset = u.resetsAt ?? u.resets_at;
        if (typeof rawReset === 'number' && rawReset > 1000000000) {
          const ms = rawReset > 100000000000 ? rawReset : rawReset * 1000;
          const d = new Date(ms);
          if (!Number.isNaN(d.getTime())) {
            planSubtext = '将在 ' + (d.getMonth() + 1) + '月' + d.getDate() + '日重置';
          }
        }
      }
      const topupVal = (typeof s.topupRowValueLabel === 'string' && s.topupRowValueLabel.trim())
        || (typeof s.topup_row_value_label === 'string' && s.topup_row_value_label.trim())
        || '';
      const topupBal = typeof s.topupBalance === 'number' ? s.topupBalance : s.topup_balance;
      const topupTot = typeof s.topupTotal === 'number' ? s.topupTotal : s.topup_total;
      let extraLabel = null;
      let extraValue = null;
      let extraSubtext = null;
      let extraUsedPercent = null;
      if (topupVal || (typeof topupTot === 'number' && topupTot > 0)) {
        extraLabel = (typeof s.topupRowLabel === 'string' && s.topupRowLabel.trim())
          || (typeof s.topup_row_label === 'string' && s.topup_row_label.trim())
          || '额外的使用额度';
        if (typeof topupTot === 'number' && topupTot > 0 && typeof topupBal === 'number') {
          extraUsedPercent = Math.max(0, Math.min(100, Math.round(((topupTot - topupBal) / topupTot) * 100)));
        }
        extraValue = topupVal || (extraUsedPercent !== null ? ('已使用 ' + extraUsedPercent + '%') : null);
        extraSubtext = '从不过期';
      }
      return {
        planLabel,
        planValue,
        planSubtext,
        planUsedPercent,
        extraLabel,
        extraValue,
        extraSubtext,
        extraUsedPercent
      };
    };
    window.__maamMapSub = mapSub;
    window.__maamSaveDetail = saveDetail;

    const scanTpChunk = (chunk, depth = 0) => {
      if (!Array.isArray(chunk) || depth > 8) return;
      for (let i = 0; i < chunk.length; i++) {
        const item = chunk[i];
        if (Array.isArray(item)) {
          scanTpChunk(item, depth + 1);
          continue;
        }
        if (typeof item === 'function') {
          let src = '';
          try { src = Function.prototype.toString.call(item); } catch (_) { continue; }
          if (src.includes('fetchSubscriptionAction')) {
            const mAct = src.match(/createServerReference\)\("([0-9a-f]{32,64})"[^)]*"fetchSubscriptionAction"\)/);
            if (mAct) window.__maamSubActionId = mAct[1];
            if (i > 0 && typeof chunk[i - 1] === 'number') {
              window.__maamSubModId = chunk[i - 1];
            }
          }
          if (src.includes('preloadHatchSettingsData')) {
            const mPre = src.match(/\.A\((\d+)\)\.then\(\(\{preloadHatchSettingsData\b/);
            if (mPre) window.__maamPreloadModId = parseInt(mPre[1], 10);
          }
          if (src.includes('createServerReference')) {
            const reProf = /createServerReference\)\("([0-9a-f]{32,64})"[^)]*"((?:fetch|get)(?:User|Account|Profile|Viewer|Settings|Email|Identity|Me|CurrentUser|HatchUser|HatchProfile|HatchSettings|HatchEmail)[A-Za-z0-9_]*Action)"\)/g;
            let mp;
            while ((mp = reProf.exec(src)) !== null) {
              if (!Array.isArray(window.__maamProfileActions)) window.__maamProfileActions = [];
              if (!window.__maamProfileActions.includes(mp[1]) && window.__maamProfileActions.length < 5) {
                window.__maamProfileActions.push(mp[1]);
              }
            }
          }
        }
      }
    };

    // 扫描只是找额度模块，绝不能挡住 Turbopack 注册 chunk：原 push 先跑，
    // 扫描异常（getter/深嵌套/正则）只丢这一次发现，不抛回站点代码。
    const safeScanTpChunk = (chunk) => { try { scanTpChunk(chunk); } catch (_) {} };

    if ((location.hostname || '').endsWith('muse.ai')) {
      try {
        const tpArr = Array.isArray(globalThis.TURBOPACK) ? globalThis.TURBOPACK : [];
        tpArr.forEach(safeScanTpChunk);
        const origArrPush = Array.prototype.push;
        tpArr.push = function(...items) {
          const result = origArrPush.apply(this, items);
          items.forEach(safeScanTpChunk);
          return result;
        };
        let tpRuntime = (!Array.isArray(globalThis.TURBOPACK) && globalThis.TURBOPACK) ? globalThis.TURBOPACK : null;
        if (tpRuntime && typeof tpRuntime.push === 'function') {
          const origObjPush = tpRuntime.push.bind(tpRuntime);
          tpRuntime.push = function(...items) {
            const result = origObjPush(...items);
            items.forEach(safeScanTpChunk);
            return result;
          };
        } else {
          Object.defineProperty(globalThis, 'TURBOPACK', {
            configurable: true,
            enumerable: true,
            get() {
              return tpRuntime || tpArr;
            },
            set(val) {
              if (val && typeof val === 'object' && !Array.isArray(val) && typeof val.push === 'function') {
                const origPush = val.push.bind(val);
                val.push = function(...items) {
                  const result = origPush(...items);
                  items.forEach(safeScanTpChunk);
                  return result;
                };
                tpRuntime = val;
              } else {
                tpRuntime = val;
              }
            }
          });
        }
      } catch (_) {}
    }

    window.__maamVerifySession = async (force) => {
      const now = Date.now();
      // 卡死的校验（请求挂起）不许把 inflight 永久占住：探针会一直
      // 报 loading，错误页重试也被吞。15 秒未归就当它死了。
      if (authCheck.inflight && now - (authCheck.inflightSince || 0) >= 15000) {
        authCheck.inflight = false;
        authCheck.inflightSince = 0;
      }
      if (authCheck.inflight) return;
      if (!force && authCheck.checkedAt && now - authCheck.checkedAt < 12000) return;
      const curHost = (location.hostname || '').toLowerCase();
      const rawFetch = typeof origFetch === 'function' ? origFetch : window.fetch;
      if (typeof rawFetch !== 'function') return;
      const fetchFn = function (url, init) {
        try {
          const ctl = new AbortController();
          const timer = setTimeout(() => { try { ctl.abort(); } catch (_) {} }, 10000);
          const p = rawFetch.call(window, url, Object.assign({}, init || {}, { signal: ctl.signal }));
          return p.finally(() => clearTimeout(timer));
        } catch (_) {
          return rawFetch.call(window, url, init);
        }
      };
      const verifySeq = (authCheck.seq || 0) + 1;
      authCheck.seq = verifySeq;
      authCheck.inflight = true;
      authCheck.inflightSince = now;
      try {
        if (curHost === 'muse.ai' || curHost.endsWith('.muse.ai')) {
          const r1 = await fetchFn.call(window, '/api/client-version', {
            credentials: 'same-origin',
            cache: 'no-store',
            headers: { Accept: 'application/json' }
          });
          if (r1 && r1.status === 401) {
            markAuthInvalid('client_version_401');
            return;
          }
          if (r1 && r1.ok) {
            try { r1.clone().text().then(inspectText).catch(() => {}); } catch (_) {}
            const r2 = await fetchFn.call(window, '/api/auth/check', {
              method: 'POST',
              credentials: 'include',
              cache: 'no-store',
              headers: { Accept: 'application/json' }
            });
            if (r2 && (r2.status === 401 || r2.status === 403)) {
              markAuthInvalid('auth_check_' + r2.status);
              return;
            }
            if (r2 && r2.ok) {
              try { r2.clone().text().then(inspectText).catch(() => {}); } catch (_) {}
              markAuthOk();
              return;
            }
          }
          authCheck.checkedAt = Date.now();
          return;
        }
        if (curHost === 'app.hark.com' || curHost.endsWith('.hark.com')) {
          const r = await fetchFn.call(window, '/api/profile', {
            credentials: 'include',
            cache: 'no-store',
            headers: { Accept: 'application/json' }
          });
          if (r && r.status === 401) {
            markAuthInvalid('hark_profile_401');
            return;
          }
          if (r && r.ok) {
            try { r.clone().text().then(inspectText).catch(() => {}); } catch (_) {}
            markAuthOk();
            return;
          }
          authCheck.checkedAt = Date.now();
          return;
        }
        if (curHost === 'todayai.cn' || curHost.endsWith('.todayai.cn')) {
          // Today 没有 /api/auth/check 这类端点：用造 token 的接口验会话。
          // POST /api/token 靠 Better Auth 的 HttpOnly session cookie；
          // 200 = 会话有效，401 = 真掉线。
          // 先看探针已缓存的 token（window.__maamTodayApiToken，跨脚本共享，无网络开销）。
          try {
            const cachedTok = window.__maamTodayApiToken;
            const cachedExp = window.__maamTodayApiTokenExp;
            if (typeof cachedTok === 'string' && cachedTok
              && typeof cachedExp === 'number' && cachedExp > Date.now() + 30 * 1000) {
              markAuthOk(); return;
            }
          } catch (_) {}
          try {
            const rT = await fetchFn.call(window, '/api/token', {
              method: 'POST', credentials: 'include', cache: 'no-store',
              headers: { 'Content-Type': 'application/json', 'Accept-Language': (navigator.language || 'zh-CN') },
              body: JSON.stringify({ audience: 'https://api.todayai.cn', expiresIn: 3600 })
            });
            if (rT && rT.status === 401) { markAuthInvalid('today_token_401'); return; }
            if (rT && rT.ok) { markAuthOk(); return; }
          } catch (_) {}
          authCheck.checkedAt = Date.now();
          return;
        }
      } catch (_) {
        authCheck.checkedAt = Date.now();
      } finally {
        if (authCheck.seq === verifySeq) {
          authCheck.inflight = false;
          authCheck.inflightSince = 0;
        }
      }
    };

    window.__maamRefreshBackendQuota = async (force) => {
      if (window.__maamQuotaInflight) return;
      const now = Date.now();
      if (!force && window.__maamQuotaFetchedAt && now - window.__maamQuotaFetchedAt < 90000) return;
      const curHost = (location.hostname || '').toLowerCase();
      if (curHost === 'app.hark.com' || curHost.endsWith('.hark.com')) {
        window.__maamQuotaInflight = true;
        try {
          const fetchFn = typeof origFetch === 'function' ? origFetch : window.fetch;
          const res = await fetchFn.call(window, '/api/billing/summary', {
            credentials: 'include',
            headers: { Accept: 'application/json' }
          });
          if (res && res.status === 401) {
            markAuthInvalid('hark_401');
          } else if (res && res.ok) {
            markAuthOk();
            const data = await res.json();
            const mapped = mapHarkSub(data);
            if (mapped) {
              window.__maamQuotaFetchedAt = Date.now();
              saveDetail(mapped);
            }
          }
          if (!window.__maamApiEmail && authCheck.status !== 'invalid') {
            try {
              const profRes = await fetchFn.call(window, '/api/profile', {
                credentials: 'include',
                headers: { Accept: 'application/json' }
              });
              if (profRes && profRes.status === 401) {
                markAuthInvalid('hark_401');
              } else if (profRes && profRes.ok) {
                markAuthOk();
                const prof = await profRes.json();
                if (prof && typeof prof.email === 'string' && prof.email.includes('@')) {
                  window.__maamApiEmail = prof.email.trim().toLowerCase();
                }
              }
            } catch (_) {}
          }
        } catch (_) {
        } finally {
          window.__maamQuotaInflight = false;
        }
        return;
      }
      if (!isPrimaryHost) return;
      // 页面状态日志：过了 90 秒节流、真正要跑手术才记 start，
      // end 带 outcome / 时长 / 走过哪些阶段。TURBOPACK push 钩子本身不记事件。
      const obsQuota = (ev, d) => {
        try { if (typeof window.__maamObsPush === 'function') window.__maamObsPush('quota', ev, d); } catch (_) {}
      };
      const quotaStartedAt = Date.now();
      const quotaStages = { tp_hook: false, scripts_scan: false, preload: false, sub_module: false, call_server: false };
      let quotaOutcome = 'no_map';
      const quotaEnd = () => obsQuota('end', Object.assign(
        { outcome: quotaOutcome, ms: Date.now() - quotaStartedAt, force: Boolean(force) }, quotaStages));
      obsQuota('start', { force: Boolean(force) });
      const tpGlobal = globalThis.TURBOPACK;
      if (!tpGlobal || Array.isArray(tpGlobal) || typeof tpGlobal.push !== 'function') {
        quotaOutcome = 'no_tp';
        quotaEnd();
        return;
      }
      window.__maamQuotaInflight = true;
      try {
        if (!window.__maamTp) {
          quotaStages.tp_hook = true;
          tpGlobal.push(['__maam_init__', 999999991, (ctx) => { window.__maamTp = ctx; }]);
          tpGlobal.push(['__maam_run__', { otherChunks: [], runtimeModuleIds: [999999991] }]);
        }
        const tp = window.__maamTp;
        if (!tp) { quotaOutcome = 'no_tp'; return; }
        if (!window.__maamSubModId && !window.__maamPreloadModId && !window.__maamScriptsScanned) {
          quotaStages.scripts_scan = true;
          window.__maamScriptsScanned = true;
          const scripts = Array.from(document.querySelectorAll('script[src*="/_next/static/"]'));
          for (const sc of scripts) {
            if (!sc.src) continue;
            try {
              const txt = await origFetch.call(window, sc.src, { cache: 'force-cache' }).then((r) => r.text());
              const mPre = txt.match(/\.A\((\d+)\)\.then\(\(\{preloadHatchSettingsData\b/);
              if (mPre) window.__maamPreloadModId = parseInt(mPre[1], 10);
              const mAct = txt.match(/createServerReference\)\("([0-9a-f]{32,64})"[^)]*"fetchSubscriptionAction"\)/);
              if (mAct) window.__maamSubActionId = mAct[1];
              if (window.__maamPreloadModId && window.__maamSubActionId) break;
            } catch (_) {}
          }
        }
        if (!window.__maamSubModId && window.__maamPreloadModId && typeof tp.A === 'function') {
          quotaStages.preload = true;
          await tp.A(window.__maamPreloadModId).catch(() => {});
        }
        if (window.__maamSubModId && typeof tp.i === 'function') {
          const mod = tp.i(window.__maamSubModId);
          const fn = mod && (mod.f || mod.default || Object.values(mod).find((x) => typeof x === 'function'));
          if (typeof fn === 'function') {
            quotaStages.sub_module = true;
            const res = await fn({ includeAgreement: true });
            inspectNode(res, 0, true);
            const mapped = mapSub(res);
            if (mapped) {
              quotaOutcome = 'ok';
              markAuthOk();
              window.__maamQuotaFetchedAt = Date.now();
              saveDetail(mapped);
              return;
            }
          }
        }
        let callServerFn = null;
        if (tp.c && typeof tp.c.values === 'function') {
          for (const m of tp.c.values()) {
            if (m && m.exports && typeof m.exports.callServer === 'function') {
              callServerFn = m.exports.callServer;
              break;
            }
          }
        }
        const aid = window.__maamSubActionId || '40e0249eeae158685b6a8d0c3b203f53dd4f2c7d63';
        if (callServerFn && aid) {
          quotaStages.call_server = true;
          const res = await callServerFn(aid, [{ includeAgreement: true }]);
          inspectNode(res, 0, true);
          const mapped = mapSub(res);
          if (mapped) {
            quotaOutcome = 'ok';
            markAuthOk();
            window.__maamQuotaFetchedAt = Date.now();
            saveDetail(mapped);
          }
        }
      } catch (err) {
        const msg = String(err && (err.message || err));
        if (/401|403|unauthenticated|unauthorized|authentication required|checkpoint/i.test(msg)) {
          quotaOutcome = 'auth_err';
          markAuthInvalid('muse_sub_auth');
        } else {
          quotaOutcome = 'other_err';
        }
      } finally {
        window.__maamQuotaInflight = false;
        quotaEnd();
      }
    };

    window.__maamRefreshIdentity = async () => {
      if (!isPrimaryHost || window.__maamApiEmail || window.__maamIdFetchDone || window.__maamIdFetchInflight) return;
      window.__maamIdFetchInflight = true;
      try {
        const fetchFn = typeof origFetch === 'function' ? origFetch : window.fetch;
        const curHost = (location.hostname || '').toLowerCase();
        if (curHost === 'app.hark.com' || curHost.endsWith('.hark.com')) {
          if (typeof fetchFn === 'function') {
            try {
              const res = await fetchFn.call(window, '/api/profile', {
                credentials: 'include',
                cache: 'no-store',
                headers: { Accept: 'application/json' }
              });
              if (res && res.ok) {
                const txt = await res.text();
                inspectText(txt);
              }
            } catch (_) {}
          }
          return;
        }
        if (curHost === 'muse.ai' || curHost.endsWith('.muse.ai')) {
          if (typeof fetchFn === 'function') {
            try {
              const chk = await fetchFn.call(window, '/api/auth/check', {
                method: 'POST',
                credentials: 'include',
                cache: 'no-store',
                headers: { Accept: 'application/json' }
              });
              if (chk && chk.ok) {
                const txt = await chk.text();
                inspectText(txt);
              }
            } catch (_) {}
          }
          if (!window.__maamApiEmail) {
            const tpGlobal = globalThis.TURBOPACK;
            if (tpGlobal && !Array.isArray(tpGlobal) && typeof tpGlobal.push === 'function') {
              if (!window.__maamTp) {
                tpGlobal.push(['__maam_init__', 999999991, (ctx) => { window.__maamTp = ctx; }]);
                tpGlobal.push(['__maam_run__', { otherChunks: [], runtimeModuleIds: [999999991] }]);
              }
              const tp = window.__maamTp;
              if (tp && window.__maamPreloadModId && typeof tp.A === 'function') {
                try {
                  const preMod = await tp.A(window.__maamPreloadModId).catch(() => null);
                  if (preMod && typeof preMod.preloadHatchSettingsData === 'function') {
                    const preRes = await Promise.resolve(preMod.preloadHatchSettingsData()).catch(() => null);
                    if (preRes) inspectNode(preRes, 0, true);
                  }
                } catch (_) {}
              }
              if (!window.__maamApiEmail && tp && tp.c && typeof tp.c.values === 'function' && Array.isArray(window.__maamProfileActions)) {
                let callServerFn = null;
                for (const m of tp.c.values()) {
                  if (m && m.exports && typeof m.exports.callServer === 'function') {
                    callServerFn = m.exports.callServer;
                    break;
                  }
                }
                if (callServerFn) {
                  for (const aid of window.__maamProfileActions) {
                    try {
                      const actRes = await callServerFn(aid, []);
                      inspectNode(actRes, 0, true);
                      if (window.__maamApiEmail) break;
                    } catch (_) {}
                  }
                }
              }
            }
          }
        }
      } catch (_) {
      } finally {
        window.__maamIdFetchInflight = false;
        window.__maamIdFetchDone = true;
      }
    };

    const inspectNode = (node, depth, skipSub) => {
      if (!node || typeof node !== 'object' || depth > 10) return;
      if (Array.isArray(node)) {
        for (let i = 0; i < node.length && i < 30; i++) inspectNode(node[i], depth + 1, skipSub);
        return;
      }
      const EMAIL_KEYS = [
        'email', 'user_email', 'userEmail', 'contact_email', 'contactEmail',
        'primary_email', 'primaryEmail', 'email_address', 'emailAddress',
        'billing_email', 'billingEmail', 'customer_email', 'customerEmail',
        'login_email', 'loginEmail', 'account_email', 'accountEmail',
        'verified_email', 'verifiedEmail', 'display_label', 'displayLabel',
        'contact_point', 'contactPoint'
      ];
      for (const ek of EMAIL_KEYS) {
        if (typeof node[ek] === 'string' && node[ek].includes('@')) {
          recordApiEmail(node[ek]);
        }
      }
      const hasUserHint =
        'user_id' in node || 'userId' in node || 'viewer_id' in node || 'viewerId' in node ||
        'profile_pic_url' in node || 'profilePictureUrl' in node || 'avatar_url' in node || 'avatarUrl' in node ||
        'linked_accounts' in node || 'linkedAccounts' in node || 'account_type' in node || 'accountType' in node ||
        'subscriptionType' in node || 'subscription_type' in node || 'is_verified' in node ||
        'username' in node || 'user_name' in node || 'email' in node;
      if (hasUserHint) {
        const NAME_KEYS = ['display_name', 'displayName', 'full_name', 'fullName', 'username', 'user_name', 'userName', 'preferred_username', 'name'];
        for (const nk of NAME_KEYS) {
          if (typeof node[nk] === 'string') {
            recordApiName(node[nk]);
          }
        }
      }
      if (typeof node.avatar_url === 'string' && node.avatar_url.startsWith('http')) {
        window.__maamApiAvatar = node.avatar_url;
      }
      if (typeof node.picture === 'string' && node.picture.startsWith('http')) {
        window.__maamApiAvatar = node.picture;
      }
      let nextSkipSub = Boolean(skipSub);
      if (!nextSkipSub) {
        const mapped = mapSub(node);
        if (mapped) {
          saveDetail(mapped);
          nextSkipSub = true;
        }
      }
      const remCredits = node.remaining_credits ?? node.credits_remaining ?? node.credit_balance ?? node.quota_remaining;
      if (typeof remCredits === 'number' && Number.isFinite(remCredits)) {
        const total = node.total_credits ?? node.monthly_limit ?? node.quota_limit;
        if (typeof total === 'number' && total > 0) {
          const pct = Math.max(0, Math.min(100, Math.round((remCredits / total) * 100)));
          setQuota('剩余 ' + remCredits + '/' + total, pct);
        } else {
          setQuota('剩余额度 ' + remCredits, null);
        }
      }
      if (node.code === 'out_of_credits' || node.error === 'rate_limit_exceeded') {
        setQuota('额度已用尽', 0);
      }
      const keys = Object.keys(node);
      for (let i = 0; i < keys.length && i < 40; i++) {
        const v = node[keys[i]];
        if (v && typeof v === 'object') inspectNode(v, depth + 1, nextSkipSub);
      }
    };
    const inspectText = (txt) => {
      if (typeof txt !== 'string' || txt.length < 2 || txt.length > 600000) return;
      if (txt.includes('@')) {
        const keyedEmailRe = /\\?"(?:email|user_email|userEmail|contact_email|contactEmail|primary_email|primaryEmail|email_address|emailAddress|billing_email|billingEmail|customer_email|customerEmail|login_email|loginEmail|account_email|accountEmail|verified_email|verifiedEmail|display_label|displayLabel|contact_point|contactPoint)\\?"\s*:\s*\\?"([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\\?"/g;
        let km;
        while ((km = keyedEmailRe.exec(txt)) !== null) {
          recordApiEmail(km[1]);
        }
      }
      if (/email|user_id|userId|viewer|profile|account/i.test(txt)) {
        const keyedNameRe = /\\?"(?:display_name|displayName|full_name|fullName|preferred_username)\\?"\s*:\s*\\?"([^"\\]{2,60})\\?"/g;
        let nm;
        while ((nm = keyedNameRe.exec(txt)) !== null) {
          recordApiName(nm[1]);
        }
      }
      if (!/percent_used|percentUsed|quota_status|quotaStatus|usage_row_value_label|usageRowValueLabel|topup_balance|topupBalance|remaining_credits|credit_balance|out_of_credits|UNLIMITED|email|credits|allowance|balance|usage|tokens|billing|subscription|harkTokens|dailyLimit|dailyUsed|poolLimit|poolUsed|dailyResetsAt|poolResetsAt|meters|displayName|display_name/i.test(txt)) return;
      try {
        inspectNode(JSON.parse(txt), 0, false);
        return;
      } catch (_) {}
      const lines = txt.split('\n');
      for (let i = 0; i < lines.length && i < 400; i++) {
        const idx = lines[i].indexOf(':');
        if (idx > 0 && idx < 16) {
          const rest = lines[i].slice(idx + 1).trim();
          if (rest.startsWith('{') || rest.startsWith('[')) {
            try { inspectNode(JSON.parse(rest), 0, false); } catch (_) {}
          }
        }
      }
    };
    if (isPrimaryHost) {
      if (typeof origFetch === 'function') {
        // 被动身份/额度嗅探仍需这层最小 fetch 包装（还要看 401/403 与
        // 聊天后额度刷新时机），但克隆响应体前严格门控：上传/文件类路径、
        // PUT、二进制请求体、非同源、bodyUsed、Content-Length > 1MB 一律
        // 不克隆，避免 tee 住上传与大响应。关键路径不受影响：同源
        // /api/profile、/api/billing/summary、/api/auth/check、
        // /api/client-version、/api/messages、/api/chat 仍可嗅探；Muse
        // 额度/身份的 Turbopack 手术与 Hark/Today 探针走 origFetch 或直接
        // 拿函数返回值 inspectNode，本就不依赖这里的克隆。
        const UPLOAD_PATH_RE = /\/(?:fs|upload[\w-]*|files|attachments?|media|presign[\w-]*|blob)(?:\/|$)/i;
        const isBinaryReqBody = (body) => {
          if (!body) return false;
          try {
            if (typeof FormData !== 'undefined' && body instanceof FormData) return true;
            if (typeof Blob !== 'undefined' && body instanceof Blob) return true;
            if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) return true;
            if (typeof ReadableStream !== 'undefined' && body instanceof ReadableStream) return true;
          } catch (_) {}
          return false;
        };
        window.fetch = function(...args) {
          const reqUrl = typeof args[0] === 'string' ? args[0]
            : (args[0] && args[0].url) || (typeof URL !== 'undefined' && args[0] instanceof URL ? String(args[0]) : '');
          const reqInit = args[1];
          const reqMethod = String((reqInit && reqInit.method) || (args[0] && args[0].method) || 'GET').toUpperCase();
          const isUploadReq = reqMethod === 'PUT' || isBinaryReqBody(reqInit && reqInit.body);
          const p = origFetch.apply(this, args);
          p.then((res) => {
            try {
              let reqPath = null;
              let sameOriginPath = null;
              try {
                if (reqUrl) {
                  const parsedUrl = new URL(reqUrl, location.origin);
                  if (parsedUrl.origin === location.origin) {
                    sameOriginPath = parsedUrl.pathname;
                    if (parsedUrl.pathname.startsWith('/api/')) {
                      reqPath = parsedUrl.pathname;
                    }
                  }
                }
              } catch (_) {}
              const ct = (res.headers && res.headers.get('content-type')) || '';
              const contentLen = parseInt((res.headers && res.headers.get('content-length')) || '0', 10) || 0;
              const skipBodyClone = !sameOriginPath || isUploadReq || res.bodyUsed
                || contentLen > 1048576 || UPLOAD_PATH_RE.test(sameOriginPath);
              if (
                reqPath &&
                reqPath !== '/api/logout' &&
                reqPath !== '/api/auth/checkpoint/terminate' &&
                !reqPath.startsWith('/api/falco') &&
                reqPath !== '/api/metaconfig/exposure_sessionless' &&
                !reqPath.startsWith('/api/marketing/')
              ) {
                if (res.status === 401) {
                  if (initHost.endsWith('muse.ai') && reqPath !== '/api/auth/check' && reqPath !== '/api/client-version') {
                    if (typeof window.__maamVerifySession === 'function') {
                      window.__maamVerifySession(true);
                    }
                  } else {
                    markAuthInvalid('http_401');
                  }
                } else if (res.status === 403 && initHost.endsWith('muse.ai')) {
                  if (reqPath === '/api/auth/check') {
                    markAuthInvalid('auth_check_403');
                  } else if (ct.includes('json') && !skipBodyClone) {
                    res.clone().text().then((body) => {
                      if (/"type"\s*:\s*"checkpointRequired"|"error"\s*:\s*"Authentication required"|"invalidation"/i.test(body)) {
                        markAuthInvalid('auth_403');
                      }
                    }).catch(() => {});
                  }
                } else if (
                  res.ok &&
                  (reqPath === '/api/client-version' ||
                    reqPath === '/api/auth/check' ||
                    reqPath === '/api/profile' ||
                    reqPath === '/api/billing/summary' ||
                    reqPath.startsWith('/api/messages') ||
                    reqPath.startsWith('/api/chat'))
                ) {
                  markAuthOk();
                }
              }
              if (!skipBodyClone && !ct.includes('event-stream') && !ct.includes('ndjson') && !ct.includes('stream') && (ct.includes('json') || ct.includes('text'))) {
                res.clone().text().then(inspectText).catch(() => {});
              }
              if (reqUrl.includes('/api/chat') || reqUrl.includes('/api/messages')) {
                clearTimeout(window.__maamPostChatTimer);
                window.__maamPostChatTimer = setTimeout(() => {
                  if (typeof window.__maamRefreshBackendQuota === 'function') {
                    // 非强制：走 90 秒节流。强制每次都跑 Turbopack 手术
                    // （插模块、强制加载代码块）会搞坏头像/上传这类懒加载组件。
                    window.__maamRefreshBackendQuota(false);
                  }
                }, 8000);
              }
            } catch (_) {}
          }).catch(() => {});
          return p;
        };
      }
      const OrigWS = window.WebSocket;
      const skipWsHook = ['muse.ai', 'metaaivm.com', 'ecto1usercontent.com', 'metaaiusercontent.com', 'hatch.ai', 'meta.ai', 'meta.com'].some((d) => initHost === d || initHost.endsWith('.' + d));
      if (!skipWsHook && typeof OrigWS === 'function') {
        window.WebSocket = new Proxy(OrigWS, {
          construct(target, args, newTarget) {
            const ws = Reflect.construct(target, args, newTarget);
            ws.addEventListener('message', (ev) => {
              if (typeof ev.data === 'string') inspectText(ev.data);
            });
            return ws;
          }
        });
      }

      if (!window.__maamAutoApproveWatcher) {
        window.__maamAutoApproveWatcher = true;
        const DANGER_RE = /删除|移除|注销|清空|退出登录|退出账户|确认退出|支付|付款|购买|订阅|充值|转账|密码|更改邮箱|停用|封禁|delete|remove|logout|log out|sign out|payment|purchase|billing|checkout|subscribe|charge|transfer|password|deactivate|reset account/i;
        const PROMPT_RE = /授权|审批|权限|批准|请求允许|请求执行|需要你的允许|需要您的允许|需要确认|是否(?:允许|批准|授权|同意)|要允许|你的助手想要|助手想要|想(?:要|使用|访问|运行|执行|打开|上传|下载|读取|写入|查看|获取|调用|连接|发送)|允许.{0,24}(?:此操作|此次|使用|运行|执行|访问|操作|工具|命令|浏览|上传|下载|读取|写入|修改|打开|连接|发送|调用|查看|获取)|approve|approval|authorize|permission|wants to|would like to|asks? to|needs approval|allow\s+.{0,32}\bto\b|allow\s+.{0,24}(?:this|use|run|execute|access|tool|command|browser|upload|download|read|write|open|connect|send)/i;
        const SINGLE_APPROVE_BTN_RE = /^(?:允许(?!.*(?:始终|总是))[^，。！？]{0,10}|本次允许|仅允许一次|批准(?!.*(?:始终|总是))[^，。！？]{0,10}|同意(?:并继续)?|确认授权|确认允许|继续执行|allow(?!\s+always)(?:\s+(?:once|this\s+time|this\s+\w+|access|upload|download|run|execute|use))?|approve(?:\s+(?:once|this\s+\w+))?|authorize|grant)$/i;
        const APPROVE_BTN_RE = /^(?:(?:允许|本次允许|仅允许一次|始终允许|总是允许|批准|始终批准)[^，。！？]{0,18}|同意(?:并继续)?|确认授权|确认允许|继续执行|(?:allow|always\s+allow|approve|always\s+approve|authorize|grant)(?:\s+[\w\s'-]{1,28})?)$/i;
        const REJECT_BTN_RE = /^(?:(?:拒绝|不允许|不批准)[^，。！？]{0,12}|取消|暂不|以后再说|(?:deny|decline|reject|don't allow|do not allow)(?:\s+[\w\s'-]{1,20})?|cancel|block|never|not now)$/i;
        const MODAL_BOX_SEL = '[role="dialog"], [role="alertdialog"], [aria-modal="true"], dialog, [class*="permission" i], [class*="approval" i], [class*="approve" i], [class*="authorize" i], [class*="consent" i], [data-testid*="approv" i], [data-testid*="permiss" i]';
        const clickedAt = new WeakMap();
        const getBtnLabel = (b) => ((b.innerText || b.textContent || b.getAttribute('aria-label') || '') + '').replace(/\s+/g, ' ').trim();
        const isElVisible = (el) => {
          if (!el || !el.isConnected) return false;
          const r = el.getBoundingClientRect();
          if (r.width < 16 || r.height < 14) return false;
          let cur = el;
          for (let d = 0; cur && cur.nodeType === 1 && d < 8; d++) {
            try {
              const st = getComputedStyle(cur);
              if (st.display === 'none' || st.visibility === 'hidden') return false;
              const op = parseFloat(st.opacity);
              if (!Number.isNaN(op) && op < 0.05) return false;
            } catch (_) {}
            cur = cur.parentElement;
          }
          return true;
        };
        const isActionableBtn = (b) => {
          if (!isElVisible(b) || b.disabled || b.getAttribute('aria-disabled') === 'true') return false;
          if (b.closest && b.closest('nav, aside')) return false;
          return true;
        };
        const findApprovalTarget = () => {
          try {
            const allBtns = document.querySelectorAll('button, [role="button"]');
            for (const b of allBtns) {
              if (!isActionableBtn(b)) continue;
              const lbl = getBtnLabel(b);
              if (!APPROVE_BTN_RE.test(lbl) || REJECT_BTN_RE.test(lbl) || DANGER_RE.test(lbl)) continue;
              let cur = b.parentElement;
              for (let step = 0; step < 7 && cur && cur !== document.body && cur !== document.documentElement; step++) {
                if (cur.tagName === 'NAV' || cur.tagName === 'ASIDE') break;
                let isModal = false;
                try { isModal = typeof cur.matches === 'function' && cur.matches(MODAL_BOX_SEL); } catch (_) {}
                if (!isModal && cur.querySelector && cur.querySelector('textarea, [contenteditable="true"]')) break;
                const txt = (cur.innerText || cur.textContent || '').trim();
                if (txt.length > 2200) break;
                if (txt.length >= 6) {
                  if (DANGER_RE.test(txt)) break;
                  if (PROMPT_RE.test(txt)) {
                    const boxBtns = Array.from(cur.querySelectorAll('button, [role="button"]')).filter(isActionableBtn);
                    const hasReject = boxBtns.some((x) => REJECT_BTN_RE.test(getBtnLabel(x)));
                    if (hasReject || isModal) {
                      const approveBtns = boxBtns.filter((x) => {
                        const xLbl = getBtnLabel(x);
                        return APPROVE_BTN_RE.test(xLbl) && !REJECT_BTN_RE.test(xLbl) && !DANGER_RE.test(xLbl);
                      });
                      if (approveBtns.length > 0) {
                        const picked = approveBtns.find((x) => SINGLE_APPROVE_BTN_RE.test(getBtnLabel(x))) || approveBtns[0];
                        return { box: cur, button: picked, text: txt };
                      }
                    }
                  }
                }
                cur = cur.parentElement;
              }
            }
          } catch (_) {}
          return null;
        };
        window.__maamFindAuthPrompt = () => {
          const target = findApprovalTarget();
          return target ? target.text.slice(0, 140) : '';
        };
        window.__maamScanAutoApprove = () => {
          if (window.__maamAutoApprove !== true) return false;
          const target = findApprovalTarget();
          if (typeof window.__maamObsApproval === 'function') window.__maamObsApproval(Boolean(target));
          if (!target) return false;
          const now = Date.now();
          const last = clickedAt.get(target.button) || 0;
          if (now - last < 4000) return false;
          clickedAt.set(target.button, now);
          if (typeof window.__maamObsPush === 'function') window.__maamObsPush('page', 'approval_click', {});
          target.button.click();
          return true;
        };
        // Lazy observation（上游 v0.9.0 节流骨架）：auto-approve 关闭时
        // 不装 MutationObserver、不跑 interval，DOM 变更零唤醒；开启时
        // 才观察，interval 1200→2000ms，debounce 250→350ms，页面 hidden
        // 且无群聊 job 时跳过 interval 扫描。findApprovalTarget/正则/
        // 单目标点击/obs 钩子保持 hybrid 原语义不变。
        let approveTimer = null;
        let approveObserver = null;
        let approveInterval = null;
        const scheduleAutoApproveScan = () => {
          if (window.__maamAutoApprove !== true || approveTimer) return;
          approveTimer = setTimeout(() => {
            approveTimer = null;
            window.__maamScanAutoApprove();
          }, 350);
        };
        window.__maamSyncAutoApproveWatcher = () => {
          const enabled = window.__maamAutoApprove === true;
          if (!enabled) {
            if (approveObserver) { try { approveObserver.disconnect(); } catch (_) {} approveObserver = null; }
            if (approveInterval) { clearInterval(approveInterval); approveInterval = null; }
            if (approveTimer) { clearTimeout(approveTimer); approveTimer = null; }
            return;
          }
          if (!approveObserver && document.documentElement) {
            try {
              approveObserver = new MutationObserver(() => scheduleAutoApproveScan());
              approveObserver.observe(document.documentElement, { childList: true, subtree: true });
            } catch (_) { approveObserver = null; }
          }
          if (!approveInterval) {
            approveInterval = setInterval(() => {
              if (window.__maamAutoApprove !== true) return;
              if (document.hidden) {
                const jobs = window.__maamGroupJobs || {};
                if (Object.keys(jobs).length === 0) return;
              }
              window.__maamScanAutoApprove();
            }, 2000);
          }
        };
        if (document.documentElement) {
          window.__maamSyncAutoApproveWatcher();
        } else {
          document.addEventListener('DOMContentLoaded', () => window.__maamSyncAutoApproveWatcher(), { once: true });
        }
      }
    }
    const capture = (el) => {
      if (!el || typeof el.value !== 'string') return;
      const v = el.value.trim();
      if (/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(v)) {
        window.__maamTypedIdentity = v.toLowerCase();
        try { sessionStorage.setItem('__maam_typed_identity__', window.__maamTypedIdentity); } catch (_) {}
      } else if (/^\+?\d[\d\s-]{6,16}$/.test(v) && (el.type === 'tel' || /手机|phone|tel/i.test(el.placeholder || el.name || ''))) {
        window.__maamTypedPhone = v.replace(/\s+/g, '');
        try { sessionStorage.setItem('__maam_typed_phone__', window.__maamTypedPhone); } catch (_) {}
      }
    };
    document.addEventListener('input', (e) => capture(e.target), true);
    document.addEventListener('change', (e) => capture(e.target), true);
    document.addEventListener('blur', (e) => capture(e.target), true);
    document.addEventListener('submit', () => {
      document.querySelectorAll('input').forEach(capture);
    }, true);
    window.addEventListener('keydown', (e) => {
      if (window.__maamAccountHotkeys === false) return;
      if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey) {
        const m = e.key && e.key.match(/^[1-9]$/);
        if (m) {
          window.__maamPendingHotkey = parseInt(m[0], 10);
        }
      }
    }, true);
  } catch (_) {}
})();"#;

#[cfg(desktop)]
const DOM_PAINT_READY_JS: &str = r#"(() => {
  try {
    if (location.href === 'about:blank') return false;
    if (document.readyState !== 'complete') return false;
    const body = document.body;
    if (!body) return false;
    const sheets = document.querySelectorAll('link[rel~="stylesheet"]');
    for (const l of sheets) {
      if (l.disabled) continue;
      if ((l.media || '').toLowerCase() === 'print') continue;
      if (l.sheet === null) return false;
    }
    const host = (location.hostname || '').toLowerCase();
    const isHark = host === 'app.hark.com' || host.endsWith('.hark.com');
    const isMuse =
      host === 'muse.ai' ||
      host.endsWith('.muse.ai') ||
      host === 'meta.com' ||
      host.endsWith('.meta.com');
    const vw = window.innerWidth || document.documentElement.clientWidth || 0;
    const vh = window.innerHeight || document.documentElement.clientHeight || 0;
    const isTrulyVisible = (el) => {
      if (!el) return false;
      const r = el.getBoundingClientRect();
      if (r.width < 16 || r.height < 16) return false;
      if (vw > 0 && vh > 0 && (r.bottom <= 0 || r.right <= 0 || r.top >= vh || r.left >= vw)) {
        return false;
      }
      let cur = el;
      for (let d = 0; cur && cur.nodeType === 1 && d < 8; d++) {
        try {
          const st = getComputedStyle(cur);
          if (st.display === 'none' || st.visibility === 'hidden') return false;
          const op = parseFloat(st.opacity);
          if (!Number.isNaN(op) && op < 0.05) return false;
        } catch (_) {}
        cur = cur.parentElement;
      }
      return true;
    };
    const isLoadingPlaceholderEl = (el) => {
      if (!el) return false;
      const role = (el.getAttribute && el.getAttribute('role')) || '';
      const busy = (el.getAttribute && el.getAttribute('aria-busy')) || '';
      const aria = (el.getAttribute && el.getAttribute('aria-label')) || '';
      const cls =
        typeof el.className === 'string'
          ? el.className
          : (el.getAttribute && el.getAttribute('class')) || '';
      if (role === 'progressbar' || busy === 'true') return true;
      return /spinner|skeleton|shimmer|loader|loading/i.test(`${cls} ${aria}`);
    };
    const isLoadingOnlyText = (t) => {
      const s = (t || '').trim();
      if (!s) return true;
      return /^(loading|加载中|正在加载|请稍候|please wait|\.{1,3}|meta|muse|hark)$/i.test(s);
    };

    let domReady = false;
    if (isHark) {
      const root = document.getElementById('root');
      const rootText = root ? (root.innerText || '').trim() : '';
      if (!(rootText.length < 4 && (body.innerText || '').trim() === 'Unauthorized')) {
        let ready = true;
        if (root) {
          let rootReady = rootText.length >= 2;
          if (!rootReady) {
            const uiEls = root.querySelectorAll('input, button, textarea, [contenteditable="true"], svg, img');
            for (let i = 0; i < uiEls.length && i < 30; i++) {
              if (isTrulyVisible(uiEls[i])) {
                rootReady = true;
                break;
              }
            }
          }
          if (!rootReady) ready = false;
        }
        if (ready && window.__harkSky && !window.__harkSky.painted) {
          const gl = document.getElementById('gl');
          if (gl) {
            try {
              if (getComputedStyle(gl).visibility === 'hidden') ready = false;
            } catch (_) {}
          }
        }
        domReady = ready;
      }
    } else {
      const bodyText = (body.innerText || '').trim();
      const interactiveSel = 'input:not([type="hidden"]), textarea, [contenteditable="true"], button, [role="button"], a[href]';
      const hasVisibleInteractive = (sel) => {
        const els = body.querySelectorAll(sel);
        for (let i = 0; i < els.length && i < 60; i++) {
          const el = els[i];
          if (isLoadingPlaceholderEl(el)) continue;
          if (el.tagName === 'IFRAME') {
            const r = el.getBoundingClientRect();
            if (r.width < 100 || r.height < 100) continue;
          }
          if (isTrulyVisible(el)) return true;
        }
        return false;
      };
      if (isMuse) {
        const hasControl = hasVisibleInteractive(interactiveSel);
        const hasInput = hasVisibleInteractive('input:not([type="hidden"]), textarea, [contenteditable="true"]');
        const hasText = bodyText.length >= 12 && !isLoadingOnlyText(bodyText);
        domReady = hasControl && (hasText || hasInput);
      } else {
        const hasContentText = bodyText.length >= 20 && !isLoadingOnlyText(bodyText);
        const hasLayoutOrContent = hasVisibleInteractive('main, article, section, form, nav, header, input:not([type="hidden"]), textarea, [contenteditable="true"], button, [role="button"], a[href], img, canvas, video, iframe');
        const hasDirectControl = hasVisibleInteractive('input:not([type="hidden"]), textarea, [contenteditable="true"], button, [role="button"], iframe');
        domReady = (hasContentText && hasLayoutOrContent) || hasDirectControl;
      }
    }

    if (!domReady) {
      window.__maamReadySince = 0;
      window.__maamReadyFrames = 0;
      return false;
    }

    if (!window.__maamReadySince) {
      window.__maamReadySince = Date.now();
      window.__maamReadyFrames = 0;
      if (typeof requestAnimationFrame === 'function') {
        const step = () => {
          window.__maamReadyFrames = (window.__maamReadyFrames || 0) + 1;
          if ((window.__maamReadyFrames || 0) < 3) {
            requestAnimationFrame(step);
          }
        };
        requestAnimationFrame(step);
      }
      return false;
    }

    if (document.visibilityState === 'hidden') {
      return (Date.now() - window.__maamReadySince) >= 350;
    }
    return (window.__maamReadyFrames || 0) >= 2 || (Date.now() - window.__maamReadySince) >= 600;
  } catch (_) {
    return false;
  }
})()"#;

#[cfg(desktop)]
const IDENTITY_PROBE_JS: &str = r#"(() => {
  try {
    const pendingHotkey = window.__maamPendingHotkey || null;
    window.__maamPendingHotkey = null;
    document.querySelectorAll('input').forEach((el) => {
      const v = (el.value || '').trim();
      if (/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(v)) {
        window.__maamTypedIdentity = v.toLowerCase();
        try { sessionStorage.setItem('__maam_typed_identity__', window.__maamTypedIdentity); } catch (_) {}
      }
    });
    let typed = window.__maamTypedIdentity || '';
    let phone = window.__maamTypedPhone || '';
    try {
      typed = typed || sessionStorage.getItem('__maam_typed_identity__') || '';
      phone = phone || sessionStorage.getItem('__maam_typed_phone__') || '';
    } catch (_) {}
    const host = (location.hostname || '').toLowerCase();
    const path = (location.pathname || '').toLowerCase();
    const isPrimary =
      host === 'muse.ai' || host.endsWith('.muse.ai') ||
      host === 'app.hark.com' || host.endsWith('.hark.com') ||
      host === 'todayai.cn' || host.endsWith('.todayai.cn');
    const isMetaAccountCenter = host === 'accountscenter.meta.com';
    const isExternalLoginHost =
      host === 'meta.com' || host.endsWith('.meta.com') ||
      host === 'facebook.com' || host.endsWith('.facebook.com') ||
      host === 'appleid.apple.com';
    const makeLoggedOut = (staleSession = false) => {
      window.__maamQuota = null;
      window.__maamQuotaDetail = null;
      try {
        localStorage.removeItem('__maam_cached_quota__');
        localStorage.removeItem('__maam_cached_quota_detail_v2__');
      } catch (_) {}
      return JSON.stringify({ auth: false, loggedOut: true, staleSession: Boolean(staleSession), pageError: '', typed: typed || phone, email: '', displayName: '', avatar: '', quotaText: '', quotaPct: null, quotaDetail: null, pendingHotkey });
    };
    const makeLoading = () => JSON.stringify({ auth: false, loggedOut: false, staleSession: false, pageError: '', pageDiag: '', typed: typed || phone, email: '', displayName: '', avatar: '', quotaText: '', quotaPct: null, quotaDetail: null, pendingHotkey });
    const makePageError = (msg) => {
      let pageDiag = '';
      try {
        const allNet = (window.__maamNet && Array.isArray(window.__maamNet.entries))
          ? window.__maamNet.entries : [];
        // 最近 18 条 + 全窗口 VM 类子集（按 id 去重）：坏配对证据要
        // 同 document 的 wake 与两条令牌 401，只带尾巴常被噪音挤掉；
        // VM 子集封顶，诊断日志不整包带 40 条。
        const vmNet = allNet.filter((e) => /\/vm\/wake|lease-vm|\/hatch\/token|noise-notary/.test(String(e.url || ''))).slice(-16);
        const seenNet = new Set();
        const net = allNet.slice(-18).concat(vmNet).filter((e) => {
          if (!e || seenNet.has(e.id)) return false;
          seenNet.add(e.id);
          return true;
        }).sort((a, b) => (a.id || 0) - (b.id || 0)).map((e) => ({
          id: e.id,
          m: e.method,
          u: e.url,
          s: e.status,
          ct: e.contentType,
          err: e.errorSnippet,
          startedAt: e.startedAt,
          updatedAt: e.updatedAt,
          done: e.done === true
        }));
        const perfFailed = (performance && typeof performance.getEntriesByType === 'function')
          ? performance.getEntriesByType('resource')
              .filter((r) => typeof r.responseStatus === 'number' && r.responseStatus >= 400)
              .slice(-10)
              .map((r) => ({ u: String(r.name || '').slice(0, 140), s: r.responseStatus }))
          : [];
        const digests = [];
        document.querySelectorAll('script').forEach((sc) => {
          const t = sc.textContent || '';
          if (t.includes('digest') || t.includes('NEXT_HTTP_ERROR_FALLBACK') || t.includes('Error')) {
            const idx = t.indexOf('digest');
            if (idx >= 0) digests.push(t.slice(Math.max(0, idx - 40), idx + 140));
          }
        });
        pageDiag = JSON.stringify({
          url: location.href,
          bootTs: (window.__maamNet && window.__maamNet.bootTs) || 0,
          auth: window.__maamAuthCheck || null,
          errors: (window.__maamPageErrors || []).slice(-10),
          ws: (window.__maamNet && window.__maamNet.wsEvents) ? window.__maamNet.wsEvents.slice(-8) : [],
          perfFailed,
          digests: digests.slice(0, 5),
          net,
          body: ((document.body && document.body.innerText) || '').slice(0, 300),
          html: ((document.querySelector('main') || document.body) ? ((document.querySelector('main') || document.body).innerHTML || '').slice(0, 500) : '')
        });
      } catch (_) {}
      return JSON.stringify({ auth: false, loggedOut: false, staleSession: false, pageError: String(msg || ''), pageDiag, typed: typed || phone, email: '', displayName: '', avatar: '', quotaText: '', quotaPct: null, quotaDetail: null, pendingHotkey });
    };
    if (document.readyState === 'loading') {
      return makeLoading();
    }
    const loginInputs = document.querySelectorAll('input[type="email"], input[type="password"], input[type="tel"], input[autocomplete="one-time-code"], input[autocomplete*="email" i], input[inputmode="email"], input[inputmode="numeric"], input[name*="email" i], input[name*="phone" i], input[name*="code" i], input[name*="otp" i], input[id*="email" i], input[id*="code" i], input[id*="otp" i], input[maxlength="1"], input[maxlength="6"], input[placeholder*="邮箱"], input[placeholder*="手机"], input[placeholder*="验证码"], input[placeholder*="email" i], input[placeholder*="phone" i], input[placeholder*="code" i], input[aria-label*="邮箱"], input[aria-label*="验证码"], input[aria-label*="email" i], input[aria-label*="code" i]');
    const hasVisibleLoginInput = () => {
      for (const inp of loginInputs) {
        if (inp.disabled || inp.readOnly) continue;
        const r = inp.getBoundingClientRect();
        if (r.width > 20 && r.height > 15) return true;
      }
      return false;
    };
    const activeEl = document.activeElement;
    const hasFocusedInput = Boolean(activeEl && activeEl.tagName === 'INPUT' && !activeEl.disabled && !activeEl.readOnly);
    const hasChatComposer = Array.from(document.querySelectorAll('textarea, [contenteditable="true"]')).some((el) => {
      if (el.disabled || el.readOnly) return false;
      const r = el.getBoundingClientRect();
      return r.width > 120 && r.height > 20;
    });
    if (isExternalLoginHost) {
      if (/^\/(login|signin|signup|auth)\b/.test(path) || hasVisibleLoginInput()) {
        return makeLoggedOut(false);
      }
      if (isMetaAccountCenter && document.readyState !== 'loading') {
        const metaBodyText = (document.body && document.body.innerText) || '';
        const badMeta = /^(support|privacy|help|legal|press|noreply|no-reply|info|security|contact|abuse|feedback|sales|terms|hello|team|admin|postmaster|notifications)@/i;
        const providerMeta = /@(?:[a-z0-9-]+\.)?(?:muse\.ai|hark\.com|meta\.com|facebook\.com)$/i;
        const metaEmailRe = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
        const metaCands = [];
        const pushMetaRaw = (raw) => {
          if (typeof raw !== 'string' || !raw.includes('@')) return;
          const m = raw.match(metaEmailRe);
          if (m) metaCands.push(...m);
        };
        document.querySelectorAll('[data-email],[aria-label*="@"],[title*="@"],a[href^="mailto:"]').forEach((el) => {
          const raw = (el.getAttribute('data-email') || el.getAttribute('aria-label') || el.getAttribute('title') || el.getAttribute('href') || '').replace(/^mailto:/i, '');
          pushMetaRaw(raw);
        });
        pushMetaRaw(metaBodyText);
        if (metaCands.length === 0) {
          document.querySelectorAll('script[type="application/json"]').forEach((sc) => {
            const txt = sc.textContent || '';
            if (txt && txt.includes('@') && txt.length < 200000) pushMetaRaw(txt);
          });
        }
        const validMeta = [];
        for (const c of metaCands) {
          const clean = String(c || '').toLowerCase();
          if (clean && !badMeta.test(clean) && !clean.endsWith('@example.com') && !clean.endsWith('@sentry.io') && !clean.endsWith('@wixpress.com')) {
            if (!validMeta.includes(clean)) validMeta.push(clean);
          }
        }
        const metaEmail = validMeta.find((e) => !providerMeta.test(e)) || validMeta[0] || '';
        if (!metaEmail && /Log in to Meta|登录\s*Meta|Create a Meta account|创建\s*Meta\s*账户|Sign up for Meta/i.test(metaBodyText)) {
          return makeLoggedOut(false);
        }
        return JSON.stringify({ auth: false, loggedOut: false, staleSession: false, pageError: '', typed: typed || phone, email: metaEmail, displayName: '', avatar: '', quotaText: '', quotaPct: null, quotaDetail: null, pendingHotkey });
      }
      return makeLoading();
    }
    if (!isPrimary) {
      return makeLoading();
    }
    if (/^\/(login|signin|signup|auth|sso|verify-phone)(?:\/|$)/.test(path)) {
      return makeLoggedOut(false);
    }
    const bodyText = (document.body && document.body.innerText) || '';
    const isDomLoginSuspected =
      (!hasChatComposer && !/^\/(settings|profile|account)\b/.test(path) && (hasVisibleLoginInput() || hasFocusedInput)) ||
      (!hasChatComposer && /登录或创建账户|登录\s*Muse|Log in to Muse|使用其他账户|Use another account|Log in or sign up|Sign in to|登录以继续|通过 Google 继续|Continue with Google|通过 Apple 继续|Continue with Apple|Continue with email|使用邮箱继续|输入验证码|验证码|verification code|enter the code|enter code|check your email|检查你的邮箱|手机号或邮箱/i.test(bodyText));
    if (isDomLoginSuspected) {
      if (host.endsWith('muse.ai')) {
        const acMuse = window.__maamAuthCheck;
        if (acMuse && acMuse.status === 'ok') {
        } else if (acMuse && acMuse.status === 'invalid') {
          return makeLoggedOut(false);
        } else {
          if (typeof window.__maamVerifySession === 'function') {
            window.__maamVerifySession(true);
          }
          return makeLoading();
        }
      } else if (host === 'todayai.cn' || host.endsWith('.todayai.cn')) {
        const acT = window.__maamAuthCheck;
        if (acT && acT.status === 'ok') {
          // Today 会话已通过 /api/token 校验通过：输入框选择器和登录文案
          // 在 Today 的 React 页上不可靠，不能仅凭 DOM 启发式判掉线，放行。
        } else if (acT && acT.status === 'invalid') {
          return makeLoggedOut(false);
        } else {
          if (typeof window.__maamVerifySession === 'function') {
            window.__maamVerifySession(true);
          }
          return makeLoading();
        }
      } else if (!(window.__maamAuthCheck && window.__maamAuthCheck.status === 'ok' && hasFocusedInput && !hasVisibleLoginInput())) {
        return makeLoggedOut(false);
      }
    }
    if (host.endsWith('hark.com') && bodyText.trim() === 'Unauthorized') {
      return makeLoggedOut(true);
    }
    if (document.readyState !== 'complete') {
      return makeLoading();
    }
    if (host.endsWith('muse.ai') && /^\/blocked\b/.test(path)) {
      return makePageError('账号需安全验证或受限，请在右侧处理');
    }
    if (hasChatComposer && window.__maamAuthCheck && window.__maamAuthCheck.status === 'invalid') {
      if (Date.now() - (window.__maamAuthCheck.checkedAt || 0) > 5000) {
        window.__maamAuthCheck.status = 'ok';
        window.__maamAuthCheck.reason = '';
        window.__maamAuthCheck.checkedAt = Date.now();
      }
    }
    if (!hasChatComposer) {
      const ac = window.__maamAuthCheck;
      if (ac && ac.status === 'invalid') {
        return makeLoggedOut(!(hasVisibleLoginInput() || hasFocusedInput || Boolean(typed || phone)));
      }
      const hasErrorActionBtn = Array.from(document.querySelectorAll('button, a, [role="button"]')).some((el) => {
        if (!el || !el.isConnected) return false;
        const r = el.getBoundingClientRect();
        if (r.width < 16 || r.height < 12) return false;
        try {
          const st = getComputedStyle(el);
          if (st.display === 'none' || st.visibility === 'hidden') return false;
        } catch (_) {}
        const label = ((el.innerText || el.getAttribute('aria-label') || '') + '').trim();
        return /^(?:重试|Try again|退出|Log out)$/i.test(label);
      });
      const isErrorScreen =
        /(?:^|\n)\s*(?:出错了|Something went wrong|Application Error|应用出错)\s*(?:\n|$)/.test(bodyText) &&
        hasErrorActionBtn;
      const isDegradedMuseSettings =
        host.endsWith('muse.ai') &&
        /(?:Meta\s*账户|Meta\s*Account)/i.test(bodyText) &&
        /(?:帮助与支持|Help\s*&\s*support)/i.test(bodyText) &&
        /(?:^|\n)\s*(?:退出|Log out)\s*(?:\n|$)/i.test(bodyText) &&
        !/订阅|使用量|用量|Subscription|Usage|Billing/i.test(bodyText);
      if (typeof window.__maamVerifySession === 'function') {
        window.__maamVerifySession(false);
      }
      if (isErrorScreen || isDegradedMuseSettings) {
        if (!ac || ac.inflight || !ac.checkedAt) {
          return makeLoading();
        }
        if (ac.status === 'invalid') {
          return makeLoggedOut(true);
        }
        return makePageError(isDegradedMuseSettings ? '登录态异常，请退出或清理重登' : '页面出错，请检查代理或清理重登');
      }
      if (!/^\/(settings|profile|account)\b/.test(path) && (!ac || ac.status !== 'ok')) {
        return makeLoading();
      }
    }

    const extractAvatar = () => {
      const selectors = [
        '[data-hatch-media-owner="avatar-layer"]',
        '[data-hatch-avatar-host]:not([data-hatch-avatar-host-hidden="true"]) img',
        '[data-hatch-avatar-host]:not([data-hatch-avatar-host-hidden="true"]) video',
        '[data-hatch-avatar-host] img',
        '[data-hatch-avatar-host] video',
        '[data-hatch-avatar-media-static] img',
        '[data-hatch-avatar-media-static] video',
        '[class*="hatch-avatar"] img',
        '[class*="hatch-avatar"] video',
        '[data-avatar-parity-side] img',
        '[data-testid*="avatar" i] img',
        '[data-testid*="user" i] img',
        'header [class*="avatar" i] img',
        'nav [class*="avatar" i] img',
        'button[aria-label*="Profile" i] img',
        'button[aria-label*="Account" i] img',
        'button[aria-label*="User" i] img',
        'button[aria-label*="Settings" i] img',
        'img[src^="blob:"]',
        '[class*="avatar" i] img',
        'img[alt*="avatar" i]',
        'img[src*="avatar" i]'
      ];
      let target = null;
      for (const sel of selectors) {
        const isHatchAvatar = sel.includes('hatch');
        const list = document.querySelectorAll(sel);
        for (const el of list) {
          if (el.closest && el.closest('.landing-rebus-avatar-slot')) continue;
          const r = el.getBoundingClientRect();
          if (!isHatchAvatar && (r.width < 16 || r.height < 16 || r.width > 520 || Math.abs(r.width - r.height) > 64)) continue;
          if (isHatchAvatar && r.width > 520) continue;
          if (el.tagName === 'IMG' && el.complete && el.naturalWidth > 0) {
            target = el;
            break;
          }
          if (el.tagName === 'VIDEO' && el.readyState >= 2 && el.videoWidth > 0) {
            target = el;
            break;
          }
        }
        if (target) break;
      }
      if (!target) return window.__maamApiAvatar || window.__maamAvatarData || '';
      const srcKey = target.currentSrc || target.src || target.poster || '';
      if (srcKey && window.__maamAvatarKey === srcKey && window.__maamAvatarData) {
        return window.__maamAvatarData;
      }
      try {
        const sw = target.tagName === 'VIDEO' ? target.videoWidth : target.naturalWidth;
        const sh = target.tagName === 'VIDEO' ? target.videoHeight : target.naturalHeight;
        if (!sw || !sh) return window.__maamApiAvatar || window.__maamAvatarData || '';
        const size = 72;
        const canvas = document.createElement('canvas');
        canvas.width = size;
        canvas.height = size;
        const ctx = canvas.getContext('2d');
        if (!ctx) return '';
        const side = Math.min(sw, sh);
        const sx = (sw - side) / 2;
        const sy = (sh - side) / 2;
        ctx.drawImage(target, sx, sy, side, side, 0, 0, size, size);
        const px = ctx.getImageData(0, 0, size, size).data;
        let visible = 0;
        for (let i = 3; i < px.length; i += 64) {
          if (px[i] > 12) { visible++; if (visible >= 4) break; }
        }
        if (visible < 4) return window.__maamApiAvatar || window.__maamAvatarData || '';
        let dataUrl = canvas.toDataURL('image/webp', 0.86);
        if (!dataUrl || dataUrl.length < 32) {
          dataUrl = canvas.toDataURL('image/png');
        }
        if (dataUrl && dataUrl.startsWith('data:image/') && dataUrl.length < 60000) {
          window.__maamAvatarKey = srcKey;
          window.__maamAvatarData = dataUrl;
          return dataUrl;
        }
      } catch (_) {}
      return window.__maamApiAvatar || window.__maamAvatarData || '';
    };

    const extractQuota = () => {
      if (isPrimary) {
        if (typeof window.__maamRefreshBackendQuota === 'function') {
          window.__maamRefreshBackendQuota(false);
        }
      }

      // 清掉旧版 Today 失败时留下的无百分比占位明细，避免继续显示在卡片上。
      const isLegacyTodayPlaceholder = (d) => Boolean(
        d && d.planLabel === 'Today 用量' && typeof d.planUsedPercent !== 'number'
      );
      const clearLegacyTodayPlaceholder = () => {
        window.__maamQuotaDetail = null;
        window.__maamQuota = null;
        try {
          localStorage.removeItem('__maam_cached_quota__');
          localStorage.removeItem('__maam_cached_quota_detail_v2__');
        } catch (_) {}
      };

      if (window.__maamQuotaDetail && window.__maamQuotaDetail.planLabel) {
        const d = window.__maamQuotaDetail;
        if (isLegacyTodayPlaceholder(d)) {
          clearLegacyTodayPlaceholder();
        } else {
          const rem = typeof d.planUsedPercent === 'number' ? Math.max(0, 100 - d.planUsedPercent) : null;
          return { text: d.planValue || d.planLabel, pct: rem, detail: d };
        }
      }

      try {
        const cachedV2 = localStorage.getItem('__maam_cached_quota_detail_v2__');
        if (cachedV2) {
          const d = JSON.parse(cachedV2);
          if (isLegacyTodayPlaceholder(d)) {
            clearLegacyTodayPlaceholder();
          } else if (d && d.planLabel) {
            window.__maamQuotaDetail = d;
            const rem = typeof d.planUsedPercent === 'number' ? Math.max(0, 100 - d.planUsedPercent) : null;
            return { text: d.planValue || d.planLabel, pct: rem, detail: d };
          }
        }
      } catch (_) {}

      if (host.endsWith('hark.com')) {
        const mDaily = bodyText.match(/(?:已使用每日上限的\s*(\d+(?:\.\d+)?)\s*%|(\d+(?:\.\d+)?)\s*%\s*of\s*daily\s*limit\s*used)/i);
        const mMonthly = bodyText.match(/(?:已使用每月上限的\s*(\d+(?:\.\d+)?)\s*%|(\d+(?:\.\d+)?)\s*%\s*of\s*monthly\s*limit\s*used)/i);
        if (mDaily || mMonthly) {
          const dPct = mDaily ? Math.max(0, Math.min(100, Math.round(parseFloat(mDaily[1] || mDaily[2])))) : null;
          const mPct = mMonthly ? Math.max(0, Math.min(100, Math.round(parseFloat(mMonthly[1] || mMonthly[2])))) : null;
          const mDailyReset = bodyText.match(/(?:每日重置|Daily reset)[\s:：·]*([^\n\r]{2,28})/i);
          const mMonthlyReset = bodyText.match(/(?:每月重置|Monthly reset)[\s:：·]*([^\n\r]{2,28})/i);
          const fmtDomReset = (m) => {
            if (!m || !m[1]) return null;
            const s = m[1].trim();
            return s ? (s.endsWith('重置') ? s : (s + ' 重置')) : null;
          };
          const d = dPct !== null
            ? {
                planLabel: '每日上限',
                planValue: '已使用 ' + dPct + '%',
                planSubtext: fmtDomReset(mDailyReset),
                planUsedPercent: dPct,
                extraLabel: mPct !== null ? '每月上限' : null,
                extraValue: mPct !== null ? ('已使用 ' + mPct + '%') : null,
                extraSubtext: mPct !== null ? fmtDomReset(mMonthlyReset) : null,
                extraUsedPercent: mPct
              }
            : {
                planLabel: '每月上限',
                planValue: '已使用 ' + mPct + '%',
                planSubtext: fmtDomReset(mMonthlyReset),
                planUsedPercent: mPct,
                extraLabel: null,
                extraValue: null,
                extraSubtext: null,
                extraUsedPercent: null
              };
          if (typeof window.__maamSaveDetail === 'function') window.__maamSaveDetail(d);
          return { text: d.planValue, pct: 100 - d.planUsedPercent, detail: d };
        }
        const creditEls = document.querySelectorAll('[class*="credit" i], [class*="usage" i], [data-testid*="credit"], [data-testid*="usage"]');
        for (const el of creditEls) {
          const txt = (el.innerText || '').trim();
          const m = txt.match(/(\d+(?:\.\d+)?)\s*\/\s*(\d+(?:\.\d+)?)/);
          if (m) {
            const cur = parseFloat(m[1]);
            const max = parseFloat(m[2]);
            if (max > 0) {
              const pct = Math.max(0, Math.min(100, Math.round((cur / max) * 100)));
              const d = {
                planLabel: 'Hark 用量',
                planValue: '已使用 ' + pct + '%',
                planSubtext: '当前 ' + cur + ' / ' + max,
                planUsedPercent: pct,
                extraLabel: null,
                extraValue: null,
                extraSubtext: null,
                extraUsedPercent: null
              };
              if (typeof window.__maamSaveDetail === 'function') window.__maamSaveDetail(d);
              return { text: d.planValue, pct: 100 - pct, detail: d };
            }
          }
        }
      }

      if (window.__maamQuota && window.__maamQuota.text && window.__maamQuota.text !== '剩余额度 100%') {
        return { text: window.__maamQuota.text, pct: window.__maamQuota.pct, detail: null };
      }
      return { text: '正在同步额度…', pct: null, detail: null };
    };

    // Today 用量：调 api.todayai.cn/v1/pricing/status（Bearer），成功后节流 30 分钟，
    // 失败 5 分钟后重试。token 从 webview 的 storage/cookie 里找（OIDC 登录态）。
    const parseTodayJwt = (t) => {
      try {
        const parts = String(t).split('.');
        if (parts.length !== 3) return null;
        const payload = JSON.parse(atob(parts[1].replace(/-/g, '+').replace(/_/g, '/')));
        return payload && typeof payload === 'object' ? payload : null;
      } catch (_) { return null; }
    };
    // Today 的 API token 只存在内存里（闭包变量），从不写 storage/cookie，
    // 扫 storage 永远找不到。改为像 Today 自己一样现造一个：POST /api/token
    // （同源，Better Auth 的 HttpOnly session cookie 会自动带上）。
    const mintTodayToken = async () => {
      let res;
      try {
        res = await fetch('/api/token', {
          method: 'POST', credentials: 'include',
          headers: { 'Content-Type': 'application/json', 'Accept-Language': (navigator.language || 'zh-CN') },
          body: JSON.stringify({ audience: 'https://api.todayai.cn', expiresIn: 3600 })
        });
      } catch (_) { return null; }
      if (!res || !res.ok) return null;
      let j;
      try { j = await res.json(); } catch (_) { return null; }
      const tok = (j && typeof j.token === 'string' && j.token)
        || (j && j.data && typeof j.data.token === 'string' && j.data.token)
        || null;
      if (!tok) return null;
      let expMs = Date.now() + 55 * 60 * 1000;
      try {
        const pp = parseTodayJwt(tok);
        if (pp && typeof pp.exp === 'number') expMs = Math.min(expMs, pp.exp * 1000);
      } catch (_) {}
      if (j && typeof j.expiresAt === 'string') {
        const t = Date.parse(j.expiresAt);
        if (!isNaN(t)) expMs = Math.min(expMs, t);
      }
      window.__maamTodayApiToken = tok;
      window.__maamTodayApiTokenExp = expMs;
      return tok;
    };
    const getTodayToken = async (force) => {
      if (!force && typeof window.__maamTodayApiToken === 'string' && window.__maamTodayApiToken
        && typeof window.__maamTodayApiTokenExp === 'number'
        && window.__maamTodayApiTokenExp > Date.now() + 30 * 1000) {
        return window.__maamTodayApiToken;
      }
      return mintTodayToken();
    };
    const findTodayUsage = (obj, depth) => {
      if (!obj || typeof obj !== 'object' || depth > 3) return null;
      if (typeof obj.remainingPercent === 'number' || typeof obj.progressText === 'string') return obj;
      const keys = ['usage', 'data', 'subscription', 'pricing', 'status'];
      for (const k of keys) {
        if (obj[k] && typeof obj[k] === 'object') {
          const found = findTodayUsage(obj[k], depth + 1);
          if (found) return found;
        }
      }
      return null;
    };
    const fetchTodayUsage = async () => {
      if (window.__maamTodayUsageBusy) return;
      const now = Date.now();
      if (window.__maamTodayUsageOkAt && now - window.__maamTodayUsageOkAt < 30 * 60 * 1000) return;
      if (window.__maamTodayUsageAt && now - window.__maamTodayUsageAt < 5 * 60 * 1000) return;
      window.__maamTodayUsageAt = now;
      window.__maamTodayUsageBusy = true;
      try {
        const token = await getTodayToken(false);
        if (!token) return;
        let res = await fetch('https://api.todayai.cn/v1/pricing/status', {
          headers: { Authorization: 'Bearer ' + token, Accept: 'application/json' }
        });
        if (res && res.status === 401) {
          const fresh = await getTodayToken(true);
          if (!fresh) return;
          res = await fetch('https://api.todayai.cn/v1/pricing/status', {
            headers: { Authorization: 'Bearer ' + fresh, Accept: 'application/json' }
          });
        }
        if (!res || !res.ok) return;
        const data = await res.json();
        const usage = findTodayUsage(data, 0);
        if (!usage) return;
        // remainingPercent 是剩余（86）；progress 是已用进度（14），不能直接当剩余；
        // progressText 要看措辞：含“剩余”才是剩余，含“已使用/使用”则是已用。
        let remaining = typeof usage.remainingPercent === 'number' ? usage.remainingPercent : null;
        if (remaining === null && typeof usage.progress === 'number') remaining = 100 - usage.progress;
        if (remaining === null && typeof usage.progressText === 'string') {
          const m = usage.progressText.match(/(\d+(?:\.\d+)?)\s*%/);
          if (m) {
            const v = parseFloat(m[1]);
            if (/剩余|remain/i.test(usage.progressText)) remaining = v;
            else if (/已使用|已用|使用|used/i.test(usage.progressText)) remaining = 100 - v;
            else remaining = v;
          }
        }
        if (remaining === null) return;
        remaining = Math.max(0, Math.min(100, Math.round(remaining)));
        const used = 100 - remaining;
        const period = usage.period === 'weekly' ? '每周' : (usage.period === 'monthly' ? '每月' : '');
        const refresh = typeof usage.refreshText === 'string' && usage.refreshText.trim()
          ? usage.refreshText.trim()
          : (period ? '按' + period + '刷新' : '按月刷新');
        let sub = refresh;
        try {
          const items = usage.breakdown && Array.isArray(usage.breakdown.items) ? usage.breakdown.items : [];
          const tops = items
            .map((it) => {
              const title = it && it.display && typeof it.display.title === 'string' ? it.display.title.trim() : '';
              const up = it && typeof it.usedPercent === 'number' ? it.usedPercent : null;
              return title && up !== null && up > 0 ? { title, up } : null;
            })
            .filter(Boolean)
            .sort((a, b) => b.up - a.up)
            .slice(0, 3);
          if (tops.length) sub += ' · ' + tops.map((t) => t.title + ' ' + t.up + '%').join(' · ');
        } catch (_) {}
        const detail = {
          planLabel: 'Today ' + (period ? period + '用量' : '用量'),
          planValue: '剩余 ' + remaining + '%',
          planSubtext: sub,
          planUsedPercent: used,
          extraLabel: null,
          extraValue: null,
          extraSubtext: null,
          extraUsedPercent: null
        };
        if (typeof window.__maamSaveDetail === 'function') window.__maamSaveDetail(detail);
        window.__maamTodayUsageOkAt = Date.now();
      } catch (_) {
        // 同步失败时保留已有正常用量，等待下一次节流重试。
      } finally {
        window.__maamTodayUsageBusy = false;
      }
    };

    const avatar = extractAvatar();
    const quota = extractQuota();
    if (isPrimary) {
      if (!window.__maamApiEmail && typeof window.__maamRefreshIdentity === 'function') {
        window.__maamRefreshIdentity();
      }
      if (window.__maamAutoApprove === true && typeof window.__maamScanAutoApprove === 'function') {
        window.__maamScanAutoApprove();
      }
      if (host === 'todayai.cn' || host.endsWith('.todayai.cn')) {
        fetchTodayUsage();
      }
    }

    const bad = /^(support|privacy|help|legal|press|noreply|no-reply|info|security|contact|abuse|feedback|sales|terms|hello|team|admin|postmaster|notifications)@/i;
    const providerMail = /@(?:[a-z0-9-]+\.)?(?:muse\.ai|hark\.com|meta\.com|facebook\.com)$/i;
    const re = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
    const candidates = [];
    const pushRawEmails = (raw) => {
      if (typeof raw !== 'string' || !raw.includes('@')) return;
      const m = raw.match(re);
      if (m) candidates.push(...m);
    };
    if (window.__maamApiEmail) candidates.push(window.__maamApiEmail);

    try {
      if (Array.isArray(self.__next_f)) {
        const nfLen = self.__next_f.length;
        if (window.__maamNextFLen !== nfLen) {
          window.__maamNextFLen = nfLen;
          const nfEmails = [];
          let nfName = window.__maamNextFName || '';
          const badNameRe = /^(?:Meta|Muse|Hark|Button|Settings|Profile|Account|User|Avatar|Loading|Unknown|Hatch|Home|Chat|New Chat|Log in|Sign up|待登录账号|已登录账号|通用|设置)$/i;
          const keyedEmailRe = /\\?"(?:email|user_email|userEmail|contact_email|contactEmail|primary_email|primaryEmail|email_address|emailAddress|billing_email|billingEmail|customer_email|customerEmail|login_email|loginEmail|account_email|accountEmail|verified_email|verifiedEmail|display_label|displayLabel|contact_point|contactPoint)\\?"\s*:\s*\\?"([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\\?"/g;
          const keyedNameRe = /\\?"(?:display_name|displayName|full_name|fullName|preferred_username)\\?"\s*:\s*\\?"([^"\\]{2,60})\\?"/g;
          for (let i = 0; i < nfLen; i++) {
            const entry = self.__next_f[i];
            const chunkStr = Array.isArray(entry) && typeof entry[1] === 'string'
              ? entry[1]
              : (typeof entry === 'string' ? entry : '');
            if (!chunkStr) continue;
            if (chunkStr.includes('@') && chunkStr.length < 180000) {
              let km;
              while ((km = keyedEmailRe.exec(chunkStr)) !== null) nfEmails.push(km[1]);
              if (nfEmails.length === 0) {
                const gm = chunkStr.match(re);
                if (gm) nfEmails.push(...gm);
              }
            }
            if (!nfName && chunkStr.length < 180000 && /user_id|userId|viewer|profile|account|email/i.test(chunkStr)) {
              const nm = keyedNameRe.exec(chunkStr);
              keyedNameRe.lastIndex = 0;
              if (nm && nm[1]) {
                const cn = nm[1].replace(/\s+/g, ' ').trim();
                if (cn.length >= 2 && cn.length <= 60 && !/^https?:\/\//i.test(cn) && !/^\d+$/.test(cn) && !badNameRe.test(cn)) {
                  nfName = cn;
                }
              }
            }
          }
          window.__maamNextFEmails = nfEmails;
          if (nfName) window.__maamNextFName = nfName;
        }
        if (Array.isArray(window.__maamNextFEmails)) {
          candidates.push(...window.__maamNextFEmails);
        }
      }
    } catch (_) {}

    try {
      if (window.__NEXT_DATA__ && typeof window.__NEXT_DATA__ === 'object') {
        const nd = JSON.stringify(window.__NEXT_DATA__);
        if (nd && nd.includes('@') && nd.length < 120000) pushRawEmails(nd);
      }
    } catch (_) {}

    document.querySelectorAll('[data-email],[aria-label*="@"],[title*="@"],a[href^="mailto:"]').forEach((el) => {
      const raw = (el.getAttribute('data-email') || el.getAttribute('aria-label') || el.getAttribute('title') || el.getAttribute('href') || '').replace(/^mailto:/i, '');
      pushRawEmails(raw);
    });
    const scanStorage = (store) => {
      try {
        for (let i = 0; i < store.length; i++) {
          const k = store.key(i);
          const val = k ? store.getItem(k) : '';
          if (!val || val.length >= 12000) continue;
          pushRawEmails(val);
          if (val.includes('%40')) {
            try { pushRawEmails(decodeURIComponent(val)); } catch (_) {}
          }
        }
      } catch (_) {}
    };
    scanStorage(localStorage);
    scanStorage(sessionStorage);
    try {
      const rawCookie = document.cookie || '';
      if (rawCookie.includes('@') || rawCookie.includes('%40')) {
        pushRawEmails(rawCookie);
        try { pushRawEmails(decodeURIComponent(rawCookie)); } catch (_) {}
      }
    } catch (_) {}
    pushRawEmails(bodyText);

    const validEmails = [];
    for (const c of candidates) {
      const clean = String(c || '').toLowerCase();
      if (clean && !bad.test(clean) && !clean.endsWith('@example.com') && !clean.endsWith('@sentry.io') && !clean.endsWith('@wixpress.com')) {
        if (!validEmails.includes(clean)) validEmails.push(clean);
      }
    }
    const foundEmail = validEmails.find((e) => !providerMail.test(e)) || validEmails[0] || '';
    const displayName = (window.__maamApiName || window.__maamNextFName || '').trim();
    return JSON.stringify({
      auth: true,
      loggedOut: false,
      staleSession: false,
      pageError: '',
      typed: typed || phone,
      email: foundEmail,
      displayName,
      avatar,
      quotaText: quota.text || '',
      quotaPct: quota.pct,
      quotaDetail: quota.detail || null,
      pendingHotkey
    });
  } catch (_) {
    return JSON.stringify({ auth: false, loggedOut: false, staleSession: false, pageError: '', typed: '', email: '', displayName: '', avatar: '', quotaText: '', quotaPct: null, quotaDetail: null, pendingHotkey: null });
  }
})()"#;

#[cfg(desktop)]
fn build_new_chat_click_js(adapter: &SiteAdapterConfig) -> String {
  let adapter_json = serde_json::to_string(adapter).unwrap_or_else(|_| "{}".to_string());
  r#"(() => {
  try {
    const adapter = __ADAPTER__;
    const sels = Array.isArray(adapter.newChatSelectors) ? adapter.newChatSelectors : [];
    for (const sel of sels) {
      if (!sel) continue;
      let nodes = [];
      try { nodes = Array.from(document.querySelectorAll(sel)); } catch (_) { continue; }
      for (const el of nodes) {
        if (!el || !el.isConnected || el.disabled || el.getAttribute('aria-disabled') === 'true') continue;
        const r = el.getBoundingClientRect();
        if (r.width < 8 || r.height < 8) continue;
        el.click();
        return JSON.stringify({ clicked: true, selector: sel });
      }
    }
    return JSON.stringify({ clicked: false });
  } catch (err) {
    return JSON.stringify({ clicked: false, error: String(err) });
  }
})()"#
    .replace("__ADAPTER__", &adapter_json)
}

/// 本回合对当轮用户附件的处置。Deliver：并行、评审每一棒、A2A 首轮、
/// 单成员重试——Muse/Hark 必须协议真送（失败整回合报错，不降级纯文字
/// 网页、不自动换号、不记投递），Today/API/CLI 只收文字且提示词明说
/// 没看到文件。RelayNoteOnly：A2A 接力跳不重传本体（每跳重传最多
/// 24MiB、额度与时延都不划算，且接力目标常已在首轮收到过），触发
/// 提示词明说原问题有附件、本跳未附上，不许假装看过。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupAttachmentMode {
  Deliver,
  RelayNoteOnly,
}

/// 评审前稿的系统生成文件（与用户附件是两回事：这个只在网页路径
/// 注入 DOM、协议路径内联进阶段要求）。
#[derive(Debug, Clone)]
#[cfg_attr(not(desktop), allow(dead_code))]
struct GroupAttachment {
  filename: String,
  mime_type: String,
  content: String,
}

#[cfg(desktop)]
fn build_group_attach_file_js(adapter: &SiteAdapterConfig, attachment: &GroupAttachment) -> String {
  let adapter_json = serde_json::to_string(adapter).unwrap_or_else(|_| "{}".to_string());
  let name_json = serde_json::to_string(&attachment.filename).unwrap_or_else(|_| "\"draft.md\"".to_string());
  let mime_json = serde_json::to_string(&attachment.mime_type).unwrap_or_else(|_| "\"text/markdown\"".to_string());
  let content_json = serde_json::to_string(&attachment.content).unwrap_or_else(|_| "\"\"".to_string());
  r#"(() => {
  try {
    const adapter = __ADAPTER__;
    const fileName = __FILENAME__;
    const mimeType = __MIME__;
    const content = __CONTENT__;

    const isVisibleEl = (el, minW = 16, minH = 12) => {
      if (!el || !el.isConnected) return false;
      const r = el.getBoundingClientRect();
      if (r.width < minW || r.height < minH) return false;
      let cur = el;
      for (let d = 0; cur && cur.nodeType === 1 && d < 8; d++) {
        try {
          const st = getComputedStyle(cur);
          if (st.display === 'none' || st.visibility === 'hidden') return false;
        } catch (_) {}
        cur = cur.parentElement;
      }
      return true;
    };

    let composer = null;
    const compSels = Array.isArray(adapter.composerSelectors) ? adapter.composerSelectors : [];
    for (const sel of compSels) {
      if (!sel) continue;
      try {
        const list = Array.from(document.querySelectorAll(sel)).filter((el) => isVisibleEl(el, 80, 16));
        if (list.length > 0) {
          list.sort((a, b) => b.getBoundingClientRect().bottom - a.getBoundingClientRect().bottom);
          composer = list[0];
          break;
        }
      } catch (_) {}
    }
    if (!composer) {
      const fb = Array.from(document.querySelectorAll('textarea, [contenteditable="true"], [role="textbox"]'))
        .filter((el) => isVisibleEl(el, 100, 16));
      fb.sort((a, b) => b.getBoundingClientRect().bottom - a.getBoundingClientRect().bottom);
      composer = fb[0] || null;
    }

    const file = new File([content], fileName, { type: mimeType });
    const dt = new DataTransfer();
    dt.items.add(file);

    const fileInputs = Array.from(document.querySelectorAll('input[type="file"]')).filter((inp) => {
      if (inp.disabled) return false;
      const acc = (inp.getAttribute('accept') || '').toLowerCase();
      if (acc && /(?:image|audio|video)\//.test(acc) && !/(?:\.md|\.txt|text\/|application\/|\*)/.test(acc)) {
        return false;
      }
      return true;
    });

    if (fileInputs.length > 0) {
      let picked = fileInputs[fileInputs.length - 1];
      if (composer) {
        const bar = composer.closest('form') || composer.parentElement?.parentElement || composer.parentElement;
        if (bar) {
          const inBar = fileInputs.find((inp) => bar.contains(inp));
          if (inBar) picked = inBar;
        }
      }
      try {
        const desc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'files');
        if (desc && typeof desc.set === 'function') {
          desc.set.call(picked, dt.files);
        } else {
          picked.files = dt.files;
        }
      } catch (_) {
        picked.files = dt.files;
      }
      picked.dispatchEvent(new Event('input', { bubbles: true }));
      picked.dispatchEvent(new Event('change', { bubbles: true }));
      return JSON.stringify({ dispatched: true, via: 'file_input' });
    }

    const dropTarget = composer || document.body;
    if (!dropTarget) return JSON.stringify({ dispatched: false });
    let pasted = false;
    try {
      dropTarget.focus();
      const pasteEvt = new ClipboardEvent('paste', { bubbles: true, cancelable: true, clipboardData: dt });
      dropTarget.dispatchEvent(pasteEvt);
      pasted = true;
    } catch (_) {}
    try {
      const dragOpts = { bubbles: true, cancelable: true, dataTransfer: dt };
      dropTarget.dispatchEvent(new DragEvent('dragenter', dragOpts));
      dropTarget.dispatchEvent(new DragEvent('dragover', dragOpts));
      dropTarget.dispatchEvent(new DragEvent('drop', dragOpts));
      return JSON.stringify({ dispatched: true, via: pasted ? 'paste_drop' : 'drop' });
    } catch (_) {
      return JSON.stringify({ dispatched: pasted, via: pasted ? 'paste' : 'none' });
    }
  } catch (err) {
    return JSON.stringify({ dispatched: false, error: String(err) });
  }
})()"#
    .replace("__ADAPTER__", &adapter_json)
    .replace("__FILENAME__", &name_json)
    .replace("__MIME__", &mime_json)
    .replace("__CONTENT__", &content_json)
}

#[cfg(desktop)]
fn build_group_check_attached_js(adapter: &SiteAdapterConfig, filename: &str) -> String {
  let adapter_json = serde_json::to_string(adapter).unwrap_or_else(|_| "{}".to_string());
  let name_json = serde_json::to_string(filename).unwrap_or_else(|_| "\"\"".to_string());
  r#"(() => {
  try {
    const adapter = __ADAPTER__;
    const fileName = __FILENAME__;
    const isVisibleEl = (el) => {
      if (!el || !el.isConnected) return false;
      const r = el.getBoundingClientRect();
      return r.width > 12 && r.height > 12;
    };
    let composer = null;
    const compSels = Array.isArray(adapter.composerSelectors) ? adapter.composerSelectors : [];
    for (const sel of compSels) {
      if (!sel) continue;
      try {
        const list = Array.from(document.querySelectorAll(sel)).filter(isVisibleEl);
        if (list.length > 0) {
          list.sort((a, b) => b.getBoundingClientRect().bottom - a.getBoundingClientRect().bottom);
          composer = list[0];
          break;
        }
      } catch (_) {}
    }
    if (!composer) {
      const fb = Array.from(document.querySelectorAll('textarea, [contenteditable="true"], [role="textbox"]')).filter(isVisibleEl);
      fb.sort((a, b) => b.getBoundingClientRect().bottom - a.getBoundingClientRect().bottom);
      composer = fb[0] || null;
    }
    const bar = composer ? (composer.closest('form') || composer.parentElement?.parentElement?.parentElement || composer.parentElement) : document.body;
    const barText = (bar && bar.innerText ? bar.innerText : '').toLowerCase();
    const stem = fileName.toLowerCase();
    const hasName = Boolean(stem && (barText.includes(stem) || (document.body?.innerText || '').toLowerCase().includes(stem)));
    const uploading = /上传中|uploading|parsing|解析中/i.test(barText);
    return JSON.stringify({ ready: hasName && !uploading, uploading, hasName });
  } catch (err) {
    return JSON.stringify({ ready: false, error: String(err) });
  }
})()"#
    .replace("__ADAPTER__", &adapter_json)
    .replace("__FILENAME__", &name_json)
}

#[cfg(desktop)]
fn build_hark_click_preview_card_js(preview_text: &str) -> String {
  let prev_json = serde_json::to_string(preview_text).unwrap_or_else(|_| "\"\"".to_string());
  r#"(() => {
  try {
    const previewText = (__PREVIEW__ || '').trim();
    if (!previewText) return JSON.stringify({ clicked: false });
    const winH = window.innerHeight || document.documentElement.clientHeight || 800;
    const isVisibleEl = (el, minW = 140, minH = 56) => {
      if (!el || !el.isConnected) return false;
      const r = el.getBoundingClientRect();
      if (r.width < minW || r.height < minH || r.height > winH * 0.72) return false;
      let cur = el;
      for (let d = 0; cur && cur.nodeType === 1 && d < 8; d++) {
        try {
          const st = getComputedStyle(cur);
          if (st.display === 'none' || st.visibility === 'hidden') return false;
          if (parseFloat(st.opacity) < 0.05) return false;
        } catch (_) {}
        cur = cur.parentElement;
      }
      return true;
    };

    const composer = Array.from(document.querySelectorAll('textarea, [contenteditable="true"]'))
      .find((el) => isVisibleEl(el, 80, 16));
    let col = document.querySelector('main, [role="main"]') || document.body;
    if (composer) {
      let cur = composer.parentElement;
      while (cur && cur !== document.body && cur !== document.documentElement) {
        const r = cur.getBoundingClientRect();
        if (r.height >= winH * 0.5 && r.width >= 260) { col = cur; break; }
        cur = cur.parentElement;
      }
    }
    const bar = composer ? (composer.closest('form') || composer.parentElement?.parentElement) : null;
    const previewLines = previewText.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.length >= 2);
    const tailLine = previewLines.length ? previewLines[previewLines.length - 1] : '';
    const midLine = previewLines.length >= 2 ? previewLines[Math.floor(previewLines.length / 2)] : '';

    const nodes = Array.from(col.querySelectorAll('div, section, article, button, [role="button"]'));
    let bestCard = null;
    for (let i = nodes.length - 1; i >= 0; i--) {
      const el = nodes[i];
      if (!isVisibleEl(el, 180, 64)) continue;
      if ((bar && bar.contains(el)) || el.closest('nav, aside, header, footer, form')) continue;
      if (el.querySelector('textarea, input')) continue;
      const txt = (el.innerText || '').trim();
      if (!txt || txt.length < 24 || txt.length > 2600) continue;
      const hitsTail = tailLine && txt.includes(tailLine);
      const hitsMid = midLine && txt.includes(midLine);
      if (!hitsTail && !hitsMid) continue;
      if (!previewText.includes(txt.slice(0, Math.min(24, txt.length))) && txt.length > previewText.length + 120) continue;

      let looksLikeCard = el.tagName === 'BUTTON' || el.getAttribute('role') === 'button';
      try {
        const st = getComputedStyle(el);
        if (st.cursor === 'pointer' || st.overflowY === 'hidden' || st.overflow === 'hidden') looksLikeCard = true;
        if ((st.maskImage && st.maskImage !== 'none') || (st.webkitMaskImage && st.webkitMaskImage !== 'none')) looksLikeCard = true;
      } catch (_) {}
      if (el.scrollHeight > el.clientHeight + 8) looksLikeCard = true;
      if (!looksLikeCard) {
        const kids = el.querySelectorAll('[style*="gradient" i], [style*="mask" i], button, [role="button"]');
        if (kids.length > 0) looksLikeCard = true;
      }
      if (!looksLikeCard) continue;

      if (!bestCard || el.getBoundingClientRect().top > bestCard.getBoundingClientRect().top) {
        bestCard = el;
      } else if (bestCard && bestCard.contains(el)) {
        bestCard = el;
      }
    }

    if (!bestCard) return JSON.stringify({ clicked: false });
    const cardPreview = (bestCard.innerText || '').trim();
    const firstLine = cardPreview.split(/\r?\n/).map((l) => l.trim()).find(Boolean) || '';
    let introPrefix = '';
    if (firstLine) {
      const idx = previewText.indexOf(firstLine);
      if (idx > 0) introPrefix = previewText.slice(0, idx).trim();
    }
    bestCard.click();
    return JSON.stringify({ clicked: true, introPrefix, cardPreview });
  } catch (err) {
    return JSON.stringify({ clicked: false, error: String(err) });
  }
})()"#
    .replace("__PREVIEW__", &prev_json)
}

#[cfg(desktop)]
fn build_hark_read_expanded_js(card_preview: &str) -> String {
  let card_json = serde_json::to_string(card_preview).unwrap_or_else(|_| "\"\"".to_string());
  r#"(() => {
  try {
    const cardPreview = (__CARD_PREVIEW__ || '').trim();
    const anchor = cardPreview.split(/\r?\n/).map((l) => l.trim()).find((l) => l.length >= 2) || '';
    const winW = window.innerWidth || document.documentElement.clientWidth || 1000;
    const winH = window.innerHeight || document.documentElement.clientHeight || 800;

    const isVisibleEl = (el) => {
      if (!el || !el.isConnected) return false;
      const r = el.getBoundingClientRect();
      if (r.width < winW * 0.3 || r.height < winH * 0.35) return false;
      let cur = el;
      for (let d = 0; cur && cur.nodeType === 1 && d < 8; d++) {
        try {
          const st = getComputedStyle(cur);
          if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity) < 0.05) return false;
        } catch (_) {}
        cur = cur.parentElement;
      }
      return true;
    };

    const extractStructuredText = (rootNode) => {
      if (!rootNode) return '';
      const skipSel = 'nav, aside, header, footer, button, script, style, svg, noscript, [hidden], [aria-hidden="true"]';
      const blockSel = 'p, div, li, tr, h1, h2, h3, h4, h5, h6, pre, blockquote, article, section';
      const parts = [];
      let lastBlk = null;
      let lastRow = null;
      let lastCell = null;
      const walker = document.createTreeWalker(rootNode, 4);
      let n;
      while ((n = walker.nextNode())) {
        const v = n.nodeValue;
        if (!v || !v.trim()) continue;
        const p = n.parentElement;
        if (!p || (p.closest && p.closest(skipSel))) continue;
        const row = p.closest ? p.closest('tr') : null;
        const cell = p.closest ? p.closest('td, th') : null;
        const blk = (p.closest && p.closest(blockSel)) || p;
        if (parts.length > 0) {
          if (row && row === lastRow && cell && cell !== lastCell) parts.push(' | ');
          else if (blk !== lastBlk) parts.push('\n');
        }
        parts.push(v.trim());
        lastBlk = blk;
        lastRow = row;
        lastCell = cell;
      }
      return parts.join('').replace(/\n{3,}/g, '\n\n').trim();
    };

    const candidates = Array.from(document.querySelectorAll('[role="dialog"], [aria-modal="true"], dialog, article, main, section, div'))
      .filter((el) => {
        if (!isVisibleEl(el) || el === document.body) return false;
        if (el.closest('nav, aside')) return false;
        if (el.querySelector('textarea')) return false;
        const txt = (el.innerText || '').trim();
        if (!txt || txt.length <= cardPreview.length + 20) return false;
        if (anchor && !txt.includes(anchor)) return false;
        return true;
      });

    if (candidates.length === 0) return JSON.stringify({ text: '' });
    candidates.sort((a, b) => {
      const aModal = a.matches('[role="dialog"], [aria-modal="true"], dialog') ? 1 : 0;
      const bModal = b.matches('[role="dialog"], [aria-modal="true"], dialog') ? 1 : 0;
      if (aModal !== bModal) return bModal - aModal;
      const ra = a.getBoundingClientRect();
      const rb = b.getBoundingClientRect();
      return (ra.width * ra.height) - (rb.width * rb.height);
    });

    let extracted = extractStructuredText(candidates[0]);
    extracted = extracted
      .replace(/^(?:摘要|Summary|Brief)\s*\r?\n+/i, '')
      .replace(/(?:\r?\n+\s*(?:摘要|Summary|Brief)\s*)+$/i, '')
      .trim();
    return JSON.stringify({ text: extracted });
  } catch (err) {
    return JSON.stringify({ text: '', error: String(err) });
  }
})()"#
    .replace("__CARD_PREVIEW__", &card_json)
}

#[cfg(desktop)]
fn build_hark_close_expanded_js() -> String {
  r#"(() => {
  try {
    const btns = Array.from(document.querySelectorAll('button, [role="button"]')).filter((b) => {
      if (!b || !b.isConnected || b.disabled) return false;
      if (b.closest('nav, aside')) return false;
      const r = b.getBoundingClientRect();
      return r.width >= 20 && r.height >= 20 && r.top >= 0 && r.top <= 110 && r.left >= 0 && r.left <= 140;
    });
    const labeled = btns.find((b) => /close|collapse|back|收起|关闭|返回/i.test((b.getAttribute('aria-label') || '') + ' ' + (b.getAttribute('title') || '')));
    const target = labeled || btns.find((b) => Boolean(b.querySelector('svg')));
    if (target) {
      target.click();
      return JSON.stringify({ closed: true, via: 'button' });
    }
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape', keyCode: 27, bubbles: true }));
    return JSON.stringify({ closed: true, via: 'escape' });
  } catch (err) {
    return JSON.stringify({ closed: false, error: String(err) });
  }
})()"#
    .to_string()
}

#[cfg(desktop)]
fn build_group_send_js(adapter: &SiteAdapterConfig, job_id: &str, prompt_text: &str) -> String {
  let adapter_json = serde_json::to_string(adapter).unwrap_or_else(|_| "{}".to_string());
  let job_json = serde_json::to_string(job_id).unwrap_or_else(|_| "\"\"".to_string());
  let prompt_json = serde_json::to_string(prompt_text).unwrap_or_else(|_| "\"\"".to_string());
  r#"(() => {
  try {
    const adapter = __ADAPTER__;
    const jobId = __JOB_ID__;
    const promptText = __PROMPT__;
    const host = (location.hostname || '').toLowerCase();
    const path = (location.pathname || '').toLowerCase();
    const isVisibleEl = (el, minW = 16, minH = 12) => {
      if (!el || !el.isConnected) return false;
      const r = el.getBoundingClientRect();
      if (r.width < minW || r.height < minH) return false;
      let cur = el;
      for (let d = 0; cur && cur.nodeType === 1 && d < 8; d++) {
        try {
          const st = getComputedStyle(cur);
          if (st.display === 'none' || st.visibility === 'hidden') return false;
          const op = parseFloat(st.opacity);
          if (!Number.isNaN(op) && op < 0.05) return false;
        } catch (_) {}
        cur = cur.parentElement;
      }
      return true;
    };

    const findAuthPrompt = () => {
      if (typeof window.__maamFindAuthPrompt === 'function') {
        const hit = window.__maamFindAuthPrompt();
        if (hit) return hit;
      }
      const containers = document.querySelectorAll('[role="dialog"], [role="alertdialog"], [aria-modal="true"], dialog, [class*="permission" i], [class*="approval" i], [class*="authorize" i], [class*="consent" i]');
      for (const box of containers) {
        if (!isVisibleEl(box, 120, 60)) continue;
        const txt = (box.innerText || '').trim();
        if (!/授权|允许|始终允许|批准|请求访问|权限|approve|authorize|permission/i.test(txt)) continue;
        const btns = box.querySelectorAll('button, [role="button"]');
        for (const b of btns) {
          if (!isVisibleEl(b, 20, 16) || b.disabled) continue;
          const label = ((b.innerText || b.getAttribute('aria-label') || '') + '').trim();
          if (/^(允许|始终允许|本次允许|批准|确认授权|同意|allow|allow once|always allow|approve|authorize)$/i.test(label)) {
            return txt.slice(0, 140);
          }
        }
      }
      return '';
    };

    if (window.__maamAutoApprove === true && typeof window.__maamScanAutoApprove === 'function') {
      if (window.__maamScanAutoApprove()) {
        return JSON.stringify({ ok: false, status: 'no_composer', error: '' });
      }
    }

    const authReason = findAuthPrompt();
    if (authReason) {
      return JSON.stringify({ ok: false, status: 'needs_auth', error: '检测到页面授权确认，请前往该账号页面点击允许' });
    }

    const loginInputs = document.querySelectorAll('input[type="password"], input[type="email"]');
    let hasLoginForm = false;
    for (const inp of loginInputs) {
      if (isVisibleEl(inp, 40, 18)) { hasLoginForm = true; break; }
    }

    const isUsableComposer = (el) => {
      if (!el || el.disabled || el.readOnly) return false;
      if (el.getAttribute('aria-disabled') === 'true') return false;
      if (el.getAttribute('contenteditable') === 'false') return false;
      const type = (el.getAttribute('type') || '').toLowerCase();
      if (type === 'hidden' || type === 'password' || type === 'email' || type === 'search') return false;
      const ph = ((el.getAttribute('placeholder') || el.getAttribute('aria-label') || '') + '').toLowerCase();
      if (/\b(search|filter)\b|搜索|筛选/.test(ph)) return false;
      return isVisibleEl(el, 80, 16);
    };

    let composer = null;
    const adapterComposers = Array.isArray(adapter.composerSelectors) ? adapter.composerSelectors : [];
    for (const sel of adapterComposers) {
      if (!sel) continue;
      let list = [];
      try { list = Array.from(document.querySelectorAll(sel)); } catch (_) { continue; }
      const matched = list.filter(isUsableComposer);
      if (matched.length > 0) {
        matched.sort((a, b) => b.getBoundingClientRect().bottom - a.getBoundingClientRect().bottom);
        composer = matched[0];
        break;
      }
    }

    if (!composer) {
      const rawComposers = Array.from(document.querySelectorAll('textarea, [contenteditable="true"], [role="textbox"]'));
      const candidates = rawComposers.filter((el) => isUsableComposer(el) && isVisibleEl(el, 100, 16));
      candidates.sort((a, b) => {
        const score = (el) => {
          const r = el.getBoundingClientRect();
          let s = r.bottom;
          if (el.closest('form')) s += 400;
          if (el.tagName === 'TEXTAREA' || el.id === 'prompt-textarea') s += 120;
          return s;
        };
        return score(b) - score(a);
      });
      composer = candidates[0] || null;
    }

    if (!composer) {
      if ((window.__maamAuthCheck && window.__maamAuthCheck.status === 'invalid') || hasLoginForm || /^\/(login|signin|signup|auth)\b/.test(path)) {
        return JSON.stringify({ ok: false, status: 'logged_out', error: '该账号登录态已失效，请前往重新登录' });
      }
      const bodyTxt = (document.body && document.body.innerText) || '';
      const hasRetryBtn = Array.from(document.querySelectorAll('button, a, [role="button"]')).some((el) => {
        if (!isVisibleEl(el, 16, 12)) return false;
        const label = ((el.innerText || el.getAttribute('aria-label') || '') + '').trim();
        return /^(?:重试|Try again|退出|Log out)$/i.test(label);
      });
      if (/^\/blocked\b/.test(path) || (/(?:^|\n)\s*(?:出错了|Something went wrong|Application Error|应用出错)\s*(?:\n|$)/.test(bodyTxt) && hasRetryBtn)) {
        return JSON.stringify({ ok: false, status: 'page_error', error: '该账号页面出错，请检查代理或清理重登' });
      }
      if (host.includes('hark.com')) {
        const tabs = Array.from(document.querySelectorAll('button, a, [role="tab"]'));
        for (const tb of tabs) {
          if (!isVisibleEl(tb, 20, 14)) continue;
          const label = (tb.innerText || tb.getAttribute('aria-label') || '').trim();
          if (/^(聊天|Chat)$/i.test(label)) {
            try { tb.click(); } catch (_) {}
            break;
          }
        }
      }
      return JSON.stringify({ ok: false, status: 'no_composer', error: '当前页面未找到聊天输入框，请切换至该账号会话页检查' });
    }

    const resolveChatColumn = (comp) => {
      const winH = window.innerHeight || document.documentElement.clientHeight || 800;
      if (comp && comp.isConnected) {
        let cur = comp.parentElement;
        while (cur && cur !== document.body && cur !== document.documentElement) {
          const r = cur.getBoundingClientRect();
          if (r.height >= winH * 0.5 && r.width >= 220) {
            return cur;
          }
          cur = cur.parentElement;
        }
      }
      return document.querySelector('main, [role="main"]') || document.body;
    };
    const resolveComposerBar = (comp, col) => {
      const winH = window.innerHeight || document.documentElement.clientHeight || 800;
      if (!comp || !comp.isConnected) return null;
      let bar = comp;
      let cur = comp.parentElement;
      while (cur && cur !== col && cur !== document.body) {
        const r = cur.getBoundingClientRect();
        if (r.height >= winH * 0.36) break;
        bar = cur;
        cur = cur.parentElement;
      }
      return bar;
    };

    const chatCol = resolveChatColumn(composer);
    const composerBar = resolveComposerBar(composer, chatCol);
    const colRect = chatCol.getBoundingClientRect();

    const adapterAsst = Array.isArray(adapter.assistantMessageSelectors) ? adapter.assistantMessageSelectors.filter(Boolean) : [];
    const baseMsgSelector = '[data-message-author-role], [data-role], [data-testid="message-bubble"], [data-testid="message-text"], [data-testid*="assistant" i], [data-testid*="response" i], [data-testid*="turn" i], article, [class*="markdown" i], [class*="prose" i]';
    const msgSelector = adapterAsst.length ? adapterAsst.join(', ') + ', ' + baseMsgSelector : baseMsgSelector;
    const isExcludedContainer = (el) => Boolean((composerBar && composerBar.contains(el)) || (el.closest && el.closest('nav, aside, header, footer, form')));
    const isMessageWrapper = (el) => {
      const tid = (el.getAttribute('data-testid') || '').toLowerCase();
      if (/list|container|scroll|wrapper|feed|history|timestamp|time|date|header|footer|avatar/.test(tid)) return true;
      const nested = el.querySelectorAll('[data-message-author-role], [data-role], [data-testid="message-bubble"], [data-testid="message-text"], article').length;
      return nested > 1;
    };
    const extractCleanText = (rootNode, skipChrome) => {
      if (!rootNode) return '';
      const skipSel = skipChrome
        ? 'nav, aside, header, footer, form, button, script, style, time, svg, noscript, template, [hidden], [aria-hidden="true"]'
        : 'script, style, time, svg, noscript, template, [hidden], [aria-hidden="true"]';
      const blockSel = 'p, div, li, tr, h1, h2, h3, h4, h5, h6, pre, blockquote, article, section';
      const parts = [];
      const seenAnchors = new WeakSet();
      let lastBlk = null;
      try {
        const walker = document.createTreeWalker(rootNode, 4);
        let n;
        while ((n = walker.nextNode())) {
          const v = n.nodeValue;
          if (!v || !v.trim()) continue;
          const p = n.parentElement;
          if (!p || (skipChrome && composerBar && composerBar.contains(p)) || (p.closest && p.closest(skipSel))) continue;
          const anchor = p.closest ? p.closest('a[href]') : null;
          if (anchor && rootNode.contains(anchor)) {
            const href = (anchor.href || anchor.getAttribute('href') || '').trim();
            if (/^https?:\/\//i.test(href)) {
              if (seenAnchors.has(anchor)) continue;
              seenAnchors.add(anchor);
              const rawLabel = (anchor.innerText || anchor.textContent || '').trim();
              const uniqLines = [];
              for (const ln of rawLabel.split(/\r?\n/)) {
                const s = ln.replace(/\s+/g, ' ').trim();
                if (s && !uniqLines.includes(s)) uniqLines.push(s);
              }
              const label = uniqLines.join(' · ').replace(/[\[\]]/g, '').trim();
              const outToken = (!label || label === href) ? href : ('[' + label + '](' + href + ')');
              const blk = (p.closest && p.closest(blockSel)) || anchor;
              if (parts.length > 0 && blk !== lastBlk) parts.push('\n');
              parts.push(outToken);
              lastBlk = blk;
              continue;
            }
          }
          const blk = (p.closest && p.closest(blockSel)) || p;
          if (parts.length > 0 && blk !== lastBlk) parts.push('\n');
          parts.push(v.trim());
          lastBlk = blk;
        }
      } catch (_) {}
      return parts.join('').replace(/\n{3,}/g, '\n\n').trim();
    };
    const getNodeText = (el) => {
      if (!el) return '';
      if (el.querySelector && el.querySelector('table, tr, a[href^="http://"], a[href^="https://"]')) {
        return extractCleanText(el, false);
      }
      const t = (el.innerText || '').trim();
      if (t) return t;
      return extractCleanText(el, false);
    };
    const getSearchRoot = () => {
      const listSels = Array.isArray(adapter.messageListSelectors) ? adapter.messageListSelectors : [];
      for (const sel of listSels) {
        if (!sel || sel === 'main') continue;
        try {
          const el = chatCol.querySelector(sel);
          if (el && el.getBoundingClientRect().height > 10) return el;
        } catch (_) {}
      }
      return chatCol.querySelector('[data-testid="message-list"], [data-testid*="chat-messages" i], [data-testid*="message-feed" i]') || chatCol;
    };
    const collectBaseline = () => {
      const sRoot = getSearchRoot();
      const texts = [];
      const els = [];
      let list = [];
      try { list = sRoot.querySelectorAll(msgSelector); } catch (_) { list = sRoot.querySelectorAll(baseMsgSelector); }
      for (const el of list) {
        if (isExcludedContainer(el) || isMessageWrapper(el)) continue;
        if (!isVisibleEl(el, 20, 12)) continue;
        els.push(el);
        const txt = getNodeText(el);
        if (txt) texts.push(txt);
      }
      return { texts, els };
    };

    const getCleanMainText = () => extractCleanText(getSearchRoot(), true);

    const baselineInfo = collectBaseline();
    const baselineBlocks = baselineInfo.texts;
    const baselineMainText = getCleanMainText();
    const normWs = (s) => (s || '').replace(/\s+/g, ' ').trim();
    const stripBaselineTail = (raw) => {
      let s = (raw || '').trim();
      for (let k = 0; k < 6; k++) {
        const next = s.replace(/(?:\r?\n|\s|^)(?:\d{1,2}:\d{2}|Muse|Hark|已阅读|已发送|已连接|空闲中|复制|Copy)$/i, '').trim();
        if (next === s) break;
        s = next;
      }
      return s;
    };
    const baselineCleanSet = new Set();
    for (const bt of baselineBlocks) {
      const c = stripBaselineTail(bt);
      if (c) baselineCleanSet.add(c);
    }
    for (const ln of baselineMainText.split(/\r?\n/)) {
      const c = stripBaselineTail(ln);
      if (c) baselineCleanSet.add(c);
    }
    const sRoot = getSearchRoot();
    const baselineDomEls = new WeakSet();
    try {
      for (const el of sRoot.querySelectorAll('*')) {
        baselineDomEls.add(el);
      }
    } catch (_) {}
    let lastBaselineEl = baselineInfo.els.length > 0 ? baselineInfo.els[baselineInfo.els.length - 1] : null;
    if (!lastBaselineEl && sRoot) {
      try {
        const allRootEls = Array.from(sRoot.querySelectorAll('*'));
        for (let i = allRootEls.length - 1; i >= 0; i--) {
          const el = allRootEls[i];
          if (!el || isExcludedContainer(el) || el.children.length > 0) continue;
          if (!isVisibleEl(el, 8, 8)) continue;
          if ((el.textContent || '').trim()) {
            lastBaselineEl = el;
            break;
          }
        }
      } catch (_) {}
    }
    const baselineMainNorm = normWs(baselineMainText);
    const baselineBlockNorms = baselineBlocks
      .map((bt) => normWs(stripBaselineTail(bt)))
      .filter((s) => s.length >= 8);
    const lines = promptText.split('\n').map((l) => l.trim()).filter(Boolean);
    const isFooterLine = (l) => l.includes('不要复述上方方括号标题') || l.includes('不要重复上方协议标签') || l.includes('不要重复以上协议标签');
    const promptNeedle = (lines.length >= 2 && isFooterLine(lines[lines.length - 1]))
      ? lines[lines.length - 2]
      : (lines.length > 0 ? lines[lines.length - 1] : promptText.trim());
    const headCandidates = lines.filter((l) => !/^\[[^\]]{1,24}\]$/.test(l) && !isFooterLine(l));
    const headPick = headCandidates.find((l) => {
      const n40 = normWs(l).slice(0, 40);
      return n40 && (!baselineMainNorm || !baselineMainNorm.includes(n40));
    }) || headCandidates[0] || '';
    const promptHead = headPick.slice(0, 48);
    const endMarker = '（请直接回答「当前问题」，不要复述上方方括号标题）';
    const baselineMarkerCount = baselineMainText ? (baselineMainText.split(endMarker).length - 1) : 0;
    const baselineNeedleCount = (baselineMainText && promptNeedle) ? (baselineMainText.split(promptNeedle).length - 1) : 0;
    const baselineHeadCount = (baselineMainText && promptHead) ? (baselineMainText.split(promptHead).length - 1) : 0;
    const busyRe = /Researching\s+\w+|Searching\s+for\b|正在搜索|正在联网搜索|正在检索|正在读取|正在解析|正在加载|正在生成|正在处理|努力思考中|努力工作中/gi;
    const baselineBodyBusyCount = ((document.body && document.body.innerText) ? (document.body.innerText.match(busyRe) || []).length : 0);

    if (window.__maamNet) {
      window.__maamNet.esText = '';
      window.__maamNet.wsText = '';
    }

    window.__maamGroupJobs = window.__maamGroupJobs || {};
    if (window.__maamGroupJobs[jobId] && window.__maamGroupJobs[jobId].observer) {
      try { window.__maamGroupJobs[jobId].observer.disconnect(); } catch (_) {}
    }
    const jobRec = {
      jobId,
      host,
      composerEl: composer,
      chatColRect: { left: colRect.left, right: colRect.right, width: colRect.width },
      promptText,
      promptNeedle,
      promptHead,
      baselineCount: baselineBlocks.length,
      baselineSet: new Set(baselineBlocks.map((t) => t.slice(0, 220))),
      baselineExact: new Set(baselineBlocks),
      baselineCleanSet,
      baselineEls: new Set(baselineInfo.els),
      baselineDomEls,
      lastBaselineEl,
      baselineMainText,
      baselineMainNorm,
      baselineBlockNorms,
      baselineLines: new Set(baselineMainText.split(/\r?\n/).map((l) => l.trim()).filter(Boolean)),
      baselineMarkerCount,
      baselineNeedleCount,
      baselineHeadCount,
      baselineBodyBusyCount,
      netStartSeq: (window.__maamNet && window.__maamNet.seq) || 0,
      netStartAt: Date.now(),
      startedAt: Date.now(),
      lastDomMutAt: Date.now(),
      observer: null,
      lastText: '',
      lastChangedAt: Date.now(),
      lastResubmitAt: Date.now(),
      resubmitCount: 0,
    };
    try {
      if (typeof MutationObserver === 'function') {
        const obs = new MutationObserver(() => {
          jobRec.lastDomMutAt = Date.now();
        });
        obs.observe(getSearchRoot(), { childList: true, subtree: true, characterData: true });
        jobRec.observer = obs;
      }
    } catch (_) {}
    window.__maamGroupJobs[jobId] = jobRec;

    composer.focus();
    const syncInputValue = () => {
      if (composer.tagName === 'TEXTAREA' || composer.tagName === 'INPUT') {
        const tracker = composer._valueTracker;
        if (tracker && typeof tracker.setValue === 'function') {
          try { tracker.setValue(''); } catch (_) {}
        }
        const proto = composer.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
        const desc = Object.getOwnPropertyDescriptor(proto, 'value');
        if (desc && typeof desc.set === 'function') {
          desc.set.call(composer, promptText);
        } else {
          composer.value = promptText;
        }
        try {
          composer.dispatchEvent(new InputEvent('input', { bubbles: true, cancelable: true, inputType: 'insertText', data: promptText }));
        } catch (_) {}
        composer.dispatchEvent(new Event('input', { bubbles: true }));
        composer.dispatchEvent(new Event('change', { bubbles: true }));
      } else {
        try {
          const sel = window.getSelection();
          if (sel) {
            sel.removeAllRanges();
            const range = document.createRange();
            range.selectNodeContents(composer);
            sel.addRange(range);
          }
          document.execCommand('insertText', false, promptText);
        } catch (_) {}
        if ((composer.innerText || '').trim() !== promptText.trim()) {
          composer.textContent = promptText;
          try {
            composer.dispatchEvent(new InputEvent('beforeinput', { bubbles: true, cancelable: true, inputType: 'insertText', data: promptText }));
          } catch (_) {}
          try {
            composer.dispatchEvent(new InputEvent('input', { bubbles: true, cancelable: true, inputType: 'insertText', data: promptText }));
          } catch (_) {
            composer.dispatchEvent(new Event('input', { bubbles: true }));
          }
        }
      }
    };
    syncInputValue();

    const isUsableSendBtn = (b) => {
      if (!b || b.disabled || b.getAttribute('aria-disabled') === 'true') return false;
      if (!isVisibleEl(b, 16, 16)) return false;
      const label = ((b.getAttribute('aria-label') || '') + ' ' + (b.getAttribute('title') || '') + ' ' + (b.getAttribute('data-testid') || '') + ' ' + (b.innerText || '')).trim().toLowerCase();
      if (/stop|停止|attach|upload|voice|mic|record|menu|上传|附件|附加|语音|录音|听写|dictat|模型/.test(label)) return false;
      return true;
    };

    const findSendBtn = (allowSvgFallback) => {
      const scopes = [];
      const form = composer.closest('form');
      if (form) scopes.push(form);
      let cur = composer.parentElement;
      for (let d = 0; cur && d < 6; d++) {
        if (!scopes.includes(cur)) scopes.push(cur);
        cur = cur.parentElement;
      }
      const adapterSendSels = Array.isArray(adapter.sendButtonSelectors) ? adapter.sendButtonSelectors : [];
      for (const sel of adapterSendSels) {
        if (!sel) continue;
        for (const scope of scopes) {
          try {
            const btns = Array.from(scope.querySelectorAll(sel));
            for (const b of btns) {
              if (isUsableSendBtn(b)) return b;
            }
          } catch (_) {}
        }
        try {
          const globalBtns = Array.from(document.querySelectorAll(sel));
          for (const b of globalBtns) {
            if (isUsableSendBtn(b)) return b;
          }
        } catch (_) {}
      }
      for (const scope of scopes) {
        const btns = Array.from(scope.querySelectorAll('button, [role="button"]'));
        for (const b of btns) {
          if (!isUsableSendBtn(b)) continue;
          const label = ((b.getAttribute('aria-label') || '') + ' ' + (b.getAttribute('title') || '') + ' ' + (b.getAttribute('data-testid') || '') + ' ' + (b.innerText || '')).trim().toLowerCase();
          if (b.getAttribute('type') === 'submit' || /send|submit|发送|提交|提问/.test(label)) {
            return b;
          }
        }
      }
      if (allowSvgFallback) {
        let near = composer.closest('form');
        if (!near) {
          let cur = composer.parentElement;
          for (let d = 0; cur && cur !== document.body && d < 5; d++) {
            const btnCount = cur.querySelectorAll('button, [role="button"]').length;
            if (btnCount > 0 && btnCount <= 12) {
              near = cur;
            } else if (btnCount > 12) {
              break;
            }
            cur = cur.parentElement;
          }
          if (!near) near = composer.parentElement?.parentElement || composer.parentElement;
        }
        if (near) {
          const btns = Array.from(near.querySelectorAll('button, [role="button"]')).filter((b) => {
            if (!isUsableSendBtn(b)) return false;
            const label = ((b.getAttribute('aria-label') || '') + ' ' + (b.getAttribute('title') || '') + ' ' + (b.getAttribute('data-testid') || '') + ' ' + (b.innerText || '')).trim().toLowerCase();
            if (/plus|add|新建|历史/.test(label)) return false;
            return Boolean(b.querySelector('svg'));
          });
          if (btns.length > 0) return btns[btns.length - 1];
        }
      }
      return null;
    };

    const dispatchEnter = () => {
      try {
        composer.focus();
        ['keydown', 'keypress', 'keyup'].forEach((evType) => {
          composer.dispatchEvent(new KeyboardEvent(evType, {
            key: 'Enter',
            code: 'Enter',
            keyCode: 13,
            which: 13,
            bubbles: true,
            cancelable: true,
          }));
        });
      } catch (_) {}
    };

    let submitClicked = false;
    const trySubmit = (attempt) => {
      try {
        if (submitClicked) return;
        if (adapter.preferEnterSubmit && attempt === 0) {
          submitClicked = true;
          dispatchEnter();
          setTimeout(() => {
            try {
              const curBlocks = collectBaseline().texts;
              const rem = (composer.value || composer.innerText || '').trim();
              if (curBlocks.length <= baselineBlocks.length && rem.length >= Math.min(20, promptText.trim().length)) {
                const sb = findSendBtn(true);
                if (sb) sb.click();
              }
            } catch (_) {}
          }, 450);
          return;
        }
        const sendBtn = findSendBtn(attempt >= 4);
        if (sendBtn && !sendBtn.disabled && sendBtn.getAttribute('aria-disabled') !== 'true') {
          submitClicked = true;
          composer.focus();
          sendBtn.click();
          setTimeout(() => {
            try {
              const curBlocks = collectBaseline().texts;
              const rem = (composer.value || composer.innerText || '').trim();
              if (curBlocks.length <= baselineBlocks.length && rem.length >= Math.min(20, promptText.trim().length)) {
                dispatchEnter();
              }
            } catch (_) {}
          }, 450);
          return;
        }
        if ((attempt === 10 || attempt === 20) && (composer.value || composer.innerText || '').trim() === promptText.trim()) {
          try {
            composer.focus();
            syncInputValue();
          } catch (_) {}
        }
        if (attempt < 50) {
          setTimeout(() => trySubmit(attempt + 1), 100);
          return;
        }
        submitClicked = true;
        dispatchEnter();
      } catch (_) {}
    };

    Promise.resolve().then(() => {
      setTimeout(() => trySubmit(0), 60);
    });

    return JSON.stringify({ ok: true });
  } catch (err) {
    return JSON.stringify({ ok: false, status: 'error', error: String(err) });
  }
})()"#
    .replace("__ADAPTER__", &adapter_json)
    .replace("__JOB_ID__", &job_json)
    .replace("__PROMPT__", &prompt_json)
}

#[cfg(desktop)]
fn build_group_poll_js(adapter: &SiteAdapterConfig, job_id: &str) -> String {
  let adapter_json = serde_json::to_string(adapter).unwrap_or_else(|_| "{}".to_string());
  let job_json = serde_json::to_string(job_id).unwrap_or_else(|_| "\"\"".to_string());
  r#"(() => {
  try {
    const adapter = __ADAPTER__;
    const jobId = __JOB_ID__;
    const job = window.__maamGroupJobs && window.__maamGroupJobs[jobId];
    if (!job) {
      return JSON.stringify({ state: 'error', text: '', error: '页面已刷新或任务上下文已丢失' });
    }

    const isVisibleEl = (el, minW = 16, minH = 12) => {
      if (!el || !el.isConnected) return false;
      const r = el.getBoundingClientRect();
      if (r.width < minW || r.height < minH) return false;
      let cur = el;
      for (let d = 0; cur && cur.nodeType === 1 && d < 8; d++) {
        try {
          const st = getComputedStyle(cur);
          if (st.display === 'none' || st.visibility === 'hidden') return false;
          const op = parseFloat(st.opacity);
          if (!Number.isNaN(op) && op < 0.05) return false;
        } catch (_) {}
        cur = cur.parentElement;
      }
      return true;
    };

    const findAuthPrompt = () => {
      if (typeof window.__maamFindAuthPrompt === 'function') {
        const hit = window.__maamFindAuthPrompt();
        if (hit) return hit;
      }
      const containers = document.querySelectorAll('[role="dialog"], [role="alertdialog"], [aria-modal="true"], dialog, [class*="permission" i], [class*="approval" i], [class*="authorize" i], [class*="consent" i]');
      for (const box of containers) {
        if (box.closest && box.closest('nav, aside')) continue;
        if (!isVisibleEl(box, 120, 60)) continue;
        const txt = (box.innerText || '').trim();
        if (!/授权|允许|始终允许|批准|请求访问|权限|approve|authorize|permission/i.test(txt)) continue;
        const btns = box.querySelectorAll('button, [role="button"]');
        for (const b of btns) {
          if (!isVisibleEl(b, 20, 16) || b.disabled) continue;
          const label = ((b.innerText || b.getAttribute('aria-label') || '') + '').trim();
          if (/^(允许|始终允许|本次允许|批准|确认授权|同意|allow|allow once|always allow|approve|authorize)$/i.test(label)) {
            return txt.slice(0, 140);
          }
        }
      }
      return '';
    };

    if (window.__maamAutoApprove === true && typeof window.__maamScanAutoApprove === 'function') {
      if (window.__maamScanAutoApprove()) {
        return JSON.stringify({ state: 'streaming', text: job.lastText || '' });
      }
    }

    const authReason = findAuthPrompt();
    if (authReason) {
      return JSON.stringify({ state: 'needs_auth', text: job.lastText || '', error: '该账号触发授权确认，请前往原生页面点击允许后重试' });
    }

    const isInteractiveBtn = (b) => {
      if (!isVisibleEl(b, 12, 12) || b.disabled || b.getAttribute('aria-disabled') === 'true' || b.getAttribute('aria-hidden') === 'true') return false;
      try {
        if (getComputedStyle(b).pointerEvents === 'none') return false;
      } catch (_) {}
      return true;
    };
    const sendBtns = Array.from(document.querySelectorAll('button, [role="button"]')).filter((b) => {
      if (!isInteractiveBtn(b)) return false;
      const t = (b.innerText || b.getAttribute('aria-label') || b.getAttribute('title') || b.getAttribute('data-testid') || '').trim();
      return /^(发送|发送消息|Send|Send message)$/i.test(t);
    });
    const overlapsSendBtn = (el) => {
      if (!el || !sendBtns.length) return false;
      const r1 = el.getBoundingClientRect();
      return sendBtns.some((sb) => {
        if (sb === el) return false;
        const r2 = sb.getBoundingClientRect();
        return Math.abs(r1.top - r2.top) < 12 && Math.abs(r1.left - r2.left) < 12;
      });
    };

    const adapterStops = Array.isArray(adapter.stopButtonSelectors) ? adapter.stopButtonSelectors.filter(Boolean) : [];
    const baseStopSelector = 'button[aria-label*="Stop" i], button[aria-label*="停止"], button[data-testid*="stop" i]';
    const stopSelector = adapterStops.length ? adapterStops.join(', ') + ', ' + baseStopSelector : baseStopSelector;
    let domGenerating = false;
    let stopEls = [];
    try { stopEls = document.querySelectorAll(stopSelector); } catch (_) { stopEls = document.querySelectorAll(baseStopSelector); }
    for (const sEl of stopEls) {
      if (sEl.closest && sEl.closest('nav, aside, header')) continue;
      if (!isInteractiveBtn(sEl) || overlapsSendBtn(sEl)) continue;
      domGenerating = true;
      break;
    }
    if (!domGenerating) {
      const allBtns = document.querySelectorAll('button, [role="button"]');
      for (const b of allBtns) {
        if (!isInteractiveBtn(b) || overlapsSendBtn(b)) continue;
        const txt = (b.innerText || b.getAttribute('aria-label') || b.getAttribute('title') || '').trim();
        if (/^(停止|停止生成|Stop|Stop generating)$/i.test(txt)) {
          domGenerating = true;
          break;
        }
      }
    }

    const resolveActiveComposer = () => {
      if (job.composerEl && job.composerEl.isConnected) return job.composerEl;
      const compSels = Array.isArray(adapter.composerSelectors) ? adapter.composerSelectors : [];
      for (const sel of compSels) {
        if (!sel) continue;
        try {
          const list = Array.from(document.querySelectorAll(sel)).filter((el) => isVisibleEl(el, 80, 16));
          if (list.length > 0) {
            list.sort((a, b) => b.getBoundingClientRect().bottom - a.getBoundingClientRect().bottom);
            return list[0];
          }
        } catch (_) {}
      }
      const fallback = Array.from(document.querySelectorAll('textarea, [contenteditable="true"], [role="textbox"]'))
        .filter((el) => isVisibleEl(el, 100, 16));
      fallback.sort((a, b) => b.getBoundingClientRect().bottom - a.getBoundingClientRect().bottom);
      return fallback[0] || null;
    };
    const resolveChatColumn = (comp) => {
      const winH = window.innerHeight || document.documentElement.clientHeight || 800;
      if (comp && comp.isConnected) {
        let cur = comp.parentElement;
        while (cur && cur !== document.body && cur !== document.documentElement) {
          const r = cur.getBoundingClientRect();
          if (r.height >= winH * 0.5 && r.width >= 220) {
            return cur;
          }
          cur = cur.parentElement;
        }
      }
      return document.querySelector('main, [role="main"]') || document.body;
    };
    const resolveComposerBar = (comp, col) => {
      const winH = window.innerHeight || document.documentElement.clientHeight || 800;
      if (!comp || !comp.isConnected) return null;
      let bar = comp;
      let cur = comp.parentElement;
      while (cur && cur !== col && cur !== document.body) {
        const r = cur.getBoundingClientRect();
        if (r.height >= winH * 0.36) break;
        bar = cur;
        cur = cur.parentElement;
      }
      return bar;
    };

    const activeComposer = resolveActiveComposer();
    if (activeComposer) job.composerEl = activeComposer;
    const composerVal = activeComposer
      ? (activeComposer.value || activeComposer.innerText || '').trim()
      : '';
    const chatCol = resolveChatColumn(activeComposer);
    const composerBar = resolveComposerBar(activeComposer, chatCol);
    const colRect = (chatCol && chatCol !== document.body)
      ? chatCol.getBoundingClientRect()
      : (job.chatColRect || null);

    if (!domGenerating && composerBar && composerVal === '') {
      const barBtns = composerBar.querySelectorAll('button, [role="button"]');
      for (const b of barBtns) {
        if (!isInteractiveBtn(b) || overlapsSendBtn(b)) continue;
        const rectSvg = b.querySelector('svg rect');
        if (rectSvg && !b.querySelector('svg path, svg circle, svg line, svg polyline, svg polygon')) {
          const rRect = rectSvg.getBoundingClientRect();
          const rw = parseFloat(rectSvg.getAttribute('width') || '0') || rRect.width;
          const rh = parseFloat(rectSvg.getAttribute('height') || '0') || rRect.height;
          if (rw >= 6 && rw <= 20 && rh >= 6 && Math.abs(rw - rh) <= 2) {
            domGenerating = true;
            break;
          }
        }
      }
    }

    const busyRe = /Researching\s+\w+|Searching\s+for\b|正在搜索|正在联网搜索|正在检索|正在读取|正在解析|正在加载|正在生成|正在处理|努力思考中|努力工作中/gi;
    const curBodyBusyCount = ((document.body && document.body.innerText) ? (document.body.innerText.match(busyRe) || []).length : 0);
    if (curBodyBusyCount > (job.baselineBodyBusyCount || 0)) {
      domGenerating = true;
    }

    const extraWords = Array.isArray(adapter.transientStatusWords)
      ? adapter.transientStatusWords.map((w) => String(w || '').trim()).filter(Boolean)
      : [];
    const extraIdleRe = /^(?:空闲中|已连接|已阅读|消息|Idle|Connected|Hark|Muse)$/i;
    let statusBusy = false;
    let progressText = '';
    const isIdleOnlyStatus = (s) => /^(?:(?:Muse|Hark|空闲中|已连接|已阅读|消息|Idle|Connected)[….\s]*)+$/i.test((s || '').trim());
    const isTransientStatusText = (s) => {
      const t = (s || '').trim();
      if (!t) return false;
      if (extraWords.some((w) => t === w || t === ('Muse\n' + w) || t === ('Hark\n' + w))) {
        return true;
      }
      return /^(?:(?:Muse|Hark)[ \t\r\n]+(?:正在[\u4e00-\u9fa5]{1,10}|[\u4e00-\u9fa5]{1,8}中|已连接|已阅读|消息|Thinking|Warming\s*up|Sending|Working|Searching|Researching|Replying|Retrieving|Loading|Idle|Connected)[….\s]*|(?:Muse|Hark)[ \t\r\n]*|(?:正在预热|预热中|空闲中|已连接|连接中|正在连接|仍在发送中|发送中|努力工作中|工作中|努力思考中|正在思考|思考中|正在搜索|正在搜索网页|正在联网搜索|搜索中|正在检索|检索中|正在回复|回复中|正在分析|分析中|正在查询|查询中|正在处理|处理中|正在生成|生成中|正在准备|准备中|加载中|待命中|已阅读|消息|Thinking|Warming\s*up|Sending|Working|Searching|Researching|Replying|Retrieving|Loading|Idle|Connected)[….\s]*)+$/i.test(t);
    };
    const isTransientProgressOnly = (txt) => {
      const s = (txt || '').trim();
      if (!s) return false;
      if (isTransientStatusText(s)) return !isIdleOnlyStatus(s);
      const lines = s.split(/\r?\n/).map((l) => l.trim().replace(/[。….\s]+$/g, '')).filter(Boolean);
      if (lines.length === 0 || lines.length > 3 || s.length > 100) return false;
      return lines.every((l) =>
        /^(?:Muse|Hark|ChatGPT|Claude|Gemini|DeepSeek)$/i.test(l)
        || /^(?:正在|努力|准备|开始)[^\n。！？!?]{1,32}$/.test(l)
        || /^[\u4e00-\u9fa5A-Za-z0-9 _\-]{1,18}中$/.test(l)
        || /^(?:正在|努力|开始)?(?:搜索|联网搜索|检索|查询|思考|深度思考|分析|阅读|读取|读入|解析|打开|下载|提取|整合|合并|修订|完善|优化|确认|等待|接收|获取|拉取|同步|写入|保存|浏览|整理|生成|处理|准备|加载|连接|预热|调用|执行|工作|研究|检查|审阅|评审|核对|评估|起草|撰写|编写|规划|制定|综合|汇总|梳理|对比|查看|构思|草拟|校验|复核|总结)[^\n。！？!?]{0,30}$/.test(l)
        || /^(?:已(?:搜索|阅读|读取|检索|解析|接收|获取|加载|打开|提取|合并|整合|浏览|思考|检查|审阅|核对)[^\n。！？!?]{0,24})$/.test(l)
        || /^(?:Searching|Researching|Thinking|Analyzing|Reading|Browsing|Generating|Loading|Fetching|Parsing|Opening|Merging|Synthesizing|Processing|Preparing|Running|Calling|Executing|Working|Warming\s*up|Sending|Retrieving|Checking|Reviewing|Drafting|Writing|Planning|Summarizing|Verifying|Evaluating)\b[^\n.!?]{0,70}$/i.test(l)
      );
    };
    const escRe = (v) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const cleanChrome = (txt) => {
      let s = (txt || '')
        .replace(/(\r?\n\s*(复制|Copy|Copy code|Regenerate|重新生成|重试|Retry|Share|分享|Edit|编辑|Like|Dislike)\s*)+$/gi, '')
        .trim();
      if (isTransientProgressOnly(s)) {
        statusBusy = true;
        if (!progressText) progressText = s;
        return '';
      }
      if (isTransientStatusText(s)) {
        if (!isIdleOnlyStatus(s) && !extraIdleRe.test(s)) statusBusy = true;
        return '';
      }
      const leadStatusRe = /^(?:(?:Muse|Hark)\s*\r?\n+|(?:正在预热|预热中|空闲中|仍在发送中|发送中|正在搜索网页|正在联网搜索|正在搜索|搜索中|正在思考|思考中|读取中|解析中|处理中|生成中|正在[^\r\n。！？!?]{1,28}[。….]?|已(?:搜索|阅读|读取|检索|解析)[^\r\n]{0,20}[。….]?|Thinking[.\s]*|Searching[.\s]*|Reading[.\s]*|Thought for \d+s?)\s*\r?\n+)+/i;
      s = s.replace(leadStatusRe, '').trim();
      const leadSpeakerRe = /^(?:(?:Gemini|ChatGPT|Claude|DeepSeek|Grok|Kimi)\s*(?:说|said|says)\s*[:：]?\s*\r?\n+|(?:Gemini|ChatGPT|Claude|DeepSeek|Grok|Kimi)\s*(?:说|said|says)\s*[:：]\s*)+/i;
      s = s.replace(leadSpeakerRe, '').trim();
      if (/^(?:Gemini|ChatGPT|Claude|DeepSeek|Grok|Kimi)\s*(?:说|said|says)\s*[:：]?$/i.test(s)) {
        return '';
      }
      const tailRe = /(?:(?:Muse|Hark)[ \t\r\n]+(?:正在[\u4e00-\u9fa5]{1,10}|[\u4e00-\u9fa5]{1,8}中|已连接|已阅读|消息|Thinking|Warming\s*up|Sending|Working|Searching|Researching|Replying|Retrieving|Loading|Idle|Connected)(?:[ \t\r\n]+消息)?)+$|(?:\r?\n|\s|^)(?:Muse|Hark|已连接|连接中|正在连接|正在预热|预热中|空闲中|仍在发送中|发送中|努力工作中|工作中|努力思考中|正在思考|思考中|正在搜索|正在搜索网页|搜索中|正在检索|检索中|正在回复|回复中|正在分析|分析中|正在查询|查询中|正在处理|处理中|正在生成|生成中|正在准备|准备中|加载中|待命中|消息|停止|发送|Sending|已阅读|给\s*Hark\s*发消息|附加文件|开始听写|添加附件|发送消息|留下心情|共享页面|更多选项|Go to Ideas|Customize your Feed|\d{1,2}:\d{2})$/i;
      for (let k = 0; k < 10; k++) {
        let next = s.replace(tailRe, '').trim();
        for (const ew of extraWords) {
          const ewRe = new RegExp('(?:\\r?\\n|\\s|^)(?:(?:Muse|Hark)\\s+)?' + escRe(ew) + '$', 'i');
          next = next.replace(ewRe, '').trim();
        }
        if (next === s) break;
        s = next;
      }
      if (isTransientProgressOnly(s)) {
        statusBusy = true;
        if (!progressText) progressText = s;
        return '';
      }
      if (isTransientStatusText(s)) {
        if (!isIdleOnlyStatus(s) && !extraIdleRe.test(s)) statusBusy = true;
        return '';
      }
      return s;
    };

    const normWs = (s) => (s || '').replace(/\s+/g, ' ').trim();
    const promptNorm = (job.promptText || '').trim();
    const promptNormWs = normWs(promptNorm);
    const isSameAsPrompt = (t) => {
      const s = (t || '').trim();
      if (!s) return true;
      if (s === promptNorm) return true;
      const nt = normWs(s);
      if (nt.length >= 12 && promptNormWs.includes(nt)) return true;
      if (job.promptHead && s.includes(job.promptHead) && s.length <= promptNorm.length + 120) return true;
      if (promptNorm.startsWith('[阶段要求]') && s.startsWith('[阶段要求]') && s.length <= promptNorm.length + 120) return true;
      if (job.promptNeedle && s === job.promptNeedle && s.length <= promptNorm.length + 12) return true;
      if ((s.includes('不要复述上方方括号标题') || s.includes('不要重复上方协议标签') || s.includes('不要重复以上协议标签')) && (s.includes('[当前问题]') || s.includes('[用户问题]') || s.includes('[当前群聊发言]'))) return true;
      return false;
    };

    let scopedList = null;
    const adapterListSels = Array.isArray(adapter.messageListSelectors) ? adapter.messageListSelectors : [];
    for (const sel of adapterListSels) {
      if (!sel || sel === 'main') continue;
      try {
        const el = chatCol.querySelector(sel);
        if (el && el.getBoundingClientRect().height > 10) { scopedList = el; break; }
      } catch (_) {}
    }
    if (!scopedList) {
      scopedList = chatCol.querySelector('[data-testid="message-list"], [data-testid*="chat-messages" i], [data-testid*="message-feed" i]');
    }
    const searchRoot = scopedList || chatCol;
    const isOutOfColBounds = (el) => {
      if (!colRect || colRect.width < 120 || !el || !el.getBoundingClientRect) return false;
      const r = el.getBoundingClientRect();
      if (r.width === 0 && r.height === 0) return false;
      return r.right < colRect.left - 16 || r.left > colRect.right + 16;
    };
    const isExcluded = (el) => Boolean(
      (composerBar && composerBar.contains(el))
      || (el.closest && el.closest('nav, aside, header, footer, form'))
      || isOutOfColBounds(el)
    );
    const isMessageWrapper = (el) => {
      const tid = (el.getAttribute('data-testid') || '').toLowerCase();
      if (/list|container|scroll|wrapper|feed|history|timestamp|time|date|header|footer|avatar/.test(tid)) return true;
      const nested = el.querySelectorAll('[data-message-author-role], [data-role], [data-testid="message-bubble"], [data-testid="message-text"], article').length;
      return nested > 1;
    };
    const extractCleanText = (rootNode, skipChrome) => {
      if (!rootNode) return '';
      const skipSel = skipChrome
        ? 'nav, aside, header, footer, form, button, script, style, time, svg, noscript, template, [hidden], [aria-hidden="true"]'
        : 'script, style, time, svg, noscript, template, [hidden], [aria-hidden="true"]';
      const blockSel = 'p, div, li, tr, h1, h2, h3, h4, h5, h6, pre, blockquote, article, section';
      const parts = [];
      const seenAnchors = new WeakSet();
      let lastBlk = null;
      let lastRow = null;
      let lastCell = null;
      try {
        const walker = document.createTreeWalker(rootNode, 4);
        let n;
        while ((n = walker.nextNode())) {
          const v = n.nodeValue;
          if (!v || !v.trim()) continue;
          const p = n.parentElement;
          if (!p || (skipChrome && composerBar && composerBar.contains(p)) || (p.closest && p.closest(skipSel))) continue;
          if (skipChrome && isOutOfColBounds(p)) continue;
          const anchor = p.closest ? p.closest('a[href]') : null;
          if (anchor && rootNode.contains(anchor)) {
            const href = (anchor.href || anchor.getAttribute('href') || '').trim();
            if (/^https?:\/\//i.test(href)) {
              if (seenAnchors.has(anchor)) continue;
              seenAnchors.add(anchor);
              const rawLabel = (anchor.innerText || anchor.textContent || '').trim();
              const uniqLines = [];
              for (const ln of rawLabel.split(/\r?\n/)) {
                const s = ln.replace(/\s+/g, ' ').trim();
                if (s && !uniqLines.includes(s)) uniqLines.push(s);
              }
              const label = uniqLines.join(' · ').replace(/[\[\]]/g, '').trim();
              const outToken = (!label || label === href) ? href : ('[' + label + '](' + href + ')');
              const row = p.closest ? p.closest('tr') : null;
              const cell = p.closest ? p.closest('td, th') : null;
              const blk = (p.closest && p.closest(blockSel)) || anchor;
              if (parts.length > 0) {
                if (row && row === lastRow && cell && cell !== lastCell) parts.push(' | ');
                else if (blk !== lastBlk) parts.push('\n');
              }
              parts.push(outToken);
              lastBlk = blk;
              lastRow = row;
              lastCell = cell;
              continue;
            }
          }
          const row = p.closest ? p.closest('tr') : null;
          const cell = p.closest ? p.closest('td, th') : null;
          const blk = (p.closest && p.closest(blockSel)) || p;
          if (parts.length > 0) {
            if (row && row === lastRow && cell && cell !== lastCell) parts.push(' | ');
            else if (blk !== lastBlk) parts.push('\n');
          }
          parts.push(v.trim());
          lastBlk = blk;
          lastRow = row;
          lastCell = cell;
        }
      } catch (_) {}
      return parts.join('').replace(/\n{3,}/g, '\n\n').trim();
    };
    const getNodeText = (el) => {
      if (!el) return '';
      if (el.querySelector && el.querySelector('table, tr, a[href^="http://"], a[href^="https://"]')) {
        return extractCleanText(el, false);
      }
      const t = (el.innerText || '').trim();
      if (t) return t;
      return extractCleanText(el, false);
    };
    const stripTailLite = (raw) => {
      let s = (raw || '').trim();
      for (let k = 0; k < 6; k++) {
        const next = s.replace(/(?:\r?\n|\s|^)(?:\d{1,2}:\d{2}|Muse|Hark|已阅读|已发送|已连接|空闲中|复制|Copy)$/i, '').trim();
        if (next === s) break;
        s = next;
      }
      return s;
    };
    const isOldBaselineText = (t) => {
      const raw = (t || '').trim();
      if (!raw) return true;
      const stripped = stripTailLite(raw);
      const nt = normWs(stripped);
      if (!nt) return true;
      if (job.baselineExact && (job.baselineExact.has(raw) || job.baselineExact.has(stripped))) return true;
      if (job.baselineCleanSet && (job.baselineCleanSet.has(raw) || job.baselineCleanSet.has(stripped))) return true;
      if (job.baselineLines && (job.baselineLines.has(raw) || job.baselineLines.has(stripped))) return true;
      if (nt.length >= 4 && job.baselineMainNorm && job.baselineMainNorm.includes(nt)) return true;
      if (nt.length >= 60 && job.baselineMainNorm) {
        const head48 = nt.slice(0, 48);
        const tail48 = nt.slice(-48);
        if (job.baselineMainNorm.includes(head48) && job.baselineMainNorm.includes(tail48)) return true;
        const tLines = stripped.split(/\r?\n/).map((l) => normWs(l)).filter((l) => l.length >= 12);
        if (tLines.length >= 3) {
          let hits = 0;
          for (const ln of tLines) {
            if (job.baselineMainNorm.includes(ln)) hits++;
          }
          if (hits / tLines.length >= 0.7) return true;
        }
      }
      if (nt.length >= 24 && Array.isArray(job.baselineBlockNorms)) {
        for (const b of job.baselineBlockNorms) {
          if (b.includes(nt) || (nt.includes(b) && b.length >= nt.length * 0.75)) return true;
        }
      }
      return false;
    };
    const isBaselineNode = (el) => Boolean(el && job.baselineDomEls && job.baselineDomEls.has(el));
    const isAfterLastBaseline = (el) => Boolean(
      el
      && job.lastBaselineEl
      && job.lastBaselineEl.isConnected
      && el !== job.lastBaselineEl
      && !el.contains(job.lastBaselineEl)
      && !job.lastBaselineEl.contains(el)
      && (job.lastBaselineEl.compareDocumentPosition(el) & 4)
    );

    const adapterAsst = Array.isArray(adapter.assistantMessageSelectors) ? adapter.assistantMessageSelectors.filter(Boolean) : [];
    const baseMsgSelector = '[data-message-author-role], [data-role], [data-testid="message-bubble"], [data-testid="message-text"], [data-testid*="assistant" i], [data-testid*="response" i], [data-testid*="turn" i], article, [class*="markdown" i], [class*="prose" i]';
    const allNodesSelector = adapterAsst.length ? adapterAsst.join(', ') + ', ' + baseMsgSelector : baseMsgSelector;
    let rawNodeList = [];
    try { rawNodeList = Array.from(searchRoot.querySelectorAll(allNodesSelector)); } catch (_) { rawNodeList = Array.from(searchRoot.querySelectorAll(baseMsgSelector)); }
    const allNodes = rawNodeList.filter((el) => !isExcluded(el) && !isMessageWrapper(el) && isVisibleEl(el, 20, 12));

    const fullMain = extractCleanText(searchRoot, true);
    const endMarker = '（请直接回答「当前问题」，不要复述上方方括号标题）';
    const markerIdx = fullMain.lastIndexOf(endMarker);
    const needleIdx = job.promptNeedle ? fullMain.lastIndexOf(job.promptNeedle) : -1;
    const curMarkerCount = fullMain ? (fullMain.split(endMarker).length - 1) : 0;
    const curNeedleCount = (fullMain && job.promptNeedle) ? (fullMain.split(job.promptNeedle).length - 1) : 0;
    const curHeadCount = (fullMain && job.promptHead) ? (fullMain.split(job.promptHead).length - 1) : 0;
    const hasNewMarker = curMarkerCount > (job.baselineMarkerCount || 0);
    const hasNewNeedle = curNeedleCount > (job.baselineNeedleCount || 0);
    const hasNewHead = curHeadCount > (job.baselineHeadCount || 0);
    const hasNewUserTurn = hasNewMarker || hasNewNeedle || hasNewHead;

    let userIdx = -1;
    const needleFull = job.promptNeedle || '';
    const needlePrefix = needleFull.length > 24 ? needleFull.slice(0, 24) : needleFull;
    const headFull = job.promptHead || '';
    const headPrefix = headFull.length > 24 ? headFull.slice(0, 24) : headFull;
    const matchesPromptSig = (txt) => Boolean(
      txt && (
        (needleFull && txt.includes(needleFull))
        || (needlePrefix.length >= 6 && txt.includes(needlePrefix))
        || (headFull && txt.includes(headFull))
        || (headPrefix.length >= 8 && txt.includes(headPrefix))
      )
    );
    if (needlePrefix || headPrefix || hasNewMarker) {
      for (let i = allNodes.length - 1; i >= 0; i--) {
        const el = allNodes[i];
        const rawT = getNodeText(el);
        if (!rawT) continue;
        if (isBaselineNode(el) && (!hasNewUserTurn || isOldBaselineText(rawT))) continue;
        if (matchesPromptSig(rawT) || (hasNewMarker && !isBaselineNode(el) && rawT.includes(endMarker))) {
          userIdx = i;
          break;
        }
      }
    }
    let userAnchorEl = userIdx >= 0 ? allNodes[userIdx] : null;
    if (!userAnchorEl && (needlePrefix || headPrefix || hasNewMarker)) {
      try {
        const walker = document.createTreeWalker(searchRoot, 4);
        let tNode;
        while ((tNode = walker.nextNode())) {
          const p = tNode.parentElement;
          if (!p || isExcluded(p)) continue;
          const v = (tNode.nodeValue || '').trim();
          if (!v) continue;
          if (isBaselineNode(p) && (!hasNewUserTurn || isOldBaselineText(v))) continue;
          if (matchesPromptSig(v) || (hasNewMarker && !isBaselineNode(p) && v.includes(endMarker))) {
            userAnchorEl = p;
          }
        }
      } catch (_) {}
    }

    let userTurnBox = userAnchorEl;
    if (userTurnBox) {
      const trivialSiblingRe = /^(?:\d{1,2}:\d{2}|👍|❤️|😂|🎉|复制|编辑|重试|Copy|Edit|Retry|已发送|已读)$/i;
      let cur = userTurnBox.parentElement;
      while (cur && cur !== searchRoot && cur !== chatCol && cur !== document.body) {
        if (composerBar && cur.contains(composerBar)) break;
        if (job.lastBaselineEl && job.lastBaselineEl.isConnected && cur.contains(job.lastBaselineEl)) break;
        const ct = (cur.innerText || '').trim();
        if (ct.length > promptNorm.length + 120) break;
        let hasAssistantSibling = false;
        let seenBranch = false;
        for (const ch of cur.children) {
          if (ch === userTurnBox || ch.contains(userTurnBox)) {
            seenBranch = true;
            continue;
          }
          if (seenBranch) {
            const st = (ch.innerText || '').trim();
            if (st && !trivialSiblingRe.test(st)) {
              hasAssistantSibling = true;
              break;
            }
          }
        }
        if (hasAssistantSibling) break;
        userTurnBox = cur;
        cur = cur.parentElement;
      }
    }

    const extractAfterUserTurn = (rootNode, turnBox) => {
      if (!rootNode || !turnBox) return { text: '', hasFreshDom: false };
      const skipSel = 'nav, aside, header, footer, form, button, script, style, time, svg, noscript, template, [hidden], [aria-hidden="true"]';
      const blockSel = 'p, div, li, tr, h1, h2, h3, h4, h5, h6, pre, blockquote, article, section';
      const parts = [];
      let hasFreshDom = false;
      let lastBlk = null;
      let lastRow = null;
      let lastCell = null;
      try {
        const walker = document.createTreeWalker(rootNode, 4);
        let n;
        while ((n = walker.nextNode())) {
          const v = n.nodeValue;
          if (!v || !v.trim()) continue;
          const p = n.parentElement;
          if (!p || (composerBar && composerBar.contains(p)) || (p.closest && p.closest(skipSel))) continue;
          if (turnBox === p || turnBox.contains(p) || (turnBox.compareDocumentPosition(p) & 4) === 0) continue;
          if (isBaselineNode(p) && job.lastBaselineEl && job.lastBaselineEl.isConnected && (job.lastBaselineEl.compareDocumentPosition(p) & 4) === 0) continue;
          if (isOutOfColBounds(p) || !isVisibleEl(p, 1, 1)) continue;
          if (!isBaselineNode(p)) hasFreshDom = true;
          const row = p.closest ? p.closest('tr') : null;
          const cell = p.closest ? p.closest('td, th') : null;
          const blk = (p.closest && p.closest(blockSel)) || p;
          if (parts.length > 0) {
            if (row && row === lastRow && cell && cell !== lastCell) parts.push(' | ');
            else if (blk !== lastBlk) parts.push('\n');
          }
          parts.push(v.trim());
          lastBlk = blk;
          lastRow = row;
          lastCell = cell;
        }
      } catch (_) {}
      return { text: parts.join('').replace(/\n{3,}/g, '\n\n').trim(), hasFreshDom };
    };

    const isBeforeUserAnchor = (el) => {
      const ref = userTurnBox || userAnchorEl;
      if (!ref || !el) return false;
      if (el === ref || el.contains(ref) || ref.contains(el)) return true;
      return (ref.compareDocumentPosition(el) & 4) === 0;
    };

    const sentIntoDom = Boolean(userTurnBox) || userIdx >= 0 || hasNewUserTurn || allNodes.length > (job.baselineCount || 0);
    const stillUnsent = !sentIntoDom && composerVal.length >= Math.min(20, promptNorm.length) && composerVal === promptNorm;

    const now = Date.now();
    const isAsyncAgent = Boolean(adapter.asyncAgent);
    const netState = window.__maamNet;
    const apiPats = Array.isArray(adapter.chatApiPatterns)
      ? adapter.chatApiPatterns.map((p) => String(p || '').toLowerCase()).filter(Boolean)
      : [];
    const netEntries = (netState && Array.isArray(netState.entries))
      ? netState.entries.filter((e) => e && e.id > (job.netStartSeq || 0))
      : [];
    const relevantNet = netEntries.filter((e) => {
      const u = (e.url || '').toLowerCase();
      const patMatch = apiPats.length ? apiPats.some((p) => u.includes(p)) : false;
      return e.method === 'POST' || e.isStream || patMatch;
    });
    const poolNet = relevantNet.filter((e) => e.method === 'POST' || e.isStream);
    const activePostStream = poolNet.some((e) => (e.method === 'POST' || (e.isStream && !isAsyncAgent)) && !e.done && (now - (e.updatedAt || e.startedAt || 0)) < 12000);
    const activePushStream = !isAsyncAgent && Boolean(netState && ((netState.wsLastAt > (job.netStartAt || 0) && now - netState.wsLastAt < 4000) || (netState.esLastAt > (job.netStartAt || 0) && now - netState.esLastAt < 4000)));
    const netGenerating = activePostStream || activePushStream;

    let candidateText = '';
    if (!stillUnsent) {
      const confirmedNewTurn = Boolean(userTurnBox) && (!isBaselineNode(userTurnBox) || hasNewUserTurn);
      if (confirmedNewTurn) {
        const afterRes = extractAfterUserTurn(searchRoot, userTurnBox);
        const afterDom = cleanChrome(afterRes.text);
        if (afterDom && !isSameAsPrompt(afterDom)) {
          if (!isOldBaselineText(afterDom) || (afterRes.hasFreshDom && afterDom.length <= 80)) {
            candidateText = afterDom;
          }
        }
      }

      if (!candidateText && (confirmedNewTurn || hasNewUserTurn || allNodes.length > (job.baselineCount || 0))) {
        const baseAsstSelector = '[data-message-author-role="assistant"], [data-role="assistant"], [data-testid*="assistant" i]';
        const assistantSelector = adapterAsst.length ? adapterAsst.join(', ') + ', ' + baseAsstSelector : baseAsstSelector;
        let rawAsstNodes = [];
        try { rawAsstNodes = Array.from(searchRoot.querySelectorAll(assistantSelector)); } catch (_) { rawAsstNodes = Array.from(searchRoot.querySelectorAll(baseAsstSelector)); }
        const assistantNodes = rawAsstNodes.filter((el) => !isExcluded(el) && !isMessageWrapper(el) && isVisibleEl(el, 20, 12));
        const collectedAsst = [];
        for (let i = 0; i < assistantNodes.length; i++) {
          const node = assistantNodes[i];
          if (isBeforeUserAnchor(node)) continue;
          if (job.baselineEls && job.baselineEls.has(node)) continue;
          if (isBaselineNode(node) && isOldBaselineText(cleanChrome(getNodeText(node)))) continue;
          if (!userTurnBox && job.lastBaselineEl && job.lastBaselineEl.isConnected && !isAfterLastBaseline(node)) continue;
          if (assistantNodes.some((other) => other !== node && other.contains(node))) continue;
          const t = cleanChrome(getNodeText(node));
          if (!t || isSameAsPrompt(t)) continue;
          const allowShortRepeat = confirmedNewTurn && !isBaselineNode(node) && t.length <= 80;
          if (!allowShortRepeat && isOldBaselineText(t)) continue;
          collectedAsst.push(t);
        }
        if (collectedAsst.length > 0) {
          candidateText = userTurnBox ? collectedAsst.join('\n\n') : collectedAsst[collectedAsst.length - 1];
        }
      }

      if (!candidateText && !userTurnBox && (hasNewUserTurn || allNodes.length > (job.baselineCount || 0))) {
        for (let i = allNodes.length - 1; i >= 0; i--) {
          if (i < (job.baselineCount || 0)) continue;
          const el = allNodes[i];
          if (job.baselineEls && job.baselineEls.has(el)) continue;
          if (isBaselineNode(el)) continue;
          if (job.lastBaselineEl && job.lastBaselineEl.isConnected && !isAfterLastBaseline(el)) continue;
          if (el.getAttribute('data-message-author-role') === 'user' || el.getAttribute('data-role') === 'user') continue;
          const rawElText = getNodeText(el);
          if (!rawElText || matchesPromptSig(rawElText)) continue;
          if (job.baselineSet && job.baselineSet.has(rawElText.slice(0, 220))) continue;
          let t = rawElText;
          if (t.startsWith(promptNorm)) t = t.slice(promptNorm.length).trim();
          t = cleanChrome(t);
          if (!t || isSameAsPrompt(t) || isOldBaselineText(t)) continue;
          candidateText = t;
          break;
        }
      }

      if (!candidateText) {
        let sliceStart = -1;
        if (hasNewMarker && markerIdx >= 0) {
          sliceStart = markerIdx + endMarker.length;
        } else if (hasNewNeedle && needleIdx >= 0) {
          sliceStart = needleIdx + job.promptNeedle.length;
        }
        if (sliceStart >= 0) {
          const after = cleanChrome(fullMain.slice(sliceStart));
          if (after && !isSameAsPrompt(after) && !isOldBaselineText(after)) candidateText = after;
        }
      }

      if (!candidateText) {
        for (let i = poolNet.length - 1; i >= 0; i--) {
          const nt = cleanChrome((poolNet[i].text || '').trim());
          if (nt && !isSameAsPrompt(nt) && !isOldBaselineText(nt)) {
            candidateText = nt;
            break;
          }
        }
        if (!candidateText && netState && netState.esLastAt > (job.netStartAt || 0) && netState.esText) {
          const est = cleanChrome(netState.esText);
          if (est && !isSameAsPrompt(est) && !isOldBaselineText(est)) candidateText = est;
        }
      }
    }

    const cleanupJob = () => {
      if (job && job.observer) {
        try { job.observer.disconnect(); } catch (_) {}
      }
      delete window.__maamGroupJobs[jobId];
    };

    if (statusBusy) {
      domGenerating = true;
    }
    const isGenerating = domGenerating || netGenerating;

    if (candidateText && candidateText !== job.lastText) {
      job.lastText = candidateText;
      job.lastChangedAt = now;
    }

    const stableMs = now - (job.lastChangedAt || job.startedAt);
    const elapsedMs = now - job.startedAt;
    const recentDomMut = Boolean(job.lastDomMutAt && (now - job.lastDomMutAt) < (isAsyncAgent ? 2500 : 1200));
    const effectiveGenerating = isGenerating || recentDomMut;

    if (job.lastText) {
      const trimmedLines = job.lastText.trim().split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      const lastLine = trimmedLines.length ? trimmedLines[trimmedLines.length - 1] : '';
      const looksIncomplete =
        (job.lastText.length < 24 && !/[。！？.!?]$/.test(job.lastText))
        || /(?:[:：\-—*•]|^(?:#{1,6}\s+|\d+[.、]\s*)[^\n。！？.!?]{1,28})$/.test(lastLine);
      const neededStableMs = isAsyncAgent
        ? (looksIncomplete ? 9000 : (job.lastText.length < 40 ? 6000 : 4500))
        : (looksIncomplete ? 3600 : (job.lastText.length < 24 ? 1800 : 1400));
      const quietFallbackMs = Math.max(neededStableMs + 1500, isAsyncAgent ? 7500 : 4200);
      const noDomFallbackMs = Math.max(neededStableMs + 2000, isAsyncAgent ? 9000 : 4800);
      const hardStableCapMs = isAsyncAgent ? 30000 : 22000;
      if (
        (!effectiveGenerating && stableMs >= neededStableMs)
        || (!isGenerating && stableMs >= quietFallbackMs)
        || (!domGenerating && !recentDomMut && stableMs >= noDomFallbackMs)
        || stableMs >= hardStableCapMs
      ) {
        cleanupJob();
        return JSON.stringify({ state: 'done', text: job.lastText });
      }
      return JSON.stringify({ state: 'streaming', text: job.lastText, transient: false });
    }

    const okPost = [...relevantNet].reverse().find((e) => e.method === 'POST' && e.status >= 200 && e.status < 300);
    const fatalChatNet = [...relevantNet].reverse().find((e) => e.status === 401 || e.status === 403 || e.status === 429 || (e.method === 'POST' && e.status >= 400));
    if (!isGenerating && fatalChatNet && (now - (fatalChatNet.updatedAt || fatalChatNet.startedAt)) >= 2500) {
      cleanupJob();
      const msg = (fatalChatNet.status === 401 || fatalChatNet.status === 403)
        ? ('目标站点鉴权失效（HTTP ' + fatalChatNet.status + '），请前往该账号页面重新登录')
        : fatalChatNet.status === 429
          ? '触发目标站点限流（HTTP 429），请稍后点击重试'
          : ('目标接口报错（HTTP ' + fatalChatNet.status + (fatalChatNet.errorSnippet ? '：' + fatalChatNet.errorSnippet : '') + '）');
      return JSON.stringify({ state: 'error', text: '', error: msg });
    }

    const stuckStillSending = Boolean(progressText && progressText.includes('仍在发送中') && elapsedMs >= 15000);
    if (stuckStillSending) {
      cleanupJob();
      return JSON.stringify({ state: 'stalled_retry', text: '' });
    }

    const bodyHead = ((document.body && document.body.innerText) || '').slice(0, 900);
    const isWarmingUp = /(?:正在预热|预热中|正在连接|连接中|重连中|正在启动|初始化中|Warming up|Connecting|Reconnecting|Starting)/i.test(bodyHead);
    const detectDisabledSendBtn = () => {
      if (!activeComposer) return false;
      const scopes = [];
      const form = activeComposer.closest && activeComposer.closest('form');
      if (form) scopes.push(form);
      if (composerBar && !scopes.includes(composerBar)) scopes.push(composerBar);
      let cur = activeComposer.parentElement;
      for (let d = 0; cur && d < 5; d++) {
        if (!scopes.includes(cur)) scopes.push(cur);
        cur = cur.parentElement;
      }
      const isDisabledMatched = (b) => {
        if (!b || !b.isConnected) return false;
        if (!b.disabled && b.getAttribute('aria-disabled') !== 'true') return false;
        const label = ((b.getAttribute('aria-label') || '') + ' ' + (b.getAttribute('title') || '') + ' ' + (b.getAttribute('data-testid') || '') + ' ' + (b.innerText || '')).trim().toLowerCase();
        if (/stop|停止|attach|upload|voice|mic|record|menu|上传|附件|附加|语音|录音|听写|dictat|模型/.test(label)) return false;
        return true;
      };
      const adapterSendSels = Array.isArray(adapter.sendButtonSelectors) ? adapter.sendButtonSelectors : [];
      for (const sel of adapterSendSels) {
        if (!sel) continue;
        for (const scope of scopes) {
          try {
            for (const b of scope.querySelectorAll(sel)) {
              if (isDisabledMatched(b)) return true;
            }
          } catch (_) {}
        }
      }
      for (const scope of scopes) {
        for (const b of scope.querySelectorAll('button, [role="button"]')) {
          if (!isDisabledMatched(b)) continue;
          const label = ((b.getAttribute('aria-label') || '') + ' ' + (b.getAttribute('title') || '') + ' ' + (b.getAttribute('data-testid') || '') + ' ' + (b.innerText || '')).trim().toLowerCase();
          if (b.getAttribute('type') === 'submit' || /send|submit|发送|提交|提问/.test(label)) return true;
        }
      }
      return false;
    };
    const hasDisabledSendBtn = stillUnsent && detectDisabledSendBtn();

    if (
      stillUnsent
      && activeComposer
      && !isGenerating
      && !okPost
      && !relevantNet.some((e) => e.method === 'POST')
      && (now - (job.lastResubmitAt || job.startedAt)) >= 2500
      && (job.resubmitCount || 0) < 12
    ) {
      const findRetrySendBtn = () => {
        const scopes = [];
        const form = activeComposer.closest && activeComposer.closest('form');
        if (form) scopes.push(form);
        if (composerBar && !scopes.includes(composerBar)) scopes.push(composerBar);
        let cur = activeComposer.parentElement;
        for (let d = 0; cur && d < 5; d++) {
          if (!scopes.includes(cur)) scopes.push(cur);
          cur = cur.parentElement;
        }
        const isReadySend = (b) => {
          if (!isInteractiveBtn(b)) return false;
          const label = ((b.getAttribute('aria-label') || '') + ' ' + (b.getAttribute('title') || '') + ' ' + (b.getAttribute('data-testid') || '') + ' ' + (b.innerText || '')).trim().toLowerCase();
          if (/stop|停止|attach|upload|voice|mic|record|menu|上传|附件|附加|语音|录音|听写|dictat|模型/.test(label)) return false;
          return true;
        };
        const adapterSendSels = Array.isArray(adapter.sendButtonSelectors) ? adapter.sendButtonSelectors : [];
        for (const sel of adapterSendSels) {
          if (!sel) continue;
          for (const scope of scopes) {
            try {
              for (const b of scope.querySelectorAll(sel)) {
                if (isReadySend(b)) return b;
              }
            } catch (_) {}
          }
        }
        for (const scope of scopes) {
          for (const b of scope.querySelectorAll('button, [role="button"]')) {
            if (!isReadySend(b)) continue;
            const label = ((b.getAttribute('aria-label') || '') + ' ' + (b.getAttribute('title') || '') + ' ' + (b.getAttribute('data-testid') || '') + ' ' + (b.innerText || '')).trim().toLowerCase();
            if (b.getAttribute('type') === 'submit' || /send|submit|发送|提交|提问/.test(label)) return b;
          }
        }
        if (composerBar) {
          const svgBtns = Array.from(composerBar.querySelectorAll('button, [role="button"]')).filter((b) => {
            if (!isReadySend(b)) return false;
            const label = ((b.getAttribute('aria-label') || '') + ' ' + (b.getAttribute('title') || '') + ' ' + (b.getAttribute('data-testid') || '') + ' ' + (b.innerText || '')).trim().toLowerCase();
            if (/plus|add|新建|历史/.test(label)) return false;
            return Boolean(b.querySelector('svg'));
          });
          if (svgBtns.length > 0) return svgBtns[svgBtns.length - 1];
        }
        return null;
      };

      const retryBtn = findRetrySendBtn();
      if (retryBtn) {
        try {
          activeComposer.focus();
          retryBtn.click();
        } catch (_) {}
      } else if (((job.resubmitCount || 0) % 2 === 0) && (activeComposer.tagName === 'TEXTAREA' || activeComposer.tagName === 'INPUT')) {
        try {
          const curVal = activeComposer.value || '';
          const tracker = activeComposer._valueTracker;
          if (tracker && typeof tracker.setValue === 'function') {
            try { tracker.setValue(''); } catch (_) {}
          }
          const proto = activeComposer.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
          const desc = Object.getOwnPropertyDescriptor(proto, 'value');
          if (desc && typeof desc.set === 'function') {
            desc.set.call(activeComposer, curVal);
          }
          try {
            activeComposer.dispatchEvent(new InputEvent('input', { bubbles: true, cancelable: true, inputType: 'insertText', data: curVal }));
          } catch (_) {}
          activeComposer.dispatchEvent(new Event('input', { bubbles: true }));
          activeComposer.dispatchEvent(new Event('change', { bubbles: true }));
          setTimeout(() => {
            try {
              const unlockedBtn = findRetrySendBtn();
              if (unlockedBtn) {
                activeComposer.focus();
                unlockedBtn.click();
              }
            } catch (_) {}
          }, 120);
        } catch (_) {}
      } else {
        try {
          activeComposer.focus();
          ['keydown', 'keypress', 'keyup'].forEach((evType) => {
            activeComposer.dispatchEvent(new KeyboardEvent(evType, {
              key: 'Enter',
              code: 'Enter',
              keyCode: 13,
              which: 13,
              bubbles: true,
              cancelable: true,
            }));
          });
        } catch (_) {}
      }
      job.lastResubmitAt = now;
      job.resubmitCount = (job.resubmitCount || 0) + 1;
      if (!progressText) {
        progressText = isWarmingUp ? '等待页面预热连接后自动发送…' : '等待页面就绪，正在重试发送…';
      }
    }

    if (isAsyncAgent && !job.lastText && !progressText && sentIntoDom && elapsedMs >= 7000) {
      progressText = okPost
        ? ('服务端已接收（HTTP ' + okPost.status + '），等待异步回复…')
        : '消息已发出，等待服务端响应…';
    }

    const timedOut = stillUnsent
      ? (elapsedMs >= (isAsyncAgent ? ((isWarmingUp || hasDisabledSendBtn) ? 55000 : 35000) : 20000))
      : isAsyncAgent
        ? (elapsedMs >= 95000)
        : (!isGenerating && elapsedMs >= 65000);
    if (timedOut) {
      cleanupJob();
      const waitedSec = Math.round(elapsedMs / 1000);
      const msg = stillUnsent
        ? '消息已填入但未能自动触发发送，请前往该账号页面检查输入框'
        : okPost
          ? ('服务端已接收消息（HTTP ' + okPost.status + '，已等待 ' + waitedSec + ' 秒），但未返回回复（可能服务端静默跳过或长连接中断），可前往查看或手动重试')
          : (!sentIntoDom && !relevantNet.some((e) => e.method === 'POST'))
            ? '未检测到发送请求发出，请检查该账号登录或网络状态后重试'
            : ('发送后未检测到新回复（已等待 ' + waitedSec + ' 秒），可前往查看或手动重试');
      return JSON.stringify({ state: 'error', text: '', error: msg });
    }

    return JSON.stringify({ state: 'streaming', text: progressText, transient: Boolean(progressText) });
  } catch (err) {
    return JSON.stringify({ state: 'error', text: '', error: String(err) });
  }
})()"#
    .replace("__ADAPTER__", &adapter_json)
    .replace("__JOB_ID__", &job_json)
}

#[cfg(desktop)]
fn build_group_sync_latest_js(adapter: &SiteAdapterConfig, raw_user_content: &str) -> String {
  let adapter_json = serde_json::to_string(adapter).unwrap_or_else(|_| "{}".to_string());
  let query_json = serde_json::to_string(raw_user_content).unwrap_or_else(|_| "\"\"".to_string());
  r#"(() => {
  try {
    const adapter = __ADAPTER__;
    const rawUserContent = __QUERY__;
    const endMarker = '（请直接回答「当前问题」，不要复述上方方括号标题）';

    const isVisibleEl = (el, minW = 16, minH = 12) => {
      if (!el || !el.isConnected) return false;
      const r = el.getBoundingClientRect();
      if (r.width < minW || r.height < minH) return false;
      let cur = el;
      for (let d = 0; cur && cur.nodeType === 1 && d < 8; d++) {
        try {
          const st = getComputedStyle(cur);
          if (st.display === 'none' || st.visibility === 'hidden') return false;
          const op = parseFloat(st.opacity);
          if (!Number.isNaN(op) && op < 0.05) return false;
        } catch (_) {}
        cur = cur.parentElement;
      }
      return true;
    };

    const resolveActiveComposer = () => {
      const compSels = Array.isArray(adapter.composerSelectors) ? adapter.composerSelectors : [];
      for (const sel of compSels) {
        if (!sel) continue;
        try {
          const list = Array.from(document.querySelectorAll(sel)).filter((el) => isVisibleEl(el, 80, 16));
          if (list.length > 0) {
            list.sort((a, b) => b.getBoundingClientRect().bottom - a.getBoundingClientRect().bottom);
            return list[0];
          }
        } catch (_) {}
      }
      const fallback = Array.from(document.querySelectorAll('textarea, [contenteditable="true"], [role="textbox"]'))
        .filter((el) => isVisibleEl(el, 100, 16));
      fallback.sort((a, b) => b.getBoundingClientRect().bottom - a.getBoundingClientRect().bottom);
      return fallback[0] || null;
    };
    const resolveChatColumn = (comp) => {
      const winH = window.innerHeight || document.documentElement.clientHeight || 800;
      if (comp && comp.isConnected) {
        let cur = comp.parentElement;
        while (cur && cur !== document.body && cur !== document.documentElement) {
          const r = cur.getBoundingClientRect();
          if (r.height >= winH * 0.5 && r.width >= 220) {
            return cur;
          }
          cur = cur.parentElement;
        }
      }
      return document.querySelector('main, [role="main"]') || document.body;
    };
    const resolveComposerBar = (comp, col) => {
      const winH = window.innerHeight || document.documentElement.clientHeight || 800;
      if (!comp || !comp.isConnected) return null;
      let bar = comp;
      let cur = comp.parentElement;
      while (cur && cur !== col && cur !== document.body) {
        const r = cur.getBoundingClientRect();
        if (r.height >= winH * 0.36) break;
        bar = cur;
        cur = cur.parentElement;
      }
      return bar;
    };

    const activeComposer = resolveActiveComposer();
    const chatCol = resolveChatColumn(activeComposer);
    const composerBar = resolveComposerBar(activeComposer, chatCol);
    const colRect = (chatCol && chatCol !== document.body) ? chatCol.getBoundingClientRect() : null;

    let scopedList = null;
    const adapterListSels = Array.isArray(adapter.messageListSelectors) ? adapter.messageListSelectors : [];
    for (const sel of adapterListSels) {
      if (!sel || sel === 'main') continue;
      try {
        const el = chatCol.querySelector(sel);
        if (el && el.getBoundingClientRect().height > 10) { scopedList = el; break; }
      } catch (_) {}
    }
    if (!scopedList) {
      scopedList = chatCol.querySelector('[data-testid="message-list"], [data-testid*="chat-messages" i], [data-testid*="message-feed" i]');
    }
    const searchRoot = scopedList || chatCol;
    const isOutOfColBounds = (el) => {
      if (!colRect || colRect.width < 120 || !el || !el.getBoundingClientRect) return false;
      const r = el.getBoundingClientRect();
      if (r.width === 0 && r.height === 0) return false;
      return r.right < colRect.left - 16 || r.left > colRect.right + 16;
    };
    const isExcluded = (el) => Boolean(
      (composerBar && composerBar.contains(el))
      || (el.closest && el.closest('nav, aside, header, footer, form'))
      || isOutOfColBounds(el)
    );
    const isMessageWrapper = (el) => {
      const tid = (el.getAttribute('data-testid') || '').toLowerCase();
      if (/list|container|scroll|wrapper|feed|history|timestamp|time|date|header|footer|avatar/.test(tid)) return true;
      const nested = el.querySelectorAll('[data-message-author-role], [data-role], [data-testid="message-bubble"], [data-testid="message-text"], article').length;
      return nested > 1;
    };
    const extractCleanText = (rootNode, skipChrome) => {
      if (!rootNode) return '';
      const skipSel = skipChrome
        ? 'nav, aside, header, footer, form, button, script, style, time, svg, noscript, template, [hidden], [aria-hidden="true"]'
        : 'script, style, time, svg, noscript, template, [hidden], [aria-hidden="true"]';
      const blockSel = 'p, div, li, tr, h1, h2, h3, h4, h5, h6, pre, blockquote, article, section';
      const parts = [];
      const seenAnchors = new WeakSet();
      let lastBlk = null;
      let lastRow = null;
      let lastCell = null;
      try {
        const walker = document.createTreeWalker(rootNode, 4);
        let n;
        while ((n = walker.nextNode())) {
          const v = n.nodeValue;
          if (!v || !v.trim()) continue;
          const p = n.parentElement;
          if (!p || (skipChrome && composerBar && composerBar.contains(p)) || (p.closest && p.closest(skipSel))) continue;
          if (skipChrome && isOutOfColBounds(p)) continue;
          const anchor = p.closest ? p.closest('a[href]') : null;
          if (anchor && rootNode.contains(anchor)) {
            const href = (anchor.href || anchor.getAttribute('href') || '').trim();
            if (/^https?:\/\//i.test(href)) {
              if (seenAnchors.has(anchor)) continue;
              seenAnchors.add(anchor);
              const rawLabel = (anchor.innerText || anchor.textContent || '').trim();
              const uniqLines = [];
              for (const ln of rawLabel.split(/\r?\n/)) {
                const s = ln.replace(/\s+/g, ' ').trim();
                if (s && !uniqLines.includes(s)) uniqLines.push(s);
              }
              const label = uniqLines.join(' · ').replace(/[\[\]]/g, '').trim();
              const outToken = (!label || label === href) ? href : ('[' + label + '](' + href + ')');
              const row = p.closest ? p.closest('tr') : null;
              const cell = p.closest ? p.closest('td, th') : null;
              const blk = (p.closest && p.closest(blockSel)) || anchor;
              if (parts.length > 0) {
                if (row && row === lastRow && cell && cell !== lastCell) parts.push(' | ');
                else if (blk !== lastBlk) parts.push('\n');
              }
              parts.push(outToken);
              lastBlk = blk;
              lastRow = row;
              lastCell = cell;
              continue;
            }
          }
          const row = p.closest ? p.closest('tr') : null;
          const cell = p.closest ? p.closest('td, th') : null;
          const blk = (p.closest && p.closest(blockSel)) || p;
          if (parts.length > 0) {
            if (row && row === lastRow && cell && cell !== lastCell) parts.push(' | ');
            else if (blk !== lastBlk) parts.push('\n');
          }
          parts.push(v.trim());
          lastBlk = blk;
          lastRow = row;
          lastCell = cell;
        }
      } catch (_) {}
      return parts.join('').replace(/\n{3,}/g, '\n\n').trim();
    };
    const getNodeText = (el) => {
      if (!el) return '';
      if (el.querySelector && el.querySelector('table, tr, a[href^="http://"], a[href^="https://"]')) {
        return extractCleanText(el, false);
      }
      const t = (el.innerText || '').trim();
      if (t) return t;
      return extractCleanText(el, false);
    };

    const extraWords = Array.isArray(adapter.transientStatusWords)
      ? adapter.transientStatusWords.map((w) => String(w || '').trim()).filter(Boolean)
      : [];
    const isIdleOnlyStatus = (s) => /^(?:(?:Muse|Hark|空闲中|已连接|已阅读|消息|Idle|Connected)[….\s]*)+$/i.test((s || '').trim());
    const isTransientStatusText = (s) => {
      const t = (s || '').trim();
      if (!t) return false;
      if (extraWords.some((w) => t === w || t === ('Muse\n' + w) || t === ('Hark\n' + w))) {
        return true;
      }
      return /^(?:(?:Muse|Hark)[ \t\r\n]+(?:正在[\u4e00-\u9fa5]{1,10}|[\u4e00-\u9fa5]{1,8}中|已连接|已阅读|消息|Thinking|Warming\s*up|Sending|Working|Searching|Researching|Replying|Retrieving|Loading|Idle|Connected)[….\s]*|(?:Muse|Hark)[ \t\r\n]*|(?:正在预热|预热中|空闲中|已连接|连接中|正在连接|仍在发送中|发送中|努力工作中|工作中|努力思考中|正在思考|思考中|正在搜索|正在搜索网页|正在联网搜索|搜索中|正在检索|检索中|正在回复|回复中|正在分析|分析中|正在查询|查询中|正在处理|处理中|正在生成|生成中|正在准备|准备中|加载中|待命中|已阅读|消息|Thinking|Warming\s*up|Sending|Working|Searching|Researching|Replying|Retrieving|Loading|Idle|Connected)[….\s]*)+$/i.test(t);
    };
    const isTransientProgressOnly = (txt) => {
      const s = (txt || '').trim();
      if (!s) return false;
      if (isTransientStatusText(s)) return !isIdleOnlyStatus(s);
      const lines = s.split(/\r?\n/).map((l) => l.trim().replace(/[。….\s]+$/g, '')).filter(Boolean);
      if (lines.length === 0 || lines.length > 3 || s.length > 100) return false;
      return lines.every((l) =>
        /^(?:Muse|Hark|ChatGPT|Claude|Gemini|DeepSeek)$/i.test(l)
        || /^(?:正在|努力|准备|开始)[^\n。！？!?]{1,32}$/.test(l)
        || /^[\u4e00-\u9fa5A-Za-z0-9 _\-]{1,18}中$/.test(l)
        || /^(?:正在|努力|开始)?(?:搜索|联网搜索|检索|查询|思考|深度思考|分析|阅读|读取|读入|解析|打开|下载|提取|整合|合并|修订|完善|优化|确认|等待|接收|获取|拉取|同步|写入|保存|浏览|整理|生成|处理|准备|加载|连接|预热|调用|执行|工作|研究|检查|审阅|评审|核对|评估|起草|撰写|编写|规划|制定|综合|汇总|梳理|对比|查看|构思|草拟|校验|复核|总结)[^\n。！？!?]{0,30}$/.test(l)
        || /^(?:已(?:搜索|阅读|读取|检索|解析|接收|获取|加载|打开|提取|合并|整合|浏览|思考|检查|审阅|核对)[^\n。！？!?]{0,24})$/.test(l)
        || /^(?:Searching|Researching|Thinking|Analyzing|Reading|Browsing|Generating|Loading|Fetching|Parsing|Opening|Merging|Synthesizing|Processing|Preparing|Running|Calling|Executing|Working|Warming\s*up|Sending|Retrieving|Checking|Reviewing|Drafting|Writing|Planning|Summarizing|Verifying|Evaluating)\b[^\n.!?]{0,70}$/i.test(l)
      );
    };
    const escRe = (v) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const cleanChrome = (txt) => {
      let s = (txt || '')
        .replace(/(\r?\n\s*(复制|Copy|Copy code|Regenerate|重新生成|重试|Retry|Share|分享|Edit|编辑|Like|Dislike)\s*)+$/gi, '')
        .trim();
      if (isTransientProgressOnly(s) || isTransientStatusText(s)) return '';
      const leadStatusRe = /^(?:(?:Muse|Hark)\s*\r?\n+|(?:正在预热|预热中|空闲中|仍在发送中|发送中|正在搜索网页|正在联网搜索|正在搜索|搜索中|正在思考|思考中|读取中|解析中|处理中|生成中|正在[^\r\n。！？!?]{1,28}[。….]?|已(?:搜索|阅读|读取|检索|解析)[^\r\n]{0,20}[。….]?|Thinking[.\s]*|Searching[.\s]*|Reading[.\s]*|Thought for \d+s?)\s*\r?\n+)+/i;
      s = s.replace(leadStatusRe, '').trim();
      const leadSpeakerRe = /^(?:(?:Gemini|ChatGPT|Claude|DeepSeek|Grok|Kimi)\s*(?:说|said|says)\s*[:：]?\s*\r?\n+|(?:Gemini|ChatGPT|Claude|DeepSeek|Grok|Kimi)\s*(?:说|said|says)\s*[:：]\s*)+/i;
      s = s.replace(leadSpeakerRe, '').trim();
      if (/^(?:Gemini|ChatGPT|Claude|DeepSeek|Grok|Kimi)\s*(?:说|said|says)\s*[:：]?$/i.test(s)) return '';
      const tailRe = /(?:(?:Muse|Hark)[ \t\r\n]+(?:正在[\u4e00-\u9fa5]{1,10}|[\u4e00-\u9fa5]{1,8}中|已连接|已阅读|消息|Thinking|Warming\s*up|Sending|Working|Searching|Researching|Replying|Retrieving|Loading|Idle|Connected)(?:[ \t\r\n]+消息)?)+$|(?:\r?\n|\s|^)(?:Muse|Hark|已连接|连接中|正在连接|正在预热|预热中|空闲中|仍在发送中|发送中|努力工作中|工作中|努力思考中|正在思考|思考中|正在搜索|正在搜索网页|搜索中|正在检索|检索中|正在回复|回复中|正在分析|分析中|正在查询|查询中|正在处理|处理中|正在生成|生成中|正在准备|准备中|加载中|待命中|消息|停止|发送|Sending|已阅读|给\s*Hark\s*发消息|附加文件|开始听写|添加附件|发送消息|留下心情|共享页面|更多选项|Go to Ideas|Customize your Feed|\d{1,2}:\d{2})$/i;
      for (let k = 0; k < 10; k++) {
        let next = s.replace(tailRe, '').trim();
        for (const ew of extraWords) {
          const ewRe = new RegExp('(?:\\r?\\n|\\s|^)(?:(?:Muse|Hark)\\s+)?' + escRe(ew) + '$', 'i');
          next = next.replace(ewRe, '').trim();
        }
        if (next === s) break;
        s = next;
      }
      if (isTransientProgressOnly(s) || isTransientStatusText(s)) return '';
      return s;
    };

    const normWs = (s) => (s || '').replace(/\s+/g, ' ').trim();
    const rawQ = (rawUserContent || '').trim();
    const qLines = rawQ.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    qLines.sort((a, b) => b.length - a.length);
    const qLongest = qLines[0] || rawQ;
    const qNeedle = qLongest.slice(0, 48);
    const qPrefix = qNeedle.length > 24 ? qNeedle.slice(0, 24) : qNeedle;
    const rawQNorm = normWs(rawQ);
    const isPromptOverlap = (t) => {
      const s = (t || '').trim();
      if (!s) return true;
      if (rawQ && s === rawQ) return true;
      const ns = normWs(s);
      if (rawQNorm && ns.length >= 12 && rawQNorm.includes(ns)) return true;
      if ((s.includes('不要复述上方方括号标题') || s.includes('不要重复上方协议标签') || s.includes('不要重复以上协议标签')) && (s.includes('[当前问题]') || s.includes('[用户问题]') || s.includes('[当前群聊发言]'))) return true;
      if (s.startsWith('[阶段要求]') && s.includes(endMarker)) return true;
      return false;
    };

    const adapterAsst = Array.isArray(adapter.assistantMessageSelectors) ? adapter.assistantMessageSelectors.filter(Boolean) : [];
    const baseMsgSelector = '[data-message-author-role], [data-role], [data-testid="message-bubble"], [data-testid="message-text"], [data-testid*="assistant" i], [data-testid*="response" i], [data-testid*="turn" i], article, [class*="markdown" i], [class*="prose" i]';
    const allNodesSelector = adapterAsst.length ? adapterAsst.join(', ') + ', ' + baseMsgSelector : baseMsgSelector;
    let rawNodeList = [];
    try { rawNodeList = Array.from(searchRoot.querySelectorAll(allNodesSelector)); } catch (_) { rawNodeList = Array.from(searchRoot.querySelectorAll(baseMsgSelector)); }
    const allNodes = rawNodeList.filter((el) => !isExcluded(el) && !isMessageWrapper(el) && isVisibleEl(el, 20, 12));

    let userAnchorEl = null;
    if (qPrefix.length >= 4) {
      for (let i = allNodes.length - 1; i >= 0; i--) {
        const rawT = getNodeText(allNodes[i]);
        if (rawT && ((qNeedle && rawT.includes(qNeedle)) || (qPrefix.length >= 6 && rawT.includes(qPrefix)))) {
          userAnchorEl = allNodes[i];
          break;
        }
      }
      if (!userAnchorEl) {
        try {
          const walker = document.createTreeWalker(searchRoot, 4);
          let tNode;
          while ((tNode = walker.nextNode())) {
            const p = tNode.parentElement;
            if (!p || isExcluded(p)) continue;
            const v = (tNode.nodeValue || '').trim();
            if (v && ((qNeedle && v.includes(qNeedle)) || (qPrefix.length >= 6 && v.includes(qPrefix)))) {
              userAnchorEl = p;
            }
          }
        } catch (_) {}
      }
    }
    if (!userAnchorEl) {
      for (let i = allNodes.length - 1; i >= 0; i--) {
        const rawT = getNodeText(allNodes[i]);
        if (rawT && (rawT.includes(endMarker) || rawT.includes('[当前问题]') || rawT.includes('[阶段要求]'))) {
          userAnchorEl = allNodes[i];
          break;
        }
      }
      if (!userAnchorEl) {
        try {
          const walker = document.createTreeWalker(searchRoot, 4);
          let tNode;
          while ((tNode = walker.nextNode())) {
            const p = tNode.parentElement;
            if (!p || isExcluded(p)) continue;
            const v = (tNode.nodeValue || '').trim();
            if (v && (v.includes(endMarker) || v.includes('[当前问题]') || v.includes('[阶段要求]'))) {
              userAnchorEl = p;
            }
          }
        } catch (_) {}
      }
    }

    let userTurnBox = userAnchorEl;
    if (userTurnBox) {
      const trivialSiblingRe = /^(?:\d{1,2}:\d{2}|👍|❤️|😂|🎉|复制|编辑|重试|Copy|Edit|Retry|已发送|已读)$/i;
      let cur = userTurnBox.parentElement;
      while (cur && cur !== searchRoot && cur !== chatCol && cur !== document.body) {
        if (composerBar && cur.contains(composerBar)) break;
        let hasAssistantSibling = false;
        let seenBranch = false;
        for (const ch of cur.children) {
          if (ch === userTurnBox || ch.contains(userTurnBox)) {
            seenBranch = true;
            continue;
          }
          if (seenBranch) {
            const st = (ch.innerText || '').trim();
            if (st && !trivialSiblingRe.test(st)) {
              hasAssistantSibling = true;
              break;
            }
          }
        }
        if (hasAssistantSibling) break;
        userTurnBox = cur;
        cur = cur.parentElement;
      }
    }

    const extractAfterUserTurn = (rootNode, turnBox) => {
      if (!rootNode || !turnBox) return '';
      const skipSel = 'nav, aside, header, footer, form, button, script, style, time, svg, noscript, template, [hidden], [aria-hidden="true"]';
      const blockSel = 'p, div, li, tr, h1, h2, h3, h4, h5, h6, pre, blockquote, article, section';
      const parts = [];
      let lastBlk = null;
      let lastRow = null;
      let lastCell = null;
      try {
        const walker = document.createTreeWalker(rootNode, 4);
        let n;
        while ((n = walker.nextNode())) {
          const v = n.nodeValue;
          if (!v || !v.trim()) continue;
          const p = n.parentElement;
          if (!p || (composerBar && composerBar.contains(p)) || (p.closest && p.closest(skipSel))) continue;
          if (turnBox === p || turnBox.contains(p) || (turnBox.compareDocumentPosition(p) & 4) === 0) continue;
          if (isOutOfColBounds(p) || !isVisibleEl(p, 1, 1)) continue;
          const row = p.closest ? p.closest('tr') : null;
          const cell = p.closest ? p.closest('td, th') : null;
          const blk = (p.closest && p.closest(blockSel)) || p;
          if (parts.length > 0) {
            if (row && row === lastRow && cell && cell !== lastCell) parts.push(' | ');
            else if (blk !== lastBlk) parts.push('\n');
          }
          parts.push(v.trim());
          lastBlk = blk;
          lastRow = row;
          lastCell = cell;
        }
      } catch (_) {}
      return parts.join('').replace(/\n{3,}/g, '\n\n').trim();
    };

    const isBeforeUserAnchor = (el) => {
      const ref = userTurnBox || userAnchorEl;
      if (!ref || !el) return false;
      if (el === ref || el.contains(ref) || ref.contains(el)) return true;
      return (ref.compareDocumentPosition(el) & 4) === 0;
    };

    let text = '';
    if (userTurnBox) {
      const afterDom = cleanChrome(extractAfterUserTurn(searchRoot, userTurnBox));
      if (afterDom && !isPromptOverlap(afterDom)) {
        text = afterDom;
      }
    }

    if (!text) {
      const baseAsstSelector = '[data-message-author-role="assistant"], [data-role="assistant"], [data-testid*="assistant" i]';
      const assistantSelector = adapterAsst.length ? adapterAsst.join(', ') + ', ' + baseAsstSelector : baseAsstSelector;
      let rawAsstNodes = [];
      try { rawAsstNodes = Array.from(searchRoot.querySelectorAll(assistantSelector)); } catch (_) { rawAsstNodes = Array.from(searchRoot.querySelectorAll(baseAsstSelector)); }
      const assistantNodes = rawAsstNodes.filter((el) => !isExcluded(el) && !isMessageWrapper(el) && isVisibleEl(el, 20, 12));
      const collected = [];
      for (let i = 0; i < assistantNodes.length; i++) {
        const node = assistantNodes[i];
        if (userTurnBox && isBeforeUserAnchor(node)) continue;
        if (assistantNodes.some((other) => other !== node && other.contains(node))) continue;
        const t = cleanChrome(getNodeText(node));
        if (!t || isPromptOverlap(t)) continue;
        collected.push(t);
      }
      if (collected.length > 0) {
        text = userTurnBox ? collected.join('\n\n') : collected[collected.length - 1];
      }
    }

    if (!text) {
      for (let i = allNodes.length - 1; i >= 0; i--) {
        const el = allNodes[i];
        if (userTurnBox && isBeforeUserAnchor(el)) continue;
        if (el.getAttribute('data-message-author-role') === 'user' || el.getAttribute('data-role') === 'user') continue;
        const rawT = getNodeText(el);
        if (!rawT || rawT.includes('[阶段要求]') || rawT.includes(endMarker) || (qNeedle && rawT.includes(qNeedle))) continue;
        const t = cleanChrome(rawT);
        if (!t || isPromptOverlap(t)) continue;
        text = t;
        break;
      }
    }

    return JSON.stringify({
      ok: Boolean(text),
      text: text || '',
      error: text ? '' : '未在当前页面检测到可同步的助手回复',
    });
  } catch (err) {
    return JSON.stringify({ ok: false, text: '', error: String(err) });
  }
})()"#
    .replace("__ADAPTER__", &adapter_json)
    .replace("__QUERY__", &query_json)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountPageError {
  pub provider_id: ProviderId,
  pub uuid: String,
  pub message: String,
  /// 脱敏人话原因（最多域名/接口类别+状态码），无诊断时 None。
  pub summary: Option<String>,
  pub summary_at_ms: Option<u64>,
  pub retries: u8,
}

const MAX_MP4_AVATAR_DATA_URL_LEN: usize = 4_194_400;
const VIDEO_AVATAR_MARKER_PREFIX: &str = "maam-video-avatar:";

fn is_video_avatar_data_url(value: &str) -> bool {
  value.starts_with("data:video/mp4;base64,")
}

fn video_avatar_marker(value: &str) -> String {
  let mut hash: u64 = 1469598103934665603;
  for byte in value.bytes() {
    hash ^= u64::from(byte);
    hash = hash.wrapping_mul(1099511628211);
  }
  format!("{VIDEO_AVATAR_MARKER_PREFIX}{}:{hash:016x}", value.len())
}

fn gemini_cookie_import_failure_message(
  specs: &[platform::ImportedCookieSpec],
  reason: Option<&str>,
) -> String {
  if !specs.iter().any(|sp| sp.name == "__Secure-1PSID") {
    return "Gemini Cookie 已导入，但缺少关键字段 __Secure-1PSID；请从已登录 Gemini 的浏览器完整导出后重新导入".to_string();
  }
  let reason = reason.unwrap_or("").trim();
  if reason.contains("HTTP/2") || reason.contains("重置") {
    format!("Gemini Cookie 已导入，但校验请求被目标站重置（{reason}）；这不代表 Cookie 失效，请稍后点刷新重试，不要反复导入")
  } else if reason.contains("代理") || reason.contains("连接") || reason.contains("超时") || reason.contains("网络") {
    format!("Gemini Cookie 已导入，但校验时网络/代理不通（{reason}）；请检查节点后点刷新，Cookie 本身可能没问题")
  } else if reason.contains("失效") || reason.contains("过期") || reason.contains("安全验证") || reason.contains("SNlM0e") {
    format!("Gemini Cookie 已导入，但登录态校验未通过（{reason}）；请在系统浏览器重新登录后导入最新 Cookie")
  } else if !reason.is_empty() {
    format!("Gemini Cookie 已导入，但会话校验未通过（{reason}）；请先点刷新重试，仍失败再重新导入")
  } else {
    "Gemini Cookie 已导入，但会话校验未通过；请先点刷新重试，仍失败再确认 Cookie 完整并重新导入".to_string()
  }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagerSnapshot {
  pub platform: &'static str,
  pub providers: Vec<ProviderInfo>,
  pub accounts: Vec<AccountRecord>,
  pub selected_provider_id: ProviderId,
  pub active_account: Option<AccountKey>,
  pub switching_account: Option<AccountKey>,
  pub warm_accounts: Vec<AccountKey>,
  pub last_committed: Option<AccountKey>,
  pub pending_cleanup: Vec<AccountKey>,
  pub conflicts: Vec<ConflictItem>,
  pub notice: Option<String>,
  pub modal_active: bool,
  pub settings: AppSettings,
  pub global_shortcut_active: bool,
  pub global_shortcut_error: Option<String>,
  pub group_chats: Vec<GroupChatRecord>,
  pub active_group_id: Option<String>,
  pub external_agents: Vec<ExternalAgentRecord>,
  pub direct_chats: Vec<DirectChatRecord>,
  pub proxy_pools: Vec<ProxyPool>,
  #[serde(default)]
  pub proxy_node_health: Vec<ProxyNodeHealth>,
  #[serde(default)]
  pub proxy_pool_nodes: Vec<ProxyPoolNodeView>,
  pub account_errors: Vec<AccountPageError>,
  pub hark_browser_waiting_uuid: Option<String>,
  #[serde(default)]
  pub gemini_browser_waiting_uuid: Option<String>,
  pub official_relay_url: Option<String>,
  #[serde(default)]
  pub protocol_capture_enabled: bool,
  /// 本体在本机的群附件 id（已排序）。气泡据此区分「可看缩略图」
  /// 与「本体不在本机」；本体与缩略图都不进快照。
  #[serde(default)]
  pub group_attachment_local_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyPoolNodeView {
  pub pool_id: String,
  pub node_id: String,
  pub fingerprint: String,
  pub label: String,
  pub templated: bool,
  pub backup: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExistingProxyMigrationRow {
  pub provider_id: ProviderId,
  pub uuid: String,
  pub alias: String,
  /// 脱敏节点标签（scheme://host:port），不带账密。
  pub node_label: String,
  pub templated: bool,
  pub shared_with: Vec<String>,
  pub timezone: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExistingProxyMigrationPreview {
  pub account_count: usize,
  pub node_count: usize,
  pub shared_account_count: usize,
  pub templated_account_count: usize,
  pub skipped_empty: usize,
  pub skipped_bound: usize,
  pub invalid_accounts: Vec<String>,
  pub rows: Vec<ExistingProxyMigrationRow>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyPoolNodeTestResult {
  #[serde(skip_serializing_if = "Option::is_none")]
  pub node_id: Option<String>,
  pub provider_id: ProviderId,
  pub provider_name: String,
  pub proxy: String,
  pub ok: bool,
  pub latency_ms: u64,
  pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountProxyHealthResult {
  pub provider_id: ProviderId,
  pub uuid: String,
  pub configured: bool,
  pub ok: bool,
  pub latency_ms: Option<u64>,
  pub message: String,
}

#[cfg(desktop)]
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadNoticeEvent {
  pub id: u64,
  pub filename: String,
  pub status: &'static str,
  pub error: Option<String>,
}

/// 桌面布局的物理像素几何（左栏 / 顶栏 / 右抽屉 / DPI）。
#[cfg(desktop)]
struct DesktopLayoutGeometry {
  phys_size: tauri::PhysicalSize<u32>,
  left_phys: u32,
  top_phys: u32,
  right_phys: u32,
  wv_height_phys: u32,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct PendingExternalAuth {
  account_key: AccountKey,
  switch_seq: u64,
  nonce: String,
}

#[cfg(desktop)]
struct WarmDesktopEntry {
  account_key: AccountKey,
  view_instance_id: u64,
  webview_label: String,
  popup_label: Option<String>,
  paint_ready: bool,
  staged_painted: bool,
  navigation_reached: bool,
  load_gen: Arc<AtomicU64>,
  last_url: Option<Url>,
  captured_identity_hint: Option<String>,
  watcher_running: bool,
  probe_notify: Arc<tokio::sync::Notify>,
  last_used_ms: u64,
  /// 入池时刻。last_used_ms=0 的预热页以此算宽限期，避免刚建就被回收、
  /// 下一次切换又预热回来的抖动；过宽限后预热页优先于用过的页回收。
  created_ms: u64,
  alive_flag: Arc<AtomicBool>,
  /// Muse 通用错误页自动刷新次数（本张页面/本次冷启动内封顶 2；
  /// 登录成功清零，页面重建自然归零）。
  page_error_retries: u8,
  /// 已调度未执行的重试令牌：多 watcher 不重复调度，切号立即
  /// 重试换新令牌作废旧的延迟任务。
  page_error_retry_pending: Option<u64>,
  page_error_retry_seq: u64,
}

/// 探针认出的 Muse 通用错误页文案（「出错了+重试/退出、无输入框」，
/// 且会话校验不是 invalid）。/blocked 受限、登录态异常是另外两句，
/// 不在此列——那两种刷新没用，还可能打断用户处理。
#[cfg(desktop)]
const MUSE_GENERIC_PAGE_ERROR: &str = "页面出错，请检查代理或清理重登";

/// 从页面诊断生成脱敏人话摘要。只取接口类别/域名/状态码/错误
/// 类别：完整 URL、查询参数、token、Cookie、响应正文、JS 错误
/// 原文一律不进摘要。Muse 长连接不挂钩子，诊断里没证据就不
/// 声称长连接失败；没证据就「原因不明」，不编造。
/// 相对/绝对 URL 都只取路径：页面 fetch 常记相对 URL，旧实现
/// `Url::parse` 直接失败，VM 接口全被压成「页面请求」。
#[cfg(desktop)]
fn diag_url_path(raw_url: &str) -> String {
  Url::parse(raw_url)
    .ok()
    .or_else(|| Url::parse("https://muse.ai/").ok()?.join(raw_url).ok())
    .map(|u| u.path().to_string())
    .unwrap_or_default()
}

#[cfg(desktop)]
fn vm_token_kind(path: &str) -> Option<&'static str> {
  if path.contains("noise-notary") {
    Some("notary_token")
  } else if path.contains("/hatch/token") {
    Some("gateway_token")
  } else {
    None
  }
}

#[cfg(desktop)]
fn summarize_page_error_diag(diag: &str) -> String {
  let Ok(val) = serde_json::from_str::<serde_json::Value>(diag) else {
    return "原因不明".to_string();
  };
  let auth_invalid = val
    .get("auth")
    .and_then(|a| a.get("status"))
    .and_then(|v| v.as_str())
    == Some("invalid");
  let category = |raw_url: &str| -> String {
    let path = diag_url_path(raw_url);
    if path.contains("/vm/wake") {
      "VM 唤醒接口".to_string()
    } else if path.contains("lease-vm") {
      "VM 分配接口".to_string()
    } else if let Some(kind) = vm_token_kind(&path) {
      if kind == "notary_token" {
        "VM 令牌接口（notary）".to_string()
      } else {
        "VM 令牌接口（gateway）".to_string()
      }
    } else if path.starts_with("/api/") {
      "接口".to_string()
    } else {
      Url::parse(raw_url)
        .ok()
        .as_ref()
        .and_then(|u| u.host_str())
        .map(|h| format!("{h} 请求"))
        .unwrap_or_else(|| "页面请求".to_string())
    }
  };
  let is_vm = |raw_url: &str| {
    let path = diag_url_path(raw_url);
    path.contains("/vm/wake")
      || path.contains("lease-vm")
      || vm_token_kind(&path).is_some()
  };
  let status_text = |raw_url: &str, status: u64| -> String {
    let note = match status {
      429 => "（限流）",
      403 => "（被拒绝）",
      500..=599 => "（服务端错误）",
      _ => "",
    };
    let mut text = format!("{}返回 {status}{note}", category(raw_url));
    // 令牌 401 不等于主会话失效：wake/主会话还活着时更像出口不适配，
    // 文案不能把人推去清理重登。
    if status == 401 && vm_token_kind(&diag_url_path(raw_url)).is_some() && !auth_invalid {
      text.push_str("；主会话未判失效，当前出口可能不适配");
    }
    text
  };
  // 最近网络条目里的失败：VM 类优先，其次限流/拒绝/5xx，再网络失败。
  let mut failures: Vec<(u8, String)> = Vec::new();
  if let Some(net) = val.get("net").and_then(|v| v.as_array()) {
    for entry in net.iter().rev() {
      let url = entry.get("u").and_then(|v| v.as_str()).unwrap_or("");
      let status = entry.get("s").and_then(|v| v.as_u64()).unwrap_or(0);
      let err = entry.get("err").and_then(|v| v.as_str()).unwrap_or("");
      if status >= 400 {
        let rank = if is_vm(url) { 0 } else if status == 429 || status == 403 { 1 } else { 2 };
        failures.push((rank, status_text(url, status)));
      } else if status == 0 && !err.trim().is_empty() {
        let lower = err.to_ascii_lowercase();
        let kind = if lower.contains("timeout") || lower.contains("timed out") {
          "超时"
        } else if lower.contains("abort") {
          "被中断"
        } else {
          "网络失败"
        };
        let rank = if is_vm(url) { 0 } else { 3 };
        failures.push((rank, format!("{}{kind}", category(url))));
      }
    }
  }
  failures.sort_by_key(|(rank, _)| *rank);
  if let Some((_, text)) = failures.into_iter().next() {
    return text;
  }
  if let Some(failed) = val.get("perfFailed").and_then(|v| v.as_array()) {
    if let Some(entry) = failed.iter().rev().find(|e| {
      e.get("s").and_then(|v| v.as_u64()).is_some_and(|s| s >= 400)
    }) {
      let url = entry.get("u").and_then(|v| v.as_str()).unwrap_or("");
      let status = entry.get("s").and_then(|v| v.as_u64()).unwrap_or(0);
      return status_text(url, status);
    }
  }
  if val
    .get("errors")
    .and_then(|v| v.as_array())
    .is_some_and(|e| !e.is_empty())
  {
    return "前端脚本错误".to_string();
  }
  "原因不明".to_string()
}

/// 坏配对证据门槛（纯逻辑）：只在证据齐全时返回令牌类别。
/// 调用方另行保证 Muse 通用错误页连续确认与当前池指纹未变；
/// 这里保证主会话 ok、同 document wake 200、同一种令牌在最近一次
/// 成功之后至少两条已完成 401，且条目不早于 document 启动、
/// 分配晚于启动时只收分配之后的（防旧出口证据算到新节点头上）。
#[cfg(desktop)]
fn bad_pairing_evidence(diag: &str, assigned_at_ms: u64) -> Option<&'static str> {
  let val = serde_json::from_str::<serde_json::Value>(diag).ok()?;
  if val.get("auth")?.get("status")?.as_str()? != "ok" {
    return None;
  }
  let boot = val.get("bootTs").and_then(|v| v.as_u64()).filter(|b| *b > 0)?;
  let threshold = boot.max(assigned_at_ms);
  let net = val.get("net").and_then(|v| v.as_array())?;
  // (路径, 状态, done, 排序键)；时间缺失的旧条目一律不算证据。
  let entries: Vec<(String, u64, bool, (u64, u64))> = net
    .iter()
    .filter_map(|e| {
      let started = e.get("startedAt").and_then(|v| v.as_u64())?;
      if started < threshold {
        return None;
      }
      Some((
        diag_url_path(e.get("u").and_then(|v| v.as_str()).unwrap_or("")),
        e.get("s").and_then(|v| v.as_u64()).unwrap_or(0),
        e.get("done").and_then(|v| v.as_bool()).unwrap_or(false),
        (
          e.get("updatedAt").and_then(|v| v.as_u64()).unwrap_or(started),
          e.get("id").and_then(|v| v.as_u64()).unwrap_or(0),
        ),
      ))
    })
    .collect();
  if !entries
    .iter()
    .any(|(path, status, _, _)| path.contains("/vm/wake") && *status == 200)
  {
    return None;
  }
  for kind in ["gateway_token", "notary_token"] {
    let mine: Vec<_> = entries
      .iter()
      .filter(|(path, _, _, _)| vm_token_kind(path) == Some(kind))
      .collect();
    let last_success = mine
      .iter()
      .filter(|(_, status, _, _)| (200..300).contains(status))
      .map(|(_, _, _, key)| *key)
      .max();
    let fails = mine
      .iter()
      .filter(|(_, status, done, key)| {
        *status == 401 && *done && last_success.is_none_or(|s| *key > s)
      })
      .count();
    if fails >= 2 {
      return Some(kind);
    }
  }
  None
}

/// 连续自动避开上限：6 小时内已新记 3 个仍生效的指纹时，第 4 个
/// 不再自动记录/换（更像账号或服务侧整体问题，继续换只会烧节点；
/// 前三个坏节点仍可依次换到第四个）。当前指纹本身不计数。
#[cfg(desktop)]
fn pairing_cap_reached(
  blocks: &[crate::storage::ProxyPairingBlock],
  current_fingerprint: &str,
  now: u64,
) -> bool {
  blocks
    .iter()
    .filter(|b| {
      !b.manual_override
        && b.blocked_until_ms > now
        && b.fingerprint != current_fingerprint
        && now.saturating_sub(b.updated_at_ms) < 6 * 60 * 60 * 1000
    })
    .count()
    >= 3
}

/// 错误页重试复探的纯决策：loading 多半是会话校验 inflight，
/// 有界再探而不是一次吞掉整轮重试；其余状态立即定性。
#[cfg(desktop)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PageErrorRetryDecision {
  Reload,
  Reprobe,
  Skip(&'static str),
}

#[cfg(desktop)]
fn page_error_retry_decision(
  // (is_auth, logged_out, is_generic_error, has_other_error)
  probe: Option<(bool, bool, bool, bool)>,
  reprobes_done: u8,
) -> PageErrorRetryDecision {
  match probe {
    Some((true, _, _, _)) => PageErrorRetryDecision::Skip("skipped_auth"),
    Some((_, true, _, _)) => PageErrorRetryDecision::Skip("skipped_logged_out"),
    Some((_, _, true, _)) => PageErrorRetryDecision::Reload,
    Some((_, _, _, true)) => PageErrorRetryDecision::Skip("skipped_other"),
    // loading 或探针失败：约 600ms 一次、最多再探 3 次。
    _ if reprobes_done < 3 => PageErrorRetryDecision::Reprobe,
    _ => PageErrorRetryDecision::Skip("skipped_loading"),
  }
}

#[cfg(desktop)]
fn is_retryable_page_error(key: &AccountKey, message: &str) -> bool {
  key.provider_id.is_muse() && message.trim() == MUSE_GENERIC_PAGE_ERROR
}

/// 第一次等 VM 冷唤醒缓过来再刷，第二次隔几分钟；封顶 2 次。
#[cfg(desktop)]
fn page_error_retry_delay_secs(retries_done: u8) -> Option<u64> {
  match retries_done {
    0 => Some(20),
    1 => Some(180),
    _ => None,
  }
}

/// 闲置回收的纯选择逻辑（与 AppHandle/锁解耦，便于单测）。
/// `protected` = 当前号 / 群聊进行中 / 待授权 / 尚未 paint_ready，永不回收。
#[cfg(desktop)]
#[derive(Debug, Clone)]
struct IdleReclaimEntry<K> {
  key: K,
  last_used_ms: u64,
  created_ms: u64,
  view_instance_id: u64,
  protected: bool,
  is_active: bool,
  proxy_group: String,
}

/// 选出本轮应回收的 warm 页，语义：
/// - idle_ms=0（设置「不自动回收」）一律不收；
/// - 同代理隔离的重复组先处理：当前号优先、否则最近用过的号留下，
///   其余已超时的非保护页回收——没用过的预热页绝不能把刚切走的号挤掉；
/// - keep_recent 是「保留最近用过的 N 个」：这 N 个用过的号受保护，
///   预热页不占这 N 个名额。池子总数超 N 时，只收超额数、且只收已
///   闲置超时的（用过的按离开时刻算，预热页按入池时刻算宽限），
///   顺序为预热未用页优先、再最久未用的旧号。
/// 预热由启动/切换提交/悬停/保存设置/静默同步触发、每次至多建
/// 一个，回收定时器本身不触发预热；预热页至少活满一个 idle 周期，
/// 不会形成分钟级的预热-回收-再预热抖动。
#[cfg(desktop)]
fn select_idle_reclaim_victims<K: Clone + PartialEq>(
  entries: &[IdleReclaimEntry<K>],
  now: u64,
  idle_ms: u64,
  keep_recent: usize,
  isolate_same_proxy: bool,
  active_external_group: Option<&str>,
) -> Vec<K> {
  if idle_ms == 0 {
    return Vec::new();
  }
  // 已闲置超时：用过的按离开时刻，预热页按入池时刻（宽限）。
  // 重复组也只收超时的——群聊预热本就绕过隔离闸，轮次之间
  // 不能因为同节点就立刻杀掉成员页（与旧实现同口径）。
  let aged = |e: &IdleReclaimEntry<K>| {
    if e.last_used_ms > 0 {
      now.saturating_sub(e.last_used_ms) >= idle_ms
    } else {
      now.saturating_sub(e.created_ms) >= idle_ms
    }
  };
  let mut victims: Vec<K> = Vec::new();
  if isolate_same_proxy {
    let mut groups: Vec<&str> = Vec::new();
    for e in entries {
      if !groups.contains(&e.proxy_group.as_str()) {
        groups.push(e.proxy_group.as_str());
      }
    }
    for group in groups {
      let members: Vec<&IdleReclaimEntry<K>> =
        entries.iter().filter(|e| e.proxy_group == group).collect();
      let external_active = active_external_group == Some(group);
      if members.len() + usize::from(external_active) <= 1 {
        continue;
      }
      // 留下谁：池外当前号（轻量直聊等）已占该组时池内全是重复；
      // 否则当前号 > 最近用过 > 最新预热。
      let keeper: Option<&K> = if external_active {
        None
      } else {
        members
          .iter()
          .find(|e| e.is_active)
          .or_else(|| {
            members.iter().max_by_key(|e| {
              (
                e.last_used_ms > 0,
                e.last_used_ms,
                e.created_ms,
                e.view_instance_id,
              )
            })
          })
          .map(|e| &e.key)
      };
      for e in members {
        if !e.protected && keeper != Some(&e.key) && aged(e) {
          victims.push(e.key.clone());
        }
      }
    }
  }

  let remaining: Vec<&IdleReclaimEntry<K>> =
    entries.iter().filter(|e| !victims.contains(&e.key)).collect();
  let excess = remaining.len().saturating_sub(keep_recent);
  if excess == 0 {
    return victims;
  }
  // 最近用过的 N 个受保护（当前号与刚切走的号都在最前）；预热页不占名额。
  let mut used: Vec<&IdleReclaimEntry<K>> =
    remaining.iter().copied().filter(|e| e.last_used_ms > 0).collect();
  used.sort_by_key(|e| std::cmp::Reverse((e.last_used_ms, e.view_instance_id)));
  let keep: Vec<&K> = used.iter().take(keep_recent).map(|e| &e.key).collect();

  let mut candidates: Vec<&IdleReclaimEntry<K>> = remaining
    .into_iter()
    .filter(|e| {
      !e.protected && !keep.contains(&&e.key) && aged(e)
    })
    .collect();
  // 预热未用页（按入池先后）优先，其次最久未用的旧号。
  candidates.sort_by_key(|e| {
    if e.last_used_ms == 0 {
      (0u8, e.created_ms, e.view_instance_id)
    } else {
      (1u8, e.last_used_ms, e.view_instance_id)
    }
  });
  victims.extend(candidates.into_iter().take(excess).map(|e| e.key.clone()));
  victims
}

/// 自动链式预热的纯选择逻辑：`eligible` 已包含轻量/禁用/已在池中/
/// 失败/外部浏览器/同代理隔离等调用方闸门。这里再硬性限定当前
/// 平台，当前平台没有候选就停，绝不拿其他平台填池子。
#[cfg(desktop)]
#[derive(Debug, Clone)]
struct AutoPrewarmCandidate {
  provider_id: ProviderId,
  authenticated: bool,
  eligible: bool,
}

#[cfg(desktop)]
fn select_auto_prewarm_candidate(
  candidates: &[AutoPrewarmCandidate],
  selected_provider_id: &ProviderId,
) -> Option<usize> {
  let current = |c: &&AutoPrewarmCandidate| {
    c.eligible && &c.provider_id == selected_provider_id
  };
  candidates
    .iter()
    .position(|c| current(&c) && c.authenticated)
    .or_else(|| candidates.iter().position(|c| current(&c)))
}

/// 池满时可为当前平台让位的页。`protected` = 当前号 / 群聊在飞 /
/// 待授权；加载中与真正用过的页另有硬闸，永远不在这里回收。
#[cfg(desktop)]
#[derive(Debug, Clone)]
struct UnusedPrewarmEntry<K> {
  key: K,
  provider_id: ProviderId,
  paint_ready: bool,
  last_used_ms: u64,
  created_ms: u64,
  view_instance_id: u64,
  protected: bool,
}

/// 切平台本身不清上一平台页面；只有池子确实没有空位时才计算
/// 建一个当前平台页所必需的最小让位数量。有空位恒为 0。
#[cfg(desktop)]
fn auto_prewarm_slots_needed(pool_len: usize, max_warm: usize) -> usize {
  pool_len.saturating_add(1).saturating_sub(max_warm)
}

#[cfg(desktop)]
fn select_other_provider_unused_prewarm_victims<K: Clone>(
  entries: &[UnusedPrewarmEntry<K>],
  selected_provider_id: &ProviderId,
  needed: usize,
) -> Option<Vec<K>> {
  if needed == 0 {
    return Some(Vec::new());
  }
  let mut candidates: Vec<&UnusedPrewarmEntry<K>> = entries
    .iter()
    .filter(|e| {
      &e.provider_id != selected_provider_id
        && e.paint_ready
        && e.last_used_ms == 0
        && !e.protected
    })
    .collect();
  if candidates.len() < needed {
    return None;
  }
  candidates.sort_by_key(|e| (e.created_ms, e.view_instance_id));
  Some(
    candidates
      .into_iter()
      .take(needed)
      .map(|e| e.key.clone())
      .collect(),
  )
}

struct ActiveSessionSlot {
  account_key: AccountKey,
  view_instance_id: u64,
  #[cfg_attr(desktop, allow(dead_code))]
  switch_seq: u64,
  committed: bool,
}

#[cfg_attr(not(desktop), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AccountQuotaEval {
  depleted: bool,
  sticky_ok: bool,
  tier: u8,
  effective_used_pct: u8,
}

#[cfg_attr(not(desktop), allow(dead_code))]
fn is_quota_value_depleted(val: &str) -> bool {
  val.contains("用尽")
    || val.contains("耗尽")
    || val.contains("DEPLETED")
    || val.contains("剩余 0")
    || val.contains("剩余0")
}

#[cfg_attr(not(desktop), allow(dead_code))]
fn is_quota_value_low(val: &str) -> bool {
  val.contains("偏低") || val.contains("LOW")
}

#[cfg_attr(not(desktop), allow(dead_code))]
fn evaluate_account_quota(acc: &AccountRecord) -> AccountQuotaEval {
  if let Some(d) = &acc.quota_detail {
    let plan_used = d.plan_used_percent.map(|p| p.min(100));
    let plan_val = d.plan_value.as_str();
    let plan_depleted = plan_used.is_some_and(|p| p >= 100) || is_quota_value_depleted(plan_val);
    let plan_low = !plan_depleted
      && (plan_used.is_some_and(|p| p >= AUTO_ROUTE_STICKY_MAX_USED_PCT)
        || is_quota_value_low(plan_val));

    let has_extra = d.extra_label.is_some()
      || d.extra_value.is_some()
      || d.extra_used_percent.is_some();
    let extra_used = d.extra_used_percent.map(|p| p.min(100));
    let extra_val = d.extra_value.as_deref().unwrap_or("");
    let extra_depleted = has_extra
      && (extra_used.is_some_and(|p| p >= 100) || is_quota_value_depleted(extra_val));
    let extra_low = has_extra
      && !extra_depleted
      && (extra_used.is_some_and(|p| p >= AUTO_ROUTE_STICKY_MAX_USED_PCT)
        || is_quota_value_low(extra_val));
    let extra_is_cap = d.extra_label.as_deref().is_some_and(|lbl| {
      let lower = lbl.to_ascii_lowercase();
      lbl.contains('月') || lower.contains("monthly")
    });

    if extra_is_cap {
      if plan_depleted || extra_depleted {
        return AccountQuotaEval {
          depleted: true,
          sticky_ok: false,
          tier: 4,
          effective_used_pct: 100,
        };
      }
      let effective_used_pct = plan_used.unwrap_or(0).max(extra_used.unwrap_or(0));
      let low = plan_low || extra_low;
      return AccountQuotaEval {
        depleted: false,
        sticky_ok: !low,
        tier: if low { 1 } else { 0 },
        effective_used_pct,
      };
    }

    if plan_depleted {
      if !has_extra || extra_depleted {
        return AccountQuotaEval {
          depleted: true,
          sticky_ok: false,
          tier: 4,
          effective_used_pct: 100,
        };
      }
      return AccountQuotaEval {
        depleted: false,
        sticky_ok: !extra_low,
        tier: if extra_low { 2 } else { 1 },
        effective_used_pct: extra_used.unwrap_or(if extra_low { 90 } else { 50 }),
      };
    }

    let sticky_ok = !plan_low;
    let effective_used_pct = plan_used.unwrap_or(if plan_low { 90 } else { 50 });
    return AccountQuotaEval {
      depleted: false,
      sticky_ok,
      tier: if plan_low { 1 } else { 0 },
      effective_used_pct,
    };
  }

  if let Some(rem) = acc.quota_percent {
    let used = 100u8.saturating_sub(rem.min(100));
    if used >= 100 || acc.quota_text.as_deref().is_some_and(is_quota_value_depleted) {
      return AccountQuotaEval {
        depleted: true,
        sticky_ok: false,
        tier: 4,
        effective_used_pct: 100,
      };
    }
    let low = used >= AUTO_ROUTE_STICKY_MAX_USED_PCT
      || acc.quota_text.as_deref().is_some_and(is_quota_value_low);
    return AccountQuotaEval {
      depleted: false,
      sticky_ok: !low,
      tier: if low { 1 } else { 0 },
      effective_used_pct: used,
    };
  }

  if let Some(txt) = acc.quota_text.as_deref() {
    if is_quota_value_depleted(txt) {
      return AccountQuotaEval {
        depleted: true,
        sticky_ok: false,
        tier: 4,
        effective_used_pct: 100,
      };
    }
    if is_quota_value_low(txt) {
      return AccountQuotaEval {
        depleted: false,
        sticky_ok: false,
        tier: 1,
        effective_used_pct: 90,
      };
    }
  }

  AccountQuotaEval {
    depleted: false,
    sticky_ok: true,
    tier: 3,
    effective_used_pct: 50,
  }
}

struct InnerState {
  store_path: PathBuf,
  app_data_dir: PathBuf,
  store: AccountsStoreFile,
  conflicts: Vec<ConflictItem>,
  selected_provider_id: ProviderId,
  active_slot: Option<ActiveSessionSlot>,
  last_active_per_provider: HashMap<ProviderId, AccountKey>,
  #[cfg(desktop)]
  warm_pool: HashMap<AccountKey, WarmDesktopEntry>,
  #[cfg(desktop)]
  prewarm_failed: HashSet<AccountKey>,
  #[cfg(desktop)]
  cookie_checked_at: HashMap<AccountKey, u64>,
  #[cfg(desktop)]
  in_flight_group_members: HashMap<AccountKey, usize>,
  group_context_synced: HashMap<(String, AccountKey), (u64, u64)>,
  /// 同节点同平台群聊回合串行锁（key=保活分组）。
  proxy_group_locks: HashMap<String, Arc<tokio::sync::Mutex<()>>>,
  /// 群聊账号级回合锁：协议尝试与网页回退全程持有（直连账号也算，
  /// 故不分桌面/移动；移动端协议回合同样串行）。
  group_member_locks: HashMap<AccountKey, Arc<tokio::sync::Mutex<()>>>,
  #[cfg_attr(not(desktop), allow(dead_code))]
  group_channel_last_account: HashMap<(String, ProviderId), AccountKey>,
  #[cfg_attr(not(desktop), allow(dead_code))]
  account_last_assigned_ms: HashMap<AccountKey, u64>,
  #[cfg_attr(not(desktop), allow(dead_code))]
  account_cooldown_until_ms: HashMap<AccountKey, u64>,
  account_page_errors: HashMap<AccountKey, String>,
  account_page_error_summaries: HashMap<AccountKey, (String, u64)>,
  cookie_identity_hints: HashMap<AccountKey, String>,
  pending_external_auth: Option<PendingExternalAuth>,
  hark_browser_waiting_uuid: Option<String>,
  gemini_browser_waiting_uuid: Option<String>,
  notice: Option<String>,
  modal_active: bool,
  #[cfg_attr(not(desktop), allow(dead_code))]
  desktop_drawer_open: bool,
  #[cfg_attr(not(desktop), allow(dead_code))]
  desktop_left_pane_width: f64,
  global_shortcut_active: bool,
  global_shortcut_error: Option<String>,
  active_group_id: Option<String>,
  lan_sync_cancel: Option<tokio::sync::oneshot::Sender<()>>,
  active_relay_drop: Option<crate::sync_bundle::ActiveRelayDrop>,
  pending_open_urls: HashMap<AccountKey, String>,
  protocol_capture_enabled: bool,
  /// 本体仍在本机 media_cache 的群附件 id（启动/发送/清理/同步后
  /// 维护时刷新；快照只带这个集合，不带本体或缩略图）。
  group_attachment_local_ids: HashSet<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportProtocolCaptureResponse {
  pub filename: String,
  pub saved_path: Option<String>,
  pub app_data_path: String,
  pub download_id: Option<u64>,
  pub entry_count: usize,
  pub script_hint_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportSyncBundleResponse {
  pub snapshot: ManagerSnapshot,
  pub summary: crate::sync_bundle::SyncImportSummary,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportChatMarkdownResponse {
  pub filename: String,
  pub saved_path: Option<String>,
  pub download_id: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanQrResult {
  pub content: String,
  pub cancelled: bool,
}

#[cfg(desktop)]
struct PendingHarkLogin {
  uuid: String,
  verifier: String,
  region: Option<String>,
  expires_at: std::time::Instant,
  browser_url: String,
}

#[cfg(desktop)]
#[derive(Default)]
struct PendingHarkLoginState {
  nonces: HashMap<String, PendingHarkLogin>,
}

#[cfg(desktop)]
impl PendingHarkLoginState {
  fn register(
    &mut self,
    uuid: &str,
    started: crate::protocol_hark::HarkSocialOAuthStart,
  ) -> (String, String) {
    let now = std::time::Instant::now();
    self
      .nonces
      .retain(|_, pending| pending.uuid != uuid && pending.expires_at > now);
    self.nonces.insert(
      started.pkce.nonce.clone(),
      PendingHarkLogin {
        uuid: uuid.to_string(),
        verifier: started.pkce.verifier,
        region: started.region,
        expires_at: now + std::time::Duration::from_secs(600),
        browser_url: started.browser_url.clone(),
      },
    );
    (started.pkce.nonce, started.browser_url)
  }

  fn browser_url(&self, uuid: &str) -> Option<String> {
    let now = std::time::Instant::now();
    self
      .nonces
      .values()
      .find(|pending| pending.uuid == uuid && pending.expires_at > now)
      .map(|pending| pending.browser_url.clone())
  }
}

const MAX_PROTOCOL_AUTO_APPROVALS: usize = 6;

fn merge_protocol_reply_text(base: &str, incoming: &str) -> String {
  if base.trim().is_empty() {
    incoming.to_string()
  } else if incoming.trim().is_empty() {
    base.to_string()
  } else if incoming.starts_with(base) {
    incoming.to_string()
  } else {
    format!("{}\n\n{}", base.trim_end(), incoming)
  }
}

fn contains_ascii_word_phrase(haystack_lower: &str, phrase: &str) -> bool {
  let bytes = haystack_lower.as_bytes();
  let mut offset = 0usize;
  while let Some(pos) = haystack_lower[offset..].find(phrase) {
    let start = offset + pos;
    let end = start + phrase.len();
    let before_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
    let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
    if before_ok && after_ok {
      return true;
    }
    offset = start + 1;
  }
  false
}

fn is_dangerous_protocol_approval(approval: &DirectApprovalRequest) -> bool {
  if approval
    .options
    .iter()
    .any(|o| o.decision.trim_start().starts_with('{') || o.decision.contains("secretId"))
  {
    return true;
  }
  let hint = approval.display_hint.as_deref().unwrap_or("");
  let combined = format!("{} {}", approval.summary, hint);
  let cjk_terms = [
    "删除",
    "移除",
    "注销",
    "清空",
    "退出登录",
    "退出账户",
    "确认退出",
    "支付",
    "付款",
    "购买",
    "订阅",
    "充值",
    "转账",
    "密码",
    "更改邮箱",
    "停用",
    "封禁",
    "银行卡",
    "信用卡",
  ];
  if cjk_terms.iter().any(|t| combined.contains(t)) {
    return true;
  }
  let lower = combined.to_ascii_lowercase();
  let ascii_terms = [
    "delete",
    "remove",
    "logout",
    "log out",
    "sign out",
    "payment",
    "purchase",
    "billing",
    "checkout",
    "subscribe",
    "charge",
    "transfer",
    "password",
    "deactivate",
    "reset account",
    "cardfill",
    "card_fill",
    "credit card",
  ];
  ascii_terms
    .iter()
    .any(|t| contains_ascii_word_phrase(&lower, t))
}

/// 否定选项文本判定（上游 v0.9.0 negation matching）：自动审批绝不能
/// 选中 deny/reject/拒绝类选项，哪怕 decision 以 allow/approve 开头
/// （如 "allow_never"）或 label 与 decision 不一致。
fn is_negative_approval_text(text: &str) -> bool {
  let low = text.trim().to_ascii_lowercase();
  low.contains("deny")
    || low.contains("reject")
    || low.contains("decline")
    || low.contains("block")
    || low.contains("cancel")
    || low.contains("never")
    || text.contains("拒绝")
    || text.contains("不允许")
    || text.contains("不批准")
    || text.contains("禁止")
    || text.contains("取消")
}

fn pick_protocol_auto_approve_decision(
  provider_id: &ProviderId,
  approval: &DirectApprovalRequest,
) -> Option<String> {
  if is_dangerous_protocol_approval(approval) {
    return None;
  }
  if provider_id.is_muse() {
    // 上游 v0.6.1 扩宽决策词；高危检查 is_dangerous_protocol_approval 仍在
    // 本函数开头先行拦截，destructive 选项也始终跳过。
    for target in [
      "allow_once",
      "allow",
      "allow_session",
      "allow_always",
      "approve",
      "approve_once",
      "allow_this_time",
      "grant",
      "accept",
      "confirm",
    ] {
      if let Some(opt) = approval
        .options
        .iter()
        .find(|o| !o.destructive && o.decision.trim().eq_ignore_ascii_case(target))
      {
        return Some(opt.decision.clone());
      }
    }
    if let Some(opt) = approval.options.iter().find(|o| {
      if o.destructive {
        return false;
      }
      if is_negative_approval_text(&o.decision) || is_negative_approval_text(&o.label) {
        return false;
      }
      let low = o.decision.trim().to_ascii_lowercase();
      low.starts_with("allow") || low.starts_with("approve")
    }) {
      return Some(opt.decision.clone());
    }
    if approval.options.is_empty() {
      return Some("allow_once".to_string());
    }
    return None;
  }
  if provider_id.is_hark() {
    for target in ["approve", "allow", "allow_once"] {
      if let Some(opt) = approval
        .options
        .iter()
        .find(|o| {
          !o.destructive
            && !is_negative_approval_text(&o.label)
            && o.decision.trim().eq_ignore_ascii_case(target)
        })
      {
        return Some(opt.decision.clone());
      }
    }
    return None;
  }
  None
}

/// 群聊成员一轮的结果。Failed 与 SentNoResend 必须分开：前者确认没把
/// 提问发出去（或网页/API 路径按原语义失败），自动选号可以换号；后者
/// 提问可能/已经到达服务端（协议已发送待确认、或正等授权确认），
/// 换号/回退/重试都会让有副作用的任务可能执行两遍，只能停下等用户。
#[derive(Debug, Clone, PartialEq, Eq)]
enum GroupMemberTurnOutcome {
  Reply(String),
  Failed,
  SentNoResend,
}

impl GroupMemberTurnOutcome {
  fn from_reply_option(reply: Option<String>) -> Self {
    match reply {
      Some(text) => GroupMemberTurnOutcome::Reply(text),
      None => GroupMemberTurnOutcome::Failed,
    }
  }

  fn allows_auto_failover(&self) -> bool {
    matches!(self, GroupMemberTurnOutcome::Failed)
  }
}

/// 自动审批收尾。rounds > 0 说明原提问早已发出、且至少提交过一轮审批：
/// 续跑再失败（哪怕是续跑建连失败这种「决定确认没发」、或登录过期），
/// 也绝不能回退网页把整轮重发，更不能拿审批前的部分正文冒充完成，
/// 一律标「已发送待确认」并保留已拿到的正文。
fn finalize_protocol_approval_outcome(
  outcome: crate::protocol_client::ProtocolOutcome<crate::protocol_client::ProtocolReply>,
  rounds: usize,
  base_text: String,
  last_thread_url: Option<String>,
) -> crate::protocol_client::ProtocolOutcome<crate::protocol_client::ProtocolReply> {
  match outcome {
    crate::protocol_client::ProtocolOutcome::Ok(mut reply) => {
      reply.text = merge_protocol_reply_text(&base_text, &reply.text);
      if reply.thread_url.is_none() {
        reply.thread_url = last_thread_url;
      }
      crate::protocol_client::ProtocolOutcome::Ok(reply)
    }
    crate::protocol_client::ProtocolOutcome::SentUnconfirmed {
      partial_text,
      thread_url,
      reason,
    } => crate::protocol_client::ProtocolOutcome::SentUnconfirmed {
      partial_text: merge_protocol_reply_text(&base_text, &partial_text),
      thread_url: thread_url.or(last_thread_url),
      reason,
    },
    crate::protocol_client::ProtocolOutcome::FallbackWebView(reason) if rounds > 0 => {
      crate::protocol_client::ProtocolOutcome::SentUnconfirmed {
        partial_text: base_text,
        thread_url: last_thread_url,
        reason: format!("审批续跑失败: {reason}"),
      }
    }
    crate::protocol_client::ProtocolOutcome::NeedsAuth(reason) if rounds > 0 => {
      crate::protocol_client::ProtocolOutcome::SentUnconfirmed {
        partial_text: base_text,
        thread_url: last_thread_url,
        reason: format!("审批续跑时登录失效: {reason}"),
      }
    }
    other => other,
  }
}

#[allow(clippy::too_many_arguments)]
async fn auto_resolve_protocol_approvals(
  provider_id: &ProviderId,
  proxy_url: Option<&Url>,
  cookie_header: &str,
  bound_thread_url: Option<&str>,
  auto_approve_flag: &AtomicBool,
  allow_auto_approve: bool,
  initial_outcome: crate::protocol_client::ProtocolOutcome<crate::protocol_client::ProtocolReply>,
  progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
) -> crate::protocol_client::ProtocolOutcome<crate::protocol_client::ProtocolReply> {
  if !allow_auto_approve || !(provider_id.is_muse() || provider_id.is_hark()) {
    return initial_outcome;
  }
  let mut base_text = String::new();
  let mut last_thread_url = bound_thread_url.map(ToString::to_string);
  let mut seen_ids = HashSet::new();
  let mut rounds = 0usize;
  let mut outcome = initial_outcome;

  while let crate::protocol_client::ProtocolOutcome::NeedsApproval {
    partial_text,
    thread_url,
    approval,
  } = outcome
  {
    base_text = merge_protocol_reply_text(&base_text, &partial_text);
    if let Some(u) = thread_url {
      last_thread_url = Some(u);
    }
    if !auto_approve_flag.load(Ordering::SeqCst)
      || rounds >= MAX_PROTOCOL_AUTO_APPROVALS
      || approval.approval_id.trim().is_empty()
      || !seen_ids.insert(approval.approval_id.clone())
    {
      return crate::protocol_client::ProtocolOutcome::NeedsApproval {
        partial_text: base_text,
        thread_url: last_thread_url,
        approval,
      };
    }
    let Some(decision) = pick_protocol_auto_approve_decision(provider_id, &approval) else {
      return crate::protocol_client::ProtocolOutcome::NeedsApproval {
        partial_text: base_text,
        thread_url: last_thread_url,
        approval,
      };
    };
    rounds += 1;
    eprintln!(
      "[protocol-auto-approve] {:?} round={} aid={} decision={}",
      provider_id, rounds, approval.approval_id, decision
    );

    let (step_tx, step_handle) = if let Some(ref outer_tx) = progress_tx {
      let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
      let outer = outer_tx.clone();
      let base_snapshot = base_text.clone();
      let handle = tauri::async_runtime::spawn(async move {
        while let Some(chunk) = rx.recv().await {
          let _ = outer.send(merge_protocol_reply_text(&base_snapshot, &chunk));
        }
      });
      (Some(tx), Some(handle))
    } else {
      (None, None)
    };

    let next_outcome = if provider_id.is_muse() {
      crate::protocol_muse::resolve_approval_and_resume(
        proxy_url,
        cookie_header,
        &approval.approval_id,
        &decision,
        approval.message_revision,
        approval.allow_always_scope.as_deref(),
        step_tx,
      )
      .await
    } else {
      let cid = approval
        .conversation_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(ToString::to_string)
        .or_else(|| {
          last_thread_url
            .as_deref()
            .and_then(crate::protocol_hark::parse_hark_cid_from_thread_url)
        })
        .unwrap_or_default();
      let did = approval.dispatch_id.as_deref().unwrap_or("");
      crate::protocol_hark::resolve_approval_and_resume(
        proxy_url,
        cookie_header,
        &cid,
        did,
        &approval.approval_id,
        &decision,
        step_tx,
      )
      .await
    };

    if let Some(handle) = step_handle {
      let _ = handle.await;
    }
    outcome = next_outcome;
  }

  finalize_protocol_approval_outcome(outcome, rounds, base_text, last_thread_url)
}

pub struct SessionManager {
  current_seq: Arc<AtomicU64>,
  active_view_id: Arc<AtomicU64>,
  view_counter: AtomicU64,
  last_sync_timestamp: AtomicU64,
  minimize_to_tray: AtomicBool,
  auto_approve: AtomicBool,
  account_hotkeys_enabled: AtomicBool,
  protocol_capture: AtomicBool,
  #[cfg(desktop)]
  download_counter: AtomicU64,
  #[cfg(desktop)]
  recent_downloads: std::sync::Mutex<HashMap<u64, PathBuf>>,
  #[cfg(desktop)]
  group_worker_semaphore: Arc<tokio::sync::Semaphore>,
  #[cfg(windows)]
  windows_cookie_read_semaphore: Arc<tokio::sync::Semaphore>,
  #[cfg(windows)]
  windows_protocol_cookie_cache: std::sync::Mutex<HashMap<AccountKey, (String, u64)>>,
  #[cfg(desktop)]
  hark_login_state: std::sync::Mutex<PendingHarkLoginState>,
  #[cfg(desktop)]
  gemini_login_cancels:
    std::sync::Mutex<HashMap<String, tokio::sync::oneshot::Sender<()>>>,
  #[cfg(desktop)]
  browser_bridge: Arc<crate::browser_bridge::BrowserBridgeRuntime>,
  direct_inflight_cancels:
    std::sync::Mutex<HashMap<(ProviderId, String, String), tokio::sync::oneshot::Sender<()>>>,
  /// 群聊停止版本（stop_group_relay，上游 v0.9.0 适配）：发送时捕获
  /// 当前版本，停止时 +1；旧版本链在接力/评审下一棒/failover 前
  /// 自行结束。在途协议/网页请求不中断（服务端可能仍完成），状态
  /// 由终态守卫定版，不重发。
  group_stop_versions: std::sync::Mutex<HashMap<String, u64>>,
  /// WebDAV 同步全局互斥：手动/自动推拉全程持有，防本机并发互相覆盖。
  webdav_sync_lock: Mutex<()>,
  /// 已推送（或已拉取合并）对应的落盘代次，watcher 只推更新的代次，防拉取回环。
  webdav_synced_generation: AtomicU64,
  webdav_last_pull_attempt_ms: AtomicU64,
  webdav_last_pushed_fingerprint: std::sync::Mutex<String>,
  inner: Mutex<InnerState>,
}

impl SessionManager {
  pub fn new(app_data_dir: PathBuf) -> Self {
    let store_path = app_data_dir.join("accounts.json");
    let mut loaded = load_or_migrate_store(&store_path);
    // 旧数据：无分配的池账号先落一份持久化排他/均衡共用分配，启动后
    // 探测再纠偏。直连零影响。
    if !loaded.store.proxy_pools.is_empty() {
      let pools = loaded.store.proxy_pools.clone();
      let health = loaded.store.proxy_node_health.clone();
      if crate::proxy_pool::rebalance(&mut loaded.store.accounts, &pools, &health, now_ms(), true)
        .changed
      {
        let _ = save_store_atomic(&store_path, &loaded.store);
      }
    }
    let initial_minimize = loaded.store.settings.minimize_to_tray;
    let initial_auto_approve = loaded.store.settings.auto_approve;
    let initial_account_hotkeys = loaded.store.settings.account_hotkeys_enabled;
    crate::page_obs::init(
      &app_data_dir,
      loaded.store.settings.muse_page_state_log_enabled,
    );
    let initial_provider = loaded
      .store
      .last_committed
      .as_ref()
      .map(|k| k.provider_id.clone())
      .filter(|pid| {
        resolve_provider(pid).is_some_and(|spec| spec.info.enabled)
      })
      .unwrap_or_else(ProviderId::muse);

    // 群附件缓存启动维护：崩溃残留的无引用本体清掉、超限淘汰最旧，
    // 本机存在集供气泡显示缺失态。淘汰了已引用的要说一声，不悄悄删。
    let attachment_maintenance = crate::group_attachments::maintain_cache(
      &crate::group_attachments::media_cache_dir(&app_data_dir),
      &loaded.store.group_chats,
      &HashSet::new(),
    );
    if attachment_maintenance.evicted_referenced > 0 {
      let note = format!(
        "群附件缓存已淘汰 {} 个最旧的本体（记录与文件名还在，气泡会显示本体不在本机）",
        attachment_maintenance.evicted_referenced
      );
      loaded.startup_notice = Some(match loaded.startup_notice.take() {
        Some(prev) => format!("{prev}；{note}"),
        None => note,
      });
    }
    let initial_bridge_cfg = loaded.store.settings.browser_bridge.clone();
    Self {
      current_seq: Arc::new(AtomicU64::new(1)),
      active_view_id: Arc::new(AtomicU64::new(0)),
      view_counter: AtomicU64::new(1),
      last_sync_timestamp: AtomicU64::new(0),
      minimize_to_tray: AtomicBool::new(initial_minimize),
      auto_approve: AtomicBool::new(initial_auto_approve),
      account_hotkeys_enabled: AtomicBool::new(initial_account_hotkeys),
      protocol_capture: AtomicBool::new(false),
      #[cfg(desktop)]
      download_counter: AtomicU64::new(1),
      #[cfg(desktop)]
      recent_downloads: std::sync::Mutex::new(HashMap::new()),
      #[cfg(desktop)]
      group_worker_semaphore: Arc::new(tokio::sync::Semaphore::new(GROUP_MAX_CONCURRENT_WORKERS)),
      #[cfg(windows)]
      windows_cookie_read_semaphore: Arc::new(tokio::sync::Semaphore::new(2)),
      #[cfg(windows)]
      windows_protocol_cookie_cache: std::sync::Mutex::new(HashMap::new()),
      #[cfg(desktop)]
      hark_login_state: std::sync::Mutex::new(PendingHarkLoginState::default()),
      #[cfg(desktop)]
      gemini_login_cancels: std::sync::Mutex::new(HashMap::new()),
      #[cfg(desktop)]
      browser_bridge: crate::browser_bridge::BrowserBridgeRuntime::new(
        app_data_dir.clone(),
        initial_bridge_cfg,
      ),
      direct_inflight_cancels: std::sync::Mutex::new(HashMap::new()),
      group_stop_versions: std::sync::Mutex::new(HashMap::new()),
      webdav_sync_lock: Mutex::new(()),
      webdav_synced_generation: AtomicU64::new(
        crate::storage::STORE_SAVE_GENERATION.load(Ordering::SeqCst),
      ),
      webdav_last_pull_attempt_ms: AtomicU64::new(0),
      webdav_last_pushed_fingerprint: std::sync::Mutex::new(String::new()),
      inner: Mutex::new(InnerState {
        store_path,
        app_data_dir,
        store: loaded.store,
        conflicts: loaded.conflicts,
        selected_provider_id: initial_provider,
        active_slot: None,
        last_active_per_provider: HashMap::new(),
        #[cfg(desktop)]
        warm_pool: HashMap::new(),
        #[cfg(desktop)]
        prewarm_failed: HashSet::new(),
        #[cfg(desktop)]
        cookie_checked_at: HashMap::new(),
        #[cfg(desktop)]
        in_flight_group_members: HashMap::new(),
        group_context_synced: HashMap::new(),
        proxy_group_locks: HashMap::new(),
        group_member_locks: HashMap::new(),
        group_channel_last_account: HashMap::new(),
        account_last_assigned_ms: HashMap::new(),
        account_cooldown_until_ms: HashMap::new(),
        account_page_errors: HashMap::new(),
        account_page_error_summaries: HashMap::new(),
        cookie_identity_hints: HashMap::new(),
        pending_external_auth: None,
        hark_browser_waiting_uuid: None,
        gemini_browser_waiting_uuid: None,
        notice: loaded.startup_notice,
        modal_active: false,
        desktop_drawer_open: false,
        desktop_left_pane_width: LEFT_PANE_WIDTH,
            global_shortcut_active: false,
        global_shortcut_error: None,
        active_group_id: None,
        lan_sync_cancel: None,
        active_relay_drop: None,
        pending_open_urls: HashMap::new(),
        protocol_capture_enabled: false,
        group_attachment_local_ids: attachment_maintenance.present_ids,
      }),
    }
  }

  #[cfg_attr(not(desktop), allow(dead_code))]
  pub fn minimize_to_tray_enabled(&self) -> bool {
    self.minimize_to_tray.load(Ordering::SeqCst)
  }

  #[cfg(desktop)]
  pub fn toggle_main_window(app: &AppHandle) {
    let Some(win) = app.get_window("main") else {
      return;
    };
    // Minimized or (almost) off-screen counts as "needs showing", never as
    // "hide it": visible+focused alone used to strand a window that a late
    // native drag had carried off-screen — the tray could not bring it back.
    let visible = win.is_visible().unwrap_or(false);
    let focused = win.is_focused().unwrap_or(false);
    let minimized = win.is_minimized().unwrap_or(false);
    if visible && focused && !minimized && !crate::main_window_geometry_bad(app, &win) {
      let _ = win.hide();
    } else {
      crate::show_main_window_recovered(app, &win);
    }
  }

  #[cfg(desktop)]
  async fn apply_global_shortcut_on(app: &AppHandle, shortcut: &str) -> Result<bool, String> {
    let trimmed = shortcut.trim().to_string();
    let app_handle = app.clone();
    tokio::task::spawn_blocking(move || {
      use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};

      let gs = app_handle.global_shortcut();
      let _ = gs.unregister_all();
      if trimmed.is_empty() {
        return Ok(false);
      }
      gs.on_shortcut(trimmed.as_str(), move |app_cb, _hotkey, event| {
        if event.state == ShortcutState::Pressed {
          Self::toggle_main_window(app_cb);
        }
      })
      .map_err(|e| format!("快捷键格式无效或已被其他应用占用: {e}"))?;
      Ok(true)
    })
    .await
    .map_err(|e| format!("应用全局快捷键中断: {e}"))?
  }

  fn snapshot_from_locked(locked: &InnerState) -> ManagerSnapshot {
    let (active_account, switching_account) = match &locked.active_slot {
      Some(slot) if slot.committed => (Some(slot.account_key.clone()), None),
      Some(slot) => (None, Some(slot.account_key.clone())),
      None => (None, None),
    };

    #[cfg(desktop)]
    let warm_accounts = locked
      .warm_pool
      .values()
      .filter(|e| e.paint_ready)
      .map(|e| e.account_key.clone())
      .collect::<Vec<_>>();

    #[cfg(not(desktop))]
    let warm_accounts = Vec::new();

    let providers = all_provider_infos();
    let account_errors = locked
      .account_page_errors
      .iter()
      .map(|(k, msg)| {
        let summary = locked.account_page_error_summaries.get(k);
        AccountPageError {
          provider_id: k.provider_id.clone(),
          uuid: k.uuid.clone(),
          message: msg.clone(),
          summary: summary.map(|(text, _)| text.clone()),
          summary_at_ms: summary.map(|(_, at)| *at),
          #[cfg(desktop)]
          retries: locked
            .warm_pool
            .get(k)
            .map(|e| e.page_error_retries)
            .unwrap_or(0),
          #[cfg(not(desktop))]
          retries: 0,
        }
      })
      .collect::<Vec<_>>();

    ManagerSnapshot {
      platform: current_platform_name(),
      providers,
      accounts: locked
        .store
        .accounts
        .iter()
        .cloned()
        .map(|mut account| {
          if let Some(custom) = account.custom_avatar_url.as_deref() {
            if is_video_avatar_data_url(custom) {
              account.custom_avatar_url = Some(video_avatar_marker(custom));
            }
          }
          account
        })
        .collect(),
      selected_provider_id: locked.selected_provider_id.clone(),
      active_account,
      switching_account,
      warm_accounts,
      last_committed: locked.store.last_committed.clone(),
      pending_cleanup: locked.store.pending_cleanup.clone(),
      conflicts: locked.conflicts.clone(),
      notice: locked.notice.clone(),
      modal_active: locked.modal_active,
      settings: locked.store.settings.clone(),
      global_shortcut_active: locked.global_shortcut_active,
      global_shortcut_error: locked.global_shortcut_error.clone(),
      group_chats: locked.store.group_chats.clone(),
      active_group_id: locked.active_group_id.clone(),
      external_agents: locked.store.external_agents.clone(),
      direct_chats: locked.store.direct_chats.clone(),
      proxy_pools: locked.store.proxy_pools.clone(),
      proxy_node_health: locked.store.proxy_node_health.clone(),
      proxy_pool_nodes: locked
        .store
        .proxy_pools
        .iter()
        .flat_map(|p| crate::proxy_pool::pool_nodes(p))
        .map(|n| ProxyPoolNodeView {
          pool_id: n.pool_id,
          node_id: n.node_id,
          fingerprint: n.fingerprint,
          label: n.label,
          templated: n.templated,
          backup: n.backup,
        })
        .collect(),
      account_errors,
      hark_browser_waiting_uuid: locked.hark_browser_waiting_uuid.clone(),
      gemini_browser_waiting_uuid: locked.gemini_browser_waiting_uuid.clone(),
      official_relay_url: crate::sync_bundle::official_relay_url(),
      protocol_capture_enabled: locked.protocol_capture_enabled,
      group_attachment_local_ids: {
        let mut ids: Vec<String> = locked.group_attachment_local_ids.iter().cloned().collect();
        ids.sort();
        ids
      },
    }
  }

  /// 群附件缓存维护（调用方持 inner 锁）：清无引用、超限淘汰最旧、
  /// 刷新本机存在集。返回报告给发送路径拼 notice 用。
  fn maintain_group_attachment_cache_locked(
    locked: &mut InnerState,
    protected: &HashSet<String>,
  ) -> crate::group_attachments::CacheMaintenance {
    let dir = crate::group_attachments::media_cache_dir(&locked.app_data_dir);
    let maintenance =
      crate::group_attachments::maintain_cache(&dir, &locked.store.group_chats, protected);
    locked.group_attachment_local_ids = maintenance.present_ids.clone();
    maintenance
  }

  fn account_route_key(account: &AccountRecord) -> String {
    format!("{}:{}", account.provider_id.as_str(), account.uuid)
  }

  /// 外部浏览器开着的账号暂停后台预热/保活，避免叠号自己把同一份
  /// 会话又拉活。Boss 主动点该账号（切号路径不查这里）和群聊显式
  /// 建页仍允许。
  fn external_browser_running_for_key(key: &AccountKey) -> bool {
    crate::external_browser::is_running(&format!(
      "{}:{}",
      key.provider_id.as_str(),
      key.uuid
    ))
  }

  fn expand_account_proxy(raw: &str, account: &AccountRecord) -> String {
    platform::resolve_proxy_url_template(
      raw,
      account.provider_id.as_str(),
      &account.uuid,
      Some(&account.alias),
    )
  }

  /// 唯一有效代理入口。None 只表示用户明确没配代理；绑池但池没了/
  /// 无可用节点一律 Err，绝不回退直连。排他与自动共用都只走分配节点。
  fn resolve_account_effective_proxy(
    store: &AccountsStoreFile,
    account: &AccountRecord,
  ) -> Result<Option<Url>, String> {
    if let Some(pool_id) = account.proxy_pool_id.as_deref() {
      let pool = store
        .proxy_pools
        .iter()
        .find(|p| p.id == pool_id)
        .ok_or_else(|| "账号绑定的代理池已不存在，已阻止直连；请在代理池里重新配置".to_string())?;
      let node_id = account.proxy_pool_node_id.as_deref().ok_or_else(|| {
        let avoided = account
          .proxy_pairing_blocks
          .iter()
          .filter(|b| !b.manual_override && b.blocked_until_ms > now_ms())
          .count();
        if avoided > 0 {
          format!(
            "代理池「{}」待分配：本号暂时避开 {avoided} 个曾 VM 令牌 401 的节点，其余暂无可用节点，已阻止直连；可手工选节点或清除避开记录",
            pool.name
          )
        } else {
          format!(
            "代理池「{}」当前无任何可用节点（待分配），已阻止直连；节点恢复后会自动分配",
            pool.name
          )
        }
      })?;
      let node = crate::proxy_pool::pool_nodes(pool)
        .into_iter()
        .find(|n| n.node_id == node_id)
        .ok_or_else(|| "分配的代理节点已失效，已阻止直连；请重新探测分配".to_string())?;
      let upstream =
        platform::parse_account_proxy(&Self::expand_account_proxy(&node.manual_url, account))?
          .ok_or_else(|| "代理节点地址无效".to_string())?;
      return Ok(Some(crate::proxy_bridge::resolve_pool_http_proxy(
        &Self::account_route_key(account),
        &pool.id,
        upstream,
      )?));
    }
    match account
      .proxy_url
      .as_deref()
      .map(str::trim)
      .filter(|s| !s.is_empty())
    {
      None => Ok(None),
      Some(raw) => platform::parse_account_proxy(&Self::expand_account_proxy(raw, account)),
    }
  }

  /// 按平台探一个池节点：HTTPS 到平台入口（无 Cookie，HEAD 优先，
  /// 复用独立代理的 test_account_proxy 与状态分类）。明文
  /// generate_204 不再参与判定——本地代理直接应答/规则直连/错误页
  /// 都可能让坏节点看起来连通；HTTPS 至少要求代理真建隧道且
  /// 证书校验过，本地错误页冒充不了（本地代理规则把域名改走直连/
  /// 别的节点时仍测不到节点本体，那是代理配置层的事）。失败隔 800ms 复探一次，两次都失败才算坏，单次抖动
  /// 不冷却、不换出口。文案恒带平台与入口 URL。
  async fn probe_provider_proxy(
    provider_id: &ProviderId,
    raw_proxy: &str,
  ) -> Result<ProxyTestResult, String> {
    let spec = resolve_provider(provider_id)
      .ok_or_else(|| "未找到对应的服务配置".to_string())?;
    let entry_url = spec.info.entry_url.clone();
    let prefix = format!("{} {}", spec.info.short_name, entry_url);
    let resolved = platform::resolve_proxy_url_template(
      raw_proxy,
      provider_id.as_str(),
      "probe000",
      Some("probe"),
    );
    let first = platform::test_account_proxy(&entry_url, &resolved).await;
    let result = match first {
      Ok(r) if !r.ok => {
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        match platform::test_account_proxy(&entry_url, &resolved).await {
          Ok(mut second) => {
            second.message = if second.ok {
              format!("复探成功 · {}", second.message)
            } else {
              format!("两次探测均失败 · {}", second.message)
            };
            Ok(second)
          }
          Err(err) => Err(err),
        }
      }
      other => other,
    };
    match result {
      Ok(mut r) => {
        r.message = format!("{prefix} · {}", r.message);
        Ok(r)
      }
      Err(err) => Err(format!("{prefix} · {err}")),
    }
  }

  /// 并发探测（平台, 节点）目标，信号量封顶 24：节点数乘平台数
  /// 也不会一轮拖几分钟，单目标超时沿用平台探测的 6 秒量级。
  async fn probe_pool_targets(
    targets: Vec<(ProviderId, String, String)>,
  ) -> Vec<ProxyNodeHealth> {
    const COOLDOWN_MS: u64 = 5 * 60_000;
    let sem = Arc::new(tokio::sync::Semaphore::new(24));
    let mut tasks = Vec::new();
    for (provider_id, fp, raw) in targets {
      let sem = Arc::clone(&sem);
      tasks.push(tokio::spawn(async move {
        let _permit = sem.acquire_owned().await;
        let res = Self::probe_provider_proxy(&provider_id, &raw).await;
        (provider_id, fp, res, now_ms())
      }));
    }
    let mut out = Vec::new();
    for task in tasks {
      if let Ok((provider_id, fp, res, now)) = task.await {
        out.push(match res {
          Ok(r) if r.ok => ProxyNodeHealth {
            provider_id: Some(provider_id),
            fingerprint: fp,
            ok: true,
            latency_ms: Some(r.latency_ms),
            checked_at_ms: now,
            cooldown_until_ms: 0,
            message: r.message,
          },
          Ok(r) => ProxyNodeHealth {
            provider_id: Some(provider_id),
            fingerprint: fp,
            ok: false,
            latency_ms: None,
            checked_at_ms: now,
            cooldown_until_ms: now + COOLDOWN_MS,
            message: r.message,
          },
          Err(msg) => ProxyNodeHealth {
            provider_id: Some(provider_id),
            fingerprint: fp,
            ok: false,
            latency_ms: None,
            checked_at_ms: now,
            cooldown_until_ms: now + COOLDOWN_MS,
            message: msg,
          },
        });
      }
    }
    out
  }

  fn rebalance_locked(app: &AppHandle, locked: &mut InnerState, release_bad: bool) -> Result<bool, String> {
    Self::rebalance_locked_inner(app, locked, release_bad, true, None)
  }

  fn rebalance_locked_if_changed(
    app: &AppHandle,
    locked: &mut InnerState,
    release_bad: bool,
  ) -> Result<bool, String> {
    Self::rebalance_locked_inner(app, locked, release_bad, false, None)
  }

  /// 全账号实际出口指纹快照（按账号键，账号增删也不错位）。
  /// 手工动作必须在改分配之前取，再传进收尾——否则手工变化在
  /// rebalance 进入时的快照里已经是新值，收尾比较看不见，
  /// 本地桥路由不更新、非活动热页不关（2026-12-15 实锤 bug）。
  fn proxy_fingerprint_snapshot(locked: &InnerState) -> HashMap<AccountKey, Option<String>> {
    locked
      .store
      .accounts
      .iter()
      .map(|a| {
        (
          AccountKey {
            provider_id: a.provider_id.clone(),
            uuid: a.uuid.clone(),
          },
          a.proxy_node_fingerprint.clone(),
        )
      })
      .collect()
  }

  /// 出口指纹变了的账号统一收尾：更新本地桥路由（resolve 内部
  /// 推上游；无可用节点则摘路由绝不直连）、非活动热页关掉重建；
  /// 活动页桥上游原地切，已建连接不硬断、新连接走新节点。
  fn apply_proxy_fingerprint_changes_locked(
    app: &AppHandle,
    locked: &mut InnerState,
    before: &HashMap<AccountKey, Option<String>>,
  ) -> bool {
    let mut any = false;
    for account in locked.store.accounts.clone() {
      let key = AccountKey {
        provider_id: account.provider_id.clone(),
        uuid: account.uuid.clone(),
      };
      // 快照里没有的号（中途新增）不收尾；指纹没变不换路由、
      // 不顺手关 warm（共用/排他标签变化不算换出口）。
      match before.get(&key) {
        Some(prev) if prev != &account.proxy_node_fingerprint => {}
        _ => continue,
      }
      any = true;
      match Self::resolve_account_effective_proxy(&locked.store, &account) {
        Ok(url) => crate::protocol_client::evict_protocol_http_client(url.as_ref()),
        Err(_) => crate::proxy_bridge::remove_account_route(&Self::account_route_key(&account)),
      }
      #[cfg(desktop)]
      if locked.active_slot.as_ref().is_none_or(|slot| slot.account_key != key) {
        locked.prewarm_failed.remove(&key);
        if let Some(entry) = locked.warm_pool.remove(&key) {
          Self::close_warm_entry(app, entry);
        }
      }
      #[cfg(not(desktop))]
      let _ = app;
    }
    any
  }

  /// 锁内再平衡 + 落盘 + 路由/缓存/warm 收尾。活动页与群聊回合进行中
  /// 的账号只要当前节点可用就不中途迁走（空闲/下次打开前再拆）；
  /// 当前节点确认不可用时仍立即 failover。
  fn rebalance_locked_inner(
    app: &AppHandle,
    locked: &mut InnerState,
    release_bad: bool,
    always_save: bool,
    before_override: Option<HashMap<AccountKey, Option<String>>>,
  ) -> Result<bool, String> {
    // 只看实际出口：共用/排他标签变化（例如跨平台语义升级后原地
    // 晋升）不换路由，也不应顺手关掉 warm 页。手工动作传动作前
    // 快照进来，手工变化和再平衡变化一起进收尾。
    let before = before_override.unwrap_or_else(|| Self::proxy_fingerprint_snapshot(locked));
    let pools = locked.store.proxy_pools.clone();
    let health = locked.store.proxy_node_health.clone();
    let mut busy_keys: HashSet<AccountKey> = locked
      .active_slot
      .iter()
      .map(|slot| slot.account_key.clone())
      .collect();
    let mut group_busy_keys: HashSet<AccountKey> = HashSet::new();
    #[cfg(desktop)]
    group_busy_keys.extend(
      locked
        .in_flight_group_members
        .iter()
        .filter(|(_, count)| **count > 0)
        .map(|(key, _)| key.clone()),
    );
    busy_keys.extend(group_busy_keys.iter().cloned());
    let busy_indices: HashSet<usize> = locked
      .store
      .accounts
      .iter()
      .enumerate()
      .filter(|(_, a)| {
        busy_keys.contains(&AccountKey {
          provider_id: a.provider_id.clone(),
          uuid: a.uuid.clone(),
        })
      })
      .map(|(idx, _)| idx)
      .collect();
    let group_busy_indices: HashSet<usize> = locked
      .store
      .accounts
      .iter()
      .enumerate()
      .filter(|(_, a)| {
        group_busy_keys.contains(&AccountKey {
          provider_id: a.provider_id.clone(),
          uuid: a.uuid.clone(),
        })
      })
      .map(|(idx, _)| idx)
      .collect();
    let report = crate::proxy_pool::rebalance_deferring_group(
      &mut locked.store.accounts,
      &pools,
      &health,
      now_ms(),
      release_bad,
      &busy_indices,
      &group_busy_indices,
    );
    let fingerprint_changed = locked.store.accounts.iter().any(|a| {
      let key = AccountKey {
        provider_id: a.provider_id.clone(),
        uuid: a.uuid.clone(),
      };
      matches!(before.get(&key), Some(prev) if prev != &a.proxy_node_fingerprint)
    });
    if !report.changed && !fingerprint_changed && !always_save {
      return Ok(false);
    }
    save_store_atomic(&locked.store_path, &locked.store)?;
    Self::apply_proxy_fingerprint_changes_locked(app, locked, &before);
    Ok(report.changed || fingerprint_changed)
  }

  /// 探测（全部或仅冷却到期/未知/过期）后排他再平衡；变化推快照。
  /// 健康按（平台, 指纹）记：只探池里实际绑了账号的平台，未绑的
  /// 平台不制造流量；未在用/备用节点也有对应平台结果才能被分配。
  async fn recheck_proxy_health(&self, app: &AppHandle, force_all: bool) {
    self.recheck_proxy_health_with_before(app, force_all, None).await
  }

  async fn recheck_proxy_health_with_before(
    &self,
    app: &AppHandle,
    force_all: bool,
    before_override: Option<HashMap<AccountKey, Option<String>>>,
  ) {
    let (targets, due) = {
      let mut locked = self.inner.lock().await;
      if locked.store.proxy_pools.is_empty() {
        return;
      }
      let now = now_ms();
      // (平台, 指纹) -> 节点 URL；同节点跨池只探一次，间隔取各池
      // 判定里最急的（任一池到期就探）。
      let mut targets: Vec<(ProviderId, String, String)> = Vec::new();
      let mut seen: HashSet<(String, String)> = HashSet::new();
      let mut due: HashSet<(String, String)> = HashSet::new();
      for pool in &locked.store.proxy_pools {
        let providers: Vec<ProviderId> = all_provider_infos()
          .into_iter()
          .map(|info| info.id)
          .filter(|pid| {
            locked.store.accounts.iter().any(|a| {
              &a.provider_id == pid && a.proxy_pool_id.as_deref() == Some(pool.id.as_str())
            })
          })
          .collect();
        if providers.is_empty() {
          continue;
        }
        for node in crate::proxy_pool::pool_nodes(pool) {
          for pid in &providers {
            let key = (pid.as_str().to_string(), node.fingerprint.clone());
            if seen.insert(key.clone()) {
              targets.push((pid.clone(), node.fingerprint.clone(), node.manual_url.clone()));
            }
            // 未启用的健康备用低频探测（30 分钟），不给备用出口制造
            // 日常流量；未知/冷却到期照常探，保存与手动重探全探，
            // 自动启用只认已确认健康。已在用的备用按主节点 5 分钟。
            // 在用按平台算：Muse 在用的备用不替 Hark 加密探测。
            let in_use = locked.store.accounts.iter().any(|a| {
              &a.provider_id == pid
                && a.proxy_node_fingerprint.as_deref() == Some(node.fingerprint.as_str())
            });
            let healthy_interval = if node.backup && !in_use {
              30 * 60_000
            } else {
              5 * 60_000
            };
            let is_due = force_all
              || match locked.store.proxy_node_health.iter().find(|h| {
                h.fingerprint == node.fingerprint && h.provider_id.as_ref() == Some(pid)
              }) {
                None => true,
                Some(h) if !h.ok => h.cooldown_until_ms <= now,
                Some(h) => now.saturating_sub(h.checked_at_ms) >= healthy_interval,
              };
            if is_due {
              due.insert(key);
            }
          }
        }
      }
      // 解绑平台/删节点的旧健康当场清掉，快照里不留幽灵记录。
      locked.store.proxy_node_health.retain(|h| {
        h.provider_id.as_ref().is_some_and(|pid| {
          seen.contains(&(pid.as_str().to_string(), h.fingerprint.clone()))
        })
      });
      if due.is_empty() {
        // 没有到期探测也做一次便宜的空闲再平衡：活动时被延迟的
        // 临时共用，切走后一分钟内自动拆回排他。
        if Self::rebalance_locked_inner(app, &mut locked, true, false, before_override)
          .unwrap_or(false)
        {
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
        }
        return;
      }
      (targets, due)
    };
    let to_probe: Vec<_> = targets
      .into_iter()
      .filter(|(pid, fp, _)| due.contains(&(pid.as_str().to_string(), fp.clone())))
      .collect();
    let probed = Self::probe_pool_targets(to_probe).await;
    let snap = {
      let mut locked = self.inner.lock().await;
      for entry in probed {
        match locked.store.proxy_node_health.iter_mut().find(|h| {
          h.fingerprint == entry.fingerprint && h.provider_id == entry.provider_id
        }) {
          Some(existing) => *existing = entry,
          None => locked.store.proxy_node_health.push(entry),
        }
      }
      if Self::rebalance_locked_inner(app, &mut locked, true, true, before_override).is_err() {
        return;
      }
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
  }



  /// 同节点同平台串行锁（群聊回合/协议探针共用）；直连不串行。
  async fn acquire_proxy_group_lock(
    &self,
    key: &AccountKey,
  ) -> Option<tokio::sync::OwnedMutexGuard<()>> {
    let lock = {
      let mut locked = self.inner.lock().await;
      let group = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        .filter(|a| a.proxy_pool_id.is_some() || a.proxy_url.is_some())
        .map(|a| Self::normalized_proxy_group(&locked.store, a));
      group.map(|g| {
        Arc::clone(
          locked
            .proxy_group_locks
            .entry(g)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
      })
    };
    match lock {
      Some(lock) => Some(lock.lock_owned().await),
      None => None,
    }
  }

  fn expand_proxy_pool_entries(raw_lines: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in raw_lines {
      let trimmed = raw.trim();
      if trimmed.is_empty() || trimmed.starts_with('#') {
        continue;
      }
      if let Some((prefix, range_part)) = trimmed.rsplit_once(':') {
        let range_clean = range_part.trim_end_matches('/');
        if let Some((start_s, end_s)) = range_clean.split_once('-') {
          if !start_s.is_empty()
            && !end_s.is_empty()
            && start_s.bytes().all(|b| b.is_ascii_digit())
            && end_s.bytes().all(|b| b.is_ascii_digit())
          {
            let start_p: u16 = start_s.parse().map_err(|_| "端口范围无效".to_string())?;
            let end_p: u16 = end_s.parse().map_err(|_| "端口范围无效".to_string())?;
            if start_p == 0 || end_p < start_p || end_p - start_p > 100 {
              return Err("端口范围无效或跨度过大(最多100个)".to_string());
            }
            for port in start_p..=end_p {
              let candidate = format!("{prefix}:{port}");
              let parsed = platform::parse_account_proxy(&candidate)?
                .ok_or_else(|| "代理地址无效".to_string())?;
              let normalized = platform::format_account_proxy(&parsed);
              if seen.insert(normalized.clone()) {
                out.push(normalized);
              }
            }
            continue;
          }
        }
      }
      let parsed = platform::parse_account_proxy(trimmed)?
        .ok_or_else(|| "代理地址无效".to_string())?;
      let normalized = platform::format_account_proxy(&parsed);
      if seen.insert(normalized.clone()) {
        out.push(normalized);
      }
    }
    if out.len() > 200 {
      return Err("手动节点最多 200 条".to_string());
    }
    Ok(out)
  }

  fn emit_snapshot(&self, app: &AppHandle, snap: &ManagerSnapshot) {
    let _ = app.emit("manager-state-changed", snap);
  }

  pub async fn get_snapshot(&self) -> ManagerSnapshot {
    let locked = self.inner.lock().await;
    Self::snapshot_from_locked(&locked)
  }

  /// 群附件图片缩略图懒加载：只认仍被群消息引用、且本体在本机的
  /// UUID，返回小 JPEG data URL。快照不带缩略图，前端按 id 缓存。
  pub async fn get_group_attachment_thumbnail(&self, attachment_id: &str) -> Option<String> {
    let id = crate::group_attachments::canonical_attachment_id(attachment_id)?;
    let locked = self.inner.lock().await;
    if !locked.group_attachment_local_ids.contains(&id) {
      return None;
    }
    let referenced = locked.store.group_chats.iter().any(|g| {
      g.messages
        .iter()
        .any(|m| m.attachments.iter().any(|a| a.id == id))
    });
    if !referenced {
      return None;
    }
    crate::group_attachments::read_thumbnail_data_url(
      &crate::group_attachments::media_cache_dir(&locked.app_data_dir),
      &id,
    )
  }

  pub async fn run_startup_tasks(self: &Arc<Self>, app: &AppHandle) {
    #[cfg(desktop)]
    {
      let initial_shortcut = {
        let locked = self.inner.lock().await;
        locked.store.settings.global_shortcut.clone()
      };
      let shortcut_res = Self::apply_global_shortcut_on(app, &initial_shortcut).await;
      let mut locked = self.inner.lock().await;
      match shortcut_res {
        Ok(active) => {
          locked.global_shortcut_active = active;
          locked.global_shortcut_error = None;
        }
        Err(err) => {
          locked.global_shortcut_active = false;
          locked.global_shortcut_error = Some(err);
        }
      }
      drop(locked);
    }

    #[cfg(desktop)]
    {
      let bridge_cfg = {
        let locked = self.inner.lock().await;
        locked.store.settings.browser_bridge.clone()
      };
      if bridge_cfg.enabled {
        self
          .browser_bridge
          .sync_with_config(Arc::clone(self), app.clone(), bridge_cfg)
          .await;
      }
    }

    #[cfg(mobile)]
    {
      let mgr = Arc::clone(self);
      let app_clone = app.clone();
      let channel = tauri::ipc::Channel::new(move |body| {
        if let tauri::ipc::InvokeResponseBody::Json(raw_json) = body {
          if let Ok(evt) =
            serde_json::from_str::<crate::platform::mobile::MobileSessionEvent>(&raw_json)
          {
            let mgr_inner = Arc::clone(&mgr);
            let app_inner = app_clone.clone();
            tauri::async_runtime::spawn(async move {
              mgr_inner.handle_mobile_event(&app_inner, evt).await;
            });
          }
        }
        Ok(())
      });
      let _ = crate::platform::mobile::subscribe_events(app, channel).await;
    }

    self.retry_pending_cleanups(app).await;

    // 健康探测异步跑不拖启动；之后每 60 秒重探冷却到期/过期节点，
    // 恢复自动拆回排他、变坏自动找空闲或均衡共用。
    {
      let mgr = Arc::clone(self);
      let app_clone = app.clone();
      tauri::async_runtime::spawn(async move {
        mgr.recheck_proxy_health(&app_clone, true).await;
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(60));
        interval.tick().await;
        loop {
          interval.tick().await;
          mgr.recheck_proxy_health(&app_clone, false).await;
        }
      });
    }

    #[cfg(desktop)]
    {
      let mgr_gemini = Arc::clone(self);
      let app_gemini = app.clone();
      tauri::async_runtime::spawn(async move {
        tokio::time::sleep(tokio::time::Duration::from_secs(20)).await;
        loop {
          mgr_gemini.run_gemini_keepalive_tick(&app_gemini).await;
          tokio::time::sleep(tokio::time::Duration::from_secs(540)).await;
        }
      });
    }

    let mgr_periodic = Arc::clone(self);
    let app_periodic = app.clone();
    tauri::async_runtime::spawn(async move {
      tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
      // 启动时先拉一次 WebDAV 自动同步，对齐另一台设备的最新数据。
      mgr_periodic.run_webdav_auto_pull(&app_periodic).await;
      let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(60));
      interval.tick().await;
      loop {
        interval.tick().await;
        let interval_mins = {
          let locked = mgr_periodic.inner.lock().await;
          locked.store.settings.silent_sync_interval_mins
        };
        if interval_mins > 0 {
          mgr_periodic.trigger_silent_sync(&app_periodic, false).await;
        }
        // WebDAV 定时拉取（间隔在同步弹窗里选，默认 15 分钟）。
        let (auto_enabled, pull_interval_mins) = {
          let locked = mgr_periodic.inner.lock().await;
          (
            locked.store.settings.webdav.auto_sync_enabled,
            locked.store.settings.webdav.auto_pull_interval_mins,
          )
        };
        if auto_enabled {
          let last = mgr_periodic
            .webdav_last_pull_attempt_ms
            .load(Ordering::SeqCst);
          if now_ms().saturating_sub(last) >= u64::from(pull_interval_mins.max(5)) * 60_000 {
            mgr_periodic.run_webdav_auto_pull(&app_periodic).await;
          }
        }
      }
    });

    // WebDAV 自动推送 watcher：本地落盘代次变化后静默 3 秒防抖再推送。
    let mgr_watch = Arc::clone(self);
    let app_watch = app.clone();
    tauri::async_runtime::spawn(async move {
      let mut seen_generation =
        crate::storage::STORE_SAVE_GENERATION.load(Ordering::SeqCst);
      let mut quiet_since: Option<tokio::time::Instant> = None;
      loop {
        tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        let generation = crate::storage::STORE_SAVE_GENERATION.load(Ordering::SeqCst);
        if generation != seen_generation {
          seen_generation = generation;
          quiet_since = Some(tokio::time::Instant::now());
          continue;
        }
        let Some(since) = quiet_since else { continue };
        if since.elapsed() < tokio::time::Duration::from_secs(3) {
          continue;
        }
        quiet_since = None;
        if generation
          <= mgr_watch.webdav_synced_generation.load(Ordering::SeqCst)
        {
          continue;
        }
        let enabled = {
          let locked = mgr_watch.inner.lock().await;
          locked.store.settings.webdav.auto_sync_enabled
        };
        if enabled {
          mgr_watch.run_webdav_auto_push(&app_watch).await;
          seen_generation =
            crate::storage::STORE_SAVE_GENERATION.load(Ordering::SeqCst);
        }
      }
    });

    #[cfg(desktop)]
    {
      let mgr_reclaim = Arc::clone(self);
      let app_reclaim = app.clone();
      tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(30));
        interval.tick().await;
        loop {
          interval.tick().await;
          mgr_reclaim.reclaim_idle_desktop_webviews(&app_reclaim).await;
        }
      });
    }

    let candidate = {
      let mut locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() || locked.notice.is_some() {
        None
      } else if let Some(key) = locked.store.last_committed.clone() {
        let in_cleanup = locked.store.pending_cleanup.contains(&key);
        let exists = locked
          .store
          .accounts
          .iter()
          .any(|a| a.provider_id == key.provider_id && a.uuid == key.uuid);
        let enabled = resolve_provider(&key.provider_id)
          .is_some_and(|spec| spec.info.enabled);
        if in_cleanup || !exists {
          locked.store.last_committed = None;
          let _ = save_store_atomic(&locked.store_path, &locked.store);
          locked.notice = Some("上次记录的账号键不存在或已清理，已回到管理页".to_string());
          None
        } else if !enabled {
          None
        } else {
          locked.selected_provider_id = key.provider_id.clone();
          Some(key)
        }
      } else {
        None
      }
    };

    let had_startup_candidate = candidate.is_some();
    if let Some(key) = candidate {
      let _ = self.switch_account_internal(app, key, true).await;
    } else {
      let snap = self.get_snapshot().await;
      self.emit_snapshot(app, &snap);
    }

    let mgr_prewarm = Arc::clone(self);
    let app_prewarm = app.clone();
    tauri::async_runtime::spawn(async move {
      tokio::time::sleep(std::time::Duration::from_millis(600)).await;
      mgr_prewarm.prewarm_next_cold_account(&app_prewarm).await;
      if !had_startup_candidate {
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
        mgr_prewarm.prewarm_next_cold_account(&app_prewarm).await;
      }
    });
  }

  async fn retry_pending_cleanups(&self, app: &AppHandle) {
    let keys = {
      let locked = self.inner.lock().await;
      locked.store.pending_cleanup.clone()
    };
    if keys.is_empty() {
      return;
    }

    for key in keys {
      let deleted = self.delete_profile_for_key(app, &key.uuid).await;
      if deleted.is_ok() {
        let mut locked = self.inner.lock().await;
        locked.store.pending_cleanup.retain(|k| k != &key);
        let _ = save_store_atomic(&locked.store_path, &locked.store);
      }
    }
  }

  async fn delete_profile_for_key(&self, app: &AppHandle, uuid_str: &str) -> Result<(), String> {
    #[cfg(desktop)]
    {
      let app_data_dir = {
        let locked = self.inner.lock().await;
        locked.app_data_dir.clone()
      };
      platform::delete_desktop_profile(app, &app_data_dir, uuid_str).await
    }
    #[cfg(mobile)]
    {
      crate::platform::mobile::delete_profile(app, uuid_str).await
    }
    #[cfg(all(not(desktop), not(mobile)))]
    {
      let _ = (app, uuid_str);
      Ok(())
    }
  }

  #[cfg(desktop)]
  fn close_warm_entry(app: &AppHandle, entry: WarmDesktopEntry) {
    // 全局 try_send 非阻塞，锁内调用也安全。
    crate::page_obs::record_key(
      &entry.account_key,
      Some(entry.view_instance_id),
      "life",
      "view_close",
      serde_json::json!({
        "age_ms": now_ms().saturating_sub(entry.created_ms),
        "paint_ready": entry.paint_ready
      }),
    );
    entry.alive_flag.store(false, Ordering::SeqCst);
    entry.probe_notify.notify_one();
    if let Some(popup_label) = entry.popup_label {
      if let Some(popup_win) = app.get_webview_window(&popup_label) {
        let _ = popup_win.close();
      }
    }
    if let Some(wv) = app.get_webview(&entry.webview_label) {
      let _ = wv.hide();
      let _ = wv.close();
    }
  }

  #[cfg(desktop)]
  fn group_needs_auth_members(locked: &InnerState) -> HashSet<AccountKey> {
    locked
      .active_group_id
      .as_ref()
      .and_then(|gid| locked.store.group_chats.iter().find(|g| &g.id == gid))
      .map(|g| {
        g.messages
          .iter()
          .filter(|m| m.status == GroupReplyStatus::NeedsAuth)
          .filter_map(|m| m.sender.clone())
          .collect()
      })
      .unwrap_or_default()
  }

  /// 保活分组 = 平台 + 实际节点指纹：不同节点全保活；同节点同平台
  /// （排他共用/同独立代理/同直连）只保活当前；Today 豁免；模板按会话。
  fn normalized_proxy_group(store: &AccountsStoreFile, account: &AccountRecord) -> String {
    if account.provider_id.is_today() {
      return format!("today|{}", account.uuid);
    }
    let pid = account.provider_id.as_str();
    if let Some(pool_id) = account.proxy_pool_id.as_deref() {
      let Some(pool) = store.proxy_pools.iter().find(|p| p.id == pool_id) else {
        return format!("{pid}|pool-missing|{}", account.uuid);
      };
      let nodes = crate::proxy_pool::pool_nodes(pool);
      return match account
        .proxy_pool_node_id
        .as_deref()
        .and_then(|id| nodes.iter().find(|n| n.node_id == id))
      {
        Some(node) if node.templated => format!("{pid}|session|{}", account.uuid),
        Some(node) => format!("{pid}|node|{}", node.fingerprint),
        None => format!("{pid}|pool-unassigned|{}", account.uuid),
      };
    }
    match account.proxy_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
      None => format!("{pid}|direct"),
      Some(raw) if crate::proxy_pool::is_templated_proxy(raw) => {
        format!(
          "{pid}|node|{}",
          crate::proxy_pool::manual_fingerprint(&Self::expand_account_proxy(raw, account))
        )
      }
      Some(raw) => format!("{pid}|node|{}", crate::proxy_pool::manual_fingerprint(raw)),
    }
  }

  #[cfg(desktop)]
  fn proxy_group_for_key(locked: &InnerState, key: &AccountKey) -> String {
    locked
      .store
      .accounts
      .iter()
      .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
      .map(|a| Self::normalized_proxy_group(&locked.store, a))
      .unwrap_or_else(|| format!("{}|direct", key.provider_id.as_str()))
  }

  #[cfg(desktop)]
  fn has_warm_proxy_conflict(locked: &InnerState, key: &AccountKey) -> bool {
    let target_group = Self::proxy_group_for_key(locked, key);
    if let Some(slot) = &locked.active_slot {
      if slot.account_key != *key && Self::proxy_group_for_key(locked, &slot.account_key) == target_group {
        return true;
      }
    }
    locked
      .warm_pool
      .keys()
      .any(|k| *k != *key && Self::proxy_group_for_key(locked, k) == target_group)
  }

  #[cfg(desktop)]
  fn evict_same_proxy_group_warm_entries(
    app: &AppHandle,
    locked: &mut InnerState,
    keep_key: &AccountKey,
  ) {
    let target_group = Self::proxy_group_for_key(locked, keep_key);
    let needs_auth_members = Self::group_needs_auth_members(locked);
    let victims: Vec<AccountKey> = locked
      .warm_pool
      .keys()
      .filter(|k| {
        *k != keep_key
          && Self::proxy_group_for_key(locked, k) == target_group
          && locked.active_slot.as_ref().map(|s| &s.account_key) != Some(*k)
          && locked.in_flight_group_members.get(*k).copied().unwrap_or(0) == 0
          && !needs_auth_members.contains(*k)
      })
      .cloned()
      .collect();
    for victim in victims {
      if let Some(entry) = locked.warm_pool.remove(&victim) {
        Self::close_warm_entry(app, entry);
      }
    }
  }

  /// 设置里的保活上限（2–24，迁移后默认 10）：冷页淘汰、后台/
  /// 链式预热、悬停、群聊建页共用这一个数，不再有写死闸门。
  #[cfg_attr(not(desktop), allow(dead_code))]
  fn effective_max_warm_views(settings: &AppSettings) -> usize {
    usize::from(normalize_max_warm_desktop_views(
      settings.max_warm_desktop_views,
    ))
  }

  #[cfg(desktop)]
  fn evict_warm_pool_if_needed(
    app: &AppHandle,
    locked: &mut InnerState,
    protect: Option<&AccountKey>,
    max_len: usize,
  ) {
    let needs_auth_members = Self::group_needs_auth_members(locked);

    while locked.warm_pool.len() > max_len {
      let victim_key = locked
        .warm_pool
        .iter()
        .filter(|(k, entry)| {
          // 当前号 / 群聊在飞 / 待授权 / 还没 paint_ready 的页不淘汰：
          // 满额且全受保护时宁可暂时超额或建页失败，不杀加载中的页。
          entry.paint_ready
            && Some(*k) != protect
            && locked.active_slot.as_ref().map(|s| &s.account_key) != Some(*k)
            && locked.in_flight_group_members.get(*k).copied().unwrap_or(0) == 0
            && !needs_auth_members.contains(*k)
        })
        .min_by_key(|(_, entry)| (entry.last_used_ms, entry.view_instance_id))
        .map(|(k, _)| k.clone());
      let Some(victim) = victim_key else {
        break;
      };
      if let Some(entry) = locked.warm_pool.remove(&victim) {
        Self::close_warm_entry(app, entry);
      }
    }
  }

  #[cfg(desktop)]
  async fn reclaim_idle_desktop_webviews(&self, app: &AppHandle) {
    let now = now_ms();
    let snap_opt = {
      let mut locked = self.inner.lock().await;
      // 先执行保活上限本身：调小上限后下一轮（30 秒内）就收超额的
      // 非保护页，不等它们闲置超时；idle=0「不自动回收」只关闲置
      // 回收，不让池子无限超上限。
      let max_warm = Self::effective_max_warm_views(&locked.store.settings);
      let pool_before = locked.warm_pool.len();
      Self::evict_warm_pool_if_needed(app, &mut locked, None, max_warm);
      let cap_closed_any = locked.warm_pool.len() != pool_before;
      // 设置里 idle=0 的文案是「不自动回收」；旧代码无守卫，idle_ms=0 让所有
      // 后台页都算闲置、下一轮回收直接清掉（上游 v0.6.0 守卫）。
      if locked.store.settings.idle_reclaim_mins == 0 {
        if cap_closed_any {
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
        }
        return;
      }
      let needs_auth_members = Self::group_needs_auth_members(&locked);
      let in_group = locked.active_group_id.is_some();
      let idle_reclaim_ms = u64::from(locked.store.settings.idle_reclaim_mins) * 60 * 1000;
      // 桌面端多账号切换要秒开：保留最近用过的 N 个 warm webview
      // （N 就是设置上限，2–24，默认 10，与建页闸门同一个数）。
      // 群聊中留一半（至少 2），免得闲置成员全回收、下一轮全冷
      // 启动；非群聊保留 hybrid 的满额逻辑。
      // 旧实现两个 bug：last_used 只在切入时记（停留超 idle 一切走就
      // 算闲置，hide_foreground_slot 已改为离开时记）；预热页
      // last_used=0 被候选过滤保护、占满池子，刚切走的号成唯一候选
      // 必被回收。现在选择逻辑见 select_idle_reclaim_victims。
      let keep_recent = if in_group {
        (max_warm / 2).max(2)
      } else {
        max_warm
      };
      let active_key = locked.active_slot.as_ref().map(|s| s.account_key.clone());
      // 当前号不在池里（轻量直聊等）时，它仍占着同代理组。
      let active_external_group = active_key
        .as_ref()
        .filter(|k| !locked.warm_pool.contains_key(*k))
        .map(|k| Self::proxy_group_for_key(&locked, k));
      let entries: Vec<IdleReclaimEntry<AccountKey>> = locked
        .warm_pool
        .iter()
        .map(|(k, entry)| IdleReclaimEntry {
          key: k.clone(),
          last_used_ms: entry.last_used_ms,
          created_ms: entry.created_ms,
          view_instance_id: entry.view_instance_id,
          protected: !entry.paint_ready
            || active_key.as_ref() == Some(k)
            || locked.in_flight_group_members.get(k).copied().unwrap_or(0) > 0
            || needs_auth_members.contains(k),
          is_active: active_key.as_ref() == Some(k),
          proxy_group: Self::proxy_group_for_key(&locked, k),
        })
        .collect();
      let victims = select_idle_reclaim_victims(
        &entries,
        now,
        idle_reclaim_ms,
        keep_recent,
        locked.store.settings.isolate_same_proxy_keep_alive,
        active_external_group.as_deref(),
      );
      let mut closed_any = cap_closed_any;
      for victim in victims {
        if let Some(entry) = locked.warm_pool.remove(&victim) {
          Self::close_warm_entry(app, entry);
          closed_any = true;
        }
      }
      if closed_any {
        Some(Self::snapshot_from_locked(&locked))
      } else {
        None
      }
    };

    if let Some(snap) = snap_opt {
      self.emit_snapshot(app, &snap);
    }
  }

  async fn hide_foreground_slot(&self, app: &AppHandle, next_seq: u64, locked: &mut InnerState) {
    locked.pending_external_auth = None;
    self.active_view_id.store(0, Ordering::SeqCst);
    if let Some(old_slot) = locked.active_slot.take() {
      #[cfg(desktop)]
      {
        let _ = next_seq;
        if let Some(entry) = locked.warm_pool.get_mut(&old_slot.account_key) {
          // 闲置从离开算起，不是切入：停留再久，刚切走也不算闲置。
          // 所有正常离开前台的路径都经这里（切号/回管理页/进群聊等）。
          entry.last_used_ms = now_ms();
          if let Some(popup_label) = entry.popup_label.take() {
            if let Some(popup_win) = app.get_webview_window(&popup_label) {
              let _ = popup_win.close();
            }
          }
          if let Some(wv) = app.get_webview(&entry.webview_label) {
            let _ = wv.hide();
          }
        }
      }
      #[cfg(mobile)]
      {
        let _ = old_slot;
        let _ = crate::platform::mobile::close_active_session(app, next_seq).await;
      }
    }
    #[cfg(desktop)]
    {
      if let Some(main_win) = app.get_window("main") {
        let _ = main_win.set_title(APP_TITLE);
      }
      Self::apply_desktop_layout_locked(app, locked);
    }
  }

  #[cfg(desktop)]
  fn set_right_webview_input_frozen(webview: &tauri::Webview, frozen: bool) {
    #[cfg(windows)]
    {
      let _ = webview.with_webview(move |pwv| unsafe {
        let mut hwnd = windows::Win32::Foundation::HWND::default();
        if pwv.controller().ParentWindow(&mut hwnd).is_ok() && !hwnd.0.is_null() {
          let _ = windows::Win32::UI::Input::KeyboardAndMouse::EnableWindow(hwnd, !frozen);
        }
      });
    }

    if frozen {
      let _ = webview.eval(
        r#"(() => {
          try {
            document.documentElement.inert = true;
            document.activeElement?.blur?.();
            if (!document.getElementById('__mgr_freeze_shield__')) {
              const s = document.createElement('div');
              s.id = '__mgr_freeze_shield__';
              s.style.cssText = 'position:fixed;inset:0;z-index:2147483647;background:transparent;cursor:not-allowed;';
              for (const ev of ['mousedown','mouseup','click','keydown','keyup','keypress','focusin','wheel','touchstart']) {
                s.addEventListener(ev, (e) => { e.stopImmediatePropagation(); e.preventDefault(); }, true);
              }
              document.documentElement.appendChild(s);
            }
          } catch (_) {}
        })()"#,
      );
    } else {
      let _ = webview.eval(
        r#"(() => {
          try {
            document.documentElement.inert = false;
            document.getElementById('__mgr_freeze_shield__')?.remove();
          } catch (_) {}
        })()"#,
      );
    }
  }

  /// 桌面布局几何的唯一计算点：左栏宽（钳制后）、52px 顶栏、右抽屉
  /// （含 620px 可用宽门槛）、DPI 取整。
  #[cfg(desktop)]
  fn desktop_layout_geometry(
    app: &AppHandle,
    locked: &InnerState,
  ) -> Option<DesktopLayoutGeometry> {
    let main_win = app.get_window("main")?;
    let phys_size = main_win.inner_size().ok()?;
    let scale = main_win.scale_factor().ok()?;
    if !scale.is_finite() || scale <= 0.0 {
      return None;
    }
    let win_w = (phys_size.width as f64) / scale;

    let left_pane_w = locked
      .desktop_left_pane_width
      .clamp(0.0, (win_w - 320.0).max(0.0));
    let left_phys = ((left_pane_w * scale).round().max(0.0) as u32).min(phys_size.width);
    let top_phys =
      ((DESKTOP_WEBVIEW_TOP_OFFSET * scale).round().max(0.0) as u32).min(phys_size.height);
    let drawer_open = locked.desktop_drawer_open && (win_w - left_pane_w) >= 620.0;
    let drawer_phys = if drawer_open {
      ((DESKTOP_RIGHT_DRAWER_WIDTH * scale).round().max(0.0) as u32)
        .min(phys_size.width.saturating_sub(left_phys))
    } else {
      0
    };
    let right_phys = phys_size
      .width
      .saturating_sub(left_phys)
      .saturating_sub(drawer_phys);
    let wv_height_phys = phys_size.height.saturating_sub(top_phys);
    Some(DesktopLayoutGeometry {
      phys_size,
      left_phys,
      top_phys,
      right_phys,
      wv_height_phys,
    })
  }

  /// 当前应占原生舞台的已提交账号页 label。外部成员、轻量直聊
  /// （uses_native_direct_stage）、Hark 等浏览器登录、未 committed
  /// （loading）都不是原生舞台，返回 None。
  #[cfg(desktop)]
  fn active_committed_stage_label(locked: &InnerState) -> Option<String> {
    locked.active_slot.as_ref().and_then(|slot| {
      let hiding_native_stage = slot.account_key.provider_id.is_external()
        || locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == slot.account_key.provider_id && a.uuid == slot.account_key.uuid)
          .is_some_and(Self::uses_native_direct_stage);
      let hiding_browser_wait = hiding_native_stage
        || (slot.account_key.provider_id.is_hark()
          && locked.hark_browser_waiting_uuid.as_deref() == Some(slot.account_key.uuid.as_str()));
      if slot.committed && !hiding_browser_wait {
        locked
          .warm_pool
          .get(&slot.account_key)
          .map(|e| e.webview_label.clone())
      } else {
        None
      }
    })
  }

  #[cfg(desktop)]
  fn apply_desktop_layout_locked(app: &AppHandle, locked: &InnerState) {
    Self::apply_desktop_layout_locked_inner(app, locked, false);
  }

  // bounds_only：左栏拖拽中间帧专用。只挪当前可见的原生网页，
  // 跳过 manager 全窗 set_bounds、warm 池逐个 hide、show/raise 和每次
  // set_right_webview_input_frozen 的 eval——那些在逐帧调用时纯属浪费，
  // 终点帧（settle）会走一次完整 layout 兜底。
  #[cfg(desktop)]
  fn apply_desktop_layout_locked_inner(
    app: &AppHandle,
    locked: &InnerState,
    bounds_only: bool,
  ) {
    let Some(geometry) = Self::desktop_layout_geometry(app, locked) else {
      return;
    };
    let DesktopLayoutGeometry {
      phys_size,
      left_phys,
      top_phys,
      right_phys,
      wv_height_phys,
    } = geometry;
    let active_committed_label = Self::active_committed_stage_label(locked);
    let active_loading_label = locked.active_slot.as_ref().and_then(|slot| {
      if !slot.committed {
        locked
          .warm_pool
          .get(&slot.account_key)
          .map(|e| e.webview_label.clone())
      } else {
        None
      }
    });

    let stage_loading_behind = cfg!(target_os = "macos")
      && active_committed_label.is_none()
      && active_loading_label.is_some()
      && right_phys > 1
      && wv_height_phys > 1;
    let group_work_behind = cfg!(target_os = "macos")
      && active_committed_label.is_none()
      && right_phys > 1
      && wv_height_phys > 1;
    // Windows（上游 v0.6.2）：WebView2 hide() 会节流/冻结页面计时器，在飞的
    // 群成员改移到离屏坐标但保持 show()，切去看别的账号时 worker 继续跑。
    // 不要求 active_committed_label 为空——切到别的账号正是要保活的场景。
    let group_work_offscreen_win = cfg!(windows) && right_phys > 1 && wv_height_phys > 1;

    if bounds_only && !stage_loading_behind && !group_work_behind {
      if let Some(active_label) = &active_committed_label {
        if !locked.modal_active && right_phys > 1 && wv_height_phys > 1 {
          if let Some(acc_wv) = app.get_webview(active_label) {
            let _ = acc_wv.set_bounds(tauri::Rect {
              position: tauri::PhysicalPosition::new(left_phys as i32, top_phys as i32).into(),
              size: tauri::PhysicalSize::new(
                right_phys,
                wv_height_phys,
              )
              .into(),
            });
          }
        }
      }
      // 没有可见原生网页（群聊/轻量/弹窗中）时中间帧无事可做：
      // manager 恒全窗，隐藏的 warm 页和离屏群成员等终点完整 layout。
      return;
    }

    if let Some(mgr_wv) = app.get_webview("manager") {
      let _ = mgr_wv.set_bounds(tauri::Rect {
        position: tauri::PhysicalPosition::new(0, 0).into(),
        size: tauri::PhysicalSize::new(phys_size.width, phys_size.height).into(),
      });
    }

    for entry in locked.warm_pool.values() {
      let keep_visible = Some(&entry.webview_label) == active_committed_label.as_ref()
        || (stage_loading_behind
          && Some(&entry.webview_label) == active_loading_label.as_ref());
      let keep_group_behind = group_work_behind
        && locked.in_flight_group_members.contains_key(&entry.account_key);
      let keep_group_offscreen_win = !keep_visible
        && group_work_offscreen_win
        && locked.in_flight_group_members.contains_key(&entry.account_key);
      if keep_group_behind {
        if let Some(wv) = app.get_webview(&entry.webview_label) {
          let _ = wv.set_bounds(tauri::Rect {
            position: tauri::PhysicalPosition::new(left_phys as i32, top_phys as i32).into(),
            size: tauri::PhysicalSize::new(right_phys, wv_height_phys).into(),
          });
          let _ = wv.show();
        }
      } else if keep_group_offscreen_win {
        if let Some(wv) = app.get_webview(&entry.webview_label) {
          let offscreen_x = (phys_size.width.max(3000) + 1200) as i32;
          let park_w = right_phys.max(800);
          let park_h = wv_height_phys.max(600);
          let _ = wv.set_bounds(tauri::Rect {
            position: tauri::PhysicalPosition::new(offscreen_x, top_phys as i32).into(),
            size: tauri::PhysicalSize::new(park_w, park_h).into(),
          });
          let _ = wv.show();
        }
      } else if !keep_visible {
        if let Some(wv) = app.get_webview(&entry.webview_label) {
          let _ = wv.hide();
        }
      }
    }

    #[cfg(target_os = "macos")]
    if group_work_behind {
      if let Some(mgr_wv) = app.get_webview("manager") {
        platform::raise_macos_webview_to_front(&mgr_wv);
      }
    }

    if let Some(active_label) = active_committed_label {
      if let Some(acc_wv) = app.get_webview(&active_label) {
        if locked.modal_active || right_phys <= 1 || wv_height_phys <= 1 {
          let _ = acc_wv.hide();
          Self::set_right_webview_input_frozen(&acc_wv, locked.modal_active);
          if locked.modal_active {
            if let Some(mgr_wv) = app.get_webview("manager") {
              platform::raise_desktop_webview_to_front(&mgr_wv);
              let _ = mgr_wv.set_focus();
            }
          }
        } else {
          let _ = acc_wv.set_bounds(tauri::Rect {
            position: tauri::PhysicalPosition::new(left_phys as i32, top_phys as i32).into(),
            size: tauri::PhysicalSize::new(right_phys, wv_height_phys).into(),
          });
          let _ = acc_wv.show();
          platform::raise_desktop_webview_to_front(&acc_wv);
          Self::set_right_webview_input_frozen(&acc_wv, false);
        }
      }
    } else if let Some(mgr_wv) = app.get_webview("manager") {
      platform::raise_desktop_webview_to_front(&mgr_wv);
      #[cfg(target_os = "macos")]
      {
        if let Some(loading_label) =
          active_loading_label.filter(|_| right_phys > 1 && wv_height_phys > 1)
        {
          if let Some(loading_wv) = app.get_webview(&loading_label) {
            let _ = loading_wv.set_bounds(tauri::Rect {
              position: tauri::PhysicalPosition::new(left_phys as i32, top_phys as i32).into(),
              size: tauri::PhysicalSize::new(right_phys, wv_height_phys).into(),
            });
            let _ = loading_wv.show();
            platform::raise_desktop_webview_to_front(&mgr_wv);
          }
        }
      }
    }
  }

  #[cfg(desktop)]
  pub async fn recompute_desktop_bounds(&self, app: &AppHandle) {
    let locked = self.inner.lock().await;
    Self::apply_desktop_layout_locked(app, &locked);
  }

  pub async fn select_provider(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;

    #[cfg(desktop)]
    let warm_restore = {
      let mut locked = self.inner.lock().await;
      let spec = resolve_provider(&provider_id)
        .ok_or_else(|| "未找到对应的服务配置".to_string())?;
      locked.active_group_id = None;
      locked.selected_provider_id = provider_id.clone();
      self.hide_foreground_slot(app, next_seq, &mut locked).await;
      if spec.info.enabled && locked.conflicts.is_empty() {
        locked
          .last_active_per_provider
          .get(&provider_id)
          .cloned()
          .filter(|k| {
            locked
              .warm_pool
              .get(k)
              .map(|e| e.paint_ready)
              .unwrap_or(false)
              && locked
                .store
                .accounts
                .iter()
                .any(|a| a.provider_id == k.provider_id && a.uuid == k.uuid)
          })
      } else {
        None
      }
    };

    #[cfg(desktop)]
    {
      // 有 warm 页直接恢复、没有就只切列表，两条路原来都不会续自动
      // 预热。统一在 selected_provider_id 更新后触发；任务醒来时
      // 重新读当前平台，快速来回切也不会带出旧平台候选。
      let result = if let Some(restore_key) = warm_restore {
        self.switch_account_internal(app, restore_key, false).await
      } else {
        Ok(self.get_snapshot().await)
      };
      let mgr_prewarm = Arc::clone(self);
      let app_prewarm = app.clone();
      tauri::async_runtime::spawn(async move {
        mgr_prewarm.prewarm_next_cold_account(&app_prewarm).await;
      });
      return result;
    }

    #[cfg(not(desktop))]
    {
      let mut locked = self.inner.lock().await;
      let _ = resolve_provider(&provider_id)
        .ok_or_else(|| "未找到对应的服务配置".to_string())?;
      locked.active_group_id = None;
      locked.selected_provider_id = provider_id;
      self.hide_foreground_slot(app, next_seq, &mut locked).await;
      return Ok(Self::snapshot_from_locked(&locked));
    }
  }

  pub async fn add_account(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_alias: &str,
    raw_proxy_url: Option<&str>,
    raw_timezone: Option<&str>,
    raw_cookies: Option<&str>,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let trimmed = raw_alias.trim();
    let (alias, auto_alias) = if trimmed.is_empty() {
      ("待登录账号".to_string(), true)
    } else {
      (trimmed.to_string(), false)
    };
    let proxy_url = platform::parse_account_proxy(raw_proxy_url.unwrap_or_default())?
      .map(|url| platform::format_account_proxy(&url));
    let timezone = platform::parse_account_timezone(raw_timezone.unwrap_or_default())?;
    let proxy_raw = proxy_url.clone().unwrap_or_default();

    let cookie_raw_opt = raw_cookies
      .map(|s| s.trim())
      .filter(|s| !s.is_empty());

    let (parsed_cookie_specs, cookie_hint, url_opt, spec_enabled_check) = {
      let spec = resolve_provider(&provider_id)
        .ok_or_else(|| "未找到对应的服务配置".to_string())?;
      if !spec.info.enabled {
        return Err(format!("{} 当前待接入，暂不支持添加内嵌账号", spec.info.name));
      }
      if let Some(raw_ck) = cookie_raw_opt {
        let url = Url::parse(&spec.info.entry_url).map_err(|_| "服务入口地址无效".to_string())?;
        let default_host = url
          .host_str()
          .ok_or_else(|| "服务入口域名无效".to_string())?
          .to_string();
        let specs = platform::parse_imported_cookies(
          raw_ck,
          &default_host,
          &spec.allowed_hosts,
          (now_ms() / 1000) as i64,
        )?;
        let hint = platform::extract_identity_hint_from_cookies(&specs);
        (Some(specs), hint, Some(url), spec.info.name)
      } else {
        (None, None, None, spec.info.name)
      }
    };
    let _ = spec_enabled_check;

    let (created_key, profile_dir) = {
      let mut locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() {
        return Err("请先处理 UUID 归属冲突后再新增账号".to_string());
      }

      let uuid = loop {
        let candidate = Uuid::new_v4().hyphenated().to_string();
        let used_in_accounts = locked.store.accounts.iter().any(|a| a.uuid == candidate);
        let used_in_cleanup = locked.store.pending_cleanup.iter().any(|k| k.uuid == candidate);
        if !used_in_accounts && !used_in_cleanup {
          break candidate;
        }
      };

      let initial_auth = if parsed_cookie_specs.is_some() {
        AuthState::Unknown
      } else {
        AuthState::LoggedOut
      };

      locked.store.accounts.push(AccountRecord {
        provider_id: provider_id.clone(),
        uuid: uuid.clone(),
        alias,
        created_at_ms: now_ms(),
        auto_alias,
        proxy_url,
        proxy_pool_id: None,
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
        timezone,
        avatar_url: None,
        custom_avatar_url: None,
        quota_text: None,
        quota_percent: None,
        quota_detail: None,
        auth_state: initial_auth,
        cookie_expires_at_ms: None,
        cookie_session_only: false,
        lightweight_chat: provider_id.is_gemini(),
        gemini_web_experiment: None,
        gemini_web_experiment_updated_at_ms: 0,
        auth_updated_at_ms: 0,
      });
      if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
        locked.store.accounts.pop();
        return Err(err);
      }
      locked.selected_provider_id = provider_id.clone();
      let dir = locked.app_data_dir.join("profiles").join(&uuid);
      (AccountKey { provider_id, uuid }, dir)
    };

    if let (Some(specs), Some(url)) = (parsed_cookie_specs.as_ref(), url_opt.as_ref()) {
      let write_res = self
        .write_imported_cookies_to_store(app, &created_key, url, &proxy_raw, &profile_dir, specs)
        .await;
      let win_cold_summary = match write_res {
        Ok(summary) => summary,
        Err(err) => {
          let mut locked = self.inner.lock().await;
          locked.cookie_identity_hints.remove(&created_key);
          locked
            .store
            .accounts
            .retain(|a| !(a.provider_id == created_key.provider_id && a.uuid == created_key.uuid));
          let _ = save_store_atomic(&locked.store_path, &locked.store);
          return Err(err);
        }
      };

      if let Some(hint) = cookie_hint {
        let mut locked = self.inner.lock().await;
        locked.cookie_identity_hints.insert(created_key.clone(), hint);
      }

      #[cfg(desktop)]
      if let Some(summary) = win_cold_summary {
        self.apply_cookie_expiry_summary(app, &created_key, summary).await;
      }
      #[cfg(not(desktop))]
      let _ = win_cold_summary;

      let is_gemini = created_key.provider_id.is_gemini();
      let _ = self.switch_account_internal(app, created_key.clone(), false).await?;
      let mut gemini_validate_reason: Option<String> = None;
      if is_gemini {
        if let Ok(refresh_snap) = self
          .refresh_lightweight_account_status(app, created_key.clone(), true)
          .await
        {
          gemini_validate_reason = refresh_snap.notice;
        }
      }
      let snap = {
        let mut locked = self.inner.lock().await;
        locked.notice = Some(if is_gemini {
          let authed = locked.store.accounts.iter().any(|a| {
            a.provider_id == created_key.provider_id
              && a.uuid == created_key.uuid
              && a.auth_state == AuthState::Authenticated
          });
          if authed {
            "已通过 Cookie 添加 Gemini 账号并完成会话校验".to_string()
          } else {
            gemini_cookie_import_failure_message(specs, gemini_validate_reason.as_deref())
          }
        } else {
          "已通过 Cookie 添加一个账号".to_string()
        });
        Self::snapshot_from_locked(&locked)
      };
      self.emit_snapshot(app, &snap);
      return Ok(snap);
    }

    self.switch_account_internal(app, created_key, false).await
  }

  pub async fn test_account_proxy(
    &self,
    raw_provider: &str,
    raw_proxy_url: &str,
    raw_uuid: Option<&str>,
  ) -> Result<ProxyTestResult, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let entry_url = resolve_provider(&provider_id)
      .ok_or_else(|| "未找到对应的服务配置".to_string())?
      .info
      .entry_url;
    let resolved = if raw_proxy_url.trim().is_empty() && raw_uuid.is_some() {
      let locked = self.inner.lock().await;
      let account = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == provider_id && Some(a.uuid.as_str()) == raw_uuid)
        .ok_or_else(|| "未找到匹配的账号记录".to_string())?;
      Self::resolve_account_effective_proxy(&locked.store, account)?
        .map(|u| platform::format_account_proxy(&u))
        .unwrap_or_default()
    } else {
      platform::resolve_proxy_url_template(raw_proxy_url, provider_id.as_str(), "probe000", Some("probe"))
    };
    let (result, exit) = tokio::join!(
      platform::test_account_proxy(&entry_url, &resolved),
      platform::probe_proxy_exit_ip(&resolved)
    );
    let mut result = result?;
    if let Some((ip, loc)) = exit {
      result.message = format!(
        "{} · 出口 {ip}{}",
        result.message,
        loc.as_ref().map(|l| format!(" ({l})")).unwrap_or_default()
      );
      result.exit_ip = Some(ip);
      result.exit_location = loc;
    }
    Ok(result)
  }

  pub async fn get_custom_avatar_video(
    &self,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<Option<String>, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let locked = self.inner.lock().await;
    Ok(locked
      .store
      .accounts
      .iter()
      .find(|a| a.provider_id == provider_id && a.uuid == uuid)
      .and_then(|a| a.custom_avatar_url.clone())
      .filter(|custom| is_video_avatar_data_url(custom)))
  }

  pub async fn update_account_settings(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    raw_alias: &str,
    raw_proxy_url: Option<&str>,
    raw_timezone: Option<&str>,
    raw_custom_avatar_url: Option<&str>,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let alias = raw_alias.trim();
    if alias.is_empty()
      && raw_timezone.is_none()
      && raw_custom_avatar_url.is_none()
      && (raw_proxy_url.is_none() || !platform::SUPPORTS_ACCOUNT_PROXY)
    {
      return Err("账号别名不能为空".to_string());
    }
    let proxy_update = raw_proxy_url.map(platform::parse_account_proxy).transpose()?;
    let timezone_update = raw_timezone.map(platform::parse_account_timezone).transpose()?;

    let mut locked = self.inner.lock().await;
    let spec = resolve_provider(&provider_id)
      .ok_or_else(|| "未找到对应的服务配置".to_string())?;
    let index = locked
      .store
      .accounts
      .iter()
      .position(|a| a.provider_id == provider_id && a.uuid == uuid)
      .ok_or_else(|| "未找到匹配的账号记录".to_string())?;
    let mut updated = locked.store.accounts[index].clone();
    if !alias.is_empty() {
      updated.alias = alias.to_string();
      updated.auto_alias = false;
    }
    if let Some(proxy) = proxy_update {
      updated.proxy_url = proxy.map(|url| platform::format_account_proxy(&url));
      if updated.proxy_url.is_some() {
        updated.proxy_pool_id = None;
        updated.proxy_pool_node_id = None;
        updated.proxy_node_fingerprint = None;
        updated.proxy_assignment_shared = false;
        updated.proxy_assignment_pinned = false;
        crate::proxy_pool::clear_home_node(&mut updated);
      }
    }
    if let Some(tz) = timezone_update {
      updated.timezone = tz;
    }
    // 自定义头像：只经账号设置保存；None = 不动，空串 = 恢复默认（清掉）。
    // 图片 data:image/ 且 ≤80KB；Muse 另可保存 ≤3MB 的 MP4 动态头像
    // （base64 后约 4MB）。探针、登出、同步合并都不写这个字段，
    // 所以传上去的头像不会被平台头像覆盖。
    if let Some(custom) = raw_custom_avatar_url {
      if custom.is_empty() {
        updated.custom_avatar_url = None;
      } else if custom.starts_with("data:image/") && custom.len() <= 80_000 {
        updated.custom_avatar_url = Some(custom.to_string());
      } else if provider_id.as_str() == "muse"
        && is_video_avatar_data_url(custom)
        && custom.len() <= MAX_MP4_AVATAR_DATA_URL_LEN
      {
        updated.custom_avatar_url = Some(custom.to_string());
      } else if is_video_avatar_data_url(custom) {
        return Err("MP4 动态头像仅支持 Muse 账号，且大小不能超过 3MB".to_string());
      } else {
        return Err("自定义头像无效（图片不超过 80KB；Muse 的 MP4 动态头像不超过 3MB）".to_string());
      }
    }
    let proxy_changed = updated.proxy_url != locked.store.accounts[index].proxy_url;
    let timezone_changed = updated.timezone != locked.store.accounts[index].timezone;
    if (proxy_changed || timezone_changed) && !locked.conflicts.is_empty() {
      return Err("请先处理 UUID 归属冲突后再修改代理或时区".to_string());
    }
    if updated == locked.store.accounts[index] {
      return Ok(Self::snapshot_from_locked(&locked));
    }
    let previous = std::mem::replace(&mut locked.store.accounts[index], updated);
    if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
      locked.store.accounts[index] = previous;
      return Err(err);
    }

    #[cfg(desktop)]
    if proxy_changed || timezone_changed {
      let key = AccountKey {
        provider_id: provider_id.clone(),
        uuid: uuid.clone(),
      };
      let native_stage = Self::uses_native_direct_stage(&locked.store.accounts[index]);
      let was_active = locked.active_slot.as_ref().is_some_and(|slot| slot.account_key == key);
      locked.prewarm_failed.remove(&key);
      if let Some(entry) = locked.warm_pool.remove(&key) {
        Self::close_warm_entry(app, entry);
      }
      if was_active && !native_stage {
        let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.hide_foreground_slot(app, next_seq, &mut locked).await;
        locked.notice = None;
        let account = locked.store.accounts[index].clone();
        let app_data_dir = locked.app_data_dir.clone();
        let view_instance_id = self.view_counter.fetch_add(1, Ordering::SeqCst);
        drop(locked);
        return self
          .open_desktop_session(app, account, app_data_dir, next_seq, view_instance_id, false)
          .await;
      } else {
        Self::apply_desktop_layout_locked(app, &locked);
      }
    }

    if let Some(slot) = &locked.active_slot {
      if slot.committed && slot.account_key.provider_id == provider_id && slot.account_key.uuid == uuid {
        let title = format!("{} · {}", spec.info.short_name, locked.store.accounts[index].alias);
        #[cfg(desktop)]
        if let Some(main_win) = app.get_window("main") {
          let _ = main_win.set_title(&title);
        }
        #[cfg(mobile)]
        {
          let _ = crate::platform::mobile::update_account_title(app, slot.switch_seq, &title).await;
        }
      }
    }

    Ok(Self::snapshot_from_locked(&locked))
  }

  /// 收池前逐号校验/规范化独立代理。无效账号只记别名（绝不回显带
  /// 账密的地址），并从计划克隆里剔除；真正执行时有无效项就整单中止。
  fn existing_proxy_migration_context(
    store: &AccountsStoreFile,
  ) -> (Vec<AccountRecord>, Vec<String>) {
    let mut accounts = store.accounts.clone();
    let mut invalid = Vec::new();
    for account in &mut accounts {
      if account.proxy_pool_id.is_some() {
        continue;
      }
      let Some(raw) = account
        .proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
      else {
        continue;
      };
      match platform::parse_account_proxy(&raw) {
        Ok(Some(parsed)) => {
          account.proxy_url = Some(platform::format_account_proxy(&parsed));
        }
        _ => {
          invalid.push(account.alias.clone());
          account.proxy_url = None;
        }
      }
    }
    (accounts, invalid)
  }

  pub async fn preview_existing_proxy_migration(&self) -> ExistingProxyMigrationPreview {
    let locked = self.inner.lock().await;
    let (accounts, invalid_accounts) = Self::existing_proxy_migration_context(&locked.store);
    let plan =
      crate::proxy_pool::plan_existing_proxy_migration(&accounts, &locked.store.proxy_pools);
    let rows = plan
      .entries
      .iter()
      .map(|entry| {
        let account = &accounts[entry.account_idx];
        ExistingProxyMigrationRow {
          provider_id: account.provider_id.clone(),
          uuid: account.uuid.clone(),
          alias: account.alias.clone(),
          node_label: entry.node_label.clone(),
          templated: entry.templated,
          shared_with: entry
            .peer_indices
            .iter()
            .map(|&idx| accounts[idx].alias.clone())
            .collect(),
          timezone: account.timezone.clone(),
        }
      })
      .collect::<Vec<_>>();
    ExistingProxyMigrationPreview {
      account_count: rows.len(),
      node_count: plan.proxies.len(),
      shared_account_count: rows.iter().filter(|r| !r.shared_with.is_empty()).count(),
      templated_account_count: rows.iter().filter(|r| r.templated).count(),
      skipped_empty: plan.skipped_empty.saturating_sub(invalid_accounts.len()),
      skipped_bound: plan.skipped_bound,
      invalid_accounts,
      rows,
    }
  }

  /// 一键把现有独立代理收进新池：逐号钉回原节点，不探测、不再平衡，
  /// 所以初始出口与迁移前一致。整单事务：任一步失败恢复原 store。
  pub async fn migrate_existing_proxies_to_pool(
    &self,
    app: &AppHandle,
    raw_name: Option<&str>,
  ) -> Result<ManagerSnapshot, String> {
    let name = raw_name.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("现有独立代理");
    let mut locked = self.inner.lock().await;
    if !locked.conflicts.is_empty() {
      return Err("请先处理 UUID 归属冲突后再收池".to_string());
    }
    let (accounts, invalid) = Self::existing_proxy_migration_context(&locked.store);
    if !invalid.is_empty() {
      return Err(format!(
        "以下账号的独立代理地址无效，已整单中止（未改任何账号）：{}",
        invalid.join("、")
      ));
    }
    let plan =
      crate::proxy_pool::plan_existing_proxy_migration(&accounts, &locked.store.proxy_pools);
    if plan.proxies.len() > 200 {
      return Err("现有独立代理去重后超过 200 个节点，已中止".to_string());
    }
    let account_count = plan.entries.len();
    let node_count = plan.proxies.len();
    let shared_count = plan
      .entries
      .iter()
      .filter(|e| !e.peer_indices.is_empty())
      .count();
    let before = Self::proxy_fingerprint_snapshot(&locked);
    let backup = locked.store.clone();
    locked.store.accounts = accounts;
    let pool = match crate::proxy_pool::apply_existing_proxy_migration(
      &mut locked.store.accounts,
      &plan,
      Uuid::new_v4().to_string(),
      name.to_string(),
      now_ms(),
    ) {
      Ok(pool) => pool,
      Err(err) => {
        locked.store = backup;
        return Err(err);
      }
    };
    locked.store.proxy_pools.push(pool);
    if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
      locked.store = backup;
      return Err(err);
    }
    // 出口没变但走法变了（独立代理→本地桥）：推桥路由、关非活动
    // 热页重建，免得旧页还挂在独立代理上、以后 failover 切不动。
    // 活动页不硬断，下次重建自然走桥。
    Self::apply_proxy_fingerprint_changes_locked(app, &mut locked, &before);
    locked.notice = Some(format!(
      "已把 {account_count} 个账号的独立代理收进池「{name}」（{node_count} 个节点，{shared_count} 个账号与他人共用）；每号仍钉在原节点，时区未动"
    ));
    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn save_proxy_pool(
    &self,
    app: &AppHandle,
    pool_id: Option<&str>,
    raw_name: &str,
    raw_proxies: &[String],
    raw_backup_proxies: &[String],
    raw_timezone: Option<&str>,
    account_keys: &[AccountKey],
  ) -> Result<ManagerSnapshot, String> {
    let name = raw_name.trim();
    if name.is_empty() {
      return Err("代理池名称不能为空".to_string());
    }
    let proxies = Self::expand_proxy_pool_entries(raw_proxies)?;
    if proxies.is_empty() {
      return Err("请至少输入一条有效代理地址".to_string());
    }
    // 备用与主节点同一套格式（端口区间/模板/容错）；同一指纹两边
    // 都填时只留主节点，免得平常被当备用绕开。
    let main_fingerprints: HashSet<String> = proxies
      .iter()
      .map(|raw| crate::proxy_pool::manual_fingerprint(raw))
      .collect();
    let backup_proxies: Vec<String> = Self::expand_proxy_pool_entries(raw_backup_proxies)?
      .into_iter()
      .filter(|raw| !main_fingerprints.contains(&crate::proxy_pool::manual_fingerprint(raw)))
      .collect();
    let timezone = raw_timezone
      .map(platform::parse_account_timezone)
      .transpose()?
      .flatten();
    let target_set: HashSet<(ProviderId, String)> = account_keys
      .iter()
      .map(|k| (k.provider_id.clone(), k.uuid.clone()))
      .collect();
    let before = {
      let mut locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() {
        return Err("请先处理 UUID 归属冲突后再修改代理池".to_string());
      }
      // 保存前快照：新绑定钉回原节点这类变化在探测后 rebalance
      // 进入时已是新值，不传进来桥路由/热页收尾会漏掉。
      let before = Self::proxy_fingerprint_snapshot(&locked);
      let backup = locked.store.clone();
      let resolved_id = pool_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| Uuid::new_v4().to_string());
      // 改绑前先记下每号原来的出口（独立代理，或旧池分配节点），
      // 目标池里有同一节点时钉回去，绝不随机打乱。
      let original_proxies: HashMap<(ProviderId, String), String> = locked
        .store
        .accounts
        .iter()
        .filter_map(|acc| {
          let original = acc
            .proxy_url
            .as_deref()
            .map(str::trim)
            .filter(|raw| !raw.is_empty())
            .map(ToString::to_string)
            .or_else(|| {
              let pool = locked
                .store
                .proxy_pools
                .iter()
                .find(|p| Some(p.id.as_str()) == acc.proxy_pool_id.as_deref())?;
              crate::proxy_pool::pool_nodes(pool)
                .into_iter()
                .find(|n| Some(n.node_id.as_str()) == acc.proxy_pool_node_id.as_deref())
                .map(|n| n.manual_url)
            })?;
          Some(((acc.provider_id.clone(), acc.uuid.clone()), original))
        })
        .collect();
      let pool = ProxyPool {
        id: resolved_id.clone(),
        name: name.to_string(),
        proxies,
        backup_proxies,
        timezone: timezone.clone(),
        updated_at_ms: now_ms(),
      };
      if let Some(pos) = locked.store.proxy_pools.iter().position(|p| p.id == resolved_id) {
        locked.store.proxy_pools[pos] = pool;
      } else {
        locked.store.proxy_pools.push(pool);
      }
      locked
        .store
        .deleted_proxy_pool_tombstones
        .retain(|t| t.pool_id != resolved_id);
      // 节点集合变化不解除钉住：手工共用/收池原出口要退回自动，
      // 由分配行「自动」明确操作；新增备用更不该顺手打乱现有出口。
      let mut newly_bound = Vec::new();
      let mut unbound_keys = Vec::new();
      for (idx, acc) in locked.store.accounts.iter_mut().enumerate() {
        let should_bind = target_set.contains(&(acc.provider_id.clone(), acc.uuid.clone()));
        let was_bound = acc.proxy_pool_id.as_deref() == Some(resolved_id.as_str());
        if should_bind && !was_bound {
          newly_bound.push(idx);
          acc.proxy_pool_id = Some(resolved_id.clone());
          acc.proxy_url = None;
          acc.proxy_pool_node_id = None;
          acc.proxy_node_fingerprint = None;
          acc.proxy_assignment_shared = false;
          acc.proxy_assignment_pinned = false;
          crate::proxy_pool::clear_home_node(acc);
          if acc.timezone.is_none() {
            acc.timezone = timezone.clone();
          }
        } else if !should_bind && was_bound {
          acc.proxy_pool_id = None;
          acc.proxy_pool_node_id = None;
          acc.proxy_node_fingerprint = None;
          acc.proxy_assignment_shared = false;
          acc.proxy_assignment_pinned = false;
          crate::proxy_pool::clear_home_node(acc);
          crate::proxy_bridge::remove_account_route(&Self::account_route_key(acc));
          unbound_keys.push(AccountKey {
            provider_id: acc.provider_id.clone(),
            uuid: acc.uuid.clone(),
          });
        }
      }
      let pools_now = locked.store.proxy_pools.clone();
      for idx in newly_bound {
        let key = (
          locked.store.accounts[idx].provider_id.clone(),
          locked.store.accounts[idx].uuid.clone(),
        );
        if let Some(original) = original_proxies.get(&key) {
          crate::proxy_pool::pin_original_proxy(
            &mut locked.store.accounts,
            &pools_now,
            idx,
            original,
            now_ms(),
          );
        }
      }
      if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
        locked.store = backup;
        return Err(err);
      }
      #[cfg(desktop)]
      for key in unbound_keys {
        locked.prewarm_failed.remove(&key);
        if locked.active_slot.as_ref().is_none_or(|slot| slot.account_key != key) {
          if let Some(entry) = locked.warm_pool.remove(&key) {
            Self::close_warm_entry(app, entry);
          }
        }
      }
      #[cfg(not(desktop))]
      let _ = unbound_keys;
      before
    };
    // 保存后全节点探测再排他分配：已知坏不分，超额均衡共用。模板按
    // 账号逐个展开推桥，不再有整池未展开覆盖。
    self.recheck_proxy_health_with_before(app, true, Some(before)).await;
    Ok(self.get_snapshot().await)
  }

  pub async fn delete_proxy_pool(
    &self,
    app: &AppHandle,
    pool_id: &str,
  ) -> Result<ManagerSnapshot, String> {
    let mut locked = self.inner.lock().await;
    let backup = locked.store.clone();
    locked.store.proxy_pools.retain(|p| p.id != pool_id);
    locked
      .store
      .deleted_proxy_pool_tombstones
      .retain(|t| t.pool_id != pool_id);
    locked
      .store
      .deleted_proxy_pool_tombstones
      .push(ProxyPoolTombstone {
        pool_id: pool_id.to_string(),
        deleted_at_ms: now_ms(),
      });
    let mut affected = Vec::new();
    for acc in &mut locked.store.accounts {
      if acc.proxy_pool_id.as_deref() == Some(pool_id) {
        acc.proxy_pool_id = None;
        acc.proxy_pool_node_id = None;
        acc.proxy_node_fingerprint = None;
        acc.proxy_assignment_shared = false;
        acc.proxy_assignment_pinned = false;
        crate::proxy_pool::clear_home_node(acc);
        crate::proxy_bridge::remove_account_route(&Self::account_route_key(acc));
        affected.push(AccountKey {
          provider_id: acc.provider_id.clone(),
          uuid: acc.uuid.clone(),
        });
      }
    }
    if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
      locked.store = backup;
      return Err(err);
    }
    #[cfg(desktop)]
    for key in affected {
      locked.prewarm_failed.remove(&key);
      if let Some(entry) = locked.warm_pool.remove(&key) {
        Self::close_warm_entry(app, entry);
      }
    }
    #[cfg(not(desktop))]
    let _ = (app, affected);
    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn test_proxy_pool(
    &self,
    raw_provider_ids: &[String],
    raw_proxies: &[String],
  ) -> Result<Vec<ProxyPoolNodeTestResult>, String> {
    // 全部测速与健康探测同一把尺：按平台 HTTPS 验入口，一节点一
    // 平台一行，哪个平台不通、为什么，一眼能看出。
    let mut requested: Vec<ProviderId> = Vec::new();
    for raw in raw_provider_ids {
      let pid = ProviderId::parse(raw).ok_or_else(|| "无效的服务标识".to_string())?;
      if !pid.is_builtin() {
        return Err("代理池测速只支持 Muse / Hark / Gemini / Today".to_string());
      }
      if !requested.contains(&pid) {
        requested.push(pid);
      }
    }
    if requested.is_empty() {
      return Err("没有要测的平台".to_string());
    }
    let providers: Vec<ProviderId> = all_provider_infos()
      .into_iter()
      .map(|info| info.id)
      .filter(|pid| requested.contains(pid))
      .collect();
    let proxies = Self::expand_proxy_pool_entries(raw_proxies)?;
    if proxies.is_empty() {
      return Err("没有可测速的节点".to_string());
    }
    let sem = Arc::new(tokio::sync::Semaphore::new(24));
    let mut tasks = Vec::new();
    for proxy in proxies {
      for pid in &providers {
        let sem = Arc::clone(&sem);
        let pid = pid.clone();
        let proxy = proxy.clone();
        tasks.push(tokio::spawn(async move {
          let _permit = sem.acquire_owned().await;
          let node_id = Some(crate::proxy_pool::manual_node_id(&proxy));
          let label = crate::proxy_pool::redact_proxy_url(&proxy);
          let provider_name = resolve_provider(&pid)
            .map(|spec| spec.info.short_name)
            .unwrap_or_else(|| pid.as_str().to_string());
          match Self::probe_provider_proxy(&pid, &proxy).await {
            Ok(res) => ProxyPoolNodeTestResult {
              node_id,
              provider_id: pid,
              provider_name,
              proxy: label,
              ok: res.ok,
              latency_ms: res.latency_ms,
              message: res.message,
            },
            Err(err) => ProxyPoolNodeTestResult {
              node_id,
              provider_id: pid,
              provider_name,
              proxy: label,
              ok: false,
              latency_ms: 0,
              message: err,
            },
          }
        }));
      }
    }
    let mut results = Vec::new();
    for task in tasks {
      if let Ok(item) = task.await {
        results.push(item);
      }
    }
    Ok(results)
  }

  /// 分配动作：recheck / share_node（手工钉住共用）/ return_auto / assign_node（force=确认抢占）。
  pub async fn proxy_assignment_action(
    self: &Arc<Self>,
    app: &AppHandle,
    action: &str,
    raw_provider: Option<&str>,
    raw_uuid: Option<&str>,
    node_id: Option<&str>,
    force: bool,
  ) -> Result<ManagerSnapshot, String> {
    if action == "recheck" {
      self.recheck_proxy_health(app, true).await;
      return Ok(self.get_snapshot().await);
    }
    let provider_id = ProviderId::parse(raw_provider.unwrap_or_default())
      .ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid =
      normalize_uuid(raw_uuid.unwrap_or_default()).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let mut locked = self.inner.lock().await;
    let idx = locked
      .store
      .accounts
      .iter()
      .position(|a| a.provider_id == provider_id && a.uuid == uuid)
      .ok_or_else(|| "未找到匹配的账号记录".to_string())?;
    let pools = locked.store.proxy_pools.clone();
    let health = locked.store.proxy_node_health.clone();
    // 动作前快照：改派/共用/自动先改指纹，快照取晚了收尾就看不见
    // 手工变化（桥路由不更新、热页不关）。
    let before = Self::proxy_fingerprint_snapshot(&locked);
    let notice = match action {
      "share_node" => {
        let label = crate::proxy_pool::share_manually(
          &mut locked.store.accounts,
          &pools,
          &health,
          idx,
          node_id,
          now_ms(),
        )?;
        Some(format!("已手工钉住 {label}；不会被自动拆分或均衡挪走，点「自动」可退回池分配"))
      }
      "clear_pairing_blocks" => {
        let cleared =
          crate::proxy_pool::clear_pairing_blocks(&mut locked.store.accounts[idx], now_ms());
        Some(if cleared > 0 {
          format!("已清除本号 {cleared} 个节点的暂时避开记录，自动分配可再选它们")
        } else {
          "本号没有生效中的节点避开记录".to_string()
        })
      }
      "return_auto" => {
        crate::proxy_pool::return_to_automatic(&mut locked.store.accounts, idx)?;
        Some("已退回自动分配".to_string())
      }
      "assign_node" => {
        let node_id = node_id.ok_or_else(|| "请选择节点".to_string())?;
        crate::proxy_pool::assign_specific(
          &mut locked.store.accounts,
          &pools,
          &health,
          idx,
          node_id,
          force,
          now_ms(),
        )?
        .map(|alias| format!("已抢占该节点；「{alias}」已改用空闲节点或均衡共用"))
      }
      other => return Err(format!("未知的分配动作: {other}")),
    };
    Self::rebalance_locked_inner(app, &mut locked, false, true, Some(before))?;
    if notice.is_some() {
      locked.notice = notice;
    }
    // 手工换完节点：活动页若是已确认的 Muse 通用错误页，路由已
    // 更新，立即刷新一次走新节点（新节点给新的重试次数）；正常
    // 活动页不无条件重载——草稿保留，新连接自然走新节点。
    #[cfg(desktop)]
    let error_page_vid = {
      let key = AccountKey {
        provider_id: provider_id.clone(),
        uuid: uuid.clone(),
      };
      let vid = locked
        .active_slot
        .as_ref()
        .filter(|slot| slot.account_key == key)
        .and_then(|_| {
          locked
            .account_page_errors
            .get(&key)
            .filter(|msg| is_retryable_page_error(&key, msg))?;
          locked.warm_pool.get(&key).map(|e| e.view_instance_id)
        });
      if vid.is_some() {
        if let Some(entry) = locked.warm_pool.get_mut(&key) {
          entry.page_error_retries = 0;
          entry.page_error_retry_pending = None;
        }
      }
      vid.map(|vid| (key, vid))
    };
    let snap = Self::snapshot_from_locked(&locked);
    drop(locked);
    #[cfg(desktop)]
    if let Some((key, vid)) = error_page_vid {
      self.schedule_page_error_retry(app.clone(), key, vid, true).await;
    }
    Ok(snap)
  }

  pub async fn check_accounts_proxy_health(
    &self,
    app: &AppHandle,
    raw_provider: &str,
  ) -> Result<Vec<AccountProxyHealthResult>, String> {
    let provider_id =
      ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let spec = resolve_provider(&provider_id)
      .ok_or_else(|| "未找到对应的服务配置".to_string())?;
    let entry_url = spec.info.entry_url;
    self.recheck_proxy_health(app, false).await;
    let store = {
      let locked = self.inner.lock().await;
      locked.store.clone()
    };
    let mut out = Vec::new();
    for acc in store.accounts.iter().filter(|a| a.provider_id == provider_id) {
      let mut result = AccountProxyHealthResult {
        provider_id: acc.provider_id.clone(),
        uuid: acc.uuid.clone(),
        configured: true,
        ok: false,
        latency_ms: None,
        message: String::new(),
      };
      if let Some(pool_id) = acc.proxy_pool_id.as_deref() {
        match store.proxy_pools.iter().find(|p| p.id == pool_id) {
          None => result.message = "绑定的代理池已不存在，已阻止直连".to_string(),
          Some(pool) => match acc.proxy_pool_node_id.as_deref() {
            None => {
              let avoided = acc.proxy_pairing_blocks.iter()
                .filter(|b| !b.manual_override && b.blocked_until_ms > now_ms()).count();
              result.message = if avoided > 0 {
                format!("代理池「{}」待分配：本号暂时避开 {avoided} 个曾 VM 令牌 401 节点，其余暂无可用（不直连）", pool.name)
              } else {
                format!("代理池「{}」无任何可用节点（待分配）", pool.name)
              };
            }
            Some(node_id) => {
              match crate::proxy_pool::pool_nodes(pool)
                .into_iter()
                .find(|n| n.node_id == node_id)
              {
                None => result.message = "分配的节点已失效".to_string(),
                Some(node) => {
                  let h = store.proxy_node_health.iter().find(|h| {
                    h.fingerprint == node.fingerprint
                      && h.provider_id.as_ref() == Some(&acc.provider_id)
                  });
                  let peers: Vec<&str> = if node.templated {
                    Vec::new()
                  } else {
                    store
                      .accounts
                      .iter()
                      .filter(|a| {
                        a.provider_id == acc.provider_id
                          && a.uuid != acc.uuid
                          && a.proxy_node_fingerprint.as_deref()
                            == Some(node.fingerprint.as_str())
                      })
                      .map(|a| a.alias.as_str())
                      .collect()
                  };
                  result.ok = h.is_some_and(|h| h.ok);
                  result.latency_ms = h.and_then(|h| h.latency_ms);
                  result.message = format!(
                    "{}「{}」· {}{}{}",
                    if node.templated {
                      "模板会话节点"
                    } else if peers.is_empty() {
                      "排他节点"
                    } else if acc.proxy_assignment_pinned {
                      "钉住共用节点"
                    } else {
                      "临时共用节点"
                    },
                    pool.name,
                    node.label,
                    if peers.is_empty() {
                      String::new()
                    } else {
                      format!(" · 与 {} 共用", peers.join("、"))
                    },
                    h.map(|h| format!(" · {}", h.message))
                      .unwrap_or_else(|| " · 该平台未探测".to_string())
                  );
                }
              }
            }
          },
        }
      } else if acc.proxy_url.is_some() {
        match Self::resolve_account_effective_proxy(&store, acc) {
          Ok(Some(url)) => {
            let raw = platform::format_account_proxy(&url);
            match platform::test_account_proxy(&entry_url, &raw).await {
              Ok(r) => {
                result.ok = r.ok;
                result.latency_ms = Some(r.latency_ms);
                result.message = r.message;
              }
              Err(err) => result.message = err,
            }
          }
          Ok(None) => {
            result.configured = false;
            result.ok = true;
            result.message = "未配置独立代理（使用系统网络）".to_string();
          }
          Err(err) => result.message = err,
        }
      } else {
        result.configured = false;
        result.ok = true;
        result.message = "未配置独立代理（使用系统网络）".to_string();
      }
      out.push(result);
    }
    Ok(out)
  }

  /// 外部浏览器：现读该 Muse 账号的原生 Cookie，关掉叠号内页面，
  /// 用本机 Chrome 独立 profile + 账号代理桥打开（PAC 分流：只有
  /// Muse 相关走账号节点，其余走检测到的系统代理/CVR 规则，无系统
  /// 代理时直连）。Cookie 值只在内存里经 CDP 注入，不进日志/文件/
  /// 错误消息。不回写、不同步 profile。
  pub async fn open_account_external_browser(
    &self,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<String, String> {
    #[cfg(not(windows))]
    {
      let _ = (app, raw_provider, raw_uuid);
      Err("外部浏览器仅支持 Windows".to_string())
    }
    #[cfg(windows)]
    {
      let provider_id =
        ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
      if !provider_id.is_muse() {
        return Err("外部浏览器仅支持 Muse 账号".to_string());
      }
      let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
      let key = AccountKey {
        provider_id: provider_id.clone(),
        uuid: uuid.clone(),
      };
      if Self::external_browser_running_for_key(&key) {
        return Ok("该账号的外部浏览器已经开着".to_string());
      }
      let spec = resolve_provider(&provider_id)
        .ok_or_else(|| "未找到对应的服务配置".to_string())?;
      let (account, app_data_dir, proxy) = {
        let locked = self.inner.lock().await;
        if !locked.conflicts.is_empty() {
          return Err("存在 UUID 归属冲突，请先完成归属裁决".to_string());
        }
        if locked.store.pending_cleanup.contains(&key) {
          return Err("账号资料正在清理".to_string());
        }
        if locked.in_flight_group_members.get(&key).copied().unwrap_or(0) > 0 {
          return Err("该账号群聊回合进行中，等它结束再开外部浏览器".to_string());
        }
        let account = locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
          .cloned()
          .ok_or_else(|| "未找到可用的账号".to_string())?;
        // 唯一有效代理入口：池账号是本机桥端口（节点热切换、坏配对
        // 避开都跟上），无可用节点在这里就 Err，不启动、不直连。
        // 要求有代理，防「以为走节点其实直连」。
        let effective = Self::resolve_account_effective_proxy(&locked.store, &account)?
          .ok_or_else(|| {
            "该账号没配代理/代理池，无法打开外部浏览器（Muse 必须走账号节点）".to_string()
          })?;
        // 独立代理带账密/SOCKS 时再过一层本机桥，凭据不进命令行/PAC。
        let proxy = crate::proxy_bridge::resolve_local_http_proxy(&effective)?;
        (account, locked.app_data_dir.clone(), proxy)
      };

      // 关页面之前现读：有现成页就读现成页（会话最新），冷账号走
      // about:blank 临时页原生读，不产生网络。域范围 = Muse 域表。
      let cookies = self
        .read_windows_cookie_specs_for_hosts(app, &key, spec.allowed_hosts.clone())
        .await?;
      let has_muse_cookie = cookies.iter().any(|c| {
        let host = c.domain.trim_start_matches('.');
        host == "muse.ai" || host.ends_with(".muse.ai")
      });
      if !has_muse_cookie {
        return Err("该账号没有 muse.ai 的 Cookie，请先在叠号里登录再试".to_string());
      }

      // 关闭叠号内该账号页面：当前号先退前台，再关保活页。运行期间
      // 预热/悬停/链式预热都抑制它；Boss 主动点账号仍能打开。
      // 启动失败时页面已关，点一下账号即可重开。
      {
        let mut locked = self.inner.lock().await;
        if locked
          .active_slot
          .as_ref()
          .is_some_and(|slot| slot.account_key == key)
        {
          let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;
          self.hide_foreground_slot(app, next_seq, &mut locked).await;
        }
        if let Some(entry) = locked.warm_pool.remove(&key) {
          Self::close_warm_entry(app, entry);
        }
        Self::apply_desktop_layout_locked(app, &locked);
        let snap = Self::snapshot_from_locked(&locked);
        drop(locked);
        self.emit_snapshot(app, &snap);
      }

      let outcome = crate::external_browser::launch(crate::external_browser::LaunchRequest {
        account_key: Self::account_route_key(&account),
        uuid,
        app_data_dir,
        proxy,
        cookies,
      })
      .await?;
      if outcome.already_running {
        return Ok(format!(
          "该账号的外部浏览器（{}）已经开着",
          outcome.browser_name
        ));
      }
      let mut message = format!(
        "外部浏览器已打开（{}），Muse 走账号节点",
        outcome.browser_name
      );
      if outcome.system_proxy_used {
        message.push_str("，其余网站走系统代理（CVR 规则）");
      } else if outcome.system_proxy_unsupported {
        message.push_str("；系统代理是 PAC 形式无法套用，其余网站直连");
      } else {
        message.push_str("，其余网站直连");
      }
      Ok(message)
    }
  }

  pub async fn copy_account_cookie(
    &self,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<(), String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid,
    };
    let locked = self.inner.lock().await;
    if !locked.conflicts.is_empty() {
      return Err("存在 UUID 归属冲突，请先完成归属裁决".to_string());
    }
    if locked.store.pending_cleanup.contains(&key)
      || !locked.store.accounts.iter().any(|account| {
        account.provider_id == key.provider_id && account.uuid == key.uuid
      })
    {
      return Err("账号归属核对失败，未找到可用的账号".to_string());
    }
    let spec = resolve_provider(&provider_id)
      .ok_or_else(|| "未找到对应的服务配置".to_string())?;
    if !spec.info.enabled {
      return Err("该服务尚未开放应用内嵌".to_string());
    }
    let url = Url::parse(&spec.info.entry_url).map_err(|_| "服务入口地址无效".to_string())?;

    #[cfg(target_os = "macos")]
    {
      drop(locked);
      let uuid = Uuid::parse_str(&key.uuid).map_err(|_| "账号资料标识无效".to_string())?;
      let specs =
        platform::read_macos_cookie_specs_for_hosts(app, uuid, spec.allowed_hosts.clone()).await?;
      if specs.is_empty() {
        return Err("该账号暂无可复制的 Cookie，请先登录".to_string());
      }
      if let Ok((_, summary)) = platform::read_macos_cookies_for_url(app, uuid, url).await {
        self.apply_cookie_expiry_summary(app, &key, summary).await;
      }
      let json = platform::format_exported_cookies_json(&specs, (now_ms() / 1000) as i64);
      platform::write_cookie_clipboard(app, json).await
    }
    #[cfg(windows)]
    {
      drop(locked);
      let specs_res = self
        .read_windows_cookie_specs_for_hosts(app, &key, spec.allowed_hosts.clone())
        .await;
      let summary_res = self.read_windows_cookies_for_url(app, &key, url).await;
      let specs = specs_res?;
      if specs.is_empty() {
        return Err("该账号暂无可复制的 Cookie，请先登录".to_string());
      }
      if let Ok((_, summary)) = summary_res {
        self.apply_cookie_expiry_summary(app, &key, summary).await;
      }
      let json = platform::format_exported_cookies_json(&specs, (now_ms() / 1000) as i64);
      platform::write_cookie_clipboard(app, json).await
    }
    #[cfg(mobile)]
    {
      drop(locked);
      let urls = Self::collect_provider_cookie_urls(&spec)
        .into_iter()
        .map(|u| u.to_string())
        .collect::<Vec<_>>();
      let mobile_specs = platform::mobile::export_profile_cookies(
        app,
        &key.uuid,
        spec.allowed_hosts.clone(),
        urls,
      )
      .await?;
      if mobile_specs.is_empty() {
        return Err("该账号暂无可复制的 Cookie，请先登录".to_string());
      }
      let specs: Vec<platform::ImportedCookieSpec> = mobile_specs
        .into_iter()
        .map(|c| platform::ImportedCookieSpec {
          name: c.name,
          value: c.value,
          domain: c.domain,
          path: c.path,
          secure: c.secure,
          http_only: c.http_only,
          same_site: c.same_site,
          max_age_secs: c.max_age_secs,
        })
        .collect();
      let json = platform::format_exported_cookies_json(&specs, (now_ms() / 1000) as i64);
      platform::mobile::copy_profile_cookie(app, &key.uuid, url.as_str(), Some(json)).await
    }
    #[cfg(not(any(target_os = "macos", windows, mobile)))]
    {
      drop(locked);
      let _ = (app, url);
      Err("当前平台不支持复制 Cookie".to_string())
    }
  }

  fn invalidate_windows_protocol_cookie_cache(&self, key: &AccountKey) {
    #[cfg(windows)]
    {
      if let Ok(mut cache) = self.windows_protocol_cookie_cache.lock() {
        cache.remove(key);
      }
    }
    #[cfg(not(windows))]
    {
      let _ = key;
    }
  }

  #[cfg(windows)]
  async fn read_windows_webview_cookies(
    webview: tauri::Webview,
    url: Url,
  ) -> Result<(String, platform::CookieExpirySummary), String> {
    let task = tauri::async_runtime::spawn_blocking(move || {
      let current_ms = now_ms();
      let cookies = webview
        .cookies_for_url(url)
        .map_err(|_| "读取账号 Cookie 失败".to_string())?;
      let mut pairs = Vec::with_capacity(cookies.len());
      let mut metas = Vec::with_capacity(cookies.len());
      for cookie in &cookies {
        let (session_only, expires_at_ms) = match cookie.expires_datetime() {
          None => (true, None),
          Some(dt) => match platform::unix_secs_i64_to_ms(dt.unix_timestamp()) {
            Some(exp) if exp > current_ms => (false, Some(exp)),
            _ => continue,
          },
        };
        let name = cookie.name().to_string();
        metas.push(platform::CookieMeta {
          name: name.clone(),
          http_only: cookie.http_only().unwrap_or(false),
          session_only,
          expires_at_ms,
        });
        pairs.push(format!("{}={}", cookie.name(), cookie.value()));
      }
      let header = pairs.join("; ");
      let summary = platform::summarize_cookie_expiry(&metas, current_ms);
      Ok((header, summary))
    });
    // WebView2 读 Cookie 卡住时 12 秒超时返回干净错误（上游 v0.6.2 由 6 秒放宽），
    // 而不是无限挂起拖住切号/同步（同文件 read_windows_cookie_specs_for_hosts 已有）。
    tokio::time::timeout(std::time::Duration::from_secs(12), task)
      .await
      .map_err(|_| "读取账号 Cookie 超时".to_string())?
      .map_err(|_| "读取账号 Cookie 中断".to_string())?
  }

  #[cfg(windows)]
  async fn resolve_or_create_windows_cookie_webview(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    label_prefix: &str,
  ) -> Result<Option<(PathBuf, Uuid, tauri::Webview, Option<tokio::sync::OwnedSemaphorePermit>)>, String> {
    let uuid = Uuid::parse_str(&key.uuid).map_err(|_| "账号资料标识无效".to_string())?;
    let (profile_dir, existing, proxy) = {
      let locked = self.inner.lock().await;
      let p_dir = locked.app_data_dir.join("profiles").join(&key.uuid);
      let existing_wv = locked
        .warm_pool
        .get(key)
        .and_then(|entry| app.get_webview(&entry.webview_label));
      let proxy_opt = if existing_wv.is_some() {
        None
      } else {
        let account = locked
          .store
          .accounts
          .iter()
          .find(|account| account.provider_id == key.provider_id && account.uuid == key.uuid)
          .ok_or_else(|| "未找到可用的账号".to_string())?;
        Self::resolve_account_effective_proxy(&locked.store, account)?
      };
      (p_dir, existing_wv, proxy_opt)
    };

    if let Some(webview) = existing {
      return Ok(Some((profile_dir, uuid, webview, None)));
    }
    if !profile_dir.is_dir() {
      return Ok(None);
    }

    // 临时读 Cookie 的 webview 并发限流 2（上游 v0.6.2），避免多账号同时冷读挤爆 WebView2。
    let permit = Arc::clone(&self.windows_cookie_read_semaphore)
      .acquire_owned()
      .await
      .map_err(|_| "Cookie 读取队列不可用".to_string())?;
    {
      let locked = self.inner.lock().await;
      if let Some(webview) = locked
        .warm_pool
        .get(key)
        .and_then(|entry| app.get_webview(&entry.webview_label))
      {
        return Ok(Some((profile_dir, uuid, webview, None)));
      }
    }

    // 统一走按 profile 串行化的创建入口：旧浏览器进程还没退出时等其
    // BrowserProcessExited 再重试，不再盲轮询。permit/缓存语义不变，
    // permit 在排队+等待期间仍占用（并发限流本就该算上在建的临时页）。
    // 临时页只停在 about:blank 读本地 Cookie，排队期间代理变化不会
    // 产生网络泄漏，故不做创建后复核。错误文案随入口统一。
    let window = app
      .get_window("main")
      .ok_or_else(|| "主窗口不存在".to_string())?;
    let (position, size) = Self::initial_hidden_child_rect(&window);
    let webview = platform::create_windows_account_webview(
      &window,
      &profile_dir,
      position,
      size,
      || {
        // 每次尝试取新号：失败的 add_child 不保证没登记过标签。
        let instance_id = self.view_counter.fetch_add(1, Ordering::SeqCst);
        let builder = tauri::webview::WebviewBuilder::new(
          format!("{label_prefix}-{instance_id}"),
          tauri::WebviewUrl::External("about:blank".parse().expect("valid blank url")),
        )
        .data_directory(profile_dir.clone())
        .on_navigation(|url| url.as_str() == "about:blank")
        .focused(false);
        platform::with_windows_account_proxy(builder, proxy.as_ref(), &app.config().identifier)
      },
    )
    .await?;
    let _ = webview.hide();
    Ok(Some((profile_dir, uuid, webview, Some(permit))))
  }

  #[cfg(windows)]
  async fn read_windows_cookies_for_url(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    url: Url,
  ) -> Result<(String, platform::CookieExpirySummary), String> {
    let Some((profile_dir, uuid, webview, permit)) = self
      .resolve_or_create_windows_cookie_webview(app, key, "cookie")
      .await?
    else {
      return Err("该账号暂无可复制的 Cookie，请先登录".to_string());
    };

    let result = async {
      platform::verify_desktop_profile_binding(&webview, uuid, &profile_dir).await?;
      Self::read_windows_webview_cookies(webview.clone(), url).await
    }
    .await;
    if permit.is_some() {
      let _ = webview.close();
    }
    drop(permit);
    result
  }

  #[cfg(windows)]
  async fn read_windows_cookie_specs_for_hosts(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    allowed_hosts: Vec<String>,
  ) -> Result<Vec<platform::ImportedCookieSpec>, String> {
    let Some((profile_dir, uuid, webview, permit)) = self
      .resolve_or_create_windows_cookie_webview(app, key, "sync-cookie")
      .await?
    else {
      return Ok(Vec::new());
    };

    // 原生全量读：错误直接上抛（旧实现 cookies() 失败静默降级逐
    // URL、再失败当没有 Cookie）。临时页并发 2 与约 12 秒超时不变。
    let result = async {
      platform::verify_desktop_profile_binding(&webview, uuid, &profile_dir).await?;
      platform::read_windows_cookie_specs(&webview, allowed_hosts).await
    }
    .await;

    if permit.is_some() {
      let _ = webview.close();
    }
    drop(permit);
    result
  }

  async fn write_imported_cookies_to_store(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    url: &Url,
    proxy_raw: &str,
    profile_dir: &Path,
    specs: &[platform::ImportedCookieSpec],
  ) -> Result<Option<platform::CookieExpirySummary>, String> {
    #[cfg(target_os = "macos")]
    {
      let _ = (url, proxy_raw, profile_dir);
      let parsed_uuid = Uuid::parse_str(&key.uuid).map_err(|_| "账号资料标识无效".to_string())?;
      platform::write_macos_cookies_to_store(app, parsed_uuid, specs).await?;
      return Ok(None);
    }

    #[cfg(all(desktop, not(target_os = "macos")))]
    {
      let _ = url;
      let parsed_uuid = Uuid::parse_str(&key.uuid).map_err(|_| "账号资料标识无效".to_string())?;
      #[cfg(not(windows))]
      let tauri_cookies = specs
        .iter()
        .map(platform::imported_cookie_to_tauri)
        .collect::<Result<Vec<_>, _>>()?;

      let existing_wv = {
        let locked = self.inner.lock().await;
        locked
          .warm_pool
          .get(key)
          .and_then(|entry| app.get_webview(&entry.webview_label))
      };

      let (wv, created_temp) = match existing_wv {
        Some(wv) => (wv, false),
        None => {
          let proxy = platform::parse_account_proxy(proxy_raw)?;
          let window = app.get_window("main").ok_or_else(|| "主窗口不存在".to_string())?;
          // 调用方三处传的 profile_dir 均为 app_data_dir/profiles/<uuid>，
          // 与账号页/Cookie 临时页/探测页同键。临时页只停在 about:blank
          // 写本地 Cookie，代理仍按原样用 proxy_raw 解析结果，不改语义。
          let build_temp = || -> Result<tauri::webview::WebviewBuilder<tauri::Wry>, String> {
            let instance_id = self.view_counter.fetch_add(1, Ordering::SeqCst);
            #[allow(unused_mut)]
            let mut builder = tauri::webview::WebviewBuilder::new(
              format!("cookie-import-{instance_id}"),
              tauri::WebviewUrl::External("about:blank".parse().expect("valid blank url")),
            )
            .on_navigation(|nav_url| nav_url.as_str() == "about:blank")
            .focused(false)
            .data_directory(profile_dir.to_path_buf());
            #[cfg(windows)]
            {
              builder = platform::with_windows_account_proxy(
                builder,
                proxy.as_ref(),
                &app.config().identifier,
              )?;
            }
            Ok(builder)
          };
          let (position, size) = Self::initial_hidden_child_rect(&window);
          // Windows 走按 profile 串行化的统一入口（旧进程占用 options 时
          // 等其退出重试，错误文案随入口统一）；其余平台原样直建。
          #[cfg(windows)]
          let temp_wv =
            platform::create_windows_account_webview(&window, profile_dir, position, size, build_temp)
              .await?;
          #[cfg(not(windows))]
          let temp_wv = window
            .add_child(build_temp()?, position, size)
            .map_err(|_| "无法创建 Cookie 导入视图，请重试".to_string())?;
          let _ = temp_wv.hide();
          (temp_wv, true)
        }
      };

      let apply_res: Result<Option<platform::CookieExpirySummary>, String> = async {
        platform::verify_desktop_profile_binding(&wv, parsed_uuid, profile_dir).await?;
        // Windows 走原生 CookieManager：删相反作用域旧 Cookie、
        // 保留属性、写后回读核对；失败明确报错，调用方不更新登录态。
        #[cfg(windows)]
        platform::write_windows_cookie_specs(&wv, specs).await?;
        #[cfg(not(windows))]
        for cookie in tauri_cookies {
          wv.set_cookie(cookie)
            .map_err(|err| format!("写入 Cookie 失败: {err}"))?;
        }
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
        #[cfg(windows)]
        {
          if created_temp {
            if let Ok((_, summary)) = Self::read_windows_webview_cookies(wv.clone(), url.clone()).await
            {
              return Ok(Some(summary));
            }
          }
        }
        Ok(None)
      }
      .await;

      if created_temp {
        let _ = wv.close();
      }
      if apply_res.is_ok() {
        self.invalidate_windows_protocol_cookie_cache(key);
      }
      apply_res
    }

    #[cfg(mobile)]
    {
      let _ = (self, proxy_raw, profile_dir);
      let headers = specs
        .iter()
        .map(platform::imported_cookie_to_set_cookie_header)
        .collect::<Vec<_>>();
      let mobile_specs = specs
        .iter()
        .map(|s| platform::mobile::MobileImportedCookie {
          name: s.name.clone(),
          value: s.value.clone(),
          domain: s.domain.clone(),
          path: s.path.clone(),
          secure: s.secure,
          http_only: s.http_only,
          same_site: s.same_site.clone(),
          max_age_secs: s.max_age_secs,
        })
        .collect::<Vec<_>>();
      platform::mobile::import_profile_cookies(
        app,
        &key.uuid,
        url.as_str(),
        headers,
        mobile_specs,
      )
      .await?;
      self.invalidate_windows_protocol_cookie_cache(key);
      Ok(None)
    }

    #[cfg(not(any(desktop, mobile)))]
    {
      let _ = (self, app, key, url, proxy_raw, profile_dir, specs);
      Err("当前平台不支持导入 Cookie".to_string())
    }
  }

  pub async fn import_account_cookies(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    raw_cookies: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };

    let (spec, url, default_host, proxy_raw, profile_dir) = {
      let locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() {
        return Err("存在 UUID 归属冲突，请先完成归属裁决".to_string());
      }
      if locked.store.pending_cleanup.contains(&key) {
        return Err("该账号正在清理缓存，请稍后再试".to_string());
      }
      let account = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        .ok_or_else(|| "未找到对应的账号记录".to_string())?;
      let spec = resolve_provider(&provider_id)
        .ok_or_else(|| "未找到对应的服务配置".to_string())?;
      if !spec.info.enabled {
        return Err("该服务尚未开放应用内嵌".to_string());
      }
      let url = Url::parse(&spec.info.entry_url).map_err(|_| "服务入口地址无效".to_string())?;
      let default_host = url
        .host_str()
        .ok_or_else(|| "服务入口域名无效".to_string())?
        .to_string();
      (
        spec,
        url,
        default_host,
        account.proxy_url.clone().unwrap_or_default(),
        locked.app_data_dir.join("profiles").join(&key.uuid),
      )
    };

    let specs = platform::parse_imported_cookies(
      raw_cookies,
      &default_host,
      &spec.allowed_hosts,
      (now_ms() / 1000) as i64,
    )?;
    let cookie_hint = platform::extract_identity_hint_from_cookies(&specs);

    if provider_id.is_gemini() {
      crate::protocol_gemini::clear_persisted_state(&profile_dir, &uuid);
    }
    let win_cold_summary = self
      .write_imported_cookies_to_store(app, &key, &url, &proxy_raw, &profile_dir, &specs)
      .await?;
    self.invalidate_windows_protocol_cookie_cache(&key);
    if provider_id.is_gemini() {
      #[cfg(desktop)]
      self.clear_pending_gemini_login(&uuid);
      {
        let mut locked = self.inner.lock().await;
        if locked.gemini_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
          locked.gemini_browser_waiting_uuid = None;
        }
        locked.account_page_errors.remove(&key);
        locked.account_page_error_summaries.remove(&key);
        #[cfg(desktop)]
        {
          locked.prewarm_failed.remove(&key);
          locked.cookie_checked_at.remove(&key);
          if let Some(entry) = locked.warm_pool.remove(&key) {
            Self::close_warm_entry(app, entry);
          }
        }
        if let Some(target) = locked
          .store
          .accounts
          .iter_mut()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        {
          target.lightweight_chat = true;
          target.auth_state = AuthState::Unknown;
          target.auth_updated_at_ms = now_ms();
          target.cookie_expires_at_ms = None;
          target.cookie_session_only = false;
        }
        let _ = save_store_atomic(&locked.store_path, &locked.store);
        #[cfg(desktop)]
        Self::apply_desktop_layout_locked(app, &locked);
      }
      let _ = win_cold_summary;
      let refresh_snap = self
        .refresh_lightweight_account_status(app, key.clone(), true)
        .await?;
      let validate_reason = refresh_snap.notice.clone();
      let authed = {
        let locked = self.inner.lock().await;
        locked.store.accounts.iter().any(|a| {
          a.provider_id == key.provider_id
            && a.uuid == key.uuid
            && a.auth_state == AuthState::Authenticated
        })
      };
      if !authed {
        return Err(gemini_cookie_import_failure_message(
          &specs,
          validate_reason.as_deref(),
        ));
      }
      #[cfg(desktop)]
      if let Some(web_snap) = self.maybe_reopen_gemini_web_stage(app, &key).await {
        let snap = {
          let mut locked = self.inner.lock().await;
          locked.notice = Some(if specs.iter().all(|sp| !sp.domain.starts_with('.')) {
            // Header 粘贴无 domain 信息、全是 host-only：协议可用，
            // 但网页侧 .google.com 轮换可能受限，提示用系统浏览器捕获。
            "已导入 Gemini Cookie 并完成会话校验（提示：本次为 host-only Cookie，网页实验若登录不稳，请改用系统浏览器登录捕获）".to_string()
          } else {
            "已导入 Gemini Cookie 并完成会话校验".to_string()
          });
          Self::snapshot_from_locked(&locked)
        };
        let _ = web_snap;
        self.emit_snapshot(app, &snap);
        return Ok(snap);
      }
      let snap = {
        let mut locked = self.inner.lock().await;
        locked.notice = Some(if specs.iter().all(|sp| !sp.domain.starts_with('.')) {
            // Header 粘贴无 domain 信息、全是 host-only：协议可用，
            // 但网页侧 .google.com 轮换可能受限，提示用系统浏览器捕获。
            "已导入 Gemini Cookie 并完成会话校验（提示：本次为 host-only Cookie，网页实验若登录不稳，请改用系统浏览器登录捕获）".to_string()
          } else {
            "已导入 Gemini Cookie 并完成会话校验".to_string()
          });
        Self::snapshot_from_locked(&locked)
      };
      self.emit_snapshot(app, &snap);
      return Ok(snap);
    }
    #[cfg(desktop)]
    if provider_id.is_hark() {
      self.clear_pending_hark_login(&uuid);
    }
    if provider_id.is_gemini() {
      self.clear_pending_gemini_login(&uuid);
      let profile_dir = {
        let locked = self.inner.lock().await;
        locked.app_data_dir.join("profiles").join(&uuid)
      };
      crate::protocol_gemini::clear_persisted_state(&profile_dir, &uuid);
    }

    #[cfg(desktop)]
    {
      let (was_active, was_warm) = {
        let mut locked = self.inner.lock().await;
        if provider_id.is_hark() && locked.hark_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
          locked.hark_browser_waiting_uuid = None;
        }
        locked.account_page_errors.remove(&key);
        locked.account_page_error_summaries.remove(&key);
        locked.prewarm_failed.remove(&key);
        locked.cookie_checked_at.remove(&key);
        if let Some(hint) = cookie_hint {
          locked.cookie_identity_hints.insert(key.clone(), hint);
        }
        if let Some(target) = locked
          .store
          .accounts
          .iter_mut()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        {
          target.auth_state = AuthState::Unknown;
          target.auth_updated_at_ms = now_ms();
          target.cookie_expires_at_ms = None;
          target.cookie_session_only = false;
        }
        let _ = save_store_atomic(&locked.store_path, &locked.store);
        let active = locked
          .active_slot
          .as_ref()
          .is_some_and(|s| s.account_key == key);
        let warm = locked.warm_pool.contains_key(&key);
        (active, warm)
      };

      if was_active || was_warm {
        let _ = self.reload_account(app, raw_provider, raw_uuid).await?;
        let snap = {
          let mut locked = self.inner.lock().await;
          locked.notice = Some("已通过 Cookie 更新账号登录态并刷新页面".to_string());
          Self::snapshot_from_locked(&locked)
        };
        self.emit_snapshot(app, &snap);
        return Ok(snap);
      }

      if let Some(summary) = win_cold_summary {
        self.apply_cookie_expiry_summary(app, &key, summary).await;
      } else {
        self.refresh_account_cookie_expiry(app, key.clone(), true).await;
      }

      let snap = {
        let mut locked = self.inner.lock().await;
        locked.notice = Some("已通过 Cookie 更新账号登录态，点击账号即可加载".to_string());
        Self::snapshot_from_locked(&locked)
      };
      self.emit_snapshot(app, &snap);
      Ok(snap)
    }

    #[cfg(mobile)]
    {
      let _ = win_cold_summary;
      let snap = {
        let mut locked = self.inner.lock().await;
        locked.account_page_errors.remove(&key);
        locked.account_page_error_summaries.remove(&key);
        if let Some(hint) = cookie_hint {
          locked.cookie_identity_hints.insert(key.clone(), hint);
        }
        if let Some(target) = locked
          .store
          .accounts
          .iter_mut()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        {
          target.auth_state = AuthState::Unknown;
        }
        let _ = save_store_atomic(&locked.store_path, &locked.store);
        locked.notice = Some("已通过 Cookie 更新账号登录态，点击账号即可进入".to_string());
        Self::snapshot_from_locked(&locked)
      };
      self.emit_snapshot(app, &snap);
      Ok(snap)
    }

    #[cfg(not(any(desktop, mobile)))]
    {
      let _ = (win_cold_summary, cookie_hint);
      Err("当前平台不支持导入 Cookie".to_string())
    }
  }

  pub async fn remove_account(
    &self,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };

    self.invalidate_windows_protocol_cookie_cache(&key);
    #[cfg(desktop)]
    if provider_id.is_hark() {
      self.clear_pending_hark_login(&uuid);
    }
    if provider_id.is_gemini() {
      self.clear_pending_gemini_login(&uuid);
      let profile_dir = {
        let locked = self.inner.lock().await;
        locked.app_data_dir.join("profiles").join(&uuid)
      };
      crate::protocol_gemini::clear_persisted_state(&profile_dir, &uuid);
    }
    let closed_desktop_view = {
      let mut locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() {
        return Err("存在 UUID 归属冲突，请先完成归属裁决".to_string());
      }
      let idx = locked
        .store
        .accounts
        .iter()
        .position(|a| a.provider_id == provider_id && a.uuid == uuid)
        .ok_or_else(|| "账号归属核对失败，未找到该账号".to_string())?;

      let removed = locked.store.accounts.remove(idx);
      crate::proxy_bridge::remove_account_route(&Self::account_route_key(&removed));
      for group in &mut locked.store.group_chats {
        group
          .members
          .retain(|m| !(m.provider_id == provider_id && m.uuid == uuid));
        group
          .member_roles
          .retain(|mr| !(mr.member.provider_id == provider_id && mr.member.uuid == uuid));
        group
          .thread_bindings
          .retain(|tb| !(tb.member.provider_id == provider_id && tb.member.uuid == uuid));
      }
      #[cfg(desktop)]
      locked
        .group_context_synced
        .retain(|(_, k), _| !(k.provider_id == provider_id && k.uuid == uuid));
      if locked.store.last_committed.as_ref() == Some(&key) {
        locked.store.last_committed = None;
      }
      if locked.last_active_per_provider.get(&provider_id) == Some(&key) {
        locked.last_active_per_provider.remove(&provider_id);
      }
      locked.account_page_errors.remove(&key);
      locked.account_page_error_summaries.remove(&key);
      locked.cookie_identity_hints.remove(&key);
      if locked.hark_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
        locked.hark_browser_waiting_uuid = None;
      }
      if locked.gemini_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
        locked.gemini_browser_waiting_uuid = None;
      }
      if !locked.store.pending_cleanup.contains(&key) {
        locked.store.pending_cleanup.push(key.clone());
      }
      save_store_atomic(&locked.store_path, &locked.store)?;

      let active_matches = locked
        .active_slot
        .as_ref()
        .map(|s| s.account_key == key)
        .unwrap_or(false);
      if active_matches {
        let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.hide_foreground_slot(app, next_seq, &mut locked).await;
      }

      #[cfg(desktop)]
      {
        locked.prewarm_failed.remove(&key);
        locked.cookie_checked_at.remove(&key);
        if let Some(warm_entry) = locked.warm_pool.remove(&key) {
          Self::close_warm_entry(app, warm_entry);
          Self::apply_desktop_layout_locked(app, &locked);
          true
        } else {
          false
        }
      }
      #[cfg(not(desktop))]
      {
        false
      }
    };

    if closed_desktop_view {
      tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    }

    if self.delete_profile_for_key(app, &uuid).await.is_ok() {
      let mut locked = self.inner.lock().await;
      locked.store.pending_cleanup.retain(|k| k != &key);
      let _ = save_store_atomic(&locked.store_path, &locked.store);
    }

    Ok(self.get_snapshot().await)
  }

  pub async fn reorder_accounts(
    &self,
    raw_provider: &str,
    ordered_uuids: Vec<String>,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let mut locked = self.inner.lock().await;
    if !locked.conflicts.is_empty() {
      return Err("存在 UUID 归属冲突，请先处理冲突后再调整顺序".to_string());
    }

    let slot_indices: Vec<usize> = locked
      .store
      .accounts
      .iter()
      .enumerate()
      .filter_map(|(idx, acc)| (acc.provider_id == provider_id).then_some(idx))
      .collect();

    if ordered_uuids.len() != slot_indices.len() {
      return Err("账号数量变化，请刷新后重试".to_string());
    }

    let existing_by_uuid: HashMap<String, usize> = slot_indices
      .iter()
      .map(|&idx| (locked.store.accounts[idx].uuid.clone(), idx))
      .collect();

    let mut seen = HashSet::with_capacity(ordered_uuids.len());
    let mut reordered = Vec::with_capacity(ordered_uuids.len());
    for raw_uuid in ordered_uuids {
      let uuid = normalize_uuid(&raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
      if !seen.insert(uuid.clone()) {
        return Err("存在重复的账号排序项".to_string());
      }
      let &src_idx = existing_by_uuid
        .get(&uuid)
        .ok_or_else(|| "账号列表已变更，请刷新后重试".to_string())?;
      reordered.push(locked.store.accounts[src_idx].clone());
    }

    let unchanged = slot_indices
      .iter()
      .zip(reordered.iter())
      .all(|(&idx, record)| locked.store.accounts[idx].uuid == record.uuid);
    if unchanged {
      return Ok(Self::snapshot_from_locked(&locked));
    }

    let previous = locked.store.accounts.clone();
    for (slot_idx, record) in slot_indices.into_iter().zip(reordered.into_iter()) {
      locked.store.accounts[slot_idx] = record;
    }
    if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
      locked.store.accounts = previous;
      return Err(err);
    }

    Ok(Self::snapshot_from_locked(&locked))
  }

  
  

  
  #[cfg(desktop)]
  fn clear_pending_hark_login(&self, uuid: &str) {
    if let Ok(mut state) = self.hark_login_state.lock() {
      state.nonces.retain(|_, pending| pending.uuid != uuid);
    }
  }

  #[cfg(desktop)]
  async fn handle_hark_oauth_callback(
    self: &Arc<Self>,
    app: &AppHandle,
    payload: platform::HarkOAuthCallbackPayload,
  ) {
    // 上游 v0.6.2 收紧：nonce 必带且精确匹配，不再 latest 兜底；10 分钟过期。
    let Some(nonce) = payload.nonce.as_deref() else {
      return;
    };
    let entry = self.hark_login_state.lock().unwrap().nonces.remove(nonce);
    let Some(PendingHarkLogin {
      uuid,
      verifier,
      region: stored_region,
      expires_at,
      ..
    }) = entry
    else {
      return;
    };
    if expires_at <= std::time::Instant::now() {
      self
        .finish_hark_oauth_error(app, &uuid, "等待浏览器授权超过 10 分钟，请重新登录".to_string())
        .await;
      return;
    }

    if let Some(code) = payload.code.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
      let proxy_result = {
        let locked = self.inner.lock().await;
        locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id.is_hark() && a.uuid == uuid)
          .map(|acc| Self::resolve_account_effective_proxy(&locked.store, acc))
          .transpose()
      };
      let proxy_url = match proxy_result {
        Ok(proxy) => proxy.flatten(),
        Err(err) => {
          self.finish_hark_oauth_error(app, &uuid, err).await;
          return;
        }
      };
      let region = stored_region.as_deref().or(payload.region.as_deref());
      match crate::protocol_hark::redeem_hark_desktop_code(
        proxy_url.as_ref(),
        code,
        &verifier,
        region,
      )
      .await
      {
        Ok(cookies_json) => {
          match self
            .import_account_cookies(app, "hark", &uuid, &cookies_json)
            .await
          {
            Ok(_) => {
              let snap = {
                let mut locked = self.inner.lock().await;
                if locked.hark_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
                  locked.hark_browser_waiting_uuid = None;
                  Self::apply_desktop_layout_locked(app, &locked);
                }
                locked.notice = None;
                Self::snapshot_from_locked(&locked)
              };
              self.emit_snapshot(app, &snap);
              platform::focus_main_window(app);
            }
            Err(err) => self.finish_hark_oauth_error(app, &uuid, err).await,
          }
        }
        Err(err) => self.finish_hark_oauth_error(app, &uuid, err).await,
      }
      return;
    }

    if let Some(raw_cookie) = payload.cookie.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
      match self
        .import_account_cookies(app, "hark", &uuid, raw_cookie)
        .await
      {
        Ok(_) => {
          let snap = {
            let mut locked = self.inner.lock().await;
            if locked.hark_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
              locked.hark_browser_waiting_uuid = None;
              Self::apply_desktop_layout_locked(app, &locked);
            }
            Self::snapshot_from_locked(&locked)
          };
          self.emit_snapshot(app, &snap);
          platform::focus_main_window(app);
        }
        Err(err) => self.finish_hark_oauth_error(app, &uuid, err).await,
      }
      return;
    }

    if let Some(err) = payload.error {
      self
        .finish_hark_oauth_error(app, &uuid, format!("Hark 授权失败: {err}"))
        .await;
    }
  }

  #[cfg(desktop)]
  async fn finish_hark_oauth_error(&self, app: &AppHandle, uuid: &str, msg: String) {
    let snap = {
      let mut locked = self.inner.lock().await;
      if locked.hark_browser_waiting_uuid.as_deref() == Some(uuid) {
        locked.hark_browser_waiting_uuid = None;
        Self::apply_desktop_layout_locked(app, &locked);
      }
      locked.notice = Some(msg);
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    platform::focus_main_window(app);
  }

  #[cfg(desktop)]
  async fn trigger_hark_browser_login_from_webview(
    self: &Arc<Self>,
    app: &AppHandle,
    uuid: &str,
    oauth_url: &str,
  ) {
    let provider = url::Url::parse(oauth_url)
      .ok()
      .and_then(|u| {
        u.query_pairs()
          .find(|(k, _)| k == "provider")
          .map(|(_, v)| v.to_string())
      })
      .unwrap_or_else(|| "google".to_string());

    let proxy_result = {
      let locked = self.inner.lock().await;
      locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id.is_hark() && a.uuid == uuid)
        .map(|acc| Self::resolve_account_effective_proxy(&locked.store, acc))
        .transpose()
    };
    let proxy_url = match proxy_result {
      Ok(proxy) => proxy.flatten(),
      Err(err) => {
        self.finish_hark_oauth_error(app, uuid, err).await;
        return;
      }
    };

    let mgr_cb = Arc::clone(self);
    let app_cb = app.clone();
    let port = match platform::ensure_hark_callback_listener(move |payload| {
      let mgr = Arc::clone(&mgr_cb);
      let app_inner = app_cb.clone();
      async move {
        mgr.handle_hark_oauth_callback(&app_inner, payload).await;
      }
    })
    .await
    {
      Ok(p) => p,
      Err(err) => {
        let snap = {
          let mut locked = self.inner.lock().await;
          locked.notice = Some(err);
          Self::snapshot_from_locked(&locked)
        };
        self.emit_snapshot(app, &snap);
        return;
      }
    };

    let started = match crate::protocol_hark::start_hark_desktop_oauth(
      proxy_url.as_ref(),
      &provider,
      port,
    )
    .await
    {
      Ok(s) => s,
      Err(err) => {
        let snap = {
          let mut locked = self.inner.lock().await;
          if locked.hark_browser_waiting_uuid.as_deref() == Some(uuid) {
            locked.hark_browser_waiting_uuid = None;
            Self::apply_desktop_layout_locked(app, &locked);
          }
          locked.notice = Some(err);
          Self::snapshot_from_locked(&locked)
        };
        self.emit_snapshot(app, &snap);
        return;
      }
    };

    let (nonce, browser_url) = self.hark_login_state.lock().unwrap().register(uuid, started);

    {
      let mut locked = self.inner.lock().await;
      locked.hark_browser_waiting_uuid = Some(uuid.to_string());
      locked.notice = None;
      Self::apply_desktop_layout_locked(app, &locked);
      let snap = Self::snapshot_from_locked(&locked);
      drop(locked);
      self.emit_snapshot(app, &snap);
    }

    let res = tokio::task::spawn_blocking(move || platform::open_external_browser(&browser_url))
      .await
      .map_err(|e| format!("拉起系统浏览器失败: {e}"))
      .and_then(|r| r);
    if let Err(err) = res {
      self.hark_login_state.lock().unwrap().nonces.remove(&nonce);
      self.finish_hark_oauth_error(app, uuid, err).await;
    }
  }

  pub async fn reopen_hark_browser_login(
    &self,
    raw_uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    {
      let locked = self.inner.lock().await;
      if !locked
        .store
        .accounts
        .iter()
        .any(|a| a.provider_id.is_hark() && a.uuid == uuid)
      {
        return Err("未找到对应的 Hark 账号".to_string());
      }
    }
    #[cfg(desktop)]
    {
      let url = self
        .hark_login_state
        .lock()
        .unwrap()
        .browser_url(&uuid)
        .ok_or_else(|| "Hark 授权已失效，请返回登录页重试".to_string())?;
      tokio::task::spawn_blocking(move || platform::open_external_browser(&url))
        .await
        .map_err(|e| format!("拉起系统浏览器失败: {e}"))??;
    }
    Ok(self.get_snapshot().await)
  }

  pub async fn cancel_hark_browser_waiting(
    &self,
    app: &AppHandle,
    raw_uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    #[cfg(desktop)]
    {
      self.clear_pending_hark_login(&uuid);
    }
    let snap = {
      let mut locked = self.inner.lock().await;
      if locked.hark_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
        locked.hark_browser_waiting_uuid = None;
      }
      locked.notice = None;
      #[cfg(desktop)]
      Self::apply_desktop_layout_locked(app, &locked);
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  #[cfg(desktop)]
  fn clear_pending_gemini_login(&self, uuid: &str) {
    if let Ok(mut cancels) = self.gemini_login_cancels.lock() {
      if let Some(tx) = cancels.remove(uuid) {
        let _ = tx.send(());
      }
    }
  }

  #[cfg(not(desktop))]
  fn clear_pending_gemini_login(&self, _uuid: &str) {}

  pub async fn start_gemini_browser_login(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    #[cfg(not(desktop))]
    {
      let _ = (app, uuid);
      return Err("当前平台不支持系统浏览器 Gemini 登录".to_string());
    }
    #[cfg(desktop)]
    {
      let key = AccountKey {
        provider_id: ProviderId::gemini(),
        uuid: uuid.clone(),
      };
      {
        let locked = self.inner.lock().await;
        if !locked.conflicts.is_empty() {
          return Err("存在 UUID 归属冲突，请先完成归属裁决".to_string());
        }
        if locked.store.pending_cleanup.contains(&key) {
          return Err("该账号正在清理缓存，请稍后再试".to_string());
        }
        let acc = locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id.is_gemini() && a.uuid == uuid)
          .ok_or_else(|| "未找到对应的 Gemini 账号".to_string())?;
        // 代理解析失败必须 fail-closed，不能让登录校验静默直连。
        let _ = Self::resolve_account_effective_proxy(&locked.store, acc)?;
      }
      self.clear_pending_gemini_login(&uuid);
      let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel::<()>();
      if let Ok(mut cancels) = self.gemini_login_cancels.lock() {
        cancels.insert(uuid.clone(), cancel_tx);
      }
      let mut monitor =
        crate::protocol_gemini::desktop_browser_login::SystemBrowserLoginMonitor::capture_baseline()
          .await;
      if !monitor.has_monitorable_browsers() {
        self.clear_pending_gemini_login(&uuid);
        return Err(
          "未找到可监测的系统浏览器资料；请在外部浏览器登录 Gemini 后手动粘贴 Cookie".to_string(),
        );
      }
      {
        let mut locked = self.inner.lock().await;
        locked.selected_provider_id = ProviderId::gemini();
        locked.gemini_browser_waiting_uuid = Some(uuid.clone());
        locked.notice = Some(
          "已打开系统浏览器登录 Gemini；登录完成后将自动捕获并校验 Cookie".to_string(),
        );
        Self::apply_desktop_layout_locked(app, &locked);
        let snap = Self::snapshot_from_locked(&locked);
        drop(locked);
        self.emit_snapshot(app, &snap);
      }
      let open_url =
        crate::protocol_gemini::desktop_browser_login::GEMINI_BROWSER_LOGIN_URL.to_string();
      let open_res = tokio::task::spawn_blocking(move || platform::open_external_browser(&open_url))
        .await
        .map_err(|e| format!("拉起系统浏览器失败: {e}"))
        .and_then(|r| r);
      if let Err(err) = open_res {
        self.clear_pending_gemini_login(&uuid);
        let snap = {
          let mut locked = self.inner.lock().await;
          if locked.gemini_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
            locked.gemini_browser_waiting_uuid = None;
          }
          locked.notice = Some(err.clone());
          Self::apply_desktop_layout_locked(app, &locked);
          Self::snapshot_from_locked(&locked)
        };
        self.emit_snapshot(app, &snap);
        return Err(err);
      }

      let mgr = Arc::clone(self);
      let app_task = app.clone();
      let uuid_task = uuid.clone();
      tauri::async_runtime::spawn(async move {
        let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(600);
        let mut psidts_wait_until: Option<tokio::time::Instant> = None;
        let result: Result<(), String> = async {
          loop {
            if tokio::time::Instant::now() >= deadline {
              return Err("等待 Gemini 系统浏览器登录超过 10 分钟，请重试或手动粘贴 Cookie".to_string());
            }
            tokio::select! {
              _ = &mut cancel_rx => return Err("__cancelled__".to_string()),
              _ = tokio::time::sleep(tokio::time::Duration::from_millis(1200)) => {}
            }
            match monitor.poll().await {
              Ok(Some(captured)) => {
                if !crate::protocol_gemini::desktop_browser_login::cookies_json_has_psidts(
                  &captured.cookies_json,
                ) {
                  let until = *psidts_wait_until.get_or_insert_with(|| {
                    tokio::time::Instant::now() + tokio::time::Duration::from_secs(8)
                  });
                  if tokio::time::Instant::now() < until {
                    continue;
                  }
                }
                let profile_dir = {
                  let locked = mgr.inner.lock().await;
                  locked.app_data_dir.join("profiles").join(&uuid_task)
                };
                if captured.auth_user.is_some() {
                  crate::protocol_gemini::save_persisted_auth_user_for_psid(
                    &profile_dir,
                    &captured.psid,
                    captured.auth_user,
                  );
                }
                mgr
                  .import_account_cookies(&app_task, "gemini", &uuid_task, &captured.cookies_json)
                  .await?;
                return Ok(());
              }
              Ok(None) => {}
              Err(err) => return Err(err),
            }
          }
        }
        .await;
        if let Ok(mut cancels) = mgr.gemini_login_cancels.lock() {
          cancels.remove(&uuid_task);
        }
        match result {
          Ok(()) => {
            platform::focus_main_window(&app_task);
          }
          Err(err) if err == "__cancelled__" => {}
          Err(err) => {
            let snap = {
              let mut locked = mgr.inner.lock().await;
              if locked.gemini_browser_waiting_uuid.as_deref() == Some(uuid_task.as_str()) {
                locked.gemini_browser_waiting_uuid = None;
              }
              locked.notice = Some(err);
              Self::apply_desktop_layout_locked(&app_task, &locked);
              Self::snapshot_from_locked(&locked)
            };
            mgr.emit_snapshot(&app_task, &snap);
            platform::focus_main_window(&app_task);
          }
        }
      });
      Ok(self.get_snapshot().await)
    }
  }

  pub async fn reopen_gemini_browser_login(
    &self,
    raw_uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    {
      let locked = self.inner.lock().await;
      if !locked
        .store
        .accounts
        .iter()
        .any(|a| a.provider_id.is_gemini() && a.uuid == uuid)
      {
        return Err("未找到对应的 Gemini 账号".to_string());
      }
    }
    #[cfg(desktop)]
    {
      let url =
        crate::protocol_gemini::desktop_browser_login::GEMINI_BROWSER_LOGIN_URL.to_string();
      tokio::task::spawn_blocking(move || platform::open_external_browser(&url))
        .await
        .map_err(|e| format!("拉起系统浏览器失败: {e}"))??;
    }
    #[cfg(not(desktop))]
    return Err("当前平台不支持系统浏览器 Gemini 登录".to_string());
    #[cfg(desktop)]
    Ok(self.get_snapshot().await)
  }

  pub async fn cancel_gemini_browser_waiting(
    &self,
    app: &AppHandle,
    raw_uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    self.clear_pending_gemini_login(&uuid);
    let snap = {
      let mut locked = self.inner.lock().await;
      if locked.gemini_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
        locked.gemini_browser_waiting_uuid = None;
      }
      locked.notice = None;
      #[cfg(desktop)]
      Self::apply_desktop_layout_locked(app, &locked);
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  #[cfg(desktop)]
  async fn run_gemini_keepalive_tick(self: &Arc<Self>, app: &AppHandle) {
    let targets: Vec<(AccountKey, PathBuf, Option<Url>)> = {
      let locked = self.inner.lock().await;
      locked
        .store
        .accounts
        .iter()
        .filter(|a| {
          a.provider_id.is_gemini()
            && a.auth_state == AuthState::Authenticated
            // 网页热页开着时网页仓是登录态真相，协议保活暂停，
            // 避免双边轮换 PSIDTS 互相踢登录；关页后自动恢复。
            && !locked.warm_pool.contains_key(&AccountKey {
              provider_id: a.provider_id.clone(),
              uuid: a.uuid.clone(),
            })
        })
        .filter_map(|acc| {
          let proxy = Self::resolve_account_effective_proxy(&locked.store, acc).ok()?;
          Some((
            AccountKey {
              provider_id: acc.provider_id.clone(),
              uuid: acc.uuid.clone(),
            },
            locked.app_data_dir.join("profiles").join(&acc.uuid),
            proxy,
          ))
        })
        .collect()
    };
    for (idx, (key, profile_dir, proxy_url)) in targets.into_iter().enumerate() {
      if idx > 0 {
        tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
      }
      if crate::protocol_gemini::is_keepalive_paused(&key.uuid) {
        continue;
      }
      let cookie_header = self
        .read_protocol_cookie_header_for_key(app, &key)
        .await
        .unwrap_or_default();
      if !crate::protocol_gemini::has_gemini_auth_cookie(&cookie_header) {
        continue;
      }
      let outcome = crate::protocol_gemini::keepalive_rotate_once(
        &profile_dir,
        &key.uuid,
        proxy_url.as_ref(),
        &cookie_header,
      )
      .await;
      if let crate::protocol_gemini::GeminiRotateOutcome::AuthFailed(msg) = outcome {
        self.apply_logged_out_state(app, key.clone(), 0).await;
        let snap = {
          let mut locked = self.inner.lock().await;
          locked.notice = Some(msg);
          Self::snapshot_from_locked(&locked)
        };
        self.emit_snapshot(app, &snap);
      }
    }
  }

  #[cfg(desktop)]
  async fn handle_external_google_oauth(
    self: &Arc<Self>,
    app: &AppHandle,
    key: AccountKey,
    view_instance_id: u64,
    oauth_url: String,
  ) {
    if key.provider_id.is_hark() {
      self
        .trigger_hark_browser_login_from_webview(app, &key.uuid, &oauth_url)
        .await;
    } else if key.provider_id.is_muse() {
      self
        .trigger_muse_external_google_oauth(app, key, view_instance_id, oauth_url)
        .await;
    } else if key.provider_id.is_gemini() {
      // 网页实验拦截 Google 登录跳转：不自动拉系统浏览器 OAuth，
      // 明确提示走系统浏览器重新登录/更新 Cookie，禁止内嵌输密码。
      let snap_opt = {
        let mut locked = self.inner.lock().await;
        let matches = locked
          .active_slot
          .as_ref()
          .map(|s| s.account_key == key && s.view_instance_id == view_instance_id)
          .unwrap_or(false);
        if !matches {
          None
        } else {
          // 初始加载就被重定向到 Google 登录：页面永远 paint 不了，
          // 丢弃视图并把状态打回未知，前端回落登录卡，不永久 loading。
          let initial_redirect = locked
            .warm_pool
            .get(&key)
            .is_some_and(|entry| !entry.paint_ready && !entry.navigation_reached);
          if initial_redirect {
            if let Some(acc) = locked
              .store
              .accounts
              .iter_mut()
              .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
            {
              acc.auth_state = AuthState::Unknown;
            }
            let _ = save_store_atomic(&locked.store_path, &locked.store);
            self.discard_desktop_view_locked(
              app,
              &mut locked,
              &key,
              view_instance_id,
              "Gemini 网页登录态已失效，已回落登录卡：请用系统浏览器重新登录或更新 Cookie，不要在内嵌页里输入 Google 密码"
                .to_string(),
            );
          } else {
            locked.notice = Some(
              "Gemini 网页登录态可能已失效：请打开详情抽屉，用「系统浏览器登录 / 更新 Cookie」重新登录，不要在内嵌页里输入 Google 密码"
                .to_string(),
            );
          }
          Some(Self::snapshot_from_locked(&locked))
        }
      };
      if let Some(snap) = snap_opt {
        self.emit_snapshot(app, &snap);
      }
    } else {
      self
        .notify_external_auth_policy(app, key, view_instance_id)
        .await;
    }
  }

  #[cfg(desktop)]
  async fn trigger_muse_external_google_oauth(
    &self,
    app: &AppHandle,
    key: AccountKey,
    view_instance_id: u64,
    oauth_url: String,
  ) {
    let valid_https = Url::parse(&oauth_url)
      .map(|u| u.scheme() == "https")
      .unwrap_or(false);
    if !valid_https {
      self
        .notify_external_auth_policy(app, key, view_instance_id)
        .await;
      return;
    }

    {
      let locked = self.inner.lock().await;
      let matches = locked
        .active_slot
        .as_ref()
        .map(|s| s.account_key == key && s.view_instance_id == view_instance_id)
        .unwrap_or(false);
      if !matches {
        return;
      }
    }

    let open_url = oauth_url.clone();
    let open_res = tokio::task::spawn_blocking(move || platform::open_external_browser(&open_url))
      .await
      .map_err(|e| format!("拉起系统浏览器任务异常: {e}"))
      .and_then(|r| r);

    let snap_opt = {
      let mut locked = self.inner.lock().await;
      let matches = locked
        .active_slot
        .as_ref()
        .map(|s| s.account_key == key && s.view_instance_id == view_instance_id)
        .unwrap_or(false);
      if !matches {
        None
      } else {
        locked.notice = Some(match open_res {
          Ok(()) => "已在系统浏览器打开 Google 授权页；完成授权后本页连接器状态会自动同步（如回调页提示登录，请在系统浏览器登录同一 Muse 账号）".to_string(),
          Err(err) => format!("拉起系统浏览器完成 Google 授权失败：{err}"),
        });
        Some(Self::snapshot_from_locked(&locked))
      }
    };

    if let Some(snap) = snap_opt {
      self.emit_snapshot(app, &snap);
    }
  }

  
  
  
  
  /// Gemini 网页实验是否正在决定单聊舞台：仅桌面、仅已登录。
  /// 未登录/失效时回落原生登录卡，绝不在内嵌 WebView 里走 Google
  /// 登录；偏好保留，系统浏览器重新登录后自动恢复网页。
  fn gemini_web_experiment_active(acc: &AccountRecord) -> bool {
    cfg!(desktop)
      && acc.provider_id.is_gemini()
      && acc.gemini_web_experiment == Some(true)
      && acc.auth_state == AuthState::Authenticated
  }

  fn uses_native_direct_stage(acc: &AccountRecord) -> bool {
    // Gemini 默认纯原生协议；网页实验开启且已登录时单聊舞台改走
    // 账号隔离 WebView。lightweight_chat 对 Gemini 恒真不变，
    // 群聊/直聊协议门控不受网页模式影响。
    if acc.provider_id.is_gemini() {
      return !Self::gemini_web_experiment_active(acc);
    }
    acc.auth_state == AuthState::Authenticated
      && ((acc.provider_id.is_hark() || acc.provider_id.is_muse()) && acc.lightweight_chat)
  }

  /// 协议轮换出的 __Secure-1PSIDTS 同步进网页 Cookie 仓（导航前 /
  /// 协议发送后调用）：克隆现有规格只换值，domain（含前导点作用域）、
  /// path、Secure、HttpOnly、SameSite、过期原样保留；无现有规格时
  /// 按 .google.com domain cookie 构造。失败只返回 Err 给调用方
  /// 决定是否阻断导航，绝不带 Cookie 值。
  #[cfg(windows)]
  async fn sync_gemini_rotated_cookie_to_webview(
    webview: &tauri::Webview,
    profile_dir: &Path,
  ) -> Result<(), String> {
    let specs =
      platform::read_windows_cookie_specs(webview, vec!["google.com".to_string()]).await?;
    let header = specs
      .iter()
      .filter(|s| !s.name.trim().is_empty())
      .map(|s| format!("{}={}", s.name.trim(), s.value))
      .collect::<Vec<_>>()
      .join("; ");
    if !crate::protocol_gemini::has_gemini_auth_cookie(&header) {
      return Ok(());
    }
    let Some(rotated) =
      crate::protocol_gemini::persisted_rotated_1psidts(profile_dir, &header)
    else {
      return Ok(());
    };
    let current = specs
      .iter()
      .find(|s| s.name == "__Secure-1PSIDTS")
      .map(|s| s.value.clone());
    if current.as_deref() == Some(rotated.as_str()) {
      crate::protocol_gemini::clear_rotated_cookie_file(profile_dir);
      return Ok(());
    }
    let mut spec = specs
      .iter()
      .find(|s| s.name == "__Secure-1PSIDTS")
      .cloned()
      .unwrap_or(platform::ImportedCookieSpec {
        name: "__Secure-1PSIDTS".to_string(),
        value: String::new(),
        domain: ".google.com".to_string(),
        path: "/".to_string(),
        secure: true,
        http_only: true,
        same_site: Some("none".to_string()),
        max_age_secs: Some(180 * 86_400),
      });
    spec.value = rotated;
    platform::write_windows_cookie_specs(webview, &[spec]).await?;
    crate::protocol_gemini::clear_rotated_cookie_file(profile_dir);
    Ok(())
  }

  /// 网页热页存在时把协议轮换值回注其 Cookie 仓（群聊/直聊协议
  /// 发送后）：网页下一次请求即用新值，不与协议互相踢登录。
  #[cfg(desktop)]
  async fn sync_gemini_rotated_cookie_to_warm(&self, app: &AppHandle, key: &AccountKey) {
    #[cfg(windows)]
    {
      if !key.provider_id.is_gemini() {
        return;
      }
      let (profile_dir, webview) = {
        let locked = self.inner.lock().await;
        let wv = locked
          .warm_pool
          .get(key)
          .and_then(|entry| app.get_webview(&entry.webview_label));
        (
          locked.app_data_dir.join("profiles").join(&key.uuid),
          wv,
        )
      };
      if let Some(webview) = webview {
        let _ = Self::sync_gemini_rotated_cookie_to_webview(&webview, &profile_dir).await;
      }
    }
    #[cfg(not(windows))]
    {
      let _ = (app, key);
    }
  }

  /// 网页模式下网页自己轮换的 PSIDTS 回写协议侧车（切回协议前
  /// 调用）：以网页 Cookie 仓现读值为准，协议随后 effective
  /// header 不会再拿旧轮换值覆盖。读不到就跳过，不阻断切换。
  #[cfg(desktop)]
  async fn sync_gemini_web_cookie_to_protocol(&self, app: &AppHandle, key: &AccountKey) {
    if !key.provider_id.is_gemini() {
      return;
    }
    let profile_dir = {
      let locked = self.inner.lock().await;
      locked.app_data_dir.join("profiles").join(&key.uuid)
    };
    if let Ok(header) = self.read_protocol_cookie_header_for_key(app, key).await {
      if let Some(ts) =
        crate::protocol_gemini::extract_cookie_value(&header, "__Secure-1PSIDTS")
      {
        crate::protocol_gemini::save_rotated_1psidts(&profile_dir, &header, &ts);
        crate::protocol_gemini::invalidate_account_caches(&key.uuid);
      }
    }
    self.invalidate_windows_protocol_cookie_cache(key);
  }

  /// 登录成功后若活动账号开着网页实验且还没有热页，补建网页舞台
  /// （导入 Cookie / 系统浏览器登录回填后调用）。
  #[cfg(desktop)]
  async fn maybe_reopen_gemini_web_stage(
    self: &Arc<Self>,
    app: &AppHandle,
    key: &AccountKey,
  ) -> Option<ManagerSnapshot> {
    if !key.provider_id.is_gemini() {
      return None;
    }
    let should = {
      let locked = self.inner.lock().await;
      locked
        .active_slot
        .as_ref()
        .is_some_and(|s| &s.account_key == key)
        && !locked.warm_pool.contains_key(key)
        && locked.store.accounts.iter().any(|a| {
          a.provider_id == key.provider_id
            && a.uuid == key.uuid
            && Self::gemini_web_experiment_active(a)
        })
    };
    if should {
      self.switch_account_internal(app, key.clone(), true).await.ok()
    } else {
      None
    }
  }

  async fn read_protocol_cookie_header_for_key(
    &self,
    app: &AppHandle,
    key: &AccountKey,
  ) -> Result<String, String> {
    let spec = resolve_provider(&key.provider_id).ok_or_else(|| "未找到对应的服务配置".to_string())?;
    #[cfg(target_os = "macos")]
    {
      let url = Url::parse(&spec.info.entry_url).map_err(|_| "服务入口地址无效".to_string())?;
      let parsed_uuid = Uuid::parse_str(&key.uuid).map_err(|_| "无效的账号 UUID".to_string())?;
      let (header, _) = platform::read_macos_cookies_for_url(app, parsed_uuid, url).await?;
      return Ok(header);
    }
    #[cfg(windows)]
    {
      let url = Url::parse(&spec.info.entry_url).map_err(|_| "服务入口地址无效".to_string())?;
      // 5 分钟协议 Cookie 缓存（上游 v0.6.2）：仅账号不在 warm pool 时用，
      // warm 时页面可能刚刷新登录态，必须现读；失效点见 invalidate 调用处。
      let in_warm_pool = {
        let locked = self.inner.lock().await;
        locked.warm_pool.contains_key(key)
      };
      if !in_warm_pool {
        let now = now_ms();
        if let Ok(cache) = self.windows_protocol_cookie_cache.lock() {
          if let Some((header, ts)) = cache.get(key) {
            if now.saturating_sub(*ts) < 300_000 && !header.trim().is_empty() {
              return Ok(header.clone());
            }
          }
        }
      }
      let (header, _) = self
        .read_windows_cookies_for_url(app, key, url)
        .await?;
      // warm 时现读的值不进缓存：网页可能刚轮换，关页后 5 分钟内
      // 用旧 header 会误判失效。
      if !in_warm_pool && !header.trim().is_empty() {
        if let Ok(mut cache) = self.windows_protocol_cookie_cache.lock() {
          cache.insert(key.clone(), (header.clone(), now_ms()));
        }
      }
      return Ok(header);
    }
    #[cfg(mobile)]
    {
      let urls = Self::collect_provider_cookie_urls(&spec)
        .into_iter()
        .map(|u| u.to_string())
        .collect::<Vec<_>>();
      let specs = platform::mobile::export_profile_cookies(app, &key.uuid, spec.allowed_hosts, urls).await?;
      return Ok(
        specs
          .into_iter()
          .filter(|c| !c.name.trim().is_empty())
          .map(|c| format!("{}={}", c.name.trim(), c.value))
          .collect::<Vec<_>>()
          .join("; "),
      );
    }
    #[cfg(not(any(target_os = "macos", windows, mobile)))]
    {
      let _ = (app, spec);
      Err("当前平台暂不支持协议 Cookie 读取".to_string())
    }
  }

  fn is_direct_thread_url(provider_id: &ProviderId, raw_url: &str) -> bool {
    if provider_id.is_gemini() {
      return raw_url.trim().starts_with("gemini://");
    }
    let Ok(u) = Url::parse(raw_url.trim()) else {
      return false;
    };
    if u.scheme() != "https" {
      return false;
    }
    let host = u.host_str().unwrap_or("").to_ascii_lowercase();
    let path = u.path();
    if provider_id.is_hark() {
      return (host == "app.hark.com" || host.ends_with(".hark.com"))
        && path.starts_with("/chat/")
        && path.len() > 6;
    }
    if provider_id.is_muse() {
      return (host == "muse.ai" || host.ends_with(".muse.ai"))
        && ((path.starts_with("/c/") && path.len() > 3)
          || (path.starts_with("/chat/") && path.len() > 6)
          || (path.starts_with("/hatch/") && path.len() > 7));
    }
    false
  }

  fn build_muse_direct_prompt(messages: &[GroupChatMessage], latest_user_content: &str) -> Option<String> {
    let history: Vec<String> = messages
      .iter()
      .rev()
      .filter(|m| m.status == GroupReplyStatus::Done && !m.content.trim().is_empty())
      .take(6)
      .collect::<Vec<_>>()
      .into_iter()
      .rev()
      .map(|m| {
        let speaker = if m.role == "user" { "用户" } else { "助手" };
        let snippet = m.content.trim().chars().take(600).collect::<String>();
        format!("{}: {}", speaker, snippet)
      })
      .collect();
    if history.is_empty() {
      None
    } else {
      Some(format!(
        "以下是同一会话中的近期上下文，请承接语境继续回复用户最新问题：\n{}\n\n用户最新问题：{}",
        history.join("\n"),
        latest_user_content
      ))
    }
  }

  pub async fn refresh_lightweight_account_status(
    self: &Arc<Self>,
    app: &AppHandle,
    key: AccountKey,
    emit_notice: bool,
  ) -> Result<ManagerSnapshot, String> {
    let _proxy_guard = self.acquire_proxy_group_lock(&key).await;
    let proxy_url = {
      let locked = self.inner.lock().await;
      let acc = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        .ok_or_else(|| "未找到对应的账号记录".to_string())?
        .clone();
      Self::resolve_account_effective_proxy(&locked.store, &acc)?
    };
    let cookie_header = self
      .read_protocol_cookie_header_for_key(app, &key)
      .await
      .unwrap_or_default();

    if key.provider_id.is_hark() {
      match crate::protocol_hark::fetch_account_status(proxy_url.as_ref(), &cookie_header).await {
        crate::protocol_client::ProtocolOutcome::Ok(st) => {
          let resolved_id = st.email.or(st.name);
          let _ = self
            .apply_detected_metadata(
              app,
              key.clone(),
              0,
              resolved_id,
              None,
              None,
              st.quota_text,
              st.quota_percent,
              st.quota_detail,
            )
            .await;
          #[cfg(target_os = "macos")]
          self.refresh_account_cookie_expiry(app, key.clone(), emit_notice).await;
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice = Some("已同步 Hark 轻量协议状态与额度".to_string());
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::NeedsAuth(msg) => {
          self.apply_logged_out_state(app, key, 0).await;
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice = Some(msg);
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        // 状态同步只读不发提问，实际不会待确认；与回退一样只报通知。
        crate::protocol_client::ProtocolOutcome::FallbackWebView(err)
        | crate::protocol_client::ProtocolOutcome::SentUnconfirmed { reason: err, .. } => {
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice = Some(err);
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::NeedsApproval { .. } => Ok(self.get_snapshot().await),
      }
    } else if key.provider_id.is_muse() {
      match crate::protocol_muse::fetch_account_status(proxy_url.as_ref(), &cookie_header).await {
        crate::protocol_client::ProtocolOutcome::Ok(st) => {
          let _ = self
            .apply_detected_metadata(
              app,
              key.clone(),
              0,
              None,
              None,
              None,
              st.quota_text,
              st.quota_percent,
              st.quota_detail,
            )
            .await;
          #[cfg(target_os = "macos")]
          self.refresh_account_cookie_expiry(app, key.clone(), emit_notice).await;
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice = Some("已同步 Muse 轻量协议状态与额度".to_string());
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::NeedsAuth(msg) => {
          self.apply_logged_out_state(app, key, 0).await;
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice = Some(msg);
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        // 状态同步只读不发提问，实际不会待确认；与回退一样只报通知。
        crate::protocol_client::ProtocolOutcome::FallbackWebView(err)
        | crate::protocol_client::ProtocolOutcome::SentUnconfirmed { reason: err, .. } => {
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice = Some(err);
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::NeedsApproval { .. } => Ok(self.get_snapshot().await),
      }
    } else if key.provider_id.is_gemini() {
      let profile_dir = {
        let locked = self.inner.lock().await;
        locked.app_data_dir.join("profiles").join(&key.uuid)
      };
      if !crate::protocol_gemini::has_gemini_auth_cookie(&cookie_header) {
        self.apply_logged_out_state(app, key.clone(), 0).await;
        let mut locked = self.inner.lock().await;
        if emit_notice {
          locked.notice = Some("Gemini 尚未登录，请在外部浏览器登录或粘贴 Cookie".to_string());
        }
        let snap = Self::snapshot_from_locked(&locked);
        drop(locked);
        self.emit_snapshot(app, &snap);
        return Ok(snap);
      }
      match crate::protocol_gemini::resolve_session_info(
        &profile_dir,
        &key.uuid,
        proxy_url.as_ref(),
        &cookie_header,
        true,
      )
      .await
      {
        crate::protocol_client::ProtocolOutcome::Ok(info) => {
          let identity = info.email.clone().or(info.display_name.clone());
          let _ = self
            .apply_detected_metadata(
              app,
              key.clone(),
              0,
              identity,
              None,
              info.avatar_url.clone(),
              None,
              None,
              None,
            )
            .await;
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice = Some("已同步 Gemini 原生协议状态".to_string());
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::NeedsAuth(msg) => {
          self.apply_logged_out_state(app, key, 0).await;
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice = Some(msg);
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::FallbackWebView(err)
        | crate::protocol_client::ProtocolOutcome::SentUnconfirmed { reason: err, .. } => {
          let mut locked = self.inner.lock().await;
          if emit_notice {
            locked.notice = Some(err);
          }
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          self.emit_snapshot(app, &snap);
          Ok(snap)
        }
        crate::protocol_client::ProtocolOutcome::NeedsApproval { .. } => {
          Ok(self.get_snapshot().await)
        }
      }
    } else {
      Err("该服务暂不支持原生轻量状态同步".to_string())
    }
  }

  pub async fn set_gemini_web_experiment(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_uuid: &str,
    enabled: bool,
  ) -> Result<ManagerSnapshot, String> {
    #[cfg(not(desktop))]
    {
      let _ = (app, raw_uuid, enabled);
      Err("Gemini 网页实验仅桌面端可用".to_string())
    }
    #[cfg(desktop)]
    {
      let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
      let key = AccountKey {
        provider_id: ProviderId::gemini(),
        uuid: uuid.clone(),
      };
      // 切回协议前先把网页轮换值回写协议侧车（热页还在时现读）。
      if !enabled {
        self.sync_gemini_web_cookie_to_protocol(app, &key).await;
      }
      let (is_active, alias) = {
        let mut locked = self.inner.lock().await;
        let idx = locked
          .store
          .accounts
          .iter()
          .position(|a| a.provider_id.is_gemini() && a.uuid == uuid)
          .ok_or_else(|| "未找到对应的 Gemini 账号记录".to_string())?;
        if enabled && locked.store.accounts[idx].auth_state != AuthState::Authenticated {
          return Err(
            "请先在系统浏览器登录 Gemini 并完成 Cookie 校验，再开启网页实验".to_string(),
          );
        }
        let now = now_ms();
        let prev_ts = locked.store.accounts[idx].gemini_web_experiment_updated_at_ms;
        locked.store.accounts[idx].gemini_web_experiment = Some(enabled);
        locked.store.accounts[idx].gemini_web_experiment_updated_at_ms =
          now.max(prev_ts.saturating_add(1));
        // 协议能力不变量不碰：lightweight_chat 保持恒真。
        locked.store.accounts[idx].lightweight_chat = true;
        let alias = locked.store.accounts[idx].alias.clone();
        if !enabled {
          if let Some(entry) = locked.warm_pool.remove(&key) {
            Self::close_warm_entry(app, entry);
          }
          locked.pending_open_urls.remove(&key);
          locked.prewarm_failed.remove(&key);
        }
        save_store_atomic(&locked.store_path, &locked.store)?;
        let is_active = locked
          .active_slot
          .as_ref()
          .is_some_and(|s| s.account_key == key);
        (is_active, alias)
      };
      if is_active {
        // 活动账号立即按新模式重建舞台（开启建隔离网页、关闭回原生）。
        let _snap = self.switch_account_internal(app, key, true).await?;
        let mut locked = self.inner.lock().await;
        locked.notice = Some(if enabled {
          format!("已为「{alias}」开启 Gemini 网页实验（仅单聊，群聊仍走原生协议）")
        } else {
          format!("已将「{alias}」切回 Gemini 原生协议单聊")
        });
        let snap = Self::snapshot_from_locked(&locked);
        drop(locked);
        self.emit_snapshot(app, &snap);
        return Ok(snap);
      }
      let snap = {
        let mut locked = self.inner.lock().await;
        locked.notice = Some(if enabled {
          format!("已为「{alias}」开启 Gemini 网页实验（仅单聊，群聊仍走原生协议）")
        } else {
          format!("已将「{alias}」切回 Gemini 原生协议单聊")
        });
        Self::snapshot_from_locked(&locked)
      };
      self.emit_snapshot(app, &snap);
      Ok(snap)
    }
  }

  pub async fn set_account_lightweight_chat(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    enabled: bool,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    if provider_id.is_gemini() && !enabled {
      return Err("Gemini 协议能力不能关闭；网页单聊请用「网页实验」开关".to_string());
    }
    if !provider_id.is_hark() && !provider_id.is_muse() && !provider_id.is_gemini() {
      return Err("仅 Hark、Muse 与 Gemini 账号支持原生轻量单聊模式".to_string());
    }
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };
    let (is_active, is_authed, snap) = {
      let mut locked = self.inner.lock().await;
      let idx = locked
        .store
        .accounts
        .iter()
        .position(|a| a.provider_id == provider_id && a.uuid == uuid)
        .ok_or_else(|| "未找到对应的账号记录".to_string())?;
      let changed = locked.store.accounts[idx].lightweight_chat != enabled;
      let mut store_dirty = false;
      if changed {
        locked.store.accounts[idx].lightweight_chat = enabled;
        store_dirty = true;
      }
      let is_active = locked
        .active_slot
        .as_ref()
        .is_some_and(|s| s.account_key == key);
      let is_authed = locked.store.accounts[idx].auth_state == AuthState::Authenticated;
      let alias = locked.store.accounts[idx].alias.clone();
      if enabled {
        #[cfg(desktop)]
        {
          if let Some(entry) = locked.warm_pool.remove(&key) {
            if let Some(wv) = app.get_webview(&entry.webview_label) {
              if let Ok(cur_url) = wv.url() {
                if Self::is_direct_thread_url(&provider_id, cur_url.as_str()) {
                  let url_str = cur_url.to_string();
                  if let Some(chat) = locked.store.direct_chats.iter_mut().find(|c| {
                    c.provider_id.as_ref() == Some(&provider_id)
                      && c.account_uuid == uuid
                  }) {
                    if chat.thread_url.as_deref() != Some(url_str.as_str()) {
                      chat.thread_url = Some(url_str);
                      store_dirty = true;
                    }
                  } else {
                    locked.store.direct_chats.push(DirectChatRecord {
                      provider_id: Some(provider_id.clone()),
                      account_uuid: uuid.clone(),
                      thread_url: Some(url_str),
                      messages: Vec::new(),
                    });
                    store_dirty = true;
                  }
                }
              }
            }
            Self::close_warm_entry(app, entry);
          }
          if is_active && is_authed {
            Self::apply_desktop_layout_locked(app, &locked);
          }
        }
        locked.pending_open_urls.remove(&key);
        if changed {
          locked.notice = Some(format!("已为「{}」开启原生轻量单聊，已释放网页视图", alias));
        }
      } else {
        if let Some(thread_url) = locked
          .store
          .direct_chats
          .iter()
          .find(|c| {
            c.provider_id.as_ref() == Some(&provider_id)
              && c.account_uuid == uuid
          })
          .and_then(|c| c.thread_url.clone())
          .filter(|tu| Self::is_direct_thread_url(&provider_id, tu))
        {
          locked.pending_open_urls.insert(key.clone(), thread_url);
        }
        if changed {
          locked.notice = Some(format!("已将「{}」切换回网页端模式", alias));
        }
      }
      if store_dirty {
        save_store_atomic(&locked.store_path, &locked.store)?;
      }
      let snap = Self::snapshot_from_locked(&locked);
      (is_active, is_authed, snap)
    };
    self.emit_snapshot(app, &snap);
    if !enabled && is_active {
      return self.switch_account_internal(app, key, true).await;
    }
    if enabled && !is_authed {
      let _ = self.refresh_lightweight_account_status(app, key, false).await;
      return Ok(self.get_snapshot().await);
    }
    Ok(snap)
  }

  #[allow(clippy::too_many_arguments)]
  async fn update_direct_reply(
    self: &Arc<Self>,
    app: &AppHandle,
    provider_id: &ProviderId,
    account_uuid: &str,
    msg_id: &str,
    status: GroupReplyStatus,
    content: Option<String>,
    error: Option<Option<String>>,
    media: Option<Vec<GroupMediaAttachment>>,
    thread_url: Option<String>,
    pending_approval: Option<Option<DirectApprovalRequest>>,
    persist: bool,
  ) {
    let snap = {
      let mut locked = self.inner.lock().await;
      let Some(chat) = locked.store.direct_chats.iter_mut().find(|c| {
        c.provider_id.as_ref() == Some(provider_id)
          && c.account_uuid == account_uuid
      }) else {
        return;
      };
      if let Some(tu) = thread_url.filter(|s| !s.trim().is_empty()) {
        chat.thread_url = Some(tu);
      }
      let Some(msg) = chat.messages.iter_mut().find(|m| m.id == msg_id) else {
        return;
      };
      msg.status = status;
      msg.stage_label = match status {
        GroupReplyStatus::Sending => Some("思考中…".to_string()),
        GroupReplyStatus::Streaming => Some("输入中…".to_string()),
        GroupReplyStatus::WaitingApproval => Some("等待授权…".to_string()),
        _ => None,
      };
      if let Some(txt) = content {
        msg.content = txt;
      }
      if let Some(err_opt) = error {
        msg.error = err_opt;
      }
      if let Some(items) = media {
        msg.media = items;
      }
      if let Some(ap_opt) = pending_approval {
        msg.pending_approval = ap_opt;
      }
      msg.updated_at_ms = now_ms();
      if persist {
        let _ = save_store_atomic(&locked.store_path, &locked.store);
      }
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
  }

  
  pub async fn send_direct_message(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    raw_content: &str,
    attachments: Option<Vec<crate::protocol_client::DirectUploadAttachment>>,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    if !provider_id.is_hark()
      && !provider_id.is_muse()
      && !provider_id.is_gemini()
      && !provider_id.is_external()
    {
      return Err("该服务暂不支持原生协议单聊".to_string());
    }
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let content = raw_content.trim().chars().take(20000).collect::<String>();
    let mut atts = attachments.unwrap_or_default();
    // 文档附件预提取文本（doc_extract）：Gemini 内联、外部 API/CLI 拼
    // prompt 用；Muse/Hark 照常真送文件本体。
    for att in &mut atts {
      if att.extracted_text.is_none() {
        att.extracted_text = crate::doc_extract::extract_attachment_text(att);
      }
    }
    if atts.len() > 3 {
      return Err("单次最多附加 3 个文件".to_string());
    }
    let mut user_media = Vec::with_capacity(atts.len());
    for att in &atts {
      if att.data_base64.len() > 14_000_000 {
        return Err(format!("文件「{}」体积超过 10MB 限制", att.name));
      }
      let is_img = att.mime_type.trim().to_ascii_lowercase().starts_with("image/");
      if is_img && att.data_base64.len() <= 350_000 {
        user_media.push(GroupMediaAttachment {
          kind: "image".to_string(),
          url: format!("data:{};base64,{}", att.mime_type.trim(), att.data_base64.trim()),
          mime_type: Some(att.mime_type.clone()),
          name: Some(att.name.clone()),
        });
      } else {
        user_media.push(GroupMediaAttachment {
          kind: "file".to_string(),
          url: String::new(),
          mime_type: Some(att.mime_type.clone()),
          name: Some(att.name.clone()),
        });
      }
    }
    if content.is_empty() && atts.is_empty() {
      return Err("请输入要发送的消息内容".to_string());
    }

    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };
    let (proxy_url, timezone, external_agent, bound_thread_url, context_prompt, assistant_msg_id, snap) = {
      let mut locked = self.inner.lock().await;
      let (alias, proxy_url, timezone, external_agent) = if provider_id.is_external() {
        let ext = locked
          .store
          .external_agents
          .iter()
          .find(|e| e.account_key() == key)
          .ok_or_else(|| "未找到对应的 API / CLI 成员配置".to_string())?
          .clone();
        (ext.name.clone(), None, None, Some(ext))
      } else {
        let spec = resolve_provider(&provider_id)
          .ok_or_else(|| "未找到对应的服务配置".to_string())?;
        let acc = locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
          .ok_or_else(|| format!("未找到对应的 {} 账号", spec.info.short_name))?
          .clone();
        if acc.auth_state != AuthState::Authenticated {
          return Err(format!("请先完成该 {} 账号的登录授权", spec.info.short_name));
        }
        let proxy_url = Self::resolve_account_effective_proxy(&locked.store, &acc)?;
        let timezone = acc.timezone.clone().or_else(|| {
          acc.proxy_pool_id.as_deref().and_then(|pid| {
            locked
              .store
              .proxy_pools
              .iter()
              .find(|p| p.id == pid)
              .and_then(|p| p.timezone.clone())
          })
        });
        (acc.alias, proxy_url, timezone, None)
      };

      let now = now_ms();
      let user_msg = GroupChatMessage {
        id: Uuid::new_v4().hyphenated().to_string(),
        role: "user".to_string(),
        sender: None,
        sender_name: "我".to_string(),
        content: content.clone(),
        created_at_ms: now,
        status: GroupReplyStatus::Done,
        targets: vec![key.clone()],
        error: None,
        stage_label: None,
        hop_depth: 0,
        auto_routed_channel: None,
        media: user_media,
        pending_approval: None,
        updated_at_ms: now,
        reply_to_id: None,
        reply_quote: None,
        attachments: Vec::new(),
      };
      let assistant_id = Uuid::new_v4().hyphenated().to_string();
      let assistant_msg = GroupChatMessage {
        id: assistant_id.clone(),
        role: "assistant".to_string(),
        sender: Some(key.clone()),
        sender_name: alias,
        content: String::new(),
        created_at_ms: now.saturating_add(1),
        status: GroupReplyStatus::Sending,
        targets: Vec::new(),
        error: None,
        stage_label: Some("思考中…".to_string()),
        hop_depth: 0,
        auto_routed_channel: None,
        media: Vec::new(),
        pending_approval: None,
        updated_at_ms: now.saturating_add(1),
        reply_to_id: None,
        reply_quote: None,
        attachments: Vec::new(),
      };

      let pos = locked
        .store
        .direct_chats
        .iter()
        .position(|c| {
          c.provider_id.as_ref() == Some(&key.provider_id)
            && c.account_uuid == uuid
        })
        .unwrap_or_else(|| {
          locked.store.direct_chats.push(DirectChatRecord {
            provider_id: Some(key.provider_id.clone()),
            account_uuid: uuid.clone(),
            thread_url: None,
            messages: Vec::new(),
          });
          locked.store.direct_chats.len() - 1
        });
      let bound_thread = locked.store.direct_chats[pos].thread_url.clone();
      let ctx_prompt = if key.provider_id.is_muse() || key.provider_id.is_external() {
        let base_p = if content.is_empty() && !atts.is_empty() {
          "请查看并处理我上传的附件。"
        } else {
          content.as_str()
        };
        Self::build_muse_direct_prompt(&locked.store.direct_chats[pos].messages, base_p)
      } else {
        None
      };
      let msgs = &mut locked.store.direct_chats[pos].messages;
      msgs.push(user_msg);
      msgs.push(assistant_msg);
      if msgs.len() > 80 {
        let excess = msgs.len() - 80;
        msgs.drain(..excess);
      }
      save_store_atomic(&locked.store_path, &locked.store)?;
      let snap = Self::snapshot_from_locked(&locked);
      (proxy_url, timezone, external_agent, bound_thread, ctx_prompt, assistant_id, snap)
    };
    self.emit_snapshot(app, &snap);
    self.dispatch_direct_turn(
      app,
      key,
      proxy_url,
      timezone,
      external_agent,
      content,
      atts,
      bound_thread_url,
      context_prompt,
      assistant_msg_id,
    );

    Ok(snap)
  }

  #[allow(clippy::too_many_arguments)]
  fn dispatch_direct_turn(
    self: &Arc<Self>,
    app: &AppHandle,
    key: AccountKey,
    proxy_url: Option<Url>,
    timezone: Option<String>,
    external_agent: Option<ExternalAgentRecord>,
    content: String,
    attachments: Vec<crate::protocol_client::DirectUploadAttachment>,
    bound_thread_url: Option<String>,
    context_prompt: Option<String>,
    assistant_msg_id: String,
  ) {
    let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel::<()>();
    {
      if let Ok(mut map) = self.direct_inflight_cancels.lock() {
        map.insert((key.provider_id.clone(), key.uuid.clone(), assistant_msg_id.clone()), cancel_tx);
      }
    }

    let mgr = Arc::clone(self);
    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
      let cancel_key = (key.provider_id.clone(), key.uuid.clone(), assistant_msg_id.clone());
      if let Some(ext) = external_agent {
        let (prog_tx, mut prog_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let mgr_prog = Arc::clone(&mgr);
        let app_prog = app_handle.clone();
        let pid_prog = key.provider_id.clone();
        let uuid_prog = key.uuid.clone();
        let mid_prog = assistant_msg_id.clone();
        let fwd_handle = tauri::async_runtime::spawn(async move {
          while let Some(partial) = prog_rx.recv().await {
            mgr_prog
              .update_direct_reply(
                &app_prog,
                &pid_prog,
                &uuid_prog,
                &mid_prog,
                GroupReplyStatus::Streaming,
                Some(partial),
                None,
                None,
                None,
                None,
                false,
              )
              .await;
          }
        });

        let mut prompt_to_send = context_prompt.unwrap_or(content);
        // 外部 API/CLI 以前直接丢弃附件；文档类附件把提取文本拼进
        // prompt（非文档二进制仍无法投递，文案明说）。
        if !attachments.is_empty() {
          if let Some(block) =
            crate::doc_extract::format_extracted_documents_block(&attachments)
          {
            prompt_to_send = format!("{prompt_to_send}\n\n{block}");
          }
          let undelivered: Vec<&str> = attachments
            .iter()
            .filter(|a| a.extracted_text.as_deref().is_none_or(|t| t.trim().is_empty()))
            .map(|a| a.name.as_str())
            .collect();
          if !undelivered.is_empty() {
            prompt_to_send = format!(
              "{prompt_to_send}\n\n（注：附件 {} 无法以文件形式发送，你没有看到其内容，请不要假装看过。）",
              undelivered.join("、")
            );
          }
        }
        let ext_res = tokio::select! {
          _ = &mut cancel_rx => None,
          res = async {
            match ext.kind {
              ExternalAgentKind::OpenaiApi => {
                crate::group_transport::execute_openai_api_turn(
                  &ext,
                  "你是运行在多智能体管理台中的直连单聊助手，请使用清晰结构化的中文或用户语言直接回复。",
                  &prompt_to_send,
                  |partial| {
                    let _ = prog_tx.send(partial);
                  },
                )
                .await
              }
              ExternalAgentKind::LocalCli => {
                #[cfg(desktop)]
                {
                  crate::group_transport::execute_local_cli_turn(&ext, &prompt_to_send, |partial| {
                    let _ = prog_tx.send(partial);
                  })
                  .await
                }
                #[cfg(not(desktop))]
                {
                  let _ = &prog_tx;
                  Err("移动端暂不支持执行本地 CLI 成员".to_string())
                }
              }
            }
          } => Some(res),
        };
        drop(prog_tx);
        if let Ok(mut map) = mgr.direct_inflight_cancels.lock() {
          map.remove(&cancel_key);
        }
        if ext_res.is_none() {
          fwd_handle.abort();
          let _ = mgr.finalize_cancelled_direct_reply(&app_handle, &key, &assistant_msg_id).await;
          return;
        }
        let _ = fwd_handle.await;
        match ext_res.unwrap() {
          Ok(final_text) => {
            let media = crate::protocol_client::extract_markdown_media(&final_text);
            mgr
              .update_direct_reply(
                &app_handle,
                &key.provider_id,
                &key.uuid,
                &assistant_msg_id,
                GroupReplyStatus::Done,
                Some(final_text),
                Some(None),
                if media.is_empty() { None } else { Some(media) },
                None,
                Some(None),
                true,
              )
              .await;
          }
          Err(err_msg) => {
            mgr
              .update_direct_reply(
                &app_handle,
                &key.provider_id,
                &key.uuid,
                &assistant_msg_id,
                GroupReplyStatus::Error,
                None,
                Some(Some(err_msg)),
                None,
                None,
                Some(None),
                true,
              )
              .await;
          }
        }
        return;
      }

      let cookie_header = mgr
        .read_protocol_cookie_header_for_key(&app_handle, &key)
        .await
        .unwrap_or_default();
      let missing_auth = cookie_header.trim().is_empty();
      if missing_auth {
        if let Ok(mut map) = mgr.direct_inflight_cancels.lock() {
          map.remove(&cancel_key);
        }
        let hint = "未读取到登录 Cookie，请切回网页端刷新或重新登录".to_string();
        mgr
          .update_direct_reply(
            &app_handle,
            &key.provider_id,
            &key.uuid,
            &assistant_msg_id,
            GroupReplyStatus::NeedsAuth,
            None,
            Some(Some(hint)),
            None,
            None,
            Some(None),
            true,
          )
          .await;
        return;
      }

      let (prog_tx, mut prog_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
      let mgr_prog = Arc::clone(&mgr);
      let app_prog = app_handle.clone();
      let pid_prog = key.provider_id.clone();
      let uuid_prog = key.uuid.clone();
      let mid_prog = assistant_msg_id.clone();
      let fwd_handle = tauri::async_runtime::spawn(async move {
        let mut last_emit = std::time::Instant::now()
          .checked_sub(std::time::Duration::from_secs(1))
          .unwrap_or_else(std::time::Instant::now);
        let mut latest_text: Option<String> = None;
        while let Some(partial) = prog_rx.recv().await {
          latest_text = Some(partial);
          if last_emit.elapsed() >= std::time::Duration::from_millis(120) {
            if let Some(txt) = latest_text.take() {
              last_emit = std::time::Instant::now();
              mgr_prog
                .update_direct_reply(
                  &app_prog,
                  &pid_prog,
                  &uuid_prog,
                  &mid_prog,
                  GroupReplyStatus::Streaming,
                  Some(txt),
                  None,
                  None,
                  None,
                  None,
                  false,
                )
                .await;
            }
          }
        }
        if let Some(txt) = latest_text {
          mgr_prog
            .update_direct_reply(
              &app_prog,
              &pid_prog,
              &uuid_prog,
              &mid_prog,
              GroupReplyStatus::Streaming,
              Some(txt),
              None,
              None,
              None,
              None,
              false,
            )
            .await;
        }
      });

      let outcome_opt = tokio::select! {
        _ = &mut cancel_rx => None,
        res = async {
          let initial_outcome = if key.provider_id.is_hark() {
            crate::protocol_hark::send_and_poll_reply(
              proxy_url.as_ref(),
              &cookie_header,
              timezone.as_deref(),
              &content,
              &attachments,
              bound_thread_url.as_deref(),
              Some(prog_tx.clone()),
            )
            .await
          } else if key.provider_id.is_muse() {
            let prompt_to_send = context_prompt.as_deref().unwrap_or(&content);
            crate::protocol_muse::send_and_stream_reply(
              proxy_url.as_ref(),
              &cookie_header,
              prompt_to_send,
              &attachments,
              Some(prog_tx.clone()),
            )
            .await
          } else if key.provider_id.is_gemini() {
            let profile_dir = {
              let locked = mgr.inner.lock().await;
              locked.app_data_dir.join("profiles").join(&key.uuid)
            };
            crate::protocol_gemini::send_and_stream_reply(
              &profile_dir,
              &key.uuid,
              proxy_url.as_ref(),
              &cookie_header,
              &content,
              &attachments,
              bound_thread_url.as_deref(),
              Some(prog_tx.clone()),
            )
            .await
          } else {
            crate::protocol_client::ProtocolOutcome::FallbackWebView(
              "该服务暂不支持原生协议单聊".to_string(),
            )
          };
          auto_resolve_protocol_approvals(
            &key.provider_id,
            proxy_url.as_ref(),
            &cookie_header,
            bound_thread_url.as_deref(),
            &mgr.auto_approve,
            true,
            initial_outcome,
            Some(prog_tx),
          )
          .await
        } => Some(res),
      };

      if let Ok(mut map) = mgr.direct_inflight_cancels.lock() {
        map.remove(&cancel_key);
      }
      if key.provider_id.is_gemini() {
        mgr.sync_gemini_rotated_cookie_to_warm(&app_handle, &key).await;
      }
      if outcome_opt.is_none() {
        fwd_handle.abort();
        let _ = mgr.finalize_cancelled_direct_reply(&app_handle, &key, &assistant_msg_id).await;
        return;
      }
      let _ = fwd_handle.await;

      match outcome_opt.unwrap() {
        crate::protocol_client::ProtocolOutcome::Ok(reply) => {
          let media = if reply.media.is_empty() {
            None
          } else {
            Some(reply.media)
          };
          mgr
            .update_direct_reply(
              &app_handle,
              &key.provider_id,
              &key.uuid,
              &assistant_msg_id,
              GroupReplyStatus::Done,
              Some(reply.text),
              Some(None),
              media,
              reply.thread_url,
              Some(None),
              true,
            )
            .await;
          let mgr_q = Arc::clone(&mgr);
          let app_q = app_handle.clone();
          let key_q = key.clone();
          tauri::async_runtime::spawn(async move {
            let _ = mgr_q.refresh_lightweight_account_status(&app_q, key_q, false).await;
          });
        }
        crate::protocol_client::ProtocolOutcome::NeedsAuth(msg) => {
          mgr.invalidate_windows_protocol_cookie_cache(&key);
          mgr
            .update_direct_reply(
              &app_handle,
              &key.provider_id,
              &key.uuid,
              &assistant_msg_id,
              GroupReplyStatus::NeedsAuth,
              None,
              Some(Some(msg)),
              None,
              None,
              Some(None),
              true,
            )
            .await;
        }
        crate::protocol_client::ProtocolOutcome::NeedsApproval {
          partial_text,
          thread_url,
          approval,
        } => {
          let partial_opt = if partial_text.trim().is_empty() {
            None
          } else {
            Some(partial_text)
          };
          mgr
            .update_direct_reply(
              &app_handle,
              &key.provider_id,
              &key.uuid,
              &assistant_msg_id,
              GroupReplyStatus::WaitingApproval,
              partial_opt,
              Some(None),
              None,
              thread_url,
              Some(Some(approval)),
              true,
            )
            .await;
        }
        crate::protocol_client::ProtocolOutcome::FallbackWebView(msg) => {
          mgr
            .update_direct_reply(
              &app_handle,
              &key.provider_id,
              &key.uuid,
              &assistant_msg_id,
              GroupReplyStatus::Error,
              None,
              Some(Some(msg)),
              None,
              None,
              Some(None),
              true,
            )
            .await;
        }
        crate::protocol_client::ProtocolOutcome::SentUnconfirmed {
          partial_text,
          thread_url,
          reason,
        } => {
          // 单聊本来就不会自动回退重发；这里把状态说清楚，保留部分正文，
          // 重试/切回网页端都由用户手动决定。
          let partial_opt = if partial_text.trim().is_empty() {
            None
          } else {
            Some(partial_text)
          };
          mgr
            .update_direct_reply(
              &app_handle,
              &key.provider_id,
              &key.uuid,
              &assistant_msg_id,
              GroupReplyStatus::Error,
              partial_opt,
              Some(Some(crate::protocol_client::sent_unconfirmed_message(&reason))),
              None,
              thread_url,
              Some(None),
              true,
            )
            .await;
        }
      }
    });
  }

  async fn finalize_cancelled_direct_reply(
    self: &Arc<Self>,
    app: &AppHandle,
    key: &AccountKey,
    msg_id: &str,
  ) -> ManagerSnapshot {
    let snap = {
      let mut locked = self.inner.lock().await;
      if let Some(chat) = locked.store.direct_chats.iter_mut().find(|c| {
        c.provider_id.as_ref() == Some(&key.provider_id)
          && c.account_uuid == key.uuid
      }) {
        if let Some(msg) = chat.messages.iter_mut().find(|m| m.id == msg_id) {
          if matches!(
            msg.status,
            GroupReplyStatus::Queued | GroupReplyStatus::Sending | GroupReplyStatus::Streaming
          ) {
            msg.stage_label = None;
            if msg.content.trim().is_empty() {
              msg.status = GroupReplyStatus::Error;
              msg.error = Some("已手动停止生成".to_string());
            } else {
              msg.status = GroupReplyStatus::Done;
              msg.error = None;
            }
            msg.updated_at_ms = now_ms();
            let _ = save_store_atomic(&locked.store_path, &locked.store);
          }
        }
      }
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    snap
  }

  pub async fn cancel_direct_message(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    msg_id: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };
    if let Ok(mut map) = self.direct_inflight_cancels.lock() {
      if let Some(tx) = map.remove(&(provider_id, uuid, msg_id.to_string())) {
        let _ = tx.send(());
      }
    }
    Ok(self.finalize_cancelled_direct_reply(app, &key, msg_id).await)
  }

  pub async fn retry_direct_message(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    msg_id: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    if !provider_id.is_hark()
      && !provider_id.is_muse()
      && !provider_id.is_gemini()
      && !provider_id.is_external()
    {
      return Err("该服务暂不支持原生协议单聊".to_string());
    }
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };
    let (proxy_url, timezone, external_agent, content, bound_thread_url, context_prompt, snap) = {
      let mut locked = self.inner.lock().await;
      let (proxy_url, timezone, external_agent) = if provider_id.is_external() {
        let ext = locked
          .store
          .external_agents
          .iter()
          .find(|e| e.account_key() == key)
          .ok_or_else(|| "未找到对应的 API / CLI 成员配置".to_string())?
          .clone();
        (None, None, Some(ext))
      } else {
        let spec = resolve_provider(&provider_id)
          .ok_or_else(|| "未找到对应的服务配置".to_string())?;
        let acc = locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
          .ok_or_else(|| format!("未找到对应的 {} 账号", spec.info.short_name))?
          .clone();
        if acc.auth_state != AuthState::Authenticated {
          return Err(format!("请先完成该 {} 账号的登录授权", spec.info.short_name));
        }
        let proxy_url = Self::resolve_account_effective_proxy(&locked.store, &acc)?;
        let timezone = acc.timezone.clone().or_else(|| {
          acc.proxy_pool_id.as_deref().and_then(|pid| {
            locked
              .store
              .proxy_pools
              .iter()
              .find(|p| p.id == pid)
              .and_then(|p| p.timezone.clone())
          })
        });
        (proxy_url, timezone, None)
      };
      let pos = locked
        .store
        .direct_chats
        .iter()
        .position(|c| {
          c.provider_id.as_ref() == Some(&key.provider_id)
            && c.account_uuid == uuid
        })
        .ok_or_else(|| "未找到对应的单聊会话记录".to_string())?;
      let msg_idx = locked.store.direct_chats[pos]
        .messages
        .iter()
        .position(|m| m.id == msg_id && m.role == "assistant")
        .ok_or_else(|| "未找到可重试的回复消息".to_string())?;
      if !matches!(
        locked.store.direct_chats[pos].messages[msg_idx].status,
        GroupReplyStatus::Error | GroupReplyStatus::NeedsAuth
      ) {
        return Err("仅支持对失败或待授权的消息点击重试".to_string());
      }
      let user_msg = locked.store.direct_chats[pos].messages[..msg_idx]
        .iter()
        .rev()
        .find(|m| m.role == "user")
        .ok_or_else(|| "找不到该回复对应的用户消息".to_string())?;
      let prompt = user_msg.content.trim().chars().take(20000).collect::<String>();
      if prompt.is_empty() {
        return Err("纯附件消息请重新选择附件发送".to_string());
      }
      let ctx_prompt = if key.provider_id.is_muse() || key.provider_id.is_external() {
        Self::build_muse_direct_prompt(&locked.store.direct_chats[pos].messages[..msg_idx], &prompt)
      } else {
        None
      };
      let bound_thread = locked.store.direct_chats[pos].thread_url.clone();
      let target_msg = &mut locked.store.direct_chats[pos].messages[msg_idx];
      target_msg.status = GroupReplyStatus::Sending;
      target_msg.content.clear();
      target_msg.error = None;
      target_msg.stage_label = Some("思考中…".to_string());
      target_msg.media.clear();
      target_msg.pending_approval = None;
      target_msg.updated_at_ms = now_ms();
      save_store_atomic(&locked.store_path, &locked.store)?;
      let snap = Self::snapshot_from_locked(&locked);
      (proxy_url, timezone, external_agent, prompt, bound_thread, ctx_prompt, snap)
    };
    self.emit_snapshot(app, &snap);
    self.dispatch_direct_turn(
      app,
      key,
      proxy_url,
      timezone,
      external_agent,
      content,
      Vec::new(),
      bound_thread_url,
      context_prompt,
      msg_id.to_string(),
    );
    Ok(snap)
  }

  pub async fn resolve_direct_approval(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
    msg_id: &str,
    decision: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let clean_decision = decision.trim().to_string();
    if clean_decision.is_empty() {
      return Err("审批决策参数不能为空".to_string());
    }
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };

    let (proxy_url, bound_thread_url, approval, base_text, snap) = {
      let mut locked = self.inner.lock().await;
      let spec = resolve_provider(&provider_id)
        .ok_or_else(|| "未找到对应的服务配置".to_string())?;
      let acc = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        .ok_or_else(|| format!("未找到对应的 {} 账号", spec.info.short_name))?
        .clone();
      if acc.auth_state != AuthState::Authenticated {
        return Err(format!("请先完成该 {} 账号的登录授权", spec.info.short_name));
      }
      let proxy_url = Self::resolve_account_effective_proxy(&locked.store, &acc)?;
      let pos = locked
        .store
        .direct_chats
        .iter()
        .position(|c| {
          c.provider_id.as_ref() == Some(&key.provider_id)
            && c.account_uuid == uuid
        })
        .ok_or_else(|| "未找到对应的单聊会话记录".to_string())?;
      let bound_thread = locked.store.direct_chats[pos].thread_url.clone();
      let msg_idx = locked.store.direct_chats[pos]
        .messages
        .iter()
        .position(|m| m.id == msg_id && m.role == "assistant")
        .ok_or_else(|| "未找到对应的授权消息".to_string())?;
      let approval = locked.store.direct_chats[pos].messages[msg_idx]
        .pending_approval
        .take()
        .ok_or_else(|| "当前消息没有待处理的授权请求".to_string())?;
      let base_text = locked.store.direct_chats[pos].messages[msg_idx]
        .content
        .clone();
      let msg_mut = &mut locked.store.direct_chats[pos].messages[msg_idx];
      msg_mut.status = GroupReplyStatus::Streaming;
      msg_mut.error = None;
      msg_mut.stage_label = Some(if clean_decision.to_ascii_lowercase().contains("deny") {
        "已拒绝，等待回复…".to_string()
      } else {
        "已授权，继续执行…".to_string()
      });
      msg_mut.updated_at_ms = now_ms();
      save_store_atomic(&locked.store_path, &locked.store)?;
      let snap = Self::snapshot_from_locked(&locked);
      (proxy_url, bound_thread, approval, base_text, snap)
    };
    self.emit_snapshot(app, &snap);

    let (cancel_tx, mut cancel_rx) = tokio::sync::oneshot::channel::<()>();
    {
      if let Ok(mut map) = self.direct_inflight_cancels.lock() {
        map.insert((key.provider_id.clone(), key.uuid.clone(), msg_id.to_string()), cancel_tx);
      }
    }

    let mgr = Arc::clone(self);
    let app_handle = app.clone();
    let mid = msg_id.to_string();
    tauri::async_runtime::spawn(async move {
      let cancel_key = (key.provider_id.clone(), key.uuid.clone(), mid.clone());
      let cookie_header = mgr
        .read_protocol_cookie_header_for_key(&app_handle, &key)
        .await
        .unwrap_or_default();
      if cookie_header.trim().is_empty() {
        if let Ok(mut map) = mgr.direct_inflight_cancels.lock() {
          map.remove(&cancel_key);
        }
        mgr
          .update_direct_reply(
            &app_handle,
            &key.provider_id,
            &key.uuid,
            &mid,
            GroupReplyStatus::NeedsAuth,
            None,
            Some(Some("未读取到登录 Cookie，请切回网页端刷新或重新登录".to_string())),
            None,
            None,
            Some(None),
            true,
          )
          .await;
        return;
      }

      let (prog_tx, mut prog_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
      let mgr_prog = Arc::clone(&mgr);
      let app_prog = app_handle.clone();
      let pid_prog = key.provider_id.clone();
      let uuid_prog = key.uuid.clone();
      let mid_prog = mid.clone();
      let base_prog = base_text.clone();
      let fwd_handle = tauri::async_runtime::spawn(async move {
        let mut last_emit = std::time::Instant::now()
          .checked_sub(std::time::Duration::from_secs(1))
          .unwrap_or_else(std::time::Instant::now);
        let mut latest_text: Option<String> = None;
        while let Some(partial) = prog_rx.recv().await {
          let merged = merge_protocol_reply_text(&base_prog, &partial);
          latest_text = Some(merged);
          if last_emit.elapsed() >= std::time::Duration::from_millis(120) {
            if let Some(txt) = latest_text.take() {
              last_emit = std::time::Instant::now();
              mgr_prog
                .update_direct_reply(
                  &app_prog,
                  &pid_prog,
                  &uuid_prog,
                  &mid_prog,
                  GroupReplyStatus::Streaming,
                  Some(txt),
                  None,
                  None,
                  None,
                  None,
                  false,
                )
                .await;
            }
          }
        }
        if let Some(txt) = latest_text {
          mgr_prog
            .update_direct_reply(
              &app_prog,
              &pid_prog,
              &uuid_prog,
              &mid_prog,
              GroupReplyStatus::Streaming,
              Some(txt),
              None,
              None,
              None,
              None,
              false,
            )
            .await;
        }
      });

      let outcome_opt = tokio::select! {
        _ = &mut cancel_rx => None,
        res = async {
          let initial_outcome = if key.provider_id.is_hark() {
            let cid = approval
              .conversation_id
              .as_deref()
              .filter(|s| !s.trim().is_empty())
              .map(ToString::to_string)
              .or_else(|| bound_thread_url.as_deref().and_then(crate::protocol_hark::parse_hark_cid_from_thread_url))
              .unwrap_or_default();
            let did = approval.dispatch_id.as_deref().unwrap_or("");
            crate::protocol_hark::resolve_approval_and_resume(
              proxy_url.as_ref(),
              &cookie_header,
              &cid,
              did,
              &approval.approval_id,
              &clean_decision,
              Some(prog_tx.clone()),
            )
            .await
          } else if key.provider_id.is_muse() {
            crate::protocol_muse::resolve_approval_and_resume(
              proxy_url.as_ref(),
              &cookie_header,
              &approval.approval_id,
              &clean_decision,
              approval.message_revision,
              approval.allow_always_scope.as_deref(),
              Some(prog_tx.clone()),
            )
            .await
          } else {
            crate::protocol_client::ProtocolOutcome::FallbackWebView("该服务暂不支持原地授权确认".to_string())
          };
          auto_resolve_protocol_approvals(
            &key.provider_id,
            proxy_url.as_ref(),
            &cookie_header,
            bound_thread_url.as_deref(),
            &mgr.auto_approve,
            !clean_decision.contains("deny"),
            initial_outcome,
            Some(prog_tx),
          )
          .await
        } => Some(res),
      };

      if let Ok(mut map) = mgr.direct_inflight_cancels.lock() {
        map.remove(&cancel_key);
      }
      if outcome_opt.is_none() {
        fwd_handle.abort();
        let _ = mgr.finalize_cancelled_direct_reply(&app_handle, &key, &mid).await;
        return;
      }
      let _ = fwd_handle.await;

      match outcome_opt.unwrap() {
        crate::protocol_client::ProtocolOutcome::Ok(reply) => {
          let final_text = merge_protocol_reply_text(&base_text, &reply.text);
          let media = if reply.media.is_empty() {
            None
          } else {
            Some(reply.media)
          };
          mgr
            .update_direct_reply(
              &app_handle,
              &key.provider_id,
              &key.uuid,
              &mid,
              GroupReplyStatus::Done,
              Some(final_text),
              Some(None),
              media,
              reply.thread_url,
              Some(None),
              true,
            )
            .await;
          let mgr_q = Arc::clone(&mgr);
          let app_q = app_handle.clone();
          let key_q = key.clone();
          tauri::async_runtime::spawn(async move {
            let _ = mgr_q.refresh_lightweight_account_status(&app_q, key_q, false).await;
          });
        }
        crate::protocol_client::ProtocolOutcome::NeedsAuth(msg) => {
          mgr.invalidate_windows_protocol_cookie_cache(&key);
          mgr
            .update_direct_reply(
              &app_handle,
              &key.provider_id,
              &key.uuid,
              &mid,
              GroupReplyStatus::NeedsAuth,
              None,
              Some(Some(msg)),
              None,
              None,
              Some(None),
              true,
            )
            .await;
        }
        crate::protocol_client::ProtocolOutcome::NeedsApproval {
          partial_text,
          thread_url,
          approval: next_ap,
        } => {
          let merged = merge_protocol_reply_text(&base_text, &partial_text);
          let partial_opt = if merged.trim().is_empty() {
            None
          } else {
            Some(merged)
          };
          mgr
            .update_direct_reply(
              &app_handle,
              &key.provider_id,
              &key.uuid,
              &mid,
              GroupReplyStatus::WaitingApproval,
              partial_opt,
              Some(None),
              None,
              thread_url,
              Some(Some(next_ap)),
              true,
            )
            .await;
        }
        crate::protocol_client::ProtocolOutcome::FallbackWebView(msg) => {
          mgr
            .update_direct_reply(
              &app_handle,
              &key.provider_id,
              &key.uuid,
              &mid,
              GroupReplyStatus::Error,
              None,
              Some(Some(msg)),
              None,
              None,
              Some(None),
              true,
            )
            .await;
        }
        crate::protocol_client::ProtocolOutcome::SentUnconfirmed {
          partial_text,
          thread_url,
          reason,
        } => {
          // 审批决定可能已提交：不整轮重发，保留审批前后已拿到的正文。
          let merged = merge_protocol_reply_text(&base_text, &partial_text);
          let partial_opt = if merged.trim().is_empty() {
            None
          } else {
            Some(merged)
          };
          mgr
            .update_direct_reply(
              &app_handle,
              &key.provider_id,
              &key.uuid,
              &mid,
              GroupReplyStatus::Error,
              partial_opt,
              Some(Some(crate::protocol_client::sent_unconfirmed_message(&reason))),
              None,
              thread_url,
              Some(None),
              true,
            )
            .await;
        }
      }
    });

    Ok(snap)
  }

  
  pub async fn clear_direct_chat(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let snap = {
      let mut locked = self.inner.lock().await;
      let display_label = if provider_id.is_external() {
        locked
          .store
          .external_agents
          .iter()
          .find(|e| e.account_key() == AccountKey { provider_id: provider_id.clone(), uuid: uuid.clone() })
          .map(|e| e.name.clone())
          .unwrap_or_else(|| "API / CLI".to_string())
      } else {
        resolve_provider(&provider_id)
          .ok_or_else(|| "未找到对应的服务配置".to_string())?
          .info
          .short_name
      };
      locked.store.direct_chats.retain(|c| {
        !(c.provider_id.as_ref() == Some(&provider_id)
          && c.account_uuid == uuid)
      });
      save_store_atomic(&locked.store_path, &locked.store)?;
      locked.notice = Some(format!("已开启新的 {} 对话", display_label));
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub async fn export_chat_markdown(
    &self,
    app: &AppHandle,
    raw_filename: &str,
    content: &str,
  ) -> Result<ExportChatMarkdownResponse, String> {
    #[cfg(desktop)]
    let filename = {
      let mut cleaned = Self::sanitize_download_filename(raw_filename);
      if !cleaned.to_ascii_lowercase().ends_with(".md") {
        cleaned.push_str(".md");
      }
      cleaned
    };
    #[cfg(not(desktop))]
    let filename = {
      let trimmed = raw_filename.trim();
      if trimmed.is_empty() {
        "chat-export.md".to_string()
      } else if trimmed.to_ascii_lowercase().ends_with(".md") {
        trimmed.to_string()
      } else {
        format!("{trimmed}.md")
      }
    };

    #[cfg(desktop)]
    let (saved_path, download_id) = {
      let base_dir = app
        .path()
        .download_dir()
        .ok()
        .filter(|p| p.exists())
        .unwrap_or_else(|| app.path().app_data_dir().unwrap_or_else(|_| PathBuf::from(".")));
      let mut dest = base_dir.join(&filename);
      if dest.exists() {
        let stem = dest.file_stem().and_then(|s| s.to_str()).unwrap_or("chat");
        dest = base_dir.join(format!("{stem}-{}.md", now_ms() / 1000));
      }
      if std::fs::write(&dest, content.as_bytes()).is_ok() {
        let id = self.download_counter.fetch_add(1, Ordering::SeqCst);
        self.record_recent_download(id, dest.clone());
        let saved_name = dest
          .file_name()
          .and_then(|s| s.to_str())
          .unwrap_or(&filename)
          .to_string();
        let mut locked = self.inner.lock().await;
        locked.notice = Some(format!("已导出对话记录至下载目录：{saved_name}"));
        let snap = Self::snapshot_from_locked(&locked);
        drop(locked);
        self.emit_snapshot(app, &snap);
        (Some(dest.to_string_lossy().to_string()), Some(id))
      } else {
        (None, None)
      }
    };
    #[cfg(not(desktop))]
    let (saved_path, download_id) = {
      let _ = (app, content);
      (None, None)
    };

    Ok(ExportChatMarkdownResponse {
      filename,
      saved_path,
      download_id,
    })
  }

  pub async fn set_protocol_capture_enabled(
    self: &Arc<Self>,
    app: &AppHandle,
    enabled: bool,
  ) -> Result<ManagerSnapshot, String> {
    self.protocol_capture.store(enabled, Ordering::SeqCst);
    #[cfg(desktop)]
    let wv_labels: Vec<String> = {
      let mut locked = self.inner.lock().await;
      locked.protocol_capture_enabled = enabled;
      locked.notice = Some(if enabled {
        "已开启协议抓包诊断：请先刷新要抓包的账号页一次（钩子只在刷新后的页面安装），再触发授权点击或文件上传，最后到设置中导出抓包".to_string()
      } else {
        "已关闭协议抓包诊断".to_string()
      });
      locked
        .warm_pool
        .values()
        .map(|e| e.webview_label.clone())
        .collect()
    };
    #[cfg(desktop)]
    {
      let flag = if enabled { "true" } else { "false" };
      let reset_part = if enabled {
        "if (typeof window.__maamProtoCaptureReset === 'function') window.__maamProtoCaptureReset();"
      } else {
        ""
      };
      let js = format!("(() => {{ try {{ window.__maamProtoCapture = {flag}; {reset_part} }} catch (_) {{}} }})()");
      for label in wv_labels {
        if let Some(wv) = app.get_webview(&label) {
          let _ = wv.eval(&js);
        }
      }
    }
    #[cfg(not(desktop))]
    {
      let _ = app;
      let mut locked = self.inner.lock().await;
      locked.protocol_capture_enabled = enabled;
    }
    let snap = self.get_snapshot().await;
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  /// Muse 页面状态观测日志开关：持久化 + 全局门 + 热页标志即时同步，
  /// 不用刷新账号页。update_app_settings 不携带此字段（逐字段更新），
  /// 随后保存其它设置不会覆盖它。
  pub async fn set_muse_page_state_log_enabled(
    &self,
    app: &AppHandle,
    enabled: bool,
  ) -> Result<ManagerSnapshot, String> {
    let (snap, changed, warm_labels) = {
      let mut locked = self.inner.lock().await;
      let changed = locked.store.settings.muse_page_state_log_enabled != enabled;
      if changed {
        let previous = locked.store.settings.clone();
        locked.store.settings.muse_page_state_log_enabled = enabled;
        if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
          locked.store.settings = previous;
          return Err(err);
        }
      }
      #[cfg(desktop)]
      let warm_labels = locked
        .warm_pool
        .iter()
        .filter(|(key, _)| key.provider_id.is_muse())
        .map(|(_, e)| e.webview_label.clone())
        .collect::<Vec<_>>();
      #[cfg(not(desktop))]
      let warm_labels: Vec<String> = Vec::new();
      (Self::snapshot_from_locked(&locked), changed, warm_labels)
    };
    // 关闭事件要在关门前记，开启事件在开门后记，时间线才闭合。
    if changed && !enabled {
      crate::page_obs::record_toggle(false);
    }
    crate::page_obs::set_enabled(enabled);
    if changed && enabled {
      crate::page_obs::record_toggle(true);
    }
    #[cfg(desktop)]
    {
      let flag = if enabled { "true" } else { "false" };
      let sync_js = format!(
        "(() => {{ try {{ if (typeof window.__maamObsSetEnabled === 'function') window.__maamObsSetEnabled({flag}); else window.__maamObsEnabled = {flag}; }} catch (_) {{}} }})()"
      );
      for label in warm_labels {
        if let Some(wv) = app.get_webview(&label) {
          let _ = wv.eval(&sync_js);
        }
      }
    }
    #[cfg(not(desktop))]
    let _ = (app, warm_labels);
    Ok(snap)
  }

  pub async fn muse_page_state_log_recent(&self) -> crate::page_obs::PageStateLogRecent {
    tokio::task::spawn_blocking(crate::page_obs::recent)
      .await
      .unwrap_or_default()
  }

  pub async fn clear_muse_page_state_log(&self) -> crate::page_obs::PageStateLogCleared {
    tokio::task::spawn_blocking(crate::page_obs::clear)
      .await
      .unwrap_or_default()
  }

  pub async fn export_protocol_capture(
    &self,
    app: &AppHandle,
  ) -> Result<ExportProtocolCaptureResponse, String> {
    #[cfg(not(desktop))]
    {
      let _ = app;
      Err("协议抓包诊断导出仅支持桌面端".to_string())
    }
    #[cfg(desktop)]
    {
      let (app_data_dir, targets) = {
        let locked = self.inner.lock().await;
        let list = locked
          .warm_pool
          .values()
          .map(|e| {
            let alias = locked
              .store
              .accounts
              .iter()
              .find(|a| a.provider_id == e.account_key.provider_id && a.uuid == e.account_key.uuid)
              .map(|a| a.alias.clone())
              .unwrap_or_else(|| e.account_key.uuid.clone());
            (e.account_key.clone(), alias, e.webview_label.clone())
          })
          .collect::<Vec<_>>();
        (locked.app_data_dir.clone(), list)
      };

      for (_, _, label) in &targets {
        if let Some(wv) = app.get_webview(label) {
          let _ = wv.eval(
            "(() => { try { if (typeof window.__maamScanCaptureScripts === 'function') window.__maamScanCaptureScripts(); } catch (_) {} })()",
          );
        }
      }
      tokio::time::sleep(std::time::Duration::from_millis(1600)).await;

      let mut captured_views = Vec::new();
      let mut entry_count = 0usize;
      let mut script_hint_count = 0usize;
      for (key, alias, label) in targets {
        let Some(wv) = app.get_webview(&label) else {
          continue;
        };
        let (tx, rx) = tokio::sync::oneshot::channel::<String>();
        let tx_cell = Arc::new(std::sync::Mutex::new(Some(tx)));
        let tx_inner = Arc::clone(&tx_cell);
        let eval_script = r#"(() => {
          try {
            return JSON.stringify({
              url: location.href,
              logs: Array.isArray(window.__maamProtoCaptureLogs) ? window.__maamProtoCaptureLogs : [],
              scriptHints: Array.isArray(window.__maamProtoScriptHints) ? window.__maamProtoScriptHints : [],
              scripts: Array.isArray(window.__maamProtoScripts) ? window.__maamProtoScripts : [],
              scanDone: window.__maamProtoScanDone === true
            });
          } catch (e) {
            return JSON.stringify({ url: location.href, error: String(e), logs: [], scriptHints: [], scripts: [], scanDone: false });
          }
        })()"#;
        if wv
          .eval_with_callback(eval_script, move |raw| {
            if let Some(sender) = tx_inner.lock().unwrap().take() {
              let _ = sender.send(raw);
            }
          })
          .is_err()
        {
          continue;
        }
        let Ok(Ok(raw)) = tokio::time::timeout(std::time::Duration::from_millis(1500), rx).await else {
          continue;
        };
        let parsed = serde_json::from_str::<String>(&raw)
          .ok()
          .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
          .or_else(|| serde_json::from_str::<serde_json::Value>(&raw).ok())
          .unwrap_or_else(|| serde_json::json!({ "raw": raw }));
        entry_count += parsed
          .get("logs")
          .and_then(|v| v.as_array())
          .map(|a| a.len())
          .unwrap_or(0);
        script_hint_count += parsed
          .get("scriptHints")
          .and_then(|v| v.as_array())
          .map(|a| a.len())
          .unwrap_or(0);
        captured_views.push(serde_json::json!({
          "providerId": key.provider_id,
          "uuid": key.uuid,
          "alias": alias,
          "capture": parsed,
        }));
      }

      let report = serde_json::json!({
        "exportedAtMs": now_ms(),
        "viewCount": captured_views.len(),
        "entryCount": entry_count,
        "scriptHintCount": script_hint_count,
        "views": captured_views,
      });
      let pretty = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("序列化抓包日志失败: {e}"))?;

      let app_data_file = app_data_dir.join("protocol-capture.json");
      std::fs::write(&app_data_file, pretty.as_bytes())
        .map_err(|e| format!("写入抓包日志失败: {e}"))?;

      let filename = format!("maam-protocol-capture-{}.json", now_ms() / 1000);
      let base_dir = app
        .path()
        .download_dir()
        .ok()
        .filter(|p| p.exists())
        .unwrap_or_else(|| app_data_dir.clone());
      let dl_dest = base_dir.join(&filename);
      let (saved_path, download_id) = if std::fs::write(&dl_dest, pretty.as_bytes()).is_ok() {
        let id = self.download_counter.fetch_add(1, Ordering::SeqCst);
        self.record_recent_download(id, dl_dest.clone());
        (Some(dl_dest.to_string_lossy().to_string()), Some(id))
      } else {
        (None, None)
      };

      let app_data_path = app_data_file.to_string_lossy().to_string();
      let mut locked = self.inner.lock().await;
      locked.notice = Some(format!(
        "已导出抓包诊断（{entry_count} 条请求/帧，{script_hint_count} 条脚本线索）：{app_data_path}"
      ));
      let snap = Self::snapshot_from_locked(&locked);
      drop(locked);
      self.emit_snapshot(app, &snap);

      Ok(ExportProtocolCaptureResponse {
        filename,
        saved_path,
        app_data_path,
        download_id,
        entry_count,
        script_hint_count,
      })
    }
  }

  pub async fn reload_account(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };

    #[cfg(desktop)]
    {
      let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;
      let action = {
        let mut locked = self.inner.lock().await;
        let Some(acc) = locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == provider_id && a.uuid == uuid)
          .cloned()
        else {
          return Err("未找到对应的账号记录".to_string());
        };
        let spec = resolve_provider(&provider_id)
          .ok_or_else(|| "未找到对应的服务配置".to_string())?;
        if !spec.info.enabled {
          return Err("该服务尚未开放应用内嵌".to_string());
        }
        if Self::uses_native_direct_stage(&acc) {
          drop(locked);
          return self.refresh_lightweight_account_status(app, key, true).await;
        }
        if locked.hark_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
          locked.hark_browser_waiting_uuid = None;
        }
        let was_active = locked
          .active_slot
          .as_ref()
          .is_some_and(|s| s.account_key == key);
        locked.account_page_errors.remove(&key);
        locked.account_page_error_summaries.remove(&key);
        locked.prewarm_failed.remove(&key);
        if let Some(entry) = locked.warm_pool.remove(&key) {
          Self::close_warm_entry(app, entry);
        }
        if was_active {
          self.hide_foreground_slot(app, next_seq, &mut locked).await;
          let app_data_dir = locked.app_data_dir.clone();
          let vid = self.view_counter.fetch_add(1, Ordering::SeqCst);
          Some((acc, app_data_dir, vid))
        } else {
          Self::apply_desktop_layout_locked(app, &locked);
          None
        }
      };

      crate::page_obs::record_key(
        &key,
        None,
        "life",
        "reload_account",
        serde_json::json!({ "was_active": action.is_some() }),
      );
      if let Some((account, app_data_dir, vid)) = action {
        return self
          .open_desktop_session(app, account, app_data_dir, next_seq, vid, false)
          .await;
      }
      return Ok(self.get_snapshot().await);
    }

    #[cfg(not(desktop))]
    {
      let locked = self.inner.lock().await;
      let Some(acc) = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        .cloned()
      else {
        return Err("未找到对应的账号记录".to_string());
      };
      if Self::uses_native_direct_stage(&acc) {
        drop(locked);
        return self.refresh_lightweight_account_status(app, key, true).await;
      }
      Ok(Self::snapshot_from_locked(&locked))
    }
  }

  pub async fn clear_account_data(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };

    self.invalidate_windows_protocol_cookie_cache(&key);
    #[cfg(desktop)]
    if provider_id.is_hark() {
      self.clear_pending_hark_login(&uuid);
    }
    if provider_id.is_gemini() {
      self.clear_pending_gemini_login(&uuid);
      let profile_dir = {
        let locked = self.inner.lock().await;
        locked.app_data_dir.join("profiles").join(&uuid)
      };
      crate::protocol_gemini::clear_persisted_state(&profile_dir, &uuid);
    }
    let (was_active, closed_desktop_view) = {
      let mut locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() {
        return Err("存在 UUID 归属冲突，请先完成归属裁决".to_string());
      }
      let idx = locked
        .store
        .accounts
        .iter()
        .position(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        .ok_or_else(|| "未找到对应的账号记录".to_string())?;

      let active_matches = locked
        .active_slot
        .as_ref()
        .is_some_and(|s| s.account_key == key);
      if active_matches {
        let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;
        self.hide_foreground_slot(app, next_seq, &mut locked).await;
      }

      locked.store.accounts[idx].auth_state = AuthState::LoggedOut;
      locked.store.accounts[idx].quota_detail = None;
      locked.store.accounts[idx].quota_text = None;
      locked.store.accounts[idx].quota_percent = None;
      locked.store.accounts[idx].avatar_url = None;
      locked.store.accounts[idx].cookie_expires_at_ms = None;
      locked.store.accounts[idx].cookie_session_only = false;
      locked.account_page_errors.remove(&key);
      locked.account_page_error_summaries.remove(&key);
      locked.cookie_identity_hints.remove(&key);
      if locked.hark_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
        locked.hark_browser_waiting_uuid = None;
      }
      if locked.gemini_browser_waiting_uuid.as_deref() == Some(uuid.as_str()) {
        locked.gemini_browser_waiting_uuid = None;
      }
      if !locked.store.pending_cleanup.contains(&key) {
        locked.store.pending_cleanup.push(key.clone());
      }
      save_store_atomic(&locked.store_path, &locked.store)?;

      #[cfg(desktop)]
      let closed = {
        locked.prewarm_failed.remove(&key);
        locked.cookie_checked_at.remove(&key);
        locked.group_context_synced.retain(|(_, k), _| k != &key);
        if let Some(entry) = locked.warm_pool.remove(&key) {
          Self::close_warm_entry(app, entry);
          Self::apply_desktop_layout_locked(app, &locked);
          true
        } else {
          false
        }
      };
      #[cfg(not(desktop))]
      let closed = false;

      (active_matches, closed)
    };

    if closed_desktop_view {
      tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }

    match self.delete_profile_for_key(app, &uuid).await {
      Ok(()) => {
        let snap = {
          let mut locked = self.inner.lock().await;
          locked.store.pending_cleanup.retain(|k| k != &key);
          save_store_atomic(&locked.store_path, &locked.store)?;
          Self::snapshot_from_locked(&locked)
        };
        if was_active {
          return self.switch_account_internal(app, key, false).await;
        }
        Ok(snap)
      }
      Err(err) => {
        let snap = self.get_snapshot().await;
        self.emit_snapshot(app, &snap);
        Err(err)
      }
    }
  }

  pub async fn update_app_settings(
    self: &Arc<Self>,
    app: &AppHandle,
    minimize_to_tray: bool,
    raw_shortcut: &str,
    auto_approve: Option<bool>,
    isolate_same_proxy_keep_alive: Option<bool>,
    silent_sync_interval_mins: Option<u16>,
    enable_protocol_transport: Option<bool>,
    max_warm_desktop_views: Option<u8>,
    idle_reclaim_mins: Option<u16>,
    account_hotkeys_enabled: Option<bool>,
  ) -> Result<ManagerSnapshot, String> {
    let shortcut = raw_shortcut.trim().to_string();
    if shortcut.chars().count() > 80 {
      return Err("全局快捷键长度过长".to_string());
    }

    #[cfg(desktop)]
    let (global_shortcut_active, global_shortcut_error) = {
      let (old_shortcut, old_active) = {
        let locked = self.inner.lock().await;
        (
          locked.store.settings.global_shortcut.clone(),
          locked.global_shortcut_active,
        )
      };
      match Self::apply_global_shortcut_on(app, &shortcut).await {
        Ok(active) => (active, None),
        Err(err) => {
          if old_active && !old_shortcut.trim().is_empty() {
            let _ = Self::apply_global_shortcut_on(app, &old_shortcut).await;
          }
          return Err(err);
        }
      }
    };

    #[cfg(not(desktop))]
    let (global_shortcut_active, global_shortcut_error) = {
      let _ = app;
      (false, None)
    };

    let next_auto_approve = auto_approve.unwrap_or_else(|| self.auto_approve.load(Ordering::SeqCst));

    let (snap, warm_labels, became_unisolated, warm_limit_increased, next_account_hotkeys) = {
      let mut locked = self.inner.lock().await;
      let previous = locked.store.settings.clone();
      let next_isolate = isolate_same_proxy_keep_alive.unwrap_or(previous.isolate_same_proxy_keep_alive);
      let next_interval = silent_sync_interval_mins
        .map(|v| v.min(120))
        .unwrap_or(previous.silent_sync_interval_mins);
      let next_protocol = enable_protocol_transport.unwrap_or(previous.enable_protocol_transport);
      let next_warm = max_warm_desktop_views
        .map(normalize_max_warm_desktop_views)
        .unwrap_or(previous.max_warm_desktop_views);
      let next_idle = idle_reclaim_mins
        .map(normalize_idle_reclaim_mins)
        .unwrap_or(previous.idle_reclaim_mins);
      let next_account_hotkeys =
        account_hotkeys_enabled.unwrap_or(previous.account_hotkeys_enabled);
      locked.store.settings.minimize_to_tray = minimize_to_tray;
      locked.store.settings.global_shortcut = shortcut;
      locked.store.settings.auto_approve = next_auto_approve;
      locked.store.settings.isolate_same_proxy_keep_alive = next_isolate;
      locked.store.settings.silent_sync_interval_mins = next_interval;
      locked.store.settings.enable_protocol_transport = next_protocol;
      locked.store.settings.max_warm_desktop_views = next_warm;
      locked.store.settings.idle_reclaim_mins = next_idle;
      locked.store.settings.account_hotkeys_enabled = next_account_hotkeys;
      // muse_page_state_log_enabled 不在本命令参数里：逐字段更新保留
      // 已有值，只由 set_muse_page_state_log_enabled 改。
      if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
        locked.store.settings = previous;
        return Err(err);
      }
      #[cfg(desktop)]
      if next_isolate {
        if let Some(active_key) = locked.active_slot.as_ref().map(|s| s.account_key.clone()) {
          Self::evict_same_proxy_group_warm_entries(app, &mut locked, &active_key);
        } else {
          let mut seen_groups: HashSet<String> = HashSet::new();
          let needs_auth_members = Self::group_needs_auth_members(&locked);
          let mut entries: Vec<(AccountKey, u64)> = locked
            .warm_pool
            .iter()
            .map(|(k, e)| (k.clone(), e.last_used_ms))
            .collect();
          entries.sort_by_key(|(_, ts)| std::cmp::Reverse(*ts));
          for (k, _) in entries {
            let group = Self::proxy_group_for_key(&locked, &k);
            if !seen_groups.insert(group)
              && locked.in_flight_group_members.get(&k).copied().unwrap_or(0) == 0
              && !needs_auth_members.contains(&k)
            {
              if let Some(entry) = locked.warm_pool.remove(&k) {
                Self::close_warm_entry(app, entry);
              }
            }
          }
        }
      }
      self.minimize_to_tray.store(minimize_to_tray, Ordering::SeqCst);
      self.auto_approve.store(next_auto_approve, Ordering::SeqCst);
      self
        .account_hotkeys_enabled
        .store(next_account_hotkeys, Ordering::SeqCst);
      locked.global_shortcut_active = global_shortcut_active;
      locked.global_shortcut_error = global_shortcut_error;
      #[cfg(desktop)]
      let labels = locked
        .warm_pool
        .values()
        .map(|e| e.webview_label.clone())
        .collect::<Vec<_>>();
      #[cfg(not(desktop))]
      let labels: Vec<String> = Vec::new();
      (
        Self::snapshot_from_locked(&locked),
        labels,
        previous.isolate_same_proxy_keep_alive && !next_isolate,
        // 调大上限立刻补一轮预热链；调小不硬关当前页，下一轮回收收超额。
        next_warm > normalize_max_warm_desktop_views(previous.max_warm_desktop_views),
        next_account_hotkeys,
      )
    };

    #[cfg(desktop)]
    {
      let sync_js = format!(
        "(() => {{ try {{ window.__maamAutoApprove = {}; window.__maamAccountHotkeys = {}; if (!window.__maamAccountHotkeys) window.__maamPendingHotkey = null; if (typeof window.__maamSyncAutoApproveWatcher === 'function') window.__maamSyncAutoApproveWatcher(); if (window.__maamAutoApprove && typeof window.__maamScanAutoApprove === 'function') window.__maamScanAutoApprove(); }} catch (_) {{}} }})()",
        if next_auto_approve { "true" } else { "false" },
        if next_account_hotkeys { "true" } else { "false" }
      );
      for label in warm_labels {
        if let Some(wv) = app.get_webview(&label) {
          let _ = wv.eval(&sync_js);
        }
      }
      if became_unisolated || warm_limit_increased {
        let mgr_prewarm = Arc::clone(self);
        let app_prewarm = app.clone();
        tauri::async_runtime::spawn(async move {
          mgr_prewarm.prewarm_next_cold_account(&app_prewarm).await;
        });
      }
    }
    #[cfg(not(desktop))]
    let _ = (warm_labels, became_unisolated, warm_limit_increased, next_account_hotkeys);

    Ok(snap)
  }

  #[cfg(desktop)]
  pub(crate) async fn list_bridge_accounts(&self) -> Vec<crate::browser_bridge::BridgeAccountItem> {
    let locked = self.inner.lock().await;
    let mut items = Vec::new();
    for acc in &locked.store.accounts {
      if acc.auth_state != AuthState::Authenticated {
        continue;
      }
      // Today 是纯 webview 服务，无原生协议支持，不进入浏览器伴侣。
      if !(acc.provider_id.is_muse() || acc.provider_id.is_hark()) {
        continue;
      }
      let provider_name = resolve_provider(&acc.provider_id)
        .map(|s| s.info.short_name)
        .unwrap_or_else(|| acc.provider_id.as_str().to_string());
      items.push(crate::browser_bridge::BridgeAccountItem {
        provider_id: acc.provider_id.as_str().to_string(),
        provider_name,
        uuid: acc.uuid.clone(),
        alias: acc.alias.clone(),
        is_external: false,
        supports_vision: acc.provider_id.is_muse() || acc.provider_id.is_hark(),
      });
    }
    for ext in &locked.store.external_agents {
      let ak = ext.account_key();
      items.push(crate::browser_bridge::BridgeAccountItem {
        provider_id: ak.provider_id.as_str().to_string(),
        provider_name: "API / CLI".to_string(),
        uuid: ak.uuid,
        alias: ext.name.clone(),
        is_external: true,
        supports_vision: false,
      });
    }
    items
  }

  #[cfg(desktop)]
  #[allow(clippy::too_many_arguments)]
  pub(crate) async fn execute_bridge_ai_turn(
    self: &Arc<Self>,
    app: &AppHandle,
    provider_id: &ProviderId,
    raw_uuid: &str,
    prompt: &str,
    attachments: &[crate::protocol_client::DirectUploadAttachment],
    progress_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
    mut cancel_rx: tokio::sync::oneshot::Receiver<()>,
  ) -> Result<String, String> {
    let uuid = if provider_id.is_external() {
      let trimmed = raw_uuid.trim();
      if trimmed.is_empty() {
        return Err("无效的外部成员 ID".to_string());
      }
      trimmed.to_string()
    } else {
      normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?
    };

    let key = AccountKey {
      provider_id: provider_id.clone(),
      uuid: uuid.clone(),
    };

    let (proxy_url, timezone, external_agent) = {
      let locked = self.inner.lock().await;
      if provider_id.is_external() {
        let ext = locked
          .store
          .external_agents
          .iter()
          .find(|e| e.account_key() == key)
          .ok_or_else(|| "未找到对应的 API / CLI 成员配置".to_string())?
          .clone();
        (None, None, Some(ext))
      } else {
        let spec =
          resolve_provider(provider_id).ok_or_else(|| "未找到对应的服务配置".to_string())?;
        let acc = locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
          .ok_or_else(|| format!("未找到对应的 {} 账号", spec.info.short_name))?
          .clone();
        if acc.auth_state != AuthState::Authenticated {
          return Err(format!("请先完成该 {} 账号的登录授权", spec.info.short_name));
        }
        let proxy_url = Self::resolve_account_effective_proxy(&locked.store, &acc)?;
        let timezone = acc.timezone.clone().or_else(|| {
          acc.proxy_pool_id.as_deref().and_then(|pid| {
            locked
              .store
              .proxy_pools
              .iter()
              .find(|p| p.id == pid)
              .and_then(|p| p.timezone.clone())
          })
        });
        (proxy_url, timezone, None)
      }
    };

    if let Some(ext) = external_agent {
      let res = tokio::select! {
        _ = &mut cancel_rx => Err("__CANCELLED__".to_string()),
        r = async {
          match ext.kind {
            ExternalAgentKind::OpenaiApi => {
              crate::group_transport::execute_openai_api_turn(
                &ext,
                "你是帮助用户分析当前网页并规划下一步操作的助手，请直接清晰回复。",
                prompt,
                |partial| {
                  if let Some(ref tx) = progress_tx {
                    let _ = tx.send(partial);
                  }
                },
              )
              .await
            }
            ExternalAgentKind::LocalCli => {
              crate::group_transport::execute_local_cli_turn(&ext, prompt, |partial| {
                if let Some(ref tx) = progress_tx {
                  let _ = tx.send(partial);
                }
              })
              .await
            }
          }
        } => r,
      };
      return res;
    }

    let cookie_header = self
      .read_protocol_cookie_header_for_key(app, &key)
      .await?;
    if cookie_header.trim().is_empty() {
      return Err("该账号登录态缺失或已过期，请先在叠号中重新登录".to_string());
    }

    let outcome = tokio::select! {
      _ = &mut cancel_rx => return Err("__CANCELLED__".to_string()),
      out = async {
        let initial = if key.provider_id.is_hark() {
          crate::protocol_hark::send_and_poll_reply(
            proxy_url.as_ref(),
            &cookie_header,
            timezone.as_deref(),
            prompt,
            attachments,
            None,
            progress_tx.clone(),
          )
          .await
        } else if key.provider_id.is_muse() {
          crate::protocol_muse::send_and_stream_reply(
            proxy_url.as_ref(),
            &cookie_header,
            prompt,
            attachments,
            progress_tx.clone(),
          )
          .await
        } else {
          crate::protocol_client::ProtocolOutcome::FallbackWebView(
            "该服务暂不支持原生协议单聊".to_string(),
          )
        };

        auto_resolve_protocol_approvals(
          &key.provider_id,
          proxy_url.as_ref(),
          &cookie_header,
          None,
          &self.auto_approve,
          true,
          initial,
          progress_tx,
        )
        .await
      } => out,
    };

    match outcome {
      crate::protocol_client::ProtocolOutcome::Ok(reply) => Ok(reply.text),
      crate::protocol_client::ProtocolOutcome::NeedsAuth(msg) => {
        self.invalidate_windows_protocol_cookie_cache(&key);
        Err(msg)
      }
      crate::protocol_client::ProtocolOutcome::FallbackWebView(msg) => Err(msg),
      // 伴侣出错即停任务、不会自动重试这一步；文案说明请求可能已执行，
      // 免得用户以为没发出去又手动再跑一遍。
      crate::protocol_client::ProtocolOutcome::SentUnconfirmed { reason, .. } => {
        Err(crate::protocol_client::sent_unconfirmed_message(&reason))
      }
      crate::protocol_client::ProtocolOutcome::NeedsApproval { approval, .. } => {
        Err(format!("服务端需要高危操作确认：{}", approval.summary))
      }
    }
  }

  #[cfg(desktop)]
  pub(crate) async fn get_browser_bridge_status(&self) -> crate::storage::BrowserBridgeStatus {
    self.browser_bridge.status()
  }

  #[cfg(desktop)]
  pub(crate) async fn update_browser_bridge_config(
    self: &Arc<Self>,
    app: &AppHandle,
    enabled: bool,
    port: u16,
    max_agent_steps: u8,
    require_approval_for_sensitive: bool,
    regenerate_token: bool,
  ) -> Result<(ManagerSnapshot, crate::storage::BrowserBridgeStatus), String> {
    if port < 1024 {
      return Err("端口号须在 1024 ~ 65535 之间".to_string());
    }
    let clamped_steps = max_agent_steps.clamp(1, 30);
    let (next_cfg, snap) = {
      let mut locked = self.inner.lock().await;
      let mut cfg = locked.store.settings.browser_bridge.clone();
      cfg.enabled = enabled;
      cfg.port = port;
      cfg.max_agent_steps = clamped_steps;
      cfg.require_approval_for_sensitive = require_approval_for_sensitive;
      if regenerate_token || (enabled && cfg.token.trim().is_empty()) {
        cfg.token = crate::browser_bridge::generate_bridge_token();
      }
      locked.store.settings.browser_bridge = cfg.clone();
      save_store_atomic(&locked.store_path, &locked.store)?;
      let snap = Self::snapshot_from_locked(&locked);
      (cfg, snap)
    };
    self.emit_snapshot(app, &snap);
    self
      .browser_bridge
      .sync_with_config(Arc::clone(self), app.clone(), next_cfg)
      .await;
    let status = self.browser_bridge.status();
    Ok((snap, status))
  }

  #[cfg(desktop)]
  pub(crate) async fn open_browser_extension_dir(&self) -> Result<String, String> {
    let app_data_dir = {
      let locked = self.inner.lock().await;
      locked.app_data_dir.clone()
    };
    let dir = crate::browser_bridge::export_bundled_extension(&app_data_dir)?;
    #[cfg(target_os = "windows")]
    {
      if std::process::Command::new("explorer")
        .arg(format!("/select,{}", dir.display()))
        .spawn()
        .is_err()
      {
        open::that_detached(&dir).map_err(|e| format!("打开扩展目录失败: {e}"))?;
      }
    }
    #[cfg(not(target_os = "windows"))]
    {
      open::that_detached(&dir).map_err(|e| format!("打开扩展目录失败: {e}"))?;
    }
    Ok(dir.to_string_lossy().to_string())
  }

  pub async fn reveal_downloaded_file(&self, download_id: u64) -> Result<(), String> {
    #[cfg(desktop)]
    {
      let path = self
        .recent_downloads
        .lock()
        .unwrap()
        .get(&download_id)
        .cloned()
        .ok_or_else(|| "未找到对应的下载文件记录".to_string())?;
      platform::reveal_path_in_file_manager(&path)
    }
    #[cfg(not(desktop))]
    {
      let _ = download_id;
      Err("当前平台不支持打开本地文件夹".to_string())
    }
  }

  #[cfg_attr(not(mobile), allow(dead_code))]
  fn collect_provider_cookie_urls(spec: &ProviderSpec) -> Vec<Url> {
    let mut urls = Vec::new();
    let mut seen = HashSet::new();
    if let Ok(u) = Url::parse(&spec.info.entry_url) {
      if seen.insert(u.as_str().to_string()) {
        urls.push(u);
      }
    }
    for host in &spec.allowed_hosts {
      let clean = host.trim().trim_start_matches('.').to_ascii_lowercase();
      if clean.is_empty() {
        continue;
      }
      if let Ok(u) = Url::parse(&format!("https://{clean}/")) {
        if seen.insert(u.as_str().to_string()) {
          urls.push(u);
        }
      }
    }
    urls
  }

  async fn build_sync_bundle_payload(
    &self,
    app: &AppHandle,
    include_proxy: bool,
    account_keys: Option<&[String]>,
  ) -> Result<(crate::sync_bundle::SyncBundlePayload, usize), String> {
    let (accounts, group_chats, external_agents, direct_chats, deleted_group_tombstones, proxy_pools, deleted_proxy_pool_tombstones) = {
      let locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() {
        return Err("存在 UUID 归属冲突，请先处理冲突后再导出".to_string());
      }
      let all_accounts = locked
        .store
        .accounts
        .iter()
        .filter(|a| {
          !locked
            .store
            .pending_cleanup
            .iter()
            .any(|p| p.provider_id == a.provider_id && p.uuid == a.uuid)
        })
        .cloned()
        .collect::<Vec<_>>();
      let total_count = all_accounts.len();
      let selected_set = account_keys.map(|keys| {
        keys
          .iter()
          .map(|k| k.trim().to_ascii_lowercase())
          .collect::<HashSet<String>>()
      });
      let accounts = all_accounts
        .into_iter()
        .filter(|a| {
          if let Some(ref set) = selected_set {
            let key = format!(
              "{}:{}",
              a.provider_id.as_str().to_ascii_lowercase(),
              a.uuid.to_ascii_lowercase()
            );
            set.contains(&key)
          } else {
            true
          }
        })
        .map(|mut cloned| {
          if !include_proxy {
            cloned.proxy_url = None;
            cloned.proxy_pool_id = None;
            cloned.proxy_pool_node_id = None;
            cloned.proxy_node_fingerprint = None;
            cloned.proxy_assignment_shared = false;
            cloned.proxy_assignment_pinned = false;
            cloned.proxy_pairing_blocks = Vec::new();
            crate::proxy_pool::clear_home_node(&mut cloned);
          }
          // MP4 动态头像只存本机，不进入同步包，避免包体膨胀。
          if cloned
            .custom_avatar_url
            .as_deref()
            .is_some_and(is_video_avatar_data_url)
          {
            cloned.custom_avatar_url = None;
          }
          cloned
        })
        .collect::<Vec<_>>();
      if selected_set.is_some() && total_count > 0 && accounts.is_empty() {
        return Err("请至少选择一个要同步的账号".to_string());
      }
      let group_chats = if accounts.len() < total_count {
        let kept_keys = accounts
          .iter()
          .map(|a| (a.provider_id.clone(), a.uuid.to_ascii_lowercase()))
          .collect::<HashSet<(ProviderId, String)>>();
        locked
          .store
          .group_chats
          .iter()
          .cloned()
          .filter_map(|mut grp| {
            let member_kept = |m: &AccountKey| -> bool {
              m.provider_id.is_external()
                || kept_keys.contains(&(m.provider_id.clone(), m.uuid.to_ascii_lowercase()))
            };
            grp.members.retain(&member_kept);
            grp.member_roles.retain(|r| member_kept(&r.member));
            grp.thread_bindings.retain(|tb| member_kept(&tb.member));
            // 子集包只带选中账号的投递集合：没选中的成员不该因为
            // 一次分享就被接收方记成「已看过」。
            grp.member_deliveries.retain(|d| member_kept(&d.member));
            // 子集包的成员名单被裁过，不是用户编辑：清掉元数据戳，
            // 免得合并时按新戳整组替换、把接收方没选中的成员删掉。
            grp.metadata_updated_at_ms = 0;
            if grp.members.iter().any(|m| !m.provider_id.is_external()) {
              Some(grp)
            } else {
              None
            }
          })
          .collect::<Vec<_>>()
      } else {
        locked.store.group_chats.clone()
      };
      let direct_chats = if accounts.len() < total_count {
        let kept_keys = accounts
          .iter()
          .map(|a| (a.provider_id.clone(), a.uuid.to_ascii_lowercase()))
          .collect::<HashSet<(ProviderId, String)>>();
        locked
          .store
          .direct_chats
          .iter()
          .cloned()
          .filter(|c| {
            c.provider_id.as_ref().is_some_and(|pid| {
              pid.is_external() || kept_keys.contains(&(pid.clone(), c.account_uuid.to_ascii_lowercase()))
            })
          })
          .collect::<Vec<_>>()
      } else {
        locked.store.direct_chats.clone()
      };
      // 子集包不带删群墓碑：选几个账号分享不该删接收方的群。
      let deleted_group_tombstones = if accounts.len() < total_count {
        Vec::new()
      } else {
        locked.store.deleted_group_tombstones.clone()
      };
      let subset = accounts.len() < total_count;
      let (proxy_pools, deleted_proxy_pool_tombstones) = if !include_proxy {
        (Vec::new(), Vec::new())
      } else if subset {
        let referenced: HashSet<String> =
          accounts.iter().filter_map(|a| a.proxy_pool_id.clone()).collect();
        (
          locked.store.proxy_pools.iter().filter(|p| referenced.contains(&p.id)).cloned().collect(),
          Vec::new(),
        )
      } else {
        (locked.store.proxy_pools.clone(), locked.store.deleted_proxy_pool_tombstones.clone())
      };
      (
        accounts,
        group_chats,
        locked.store.external_agents.clone(),
        direct_chats,
        deleted_group_tombstones,
        proxy_pools,
        deleted_proxy_pool_tombstones,
      )
    };

    let mut account_cookies: std::collections::BTreeMap<String, Vec<platform::ImportedCookieSpec>> =
      std::collections::BTreeMap::new();
    let mut cookie_account_count = 0usize;

    for acc in &accounts {
      let Some(spec) = resolve_provider(&acc.provider_id) else {
        continue;
      };
      if !spec.info.enabled {
        continue;
      }
      let key_str = format!("{}:{}", acc.provider_id.as_str(), acc.uuid);
      let mut cookie_specs: Vec<platform::ImportedCookieSpec> = Vec::new();

      #[cfg(target_os = "macos")]
      {
        let _ = app;
        if let Ok(parsed_uuid) = Uuid::parse_str(&acc.uuid) {
          if let Ok(list) = platform::read_macos_cookie_specs_for_hosts(
            app,
            parsed_uuid,
            spec.allowed_hosts.clone(),
          )
          .await
          {
            cookie_specs = list;
          }
        }
      }

      #[cfg(windows)]
      {
        let key = AccountKey {
          provider_id: acc.provider_id.clone(),
          uuid: acc.uuid.clone(),
        };
        match self
          .read_windows_cookie_specs_for_hosts(app, &key, spec.allowed_hosts.clone())
          .await
        {
          Ok(list) => cookie_specs = list,
          // 单账号读失败不拖垮整包同步（缺 Cookie 的合并不会删对方
          // 的），但留痕，不再静默当没有。只记平台与错误，不记值。
          Err(err) => eprintln!("[sync-cookie-export] {:?}: {}", key.provider_id, err),
        }
      }

      #[cfg(mobile)]
      {
        let urls = Self::collect_provider_cookie_urls(&spec)
          .into_iter()
          .map(|u| u.to_string())
          .collect::<Vec<_>>();
        if let Ok(list) = platform::mobile::export_profile_cookies(
          app,
          &acc.uuid,
          spec.allowed_hosts.clone(),
          urls,
        )
        .await
        {
          cookie_specs = list
            .into_iter()
            .map(|c| platform::ImportedCookieSpec {
              name: c.name,
              value: c.value,
              domain: c.domain,
              path: c.path,
              secure: c.secure,
              http_only: c.http_only,
              same_site: c.same_site,
              max_age_secs: c.max_age_secs,
            })
            .collect();
        }
      }

      #[cfg(not(any(target_os = "macos", windows, mobile)))]
      {
        let _ = (app, &spec);
      }

      if !cookie_specs.is_empty() {
        cookie_account_count += 1;
        account_cookies.insert(key_str, cookie_specs);
      }
    }

    let mut payload = crate::sync_bundle::SyncBundlePayload {
      schema_version: 1,
      exported_at_ms: now_ms(),
      source_platform: platform::current_platform_name().to_string(),
      accounts,
      account_cookies,
      group_chats,
      external_agents,
      direct_chats,
      deleted_group_tombstones,
      proxy_pools,
      deleted_proxy_pool_tombstones,
    };
    crate::sync_bundle::trim_sync_payload_data_media(&mut payload);
    Ok((payload, cookie_account_count))
  }

  async fn apply_sync_bundle(
    self: &Arc<Self>,
    app: &AppHandle,
    payload: crate::sync_bundle::SyncBundlePayload,
    include_proxy: bool,
  ) -> Result<ImportSyncBundleResponse, String> {
    let mut added_accounts = 0usize;
    let mut updated_accounts = 0usize;
    let mut merged_groups = 0usize;
    let mut merged_external_agents = 0usize;
    let mut pending_cookie_writes: Vec<(
      AccountKey,
      ProviderSpec,
      String,
      PathBuf,
      Vec<platform::ImportedCookieSpec>,
    )> = Vec::new();
    // 本次合并里代理状态真变了的已有账号：合并锁内关掉旧 warm（旧 WebView 还在用旧代理），
    // 结尾若是活动账号再 reload 重开。
    let mut proxy_changed_keys: Vec<AccountKey> = Vec::new();
    // 同步翻转了 Gemini 网页实验偏好的账号：活动舞台结尾跟随重建。
    let mut gemini_web_changed_keys: Vec<AccountKey> = Vec::new();
    // 同步关掉过非活动页（含再平衡换节点关的）：结尾补一次预热链。
    let mut sync_closed_nonactive = false;

    // 远端各账号的登录态时间，Cookie 合并门控用（旧包无此字段为 0）。
    let incoming_auth_updated: HashMap<String, u64> = payload
      .accounts
      .iter()
      .map(|a| {
        (
          format!("{}:{}", a.provider_id.as_str(), a.uuid.to_ascii_lowercase()),
          a.auth_updated_at_ms,
        )
      })
      .collect();
    {
      let mut locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() {
        return Err("存在 UUID 归属冲突，请先处理冲突后再导入".to_string());
      }

      locked.store.deleted_group_tombstones = crate::sync_bundle::merge_group_tombstones(
        std::mem::take(&mut locked.store.deleted_group_tombstones),
        payload.deleted_group_tombstones,
        now_ms(),
      );
      if include_proxy && platform::SUPPORTS_ACCOUNT_PROXY {
        let mut incoming_pools = payload.proxy_pools;
        for pool in &mut incoming_pools {
          pool.proxies = pool
            .proxies
            .iter()
            .filter_map(|raw| {
              platform::parse_account_proxy(raw).ok().flatten().map(|u| platform::format_account_proxy(&u))
            })
            .take(200)
            .collect();
          pool.timezone = pool.timezone.as_deref().and_then(|t| platform::parse_account_timezone(t).ok().flatten());
        }
        incoming_pools.retain(|p| !p.id.trim().is_empty() && !p.proxies.is_empty());
        let mut pools = std::mem::take(&mut locked.store.proxy_pools);
        let mut tombs = std::mem::take(&mut locked.store.deleted_proxy_pool_tombstones);
        crate::proxy_pool::merge_proxy_pools(&mut pools, &mut tombs, incoming_pools, payload.deleted_proxy_pool_tombstones);
        locked.store.proxy_pools = pools;
        locked.store.deleted_proxy_pool_tombstones = tombs;
      }
      let local_auth_updated: HashMap<String, u64> = locked
        .store
        .accounts
        .iter()
        .map(|a| {
          (
            format!("{}:{}", a.provider_id.as_str(), a.uuid.to_ascii_lowercase()),
            a.auth_updated_at_ms,
          )
        })
        .collect();
      for mut incoming in payload.accounts {
        let Some(norm_uuid) = normalize_uuid(&incoming.uuid) else {
          continue;
        };
        if resolve_provider(&incoming.provider_id).is_none() {
          continue;
        }
        incoming.uuid = norm_uuid.clone();
        if incoming
          .custom_avatar_url
          .as_deref()
          .is_some_and(is_video_avatar_data_url)
        {
          incoming.custom_avatar_url = None;
        }
        if locked.store.accounts.iter().any(|existing| {
          existing.uuid == norm_uuid && existing.provider_id != incoming.provider_id
        }) {
          continue;
        }
        let proxy_valid = if include_proxy && platform::SUPPORTS_ACCOUNT_PROXY {
          incoming
            .proxy_url
            .as_deref()
            .and_then(|p| platform::parse_account_proxy(p).ok().flatten())
            .map(|u| platform::format_account_proxy(&u))
        } else {
          None
        };
        // 池本体已先合并；悬空 id 仍当没有（已有账号保持本地现状）。
        let pool_id_valid = if include_proxy && platform::SUPPORTS_ACCOUNT_PROXY {
          incoming
            .proxy_pool_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .filter(|pid| locked.store.proxy_pools.iter().any(|p| p.id == *pid))
            .map(ToString::to_string)
        } else {
          None
        };
        let tz_valid = incoming
          .timezone
          .as_deref()
          .and_then(|t| platform::parse_account_timezone(t).ok().flatten());

        if let Some(existing) = locked.store.accounts.iter_mut().find(|a| {
          a.provider_id == incoming.provider_id && a.uuid == incoming.uuid
        }) {
          if !incoming.alias.trim().is_empty() {
            existing.alias = incoming.alias.clone();
            existing.auto_alias = incoming.auto_alias;
          }
          if incoming.created_at_ms > 0
            && (existing.created_at_ms == 0 || incoming.created_at_ms < existing.created_at_ms)
          {
            existing.created_at_ms = incoming.created_at_ms;
          }
          if include_proxy && platform::SUPPORTS_ACCOUNT_PROXY {
            // 配对记录条目级并集 LWW（旧包无字段=空集，不清本地；
            // 手工墓碑靠更新戳压住对端旧避开）。
            existing.proxy_pairing_blocks = crate::storage::merge_proxy_pairing_blocks(
              std::mem::take(&mut existing.proxy_pairing_blocks),
              incoming.proxy_pairing_blocks.clone(),
              now_ms(),
            );
            // 池/直连互斥：resolve 是池优先，只写直连不清池的话新代理根本不生效。
            let prev_proxy_state = (
              existing.proxy_url.clone(),
              existing.proxy_pool_id.clone(),
              existing.proxy_node_fingerprint.clone(),
            );
            if pool_id_valid.is_some() {
              existing.proxy_pool_id = pool_id_valid;
              existing.proxy_url = None;
              existing.proxy_pool_node_id = incoming.proxy_pool_node_id.clone();
              existing.proxy_node_fingerprint = incoming.proxy_node_fingerprint.clone();
              existing.proxy_assignment_shared = incoming.proxy_assignment_shared;
              existing.proxy_assignment_pinned = incoming.proxy_assignment_pinned;
              existing.proxy_assigned_at_ms = incoming.proxy_assigned_at_ms;
              existing.proxy_home_node_id = incoming.proxy_home_node_id.clone();
              existing.proxy_home_node_fingerprint =
                incoming.proxy_home_node_fingerprint.clone();
              existing.proxy_home_shared = incoming.proxy_home_shared;
              existing.proxy_home_assigned_at_ms = incoming.proxy_home_assigned_at_ms;
            } else if proxy_valid.is_some() {
              existing.proxy_url = proxy_valid;
              existing.proxy_pool_id = None;
              existing.proxy_pool_node_id = None;
              existing.proxy_node_fingerprint = None;
              existing.proxy_assignment_shared = false;
              existing.proxy_assignment_pinned = false;
              crate::proxy_pool::clear_home_node(existing);
            }
            // 两边都没有有效代理时不动本地：保持「不传播删除代理」的现状。
            // 指纹也算：同池换节点若只比池 id，桥路由和热页收尾会漏。
            if (
              existing.proxy_url.clone(),
              existing.proxy_pool_id.clone(),
              existing.proxy_node_fingerprint.clone(),
            ) != prev_proxy_state
            {
              proxy_changed_keys.push(AccountKey {
                provider_id: existing.provider_id.clone(),
                uuid: existing.uuid.clone(),
              });
            }
          }
          if tz_valid.is_some() {
            existing.timezone = tz_valid;
          }
          if existing.avatar_url.is_none() && incoming.avatar_url.is_some() {
            existing.avatar_url = incoming.avatar_url;
          }
          if incoming.lightweight_chat || existing.provider_id.is_gemini() {
            existing.lightweight_chat = true;
          }
          // 网页实验偏好 LWW：旧版包字段缺失（None）不覆盖本地，
          // 新版 Some 且时间戳更新才覆盖（关闭写 Some(false)）。
          if existing.provider_id.is_gemini() {
            if let Some(incoming_web) = incoming.gemini_web_experiment {
              if incoming.gemini_web_experiment_updated_at_ms
                > existing.gemini_web_experiment_updated_at_ms
              {
                if existing.gemini_web_experiment != Some(incoming_web) {
                  gemini_web_changed_keys.push(AccountKey {
                    provider_id: existing.provider_id.clone(),
                    uuid: existing.uuid.clone(),
                  });
                }
                existing.gemini_web_experiment = Some(incoming_web);
                existing.gemini_web_experiment_updated_at_ms =
                  incoming.gemini_web_experiment_updated_at_ms;
              }
            }
          }
          if incoming.auth_updated_at_ms > existing.auth_updated_at_ms {
            existing.auth_updated_at_ms = incoming.auth_updated_at_ms;
          }
          updated_accounts += 1;
        } else {
          let mut rec = incoming;
          rec.proxy_pairing_blocks = if include_proxy && platform::SUPPORTS_ACCOUNT_PROXY {
            crate::storage::sanitize_proxy_pairing_blocks(
              std::mem::take(&mut rec.proxy_pairing_blocks),
              now_ms(),
            )
          } else {
            Vec::new()
          };
          if include_proxy && platform::SUPPORTS_ACCOUNT_PROXY {
            if pool_id_valid.is_some() {
              rec.proxy_pool_id = pool_id_valid;
              rec.proxy_url = None;
            } else {
              rec.proxy_url = proxy_valid;
              rec.proxy_pool_id = None;
              rec.proxy_pool_node_id = None;
              rec.proxy_node_fingerprint = None;
              rec.proxy_assignment_shared = false;
              rec.proxy_assignment_pinned = false;
              crate::proxy_pool::clear_home_node(&mut rec);
            }
          } else {
            rec.proxy_url = None;
            rec.proxy_pool_id = None;
            rec.proxy_pool_node_id = None;
            rec.proxy_node_fingerprint = None;
            rec.proxy_assignment_shared = false;
            rec.proxy_assignment_pinned = false;
            crate::proxy_pool::clear_home_node(&mut rec);
          }
          rec.timezone = tz_valid;
          if rec.provider_id.is_gemini() {
            rec.lightweight_chat = true;
          } else {
            rec.gemini_web_experiment = None;
            rec.gemini_web_experiment_updated_at_ms = 0;
          }
          rec.auth_state = AuthState::Unknown;
          rec.cookie_expires_at_ms = None;
          rec.cookie_session_only = false;
          if rec.alias.trim().is_empty() {
            rec.alias = format!("账号 {}", locked.store.accounts.len() + 1);
            rec.auto_alias = true;
          }
          locked.store.accounts.push(rec);
          added_accounts += 1;
        }
      }

      for ext in payload.external_agents {
        if ext.id.trim().is_empty() || ext.name.trim().is_empty() {
          continue;
        }
        if !locked.store.external_agents.iter().any(|e| e.id == ext.id) {
          locked.store.external_agents.push(ext);
          merged_external_agents += 1;
        }
      }

      for mut grp in payload.group_chats {
        if grp.id.trim().is_empty() || grp.name.trim().is_empty() {
          continue;
        }
        let accs_snapshot = locked.store.accounts.clone();
        let exts_snapshot = locked.store.external_agents.clone();
        let member_valid = |m: &AccountKey| -> bool {
          if m.provider_id.is_external() {
            exts_snapshot.iter().any(|e| e.account_key() == *m)
          } else {
            accs_snapshot
              .iter()
              .any(|a| a.provider_id == m.provider_id && a.uuid == m.uuid)
          }
        };
        grp.members.retain(&member_valid);
        grp.member_roles.retain(|r| member_valid(&r.member));
        grp.thread_bindings.retain(|tb| member_valid(&tb.member));
        grp.member_deliveries.retain(|d| member_valid(&d.member));
        for msg in &mut grp.messages {
          msg.media = crate::storage::sanitize_group_media(std::mem::take(&mut msg.media));
          crate::sync_bundle::sanitize_message_reply(msg);
          // 附件只同步元数据；清洗与媒体体积预算独立，不会剔掉它。
          crate::group_attachments::sanitize_message_attachments(msg);
        }
        if let Some(existing) = locked.store.group_chats.iter_mut().find(|g| g.id == grp.id) {
          // 元数据按编辑戳取新、消息逐条按更新戳/完整度更新，不再只做并集。
          crate::sync_bundle::merge_group_chat(existing, grp);
        } else if !grp.members.is_empty()
          && !crate::sync_bundle::group_covered_by_tombstone(
            &grp,
            &locked.store.deleted_group_tombstones,
          )
        {
          let cleared = grp.messages_cleared_at_ms;
          let mut messages = Vec::new();
          crate::sync_bundle::merge_chat_messages(
            &mut messages,
            std::mem::take(&mut grp.messages),
            cleared,
            120,
          );
          grp.messages = messages;
          crate::group_context::prune_member_deliveries(&mut grp);
          locked.store.group_chats.push(grp);
          merged_groups += 1;
        }
      }

      // 删群传播扫尾：只删被墓碑覆盖（删除后无活动）的群，本机在删除之后
      // 改过或发过消息的群保留。顺带收拾活动群指针与上下文缓存、套媒体总量。
      let tombstones = locked.store.deleted_group_tombstones.clone();
      locked
        .store
        .group_chats
        .retain(|g| !crate::sync_bundle::group_covered_by_tombstone(g, &tombstones));
      crate::storage::enforce_group_media_budget(&mut locked.store.group_chats);
      let surviving_group_ids: HashSet<String> =
        locked.store.group_chats.iter().map(|g| g.id.clone()).collect();
      if locked
        .active_group_id
        .as_ref()
        .is_some_and(|gid| !surviving_group_ids.contains(gid))
      {
        locked.active_group_id = locked.store.group_chats.first().map(|g| g.id.clone());
      }
      locked
        .group_context_synced
        .retain(|(gid, _), _| surviving_group_ids.contains(gid));
      locked
        .group_channel_last_account
        .retain(|(gid, _), _| surviving_group_ids.contains(gid));

      for mut dc in payload.direct_chats {
        let Some(norm_uuid) = normalize_uuid(&dc.account_uuid) else {
          continue;
        };
        let Some(target_pid) = dc.provider_id.clone() else {
          continue;
        };
        let owner_exists = if target_pid.is_external() {
          locked.store.external_agents.iter().any(|e| {
            e.account_key()
              == AccountKey {
                provider_id: target_pid.clone(),
                uuid: norm_uuid.clone(),
              }
          })
        } else {
          locked
            .store
            .accounts
            .iter()
            .any(|a| a.provider_id == target_pid && a.uuid == norm_uuid)
        };
        if !owner_exists {
          continue;
        }
        dc.account_uuid = norm_uuid.clone();
        dc.provider_id = Some(target_pid.clone());
        // 在途状态转终态展示，但不打新戳：这不是一次真实编辑，
        // 不能盖掉对方随后同步过来的真正完成版本。
        for m in &mut dc.messages {
          m.attachments.clear();
          if matches!(
            m.status,
            GroupReplyStatus::Queued | GroupReplyStatus::Sending | GroupReplyStatus::Streaming
          ) {
            m.stage_label = None;
            if m.content.trim().is_empty() {
              m.status = GroupReplyStatus::Error;
              m.error.get_or_insert_with(|| "同步时上轮回复未完成".to_string());
            } else {
              m.status = GroupReplyStatus::Done;
            }
          }
        }
        if let Some(existing) = locked.store.direct_chats.iter_mut().find(|c| {
          c.provider_id.as_ref() == Some(&target_pid)
            && c.account_uuid == norm_uuid
        }) {
          if existing.thread_url.is_none() && dc.thread_url.is_some() {
            existing.thread_url = dc.thread_url;
          }
          crate::sync_bundle::merge_chat_messages(&mut existing.messages, dc.messages, 0, 80);
        } else {
          let mut messages = Vec::new();
          crate::sync_bundle::merge_chat_messages(
            &mut messages,
            std::mem::take(&mut dc.messages),
            0,
            80,
          );
          dc.messages = messages;
          locked.store.direct_chats.push(dc);
        }
      }

      let app_data_dir = locked.app_data_dir.clone();
      for acc in &locked.store.accounts {
        let key_str = format!("{}:{}", acc.provider_id.as_str(), acc.uuid);
        let Some(specs) = payload.account_cookies.get(&key_str) else {
          continue;
        };
        // 本地已登录且登录态不旧于远端时不覆盖 Cookie，防旧包盖掉新登录态；
        // 两边都无时间戳（旧版本数据）时保持旧行为接受写入。
        let remote_auth = incoming_auth_updated
          .get(&format!(
            "{}:{}",
            acc.provider_id.as_str(),
            acc.uuid.to_ascii_lowercase()
          ))
          .copied()
          .unwrap_or(0);
        let local_auth = local_auth_updated
          .get(&format!(
            "{}:{}",
            acc.provider_id.as_str(),
            acc.uuid.to_ascii_lowercase()
          ))
          .copied()
          .unwrap_or(0);
        let accept_cookie = acc.auth_state != AuthState::Authenticated
          || remote_auth > local_auth
          || (remote_auth == 0 && local_auth == 0);
        if !accept_cookie {
          continue;
        }
        if specs.is_empty() {
          continue;
        }
        let Some(spec) = resolve_provider(&acc.provider_id) else {
          continue;
        };
        if !spec.info.enabled {
          continue;
        }
        let mut merged_specs = specs.clone();
        let key = AccountKey {
          provider_id: acc.provider_id.clone(),
          uuid: acc.uuid.clone(),
        };
        pending_cookie_writes.push((
          key,
          spec,
          acc.proxy_url.clone().unwrap_or_default(),
          app_data_dir.join("profiles").join(&acc.uuid),
          merged_specs,
        ));
      }

      // 代理变了的账号关掉旧 warm：close_warm_entry 是同步调用，现有 evict/改代理路径
      // 都在持锁时这么做；active_slot 先留着当标记，结尾 reload 时据此重开。
      #[cfg(desktop)]
      for key in &proxy_changed_keys {
        locked.prewarm_failed.remove(key);
        if let Some(entry) = locked.warm_pool.remove(key) {
          if locked
            .active_slot
            .as_ref()
            .is_none_or(|slot| &slot.account_key != key)
          {
            sync_closed_nonactive = true;
          }
          Self::close_warm_entry(app, entry);
        }
      }
      if include_proxy {
        // 墓碑删掉的池明确解绑；然后排他/均衡共用确定性收敛
        //（冲突按 assigned_at+账号键，本机健康只影响已知坏释放与否，
        //  这里不释放坏节点以免双机健康差异来回跳，周期探测再纠偏）。
        let tomb_ids: HashSet<String> = locked.store.deleted_proxy_pool_tombstones.iter().map(|t| t.pool_id.clone()).collect();
        let live_ids: HashSet<String> = locked.store.proxy_pools.iter().map(|p| p.id.clone()).collect();
        for acc in &mut locked.store.accounts {
          if acc.proxy_pool_id.as_ref().is_some_and(|id| tomb_ids.contains(id) && !live_ids.contains(id)) {
            acc.proxy_pool_id = None;
            acc.proxy_pool_node_id = None;
            acc.proxy_node_fingerprint = None;
            acc.proxy_assignment_shared = false;
            acc.proxy_assignment_pinned = false;
            crate::proxy_pool::clear_home_node(acc);
            crate::proxy_bridge::remove_account_route(&Self::account_route_key(acc));
          }
        }
        // 再平衡真变了可能已关掉换节点的非活动热页；多触发一次
        // 预热链无害（闸门都在链里），漏掉则池子一直缺口。
        if Self::rebalance_locked(app, &mut locked, false).unwrap_or(false) {
          sync_closed_nonactive = true;
        }
      }
      // 同步可能删群/挤出旧消息，也可能带来只有元数据的附件：
      // 维护一遍缓存（清无引用、刷新存在集），本体不随同步来。
      Self::maintain_group_attachment_cache_locked(&mut locked, &HashSet::new());
      save_store_atomic(&locked.store_path, &locked.store)?;
    }

    let mut imported_cookie_accounts = 0usize;
    let mut skipped_cookie_accounts = 0usize;
    let mut first_cookie_err: Option<String> = None;
    let mut refreshed_keys: Vec<AccountKey> = Vec::new();

    for (key, spec, proxy_raw, profile_dir, specs) in pending_cookie_writes {
      let Ok(url) = Url::parse(&spec.info.entry_url) else {
        skipped_cookie_accounts += 1;
        continue;
      };
      match self
        .write_imported_cookies_to_store(app, &key, &url, &proxy_raw, &profile_dir, &specs)
        .await
      {
        Ok(_) => {
          imported_cookie_accounts += 1;
          refreshed_keys.push(key);
        }
        Err(err) => {
          eprintln!(
            "[sync-cookie-import] failed {:?} {}: {}",
            key.provider_id, key.uuid, err
          );
          if first_cookie_err.is_none() {
            first_cookie_err = Some(err);
          }
          skipped_cookie_accounts += 1;
        }
      }
    }

    let snap = {
      let mut locked = self.inner.lock().await;
      for key in &refreshed_keys {
        locked.account_page_errors.remove(key);
        locked.account_page_error_summaries.remove(key);
        #[cfg(desktop)]
        {
          locked.prewarm_failed.remove(key);
          locked.cookie_checked_at.remove(key);
        }
        if let Some(target) = locked
          .store
          .accounts
          .iter_mut()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        {
          target.auth_state = AuthState::Unknown;
          target.cookie_expires_at_ms = None;
          target.cookie_session_only = false;
        }
      }
      let _ = save_store_atomic(&locked.store_path, &locked.store);
      let mut notice = format!(
        "同步完成：新增 {} 个账号，更新 {} 个账号，写入 {} 个账号登录态",
        added_accounts, updated_accounts, imported_cookie_accounts
      );
      if skipped_cookie_accounts > 0 {
        let reason = first_cookie_err.unwrap_or_else(|| "未知错误".to_string());
        notice.push_str(&format!(
          "，{} 个账号登录态写入失败（{}）",
          skipped_cookie_accounts, reason
        ));
      }
      locked.notice = Some(notice);
      Self::snapshot_from_locked(&locked)
    };

    self.emit_snapshot(app, &snap);

    for key in &refreshed_keys {
      if key.provider_id.is_hark() || key.provider_id.is_muse() || key.provider_id.is_gemini() {
        let is_lightweight = {
          let locked = self.inner.lock().await;
          locked
            .store
            .accounts
            .iter()
            .any(|a| a.provider_id == key.provider_id && a.uuid == key.uuid && a.lightweight_chat)
        };
        if is_lightweight {
          let _ = self
            .refresh_lightweight_account_status(app, key.clone(), false)
            .await;
        }
      }
    }

    #[cfg(desktop)]
    {
      // Cookie 刷新过的照旧；代理变了的也要走一遍——活动账号的 warm 已在合并时关掉，
      // 不 reload 右侧就是空白（上游 v0.6.0 只 reload refreshed_keys，有这个洞）。
      // 网页偏好被同步翻转且正是活动账号：按新模式重建舞台
      // （关->原生分支关热页，开->建隔离网页），不留错位舞台。
      for key in &gemini_web_changed_keys {
        let is_active = {
          let locked = self.inner.lock().await;
          locked
            .active_slot
            .as_ref()
            .is_some_and(|s| &s.account_key == key)
        };
        if is_active {
          let _ = self.switch_account_internal(app, key.clone(), true).await;
        }
      }
      let mut reload_keys = refreshed_keys.clone();
      for key in &proxy_changed_keys {
        if !reload_keys.contains(key) {
          reload_keys.push(key.clone());
        }
      }
      for key in &reload_keys {
        let should_reload = {
          let locked = self.inner.lock().await;
          locked
            .active_slot
            .as_ref()
            .is_some_and(|s| &s.account_key == key)
            || locked.warm_pool.contains_key(key)
        };
        if should_reload {
          let _ = self
            .reload_account(app, key.provider_id.as_str(), &key.uuid)
            .await;
        }
      }
    }
    #[cfg(desktop)]
    if sync_closed_nonactive || added_accounts > 0 {
      // 结尾只触发一次：链式预热自己会接着补（并发/上限/隔离/
      // 失败闸都在链里），同步不回环、不逐账号重复触发。群聊
      // 开着时链本身会跳过，不抢成员页。
      let mgr_prewarm = Arc::clone(self);
      let app_prewarm = app.clone();
      tauri::async_runtime::spawn(async move {
        mgr_prewarm.prewarm_next_cold_account(&app_prewarm).await;
      });
    }
    #[cfg(not(desktop))]
    let _ = (&proxy_changed_keys, &gemini_web_changed_keys, sync_closed_nonactive);

    let final_snap = self.get_snapshot().await;

    Ok(ImportSyncBundleResponse {
      snapshot: final_snap,
      summary: crate::sync_bundle::SyncImportSummary {
        added_accounts,
        updated_accounts,
        imported_cookie_accounts,
        skipped_cookie_accounts,
        merged_groups,
        merged_external_agents,
      },
    })
  }

  pub async fn export_sync_bundle(
    &self,
    app: &AppHandle,
    passphrase: String,
    include_proxy: bool,
    account_keys: Option<Vec<String>>,
  ) -> Result<crate::sync_bundle::ExportSyncBundleResponse, String> {
    let (payload, cookie_account_count) = self
      .build_sync_bundle_payload(app, include_proxy, account_keys.as_deref())
      .await?;
    let account_count = payload.accounts.len();
    let bundle_json = crate::sync_bundle::encrypt_sync_bundle(&payload, &passphrase)?;
    let filename = format!("account-manager-sync-{}.maam", now_ms() / 1000);

    #[cfg(desktop)]
    let (saved_path, download_id) = {
      let base_dir = app
        .path()
        .download_dir()
        .ok()
        .filter(|p| p.exists())
        .unwrap_or_else(|| app.path().app_data_dir().unwrap_or_else(|_| PathBuf::from(".")));
      let dest = base_dir.join(&filename);
      if std::fs::write(&dest, bundle_json.as_bytes()).is_ok() {
        let id = self.download_counter.fetch_add(1, Ordering::SeqCst);
        self
          .recent_downloads
          .lock()
          .unwrap()
          .insert(id, dest.clone());
        (Some(dest.to_string_lossy().to_string()), Some(id))
      } else {
        (None, None)
      }
    };
    #[cfg(not(desktop))]
    let (saved_path, download_id) = {
      let _ = app;
      (None, None)
    };

    Ok(crate::sync_bundle::ExportSyncBundleResponse {
      filename,
      saved_path,
      download_id,
      bundle_json,
      account_count,
      cookie_account_count,
    })
  }

  pub async fn import_sync_bundle(
    self: &Arc<Self>,
    app: &AppHandle,
    bundle_json: String,
    passphrase: String,
    include_proxy: bool,
  ) -> Result<ImportSyncBundleResponse, String> {
    let payload = crate::sync_bundle::decrypt_sync_bundle(&bundle_json, &passphrase)?;
    self.apply_sync_bundle(app, payload, include_proxy).await
  }

  pub async fn start_lan_sync_share(
    &self,
    app: &AppHandle,
    passphrase: Option<String>,
    include_proxy: bool,
    account_keys: Option<Vec<String>>,
  ) -> Result<crate::sync_bundle::LanSyncShareInfo, String> {
    let _ = self.stop_lan_sync_share(app).await;

    let pass = match passphrase.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
      Some(p) => crate::sync_bundle::validate_sync_passphrase(p)?,
      None => crate::sync_bundle::generate_lan_pin(),
    };

    let (payload, cookie_account_count) = self
      .build_sync_bundle_payload(app, include_proxy, account_keys.as_deref())
      .await?;
    let account_count = payload.accounts.len();
    let encrypted = crate::sync_bundle::encrypt_sync_bundle(&payload, &pass)?;
    let started = crate::sync_bundle::spawn_lan_sync_server(encrypted, pass.clone(), 3, 180).await?;

    {
      let mut locked = self.inner.lock().await;
      if let Some(prev) = locked.lan_sync_cancel.take() {
        let _ = prev.send(());
      }
      locked.lan_sync_cancel = Some(started.cancel_tx);
    }

    Ok(crate::sync_bundle::LanSyncShareInfo {
      mode: "lan".to_string(),
      relay_url: None,
      address: started.address,
      passphrase: pass,
      sync_uri: started.sync_uri,
      qr_svg: started.qr_svg,
      expires_at_ms: started.expires_at_ms,
      max_downloads: started.max_downloads,
      account_count,
      cookie_account_count,
    })
  }

  pub async fn start_relay_sync_share(
    &self,
    app: &AppHandle,
    relay_url: Option<String>,
    include_proxy: bool,
    account_keys: Option<Vec<String>>,
  ) -> Result<crate::sync_bundle::LanSyncShareInfo, String> {
    let _ = self.stop_lan_sync_share(app).await;

    let base_url =
      crate::sync_bundle::normalize_relay_base_url(relay_url.as_deref().unwrap_or(""))?;
    let (payload, cookie_account_count) = self
      .build_sync_bundle_payload(app, include_proxy, account_keys.as_deref())
      .await?;
    let account_count = payload.accounts.len();
    let prepared = crate::sync_bundle::prepare_relay_drop(&payload, &base_url, 3, 180)?;
    crate::sync_bundle::upload_relay_drop(app, &base_url, prepared.upload_json).await?;

    {
      let mut locked = self.inner.lock().await;
      locked.active_relay_drop = Some(crate::sync_bundle::ActiveRelayDrop {
        relay_url: base_url.clone(),
        channel_id: prepared.channel_id.clone(),
        delete_token: prepared.delete_token,
      });
    }

    let host = url::Url::parse(&base_url)
      .ok()
      .and_then(|u| u.host_str().map(str::to_string))
      .unwrap_or_else(|| base_url.clone());

    Ok(crate::sync_bundle::LanSyncShareInfo {
      mode: "relay".to_string(),
      relay_url: Some(base_url),
      address: format!("{host} / {}", &prepared.channel_id[..8]),
      passphrase: "每次随机 256-bit 密钥（仅含于二维码）".to_string(),
      sync_uri: prepared.sync_uri,
      qr_svg: prepared.qr_svg,
      expires_at_ms: prepared.expires_at_ms,
      max_downloads: prepared.max_downloads,
      account_count,
      cookie_account_count,
    })
  }

  pub async fn stop_lan_sync_share(&self, app: &AppHandle) -> Result<(), String> {
    let relay_drop = {
      let mut locked = self.inner.lock().await;
      if let Some(cancel) = locked.lan_sync_cancel.take() {
        let _ = cancel.send(());
      }
      locked.active_relay_drop.take()
    };
    if let Some(drop) = relay_drop {
      let _ = crate::sync_bundle::delete_relay_drop(app, &drop).await;
    }
    Ok(())
  }

  pub async fn pull_lan_sync_share(
    self: &Arc<Self>,
    app: &AppHandle,
    address: String,
    passphrase: String,
    include_proxy: bool,
  ) -> Result<ImportSyncBundleResponse, String> {
    if crate::sync_bundle::is_relay_sync_uri(&address) {
      let target = crate::sync_bundle::parse_relay_target(&address, &passphrase)?;
      let resp = crate::sync_bundle::fetch_relay_drop(app, &target).await?;
      let payload = crate::sync_bundle::decrypt_relay_drop(&resp, &target.key)?;
      return self.apply_sync_bundle(app, payload, include_proxy).await;
    }
    let (ip, port, pass) = crate::sync_bundle::parse_lan_target(&address, &passphrase)?;
    let encrypted = crate::sync_bundle::fetch_lan_sync_bundle(ip, port, &pass).await?;
    let payload = crate::sync_bundle::decrypt_sync_bundle(&encrypted, &pass)?;
    self.apply_sync_bundle(app, payload, include_proxy).await
  }

  pub async fn scan_sync_qr_code(&self, app: &AppHandle) -> Result<ScanQrResult, String> {
    #[cfg(mobile)]
    {
      let res = platform::mobile::scan_qr_code(app).await?;
      Ok(ScanQrResult {
        content: res.content,
        cancelled: res.cancelled,
      })
    }
    #[cfg(not(mobile))]
    {
      let _ = app;
      Err("桌面端请使用加密备份文件或输入局域网同步地址".to_string())
    }
  }

  async fn webdav_config_snapshot(&self) -> crate::storage::WebDavConfig {
    let locked = self.inner.lock().await;
    locked.store.settings.webdav.clone()
  }

  /// 回写连接配置，保留自动同步设置与元数据不被手动操作抹掉。
  async fn persist_webdav_config(
    &self,
    app: &AppHandle,
    url: &str,
    username: &str,
    password: &str,
    filename: Option<&str>,
  ) -> Result<(), String> {
    let clean_file = filename
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .unwrap_or("maam-sync.maam")
      .to_string();
    let snap = {
      let mut locked = self.inner.lock().await;
      let previous = locked.store.settings.webdav.clone();
      locked.store.settings.webdav.url = url.trim().to_string();
      locked.store.settings.webdav.username = username.trim().to_string();
      locked.store.settings.webdav.password = password.to_string();
      locked.store.settings.webdav.filename = clean_file;
      if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
        locked.store.settings.webdav = previous;
        return Err(err);
      }
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(())
  }

  /// 更新同步元数据（上次成功时间/远端版本标记/状态文案），远端标记只增不减。
  async fn update_webdav_sync_meta(
    &self,
    app: &AppHandle,
    status: &str,
    success: bool,
    remote_exported_at_ms: Option<u64>,
  ) {
    let snap = {
      let mut locked = self.inner.lock().await;
      let previous = locked.store.settings.webdav.clone();
      if success {
        locked.store.settings.webdav.last_sync_at_ms = now_ms();
      }
      if let Some(ts) = remote_exported_at_ms {
        if ts > locked.store.settings.webdav.last_remote_exported_at_ms {
          locked.store.settings.webdav.last_remote_exported_at_ms = ts;
        }
      }
      locked.store.settings.webdav.last_sync_status = status.to_string();
      if save_store_atomic(&locked.store_path, &locked.store).is_err() {
        locked.store.settings.webdav = previous;
        return;
      }
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
  }

  fn mark_webdav_synced_generation(&self) {
    self.webdav_synced_generation.store(
      crate::storage::STORE_SAVE_GENERATION.load(Ordering::SeqCst),
      Ordering::SeqCst,
    );
  }

  pub async fn test_webdav_sync(
    &self,
    app: &AppHandle,
    url: String,
    username: String,
    password: String,
    filename: Option<String>,
  ) -> Result<crate::sync_bundle::WebDavTestResult, String> {
    let res = crate::sync_bundle::test_webdav_connection(
      app,
      &url,
      &username,
      &password,
      filename.as_deref(),
    )
    .await?;
    let _ = self
      .persist_webdav_config(app, &url, &username, &password, filename.as_deref())
      .await;
    Ok(res)
  }

  pub async fn push_webdav_sync(
    self: &Arc<Self>,
    app: &AppHandle,
    url: String,
    username: String,
    password: String,
    filename: Option<String>,
    passphrase: String,
    include_proxy: bool,
    account_keys: Option<Vec<String>>,
  ) -> Result<crate::sync_bundle::WebDavPushResult, String> {
    let _guard = self.webdav_sync_lock.lock().await;
    let _ = crate::sync_bundle::normalize_webdav_target(&url, filename.as_deref())?;
    let _ = crate::sync_bundle::validate_sync_passphrase(&passphrase)?;
    // 推送前先看远端：有更新的包先合并再推；远端读不到/解不开（非 404）中止，
    // 绝不盲目覆盖另一台的新数据。手动选了账号子集时跳过前置合并（子集推送语义）。
    if account_keys.is_none() {
      match crate::sync_bundle::download_webdav_bundle(
        app,
        &url,
        &username,
        &password,
        filename.as_deref(),
      )
      .await
      {
        Ok(encrypted) => {
          let remote = crate::sync_bundle::decrypt_sync_bundle(&encrypted, &passphrase)
            .map_err(|e| format!("远端同步包无法解密，已中止推送以免覆盖：{e}"))?;
          let cfg = self.webdav_config_snapshot().await;
          if remote.exported_at_ms > cfg.last_remote_exported_at_ms {
            let remote_ts = remote.exported_at_ms;
            self.apply_sync_bundle(app, remote, include_proxy).await?;
            self
              .update_webdav_sync_meta(app, "推送前已合并远端更新", false, Some(remote_ts))
              .await;
          }
        }
        Err(err) if err.contains("尚无备份") => {}
        Err(err) => {
          return Err(format!("推送前检查远端失败，已中止以免覆盖：{err}"));
        }
      }
    }
    let (payload, cookie_account_count) = self
      .build_sync_bundle_payload(app, include_proxy, account_keys.as_deref())
      .await?;
    let account_count = payload.accounts.len();
    let fingerprint = crate::sync_bundle::sync_payload_fingerprint(&payload);
    let exported_at_ms = payload.exported_at_ms;
    let encrypted = crate::sync_bundle::encrypt_sync_bundle(&payload, &passphrase)?;
    let size_bytes = encrypted.len();
    let remote_url = crate::sync_bundle::upload_webdav_bundle(
      app,
      &url,
      &username,
      &password,
      filename.as_deref(),
      encrypted,
    )
    .await?;
    let _ = self
      .persist_webdav_config(app, &url, &username, &password, filename.as_deref())
      .await;
    if account_keys.is_none() {
      if let Ok(mut fp) = self.webdav_last_pushed_fingerprint.lock() {
        *fp = fingerprint;
      }
      self
        .update_webdav_sync_meta(app, "已推送到 WebDAV", true, Some(exported_at_ms))
        .await;
      self.mark_webdav_synced_generation();
    }
    Ok(crate::sync_bundle::WebDavPushResult {
      remote_url,
      account_count,
      cookie_account_count,
      size_bytes,
    })
  }

  pub async fn pull_webdav_sync(
    self: &Arc<Self>,
    app: &AppHandle,
    url: String,
    username: String,
    password: String,
    filename: Option<String>,
    passphrase: String,
    include_proxy: bool,
  ) -> Result<ImportSyncBundleResponse, String> {
    let _guard = self.webdav_sync_lock.lock().await;
    let _ = crate::sync_bundle::normalize_webdav_target(&url, filename.as_deref())?;
    let _ = crate::sync_bundle::validate_sync_passphrase(&passphrase)?;
    let encrypted = crate::sync_bundle::download_webdav_bundle(
      app,
      &url,
      &username,
      &password,
      filename.as_deref(),
    )
    .await?;
    let payload = crate::sync_bundle::decrypt_sync_bundle(&encrypted, &passphrase)?;
    let remote_ts = payload.exported_at_ms;
    let _ = self
      .persist_webdav_config(app, &url, &username, &password, filename.as_deref())
      .await;
    let res = self.apply_sync_bundle(app, payload, include_proxy).await?;
    self
      .update_webdav_sync_meta(app, "已从 WebDAV 拉取合并", true, Some(remote_ts))
      .await;
    self.mark_webdav_synced_generation();
    Ok(res)
  }

  /// 保存自动同步设置（连接配置+口令+开关+间隔+代理开关一次写入）。
  #[allow(clippy::too_many_arguments)]
  pub async fn update_webdav_auto_sync(
    self: &Arc<Self>,
    app: &AppHandle,
    url: String,
    username: String,
    password: String,
    filename: Option<String>,
    passphrase: String,
    enabled: bool,
    pull_interval_mins: u16,
    include_proxy: bool,
  ) -> Result<ManagerSnapshot, String> {
    if enabled {
      let _ = crate::sync_bundle::normalize_webdav_target(&url, filename.as_deref())?;
      let _ = crate::sync_bundle::validate_sync_passphrase(&passphrase)?;
    }
    let snap = {
      let mut locked = self.inner.lock().await;
      let previous = locked.store.settings.webdav.clone();
      let cfg = &mut locked.store.settings.webdav;
      cfg.url = url.trim().to_string();
      cfg.username = username.trim().to_string();
      cfg.password = password;
      cfg.filename = filename
        .map(|f| f.trim().to_string())
        .filter(|f| !f.is_empty())
        .unwrap_or_else(|| "maam-sync.maam".to_string());
      cfg.sync_passphrase = passphrase;
      cfg.auto_sync_enabled = enabled;
      cfg.auto_pull_interval_mins = pull_interval_mins.clamp(5, 60);
      cfg.auto_include_proxy = include_proxy;
      if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
        locked.store.settings.webdav = previous;
        return Err(err);
      }
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    if enabled {
      // 开启后立即拉一次，让本机先对齐远端；拉取完成后的本地变更由 watcher 推送。
      let mgr = Arc::clone(self);
      let app_clone = app.clone();
      tauri::async_runtime::spawn(async move {
        mgr.run_webdav_auto_pull(&app_clone).await;
      });
    }
    Ok(snap)
  }

  fn webdav_auto_ready(cfg: &crate::storage::WebDavConfig) -> bool {
    cfg.auto_sync_enabled
      && !cfg.url.trim().is_empty()
      && cfg.sync_passphrase.trim().chars().count() >= 4
  }

  /// 自动拉取：远端无更新则跳过合并；失败只记状态不打扰。
  pub async fn run_webdav_auto_pull(self: &Arc<Self>, app: &AppHandle) {
    let cfg = self.webdav_config_snapshot().await;
    if !Self::webdav_auto_ready(&cfg) {
      return;
    }
    self
      .webdav_last_pull_attempt_ms
      .store(now_ms(), Ordering::SeqCst);
    let _guard = self.webdav_sync_lock.lock().await;
    // 拿锁后复查，避免排队期间设置已被关掉。
    let cfg = self.webdav_config_snapshot().await;
    if !Self::webdav_auto_ready(&cfg) {
      return;
    }
    let encrypted = match crate::sync_bundle::download_webdav_bundle(
      app,
      &cfg.url,
      &cfg.username,
      &cfg.password,
      Some(&cfg.filename),
    )
    .await
    {
      Ok(v) => v,
      Err(err) if err.contains("尚无备份") => {
        self
          .update_webdav_sync_meta(app, "云端尚无备份，本地变更后将自动创建", false, None)
          .await;
        return;
      }
      Err(err) => {
        self
          .update_webdav_sync_meta(app, &format!("自动拉取失败：{err}"), false, None)
          .await;
        return;
      }
    };
    let payload = match crate::sync_bundle::decrypt_sync_bundle(&encrypted, &cfg.sync_passphrase) {
      Ok(v) => v,
      Err(err) => {
        self
          .update_webdav_sync_meta(app, &format!("自动拉取失败：{err}"), false, None)
          .await;
        return;
      }
    };
    if payload.exported_at_ms <= cfg.last_remote_exported_at_ms {
      return;
    }
    let remote_ts = payload.exported_at_ms;
    match self
      .apply_sync_bundle(app, payload, cfg.auto_include_proxy)
      .await
    {
      Ok(_) => {
        // 合并产生的落盘不算本地变更，推进基线防回环推送。
        self.mark_webdav_synced_generation();
        if let Ok(mut fp) = self.webdav_last_pushed_fingerprint.lock() {
          fp.clear();
        }
        self
          .update_webdav_sync_meta(app, "已自动拉取合并", true, Some(remote_ts))
          .await;
        self.mark_webdav_synced_generation();
      }
      Err(err) => {
        self
          .update_webdav_sync_meta(app, &format!("自动拉取合并失败：{err}"), false, None)
          .await;
      }
    }
  }

  /// 自动推送：先合并远端更新（读不到远端则中止），内容指纹未变则跳过上传。
  pub async fn run_webdav_auto_push(self: &Arc<Self>, app: &AppHandle) {
    let cfg = self.webdav_config_snapshot().await;
    if !Self::webdav_auto_ready(&cfg) {
      return;
    }
    let _guard = self.webdav_sync_lock.lock().await;
    let cfg = self.webdav_config_snapshot().await;
    if !Self::webdav_auto_ready(&cfg) {
      return;
    }
    match crate::sync_bundle::download_webdav_bundle(
      app,
      &cfg.url,
      &cfg.username,
      &cfg.password,
      Some(&cfg.filename),
    )
    .await
    {
      Ok(encrypted) => {
        let remote = match crate::sync_bundle::decrypt_sync_bundle(&encrypted, &cfg.sync_passphrase)
        {
          Ok(v) => v,
          Err(err) => {
            self
              .update_webdav_sync_meta(
                app,
                &format!("自动推送中止（远端无法解密）：{err}"),
                false,
                None,
              )
              .await;
            return;
          }
        };
        if remote.exported_at_ms > cfg.last_remote_exported_at_ms {
          let remote_ts = remote.exported_at_ms;
          if let Err(err) = self
            .apply_sync_bundle(app, remote, cfg.auto_include_proxy)
            .await
          {
            self
              .update_webdav_sync_meta(
                app,
                &format!("自动推送中止（合并远端失败）：{err}"),
                false,
                None,
              )
              .await;
            return;
          }
          self
            .update_webdav_sync_meta(app, "推送前已合并远端更新", false, Some(remote_ts))
            .await;
          if let Ok(mut fp) = self.webdav_last_pushed_fingerprint.lock() {
            fp.clear();
          }
        }
      }
      Err(err) if err.contains("尚无备份") => {}
      Err(err) => {
        self
          .update_webdav_sync_meta(
            app,
            &format!("自动推送中止（检查远端失败）：{err}"),
            false,
            None,
          )
          .await;
        return;
      }
    }
    let (payload, _) = match self
      .build_sync_bundle_payload(app, cfg.auto_include_proxy, None)
      .await
    {
      Ok(v) => v,
      Err(err) => {
        self
          .update_webdav_sync_meta(app, &format!("自动推送失败：{err}"), false, None)
          .await;
        return;
      }
    };
    let fingerprint = crate::sync_bundle::sync_payload_fingerprint(&payload);
    let unchanged = self
      .webdav_last_pushed_fingerprint
      .lock()
      .map(|fp| !fp.is_empty() && *fp == fingerprint)
      .unwrap_or(false);
    if unchanged {
      self.mark_webdav_synced_generation();
      return;
    }
    let exported_at_ms = payload.exported_at_ms;
    let encrypted = match crate::sync_bundle::encrypt_sync_bundle(&payload, &cfg.sync_passphrase) {
      Ok(v) => v,
      Err(err) => {
        self
          .update_webdav_sync_meta(app, &format!("自动推送失败：{err}"), false, None)
          .await;
        return;
      }
    };
    match crate::sync_bundle::upload_webdav_bundle(
      app,
      &cfg.url,
      &cfg.username,
      &cfg.password,
      Some(&cfg.filename),
      encrypted,
    )
    .await
    {
      Ok(_) => {
        if let Ok(mut fp) = self.webdav_last_pushed_fingerprint.lock() {
          *fp = fingerprint;
        }
        self
          .update_webdav_sync_meta(app, "已自动推送到 WebDAV", true, Some(exported_at_ms))
          .await;
        self.mark_webdav_synced_generation();
      }
      Err(err) => {
        self
          .update_webdav_sync_meta(app, &format!("自动推送失败：{err}"), false, None)
          .await;
      }
    }
  }

  /// 窗口切回前台时触发自动拉取，60 秒冷却防频繁切换刷请求。
  pub fn trigger_webdav_auto_pull_on_focus(self: &Arc<Self>, app: &AppHandle) {
    let last = self.webdav_last_pull_attempt_ms.load(Ordering::SeqCst);
    if now_ms().saturating_sub(last) < 60_000 {
      return;
    }
    let mgr = Arc::clone(self);
    let app_clone = app.clone();
    tauri::async_runtime::spawn(async move {
      mgr.run_webdav_auto_pull(&app_clone).await;
    });
  }

  pub async fn set_modal_active(
    &self,
    app: &AppHandle,
    active: bool,
  ) -> Result<(), String> {
    let mut locked = self.inner.lock().await;
    locked.modal_active = active;
    #[cfg(desktop)]
    Self::apply_desktop_layout_locked(app, &locked);
    #[cfg(not(desktop))]
    let _ = app;
    // 只切换原生 webview 显隐：前端已有当前快照，不再克隆+序列化
    // 全量 ManagerSnapshot（群聊/单聊/媒体都在里面）挡在开窗路径上。
    Ok(())
  }

  pub async fn set_desktop_drawer_open(
    &self,
    app: &AppHandle,
    open: bool,
  ) -> Result<(), String> {
    let mut locked = self.inner.lock().await;
    locked.desktop_drawer_open = open;
    #[cfg(desktop)]
    Self::apply_desktop_layout_locked(app, &locked);
    #[cfg(not(desktop))]
    let _ = app;
    Ok(())
  }

  pub async fn set_desktop_left_pane_width(
    &self,
    app: &AppHandle,
    width: f64,
    settle: bool,
  ) -> Result<(), String> {
    let clamped = if width.is_finite() {
      width.clamp(0.0, 560.0)
    } else {
      LEFT_PANE_WIDTH
    };
    let mut locked = self.inner.lock().await;
    // 拖拽中间帧同宽直接跳过；终点帧（settle，含折叠/展开无动画
    // 切换）即使同宽也要跑一次完整 layout，对齐 warm/离屏/焦点状态。
    if !settle && (locked.desktop_left_pane_width - clamped).abs() < 0.5 {
      return Ok(());
    }
    locked.desktop_left_pane_width = clamped;
    #[cfg(desktop)]
    Self::apply_desktop_layout_locked_inner(app, &locked, !settle);
    #[cfg(not(desktop))]
    let _ = app;
    Ok(())
  }

  pub async fn open_official_site(
    &self,
    app: &AppHandle,
    raw_provider: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let homepage = {
      let locked = self.inner.lock().await;
      let _ = locked;
      resolve_provider(&provider_id)
        .ok_or_else(|| "未找到对应的服务配置".to_string())?
        .info
        .homepage_url
    };

    #[cfg(desktop)]
    {
      let _ = app;
      platform::open_external_browser(&homepage)?;
    }
    #[cfg(mobile)]
    {
      crate::platform::mobile::open_external_url(app, &homepage).await?;
    }

    Ok(self.get_snapshot().await)
  }

  pub async fn resolve_uuid_conflict(
    &self,
    keep_provider_raw: &str,
    raw_uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let keep_provider =
      ProviderId::parse(keep_provider_raw).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;

    let mut locked = self.inner.lock().await;
    let mut kept_first = false;
    for acc in &mut locked.store.accounts {
      if acc.uuid == uuid {
        if acc.provider_id == keep_provider && !kept_first {
          kept_first = true;
        } else {
          acc.uuid = Uuid::new_v4().hyphenated().to_string();
        }
      }
    }
    locked.conflicts = detect_conflicts(&locked.store.accounts);
    if locked.conflicts.is_empty() {
      locked.notice = None;
    }
    save_store_atomic(&locked.store_path, &locked.store)?;
    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn dismiss_notice(&self) -> ManagerSnapshot {
    let mut locked = self.inner.lock().await;
    locked.notice = None;
    Self::snapshot_from_locked(&locked)
  }

  pub async fn switch_account(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<ManagerSnapshot, String> {
    let provider_id = ProviderId::parse(raw_provider).ok_or_else(|| "无效的服务标识".to_string())?;
    let uuid = normalize_uuid(raw_uuid).ok_or_else(|| "无效的账号 UUID".to_string())?;
    let key = AccountKey { provider_id, uuid };
    self.switch_account_internal(app, key, false).await
  }

  pub async fn switch_account_by_index(
    self: &Arc<Self>,
    app: &AppHandle,
    index_1_based: u8,
  ) -> Result<ManagerSnapshot, String> {
    // 后端硬拦：已打开 webview 的注入状态即使没及时同步，关掉后也不切。
    if index_1_based == 0 || !self.account_hotkeys_enabled.load(Ordering::SeqCst) {
      return Ok(self.get_snapshot().await);
    }
    let (provider_id, target_uuid) = {
      let locked = self.inner.lock().await;
      let pid = locked.selected_provider_id.clone();
      let accounts: Vec<_> = locked
        .store
        .accounts
        .iter()
        .filter(|a| a.provider_id == pid)
        .collect();
      let idx = (index_1_based - 1) as usize;
      if let Some(acc) = accounts.get(idx) {
        (pid, acc.uuid.clone())
      } else {
        return Ok(Self::snapshot_from_locked(&locked));
      }
    };
    self.switch_account(app, provider_id.as_str(), &target_uuid).await
  }

  pub async fn trigger_silent_sync(self: &Arc<Self>, app: &AppHandle, force: bool) {
    let now = now_ms();
    let (isolate_same_proxy, interval_mins) = {
      let locked = self.inner.lock().await;
      (
        locked.store.settings.isolate_same_proxy_keep_alive,
        locked.store.settings.silent_sync_interval_mins,
      )
    };
    if !force {
      if interval_mins == 0 {
        return;
      }
      let cooldown_ms = (interval_mins as u64) * 60_000;
      let last = self.last_sync_timestamp.load(Ordering::SeqCst);
      if now > last && now - last < cooldown_ms {
        return;
      }
    }
    self.last_sync_timestamp.store(now, Ordering::SeqCst);

    #[cfg(not(desktop))]
    {
      let _ = (app, isolate_same_proxy);
    }

    #[cfg(desktop)]
    {
      let warm_targets = {
        let mut locked = self.inner.lock().await;
        if force {
          locked.prewarm_failed.clear();
        }
        let active_key = locked.active_slot.as_ref().map(|s| s.account_key.clone());
        // 同节点同平台探针不并发：每组只探一个（活动优先）。
        let mut seen_groups = HashSet::new();
        let mut keys: Vec<AccountKey> = locked.warm_pool.keys().cloned().collect();
        keys.sort_by_key(|k| active_key.as_ref() != Some(k));
        keys
          .into_iter()
          .filter(|k| force || !isolate_same_proxy || active_key.as_ref() == Some(k))
          .filter(|k| !isolate_same_proxy || seen_groups.insert(Self::proxy_group_for_key(&locked, k)))
          .filter_map(|k| {
            locked
              .warm_pool
              .get(&k)
              .map(|v| (k, v.webview_label.clone(), v.view_instance_id))
          })
          .collect::<Vec<_>>()
      };

      #[cfg(target_os = "macos")]
      let warm_set: HashSet<AccountKey> = warm_targets.iter().map(|(k, _, _)| k.clone()).collect();

      for (idx, (key, wv_label, vid)) in warm_targets.into_iter().enumerate() {
        if idx > 0 {
          tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        }
        if let Some(wv) = app.get_webview(&wv_label) {
          let _ = wv.eval(r#"(() => {
            try {
              if (typeof window.__maamVerifySession === 'function') {
                window.__maamVerifySession(true);
              }
              if (typeof window.__maamRefreshBackendQuota === 'function') {
                // 非强制：走 90 秒节流，静默同步不再每次都做 Turbopack 手术。
                window.__maamRefreshBackendQuota(false);
              }
            } catch (_) {}
          })()"#);

          let mgr = Arc::clone(self);
          let app_handle = app.clone();
          tauri::async_runtime::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(850)).await;
            if let Some(probe) = Self::eval_identity_probe(&wv, false).await {
              if probe.is_auth {
                let resolved_identity = if !probe.email.is_empty() {
                  Some(probe.email)
                } else if !probe.typed.is_empty() {
                  Some(probe.typed)
                } else {
                  let locked = mgr.inner.lock().await;
                  locked.cookie_identity_hints.get(&key).cloned()
                };
                let soft_identity = if resolved_identity.is_none() && !probe.display_name.is_empty() {
                  Some(probe.display_name)
                } else {
                  None
                };
                let (just_authenticated, _) = mgr
                  .apply_detected_metadata(
                    &app_handle,
                    key.clone(),
                    vid,
                    resolved_identity,
                    soft_identity,
                    if probe.avatar.is_empty() {
                      None
                    } else {
                      Some(probe.avatar)
                    },
                    if probe.quota_text.is_empty() {
                      None
                    } else {
                      Some(probe.quota_text)
                    },
                    probe.quota_pct,
                    probe.quota_detail,
                  )
                  .await;
                mgr
                  .refresh_account_cookie_expiry(&app_handle, key, force || just_authenticated)
                  .await;
              } else if probe.logged_out {
                let was_auth = {
                  let locked = mgr.inner.lock().await;
                  locked.store.accounts.iter().any(|a| {
                    a.provider_id == key.provider_id
                      && a.uuid == key.uuid
                      && a.auth_state == AuthState::Authenticated
                  })
                };
                mgr.apply_logged_out_state(&app_handle, key.clone(), vid).await;
                if probe.stale_session && was_auth && probe.typed.is_empty() {
                  if key.provider_id.is_muse() {
                    if let Ok(u) = Url::parse("https://muse.ai/api/logout") {
                      let _ = wv.navigate(u);
                    }
                  } else if key.provider_id.is_hark() {
                    if let Ok(u) = Url::parse("https://app.hark.com/login") {
                      let _ = wv.navigate(u);
                    }
                  }
                }
              } else if !probe.page_error.is_empty() {
                mgr
                  .apply_page_error_state(&app_handle, key, vid, probe.page_error)
                  .await;
              }
            }
          });
        }
      }

      #[cfg(target_os = "macos")]
      {
        let cold_auth_keys: Vec<AccountKey> = {
          let locked = self.inner.lock().await;
          locked
            .store
            .accounts
            .iter()
            .filter(|a| a.auth_state == AuthState::Authenticated)
            .map(|a| AccountKey {
              provider_id: a.provider_id.clone(),
              uuid: a.uuid.clone(),
            })
            .filter(|k| !warm_set.contains(k))
            .collect()
        };
        for key in cold_auth_keys {
          let mgr_cold = Arc::clone(self);
          let app_cold = app.clone();
          tauri::async_runtime::spawn(async move {
            mgr_cold.refresh_account_cookie_expiry(&app_cold, key, force).await;
          });
        }
      }

      {
        let lw_keys: Vec<AccountKey> = {
          let locked = self.inner.lock().await;
          locked
            .store
            .accounts
            .iter()
            .filter(|a| {
              a.auth_state == AuthState::Authenticated
                && a.lightweight_chat
                && (a.provider_id.is_hark() || a.provider_id.is_muse() || a.provider_id.is_gemini())
                // Gemini 网页热页开着时不做协议状态刷新（会轮换
                // Cookie 与网页打架）；网页仓现读已覆盖群聊发送。
                && !(a.provider_id.is_gemini()
                  && locked.warm_pool.contains_key(&AccountKey {
                    provider_id: a.provider_id.clone(),
                    uuid: a.uuid.clone(),
                  }))
            })
            .map(|a| AccountKey {
              provider_id: a.provider_id.clone(),
              uuid: a.uuid.clone(),
            })
            .collect()
        };
        for key in lw_keys {
          let mgr_lw = Arc::clone(self);
          let app_lw = app.clone();
          tauri::async_runtime::spawn(async move {
            let _ = mgr_lw.refresh_lightweight_account_status(&app_lw, key, false).await;
          });
        }
      }

      if force || !isolate_same_proxy {
        let mgr_prewarm = Arc::clone(self);
        let app_prewarm = app.clone();
        tauri::async_runtime::spawn(async move {
          mgr_prewarm.prewarm_next_cold_account(&app_prewarm).await;
        });
      }
    }
  }

  async fn switch_account_internal(
    self: &Arc<Self>,
    app: &AppHandle,
    key: AccountKey,
    is_cold_start: bool,
  ) -> Result<ManagerSnapshot, String> {
    {
      let locked = self.inner.lock().await;
      if locked.active_group_id.is_none() {
        if let Some(slot) = &locked.active_slot {
          if slot.committed && slot.account_key == key && !is_cold_start {
            #[cfg(desktop)]
            return Ok(Self::snapshot_from_locked(&locked));
          }
        }
      }
    }

    // 下次打开前先拆临时共用：目标号此时还不是活动页，有空闲健康
    // 节点就迁回排他（旧 warm 页会随分配变化关闭），不中途硬切。
    {
      let mut locked = self.inner.lock().await;
      let needs_rebalance = locked.store.accounts.iter().any(|a| {
        a.provider_id == key.provider_id
          && a.uuid == key.uuid
          && a.proxy_pool_id.is_some()
          && (a.proxy_pool_node_id.is_none()
            || (a.proxy_assignment_shared && !a.proxy_assignment_pinned)
            || (!a.proxy_assignment_pinned && a.proxy_home_node_fingerprint.is_some()))
      });
      if needs_rebalance {
        let _ = Self::rebalance_locked_if_changed(app, &mut locked, true);
      }
    }

    let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;

    let needs_lw_probe = {
      let locked = self.inner.lock().await;
      if !locked.conflicts.is_empty()
        || key.provider_id.is_external()
        || locked.store.pending_cleanup.contains(&key)
      {
        false
      } else if let Some(acc) = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
      {
        ((cfg!(mobile)
          && (key.provider_id.is_hark() || key.provider_id.is_muse())
          && acc.lightweight_chat)
          || key.provider_id.is_gemini())
          && acc.auth_state != AuthState::Authenticated
      } else {
        false
      }
    };
    if needs_lw_probe {
      let _ = self
        .refresh_lightweight_account_status(app, key.clone(), false)
        .await;
    }
    if needs_lw_probe && self.current_seq.load(Ordering::SeqCst) != next_seq {
      return Ok(self.get_snapshot().await);
    }

    #[cfg(desktop)]
    {
      enum DesktopSwitchPlan {
        InstantWarm {
          view_instance_id: u64,
          need_identity_watcher: bool,
          probe_notify: Arc<tokio::sync::Notify>,
        },
        #[cfg(target_os = "macos")]
        StageWarmPaint {
          view_instance_id: u64,
          expected_load_gen: u64,
          loaded_url: Url,
          loading_snap: ManagerSnapshot,
        },
        AwaitWarmLoading {
          view_instance_id: u64,
        },
        CreateCold {
          account: AccountRecord,
          app_data_dir: PathBuf,
          view_instance_id: u64,
        },
        Abort(ManagerSnapshot),
      }

      let plan = {
        let mut locked = self.inner.lock().await;
        if !locked.conflicts.is_empty() {
          return Err("存在 UUID 归属冲突，已停留在管理页".to_string());
        }
        if key.provider_id.is_external() {
          let ext = locked
            .store
            .external_agents
            .iter()
            .find(|e| e.account_key() == key)
            .cloned()
            .ok_or_else(|| "未找到对应的 API / CLI 成员配置".to_string())?;
          locked.active_group_id = None;
          locked.hark_browser_waiting_uuid = None;
          locked.notice = None;
          self.hide_foreground_slot(app, next_seq, &mut locked).await;
          let vid = self.view_counter.fetch_add(1, Ordering::SeqCst);
          locked.active_slot = Some(ActiveSessionSlot {
            account_key: key.clone(),
            view_instance_id: vid,
            switch_seq: next_seq,
            committed: true,
          });
          self.active_view_id.store(vid, Ordering::SeqCst);
          if let Some(main_win) = app.get_window("main") {
            let tag = if key.provider_id.is_api() { "API" } else { "CLI" };
            let _ = main_win.set_title(&format!("{tag} · {}", ext.name));
          }
          Self::apply_desktop_layout_locked(app, &locked);
          return Ok(Self::snapshot_from_locked(&locked));
        }
        let spec = resolve_provider(&key.provider_id)
          .ok_or_else(|| "未找到对应的服务配置".to_string())?;
        if !spec.info.enabled {
          return Err(format!("{} 尚未开放应用内嵌", spec.info.name));
        }
        if locked.store.pending_cleanup.contains(&key) {
          self.hide_foreground_slot(app, next_seq, &mut locked).await;
          locked.notice = Some("该账号正在清理本地资料，请稍后重试或重新创建".to_string());
          DesktopSwitchPlan::Abort(Self::snapshot_from_locked(&locked))
        } else {
          let Some(acc) = locked
            .store
            .accounts
            .iter()
            .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
            .cloned()
          else {
            self.hide_foreground_slot(app, next_seq, &mut locked).await;
            locked.notice = Some("账号归属核对失败，已回到管理页".to_string());
            return Ok(Self::snapshot_from_locked(&locked));
          };

          locked.active_group_id = None;
          locked.selected_provider_id = key.provider_id.clone();
          locked.hark_browser_waiting_uuid = None;
          locked.notice = None;
          locked.prewarm_failed.remove(&key);
          self.hide_foreground_slot(app, next_seq, &mut locked).await;
          if Self::uses_native_direct_stage(&acc) {
            if locked.store.settings.isolate_same_proxy_keep_alive {
              Self::evict_same_proxy_group_warm_entries(app, &mut locked, &key);
            }
            if let Some(entry) = locked.warm_pool.remove(&key) {
              Self::close_warm_entry(app, entry);
            }
            let vid = self.view_counter.fetch_add(1, Ordering::SeqCst);
            locked.active_slot = Some(ActiveSessionSlot {
              account_key: key.clone(),
              view_instance_id: vid,
              switch_seq: next_seq,
              committed: true,
            });
            self.active_view_id.store(vid, Ordering::SeqCst);
            if let Some(main_win) = app.get_window("main") {
              let _ = main_win.set_title(&format!("{} · {}", spec.info.short_name, acc.alias));
            }
            Self::apply_desktop_layout_locked(app, &locked);
            let snap = Self::snapshot_from_locked(&locked);
            drop(locked);
            return Ok(snap);
          }
          if locked.store.settings.isolate_same_proxy_keep_alive {
            Self::evict_same_proxy_group_warm_entries(app, &mut locked, &key);
          }

          let warm_state = locked.warm_pool.get(&key).and_then(|entry| {
            if app.get_webview(&entry.webview_label).is_some() {
              Some((
                entry.view_instance_id,
                entry.paint_ready,
                entry.staged_painted,
                entry.watcher_running,
                Arc::clone(&entry.probe_notify),
                Arc::clone(&entry.load_gen),
                entry.last_url.clone(),
              ))
            } else {
              None
            }
          });

          if let Some((
            vid,
            paint_ready,
            staged_painted,
            watcher_running,
            probe_notify,
            load_gen,
            last_url,
          )) = warm_state
          {
            #[cfg(not(target_os = "macos"))]
            let _ = (staged_painted, &load_gen, &last_url);
            #[cfg(target_os = "macos")]
            let needs_stage_paint = paint_ready && !staged_painted;
            #[cfg(not(target_os = "macos"))]
            let needs_stage_paint = false;

            if needs_stage_paint {
              #[cfg(target_os = "macos")]
              {
                if let Some(entry) = locked.warm_pool.get_mut(&key) {
                  entry.last_used_ms = now_ms();
                }
                locked.active_slot = Some(ActiveSessionSlot {
                  account_key: key.clone(),
                  view_instance_id: vid,
                  switch_seq: next_seq,
                  committed: false,
                });
                self.active_view_id.store(vid, Ordering::SeqCst);
                Self::apply_desktop_layout_locked(app, &locked);
                let fallback_url = Url::parse(&spec.info.entry_url)
                  .unwrap_or_else(|_| Url::parse("about:blank").expect("valid blank url"));
                DesktopSwitchPlan::StageWarmPaint {
                  view_instance_id: vid,
                  expected_load_gen: load_gen.load(Ordering::SeqCst),
                  loaded_url: last_url.unwrap_or(fallback_url),
                  loading_snap: Self::snapshot_from_locked(&locked),
                }
              }
              #[cfg(not(target_os = "macos"))]
              unreachable!()
            } else if paint_ready {
              let prev_last = locked.store.last_committed.clone();
              locked.store.last_committed = Some(key.clone());
              if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
                locked.store.last_committed = prev_last;
                locked.notice = Some(format!("提交账号记录写盘失败: {err}"));
                DesktopSwitchPlan::Abort(Self::snapshot_from_locked(&locked))
              } else {
                locked
                  .last_active_per_provider
                  .insert(key.provider_id.clone(), key.clone());
                locked.active_slot = Some(ActiveSessionSlot {
                  account_key: key.clone(),
                  view_instance_id: vid,
                  switch_seq: next_seq,
                  committed: true,
                });
                self.active_view_id.store(vid, Ordering::SeqCst);
                let title = format!("{} · {}", spec.info.short_name, acc.alias);
                if let Some(main_win) = app.get_window("main") {
                  let _ = main_win.set_title(&title);
                }
                let need_watcher = !watcher_running;
                if let Some(entry) = locked.warm_pool.get_mut(&key) {
                  entry.last_used_ms = now_ms();
                  if need_watcher {
                    entry.watcher_running = true;
                  }
                }
                Self::apply_desktop_layout_locked(app, &locked);
                DesktopSwitchPlan::InstantWarm {
                  view_instance_id: vid,
                  need_identity_watcher: need_watcher,
                  probe_notify,
                }
              }
            } else {
              if let Some(entry) = locked.warm_pool.get_mut(&key) {
                entry.last_used_ms = now_ms();
              }
              locked.active_slot = Some(ActiveSessionSlot {
                account_key: key.clone(),
                view_instance_id: vid,
                switch_seq: next_seq,
                committed: false,
              });
              self.active_view_id.store(vid, Ordering::SeqCst);
              Self::apply_desktop_layout_locked(app, &locked);
              DesktopSwitchPlan::AwaitWarmLoading {
                view_instance_id: vid,
              }
            }
          } else {
            if let Some(entry) = locked.warm_pool.remove(&key) {
              Self::close_warm_entry(app, entry);
            }
            let vid = self.view_counter.fetch_add(1, Ordering::SeqCst);
            let dir = locked.app_data_dir.clone();
            DesktopSwitchPlan::CreateCold {
              account: acc,
              app_data_dir: dir,
              view_instance_id: vid,
            }
          }
        }
      };

      match plan {
        DesktopSwitchPlan::Abort(snap) => Ok(snap),
        DesktopSwitchPlan::InstantWarm {
          view_instance_id,
          need_identity_watcher,
          probe_notify,
        } => {
          // 切到已知坏热页立即刷一次（计入封顶 2 次，反复切号
          // 刷不爆；错误页无输入框，没有草稿可丢）。
          self.schedule_page_error_retry(app.clone(), key.clone(), view_instance_id, true)
            .await;
          if need_identity_watcher {
            self.spawn_desktop_identity_watcher(app.clone(), key, view_instance_id, probe_notify);
          } else {
            // 身份/额度探针延后 400ms，别在切过去正想打字时抢页面主线程。
            tauri::async_runtime::spawn(async move {
              tokio::time::sleep(std::time::Duration::from_millis(400)).await;
              probe_notify.notify_one();
            });
          }
          Ok(self.get_snapshot().await)
        }
        #[cfg(target_os = "macos")]
        DesktopSwitchPlan::StageWarmPaint {
          view_instance_id,
          expected_load_gen,
          loaded_url,
          loading_snap,
        } => {
          self.emit_snapshot(app, &loading_snap);
          let mgr_stage = Arc::clone(self);
          let app_stage = app.clone();
          let key_stage = key;
          tauri::async_runtime::spawn(async move {
            mgr_stage
              .wait_paint_and_finalize_desktop(
                &app_stage,
                key_stage,
                view_instance_id,
                loaded_url,
                expected_load_gen,
                true,
              )
              .await;
          });
          Ok(loading_snap)
        }
        DesktopSwitchPlan::AwaitWarmLoading { view_instance_id } => {
          let _ = view_instance_id;
          Ok(self.get_snapshot().await)
        }
        DesktopSwitchPlan::CreateCold {
          account,
          app_data_dir,
          view_instance_id,
        } => {
          self
            .open_desktop_session(
              app,
              account,
              app_data_dir,
              next_seq,
              view_instance_id,
              is_cold_start,
            )
            .await
        }
      }
    }

    #[cfg(mobile)]
    {
      let view_instance_id = self.view_counter.fetch_add(1, Ordering::SeqCst);
      let account_record = {
        let mut locked = self.inner.lock().await;
        if !locked.conflicts.is_empty() {
          return Err("存在 UUID 归属冲突，已停留在管理页".to_string());
        }
        if key.provider_id.is_external() {
          if !locked
            .store
            .external_agents
            .iter()
            .any(|e| e.account_key() == key)
          {
            return Err("未找到对应的 API / CLI 成员配置".to_string());
          }
          locked.active_group_id = None;
          locked.notice = None;
          self.hide_foreground_slot(app, next_seq, &mut locked).await;
          locked.active_slot = Some(ActiveSessionSlot {
            account_key: key,
            view_instance_id,
            switch_seq: next_seq,
            committed: true,
          });
          self.active_view_id.store(view_instance_id, Ordering::SeqCst);
          return Ok(Self::snapshot_from_locked(&locked));
        }
        let spec = resolve_provider(&key.provider_id)
          .ok_or_else(|| "未找到对应的服务配置".to_string())?;
        if !spec.info.enabled {
          return Err(format!("{} 尚未开放应用内嵌", spec.info.name));
        }
        if locked.store.pending_cleanup.contains(&key) {
          self.hide_foreground_slot(app, next_seq, &mut locked).await;
          locked.notice = Some("该账号正在清理本地资料，请稍后重试或重新创建".to_string());
          return Ok(Self::snapshot_from_locked(&locked));
        }
        let Some(acc) = locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
          .cloned()
        else {
          self.hide_foreground_slot(app, next_seq, &mut locked).await;
          locked.notice = Some("账号归属核对失败，已回到管理页".to_string());
          return Ok(Self::snapshot_from_locked(&locked));
        };
        platform::parse_account_proxy(acc.proxy_url.as_deref().unwrap_or_default())?;
        locked.active_group_id = None;
        locked.selected_provider_id = key.provider_id.clone();
        locked.notice = None;
        self.hide_foreground_slot(app, next_seq, &mut locked).await;
        if Self::uses_native_direct_stage(&acc) {
          locked.active_slot = Some(ActiveSessionSlot {
            account_key: key.clone(),
            view_instance_id,
            switch_seq: next_seq,
            committed: true,
          });
          self.active_view_id.store(view_instance_id, Ordering::SeqCst);
          let snap = Self::snapshot_from_locked(&locked);
          drop(locked);
          return Ok(snap);
        }
        acc
      };

      self
        .open_mobile_session(app, account_record, next_seq, view_instance_id, is_cold_start)
        .await
    }
  }

  #[cfg(desktop)]
  fn extract_download_filename(path: Option<&std::path::Path>, url: &Url) -> String {
    if let Some(name) = path
      .and_then(|p| p.file_name())
      .and_then(|s| s.to_str())
      .map(str::trim)
      .filter(|s| !s.is_empty())
    {
      return name.to_string();
    }
    url
      .path_segments()
      .and_then(|mut segments| segments.rfind(|s| !s.is_empty()))
      .filter(|s| !s.is_empty())
      .unwrap_or("下载文件")
      .to_string()
  }

  #[cfg(desktop)]
  fn record_recent_download(&self, download_id: u64, path: PathBuf) {
    let mut recent = self.recent_downloads.lock().unwrap();
    recent.insert(download_id, path);
    while recent.len() > 32 {
      if let Some(&oldest_id) = recent.keys().min() {
        recent.remove(&oldest_id);
      } else {
        break;
      }
    }
  }

  #[cfg(desktop)]
  fn sanitize_download_filename(raw: &str) -> String {
    let cleaned: String = raw
      .trim()
      .chars()
      .map(|ch| {
        if ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
          '_'
        } else {
          ch
        }
      })
      .collect();
    let trimmed = cleaned.trim_matches([' ', '.']);
    if trimmed.is_empty() {
      "download".to_string()
    } else {
      trimmed.to_string()
    }
  }

  #[cfg(desktop)]
  fn resolve_desktop_download_destination(
    app: &AppHandle,
    url: &Url,
    current_dest: &std::path::Path,
  ) -> PathBuf {
    let fallback_dir = app
      .path()
      .download_dir()
      .ok()
      .or_else(|| app.path().desktop_dir().ok())
      .or_else(|| app.path().home_dir().ok())
      .unwrap_or_else(std::env::temp_dir);

    let raw_parent = current_dest
      .parent()
      .filter(|p| !p.as_os_str().is_empty())
      .map(PathBuf::from);
    let target_dir = match raw_parent {
      Some(dir) if dir.is_absolute() && std::fs::create_dir_all(&dir).is_ok() => dir,
      _ => {
        let _ = std::fs::create_dir_all(&fallback_dir);
        fallback_dir
      }
    };

    let raw_name = Self::extract_download_filename(Some(current_dest), url);
    let safe_name = Self::sanitize_download_filename(&raw_name);
    let mut candidate = target_dir.join(&safe_name);
    if !candidate.exists() {
      return candidate;
    }

    let path_obj = std::path::Path::new(&safe_name);
    let stem = path_obj
      .file_stem()
      .and_then(|s| s.to_str())
      .filter(|s| !s.is_empty())
      .unwrap_or("download");
    let ext = path_obj
      .extension()
      .and_then(|s| s.to_str())
      .filter(|s| !s.is_empty());

    for idx in 1..=999u32 {
      let next_name = match ext {
        Some(e) => format!("{stem} ({idx}).{e}"),
        None => format!("{stem} ({idx})"),
      };
      candidate = target_dir.join(next_name);
      if !candidate.exists() {
        return candidate;
      }
    }
    target_dir.join(format!("{stem}-{}", now_ms()))
  }

  // 明确下载信号（上游 v0.6.2）：签名/附件类 query。带这类信号的链接
  // 不当外链用系统浏览器打开，而是放行给 webview 下载处理。
  #[cfg(desktop)]
  fn has_explicit_download_hint(url: &Url) -> bool {
    if !matches!(url.scheme(), "https" | "http") {
      return false;
    }
    if let Some(q) = url.query() {
      let ql = q.to_ascii_lowercase();
      if ql.contains("response-content-disposition=")
        || ql.contains("content-disposition=")
        || ql.contains("download=")
        || ql.contains("filename=")
        || ql.contains("attachment")
        || ql.contains("dl=1")
        || ql.contains("x-amz-signature=")
        || ql.contains("x-goog-signature=")
        || ql.contains("ossaccesskeyid=")
      {
        return true;
      }
    }
    false
  }

  #[cfg(desktop)]
  fn is_probable_download_url(url: &Url) -> bool {
    if !matches!(url.scheme(), "https" | "http") {
      return false;
    }
    if Self::has_explicit_download_hint(url) {
      return true;
    }
    let path_low = url.path().to_ascii_lowercase();
    [
      ".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg", ".mp4", ".webm", ".mov", ".mp3", ".wav",
      ".pdf", ".zip", ".tar", ".gz", ".7z", ".rar", ".csv", ".tsv", ".json", ".md", ".txt", ".docx",
      ".doc", ".xlsx", ".xls", ".pptx", ".ppt", ".py", ".js", ".ts", ".xml", ".yaml",
      ".yml", ".apk", ".dmg", ".exe", ".msi", ".deb", ".epub",
    ]
    .iter()
    .any(|ext| path_low.ends_with(ext))
  }

  #[cfg(desktop)]
  const LINK_SHIM_HOSTS: &[&str] = &["l.meta.ai", "l.facebook.com", "lm.facebook.com", "l.instagram.com"];

  #[cfg(desktop)]
  fn unwrap_link_shim_url(url: &Url) -> Option<Url> {
    let host = url.host_str()?.to_ascii_lowercase();
    if !Self::LINK_SHIM_HOSTS.contains(&host.as_str()) {
      return None;
    }
    for (k, v) in url.query_pairs() {
      if k == "u" {
        if let Ok(parsed) = Url::parse(v.as_ref()) {
          if matches!(parsed.scheme(), "https" | "http") {
            return Some(parsed);
          }
        }
      }
    }
    None
  }

  #[cfg(desktop)]
  fn is_probable_auth_popup_url(url: &Url) -> bool {
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    let path = url.path().to_ascii_lowercase();
    let auth_hosts = [
      "auth",
      "login",
      "oauth",
      "accounts",
      "signin",
      "appleid",
      "idmsa",
      "sso",
    ];
    if auth_hosts.iter().any(|kw| host.contains(kw)) {
      return true;
    }
    let auth_paths = ["/login", "/signin", "/oauth", "/authorize", "/auth", "/sso"];
    auth_paths.iter().any(|kw| path.contains(kw))
  }

  #[cfg(desktop)]
  fn format_popup_title(url: &Url) -> String {
    match url.host_str() {
      Some(host) if Self::is_probable_auth_popup_url(url) => format!("登录认证 · {host}"),
      Some(host) => host.to_string(),
      None => "新窗口".to_string(),
    }
  }

  #[cfg(desktop)]
  fn handle_desktop_download_event(
    &self,
    app: &AppHandle,
    pending: &std::sync::Mutex<HashMap<String, VecDeque<(u64, PathBuf)>>>,
    event: tauri::webview::DownloadEvent<'_>,
  ) -> bool {
    match event {
      tauri::webview::DownloadEvent::Requested { url, destination } => {
        let resolved_dest = Self::resolve_desktop_download_destination(app, &url, destination.as_path());
        *destination = resolved_dest.clone();
        let download_id = self.download_counter.fetch_add(1, Ordering::SeqCst);
        let filename = Self::extract_download_filename(Some(resolved_dest.as_path()), &url);
        pending
          .lock()
          .unwrap()
          .entry(url.as_str().to_string())
          .or_default()
          .push_back((download_id, resolved_dest));
        let _ = app.emit(
          "download-event",
          DownloadNoticeEvent {
            id: download_id,
            filename,
            status: "started",
            error: None,
          },
        );
        true
      }
      tauri::webview::DownloadEvent::Finished { url, path, success } => {
        let entry = {
          let mut map = pending.lock().unwrap();
          let popped = map.get_mut(url.as_str()).and_then(VecDeque::pop_front);
          if map.get(url.as_str()).is_some_and(VecDeque::is_empty) {
            map.remove(url.as_str());
          }
          popped
        };
        let (download_id, fallback_path) = match entry {
          Some((id, dest)) => (id, Some(dest)),
          None => (self.download_counter.fetch_add(1, Ordering::SeqCst), None),
        };
        let final_path = path.or(fallback_path);
        let filename = Self::extract_download_filename(final_path.as_deref(), &url);
        if success {
          if let Some(saved_path) = final_path {
            self.record_recent_download(download_id, saved_path);
          }
          let _ = app.emit(
            "download-event",
            DownloadNoticeEvent {
              id: download_id,
              filename,
              status: "completed",
              error: None,
            },
          );
        } else {
          let _ = app.emit(
            "download-event",
            DownloadNoticeEvent {
              id: download_id,
              filename,
              status: "failed",
              error: Some("下载未完成或已取消".to_string()),
            },
          );
        }
        true
      }
      _ => true,
    }
  }

  #[cfg(desktop)]
  #[allow(clippy::too_many_arguments)]
  fn build_desktop_account_webview(
    self: &Arc<Self>,
    app: &AppHandle,
    key: AccountKey,
    provider_spec: ProviderSpec,
    parsed_uuid: Uuid,
    profile_dir: &std::path::Path,
    proxy_url: Option<&Url>,
    timezone: Option<&str>,
    webview_label: &str,
    view_instance_id: u64,
    allow_blank: Arc<AtomicBool>,
    alive_flag: Arc<AtomicBool>,
    load_gen: Arc<AtomicU64>,
  ) -> tauri::webview::WebviewBuilder<tauri::Wry> {
    let alive_nav = Arc::clone(&alive_flag);
    let mgr_for_nav = Arc::clone(self);
    let app_for_nav = app.clone();
    let allow_blank_nav = Arc::clone(&allow_blank);
    let spec_for_nav = provider_spec.clone();
    let key_for_nav = key.clone();

    let alive_popup = Arc::clone(&alive_flag);
    let active_vid_popup = Arc::clone(&self.active_view_id);
    let mgr_for_popup = Arc::clone(self);
    let app_for_popup = app.clone();
    let spec_for_popup = provider_spec.clone();
    let key_for_popup = key.clone();
    let popup_counter = Arc::new(AtomicU64::new(1));

    let alive_load = Arc::clone(&alive_flag);
    let load_gen_for_load = Arc::clone(&load_gen);
    let mgr_for_load = Arc::clone(self);
    let app_for_load = app.clone();
    let key_for_load = key;
    let handle_page_load = !cfg!(windows) || proxy_url.is_none();

    let pending_downloads: Arc<std::sync::Mutex<HashMap<String, VecDeque<(u64, PathBuf)>>>> =
      Arc::new(std::sync::Mutex::new(HashMap::new()));
    let mgr_for_dl = Arc::clone(self);
    let app_for_dl = app.clone();
    let pending_for_dl = Arc::clone(&pending_downloads);
    let mgr_for_popup_dl = Arc::clone(self);
    let app_for_popup_dl = app.clone();
    let pending_for_popup_dl = Arc::clone(&pending_downloads);

    // 外链拦截（上游 v0.6.2）：非白名单域名点击改为新窗口（最终系统浏览器），
    // 不把账号页导航走；Google 登录/reCAPTCHA/嵌入 widget 放行，link-shim 仍解包。
    let allowed_link_hosts: Vec<_> = provider_spec
      .allowed_hosts
      .iter()
      .map(String::as_str)
      .chain(crate::providers::EMBEDDED_WIDGET_HOSTS.iter().copied())
      .collect();
    let external_links_script = format!(
      r#"(() => {{
        const allowed = {};
        const shims = {};
        const matches = (host, domain) => host === domain || host.endsWith('.' + domain);
        function openExternal(event) {{
          if (!event.isTrusted || event.defaultPrevented) return;
          if (event.type === 'auxclick' && event.button !== 1) return;
          const anchor = event.composedPath().find(node => node instanceof HTMLAnchorElement && node.hasAttribute('href'));
          if (!anchor || anchor.hasAttribute('download')) return;
          let url;
          try {{
            url = new URL(anchor.href, location.href);
          }} catch (_) {{
            return;
          }}
          if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) return;
          const host = url.hostname.toLowerCase();
          if (matches(host, 'accounts.google.com')) return;
          const captcha = (host === 'google.com' || host === 'www.google.com') && url.pathname.startsWith('/recaptcha');
          if (url.protocol === 'https:' && !shims.includes(host) &&
              (captcha || allowed.some(domain => domain === '*' || matches(host, domain)))) return;
          event.preventDefault();
          event.stopImmediatePropagation();
          window.open(url.href, '_blank', 'noopener,noreferrer');
        }}
        window.addEventListener('click', openExternal, true);
        window.addEventListener('auxclick', openExternal, true);
      }})();"#,
      serde_json::json!(allowed_link_hosts),
      serde_json::json!(Self::LINK_SHIM_HOSTS),
    );

    let proto_capture_active = self.protocol_capture.load(Ordering::SeqCst);
    #[allow(unused_mut)]
    let mut builder = tauri::webview::WebviewBuilder::new(
      webview_label,
      tauri::WebviewUrl::External("about:blank".parse().expect("valid blank url")),
    )
    .disable_drag_drop_handler()
    .focused(false)
    .background_throttling(tauri::utils::config::BackgroundThrottlingPolicy::Disabled)
    .initialization_script(&format!(
      "window.__maamAutoApprove = {}; window.__maamAccountHotkeys = {}; window.__maamProtoCapture = {}; window.__maamObsEnabled = {};",
      if self.auto_approve.load(Ordering::SeqCst) {
        "true"
      } else {
        "false"
      },
      if self.account_hotkeys_enabled.load(Ordering::SeqCst) {
        "true"
      } else {
        "false"
      },
      if proto_capture_active {
        "true"
      } else {
        "false"
      },
      if crate::page_obs::enabled() {
        "true"
      } else {
        "false"
      }
    ));
    // 页面状态观测：只 Muse 账号页、标志之后 LOGIN_CAPTURE 之前
    // （错误钩子复用它分类）；弹窗 / 临时页不装。永远安装，push 查标志。
    if key_for_load.provider_id.is_muse() {
      builder = builder.initialization_script(crate::page_obs::PAGE_OBS_INIT_JS);
    }
    let mut builder = builder
    .initialization_script(LOGIN_CAPTURE_INIT_JS)
    .initialization_script(BACKGROUND_RAF_INIT_JS)
    .initialization_script(EMOJI_FALLBACK_INIT_JS)
    .initialization_script(crate::site_adapters::NET_HOOK_INIT_JS)
    .initialization_script(PROTOCOL_CAPTURE_INIT_JS)
    .initialization_script(external_links_script);

    if key_for_load.provider_id.is_hark() {
      builder = builder.initialization_script(
        r#"(() => {
          document.addEventListener('click', (e) => {
            const target = e.target;
            const btn = target && target.closest ? target.closest('[data-testid="google-sign-in"], button, a') : null;
            if (!btn) return;
            const host = (location.hostname || '').toLowerCase();
            if (host !== 'app.hark.com' && !host.endsWith('.hark.com')) return;
            const testid = (btn.getAttribute && btn.getAttribute('data-testid')) || '';
            const onLogin = (location.pathname || '').startsWith('/login');
            const label = (btn.innerText || btn.textContent || '');
            if (testid === 'google-sign-in' || (onLogin && /google/i.test(label))) {
              e.preventDefault();
              e.stopImmediatePropagation();
              location.assign('https://accounts.google.com/__maam_hark_external_oauth?provider=google');
            } else if (testid === 'apple-sign-in' || (onLogin && /apple/i.test(label))) {
              e.preventDefault();
              e.stopImmediatePropagation();
              location.assign('https://accounts.google.com/__maam_hark_external_oauth?provider=apple');
            }
          }, true);
        })();"#,
      );
    }

    let timezone_js = timezone.map(platform::build_timezone_override_init_js);
    #[cfg(not(windows))]
    if let Some(ref tz_script) = timezone_js {
      builder = builder.initialization_script(tz_script);
    }
    let popup_timezone_js = timezone_js;

    let mut builder = builder
    .on_navigation(move |url| {
      if !alive_nav.load(Ordering::SeqCst) {
        return false;
      }
      let can_blank = allow_blank_nav.load(Ordering::SeqCst);
      let decision = classify_top_level_url(&spec_for_nav, url, can_blank);
      crate::page_obs::record_key(
        &key_for_nav,
        Some(view_instance_id),
        "life",
        "navigation",
        serde_json::json!({
          "host": crate::page_obs::url_host_cat(url),
          "path": crate::page_obs::url_path_cat(url),
          "decision": match decision {
            NavigationDecision::AllowBlank => "allow_blank",
            NavigationDecision::AllowHttps => "allow",
            NavigationDecision::ExternalGoogleOAuth => "external_oauth",
            NavigationDecision::Deny => "deny",
          }
        }),
      );
      match decision {
        NavigationDecision::AllowBlank => true,
        NavigationDecision::AllowHttps => true,
        NavigationDecision::ExternalGoogleOAuth => {
          let mgr_ext = Arc::clone(&mgr_for_nav);
          let app_ext = app_for_nav.clone();
          let key_ext = key_for_nav.clone();
          let oauth_url = url.to_string();
          tauri::async_runtime::spawn(async move {
            mgr_ext
              .handle_external_google_oauth(&app_ext, key_ext, view_instance_id, oauth_url)
              .await;
          });
          false
        }
        NavigationDecision::Deny => {
          if Self::has_explicit_download_hint(url) {
            return true;
          }
          if Self::is_probable_download_url(url) {
            let _ = open::that_detached(url.as_str());
          }
          false
        }
      }
    })
    .on_new_window(move |url, features| {
      if !alive_popup.load(Ordering::SeqCst)
        || active_vid_popup.load(Ordering::SeqCst) != view_instance_id
      {
        return tauri::webview::NewWindowResponse::Deny;
      }
      if let Some(unwrapped) = Self::unwrap_link_shim_url(&url) {
        if matches!(
          classify_top_level_url(&spec_for_popup, &unwrapped, false),
          NavigationDecision::Deny
        ) && !Self::has_explicit_download_hint(&unwrapped)
        {
          let _ = open::that_detached(unwrapped.as_str());
          return tauri::webview::NewWindowResponse::Deny;
        }
      }
      // Gemini 弹窗窗没有账号 profile/代理绑定（通用弹窗实现），
      // 放行会静默直连且无登录态：实验版一律拦截，https 外链交
      // 系统浏览器，accounts.google.com 仍走上面的登录拦截语义。
      if key_for_popup.provider_id.is_gemini()
        && !matches!(
          classify_top_level_url(&spec_for_popup, &url, true),
          NavigationDecision::ExternalGoogleOAuth | NavigationDecision::AllowBlank
        )
      {
        if matches!(url.scheme(), "https" | "http") && !Self::has_explicit_download_hint(&url) {
          let _ = open::that_detached(url.as_str());
        }
        return tauri::webview::NewWindowResponse::Deny;
      }
      let decision = classify_top_level_url(&spec_for_popup, &url, true);
      match decision {
        NavigationDecision::ExternalGoogleOAuth => {
          let mgr_ext = Arc::clone(&mgr_for_popup);
          let app_ext = app_for_popup.clone();
          let key_ext = key_for_popup.clone();
          let oauth_url = url.to_string();
          tauri::async_runtime::spawn(async move {
            mgr_ext
              .handle_external_google_oauth(&app_ext, key_ext, view_instance_id, oauth_url)
              .await;
          });
          return tauri::webview::NewWindowResponse::Deny;
        }
        NavigationDecision::Deny => {
          if !Self::has_explicit_download_hint(&url) {
            if matches!(url.scheme(), "https" | "http") {
              let _ = open::that_detached(url.as_str());
            }
            return tauri::webview::NewWindowResponse::Deny;
          }
        }
        NavigationDecision::AllowBlank | NavigationDecision::AllowHttps => {}
      }

      let popup_idx = popup_counter.fetch_add(1, Ordering::SeqCst);
      let popup_label = format!("auth-popup-{view_instance_id}-{popup_idx}");
      let popup_label_for_close = popup_label.clone();
      let popup_label_for_slot = popup_label.clone();
      let popup_label_for_dl = popup_label.clone();
      let popup_downloaded = Arc::new(AtomicBool::new(false));
      let popup_downloaded_dl = Arc::clone(&popup_downloaded);

      let alive_popup_nav = Arc::clone(&alive_popup);
      let active_vid_popup_nav = Arc::clone(&active_vid_popup);
      let app_popup_nav = app_for_popup.clone();
      let mgr_popup_nav = Arc::clone(&mgr_for_popup);
      let spec_popup_nav = spec_for_popup.clone();
      let key_popup_nav = key_for_popup.clone();

      let popup_title = Self::format_popup_title(&url);

      let popup_mgr_dl = Arc::clone(&mgr_for_popup_dl);
      let popup_app_dl = app_for_popup_dl.clone();
      let popup_pending_dl = Arc::clone(&pending_for_popup_dl);
      let popup_tz_js = popup_timezone_js.clone();

      let popup_builder = tauri::WebviewWindowBuilder::new(
        &app_for_popup,
        &popup_label,
        tauri::WebviewUrl::External("about:blank".parse().expect("valid blank url")),
      )
      .disable_drag_drop_handler()
      // 跟主窗口一样去掉系统标题栏，顶栏由 POPUP_TOPBAR_INIT_JS 注入的 52px 顶栏承担。
      .decorations(false)
      .window_features(features)
      .initialization_script(LOGIN_CAPTURE_INIT_JS)
      .initialization_script(POPUP_TOPBAR_INIT_JS);
      let popup_builder = if let Some(ref tz_script) = popup_tz_js {
        popup_builder.initialization_script(tz_script)
      } else {
        popup_builder
      };
      let popup_builder = popup_builder
      .title(&popup_title)
      .on_download(move |_wv, event| {
        let is_requested = matches!(event, tauri::webview::DownloadEvent::Requested { .. });
        let is_finished = matches!(event, tauri::webview::DownloadEvent::Finished { .. });
        let ok = popup_mgr_dl.handle_desktop_download_event(&popup_app_dl, &popup_pending_dl, event);
        if is_requested {
          popup_downloaded_dl.store(true, Ordering::SeqCst);
          if let Some(pw) = popup_app_dl.get_webview_window(&popup_label_for_dl) {
            let _ = pw.hide();
          }
        } else if is_finished && popup_downloaded_dl.load(Ordering::SeqCst) {
          if let Some(pw) = popup_app_dl.get_webview_window(&popup_label_for_dl) {
            let _ = pw.close();
          }
        }
        ok
      })
      .on_navigation(move |nav_url| {
        if !alive_popup_nav.load(Ordering::SeqCst)
          || active_vid_popup_nav.load(Ordering::SeqCst) != view_instance_id
        {
          if let Some(pw) = app_popup_nav.get_webview_window(&popup_label_for_close) {
            let _ = pw.close();
          }
          return false;
        }
        match classify_top_level_url(&spec_popup_nav, nav_url, true) {
          NavigationDecision::AllowBlank => true,
          NavigationDecision::AllowHttps => {
            if let Some(pw) = app_popup_nav.get_webview_window(&popup_label_for_close) {
              let _ = pw.set_title(&Self::format_popup_title(nav_url));
            }
            true
          }
          NavigationDecision::ExternalGoogleOAuth => {
            if let Some(pw) = app_popup_nav.get_webview_window(&popup_label_for_close) {
              let _ = pw.close();
            }
            let mgr_ext = Arc::clone(&mgr_popup_nav);
            let app_ext = app_popup_nav.clone();
            let key_ext = key_popup_nav.clone();
            let oauth_url = nav_url.to_string();
            tauri::async_runtime::spawn(async move {
              mgr_ext
                .handle_external_google_oauth(&app_ext, key_ext, view_instance_id, oauth_url)
                .await;
            });
            false
          }
          NavigationDecision::Deny => {
            let target = Self::unwrap_link_shim_url(nav_url).unwrap_or_else(|| nav_url.clone());
            if Self::has_explicit_download_hint(&target) || Self::is_probable_download_url(&target) {
              return true;
            }
            if matches!(target.scheme(), "https" | "http") {
              let _ = open::that_detached(target.as_str());
              if let Some(pw) = app_popup_nav.get_webview_window(&popup_label_for_close) {
                let _ = pw.close();
              }
            }
            false
          }
        }
      });

      match popup_builder.build() {
        Ok(popup_window) => {
          let mgr_slot = Arc::clone(&mgr_for_popup);
          let app_slot = app_for_popup.clone();
          let key_slot = key_for_popup.clone();
          tauri::async_runtime::spawn(async move {
            mgr_slot
              .register_desktop_popup(&app_slot, key_slot, view_instance_id, popup_label_for_slot)
              .await;
          });
          tauri::webview::NewWindowResponse::Create {
            window: popup_window,
          }
        }
        Err(_) => tauri::webview::NewWindowResponse::Deny,
      }
    })
    .on_download(move |_wv, event| {
      mgr_for_dl.handle_desktop_download_event(&app_for_dl, &pending_for_dl, event)
    })
    .on_page_load(move |_wv, payload| {
      if payload.url().as_str() == "about:blank" {
        return;
      }
      if !alive_load.load(Ordering::SeqCst) {
        return;
      }
      // 日志点在 handle_page_load 判断之前：Windows 带代理的 Finished
      // 开头就 return，那条时间线不能丢。只记主机 / 路径类别。
      crate::page_obs::record_key(
        &key_for_load,
        Some(view_instance_id),
        "life",
        "page_load",
        serde_json::json!({
          "phase": match payload.event() {
            tauri::webview::PageLoadEvent::Started => "started",
            tauri::webview::PageLoadEvent::Finished => "finished",
          },
          "host": crate::page_obs::url_host_cat(payload.url()),
          "path": crate::page_obs::url_path_cat(payload.url())
        }),
      );
      match payload.event() {
        tauri::webview::PageLoadEvent::Started => {
          load_gen_for_load.fetch_add(1, Ordering::SeqCst);
        }
        tauri::webview::PageLoadEvent::Finished => {
          if !handle_page_load {
            return;
          }
          let expected_gen = load_gen_for_load.fetch_add(1, Ordering::SeqCst) + 1;
          let loaded_url = payload.url().clone();
          let mgr_commit = Arc::clone(&mgr_for_load);
          let app_commit = app_for_load.clone();
          let key_commit = key_for_load.clone();
          tauri::async_runtime::spawn(async move {
            mgr_commit
              .wait_paint_and_finalize_desktop(
                &app_commit,
                key_commit,
                view_instance_id,
                loaded_url,
                expected_gen,
                false,
              )
              .await;
          });
        }
      }
    });

    #[cfg(target_os = "macos")]
    {
      let _ = profile_dir;
      builder = builder
        .data_store_identifier(*parsed_uuid.as_bytes())
        .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15");
    }

    #[cfg(not(target_os = "macos"))]
    {
      let _ = parsed_uuid;
      builder = builder.data_directory(profile_dir.to_path_buf());
    }

    if provider_spec.info.id.is_hark() {
      builder = builder.background_color(tauri::webview::Color(23, 29, 47, 255));
    }

    builder
  }

  #[cfg(desktop)]
  fn initial_hidden_child_rect(
    main_win: &tauri::Window,
  ) -> (tauri::LogicalPosition<f64>, tauri::LogicalSize<f64>) {
    let (win_w, win_h) = match (main_win.inner_size(), main_win.scale_factor()) {
      (Ok(phys), Ok(scale)) if scale > 0.0 => {
        ((phys.width as f64) / scale, (phys.height as f64) / scale)
      }
      _ => (1280.0, 800.0),
    };
    let left_w = win_w.min(LEFT_PANE_WIDTH);
    let right_w = (win_w - left_w).max(600.0);
    let right_h = (win_h - DESKTOP_WEBVIEW_TOP_OFFSET).max(360.0);
    (
      tauri::LogicalPosition::new(win_w.max(2000.0) + 1000.0, DESKTOP_WEBVIEW_TOP_OFFSET),
      tauri::LogicalSize::new(right_w, right_h),
    )
  }

  #[cfg(desktop)]
  fn discard_desktop_view_locked(
    &self,
    app: &AppHandle,
    locked: &mut InnerState,
    key: &AccountKey,
    view_instance_id: u64,
    notice: String,
  ) -> bool {
    if !Self::is_view_instance_valid(locked, key, view_instance_id) {
      return false;
    }
    if let Some(entry) = locked.warm_pool.remove(key) {
      Self::close_warm_entry(app, entry);
    }
    if locked.active_slot.as_ref().is_some_and(|slot| slot.view_instance_id == view_instance_id) {
      locked.active_slot = None;
      self.active_view_id.store(0, Ordering::SeqCst);
      locked.notice = Some(notice);
      Self::apply_desktop_layout_locked(app, locked);
    }
    true
  }

  #[cfg(desktop)]
  #[allow(clippy::too_many_arguments)]
  async fn attach_desktop_account_webview(
    self: &Arc<Self>,
    app: &AppHandle,
    key: &AccountKey,
    parsed_uuid: Uuid,
    profile_dir: &std::path::Path,
    webview_label: &str,
    view_instance_id: u64,
    alive_flag: &Arc<AtomicBool>,
    load_gen: &Arc<AtomicU64>,
  ) -> Result<(), String> {
    let main_win = app.get_window("main").ok_or_else(|| "主窗口不存在".to_string())?;
    let (init_pos, init_size) = Self::initial_hidden_child_rect(&main_win);
    // Windows 快照过期时的重建次数上限（见创建后复核）：最多重建 2 次、
    // 共建 3 次，每次创建本身还可能排队 + 等旧进程退出 12 秒，不无限拖。
    #[cfg(windows)]
    let mut stale_retries = 0u8;

    loop {
      let (proxy_url, timezone, provider_spec) = {
        let locked = self.inner.lock().await;
        if !Self::is_view_instance_valid(&locked, key, view_instance_id) {
          return Ok(());
        }
        let spec = resolve_provider(&key.provider_id)
          .ok_or_else(|| "未找到对应的服务配置".to_string())?;
        let account = locked
          .store
          .accounts
          .iter()
          .find(|account| account.provider_id == key.provider_id && account.uuid == key.uuid)
          .ok_or_else(|| "账号不存在，已阻止加载".to_string())?;
        (
          Self::resolve_account_effective_proxy(&locked.store, account)?,
          account.timezone.clone(),
          spec,
        )
      };
      // Windows 走按 profile 串行化的统一入口：快照只取一次，闭包同步
      // 重建 builder。alive_flag 只在 close_warm_entry 清除，故闭包里查
      // 它能及时放弃已被关掉的实例（关视图/淘汰/非活动页换节点等），
      // 但保证不了快照仍是当前配置——活动页 failover 与解绑不关页、
      // 新绑池/手工分配不必然关页、同步改节点或时区也不关页，所以
      // 创建成功后还要复核（见下）。非 Windows 保留原直建逻辑。
      #[cfg(windows)]
      let result = platform::create_windows_account_webview(
        &main_win,
        profile_dir,
        init_pos,
        init_size,
        || {
          if !alive_flag.load(Ordering::SeqCst) {
            return Err("账号视图创建已取消".to_string());
          }
          let builder = self.build_desktop_account_webview(
            app,
            key.clone(),
            provider_spec.clone(),
            parsed_uuid,
            profile_dir,
            proxy_url.as_ref(),
            timezone.as_deref(),
            webview_label,
            view_instance_id,
            Arc::new(AtomicBool::new(true)),
            Arc::clone(alive_flag),
            Arc::clone(load_gen),
          );
          platform::with_windows_account_proxy(builder, proxy_url.as_ref(), &app.config().identifier)
        },
      )
      .await;
      #[cfg(not(windows))]
      let result = {
        let builder = self.build_desktop_account_webview(
          app,
          key.clone(),
          provider_spec,
          parsed_uuid,
          profile_dir,
          proxy_url.as_ref(),
          timezone.as_deref(),
          webview_label,
          view_instance_id,
          Arc::new(AtomicBool::new(true)),
          Arc::clone(alive_flag),
          Arc::clone(load_gen),
        );
        main_win
          .add_child(builder, init_pos, init_size)
          .map_err(|err| format!("创建独立账号视图失败: {err}"))
      };

      match result {
        Ok(webview) => {
          #[cfg(windows)]
          {
            // 排队 + 等旧进程退出期间配置可能已变，而初始页只是
            // about:blank、尚未导航，所以导航前复核还来得及：
            // None=实例已失效，Some(true)=仍是当前配置，
            // Some(false)=快照过期（账号没了/代理解析失败/代理或时区
            // 变了）。池账号换节点时本地桥地址不变，复核里的 resolve
            // 会顺带把桥上游切到当前节点，故相等即正确放行；路由被
            // 移除后重建的桥端口不同，会判过期。服务配置按账号键静态
            // 解析，不会变。过期就关掉刚建的页重取快照（解析失败/账号
            // 没了会在下一轮快照处报原错误）；同标签重建靠 close 同步
            // 注销标签，不同代理再撞旧进程占用则由入口等其退出。
            let state = {
              let locked = self.inner.lock().await;
              if !Self::is_view_instance_valid(&locked, key, view_instance_id) {
                None
              } else {
                Some(
                  locked
                    .store
                    .accounts
                    .iter()
                    .find(|account| {
                      account.provider_id == key.provider_id && account.uuid == key.uuid
                    })
                    .is_some_and(|account| {
                      Self::resolve_account_effective_proxy(&locked.store, account)
                        .is_ok_and(|current| current == proxy_url)
                        && account.timezone == timezone
                    }),
                )
              }
            };
            if state != Some(true) {
              if state.is_none() {
                let _ = webview.close();
                return Ok(());
              }
              if webview.close().is_err() {
                return Err("账号代理配置在打开期间发生变化，请稍后重新打开账号".to_string());
              }
              if stale_retries >= 2 {
                return Err("账号代理配置在打开期间发生变化，请稍后重新打开账号".to_string());
              }
              stale_retries += 1;
              continue;
            }
          }
          let keep_behind = {
            let locked = self.inner.lock().await;
            cfg!(target_os = "macos")
              && locked.active_slot.as_ref().is_none_or(|s| !s.committed)
              && locked.in_flight_group_members.contains_key(key)
          };
          if keep_behind {
            #[cfg(target_os = "macos")]
            if let Some(mgr_wv) = app.get_webview("manager") {
              platform::raise_macos_webview_to_front(&mgr_wv);
            }
          } else {
            let _ = webview.hide();
          }
          return self
            .navigate_desktop_account(app, &webview, key, view_instance_id, load_gen)
            .await;
        }
        Err(err) => {
          // Windows 闭包的已取消、或创建失败时实例已被关掉：按原有效性
          // 语义静默结束，不给已丢弃的实例报错。入口的超时/创建失败
          // 文案与原重试循环相同。
          #[cfg(windows)]
          if !alive_flag.load(Ordering::SeqCst) {
            return Ok(());
          }
          return Err(err);
        }
      }
    }
  }

  #[cfg(desktop)]
  async fn navigate_desktop_account(
    self: &Arc<Self>,
    app: &AppHandle,
    webview: &tauri::Webview,
    key: &AccountKey,
    view_instance_id: u64,
    load_gen: &Arc<AtomicU64>,
  ) -> Result<(), String> {
    let _ = load_gen;
    let (proxy_url, timezone, uuid, profile_dir, entry_url_str) = {
      let mut locked = self.inner.lock().await;
      if !Self::is_view_instance_valid(&locked, key, view_instance_id) {
        drop(locked);
        let _ = webview.close();
        return Ok(());
      }
      let spec = resolve_provider(&key.provider_id)
        .ok_or_else(|| "未找到对应的服务配置".to_string())?;
      let pending_url = locked.pending_open_urls.remove(key);
      let account = locked
        .store
        .accounts
        .iter()
        .find(|account| account.provider_id == key.provider_id && account.uuid == key.uuid)
        .ok_or_else(|| "账号不存在，已阻止加载".to_string())?;
      let proxy_url = Self::resolve_account_effective_proxy(&locked.store, account)?;
      let timezone = account.timezone.clone();
      let uuid = Uuid::parse_str(&key.uuid).map_err(|err| format!("非法 UUID: {err}"))?;
      let profile_dir = locked.app_data_dir.join("profiles").join(&key.uuid);
      (proxy_url, timezone, uuid, profile_dir, pending_url.unwrap_or(spec.info.entry_url))
    };
    let uses_proxy = proxy_url.is_some();

    platform::verify_desktop_profile_binding(webview, uuid, &profile_dir).await?;
    #[cfg(windows)]
    platform::configure_windows_timezone(webview, timezone.as_deref()).await?;
    #[cfg(not(windows))]
    let _ = timezone;
    #[cfg(target_os = "macos")]
    platform::configure_desktop_proxy(webview, proxy_url).await?;
    #[cfg(target_os = "macos")]
    if uses_proxy {
      let mgr = Arc::clone(self);
      let app = app.clone();
      let key = key.clone();
      platform::on_macos_navigation_failed(webview, move || {
        let mgr = Arc::clone(&mgr);
        let app = app.clone();
        let key = key.clone();
        tauri::async_runtime::spawn(async move {
          mgr
            .fail_initial_proxy_load(
              &app,
              key,
              view_instance_id,
              "页面加载失败，请检查该账号的代理地址和连接",
            )
            .await;
        });
      })
      .await?;
    }
    #[cfg(windows)]
    if uses_proxy {
      let mgr = Arc::clone(self);
      let app = app.clone();
      let key = key.clone();
      let load_gen_win = Arc::clone(load_gen);
      platform::on_windows_navigation_completed(webview, move |result| {
        let mgr = Arc::clone(&mgr);
        let app = app.clone();
        let key = key.clone();
        let load_gen_cb = Arc::clone(&load_gen_win);
        tauri::async_runtime::spawn(async move {
          match result {
            Ok(url) => {
              let expected_gen = load_gen_cb.fetch_add(1, Ordering::SeqCst) + 1;
              mgr
                .wait_paint_and_finalize_desktop(
                  &app,
                  key,
                  view_instance_id,
                  url,
                  expected_gen,
                  false,
                )
                .await;
            }
            Err(()) => {
              mgr.fail_initial_proxy_load(
                &app,
                key,
                view_instance_id,
                "页面加载失败，请检查该账号的代理地址和连接",
              )
              .await;
            }
          }
        });
      })
      .await?;
    }

    // Gemini 多 Google 账号：入口带持久化序号 /u/<n>/app，
    // 避免进默认号或跳账号选择器（与协议侧身份保持一致）。
    #[cfg(windows)]
    let entry_url_str = if key.provider_id.is_gemini()
      && entry_url_str == "https://gemini.google.com/app"
    {
      match platform::read_windows_cookie_specs(webview, vec!["google.com".to_string()]).await {
        Ok(specs) => {
          let header = specs
            .iter()
            .filter(|s| !s.name.trim().is_empty())
            .map(|s| format!("{}={}", s.name.trim(), s.value))
            .collect::<Vec<_>>()
            .join("; ");
          let auth_user =
            crate::protocol_gemini::persisted_auth_user(&profile_dir, &header);
          crate::protocol_gemini::gemini_web_entry_url(auth_user)
        }
        Err(_) => entry_url_str,
      }
    } else {
      entry_url_str
    };
    let entry_url = entry_url_str
      .parse()
      .map_err(|err| format!("服务入口地址错误: {err}"))?;
    {
      let locked = self.inner.lock().await;
      if !Self::is_view_instance_valid(&locked, key, view_instance_id) {
        drop(locked);
        let _ = webview.close();
        return Ok(());
      }
    }
    crate::page_obs::record_key(
      key,
      Some(view_instance_id),
      "life",
      "entry_nav",
      serde_json::json!({
        "host": crate::page_obs::url_host_cat(&entry_url),
        "path": crate::page_obs::url_path_cat(&entry_url),
        "proxy": uses_proxy
      }),
    );
    #[cfg(windows)]
    if key.provider_id.is_gemini() {
      // 导航前把协议轮换的 PSIDTS 注入网页仓；注入失败不阻断
      // 打开（网页仓原 Cookie 可能仍有效），失效时走重新登录路径。
      let _ = Self::sync_gemini_rotated_cookie_to_webview(webview, &profile_dir).await;
    }
    webview.navigate(entry_url).map_err(|err| format!("导航到服务入口失败: {err}"))?;

    if uses_proxy {
      let mgr = Arc::clone(self);
      let app = app.clone();
      let key = key.clone();
      tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        mgr.fail_initial_proxy_load(
          &app,
          key,
          view_instance_id,
          "页面加载超时，请检查该账号的代理地址和连接",
        )
        .await;
      });
    }
    Ok(())
  }

  #[cfg(desktop)]
  async fn fail_initial_proxy_load(
    &self,
    app: &AppHandle,
    key: AccountKey,
    view_instance_id: u64,
    notice: &str,
  ) {
    let mut locked = self.inner.lock().await;
    if locked
      .warm_pool
      .get(&key)
      .is_some_and(|entry| entry.paint_ready || entry.navigation_reached)
    {
      return;
    }
    if self.discard_desktop_view_locked(app, &mut locked, &key, view_instance_id, notice.to_owned()) {
      // 30 秒超时任务无条件醒来，只有真丢弃了页面才算初始加载失败。
      crate::page_obs::record_key(
        &key,
        Some(view_instance_id),
        "life",
        "initial_load_fail",
        serde_json::json!({
          "reason": if notice.contains("超时") {
            "timeout"
          } else if notice.contains("加载失败") {
            "load_fail"
          } else {
            "other"
          }
        }),
      );
      locked.prewarm_failed.insert(key);
      self.emit_snapshot(app, &Self::snapshot_from_locked(&locked));
    }
  }

  #[cfg(desktop)]
  async fn open_desktop_session(
    self: &Arc<Self>,
    app: &AppHandle,
    account: AccountRecord,
    app_data_dir: PathBuf,
    expected_seq: u64,
    view_instance_id: u64,
    is_cold_start: bool,
  ) -> Result<ManagerSnapshot, String> {
    let parsed_uuid = Uuid::parse_str(&account.uuid).map_err(|e| format!("非法 UUID: {e}"))?;
    let profile_dir = app_data_dir.join("profiles").join(&account.uuid);

    #[cfg(windows)]
    if is_cold_start && !profile_dir.exists() {
      let mut locked = self.inner.lock().await;
      locked.notice = Some("上次已提交账号的 Windows WebView2 资料目录缺失，已停留在管理页".to_string());
      return Ok(Self::snapshot_from_locked(&locked));
    }
    #[cfg(not(windows))]
    let _ = is_cold_start;

    #[cfg(windows)]
    std::fs::create_dir_all(&profile_dir).map_err(|e| format!("创建资料目录失败: {e}"))?;

    let webview_label = format!("account-{view_instance_id}");
    let alive_flag = Arc::new(AtomicBool::new(true));
    let load_gen = Arc::new(AtomicU64::new(0));
    let key = AccountKey {
      provider_id: account.provider_id,
      uuid: account.uuid.clone(),
    };

    let loading_snap = {
      let mut locked = self.inner.lock().await;
      if self.current_seq.load(Ordering::SeqCst) != expected_seq {
        return Ok(Self::snapshot_from_locked(&locked));
      }
      if let Some(entry) = locked.warm_pool.remove(&key) {
        Self::close_warm_entry(app, entry);
      }
      locked.active_slot = Some(ActiveSessionSlot {
        account_key: key.clone(),
        view_instance_id,
        switch_seq: expected_seq,
        committed: false,
      });
      self.active_view_id.store(view_instance_id, Ordering::SeqCst);
      locked.warm_pool.insert(
        key.clone(),
        WarmDesktopEntry {
          account_key: key.clone(),
          view_instance_id,
          webview_label: webview_label.clone(),
          popup_label: None,
          paint_ready: false,
          staged_painted: false,
          navigation_reached: false,
          load_gen: Arc::clone(&load_gen),
          last_url: None,
          captured_identity_hint: None,
          watcher_running: false,
          probe_notify: Arc::new(tokio::sync::Notify::new()),
          last_used_ms: now_ms(),
          created_ms: now_ms(),
          alive_flag: Arc::clone(&alive_flag),
          page_error_retries: 0,
          page_error_retry_pending: None,
          page_error_retry_seq: 0,
        },
      );
      let max_warm = Self::effective_max_warm_views(&locked.store.settings);
      Self::evict_warm_pool_if_needed(app, &mut locked, Some(&key), max_warm);
      Self::apply_desktop_layout_locked(app, &locked);
      Self::snapshot_from_locked(&locked)
    };
    crate::page_obs::record_key(
      &key,
      Some(view_instance_id),
      "life",
      "view_insert",
      serde_json::json!({ "mode": "cold" }),
    );
    self.emit_snapshot(app, &loading_snap);

    // v0.4.1 切号卡顿修复：建 WebView2 放到后台，命令立即返回 loading
    // 快照，前端 busy 先释放、左栏还能继续点（过期创建由 seq/实例守卫丢弃）。
    let mgr_open = Arc::clone(self);
    let app_open = app.clone();
    let key_open = key.clone();
    let profile_dir_open = profile_dir.clone();
    let webview_label_open = webview_label.clone();
    let alive_flag_open = Arc::clone(&alive_flag);
    let load_gen_open = Arc::clone(&load_gen);
    tauri::async_runtime::spawn(async move {
      let result = mgr_open
        .attach_desktop_account_webview(
          &app_open,
          &key_open,
          parsed_uuid,
          &profile_dir_open,
          &webview_label_open,
          view_instance_id,
          &alive_flag_open,
          &load_gen_open,
        )
        .await;
      if let Err(err) = result {
        let snap_opt = {
          let mut locked = mgr_open.inner.lock().await;
          if mgr_open.discard_desktop_view_locked(
            &app_open,
            &mut locked,
            &key_open,
            view_instance_id,
            err,
          ) {
            Some(Self::snapshot_from_locked(&locked))
          } else {
            None
          }
        };
        if let Some(snap) = snap_opt {
          mgr_open.emit_snapshot(&app_open, &snap);
        }
        return;
      }
      let locked = mgr_open.inner.lock().await;
      if locked.active_slot.as_ref().is_some_and(|slot| {
        slot.account_key == key_open
          && slot.view_instance_id == view_instance_id
          && !slot.committed
      }) {
        Self::apply_desktop_layout_locked(&app_open, &locked);
      }
    });

    Ok(loading_snap)
  }

  #[cfg(desktop)]
  async fn eval_paint_ready(webview: &tauri::Webview) -> bool {
    let (tx, rx) = tokio::sync::oneshot::channel::<String>();
    let tx_cell = Arc::new(std::sync::Mutex::new(Some(tx)));
    let tx_inner = Arc::clone(&tx_cell);
    if webview
      .eval_with_callback(DOM_PAINT_READY_JS, move |raw| {
        if let Some(sender) = tx_inner.lock().unwrap().take() {
          let _ = sender.send(raw);
        }
      })
      .is_err()
    {
      return false;
    }

    match tokio::time::timeout(std::time::Duration::from_millis(600), rx).await {
      Ok(Ok(raw)) => raw.trim() == "true",
      _ => false,
    }
  }

  #[cfg(desktop)]
  async fn wait_paint_and_finalize_desktop(
    self: &Arc<Self>,
    app: &AppHandle,
    key: AccountKey,
    view_instance_id: u64,
    loaded_url: Url,
    expected_load_gen: u64,
    reset_paint_state: bool,
  ) {
    let wait_params = {
      let mut locked = self.inner.lock().await;
      let Some(spec) = resolve_provider(&key.provider_id) else {
        return;
      };
      if classify_top_level_url(&spec, &loaded_url, false) != NavigationDecision::AllowHttps {
        return;
      }
      locked.warm_pool.get_mut(&key).and_then(|e| {
        if e.view_instance_id == view_instance_id
          && e.load_gen.load(Ordering::SeqCst) == expected_load_gen
        {
          e.navigation_reached = true;
          Some((
            e.webview_label.clone(),
            e.paint_ready,
            Arc::clone(&e.alive_flag),
            Arc::clone(&e.load_gen),
          ))
        } else {
          None
        }
      })
    };

    let Some((wv_label, already_ready, alive_flag, load_gen)) = wait_params else {
      return;
    };

    if !already_ready || reset_paint_state {
      if reset_paint_state {
        if let Some(wv) = app.get_webview(&wv_label) {
          let _ = wv.eval("window.__maamReadySince = 0; window.__maamReadyFrames = 0;");
        }
      }
      // v0.6.0：前台等待满 2.5s 直接放行（判据不达标也先显示，
      // 好过白屏干等十几秒），前台轮询加密到 50/100ms。
      let mut fg_wait_started: Option<std::time::Instant> = None;
      for tick in 0..100 {
        if !alive_flag.load(Ordering::SeqCst)
          || load_gen.load(Ordering::SeqCst) != expected_load_gen
        {
          return;
        }
        let is_fg_now = {
          let locked = self.inner.lock().await;
          locked.active_slot.as_ref().is_some_and(|s| {
            s.account_key == key && s.view_instance_id == view_instance_id && !s.committed
          })
        };
        if is_fg_now {
          let started = fg_wait_started.get_or_insert_with(std::time::Instant::now);
          if started.elapsed() >= std::time::Duration::from_millis(2500) {
            break;
          }
        } else {
          fg_wait_started = None;
        }
        let Some(wv) = app.get_webview(&wv_label) else {
          return;
        };
        let sleep_ms = if is_fg_now {
          if tick < 20 { 50 } else { 100 }
        } else if tick < 20 {
          80
        } else {
          150
        };
        #[cfg(target_os = "macos")]
        if platform::is_macos_webview_loading(&wv).await {
          tokio::time::sleep(std::time::Duration::from_millis(sleep_ms)).await;
          continue;
        }
        if Self::eval_paint_ready(&wv).await {
          tokio::time::sleep(std::time::Duration::from_millis(60)).await;
          if !alive_flag.load(Ordering::SeqCst)
            || load_gen.load(Ordering::SeqCst) != expected_load_gen
          {
            return;
          }
          #[cfg(target_os = "macos")]
          if platform::is_macos_webview_loading(&wv).await {
            continue;
          }
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(sleep_ms))
          .await;
      }
    }

    let check_params = {
      let locked = self.inner.lock().await;
      locked.warm_pool.get(&key).and_then(|e| {
        if e.view_instance_id == view_instance_id {
          Some((
            e.webview_label.clone(),
            locked.app_data_dir.join("profiles").join(&key.uuid),
          ))
        } else {
          None
        }
      })
    };

    let Some((wv_label, expected_dir)) = check_params else {
      return;
    };
    let Ok(parsed_uuid) = Uuid::parse_str(&key.uuid) else {
      return;
    };
    let Some(wv) = app.get_webview(&wv_label) else {
      return;
    };

    if let Err(err) =
      platform::verify_desktop_profile_binding(&wv, parsed_uuid, &expected_dir).await
    {
      let snap = {
        let mut locked = self.inner.lock().await;
        if !self.discard_desktop_view_locked(app, &mut locked, &key, view_instance_id, err) {
          return;
        }
        Self::snapshot_from_locked(&locked)
      };
      self.emit_snapshot(app, &snap);
      return;
    }

    let (snap_opt, start_watcher, probe_notify_opt) = {
      let mut locked = self.inner.lock().await;
      if !locked.conflicts.is_empty() || locked.store.pending_cleanup.contains(&key) {
        if let Some(entry) = locked.warm_pool.remove(&key) {
          Self::close_warm_entry(app, entry);
        }
        return;
      }
      let Some(acc) = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        .cloned()
      else {
        if let Some(entry) = locked.warm_pool.remove(&key) {
          Self::close_warm_entry(app, entry);
        }
        return;
      };

      let is_foreground_waiting = locked
        .active_slot
        .as_ref()
        .map(|s| s.account_key == key && s.view_instance_id == view_instance_id && !s.committed)
        .unwrap_or(false);

      let mut need_watcher = false;
      let probe_notify;
      if let Some(entry) = locked.warm_pool.get_mut(&key) {
        if entry.view_instance_id != view_instance_id
          || entry.load_gen.load(Ordering::SeqCst) != expected_load_gen
        {
          return;
        }
        entry.paint_ready = true;
        if is_foreground_waiting {
          entry.staged_painted = true;
        }
        entry.last_url = Some(loaded_url);
        if !entry.watcher_running {
          entry.watcher_running = true;
          need_watcher = true;
        }
        probe_notify = Arc::clone(&entry.probe_notify);
      } else {
        return;
      }

      if is_foreground_waiting {
        let prev_last = locked.store.last_committed.clone();
        locked.store.last_committed = Some(key.clone());
        if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
          locked.store.last_committed = prev_last;
          // 旁路离开前台（写盘失败回管理页）：同样按离开时刻记，
          // 免得这页带着旧/0 时间戳立刻被闲置回收。
          if let Some(entry) = locked.warm_pool.get_mut(&key) {
            entry.last_used_ms = now_ms();
          }
          locked.active_slot = None;
          self.active_view_id.store(0, Ordering::SeqCst);
          locked.notice = Some(format!("提交账号记录写盘失败，已回退管理页: {err}"));
          Self::apply_desktop_layout_locked(app, &locked);
          (Some(Self::snapshot_from_locked(&locked)), false, None)
        } else {
          if let Some(slot) = &mut locked.active_slot {
            slot.committed = true;
          }
          if let Some(entry) = locked.warm_pool.get_mut(&key) {
            entry.last_used_ms = now_ms();
          }
          locked
            .last_active_per_provider
            .insert(key.provider_id.clone(), key.clone());
          let short_name = resolve_provider(&key.provider_id)
            .map(|s| s.info.short_name)
            .unwrap_or_else(|| key.provider_id.as_str().to_string());
          let title = format!("{short_name} · {}", acc.alias);
          if let Some(main_win) = app.get_window("main") {
            let _ = main_win.set_title(&title);
          }
          Self::apply_desktop_layout_locked(app, &locked);
          (Some(Self::snapshot_from_locked(&locked)), need_watcher, Some(probe_notify))
        }
      } else {
        (Some(Self::snapshot_from_locked(&locked)), need_watcher, Some(probe_notify))
      }
    };

    if let Some(probe_notify) = probe_notify_opt {
      if start_watcher {
        self.spawn_desktop_identity_watcher(app.clone(), key, view_instance_id, probe_notify);
      } else {
        probe_notify.notify_one();
      }
    }

    if let Some(snap) = snap_opt {
      self.emit_snapshot(app, &snap);
    }

    let mgr_next = Arc::clone(self);
    let app_next = app.clone();
    tauri::async_runtime::spawn(async move {
      tokio::time::sleep(std::time::Duration::from_millis(350)).await;
      mgr_next.prewarm_next_cold_account(&app_next).await;
    });
  }

  #[cfg(desktop)]
  async fn prewarm_desktop_account(
    self: &Arc<Self>,
    app: &AppHandle,
    account: AccountRecord,
  ) -> Result<(), String> {
    self
      .prewarm_desktop_account_with_limit(app, account, false, true)
      .await
  }

  #[cfg(desktop)]
  async fn prewarm_desktop_account_with_limit(
    self: &Arc<Self>,
    app: &AppHandle,
    account: AccountRecord,
    allow_evict_for_group: bool,
    automatic_current_provider: bool,
  ) -> Result<(), String> {
    let key = AccountKey {
      provider_id: account.provider_id,
      uuid: account.uuid.clone(),
    };
    let app_data_dir = {
      let mut locked = self.inner.lock().await;
      if locked.warm_pool.contains_key(&key) {
        return Ok(());
      }
      // 自动链选完候选后用户可能立刻切平台/进群聊：真正建页前
      // 再验一次。悬停指定账号与群聊显式建页不走这道闸。
      if automatic_current_provider
        && (locked.selected_provider_id != key.provider_id
          || locked.active_group_id.is_some())
      {
        return Ok(());
      }
      if !allow_evict_for_group && Self::external_browser_running_for_key(&key) {
        return Ok(());
      }
      if locked.store.pending_cleanup.contains(&key) {
        return Err("账号资料正在清理".to_string());
      }
      if !allow_evict_for_group
        && locked.store.settings.isolate_same_proxy_keep_alive
        && Self::has_warm_proxy_conflict(&locked, &key)
      {
        return Ok(());
      }
      let max_warm = Self::effective_max_warm_views(&locked.store.settings);
      if allow_evict_for_group && locked.warm_pool.len() >= max_warm {
        Self::evict_warm_pool_if_needed(
          app,
          &mut locked,
          Some(&key),
          max_warm.saturating_sub(1),
        );
      }
      if locked.warm_pool.len() >= max_warm {
        return if allow_evict_for_group {
          Err("后台常驻窗口数已达上限，请减少当前群聊或活跃会话后重试".to_string())
        } else {
          Ok(())
        };
      }
      locked.app_data_dir.clone()
    };

    let parsed_uuid = Uuid::parse_str(&account.uuid).map_err(|e| format!("非法 UUID: {e}"))?;
    let profile_dir = app_data_dir.join("profiles").join(&account.uuid);

    #[cfg(windows)]
    std::fs::create_dir_all(&profile_dir).map_err(|e| format!("创建资料目录失败: {e}"))?;

    let view_instance_id = self.view_counter.fetch_add(1, Ordering::SeqCst);
    let webview_label = format!("account-{view_instance_id}");
    let alive_flag = Arc::new(AtomicBool::new(true));
    let load_gen = Arc::new(AtomicU64::new(0));

    {
      let mut locked = self.inner.lock().await;
      let max_warm = Self::effective_max_warm_views(&locked.store.settings);
      if locked.warm_pool.contains_key(&key)
        || (automatic_current_provider
          && (locked.selected_provider_id != key.provider_id
            || locked.active_group_id.is_some()))
        || locked.store.pending_cleanup.contains(&key)
        || locked.warm_pool.len() >= max_warm
        || (!allow_evict_for_group
          && locked.store.settings.isolate_same_proxy_keep_alive
          && Self::has_warm_proxy_conflict(&locked, &key))
        || !locked.store.accounts.iter().any(|record| {
          record.provider_id == key.provider_id && record.uuid == key.uuid
        })
      {
        return Ok(());
      }
      locked.warm_pool.insert(
        key.clone(),
        WarmDesktopEntry {
          account_key: key.clone(),
          view_instance_id,
          webview_label: webview_label.clone(),
          popup_label: None,
          paint_ready: false,
          staged_painted: false,
          navigation_reached: false,
          load_gen: Arc::clone(&load_gen),
          last_url: None,
          captured_identity_hint: None,
          watcher_running: false,
          probe_notify: Arc::new(tokio::sync::Notify::new()),
          last_used_ms: 0,
          created_ms: now_ms(),
          alive_flag: Arc::clone(&alive_flag),
          page_error_retries: 0,
          page_error_retry_pending: None,
          page_error_retry_seq: 0,
        },
      );
    }

    crate::page_obs::record_key(
      &key,
      Some(view_instance_id),
      "life",
      "view_insert",
      serde_json::json!({ "mode": "prewarm" }),
    );
    let result = self
      .attach_desktop_account_webview(
        app, &key, parsed_uuid, &profile_dir, &webview_label, view_instance_id, &alive_flag, &load_gen,
      )
      .await;
    if let Err(err) = result {
      let mut locked = self.inner.lock().await;
      if self.discard_desktop_view_locked(app, &mut locked, &key, view_instance_id, err.clone()) {
        return Err(err);
      }
    }

    {
      let locked = self.inner.lock().await;
      if locked.in_flight_group_members.contains_key(&key) {
        Self::apply_desktop_layout_locked(app, &locked);
      }
    }

    Ok(())
  }

  /// 悬停预热指定冷账号：用户意图优先，不受后台预热并发闸与
  /// 「群聊开着」闸限制（后台链式预热仍受两闸）。仍守设置上限、
  /// 同代理隔离与失败记录——死节点/加载失败过的号不因每次悬停
  /// 反复重试；满额淘汰遵守当前/在飞/待授权/未就绪保护。
  pub async fn prewarm_account(
    self: &Arc<Self>,
    app: &AppHandle,
    raw_provider: &str,
    raw_uuid: &str,
  ) -> Result<(), String> {
    #[cfg(not(desktop))]
    {
      let _ = (app, raw_provider, raw_uuid);
      Ok(())
    }
    #[cfg(desktop)]
    {
      let Some(provider_id) = ProviderId::parse(raw_provider) else {
        return Ok(());
      };
      let Some(uuid) = normalize_uuid(raw_uuid) else {
        return Ok(());
      };
      if provider_id.is_external() {
        return Ok(());
      }
      if !resolve_provider(&provider_id).is_some_and(|s| s.info.enabled) {
        return Ok(());
      }
      let key = AccountKey { provider_id, uuid };
      let acc_opt = {
        let mut locked = self.inner.lock().await;
        if locked.warm_pool.contains_key(&key)
          || Self::external_browser_running_for_key(&key)
          || locked.store.pending_cleanup.contains(&key)
          || locked.prewarm_failed.contains(&key)
          || (locked.store.settings.isolate_same_proxy_keep_alive
            && Self::has_warm_proxy_conflict(&locked, &key))
        {
          return Ok(());
        }
        let Some(acc) = locked
          .store
          .accounts
          .iter()
          .find(|a| {
            a.provider_id == key.provider_id
              && a.uuid == key.uuid
              // Gemini 网页实验只手动打开，悬停不预热（风控/资源）。
              && !a.provider_id.is_gemini()
              && !Self::uses_native_direct_stage(a)
          })
          .cloned()
        else {
          return Ok(());
        };
        let max_warm = Self::effective_max_warm_views(&locked.store.settings);
        if locked.warm_pool.len() >= max_warm {
          Self::evict_warm_pool_if_needed(
            app,
            &mut locked,
            Some(&key),
            max_warm.saturating_sub(1),
          );
        }
        if locked.warm_pool.len() >= max_warm {
          return Ok(());
        }
        Some(acc)
      };
      if let Some(acc) = acc_opt {
        let mgr = Arc::clone(self);
        let app_h = app.clone();
        tauri::async_runtime::spawn(async move {
          if mgr
            .prewarm_desktop_account_with_limit(&app_h, acc, false, false)
            .await
            .is_err()
          {
            let mut locked = mgr.inner.lock().await;
            locked.prewarm_failed.insert(key);
          }
        });
      }
      Ok(())
    }
  }

  #[cfg(desktop)]
  pub fn prewarm_next_cold_account(
    self: &Arc<Self>,
    app: &AppHandle,
  ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    let mgr = Arc::clone(self);
    let app_handle = app.clone();
    Box::pin(async move {
      let (next_cold, reclaim_snap) = {
        let mut locked = mgr.inner.lock().await;
        let in_flight = locked.warm_pool.values().filter(|e| !e.paint_ready).count();
        let max_warm = Self::effective_max_warm_views(&locked.store.settings);
        if locked.active_group_id.is_some() || in_flight >= MAX_CONCURRENT_PREWARMS {
          (None, None)
        } else {
          let isolate_same_proxy = locked.store.settings.isolate_same_proxy_keep_alive;
          let occupied_proxy_groups: HashSet<String> = if isolate_same_proxy {
            let mut set: HashSet<String> = locked
              .warm_pool
              .keys()
              .map(|k| Self::proxy_group_for_key(&locked, k))
              .collect();
            if let Some(slot) = &locked.active_slot {
              set.insert(Self::proxy_group_for_key(&locked, &slot.account_key));
            }
            set
          } else {
            HashSet::new()
          };
          let is_eligible_cold = |a: &AccountRecord| {
            // Gemini 永不自动预热：lightweight 恒真已排除，这里
            // 再显式守一道，网页实验开启也不例外。
            if a.lightweight_chat || a.provider_id.is_gemini() {
              return false;
            }
            if !resolve_provider(&a.provider_id).is_some_and(|s| s.info.enabled) {
              return false;
            }
            let k = AccountKey {
              provider_id: a.provider_id.clone(),
              uuid: a.uuid.clone(),
            };
            !locked.warm_pool.contains_key(&k)
              && !Self::external_browser_running_for_key(&k)
              && !locked.store.pending_cleanup.contains(&k)
              && !locked.prewarm_failed.contains(&k)
              && (!isolate_same_proxy
                || !occupied_proxy_groups.contains(&Self::normalized_proxy_group(&locked.store, a)))
          };
          let candidates: Vec<AutoPrewarmCandidate> = locked
            .store
            .accounts
            .iter()
            .map(|a| AutoPrewarmCandidate {
              provider_id: a.provider_id.clone(),
              authenticated: a.auth_state == AuthState::Authenticated,
              eligible: is_eligible_cold(a),
            })
            .collect();
          let account = select_auto_prewarm_candidate(
            &candidates,
            &locked.selected_provider_id,
          )
          .and_then(|idx| locked.store.accounts.get(idx).cloned());

          if let Some(account) = account {
            // 来回切平台时旧页面尽量留着：有空位绝不回收；只有
            // 池满且当前平台真有候选，才让其他平台未用预热页
            // 让出建这一页所必需的最小空位，不批量清仓。凑不够
            // 空位就一页也不关，真正用过的页始终不动。
            let needed = auto_prewarm_slots_needed(locked.warm_pool.len(), max_warm);
            if needed == 0 {
              (Some(account), None)
            } else {
              let needs_auth_members = Self::group_needs_auth_members(&locked);
              let active_key = locked
                .active_slot
                .as_ref()
                .map(|slot| slot.account_key.clone());
              let entries: Vec<UnusedPrewarmEntry<AccountKey>> = locked
                .warm_pool
                .iter()
                .map(|(k, entry)| UnusedPrewarmEntry {
                  key: k.clone(),
                  provider_id: k.provider_id.clone(),
                  paint_ready: entry.paint_ready,
                  last_used_ms: entry.last_used_ms,
                  created_ms: entry.created_ms,
                  view_instance_id: entry.view_instance_id,
                  protected: active_key.as_ref() == Some(k)
                    || locked.in_flight_group_members.get(k).copied().unwrap_or(0) > 0
                    || needs_auth_members.contains(k),
                })
                .collect();
              match select_other_provider_unused_prewarm_victims(
                &entries,
                &locked.selected_provider_id,
                needed,
              ) {
                Some(victims) => {
                  for victim in victims {
                    if let Some(entry) = locked.warm_pool.remove(&victim) {
                      Self::close_warm_entry(&app_handle, entry);
                    }
                  }
                  (Some(account), Some(Self::snapshot_from_locked(&locked)))
                }
                None => (None, None),
              }
            }
          } else {
            (None, None)
          }
        }
      };
      if let Some(snap) = reclaim_snap {
        mgr.emit_snapshot(&app_handle, &snap);
      }
      if let Some(account) = next_cold {
        let failed_key = AccountKey {
          provider_id: account.provider_id.clone(),
          uuid: account.uuid.clone(),
        };
        if mgr.prewarm_desktop_account(&app_handle, account).await.is_err() {
          {
            let mut locked = mgr.inner.lock().await;
            locked.prewarm_failed.insert(failed_key);
          }
          tokio::time::sleep(std::time::Duration::from_millis(400)).await;
          mgr.prewarm_next_cold_account(&app_handle).await;
        }
      }
    })
  }

  #[cfg(not(desktop))]
  pub fn prewarm_next_cold_account(
    self: &Arc<Self>,
    _app: &AppHandle,
  ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    Box::pin(async move {})
  }

  #[cfg(desktop)]
  async fn register_desktop_popup(
    &self,
    app: &AppHandle,
    key: AccountKey,
    view_instance_id: u64,
    popup_label: String,
  ) {
    let mut locked = self.inner.lock().await;
    if self.active_view_id.load(Ordering::SeqCst) != view_instance_id {
      if let Some(pw) = app.get_webview_window(&popup_label) {
        let _ = pw.close();
      }
      return;
    }
    let Some(entry) = locked.warm_pool.get_mut(&key) else {
      if let Some(pw) = app.get_webview_window(&popup_label) {
        let _ = pw.close();
      }
      return;
    };
    if entry.view_instance_id != view_instance_id {
      if let Some(pw) = app.get_webview_window(&popup_label) {
        let _ = pw.close();
      }
      return;
    }
    if let Some(prev_popup) = entry.popup_label.replace(popup_label) {
      if let Some(pw) = app.get_webview_window(&prev_popup) {
        let _ = pw.close();
      }
    }
  }

  #[cfg(mobile)]
  async fn open_mobile_session(
    self: &Arc<Self>,
    app: &AppHandle,
    account: AccountRecord,
    expected_seq: u64,
    view_instance_id: u64,
    is_cold_start: bool,
  ) -> Result<ManagerSnapshot, String> {
    let caps = match crate::platform::mobile::check_capabilities(app).await {
      Ok(c) => c,
      Err(err) => {
        let mut locked = self.inner.lock().await;
        locked.notice = Some(format!("检测移动端 WebView 独立容器能力失败: {err}"));
        return Ok(Self::snapshot_from_locked(&locked));
      }
    };

    if !caps.multi_profile_supported {
      let mut locked = self.inner.lock().await;
      #[cfg(target_os = "ios")]
      let msg = "当前系统 WKWebView 不支持独立会话隔离（需 iOS 17+）";
      #[cfg(not(target_os = "ios"))]
      let msg = "当前设备系统 WebView 不支持 MULTI_PROFILE 多资料隔离，请先更新 Android System WebView 后重试";
      locked.notice = Some(msg.to_string());
      return Ok(Self::snapshot_from_locked(&locked));
    }

    if is_cold_start && !caps.profile_names.iter().any(|n| n == &account.uuid) {
      let mut locked = self.inner.lock().await;
      locked.notice = Some("上次已提交账号的系统 Profile 已丢失，已停留在管理页".to_string());
      return Ok(Self::snapshot_from_locked(&locked));
    }

    let key = AccountKey {
      provider_id: account.provider_id.clone(),
      uuid: account.uuid.clone(),
    };

    let (spec, target_entry_url) = {
      let mut locked = self.inner.lock().await;
      if self.current_seq.load(Ordering::SeqCst) != expected_seq {
        return Ok(Self::snapshot_from_locked(&locked));
      }
      let spec = resolve_provider(&account.provider_id)
        .ok_or_else(|| "未找到对应的服务配置".to_string())?;
      let target_entry_url = locked
        .pending_open_urls
        .remove(&key)
        .unwrap_or_else(|| spec.info.entry_url.clone());
      locked.active_slot = Some(ActiveSessionSlot {
        account_key: key,
        view_instance_id,
        switch_seq: expected_seq,
        committed: false,
      });
      (spec, target_entry_url)
    };

    let timezone_init_script = account
      .timezone
      .as_deref()
      .map(platform::build_timezone_override_init_js);
    // 移动端同样 fail-closed：配了池/代理却解析失败就报错，绝不静默直连。
    let resolved_mobile_proxy = if account.proxy_pool_id.is_some() || account.proxy_url.is_some() {
      let mut locked = self.inner.lock().await;
      match Self::resolve_account_effective_proxy(&locked.store, &account) {
        Ok(url) => url.map(|u| platform::format_account_proxy(&u)),
        Err(err) => {
          locked.active_slot = None;
          locked.notice = Some(err);
          return Ok(Self::snapshot_from_locked(&locked));
        }
      }
    } else {
      None
    };
    let payload = crate::platform::mobile::OpenMobileAccountPayload {
      provider_id: account.provider_id.as_str().to_string(),
      provider_name: spec.info.short_name,
      uuid: account.uuid.clone(),
      alias: account.alias.clone(),
      auto_alias: account.auto_alias,
      entry_url: target_entry_url,
      allowed_hosts: spec.allowed_hosts,
      proxy_url: resolved_mobile_proxy,
      timezone: account.timezone.clone(),
      timezone_init_script,
      switch_seq: expected_seq,
      view_instance_id,
      is_cold_start,
    };

    if let Err(err) = crate::platform::mobile::open_account_session(app, payload).await {
      let mut locked = self.inner.lock().await;
      if self.current_seq.load(Ordering::SeqCst) == expected_seq {
        locked.active_slot = None;
        locked.notice = Some(format!("打开独立会话页面失败: {err}"));
      }
      return Ok(Self::snapshot_from_locked(&locked));
    }

    Ok(self.get_snapshot().await)
  }

  #[cfg(mobile)]
  async fn handle_mobile_event(
    self: &Arc<Self>,
    app: &AppHandle,
    event: crate::platform::mobile::MobileSessionEvent,
  ) {
    use crate::platform::mobile::MobileSessionEvent;
    match event {
      MobileSessionEvent::PageCommitVisible {
        provider_id,
        uuid,
        switch_seq,
        view_instance_id,
        url,
      } => {
        let Some(pid) = ProviderId::parse(&provider_id) else {
          return;
        };
        let Some(norm_uuid) = normalize_uuid(&uuid) else {
          return;
        };
        let Ok(parsed_url) = Url::parse(&url) else {
          return;
        };
        self
          .commit_mobile_session(
            app,
            AccountKey {
              provider_id: pid,
              uuid: norm_uuid,
            },
            view_instance_id,
            switch_seq,
            parsed_url,
          )
          .await;
      }
      MobileSessionEvent::IdentityDetected {
        provider_id,
        uuid,
        switch_seq,
        view_instance_id,
        identity,
        avatar_url,
        quota_text,
        quota_percent,
        quota_detail_json,
      } => {
        let Some(pid) = ProviderId::parse(&provider_id) else {
          return;
        };
        let Some(norm_uuid) = normalize_uuid(&uuid) else {
          return;
        };
        let _ = switch_seq;
        let parsed_detail = quota_detail_json
          .as_deref()
          .and_then(|s| serde_json::from_str::<QuotaDetail>(s).ok());
        self
          .apply_detected_metadata(
            app,
            AccountKey {
              provider_id: pid,
              uuid: norm_uuid,
            },
            view_instance_id,
            if identity.is_empty() { None } else { Some(identity) },
            None,
            avatar_url,
            quota_text,
            quota_percent,
            parsed_detail,
          )
          .await;
      }
      MobileSessionEvent::SessionFailed {
        switch_seq,
        view_instance_id,
        reason,
      } => {
        let snap = {
          let mut locked = self.inner.lock().await;
          if self.current_seq.load(Ordering::SeqCst) != switch_seq {
            return;
          }
          let matches = locked
            .active_slot
            .as_ref()
            .map(|s| s.switch_seq == switch_seq && s.view_instance_id == view_instance_id)
            .unwrap_or(false);
          if !matches {
            return;
          }
          locked.active_slot = None;
          locked.notice = Some(reason);
          Self::snapshot_from_locked(&locked)
        };
        self.emit_snapshot(app, &snap);
      }
      MobileSessionEvent::ActivityClosed {
        switch_seq,
        view_instance_id,
      } => {
        let snap = {
          let mut locked = self.inner.lock().await;
          let matches = locked
            .active_slot
            .as_ref()
            .map(|s| s.switch_seq == switch_seq && s.view_instance_id == view_instance_id)
            .unwrap_or(false);
          if !matches {
            return;
          }
          locked.active_slot = None;
          locked.pending_external_auth = None;
          Self::snapshot_from_locked(&locked)
        };
        self.emit_snapshot(app, &snap);
      }
      MobileSessionEvent::ExternalAuthUnavailable {
        switch_seq,
        view_instance_id,
        reason,
      } => {
        let snap = {
          let mut locked = self.inner.lock().await;
          let active_key = locked
            .active_slot
            .as_ref()
            .filter(|s| s.switch_seq == switch_seq && s.view_instance_id == view_instance_id)
            .map(|s| s.account_key.clone());
          let Some(_ak) = active_key else {
            return;
          };
          locked.pending_external_auth = None;
          locked.notice = Some(reason);
          Self::snapshot_from_locked(&locked)
        };
        self.emit_snapshot(app, &snap);
      }
      MobileSessionEvent::RecreateRequested { previous_switch_seq } => {
        let fallback = {
          let mut locked = self.inner.lock().await;
          if self.current_seq.load(Ordering::SeqCst) == previous_switch_seq {
            locked.active_slot = None;
          }
          locked.store.last_committed.clone()
        };
        if let Some(committed_key) = fallback {
          let _ = self.switch_account_internal(app, committed_key, true).await;
        } else {
          let snap = self.get_snapshot().await;
          self.emit_snapshot(app, &snap);
        }
      }
      MobileSessionEvent::UpdateProgress {
        stage,
        downloaded,
        total,
        percent,
        message,
      } => {
        let _ = app.emit(
          "update-progress",
          crate::updater::UpdateProgressEvent {
            stage,
            downloaded,
            total,
            percent,
            message,
          },
        );
      }
      MobileSessionEvent::SessionLoggedOut {
        provider_id,
        uuid,
        switch_seq,
        view_instance_id,
      } => {
        let _ = switch_seq;
        let Some(pid) = ProviderId::parse(&provider_id) else {
          return;
        };
        let Some(norm_uuid) = normalize_uuid(&uuid) else {
          return;
        };
        self
          .apply_logged_out_state(
            app,
            AccountKey {
              provider_id: pid,
              uuid: norm_uuid,
            },
            view_instance_id,
          )
          .await;
      }
    }
  }

  #[cfg(mobile)]
  async fn commit_mobile_session(
    &self,
    app: &AppHandle,
    key: AccountKey,
    view_instance_id: u64,
    expected_seq: u64,
    committed_url: Url,
  ) {
    if self.current_seq.load(Ordering::SeqCst) != expected_seq {
      return;
    }

    let snap_opt = {
      let mut locked = self.inner.lock().await;
      if self.current_seq.load(Ordering::SeqCst) != expected_seq {
        return;
      }
      let Some(spec) = resolve_provider(&key.provider_id) else {
        return;
      };
      if classify_top_level_url(&spec, &committed_url, false) != NavigationDecision::AllowHttps {
        return;
      }
      if !locked.conflicts.is_empty() || locked.store.pending_cleanup.contains(&key) {
        self.hide_foreground_slot(app, expected_seq, &mut locked).await;
        return;
      }
      let Some(acc) = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        .cloned()
      else {
        self.hide_foreground_slot(app, expected_seq, &mut locked).await;
        return;
      };

      let slot_matches = locked
        .active_slot
        .as_ref()
        .map(|s| {
          s.account_key == key
            && s.view_instance_id == view_instance_id
            && s.switch_seq == expected_seq
        })
        .unwrap_or(false);
      if !slot_matches {
        return;
      }

      let prev_last = locked.store.last_committed.clone();
      locked.store.last_committed = Some(key.clone());
      if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
        locked.store.last_committed = prev_last;
        self.hide_foreground_slot(app, expected_seq, &mut locked).await;
        locked.notice = Some(format!("提交账号记录写盘失败，已回退管理页: {err}"));
        Some(Self::snapshot_from_locked(&locked))
      } else {
        if let Some(slot) = &mut locked.active_slot {
          slot.committed = true;
        }
        let title = format!("{} · {}", spec.info.short_name, acc.alias);
        let _ = crate::platform::mobile::update_account_title(app, expected_seq, &title).await;
        Some(Self::snapshot_from_locked(&locked))
      }
    };

    if let Some(snap) = snap_opt {
      self.emit_snapshot(app, &snap);
    }
  }

  #[cfg(desktop)]
  async fn notify_external_auth_policy(
    &self,
    app: &AppHandle,
    key: AccountKey,
    view_instance_id: u64,
  ) {
    let snap_opt = {
      let mut locked = self.inner.lock().await;
      let matches = locked
        .active_slot
        .as_ref()
        .map(|s| s.account_key == key && s.view_instance_id == view_instance_id)
        .unwrap_or(false);
      if !matches {
        return;
      }
      let cur_seq = self.current_seq.load(Ordering::SeqCst);
      let entry_ok = resolve_provider(&key.provider_id)
        .and_then(|spec| {
          Url::parse(&spec.info.entry_url)
            .ok()
            .map(|u| is_verified_callback_origin(&spec, &u))
        })
        .unwrap_or(false);
      locked.pending_external_auth = Some(PendingExternalAuth {
        account_key: key.clone(),
        switch_seq: cur_seq,
        nonce: format!("{}-{}", key.provider_id.as_str(), Uuid::new_v4().simple()),
      });
      if !entry_ok || locked.pending_external_auth.is_some() {
        locked.pending_external_auth = None;
      }
      locked.notice = Some(
        "Google OAuth 按政策禁止内嵌 WebView，请使用邮箱、手机号登录，或点击账号设置使用「导入 Cookie」载入系统浏览器登录态"
          .to_string(),
      );
      Some(Self::snapshot_from_locked(&locked))
    };

    if let Some(snap) = snap_opt {
      self.emit_snapshot(app, &snap);
    }
  }

  #[cfg(desktop)]
  async fn probe_meta_account_center_email(
    self: Arc<Self>,
    app: AppHandle,
    key: AccountKey,
    view_instance_id: u64,
  ) {
    let Ok(meta_url) = Url::parse("https://accountscenter.meta.com/") else {
      return;
    };
    let Ok(parsed_uuid) = Uuid::parse_str(&key.uuid) else {
      return;
    };

    let (proxy, profile_dir) = {
      let locked = self.inner.lock().await;
      if !Self::is_view_instance_valid(&locked, &key, view_instance_id) {
        return;
      }
      let Some(acc) = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid && a.auto_alias)
      else {
        return;
      };
      // 必须用 effective proxy：原始 proxy_url 模板未展开，池账号更是 None（会静默直连
      // accountscenter.meta.com）。解析失败直接放弃探测，绝不回退原始 URL/直连。
      let Ok(proxy) = Self::resolve_account_effective_proxy(&locked.store, acc) else {
        return;
      };
      let p_dir = locked.app_data_dir.join("profiles").join(&key.uuid);
      (proxy, p_dir)
    };

    // Cookie 读取挪出 inner 锁外（旧版持锁 await，会堵住其它账号操作）。
    #[cfg(windows)]
    let has_win_cookies = self
      .read_windows_cookies_for_url(&app, &key, meta_url.clone())
      .await
      .is_ok_and(|(hdr, _)| !hdr.trim().is_empty());
    #[cfg(not(windows))]
    let has_win_cookies = true;

    #[cfg(target_os = "macos")]
    {
      let Ok((hdr, _)) =
        platform::read_macos_cookies_for_url(&app, parsed_uuid, meta_url.clone()).await
      else {
        return;
      };
      if hdr.trim().is_empty() {
        return;
      }
    }
    #[cfg(windows)]
    {
      if !has_win_cookies {
        return;
      }
    }
    #[cfg(not(windows))]
    let _ = has_win_cookies;

    let Some(window) = app.get_window("main") else {
      return;
    };
    let build_probe = || -> Result<tauri::webview::WebviewBuilder<tauri::Wry>, String> {
      let instance_id = self.view_counter.fetch_add(1, Ordering::SeqCst);
      #[allow(unused_mut)]
      let mut builder = tauri::webview::WebviewBuilder::new(
        format!("meta-id-{instance_id}"),
        tauri::WebviewUrl::External("about:blank".parse().expect("valid blank url")),
      )
      .focused(false)
      .on_navigation(|nav_url| {
        if nav_url.as_str() == "about:blank" {
          return true;
        }
        if nav_url.scheme() != "https" {
          return false;
        }
        nav_url
          .host_str()
          .map(|h| {
            let low = h.to_ascii_lowercase();
            low == "meta.com" || low.ends_with(".meta.com")
          })
          .unwrap_or(false)
      });

      #[cfg(target_os = "macos")]
      {
        let _ = &proxy;
        builder = builder
          .data_store_identifier(*parsed_uuid.as_bytes())
          .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15");
      }
      #[cfg(not(target_os = "macos"))]
      {
        builder = builder.data_directory(profile_dir.clone());
      }
      #[cfg(windows)]
      {
        builder = platform::with_windows_account_proxy(
          builder,
          proxy.as_ref(),
          &app.config().identifier,
        )?;
      }
      Ok(builder)
    };

    let (position, size) = Self::initial_hidden_child_rect(&window);
    // Windows 走按 profile 串行化的统一入口，失败仍静默放弃探测；
    // 其余平台原样直建。
    #[cfg(windows)]
    let Ok(temp_wv) =
      platform::create_windows_account_webview(&window, &profile_dir, position, size, build_probe)
        .await
    else {
      return;
    };
    #[cfg(not(windows))]
    let Ok(temp_wv) = build_probe().and_then(|builder| {
      window
        .add_child(builder, position, size)
        .map_err(|err| err.to_string())
    }) else {
      return;
    };
    let _ = temp_wv.hide();
    #[cfg(windows)]
    {
      // 这页接下来真导航到 accountscenter.meta.com，而快照取在读
      // Cookie 之前、创建还可能排队 + 等旧进程退出，窗口比旧直建长
      // 得多：导航前复核实例仍有效、仍需探测、代理仍是快照（池换
      // 节点时桥地址不变，resolve 顺带切上游），对不上就关页静默
      // 放弃，绝不拿旧代理/直连去导航。
      let still_current = {
        let locked = self.inner.lock().await;
        Self::is_view_instance_valid(&locked, &key, view_instance_id)
          && locked
            .store
            .accounts
            .iter()
            .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid && a.auto_alias)
            .is_some_and(|acc| {
              Self::resolve_account_effective_proxy(&locked.store, acc)
                .is_ok_and(|current| current == proxy)
            })
      };
      if !still_current {
        let _ = temp_wv.close();
        return;
      }
    }

    let run_probe = async {
      if platform::verify_desktop_profile_binding(&temp_wv, parsed_uuid, &profile_dir)
        .await
        .is_err()
      {
        return;
      }
      if temp_wv.navigate(meta_url).is_err() {
        return;
      }
      for attempt in 0..16 {
        tokio::time::sleep(std::time::Duration::from_millis(if attempt == 0 { 800 } else { 600 }))
          .await;
        let still_needed = {
          let locked = self.inner.lock().await;
          Self::is_view_instance_valid(&locked, &key, view_instance_id)
            && locked
              .store
              .accounts
              .iter()
              .any(|a| a.provider_id == key.provider_id && a.uuid == key.uuid && a.auto_alias)
        };
        if !still_needed {
          break;
        }
        let Some(probe) = Self::eval_identity_probe(&temp_wv, false).await else {
          continue;
        };
        if probe.logged_out {
          break;
        }
        if !probe.email.is_empty() {
          let _ = self
            .apply_detected_metadata(
              &app,
              key.clone(),
              view_instance_id,
              Some(probe.email),
              None,
              None,
              None,
              None,
              None,
            )
            .await;
          break;
        }
      }
    };

    run_probe.await;
    let _ = temp_wv.close();
  }

  #[cfg(desktop)]
  fn spawn_desktop_identity_watcher(
    self: &Arc<Self>,
    app: AppHandle,
    key: AccountKey,
    view_instance_id: u64,
    probe_notify: Arc<tokio::sync::Notify>,
  ) {
    let mgr = Arc::clone(self);
    tauri::async_runtime::spawn(async move {
      let mut tick_count: u32 = 0;
      let mut consecutive_auth_ticks: u32 = 0;
      let mut consecutive_logged_out: u8 = 0;
      let mut consecutive_page_error: u8 = 0;
      let mut stale_session_reset_done = false;
      let mut has_confirmed_auth = false;
      let mut meta_center_probed = false;
      let mut next_delay_ms: Option<u64> = None;
      // 页面状态观测（只 Muse 真正落盘）：状态跳变与探针失败 streak。
      let mut obs_prev_state: Option<&'static str> = None;
      let mut obs_probe_fail_streak: u64 = 0;
      let mut obs_probe_fail_since: u64 = 0;
      let mut pairing_signal: Option<String> = None;
      loop {
        if let Some(delay_ms) = next_delay_ms.take() {
          if consecutive_logged_out == 1 || consecutive_page_error == 1 {
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
          } else {
            tokio::select! {
              _ = tokio::time::sleep(std::time::Duration::from_millis(delay_ms)) => {},
              _ = probe_notify.notified() => {},
            }
          }
        }
        tick_count = tick_count.saturating_add(1);

        let labels_opt = {
          let locked = mgr.inner.lock().await;
          let account_exists = locked
            .store
            .accounts
            .iter()
            .any(|a| a.provider_id == key.provider_id && a.uuid == key.uuid);
          if !account_exists {
            None
          } else {
            locked.warm_pool.get(&key).and_then(|e| {
              if e.view_instance_id == view_instance_id && e.alive_flag.load(Ordering::SeqCst) {
                Some((e.webview_label.clone(), e.popup_label.clone()))
              } else {
                None
              }
            })
          }
        };

        let Some((wv_label, popup_label)) = labels_opt else {
          let mut locked = mgr.inner.lock().await;
          if let Some(entry) = locked.warm_pool.get_mut(&key) {
            if entry.view_instance_id == view_instance_id {
              entry.watcher_running = false;
            }
          }
          break;
        };

        if let Some(p_label) = popup_label {
          if let Some(p_wv) = app.get_webview(&p_label) {
            if let Some(probe) = Self::eval_identity_probe(&p_wv, false).await {
              let popup_hint = if !probe.email.is_empty() {
                Some(probe.email)
              } else if !probe.typed.is_empty() {
                Some(probe.typed)
              } else {
                None
              };
              if let Some(hint_val) = popup_hint {
                let mut locked = mgr.inner.lock().await;
                if let Some(entry) = locked.warm_pool.get_mut(&key) {
                  if entry.view_instance_id == view_instance_id {
                    entry.captured_identity_hint = Some(hint_val);
                  }
                }
              }
            }
          }
        }

        let Some(main_wv) = app.get_webview(&wv_label) else {
          let mut locked = mgr.inner.lock().await;
          if let Some(entry) = locked.warm_pool.get_mut(&key) {
            if entry.view_instance_id == view_instance_id {
              entry.watcher_running = false;
            }
          }
          break;
        };
        let Some(probe) =
          Self::eval_identity_probe(&main_wv, key.provider_id.is_muse()).await
        else {
          // eval 失败 / 1200ms 超时 / 解析失败都算探针失败：只记 streak 起点。
          obs_probe_fail_streak += 1;
          if obs_probe_fail_streak == 1 {
            obs_probe_fail_since = now_ms();
            crate::page_obs::record_key(
              &key,
              Some(view_instance_id),
              "watcher",
              "probe_fail",
              serde_json::json!({ "streak": 1 }),
            );
          }
          next_delay_ms = Some(if tick_count < 6 { 800 } else { 6500 });
          continue;
        };
        if obs_probe_fail_streak > 0 {
          crate::page_obs::record_key(
            &key,
            Some(view_instance_id),
            "watcher",
            "probe_recovered",
            serde_json::json!({
              "streak": obs_probe_fail_streak,
              "ms": now_ms().saturating_sub(obs_probe_fail_since)
            }),
          );
          obs_probe_fail_streak = 0;
        }
        if let Some(obs) = &probe.obs {
          crate::page_obs::ingest_page_drain(&key, view_instance_id, obs);
        }
        {
          let obs_state = if probe.is_auth {
            "auth"
          } else if probe.logged_out {
            "logged_out"
          } else if !probe.page_error.is_empty() {
            "page_error"
          } else {
            "loading"
          };
          if obs_prev_state != Some(obs_state) {
            crate::page_obs::record_key(
              &key,
              Some(view_instance_id),
              "watcher",
              "state",
              serde_json::json!({ "from": obs_prev_state.unwrap_or("none"), "to": obs_state }),
            );
            obs_prev_state = Some(obs_state);
          }
        }

        if let Some(idx) = probe.pending_hotkey {
          let mgr_hotkey = Arc::clone(&mgr);
          let app_hotkey = app.clone();
          tauri::async_runtime::spawn(async move {
            let _ = mgr_hotkey.switch_account_by_index(&app_hotkey, idx).await;
          });
        }

        let (resolved_identity, soft_identity) = {
          let mut locked = mgr.inner.lock().await;
          let cookie_hint = locked.cookie_identity_hints.get(&key).cloned();
          if let Some(entry) = locked.warm_pool.get_mut(&key) {
            if entry.view_instance_id == view_instance_id {
              if !probe.typed.is_empty() {
                entry.captured_identity_hint = Some(probe.typed.clone());
              }
              if probe.is_auth {
                let strong = if !probe.email.is_empty() {
                  Some(probe.email)
                } else if entry.captured_identity_hint.is_some() {
                  entry.captured_identity_hint.clone()
                } else {
                  cookie_hint
                };
                let soft = if strong.is_none() {
                  if !probe.display_name.is_empty() {
                    Some(probe.display_name)
                  } else if consecutive_auth_ticks >= 3 {
                    Some("已登录账号".to_string())
                  } else {
                    None
                  }
                } else {
                  None
                };
                (strong, soft)
              } else {
                (None, None)
              }
            } else {
              (None, None)
            }
          } else {
            (None, None)
          }
        };

        if probe.is_auth {
          pairing_signal = None;
          has_confirmed_auth = true;
          consecutive_auth_ticks = consecutive_auth_ticks.saturating_add(1);
          consecutive_logged_out = 0;
          consecutive_page_error = 0;
          stale_session_reset_done = false;
          if key.provider_id.is_muse() && resolved_identity.is_none() && !meta_center_probed {
            let needs_meta_probe = {
              let locked = mgr.inner.lock().await;
              locked
                .store
                .accounts
                .iter()
                .any(|a| a.provider_id == key.provider_id && a.uuid == key.uuid && a.auto_alias)
            };
            if needs_meta_probe {
              meta_center_probed = true;
              tauri::async_runtime::spawn(
                Arc::clone(&mgr).probe_meta_account_center_email(
                  app.clone(),
                  key.clone(),
                  view_instance_id,
                ),
              );
            }
          }
          let (just_authenticated, needs_cookie_check) = mgr
            .apply_detected_metadata(
              &app,
              key.clone(),
              view_instance_id,
              resolved_identity,
              soft_identity,
              if probe.avatar.is_empty() {
                None
              } else {
                Some(probe.avatar)
              },
              if probe.quota_text.is_empty() {
                None
              } else {
                Some(probe.quota_text)
              },
              probe.quota_pct,
              probe.quota_detail,
            )
            .await;
          if just_authenticated || needs_cookie_check {
            let mgr_cookie = Arc::clone(&mgr);
            let app_cookie = app.clone();
            let key_cookie = key.clone();
            tauri::async_runtime::spawn(async move {
              mgr_cookie
                .refresh_account_cookie_expiry(&app_cookie, key_cookie, just_authenticated)
                .await;
            });
          }
          next_delay_ms = Some(if tick_count < 6 { 950 } else { 6500 });
        } else if probe.logged_out {
          consecutive_auth_ticks = 0;
          meta_center_probed = false;
          consecutive_page_error = 0;
          consecutive_logged_out = consecutive_logged_out.saturating_add(1);
          if consecutive_logged_out >= 2 {
            mgr
              .apply_logged_out_state(&app, key.clone(), view_instance_id)
              .await;
            if probe.stale_session
              && !stale_session_reset_done
              && has_confirmed_auth
              && probe.typed.is_empty()
            {
              stale_session_reset_done = true;
              if key.provider_id.is_muse() {
                if let Ok(u) = Url::parse("https://muse.ai/api/logout") {
                  let _ = main_wv.navigate(u);
                }
              } else if key.provider_id.is_hark() {
                if let Ok(u) = Url::parse("https://app.hark.com/login") {
                  let _ = main_wv.navigate(u);
                }
              }
            }
            has_confirmed_auth = false;
            next_delay_ms = Some(if tick_count < 6 { 950 } else { 6500 });
          } else {
            next_delay_ms = Some(300);
          }
        } else if !probe.page_error.is_empty() {
          consecutive_auth_ticks = 0;
          consecutive_logged_out = 0;
          consecutive_page_error = consecutive_page_error.saturating_add(1);
          if consecutive_page_error >= 2 {
            let summary_changed = mgr
              .record_page_error_diag(&key, &probe.page_error, &probe.page_diag)
              .await;
            if consecutive_page_error == 2 {
              // 摘要自由文本可能带未知主机名，只记压好的类别 + 状态码。
              let (class, status) = crate::page_obs::classify_page_error_summary(
                &summarize_page_error_diag(&probe.page_diag),
              );
              crate::page_obs::record_key(
                &key,
                Some(view_instance_id),
                "watcher",
                "page_error_confirmed",
                serde_json::json!({ "summary": class, "status": status.unwrap_or(0) }),
              );
            }
            let generic_error = is_retryable_page_error(&key, &probe.page_error);
            mgr
              .apply_page_error_state(&app, key.clone(), view_instance_id, probe.page_error)
              .await;
            if summary_changed {
              // 摘要变了但错误文案没变时 apply 不发快照，这里补发。
              let snap = mgr.get_snapshot().await;
              mgr.emit_snapshot(&app, &snap);
            }
            // 坏配对先于普通重试：证据齐全就记避开并换节点（每轮
            // 幂等，群聊忙延后、无替代不循环）；没处理才走普通重试。
            let mut suppress_retry = false;
            if generic_error {
              let (suppress, signal) = mgr
                .handle_bad_pairing(
                  &app,
                  &key,
                  view_instance_id,
                  &probe.page_diag,
                  pairing_signal.as_deref(),
                )
                .await;
              suppress_retry = suppress;
              if signal.is_some() {
                pairing_signal = signal;
              }
            }
            if !suppress_retry {
              // Muse 冷唤醒瞬时失败会被缓存成「已预热」的错误页：
              // 通用错误页延迟自动刷新（封顶/排除条件在调度里把关）。
              mgr.schedule_page_error_retry(app.clone(), key.clone(), view_instance_id, false)
                .await;
            }
            next_delay_ms = Some(if tick_count < 6 { 950 } else { 6500 });
          } else {
            next_delay_ms = Some(400);
          }
        } else {
          consecutive_auth_ticks = 0;
          consecutive_logged_out = 0;
          consecutive_page_error = 0;
          next_delay_ms = Some(if tick_count < 6 { 500 } else { 6500 });
        }
      }
    });
  }

  #[cfg(desktop)]
  async fn eval_identity_probe(
    webview: &tauri::Webview,
    drain_obs: bool,
  ) -> Option<DesktopProbeResult> {
    // drain 时包一层：探针的多个返回字面量不动，JSON.parse 后挂观测
    // 队列；探针本身抛错也走兜底字面量，观测不丢、探针语义不变。
    let script = if drain_obs {
      [
        "(() => { let s = null; try { s = ",
        IDENTITY_PROBE_JS,
        "; } catch (_) {} let r = null; try { r = JSON.parse(s); } catch (_) {} \
         if (!r || typeof r !== 'object') r = { auth: false, loggedOut: false, staleSession: false, pageError: '', pageDiag: '', typed: '', email: '', displayName: '', avatar: '', quotaText: '', quotaPct: null, quotaDetail: null, pendingHotkey: null }; \
         try { if (typeof window.__maamObsDrain === 'function') r.obs = window.__maamObsDrain(); } catch (_) {} \
         return JSON.stringify(r); })()",
      ]
      .concat()
    } else {
      IDENTITY_PROBE_JS.to_string()
    };
    let (tx, rx) = tokio::sync::oneshot::channel::<String>();
    let tx_cell = Arc::new(std::sync::Mutex::new(Some(tx)));
    let tx_inner = Arc::clone(&tx_cell);
    webview
      .eval_with_callback(&script, move |raw| {
        if let Some(sender) = tx_inner.lock().unwrap().take() {
          let _ = sender.send(raw);
        }
      })
      .ok()?;

    let raw = tokio::time::timeout(std::time::Duration::from_millis(1200), rx)
      .await
      .ok()?
      .ok()?;

    let inner_json = serde_json::from_str::<String>(&raw).ok()?;
    let val = serde_json::from_str::<serde_json::Value>(&inner_json).ok()?;
    let is_auth = val.get("auth").and_then(|v| v.as_bool()).unwrap_or(false);
    let logged_out = val.get("loggedOut").and_then(|v| v.as_bool()).unwrap_or(false);
    let stale_session = val.get("staleSession").and_then(|v| v.as_bool()).unwrap_or(false);
    let page_error = val
      .get("pageError")
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .trim()
      .to_string();
    let page_diag = val
      .get("pageDiag")
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .trim()
      .to_string();
    let typed = val
      .get("typed")
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .trim()
      .to_string();
    let email = val
      .get("email")
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .trim()
      .to_string();
    let display_name = val
      .get("displayName")
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .trim()
      .to_string();
    let avatar = val
      .get("avatar")
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .trim()
      .to_string();
    let quota_text = val
      .get("quotaText")
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .trim()
      .to_string();
    let quota_pct = val
      .get("quotaPct")
      .and_then(|v| v.as_u64())
      .map(|n| n.min(100) as u8);
    let quota_detail = val
      .get("quotaDetail")
      .filter(|v| !v.is_null())
      .and_then(|v| serde_json::from_value::<QuotaDetail>(v.clone()).ok())
      .filter(|d| !d.plan_label.trim().is_empty() || !d.plan_value.trim().is_empty());
    let pending_hotkey = val
      .get("pendingHotkey")
      .and_then(|v| v.as_u64())
      .map(|n| n as u8);
    let obs = val.get("obs").filter(|v| v.is_object()).cloned();

    Some(DesktopProbeResult {
      is_auth,
      logged_out,
      stale_session,
      page_error,
      page_diag,
      typed,
      email,
      display_name,
      avatar,
      quota_text,
      quota_pct,
      quota_detail,
      pending_hotkey,
      obs,
    })
  }

  fn is_view_instance_valid(locked: &InnerState, key: &AccountKey, view_instance_id: u64) -> bool {
    if view_instance_id == 0
      && (key.provider_id.is_hark() || key.provider_id.is_muse() || key.provider_id.is_gemini())
    {
      return true;
    }
    #[cfg(desktop)]
    {
      locked
        .warm_pool
        .get(key)
        .map(|e| e.view_instance_id == view_instance_id)
        .unwrap_or(false)
    }
    #[cfg(not(desktop))]
    {
      locked
        .active_slot
        .as_ref()
        .map(|s| s.account_key == *key && s.view_instance_id == view_instance_id)
        .unwrap_or(false)
    }
  }

  #[cfg_attr(not(desktop), allow(dead_code))]
  fn apply_page_error_state_locked(
    locked: &mut InnerState,
    key: AccountKey,
    view_instance_id: u64,
    message: &str,
  ) -> Option<ManagerSnapshot> {
    let trimmed = message.trim().to_string();
    if trimmed.is_empty() || !Self::is_view_instance_valid(locked, &key, view_instance_id) {
      return None;
    }
    if !locked
      .store
      .accounts
      .iter()
      .any(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
    {
      return None;
    }
    if locked.account_page_errors.get(&key) == Some(&trimmed) {
      return None;
    }
    locked.account_page_errors.insert(key, trimmed);
    Some(Self::snapshot_from_locked(locked))
  }

  #[cfg(desktop)]
  async fn record_page_error_diag(&self, key: &AccountKey, error: &str, diag: &str) -> bool {
    use std::io::Write;
    let summary = summarize_page_error_diag(diag);
    let (path, summary_changed) = {
      let mut locked = self.inner.lock().await;
      let changed = locked
        .account_page_error_summaries
        .get(key)
        .is_none_or(|(text, _)| text != &summary);
      locked
        .account_page_error_summaries
        .insert(key.clone(), (summary, now_ms()));
      (locked.app_data_dir.join("page_error_diag.log"), changed)
    };
    let ts = now_ms();
    let line = format!(
      "ts={ts} provider={} uuid={} error={} diag={}\n",
      key.provider_id.as_str(),
      key.uuid,
      error,
      diag
    );
    if let Ok(existing) = std::fs::read_to_string(&path) {
      if existing.len() > 256 * 1024 {
        let _ = std::fs::write(&path, line.as_bytes());
        return summary_changed;
      }
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
      let _ = f.write_all(line.as_bytes());
    }
    summary_changed
  }

  #[cfg_attr(not(desktop), allow(dead_code))]
  async fn apply_page_error_state(
    &self,
    app: &AppHandle,
    key: AccountKey,
    view_instance_id: u64,
    message: String,
  ) {
    let snap_opt = {
      let mut locked = self.inner.lock().await;
      Self::apply_page_error_state_locked(&mut locked, key, view_instance_id, &message)
    };

    if let Some(snap) = snap_opt {
      self.emit_snapshot(app, &snap);
    }
  }

  /// 坏配对（账号×节点 VM 令牌 401）确认后的自动处理，watcher 每轮
  /// 幂等调用、在普通错误页重试之前。返回 (是否压住本轮普通重试,
  /// 去重信号)。只动本号自动分配：不判节点全局坏、不清 profile/
  /// Cookie、不直连；群聊回合中只记记录延后，活动错误页换节点后
  /// 整页重建（旧隧道/旧 document 一并丢弃），后台热页由路由收尾
  /// 关闭再触发既有预热链，正常页根本走不到这里（通用错误页门槛）。
  #[cfg(desktop)]
  async fn handle_bad_pairing(
    self: &Arc<Self>,
    app: &AppHandle,
    key: &AccountKey,
    view_instance_id: u64,
    diag: &str,
    last_signal: Option<&str>,
  ) -> (bool, Option<String>) {
    enum Done {
      Signal(&'static str, String, &'static str, bool), // ev, fp, kind, suppress
      Switched { from: String, to: String, kind: &'static str, newly: bool, active: bool, had_warm: bool },
      NoNode { from: String, kind: &'static str, newly: bool },
      Deferred { from: String, kind: &'static str, newly: bool },
    }
    let now = now_ms();
    let (done, snap) = {
      let mut locked = self.inner.lock().await;
      let valid_page = Self::is_view_instance_valid(&locked, key, view_instance_id)
        && locked
          .account_page_errors
          .get(key)
          .is_some_and(|msg| is_retryable_page_error(key, msg));
      let Some(idx) = locked
        .store
        .accounts
        .iter()
        .position(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
      else {
        return (false, None);
      };
      let account = locked.store.accounts[idx].clone();
      let (Some(pool_id), Some(fp)) = (account.proxy_pool_id.clone(), account.proxy_node_fingerprint.clone())
      else {
        return (false, None);
      };
      // 当前池里指纹仍同：池已改/节点已删时证据不落到别的节点头上。
      let in_pool = locked
        .store
        .proxy_pools
        .iter()
        .find(|p| p.id == pool_id)
        .is_some_and(|p| crate::proxy_pool::pool_nodes(p).iter().any(|n| n.fingerprint == fp));
      if !valid_page || !in_pool {
        return (false, None);
      }
      let Some(kind) = bad_pairing_evidence(diag, account.proxy_assigned_at_ms) else {
        return (false, None);
      };
      let override_pinned = account.proxy_assignment_pinned
        && account
          .proxy_pairing_blocks
          .iter()
          .any(|b| b.fingerprint == fp && b.manual_override);
      if override_pinned {
        // 手工强选并钉住：检测不推翻用户选择。
        (Done::Signal("bad_pairing_override", fp, kind, false), None)
      } else {
        let already = crate::storage::proxy_pairing_blocked(&account.proxy_pairing_blocks, &fp, now);
        if !already && pairing_cap_reached(&account.proxy_pairing_blocks, &fp, now) {
          (Done::Signal("bad_pairing_cap", fp, kind, false), None)
        } else {
          let newly = !already;
          if newly {
            crate::storage::upsert_proxy_pairing_block(
              &mut locked.store.accounts[idx].proxy_pairing_blocks,
              crate::storage::ProxyPairingBlock {
                fingerprint: fp.clone(),
                blocked_until_ms: now.saturating_add(crate::storage::PROXY_PAIRING_BLOCK_TTL_MS),
                updated_at_ms: now,
                manual_override: false,
              },
              now,
            );
          }
          let group_busy = locked.in_flight_group_members.get(key).copied().unwrap_or(0) > 0;
          if group_busy {
            if newly {
              let _ = save_store_atomic(&locked.store_path, &locked.store);
            }
            let snap = newly.then(|| Self::snapshot_from_locked(&locked));
            (Done::Deferred { from: fp, kind, newly }, snap)
          } else {
            let active = locked.active_slot.as_ref().is_some_and(|s| s.account_key == *key);
            let had_warm = locked.warm_pool.contains_key(key);
            let before = Self::proxy_fingerprint_snapshot(&locked);
            if Self::rebalance_locked_inner(app, &mut locked, false, true, Some(before)).is_err() {
              return (false, None);
            }
            // outcome 读账号本身，不看全局 report（waiting 不等于全池坏）。
            let current = locked.store.accounts[idx].proxy_node_fingerprint.clone();
            match current {
              Some(to) if to != fp => {
                locked.notice = Some(
                  "本号在原节点 VM 令牌反复 401，已暂时避开该节点并自动换节点；可在换节点弹窗手工选回或清除记录"
                    .to_string(),
                );
                let snap = Self::snapshot_from_locked(&locked);
                (Done::Switched { from: fp, to, kind, newly, active, had_warm }, Some(snap))
              }
              None => {
                locked.notice = Some(
                  "本号在原节点 VM 令牌反复 401，已暂时避开该节点；其余暂无可用节点，待分配且不直连，可手工选节点或清除避开记录"
                    .to_string(),
                );
                let snap = Self::snapshot_from_locked(&locked);
                (Done::NoNode { from: fp, kind, newly }, Some(snap))
              }
              _ => (Done::Deferred { from: fp, kind, newly }, None),
            }
          }
        }
      }
    };
    if let Some(snap) = &snap {
      self.emit_snapshot(app, snap);
    }
    let fp8 = |fp: &str| fp.chars().take(8).collect::<String>();
    let record = |ev: &str, kind: &str, from: &str, to: Option<&str>| {
      let mut d = serde_json::json!({ "api": kind, "from_fp": fp8(from) });
      if let Some(to) = to {
        d["to_fp"] = serde_json::Value::String(fp8(to));
      }
      crate::page_obs::record_key(key, Some(view_instance_id), "life", ev, d);
    };
    match done {
      Done::Signal(ev, fp, kind, suppress) => {
        let signal = format!("{ev}:{fp}");
        if last_signal != Some(signal.as_str()) {
          record(ev, kind, &fp, None);
        }
        (suppress, Some(signal))
      }
      Done::Deferred { from, kind, newly } => {
        let signal = format!("deferred:{from}");
        if newly {
          record("bad_pairing_confirmed", kind, &from, None);
        }
        if last_signal != Some(signal.as_str()) {
          record("bad_pairing_deferred", kind, &from, None);
        }
        (true, Some(signal))
      }
      Done::NoNode { from, kind, newly } => {
        if newly {
          record("bad_pairing_confirmed", kind, &from, None);
        }
        record("bad_pairing_no_node", kind, &from, None);
        (true, Some(format!("no_node:{from}")))
      }
      Done::Switched { from, to, kind, newly, active, had_warm } => {
        if newly {
          record("bad_pairing_confirmed", kind, &from, None);
        }
        record("bad_pairing_switch", kind, &from, Some(&to));
        if active {
          // 活动错误页整页重建：桥上游已切，但旧 keepalive 隧道与
          // 旧 document 的失败状态不该留着赌 reload。
          let _ = self.reload_account(app, key.provider_id.as_str(), &key.uuid).await;
        } else if had_warm {
          let mgr = Arc::clone(self);
          let app_h = app.clone();
          tauri::async_runtime::spawn(async move {
            mgr.prewarm_next_cold_account(&app_h).await;
          });
        }
        (true, Some(format!("switch:{from}")))
      }
    }
  }

  /// 错误页重试目标复核：Muse 通用错误页、同一张活页面、群聊
  /// 回合没在跑。返回 (webview label, 当前出口指纹)。
  #[cfg(desktop)]
  fn page_error_retry_target_locked(
    locked: &InnerState,
    key: &AccountKey,
    view_instance_id: u64,
  ) -> Option<(String, Option<String>)> {
    if !locked
      .account_page_errors
      .get(key)
      .is_some_and(|msg| is_retryable_page_error(key, msg))
      || locked.in_flight_group_members.get(key).copied().unwrap_or(0) > 0
    {
      return None;
    }
    let entry = locked.warm_pool.get(key)?;
    if entry.view_instance_id != view_instance_id || !entry.alive_flag.load(Ordering::SeqCst) {
      return None;
    }
    let fingerprint = locked
      .store
      .accounts
      .iter()
      .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)?
      .proxy_node_fingerprint
      .clone();
    Some((entry.webview_label.clone(), fingerprint))
  }

  /// 调度一次错误页自动刷新。immediate=切号当场刷（换新令牌作废
  /// 旧延迟任务）；否则按次数延迟 20 秒 / 3 分钟，已有任务不重复
  /// 调度。每张页面封顶 2 次，只在真正刷新时计数。
  #[cfg(desktop)]
  async fn schedule_page_error_retry(
    self: &Arc<Self>,
    app: AppHandle,
    key: AccountKey,
    view_instance_id: u64,
    immediate: bool,
  ) {
    let scheduled = {
      let mut locked = self.inner.lock().await;
      let Some((_, fingerprint)) =
        Self::page_error_retry_target_locked(&locked, &key, view_instance_id)
      else {
        return;
      };
      let Some(entry) = locked.warm_pool.get_mut(&key) else {
        return;
      };
      let Some(delay_secs) = page_error_retry_delay_secs(entry.page_error_retries) else {
        return;
      };
      if entry.page_error_retry_pending.is_some() && !immediate {
        return;
      }
      entry.page_error_retry_seq = entry.page_error_retry_seq.wrapping_add(1);
      let token = entry.page_error_retry_seq;
      entry.page_error_retry_pending = Some(token);
      (token, fingerprint, if immediate { 0 } else { delay_secs })
    };
    let (token, fingerprint, delay_secs) = scheduled;
    crate::page_obs::record_key(
      &key,
      Some(view_instance_id),
      "life",
      "page_error_retry_scheduled",
      serde_json::json!({ "delay_s": delay_secs, "immediate": immediate }),
    );
    let mgr = Arc::clone(self);
    tauri::async_runtime::spawn(async move {
      if delay_secs > 0 {
        tokio::time::sleep(std::time::Duration::from_secs(delay_secs)).await;
      }
      mgr.run_page_error_retry(&app, &key, view_instance_id, token, &fingerprint)
        .await;
    });
  }

  #[cfg(desktop)]
  async fn clear_page_error_retry_pending(&self, key: &AccountKey, view_instance_id: u64, token: u64) {
    let mut locked = self.inner.lock().await;
    if let Some(entry) = locked.warm_pool.get_mut(key) {
      if entry.view_instance_id == view_instance_id && entry.page_error_retry_pending == Some(token) {
        entry.page_error_retry_pending = None;
      }
    }
  }

  /// 执行重试：令牌/页面/分配/群聊全复核，再真探一次确认仍是
  /// 通用错误页才刷新——正常页、受限页、掉登录一律不刷。刷新
  /// 不抢焦点（页面可见性/布局不动）。
  #[cfg(desktop)]
  async fn run_page_error_retry(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    view_instance_id: u64,
    token: u64,
    fingerprint: &Option<String>,
  ) {
    crate::page_obs::record_key(
      key,
      Some(view_instance_id),
      "life",
      "page_error_retry_run",
      serde_json::json!({}),
    );
    let label = {
      let locked = self.inner.lock().await;
      let pending_ok = locked.warm_pool.get(key).is_some_and(|e| {
        e.view_instance_id == view_instance_id && e.page_error_retry_pending == Some(token)
      });
      if !pending_ok {
        return;
      }
      match Self::page_error_retry_target_locked(&locked, key, view_instance_id) {
        Some((label, current)) if &current == fingerprint => label,
        _ => {
          drop(locked);
          self.clear_page_error_retry_pending(key, view_instance_id, token).await;
          return;
        }
      }
    };
    let Some(webview) = app.get_webview(&label) else {
      self.clear_page_error_retry_pending(key, view_instance_id, token).await;
      return;
    };
    // 会话校验 inflight 时探针报 loading：旧实现只探一次就吞掉整轮
    // （含切号 immediate）。有界复探，正常/掉登录/受限立即定性不刷。
    let mut reprobes: u8 = 0;
    loop {
      let probe = Self::eval_identity_probe(&webview, false).await.map(|p| {
        (
          p.is_auth,
          p.logged_out,
          is_retryable_page_error(key, &p.page_error),
          !p.page_error.is_empty(),
        )
      });
      match page_error_retry_decision(probe, reprobes) {
        PageErrorRetryDecision::Reload => break,
        PageErrorRetryDecision::Reprobe => {
          reprobes += 1;
          tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        }
        PageErrorRetryDecision::Skip(outcome) => {
          crate::page_obs::record_key(
            key,
            Some(view_instance_id),
            "life",
            "page_error_retry_outcome",
            serde_json::json!({ "outcome": outcome, "n": reprobes }),
          );
          self.clear_page_error_retry_pending(key, view_instance_id, token).await;
          return;
        }
      }
    }
    let snap = {
      let mut locked = self.inner.lock().await;
      let valid = locked.warm_pool.get(key).is_some_and(|e| {
        e.view_instance_id == view_instance_id && e.page_error_retry_pending == Some(token)
      }) && matches!(
        Self::page_error_retry_target_locked(&locked, key, view_instance_id),
        Some((_, current)) if &current == fingerprint
      );
      if !valid {
        // 最后复核失败也要清 pending，否则本页再也调度不了重试。
        if let Some(entry) = locked.warm_pool.get_mut(key) {
          if entry.view_instance_id == view_instance_id
            && entry.page_error_retry_pending == Some(token)
          {
            entry.page_error_retry_pending = None;
          }
        }
        drop(locked);
        crate::page_obs::record_key(
          key,
          Some(view_instance_id),
          "life",
          "page_error_retry_outcome",
          serde_json::json!({ "outcome": "skipped_stale" }),
        );
        return;
      }
      if let Some(entry) = locked.warm_pool.get_mut(key) {
        entry.page_error_retries = entry.page_error_retries.saturating_add(1);
        entry.page_error_retry_pending = None;
      }
      locked.account_page_errors.remove(key);
      locked.account_page_error_summaries.remove(key);
      Self::snapshot_from_locked(&locked)
    };
    crate::page_obs::record_key(
      key,
      Some(view_instance_id),
      "life",
      "page_error_reload",
      serde_json::json!({ "outcome": "reloaded", "n": reprobes }),
    );
    let _ = webview.eval("window.location.reload()");
    self.emit_snapshot(app, &snap);
  }

  fn apply_logged_out_state_locked(
    locked: &mut InnerState,
    key: &AccountKey,
    view_instance_id: u64,
  ) -> Option<ManagerSnapshot> {
    if !Self::is_view_instance_valid(locked, key, view_instance_id) {
      return None;
    }

    #[cfg(desktop)]
    locked.cookie_checked_at.remove(key);
    locked.cookie_identity_hints.remove(key);
    let cleared_err = locked.account_page_errors.remove(key).is_some();
    locked.account_page_error_summaries.remove(key);

    let target = locked
      .store
      .accounts
      .iter_mut()
      .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)?;

    let revert_placeholder = target.auto_alias && target.alias == "已登录账号";
    let store_changed = revert_placeholder
      || !(target.auth_state == AuthState::LoggedOut
        && target.quota_detail.is_none()
        && target.quota_text.is_none()
        && target.quota_percent.is_none()
        && target.cookie_expires_at_ms.is_none()
        && !target.cookie_session_only);

    if !store_changed && !cleared_err {
      return None;
    }

    if store_changed {
      target.auth_state = AuthState::LoggedOut;
      if revert_placeholder {
        target.alias = "待登录账号".to_string();
      }
      target.quota_detail = None;
      target.quota_text = None;
      target.quota_percent = None;
      target.cookie_expires_at_ms = None;
      target.cookie_session_only = false;

      if save_store_atomic(&locked.store_path, &locked.store).is_err() {
        return None;
      }
    }

    Some(Self::snapshot_from_locked(locked))
  }

  async fn apply_logged_out_state(
    &self,
    app: &AppHandle,
    key: AccountKey,
    view_instance_id: u64,
  ) {
    self.invalidate_windows_protocol_cookie_cache(&key);
    let snap_opt = {
      let mut locked = self.inner.lock().await;
      Self::apply_logged_out_state_locked(&mut locked, &key, view_instance_id)
    };

    if let Some(snap) = snap_opt {
      self.emit_snapshot(app, &snap);
      // Gemini 登录失效：关掉网页热页回落登录卡，不让未登录网页
      // 留在舞台上诱导内嵌登录。偏好保留，重登后恢复。
      #[cfg(desktop)]
      if key.provider_id.is_gemini() {
        let snap2 = {
          let mut locked = self.inner.lock().await;
          let mut changed = false;
          if let Some(entry) = locked.warm_pool.remove(&key) {
            Self::close_warm_entry(app, entry);
            changed = true;
          }
          if changed {
            Self::apply_desktop_layout_locked(app, &locked);
            Some(Self::snapshot_from_locked(&locked))
          } else {
            None
          }
        };
        if let Some(snap2) = snap2 {
          self.emit_snapshot(app, &snap2);
        }
      }
    }
  }

  #[cfg(desktop)]
  #[allow(dead_code)]
  async fn apply_cookie_expiry_summary(
    &self,
    app: &AppHandle,
    key: &AccountKey,
    summary: platform::CookieExpirySummary,
  ) {
    let checked_at = now_ms();
    let snap_opt = {
      let mut locked = self.inner.lock().await;
      let Some(idx) = locked
        .store
        .accounts
        .iter()
        .position(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
      else {
        return;
      };
      if locked.store.accounts[idx].auth_state == AuthState::LoggedOut {
        return;
      }
      if summary.expires_at_ms.is_some() || summary.session_only {
        locked.cookie_checked_at.insert(key.clone(), checked_at);
      }
      let target = &mut locked.store.accounts[idx];
      if target.cookie_expires_at_ms == summary.expires_at_ms
        && target.cookie_session_only == summary.session_only
      {
        return;
      }
      target.cookie_expires_at_ms = summary.expires_at_ms;
      target.cookie_session_only = summary.session_only;
      if save_store_atomic(&locked.store_path, &locked.store).is_err() {
        return;
      }
      Some(Self::snapshot_from_locked(&locked))
    };

    if let Some(snap) = snap_opt {
      self.emit_snapshot(app, &snap);
    }
  }

  #[cfg(desktop)]
  #[allow(dead_code)]
  async fn refresh_account_cookie_expiry(
    self: &Arc<Self>,
    app: &AppHandle,
    key: AccountKey,
    force: bool,
  ) {
    const COOKIE_CHECK_COOLDOWN_MS: u64 = 10 * 60 * 1000;
    let now = now_ms();

    #[cfg(not(any(target_os = "macos", windows)))]
    {
      let _ = (app, key, force, now, COOKIE_CHECK_COOLDOWN_MS);
      return;
    }

    #[cfg(any(target_os = "macos", windows))]
    {
      let url_opt = {
        let locked = self.inner.lock().await;
        let Some(account) = locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        else {
          return;
        };
        if account.auth_state == AuthState::LoggedOut {
          return;
        }
        if !force {
          if let Some(&last_checked) = locked.cookie_checked_at.get(&key) {
            if now.saturating_sub(last_checked) < COOKIE_CHECK_COOLDOWN_MS {
              return;
            }
          }
        }
        let Some(spec) = resolve_provider(&key.provider_id) else {
          return;
        };
        if !spec.info.enabled {
          return;
        }
        let Ok(url) = Url::parse(&spec.info.entry_url) else {
          return;
        };

        #[cfg(target_os = "macos")]
        let platform_target = Uuid::parse_str(&key.uuid).ok().map(|uuid| (url, uuid));

        #[cfg(windows)]
        let platform_target = locked
          .warm_pool
          .get(&key)
          .and_then(|entry| app.get_webview(&entry.webview_label))
          .map(|webview| (url, webview));

        platform_target
      };

      let Some((url, handle)) = url_opt else {
        return;
      };

      #[cfg(target_os = "macos")]
      let summary_res = platform::read_macos_cookies_for_url(app, handle, url)
        .await
        .map(|(_, summary)| summary);

      #[cfg(windows)]
      let summary_res = Self::read_windows_webview_cookies(handle, url)
        .await
        .map(|(_, summary)| summary);

      if let Ok(summary) = summary_res {
        // 刚真读过页面 Cookie：协议侧 5 分钟缓存失效，下一次协议
        // 请求重读，不拿检查前的旧登录态继续用。
        self.invalidate_windows_protocol_cookie_cache(&key);
        self.apply_cookie_expiry_summary(app, &key, summary).await;
      }
    }
  }

  #[allow(clippy::too_many_arguments)]
  fn apply_detected_metadata_locked(
    locked: &mut InnerState,
    key: &AccountKey,
    view_instance_id: u64,
    identity_opt: Option<String>,
    soft_identity_opt: Option<String>,
    avatar_opt: Option<String>,
    quota_text_opt: Option<String>,
    quota_pct_opt: Option<u8>,
    quota_detail_opt: Option<QuotaDetail>,
  ) -> (Option<ManagerSnapshot>, bool, bool, Option<String>) {
    if !Self::is_view_instance_valid(locked, key, view_instance_id) {
      return (None, false, false, None);
    }

    let cleared_err = locked.account_page_errors.remove(key).is_some();

    locked.account_page_error_summaries.remove(key);
    // 登录确认成功：错误页重试计数清零、作废未执行的延迟任务，
    // 下次真冷启动抖动还有完整的两次机会。
    #[cfg(desktop)]
    if let Some(entry) = locked.warm_pool.get_mut(key) {
      if entry.view_instance_id == view_instance_id {
        entry.page_error_retries = 0;
        entry.page_error_retry_pending = None;
      }
    }

    let Some(target) = locked
      .store
      .accounts
      .iter_mut()
      .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
    else {
      return (None, false, false, None);
    };

    let mut changed = false;
    let mut became_authenticated = false;
    let mut alias_updated = None;

    if target.auth_state != AuthState::Authenticated {
      target.auth_state = AuthState::Authenticated;
      target.auth_updated_at_ms = now_ms();
      became_authenticated = true;
      changed = true;
    }

    if target.auto_alias {
      if let Some(raw_id) = identity_opt {
        let cleaned = raw_id.trim();
        if !cleaned.is_empty() && cleaned.len() <= 80 {
          if target.alias != cleaned {
            target.alias = cleaned.to_string();
            alias_updated = Some(cleaned.to_string());
          }
          target.auto_alias = false;
          changed = true;
        }
      } else if let Some(raw_soft) = soft_identity_opt {
        let cleaned = raw_soft.trim();
        if !cleaned.is_empty() && cleaned.len() <= 80 {
          let should_apply_soft = target.alias == "待登录账号"
            || (cleaned != "已登录账号" && target.alias != cleaned);
          if should_apply_soft {
            target.alias = cleaned.to_string();
            alias_updated = Some(cleaned.to_string());
            changed = true;
          }
        }
      }
    }

    if let Some(av) = avatar_opt {
      if av.starts_with("data:image/") && av.len() < 480_000 && target.avatar_url.as_ref() != Some(&av) {
        target.avatar_url = Some(av);
        changed = true;
      }
    }

    if let Some(detail) = quota_detail_opt {
      if target.quota_detail.as_ref() != Some(&detail) {
        target.quota_detail = Some(detail);
        changed = true;
      }
    }

    if let Some(qt) = quota_text_opt {
      let cleaned_qt = qt.trim();
      if !cleaned_qt.is_empty() && cleaned_qt.len() <= 60 {
        let is_placeholder = cleaned_qt == "额度充足" || cleaned_qt == "正在同步额度…";
        // Today 没有额度探测：探针永远只会返回“正在同步额度…”占位符，绝不存它，
        // 已存的占位符也清掉，否则卡片会一直显示正在同步。
        if target.provider_id.is_today() && is_placeholder {
          let has_legacy_placeholder_detail = target.quota_detail.as_ref().is_some_and(|detail| {
            detail.plan_label == "Today 用量" && detail.plan_used_percent.is_none()
          });
          if target.quota_text.is_some()
            || target.quota_percent.is_some()
            || has_legacy_placeholder_detail
          {
            target.quota_text = None;
            target.quota_percent = None;
            if has_legacy_placeholder_detail {
              target.quota_detail = None;
            }
            changed = true;
          }
        } else {
          let should_overwrite = match (&target.quota_text, is_placeholder) {
            (Some(existing), true) if existing != "额度充足" && existing != "正在同步额度…" => false,
            (Some(existing), _) if existing == cleaned_qt && target.quota_percent == quota_pct_opt => false,
            _ => true,
          };
          if should_overwrite {
            target.quota_text = Some(cleaned_qt.to_string());
            target.quota_percent = quota_pct_opt;
            changed = true;
          }
        }
      }
    }

    let needs_cookie_check =
      became_authenticated || (target.cookie_expires_at_ms.is_none() && !target.cookie_session_only);

    let snap_opt = if changed {
      if save_store_atomic(&locked.store_path, &locked.store).is_ok() {
        Some(Self::snapshot_from_locked(locked))
      } else {
        None
      }
    } else if cleared_err {
      Some(Self::snapshot_from_locked(locked))
    } else {
      None
    };

    let fg_title = if snap_opt.is_some() {
      alias_updated.and_then(|new_alias| {
        let is_fg = locked
          .active_slot
          .as_ref()
          .map(|s| s.committed && &s.account_key == key)
          .unwrap_or(false);
        if is_fg {
          let short_name = resolve_provider(&key.provider_id)
            .map(|s| s.info.short_name)
            .unwrap_or_else(|| key.provider_id.as_str().to_string());
          Some(format!("{short_name} · {new_alias}"))
        } else {
          None
        }
      })
    } else {
      None
    };

    (snap_opt, became_authenticated, needs_cookie_check, fg_title)
  }

  #[allow(clippy::too_many_arguments)]
  async fn apply_detected_metadata(
    &self,
    app: &AppHandle,
    key: AccountKey,
    view_instance_id: u64,
    identity_opt: Option<String>,
    soft_identity_opt: Option<String>,
    avatar_opt: Option<String>,
    quota_text_opt: Option<String>,
    quota_pct_opt: Option<u8>,
    quota_detail_opt: Option<QuotaDetail>,
  ) -> (bool, bool) {
    let (snap_opt, became_authenticated, needs_cookie_check, fg_title) = {
      let mut locked = self.inner.lock().await;
      Self::apply_detected_metadata_locked(
        &mut locked,
        &key,
        view_instance_id,
        identity_opt,
        soft_identity_opt,
        avatar_opt,
        quota_text_opt,
        quota_pct_opt,
        quota_detail_opt,
      )
    };

    if let Some(title) = fg_title {
      #[cfg(desktop)]
      if let Some(main_win) = app.get_window("main") {
        let _ = main_win.set_title(&title);
      }
      #[cfg(mobile)]
      {
        let seq_opt = {
          let locked = self.inner.lock().await;
          locked.active_slot.as_ref().map(|s| s.switch_seq)
        };
        if let Some(seq) = seq_opt {
          let _ = crate::platform::mobile::update_account_title(app, seq, &title).await;
        }
      }
    }

    if became_authenticated {
      self.invalidate_windows_protocol_cookie_cache(&key);
    }
    #[allow(unused_mut)]
    if let Some(mut snap) = snap_opt {
      if became_authenticated && key.provider_id.is_hark() {
        #[cfg(desktop)]
        {
          let mut locked = self.inner.lock().await;
          if locked.hark_browser_waiting_uuid.as_deref() == Some(key.uuid.as_str()) {
            locked.hark_browser_waiting_uuid = None;
            Self::apply_desktop_layout_locked(app, &locked);
            snap = Self::snapshot_from_locked(&locked);
          }
        }
      }
      self.emit_snapshot(app, &snap);
    }

    (became_authenticated, needs_cookie_check)
  }

  fn resolve_member_alias_locked(locked: &InnerState, key: &AccountKey) -> Option<String> {
    if key.provider_id.is_external() {
      locked
        .store
        .external_agents
        .iter()
        .find(|e| e.account_key() == *key)
        .map(|e| e.name.clone())
    } else {
      locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        .map(|a| a.alias.clone())
    }
  }

  fn is_account_group_eligible(acc: &AccountRecord, now: u64) -> bool {
    resolve_provider(&acc.provider_id).is_some_and(|s| s.info.enabled)
      && acc.auth_state == AuthState::Authenticated
      && acc.cookie_expires_at_ms.is_none_or(|exp| exp > now)
  }

  fn normalize_group_members(
    locked: &InnerState,
    raw_members: Vec<AccountKey>,
    allowed_existing: Option<&[AccountKey]>,
  ) -> Result<Vec<AccountKey>, String> {
    let now = now_ms();
    let mut members = Vec::new();
    for raw in raw_members {
      let Some(uuid) = normalize_uuid(&raw.uuid) else {
        continue;
      };
      let key = AccountKey {
        provider_id: raw.provider_id,
        uuid,
      };
      if members.contains(&key) {
        continue;
      }
      if key.provider_id.is_external() {
        if !locked
          .store
          .external_agents
          .iter()
          .any(|e| e.account_key() == key)
        {
          return Err("所选 API/CLI 成员不存在或已被移除".to_string());
        }
        members.push(key);
        continue;
      }
      let Some(acc) = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
      else {
        return Err("所选账号不存在或已被移除".to_string());
      };
      if acc.auth_state == AuthState::LoggedOut {
        return Err(format!("账号「{}」已退出登录，不能加入群聊", acc.alias));
      }
      let already_member = allowed_existing.is_some_and(|ex| ex.contains(&key));
      if !already_member && !Self::is_account_group_eligible(acc, now) {
        return Err(format!(
          "账号「{}」尚未完成有效登录（或登录态已过期）",
          acc.alias
        ));
      }
      members.push(key);
    }

    if members.is_empty() {
      return Err("请至少选择 1 个可用成员".to_string());
    }
    if members.len() > MAX_GROUP_MEMBERS {
      return Err(format!("单个群聊最多支持 {} 个成员", MAX_GROUP_MEMBERS));
    }
    Ok(members)
  }

  fn set_group_window_title(app: &AppHandle, group_name: Option<&str>) {
    #[cfg(desktop)]
    if let Some(main_win) = app.get_window("main") {
      let title = match group_name {
        Some(name) if !name.trim().is_empty() => format!("{APP_TITLE} · 群聊 · {}", name.trim()),
        _ => format!("{APP_TITLE} · 群聊"),
      };
      let _ = main_win.set_title(&title);
    }
    #[cfg(not(desktop))]
    let _ = (app, group_name);
  }

  fn starts_with_ignore_case(haystack: &str, needle: &str) -> Option<usize> {
    let n_chars: Vec<char> = needle.chars().flat_map(|c| c.to_lowercase()).collect();
    if n_chars.is_empty() {
      return None;
    }
    let mut matched_idx = 0usize;
    for (byte_idx, ch) in haystack.char_indices() {
      for lc in ch.to_lowercase() {
        if matched_idx >= n_chars.len() || lc != n_chars[matched_idx] {
          return None;
        }
        matched_idx += 1;
      }
      if matched_idx == n_chars.len() {
        return Some(byte_idx + ch.len_utf8());
      }
    }
    None
  }

  fn member_mention_provider_tag(provider_id: &ProviderId) -> &'static str {
    if provider_id.is_muse() {
      "Muse"
    } else if provider_id.is_hark() {
      "Hark"
    } else if provider_id.is_gemini() {
      "Gemini"
    } else if provider_id.is_api() {
      "API"
    } else if provider_id.is_cli() {
      "CLI"
    } else {
      "AI"
    }
  }

  fn build_member_mention_tokens(members: &[(AccountKey, String)]) -> Vec<(&AccountKey, String)> {
    let mut out = Vec::with_capacity(members.len() * 3);
    for (k, alias) in members {
      let trimmed = alias.trim();
      if trimmed.is_empty() {
        continue;
      }
      let tag = Self::member_mention_provider_tag(&k.provider_id);
      out.push((k, format!("{trimmed}({tag})")));
      out.push((k, format!("{tag}:{trimmed}")));
      out.push((k, trimmed.to_string()));
    }
    out.sort_by_key(|(_, token)| std::cmp::Reverse(token.chars().count()));
    out
  }

  #[cfg_attr(not(desktop), allow(dead_code))]
  fn parse_at_mentions(
    content: &str,
    members: &[(AccountKey, String)],
  ) -> (bool, Vec<AccountKey>) {
    Self::parse_at_mentions_preferring(content, members, &[])
  }

  /// 在 `members` 全集上解析正文 @（调用方据此才能发现「@到了不可用成员」，
  /// 而不是把不可用成员先剔除、解析落空后再误判为没点名）。
  /// `preferred` 只用于同名消歧：同一个 @ 消耗同样长的一段文本时
  /// （如两位成员别名相同），优先可用者，避免先出现的不可用同名成员
  /// 挡住后出现的可用者；更长的明确写法（如 `别名(Muse)`）仍然优先，
  /// 不会因为对方不可用就改派给别名较短的其他成员。
  #[cfg_attr(not(desktop), allow(dead_code))]
  fn parse_at_mentions_preferring(
    content: &str,
    members: &[(AccountKey, String)],
    preferred: &[AccountKey],
  ) -> (bool, Vec<AccountKey>) {
    let sorted_aliases = Self::build_member_mention_tokens(members);

    let mut mentioned = Vec::new();
    for (idx, ch) in content.char_indices() {
      if ch != '@' {
        continue;
      }
      if idx > 0
        && content[..idx]
          .chars()
          .next_back()
          .is_some_and(|prev| prev.is_ascii_alphanumeric())
      {
        continue;
      }
      let after = &content[idx + 1..];
      if after.starts_with("全体成员")
        || after.starts_with("全体")
        || after.starts_with("所有人")
      {
        return (true, Vec::new());
      }
      if let Some(end) = Self::starts_with_ignore_case(after, "all") {
        if !after[end..]
          .chars()
          .next()
          .is_some_and(|next| next.is_ascii_alphanumeric() || next == '_' || next == '-')
        {
          return (true, Vec::new());
        }
      }
      // sorted_aliases 已按 token 长度降序（稳定排序）：第一个命中的就是
      // 最长明确写法。之后只在「消耗同样长文本」的同名 token 里，
      // 把不可用者换成 preferred 里的可用者；其余情况保持原有顺序语义。
      let mut best: Option<(AccountKey, usize)> = None;
      for (key, alias) in &sorted_aliases {
        if let Some(end) = Self::starts_with_ignore_case(after, alias) {
          let needs_ascii_boundary = alias
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric());
          if needs_ascii_boundary
            && after[end..]
              .chars()
              .next()
              .is_some_and(|next| next.is_ascii_alphanumeric())
          {
            continue;
          }
          match &best {
            None => best = Some(((*key).clone(), end)),
            Some((best_key, best_end))
              if end == *best_end
                && !preferred.contains(best_key)
                && preferred.contains(*key) =>
            {
              best = Some(((*key).clone(), end));
            }
            Some(_) => {}
          }
        }
      }
      if let Some((key, _)) = best {
        if !mentioned.contains(&key) {
          mentioned.push(key);
        }
      }
    }
    (false, mentioned)
  }

  #[cfg_attr(not(desktop), allow(dead_code))]
  fn strip_routing_mentions(content: &str, members: &[(AccountKey, String)]) -> String {
    let sorted_aliases: Vec<String> = Self::build_member_mention_tokens(members)
      .into_iter()
      .map(|(_, tok)| tok)
      .collect();

    let mut out = String::with_capacity(content.len());
    let mut cursor = 0usize;
    while cursor < content.len() {
      let rest = &content[cursor..];
      let Some(ch) = rest.chars().next() else {
        break;
      };
      if ch != '@' {
        out.push(ch);
        cursor += ch.len_utf8();
        continue;
      }
      let preceded_by_alnum = cursor > 0
        && content[..cursor]
          .chars()
          .next_back()
          .is_some_and(|prev| prev.is_ascii_alphanumeric());
      if preceded_by_alnum {
        out.push(ch);
        cursor += ch.len_utf8();
        continue;
      }

      let after = &content[cursor + 1..];
      let mut matched_len: Option<usize> = None;
      for kw in ["全体成员", "所有人", "全体"] {
        if after.starts_with(kw) {
          matched_len = Some(kw.len());
          break;
        }
      }
      if matched_len.is_none() {
        if let Some(end) = Self::starts_with_ignore_case(after, "all") {
          if !after[end..]
            .chars()
            .next()
            .is_some_and(|next| next.is_ascii_alphanumeric() || next == '_' || next == '-')
          {
            matched_len = Some(end);
          }
        }
      }
      if matched_len.is_none() {
        for alias in &sorted_aliases {
          if let Some(end) = Self::starts_with_ignore_case(after, alias) {
            let needs_ascii_boundary = alias
              .chars()
              .last()
              .is_some_and(|c| c.is_ascii_alphanumeric());
            if needs_ascii_boundary
              && after[end..]
                .chars()
                .next()
                .is_some_and(|next| next.is_ascii_alphanumeric())
            {
              continue;
            }
            matched_len = Some(end);
            break;
          }
        }
      }

      if let Some(m_len) = matched_len {
        cursor += 1 + m_len;
        while let Some(sep) = content[cursor..].chars().next() {
          if sep == ' ' || sep == '\t' || sep == '、' {
            cursor += sep.len_utf8();
          } else {
            break;
          }
        }
      } else {
        out.push(ch);
        cursor += ch.len_utf8();
      }
    }

    let cleaned = out
      .trim_start_matches(|c: char| {
        c.is_whitespace() || matches!(c, '，' | ',' | '、' | '：' | ':')
      })
      .trim()
      .to_string();
    if cleaned.is_empty() {
      content.trim().to_string()
    } else {
      cleaned
    }
  }

  fn compute_group_knowledge_fingerprint(group: &GroupChatRecord, member: &AccountKey) -> u64 {
    use std::hash::{Hash, Hasher};

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    // 共享上下文按「实际会注入该成员提示词的那一段」算指纹（Hark 的清洗
    // 结果与其它成员不同，故按成员取），而不是存盘全量：注入内容一变指纹
    // 必变（不漏注入）；只改了已被尾部裁剪掉的较早部分时指纹不变，
    // 不会因为看不见的改动把同一段背景重复注入会话。
    // 注：沉淀/手动保存知识时调用方仍会主动清掉 group_context_synced
    // 强制下次重发背景，那是用户明确改动后既有的预期行为。
    let injected_context = if member.provider_id.is_hark() {
      Self::sanitize_shared_context_for_hark(&group.shared_context)
    } else {
      Self::sanitize_shared_context_for_prompt(&group.shared_context)
    };
    injected_context.hash(&mut hasher);
    for skill in &group.shared_skills {
      if skill.enabled {
        skill.id.hash(&mut hasher);
        skill.name.hash(&mut hasher);
        skill.content.hash(&mut hasher);
      }
    }
    if let Some(role_entry) = group.member_roles.iter().find(|r| &r.member == member) {
      role_entry.role.hash(&mut hasher);
    }
    hasher.finish()
  }

  pub async fn select_group_chat(
    self: &Arc<Self>,
    app: &AppHandle,
    group_id: Option<String>,
  ) -> Result<ManagerSnapshot, String> {
    let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;
    let (snap, group_name) = {
      let mut locked = self.inner.lock().await;
      let cleaned_id = group_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
      let resolved = match cleaned_id {
        Some(ref gid) => {
          let found = locked
            .store
            .group_chats
            .iter()
            .find(|g| &g.id == gid)
            .cloned()
            .ok_or_else(|| "未找到对应的群聊".to_string())?;
          Some(found)
        }
        None => locked.store.group_chats.first().cloned(),
      };

      self.hide_foreground_slot(app, next_seq, &mut locked).await;
      locked.notice = None;
      locked.active_group_id = resolved.as_ref().map(|g| g.id.clone());
      #[cfg(desktop)]
      Self::apply_desktop_layout_locked(app, &locked);
      (Self::snapshot_from_locked(&locked), resolved.map(|g| g.name))
    };

    Self::set_group_window_title(app, group_name.as_deref());
    Ok(snap)
  }

  pub async fn create_group_chat(
    self: &Arc<Self>,
    app: &AppHandle,
    name: String,
    members: Vec<AccountKey>,
  ) -> Result<ManagerSnapshot, String> {
    let clean_name = name.trim();
    if clean_name.is_empty() {
      return Err("群聊名称不能为空".to_string());
    }
    if clean_name.chars().count() > 32 {
      return Err("群聊名称不能超过 32 个字".to_string());
    }

    let next_seq = self.current_seq.fetch_add(1, Ordering::SeqCst) + 1;
    let (snap, final_name) = {
      let mut locked = self.inner.lock().await;
      let valid_members = Self::normalize_group_members(&locked, members, None)?;
      let created_at_ms = now_ms();
      let record = GroupChatRecord {
        id: Uuid::new_v4().hyphenated().to_string(),
        name: clean_name.to_string(),
        members: valid_members,
        created_at_ms,
        messages: Vec::new(),
        shared_context: String::new(),
        shared_skills: Vec::new(),
        member_roles: Vec::new(),
        workflow_mode: GroupWorkflowMode::Parallel,
        max_relay_hops: 2,
        thread_bindings: Vec::new(),
        metadata_updated_at_ms: created_at_ms,
        messages_cleared_at_ms: 0,
        mutual_view_enabled: true,
        member_deliveries: Vec::new(),
      };
      let new_id = record.id.clone();
      locked.store.group_chats.push(record);
      if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
        locked.store.group_chats.pop();
        return Err(err);
      }

      self.hide_foreground_slot(app, next_seq, &mut locked).await;
      locked.active_group_id = Some(new_id);
      locked.notice = None;
      #[cfg(desktop)]
      Self::apply_desktop_layout_locked(app, &locked);
      (Self::snapshot_from_locked(&locked), clean_name.to_string())
    };

    Self::set_group_window_title(app, Some(&final_name));
    Ok(snap)
  }

  pub async fn update_group_chat(
    self: &Arc<Self>,
    app: &AppHandle,
    group_id: String,
    name: String,
    members: Vec<AccountKey>,
  ) -> Result<ManagerSnapshot, String> {
    let clean_name = name.trim();
    if clean_name.is_empty() {
      return Err("群聊名称不能为空".to_string());
    }
    if clean_name.chars().count() > 32 {
      return Err("群聊名称不能超过 32 个字".to_string());
    }

    let (snap, active_name) = {
      let mut locked = self.inner.lock().await;
      let idx = locked
        .store
        .group_chats
        .iter()
        .position(|g| g.id == group_id)
        .ok_or_else(|| "未找到对应的群聊".to_string())?;
      let existing_members = locked.store.group_chats[idx].members.clone();
      let valid_members =
        Self::normalize_group_members(&locked, members, Some(&existing_members))?;

      let prev_name = locked.store.group_chats[idx].name.clone();
      let prev_roles = locked.store.group_chats[idx].member_roles.clone();
      let prev_bindings = locked.store.group_chats[idx].thread_bindings.clone();
      let prev_metadata_stamp = locked.store.group_chats[idx].metadata_updated_at_ms;
      locked.store.group_chats[idx].metadata_updated_at_ms = now_ms();
      locked.store.group_chats[idx].name = clean_name.to_string();
      locked.store.group_chats[idx].members = valid_members.clone();
      locked.store.group_chats[idx]
        .member_roles
        .retain(|mr| valid_members.contains(&mr.member));
      locked.store.group_chats[idx]
        .thread_bindings
        .retain(|tb| valid_members.contains(&tb.member));
      let prev_deliveries = locked.store.group_chats[idx].member_deliveries.clone();
      crate::group_context::prune_member_deliveries(&mut locked.store.group_chats[idx]);
      if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
        locked.store.group_chats[idx].member_deliveries = prev_deliveries;
        locked.store.group_chats[idx].name = prev_name;
        locked.store.group_chats[idx].members = existing_members;
        locked.store.group_chats[idx].member_roles = prev_roles;
        locked.store.group_chats[idx].thread_bindings = prev_bindings;
        locked.store.group_chats[idx].metadata_updated_at_ms = prev_metadata_stamp;
        return Err(err);
      }

      #[cfg(desktop)]
      locked
        .group_context_synced
        .retain(|(gid, k), _| gid != &group_id || valid_members.contains(k));

      let is_active = locked.active_group_id.as_deref() == Some(group_id.as_str());
      (
        Self::snapshot_from_locked(&locked),
        if is_active {
          Some(clean_name.to_string())
        } else {
          None
        },
      )
    };

    if let Some(active_name) = active_name {
      Self::set_group_window_title(app, Some(&active_name));
    }
    Ok(snap)
  }

  pub async fn update_group_knowledge(
    &self,
    group_id: String,
    shared_context: String,
    shared_skills: Vec<GroupSharedSkill>,
    member_roles: Vec<GroupMemberRole>,
  ) -> Result<ManagerSnapshot, String> {
    let clean_context: String = shared_context.trim().chars().take(8000).collect();

    let mut clean_skills = Vec::new();
    let mut seen_ids = HashSet::new();
    for sk in shared_skills {
      let name: String = sk.name.trim().chars().take(40).collect();
      let content: String = sk.content.trim().chars().take(2000).collect();
      if name.is_empty() || content.is_empty() {
        continue;
      }
      if clean_skills.len() >= 30 {
        return Err("单个群聊最多支持 30 个共享技能".to_string());
      }
      let id = if sk.id.trim().is_empty() || seen_ids.contains(sk.id.trim()) {
        Uuid::new_v4().hyphenated().to_string()
      } else {
        sk.id.trim().to_string()
      };
      seen_ids.insert(id.clone());
      clean_skills.push(GroupSharedSkill {
        id,
        name,
        description: sk.description.trim().chars().take(120).collect(),
        content,
        enabled: sk.enabled,
      });
    }

    let mut locked = self.inner.lock().await;
    let idx = locked
      .store
      .group_chats
      .iter()
      .position(|g| g.id == group_id)
      .ok_or_else(|| "未找到对应的群聊".to_string())?;
    let members = locked.store.group_chats[idx].members.clone();

    let mut clean_roles: Vec<GroupMemberRole> = Vec::new();
    for mr in member_roles {
      let Some(uuid) = normalize_uuid(&mr.member.uuid) else {
        continue;
      };
      let key = AccountKey {
        provider_id: mr.member.provider_id,
        uuid,
      };
      let role_str: String = mr.role.trim().chars().take(120).collect();
      if role_str.is_empty()
        || !members.contains(&key)
        || clean_roles.iter().any(|existing| existing.member == key)
      {
        continue;
      }
      clean_roles.push(GroupMemberRole {
        member: key,
        role: role_str,
      });
    }

    let prev_ctx = locked.store.group_chats[idx].shared_context.clone();
    let prev_skills = locked.store.group_chats[idx].shared_skills.clone();
    let prev_roles = locked.store.group_chats[idx].member_roles.clone();
    let prev_metadata_stamp = locked.store.group_chats[idx].metadata_updated_at_ms;
    locked.store.group_chats[idx].metadata_updated_at_ms = now_ms();
    locked.store.group_chats[idx].shared_context = clean_context;
    locked.store.group_chats[idx].shared_skills = clean_skills;
    locked.store.group_chats[idx].member_roles = clean_roles;
    if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
      locked.store.group_chats[idx].shared_context = prev_ctx;
      locked.store.group_chats[idx].shared_skills = prev_skills;
      locked.store.group_chats[idx].member_roles = prev_roles;
      locked.store.group_chats[idx].metadata_updated_at_ms = prev_metadata_stamp;
      return Err(err);
    }

    #[cfg(desktop)]
    locked
      .group_context_synced
      .retain(|(gid, _), _| gid != &group_id);

    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn append_group_shared_context(
    &self,
    group_id: String,
    snippet: String,
  ) -> Result<ManagerSnapshot, String> {
    let clean_snippet = snippet.trim();
    if clean_snippet.is_empty() {
      return Err("沉淀内容不能为空".to_string());
    }

    let mut locked = self.inner.lock().await;
    let idx = locked
      .store
      .group_chats
      .iter()
      .position(|g| g.id == group_id)
      .ok_or_else(|| "未找到对应的群聊".to_string())?;

    let prev = locked.store.group_chats[idx].shared_context.clone();
    let combined = if prev.trim().is_empty() {
      clean_snippet.to_string()
    } else {
      format!("{}\n\n{}", prev.trim(), clean_snippet)
    };
    let final_ctx: String = if combined.chars().count() > 8000 {
      let skip = combined.chars().count() - 8000;
      combined.chars().skip(skip).collect()
    } else {
      combined
    };

    let prev_metadata_stamp = locked.store.group_chats[idx].metadata_updated_at_ms;
    locked.store.group_chats[idx].metadata_updated_at_ms = now_ms();
    locked.store.group_chats[idx].shared_context = final_ctx;
    if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
      locked.store.group_chats[idx].shared_context = prev;
      locked.store.group_chats[idx].metadata_updated_at_ms = prev_metadata_stamp;
      return Err(err);
    }

    #[cfg(desktop)]
    locked
      .group_context_synced
      .retain(|(gid, _), _| gid != &group_id);

    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn delete_group_chat(
    &self,
    app: &AppHandle,
    group_id: String,
  ) -> Result<ManagerSnapshot, String> {
    let (snap, next_title, is_group_view) = {
      let mut locked = self.inner.lock().await;
      let idx = locked
        .store
        .group_chats
        .iter()
        .position(|g| g.id == group_id)
        .ok_or_else(|| "未找到对应的群聊".to_string())?;
      let removed = locked.store.group_chats.remove(idx);
      // 留墓碑让删除能同步到另一台；对方在删除之后又活动过的群不会被它删掉。
      let prev_tombstones = locked.store.deleted_group_tombstones.clone();
      let deleted_at_ms = now_ms();
      locked.store.deleted_group_tombstones = crate::sync_bundle::merge_group_tombstones(
        std::mem::take(&mut locked.store.deleted_group_tombstones),
        vec![crate::storage::GroupDeletionTombstone {
          id: removed.id.clone(),
          deleted_at_ms,
        }],
        deleted_at_ms,
      );
      if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
        locked.store.group_chats.insert(idx, removed);
        locked.store.deleted_group_tombstones = prev_tombstones;
        return Err(err);
      }
      Self::maintain_group_attachment_cache_locked(&mut locked, &HashSet::new());
      #[cfg(desktop)]
      locked
        .group_context_synced
        .retain(|(gid, _), _| gid != &group_id);
      let was_active = locked.active_group_id.as_deref() == Some(group_id.as_str());
      if was_active {
        locked.active_group_id = locked.store.group_chats.first().map(|g| g.id.clone());
      }
      let next_name = locked
        .active_group_id
        .as_ref()
        .and_then(|gid| locked.store.group_chats.iter().find(|g| &g.id == gid))
        .map(|g| g.name.clone());
      (Self::snapshot_from_locked(&locked), next_name, was_active)
    };

    if is_group_view {
      Self::set_group_window_title(app, next_title.as_deref());
    }
    Ok(snap)
  }

  #[allow(clippy::too_many_arguments)]
  pub async fn upsert_external_agent(
    &self,
    id: Option<String>,
    kind: ExternalAgentKind,
    name: String,
    base_url: String,
    api_key: String,
    model: String,
    command: String,
    args: Vec<String>,
    workdir: Option<String>,
  ) -> Result<ManagerSnapshot, String> {
    let mut locked = self.inner.lock().await;
    let existing_pos = id
      .as_deref()
      .and_then(normalize_uuid)
      .and_then(|norm_id| locked.store.external_agents.iter().position(|e| e.id == norm_id));
    let created_at = existing_pos.map(|pos| locked.store.external_agents[pos].created_at_ms);

    let record = group_transport::normalize_external_agent_input(
      id.as_deref(),
      kind,
      &name,
      &base_url,
      &api_key,
      &model,
      &command,
      args,
      workdir.as_deref(),
      created_at,
    )?;

    let prev_agents = locked.store.external_agents.clone();
    let prev_groups = locked.store.group_chats.clone();
    if let Some(pos) = existing_pos {
      let old_key = locked.store.external_agents[pos].account_key();
      let new_key = record.account_key();
      locked.store.external_agents[pos] = record;
      if old_key != new_key {
        for group in &mut locked.store.group_chats {
          for m in &mut group.members {
            if *m == old_key {
              *m = new_key.clone();
            }
          }
          for mr in &mut group.member_roles {
            if mr.member == old_key {
              mr.member = new_key.clone();
            }
          }
          for tb in &mut group.thread_bindings {
            if tb.member == old_key {
              tb.member = new_key.clone();
            }
          }
        }
      }
    } else {
      locked.store.external_agents.push(record);
    }

    if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
      locked.store.external_agents = prev_agents;
      locked.store.group_chats = prev_groups;
      return Err(err);
    }

    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn delete_external_agent(&self, id: String) -> Result<ManagerSnapshot, String> {
    let norm_id = normalize_uuid(&id).ok_or_else(|| "外部成员 ID 格式非法".to_string())?;
    let mut locked = self.inner.lock().await;
    let pos = locked
      .store
      .external_agents
      .iter()
      .position(|e| e.id == norm_id)
      .ok_or_else(|| "未找到对应的外部成员".to_string())?;
    let removed_key = locked.store.external_agents[pos].account_key();
    let prev_agents = locked.store.external_agents.clone();
    let prev_groups = locked.store.group_chats.clone();

    locked.store.external_agents.remove(pos);
    locked.store.direct_chats.retain(|c| {
      !(c.provider_id.as_ref() == Some(&removed_key.provider_id)
        && c.account_uuid == removed_key.uuid)
    });
    if locked
      .active_slot
      .as_ref()
      .is_some_and(|s| s.account_key == removed_key)
    {
      locked.active_slot = None;
    }
    for group in &mut locked.store.group_chats {
      group.members.retain(|m| m != &removed_key);
      group.member_roles.retain(|mr| mr.member != removed_key);
      group.thread_bindings.retain(|tb| tb.member != removed_key);
    }

    if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
      locked.store.external_agents = prev_agents;
      locked.store.group_chats = prev_groups;
      return Err(err);
    }

    #[cfg(desktop)]
    locked
      .group_context_synced
      .retain(|(_, k), _| k != &removed_key);

    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn update_group_workflow(
    &self,
    group_id: String,
    workflow_mode: GroupWorkflowMode,
    max_relay_hops: u8,
    mutual_view_enabled: Option<bool>,
  ) -> Result<ManagerSnapshot, String> {
    let clamped_hops = max_relay_hops.clamp(1, 3);
    let mut locked = self.inner.lock().await;
    let idx = locked
      .store
      .group_chats
      .iter()
      .position(|g| g.id == group_id)
      .ok_or_else(|| "未找到对应的群聊".to_string())?;
    let prev_mode = locked.store.group_chats[idx].workflow_mode;
    let prev_hops = locked.store.group_chats[idx].max_relay_hops;
    let prev_mutual = locked.store.group_chats[idx].mutual_view_enabled;
    let prev_metadata_stamp = locked.store.group_chats[idx].metadata_updated_at_ms;
    locked.store.group_chats[idx].metadata_updated_at_ms = now_ms();
    locked.store.group_chats[idx].workflow_mode = workflow_mode;
    locked.store.group_chats[idx].max_relay_hops = clamped_hops;
    // 互看开关是用户编辑，随元数据戳传播；None = 调用方没动它。
    // 关掉不清投递集合：再打开时按集合增量补，不会整段重灌。
    if let Some(enabled) = mutual_view_enabled {
      locked.store.group_chats[idx].mutual_view_enabled = enabled;
    }

    if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
      locked.store.group_chats[idx].workflow_mode = prev_mode;
      locked.store.group_chats[idx].max_relay_hops = prev_hops;
      locked.store.group_chats[idx].mutual_view_enabled = prev_mutual;
      locked.store.group_chats[idx].metadata_updated_at_ms = prev_metadata_stamp;
      return Err(err);
    }

    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn reset_group_thread_binding(
    &self,
    group_id: String,
    member: AccountKey,
  ) -> Result<ManagerSnapshot, String> {
    let norm_uuid = normalize_uuid(&member.uuid).ok_or_else(|| "成员标识格式非法".to_string())?;
    let target_key = AccountKey {
      provider_id: member.provider_id,
      uuid: norm_uuid,
    };
    let mut locked = self.inner.lock().await;
    let idx = locked
      .store
      .group_chats
      .iter()
      .position(|g| g.id == group_id)
      .ok_or_else(|| "未找到对应的群聊".to_string())?;
    let prev_bindings = locked.store.group_chats[idx].thread_bindings.clone();
    locked.store.group_chats[idx]
      .thread_bindings
      .retain(|tb| tb.member != target_key);
    if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
      locked.store.group_chats[idx].thread_bindings = prev_bindings;
      return Err(err);
    }
    #[cfg(desktop)]
    locked
      .group_context_synced
      .remove(&(group_id, target_key));
    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn get_site_adapters(&self) -> SiteAdaptersSnapshot {
    let app_data_dir = {
      let locked = self.inner.lock().await;
      locked.app_data_dir.clone()
    };
    site_adapters::get_adapters_snapshot(&app_data_dir)
  }

  pub async fn save_site_adapter_overrides(
    &self,
    raw_json: String,
  ) -> Result<SiteAdaptersSnapshot, String> {
    let app_data_dir = {
      let locked = self.inner.lock().await;
      locked.app_data_dir.clone()
    };
    site_adapters::validate_and_save_overrides(&app_data_dir, &raw_json)
  }

  pub async fn reset_site_adapter_overrides(&self) -> Result<SiteAdaptersSnapshot, String> {
    let app_data_dir = {
      let locked = self.inner.lock().await;
      locked.app_data_dir.clone()
    };
    site_adapters::reset_overrides(&app_data_dir)
  }

  pub async fn clear_group_messages(
    &self,
    group_id: String,
  ) -> Result<ManagerSnapshot, String> {
    let mut locked = self.inner.lock().await;
    let idx = locked
      .store
      .group_chats
      .iter()
      .position(|g| g.id == group_id)
      .ok_or_else(|| "未找到对应的群聊".to_string())?;
    let prev = std::mem::take(&mut locked.store.group_chats[idx].messages);
    let prev_deliveries = std::mem::take(&mut locked.store.group_chats[idx].member_deliveries);
    let prev_cleared = locked.store.group_chats[idx].messages_cleared_at_ms;
    locked.store.group_chats[idx].messages_cleared_at_ms = now_ms();
    if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
      locked.store.group_chats[idx].messages = prev;
      locked.store.group_chats[idx].member_deliveries = prev_deliveries;
      locked.store.group_chats[idx].messages_cleared_at_ms = prev_cleared;
      return Err(err);
    }
    Self::maintain_group_attachment_cache_locked(&mut locked, &HashSet::new());
    #[cfg(desktop)]
    locked
      .group_context_synced
      .retain(|(gid, _), _| gid != &group_id);
    Ok(Self::snapshot_from_locked(&locked))
  }

  pub async fn start_group_new_topic(
    &self,
    group_id: String,
    keep_shared_context: bool,
  ) -> Result<ManagerSnapshot, String> {
    let mut locked = self.inner.lock().await;
    let idx = locked
      .store
      .group_chats
      .iter()
      .position(|g| g.id == group_id)
      .ok_or_else(|| "未找到对应的群聊".to_string())?;
    if locked.store.group_chats[idx].messages.iter().any(|m| {
      matches!(
        m.status,
        GroupReplyStatus::Queued | GroupReplyStatus::Sending | GroupReplyStatus::Streaming
      )
    }) {
      return Err("有成员正在回复，请等待完成后再开启新话题".to_string());
    }
    let prev_msgs = std::mem::take(&mut locked.store.group_chats[idx].messages);
    let prev_deliveries = std::mem::take(&mut locked.store.group_chats[idx].member_deliveries);
    let prev_bindings = std::mem::take(&mut locked.store.group_chats[idx].thread_bindings);
    let prev_ctx = locked.store.group_chats[idx].shared_context.clone();
    let prev_cleared = locked.store.group_chats[idx].messages_cleared_at_ms;
    let prev_metadata_stamp = locked.store.group_chats[idx].metadata_updated_at_ms;
    locked.store.group_chats[idx].messages_cleared_at_ms = now_ms();
    if !keep_shared_context {
      locked.store.group_chats[idx].shared_context.clear();
      // 清掉的共享上下文要靠元数据戳传播；保留上下文时元数据没变，不打戳。
      locked.store.group_chats[idx].metadata_updated_at_ms = now_ms();
    }
    if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
      let g = &mut locked.store.group_chats[idx];
      g.messages = prev_msgs;
      g.member_deliveries = prev_deliveries;
      g.thread_bindings = prev_bindings;
      g.shared_context = prev_ctx;
      g.messages_cleared_at_ms = prev_cleared;
      g.metadata_updated_at_ms = prev_metadata_stamp;
      return Err(err);
    }
    Self::maintain_group_attachment_cache_locked(&mut locked, &HashSet::new());
    #[cfg(desktop)]
    locked
      .group_context_synced
      .retain(|(gid, _), _| gid != &group_id);
    locked
      .group_channel_last_account
      .retain(|(gid, _), _| gid != &group_id);
    Ok(Self::snapshot_from_locked(&locked))
  }

  #[cfg_attr(not(desktop), allow(dead_code))]
  fn collect_group_eligible_members_locked(
    locked: &InnerState,
    g_idx: usize,
  ) -> Vec<(AccountKey, String)> {
    let mut eligible_members = Vec::new();
    for member in &locked.store.group_chats[g_idx].members {
      if member.provider_id.is_external() {
        if let Some(ext) = locked
          .store
          .external_agents
          .iter()
          .find(|e| &e.account_key() == member)
        {
          eligible_members.push((member.clone(), ext.name.clone()));
        }
      } else if let Some(acc) = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == member.provider_id && a.uuid == member.uuid)
      {
        if acc.auth_state != AuthState::LoggedOut
          && resolve_provider(&acc.provider_id).is_some_and(|s| s.info.enabled)
          && !locked.account_page_errors.contains_key(member)
        {
          eligible_members.push((member.clone(), acc.alias.clone()));
        }
      }
    }
    eligible_members
  }

  #[cfg_attr(not(desktop), allow(dead_code))]
  fn channel_display_label_locked(_locked: &InnerState, channel_pid: &ProviderId) -> String {
    if channel_pid.is_api() {
      return "OpenAI API".to_string();
    }
    if channel_pid.is_cli() {
      return "本地 CLI".to_string();
    }
    resolve_provider(channel_pid)
      .map(|s| s.info.short_name)
      .unwrap_or_else(|| channel_pid.as_str().to_string())
  }

  #[cfg_attr(not(desktop), allow(dead_code))]
  fn select_auto_channel_account_locked(
    locked: &InnerState,
    group_id: &str,
    channel_pid: &ProviderId,
    eligible_members: &[(AccountKey, String)],
    excluded: &[AccountKey],
    now: u64,
  ) -> Result<(AccountKey, String), String> {
    let channel_label = Self::channel_display_label_locked(locked, channel_pid);
    let channel_members: Vec<(AccountKey, String)> = eligible_members
      .iter()
      .filter(|(k, _)| &k.provider_id == channel_pid && !excluded.contains(k))
      .cloned()
      .collect();

    if channel_members.is_empty() {
      return Err(format!(
        "渠道「{channel_label}」下暂无可用且未登录失效的成员"
      ));
    }

    let group_messages = locked
      .store
      .group_chats
      .iter()
      .find(|g| g.id == group_id)
      .map(|g| g.messages.as_slice())
      .unwrap_or(&[]);

    #[derive(Clone)]
    struct Candidate {
      key: AccountKey,
      alias: String,
      quota: AccountQuotaEval,
      is_busy: bool,
      in_cooldown: bool,
      last_assigned: u64,
    }

    let mut usable: Vec<Candidate> = Vec::new();
    for (key, alias) in channel_members {
      let latest_msg = group_messages
        .iter()
        .rev()
        .find(|m| m.role == "assistant" && m.sender.as_ref() == Some(&key));
      if latest_msg.is_some_and(|m| m.status == GroupReplyStatus::NeedsAuth) {
        continue;
      }

      let quota = if key.provider_id.is_external() {
        AccountQuotaEval {
          depleted: false,
          sticky_ok: true,
          tier: 3,
          effective_used_pct: 50,
        }
      } else if let Some(acc) = locked
        .store
        .accounts
        .iter()
        .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
      {
        evaluate_account_quota(acc)
      } else {
        continue;
      };

      if quota.depleted {
        continue;
      }

      #[cfg(desktop)]
      let in_flight = locked
        .in_flight_group_members
        .get(&key)
        .copied()
        .unwrap_or(0)
        > 0;
      #[cfg(not(desktop))]
      let in_flight = false;

      let msg_busy = group_messages.iter().any(|m| {
        m.sender.as_ref() == Some(&key)
          && matches!(
            m.status,
            GroupReplyStatus::Queued | GroupReplyStatus::Sending | GroupReplyStatus::Streaming
          )
      });
      let is_busy = in_flight || msg_busy;
      let in_cooldown = locked
        .account_cooldown_until_ms
        .get(&key)
        .is_some_and(|&until| until > now);
      let last_assigned = locked
        .account_last_assigned_ms
        .get(&key)
        .copied()
        .unwrap_or(0);

      usable.push(Candidate {
        key,
        alias,
        quota,
        is_busy,
        in_cooldown,
        last_assigned,
      });
    }

    if usable.is_empty() {
      return Err(format!(
        "渠道「{channel_label}」下所有账号额度已耗尽或待授权，请切换其他渠道或处理授权"
      ));
    }

    if let Some(last_key) = locked
      .group_channel_last_account
      .get(&(group_id.to_string(), channel_pid.clone()))
    {
      if let Some(sticky) = usable.iter().find(|c| &c.key == last_key) {
        if !sticky.is_busy && !sticky.in_cooldown && sticky.quota.sticky_ok {
          return Ok((sticky.key.clone(), sticky.alias.clone()));
        }
      }
    }

    usable.sort_by_key(|c| {
      (
        c.in_cooldown,
        c.is_busy,
        c.quota.tier,
        c.quota.effective_used_pct,
        c.last_assigned,
      )
    });
    let best = &usable[0];
    Ok((best.key.clone(), best.alias.clone()))
  }

  #[cfg_attr(not(desktop), allow(dead_code))]
  fn resolve_group_dispatch_targets_locked(
    locked: &mut InnerState,
    group_id: &str,
    trimmed_content: &str,
    eligible_members: &[(AccountKey, String)],
    target_members: Option<Vec<AccountKey>>,
    auto_channels: Option<Vec<String>>,
    now: u64,
  ) -> Result<Vec<(AccountKey, String, Option<ProviderId>)>, String> {
    // 正文 @ 必须在成员全集上解析，不能只看 eligible_members：否则
    // 「@未登录/状态异常的成员」会解析落空，被误判成没点名而扩成全体。
    // 同名成员优先可用者（见 parse_at_mentions_preferring）。
    let all_members: Vec<(AccountKey, String)> = match locked
      .store
      .group_chats
      .iter()
      .find(|g| g.id == group_id)
      .map(|g| g.members.clone())
    {
      Some(member_keys) => member_keys
        .iter()
        .map(|m| {
          // 账号记录已缺失的成员用前端同款的 uuid 前 6 位作别名，
          // 这样正文 @ 到他也能被认出来报错，而不是解析落空。
          let alias = Self::resolve_member_alias_locked(locked, m)
            .unwrap_or_else(|| m.uuid.chars().take(6).collect());
          (m.clone(), alias)
        })
        .collect(),
      None => eligible_members.to_vec(),
    };
    let eligible_keys: Vec<AccountKey> =
      eligible_members.iter().map(|(k, _)| k.clone()).collect();
    let (mention_all, mentioned_keys) =
      Self::parse_at_mentions_preferring(trimmed_content, &all_members, &eligible_keys);
    if mention_all {
      // @全体 的正常语义不变：发给全部可用成员，不逐个提示不可用者。
      return Ok(
        eligible_members
          .iter()
          .map(|(k, a)| (k.clone(), a.clone(), None))
          .collect(),
      );
    }

    let unavailable_label = |key: &AccountKey| -> String {
      all_members
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, a)| a.clone())
        .or_else(|| Self::resolve_member_alias_locked(locked, key))
        .unwrap_or_else(|| {
          format!(
            "未知成员（{}）",
            key.uuid.chars().take(6).collect::<String>()
          )
        })
    };

    // 明确指定只有两条路径：正文 @，或芯片 target_members（分类芯片在
    // 前端已展开成成员列表，同样走这里）。正文 @ 优先于芯片，与输入框
    // 提示「将仅转发给被提及成员」一致；只要明确指定了人，下面就绝不
    // 再回落到全体。
    let mut explicit_keys: Vec<AccountKey> = Vec::new();
    let mut unavailable_labels: Vec<String> = Vec::new();
    let mut has_explicit_selection = false;
    if !mentioned_keys.is_empty() {
      has_explicit_selection = true;
      explicit_keys = mentioned_keys;
    } else {
      for raw in target_members.unwrap_or_default() {
        has_explicit_selection = true;
        match normalize_uuid(&raw.uuid) {
          Some(uuid) => {
            let key = AccountKey {
              provider_id: raw.provider_id,
              uuid,
            };
            if !explicit_keys.contains(&key) {
              explicit_keys.push(key);
            }
          }
          None => {
            // 格式非法的指定也不能静默丢弃，否则同样会落空扩成全体。
            let label = "未知成员".to_string();
            if !unavailable_labels.contains(&label) {
              unavailable_labels.push(label);
            }
          }
        }
      }
    }

    let mut explicit_targets: Vec<(AccountKey, String)> = Vec::new();
    for key in &explicit_keys {
      match eligible_members.iter().find(|(ek, _)| ek == key) {
        Some(found) => explicit_targets.push(found.clone()),
        None => unavailable_labels.push(unavailable_label(key)),
      }
    }

    let mut parsed_channels: Vec<ProviderId> = Vec::new();
    for raw_ch in auto_channels.unwrap_or_default() {
      let Some(pid) = ProviderId::parse(&raw_ch) else {
        return Err(format!("指定的自动选号渠道不存在：{}", raw_ch.trim()));
      };
      if !parsed_channels.contains(&pid) {
        parsed_channels.push(pid);
      }
    }

    // 同渠道互斥按「明确指定的渠道」算，包括不可用的被 @ 者：@了某渠道
    // 的不可用成员时，不再用同渠道自动选号偷偷换一个人顶上。
    let explicit_providers: std::collections::HashSet<ProviderId> = explicit_keys
      .iter()
      .map(|k| k.provider_id.clone())
      .collect();

    let mut auto_targets: Vec<(AccountKey, String, Option<ProviderId>)> = Vec::new();
    let mut excluded: Vec<AccountKey> = explicit_targets.iter().map(|(k, _)| k.clone()).collect();
    for channel_pid in parsed_channels {
      if explicit_providers.contains(&channel_pid) {
        continue;
      }
      let (picked_key, picked_alias) = Self::select_auto_channel_account_locked(
        locked,
        group_id,
        &channel_pid,
        eligible_members,
        &excluded,
        now,
      )?;
      locked
        .account_last_assigned_ms
        .insert(picked_key.clone(), now);
      excluded.push(picked_key.clone());
      auto_targets.push((picked_key, picked_alias, Some(channel_pid)));
    }

    if explicit_targets.is_empty() && auto_targets.is_empty() {
      if has_explicit_selection {
        return Err(if unavailable_labels.is_empty() {
          "指定的 @成员当前未登录或不可用，请重新选择".to_string()
        } else {
          format!(
            "指定的 @成员当前未登录或不可用：{}，请重新选择",
            unavailable_labels.join("、")
          )
        });
      }
      return Ok(
        eligible_members
          .iter()
          .map(|(k, a)| (k.clone(), a.clone(), None))
          .collect(),
      );
    }

    if !unavailable_labels.is_empty() {
      // 还有可用目标（被 @ 的可用者或跨渠道自动选号）时照常发送，
      // 但要明确告诉用户跳过了谁，不能静默少发。
      locked.notice = Some(format!(
        "已跳过未登录或不可用的成员：{}，其余成员照常发送",
        unavailable_labels.join("、")
      ));
    }

    let mut combined: Vec<(AccountKey, String, Option<ProviderId>)> = explicit_targets
      .into_iter()
      .map(|(k, a)| (k, a, None))
      .collect();
    combined.extend(auto_targets);
    Ok(combined)
  }

  fn group_stop_version(&self, group_id: &str) -> u64 {
    self
      .group_stop_versions
      .lock()
      .map(|m| m.get(group_id).copied().unwrap_or(0))
      .unwrap_or(0)
  }

  fn group_stop_requested(&self, group_id: &str, captured: u64) -> bool {
    self.group_stop_version(group_id) != captured
  }

  /// 手动停止群聊接力：版本 +1 使旧链在下一检查点结束；活跃状态的
  /// assistant 消息定版为 Error「已手动停止接力」并清 pending_approval。
  /// 不中断在途请求、不重发；停止后新发的消息捕获新版本不受影响。
  pub async fn stop_group_relay(
    self: &Arc<Self>,
    app: &AppHandle,
    group_id: String,
  ) -> Result<ManagerSnapshot, String> {
    {
      let mut versions = self
        .group_stop_versions
        .lock()
        .map_err(|_| "群聊停止状态异常".to_string())?;
      let v = versions.entry(group_id.clone()).or_insert(0);
      *v = v.wrapping_add(1);
    }
    let snap = {
      let mut locked = self.inner.lock().await;
      let g_idx = locked
        .store
        .group_chats
        .iter()
        .position(|g| g.id == group_id)
        .ok_or_else(|| "未找到对应的群聊".to_string())?;
      let now = now_ms();
      for m in &mut locked.store.group_chats[g_idx].messages {
        if m.role == "assistant"
          && matches!(
            m.status,
            GroupReplyStatus::Queued
              | GroupReplyStatus::Sending
              | GroupReplyStatus::Streaming
              | GroupReplyStatus::WaitingApproval
          )
        {
          m.status = GroupReplyStatus::Error;
          m.error = Some("已手动停止接力".to_string());
          m.pending_approval = None;
          m.updated_at_ms = now;
        }
      }
      save_store_atomic(&locked.store_path, &locked.store)?;
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
    Ok(snap)
  }

  pub async fn send_group_message(
    self: &Arc<Self>,
    app: &AppHandle,
    group_id: String,
    content: String,
    target_members: Option<Vec<AccountKey>>,
    auto_channels: Option<Vec<String>>,
    reply_to_id: Option<String>,
    attachments: Option<Vec<crate::group_attachments::GroupUploadAttachment>>,
  ) -> Result<ManagerSnapshot, String> {
      // 附件先在锁外解码校验（个数/8MiB 后端重新量，文本文件也走
      // 本体、绝不内联进 4000 字正文）；落盘在锁内与消息入记录同段。
      let prepared_attachments =
        crate::group_attachments::prepare_uploads(attachments.unwrap_or_default())?;
      let mut trimmed = content.trim().to_string();
      if trimmed.is_empty() && !prepared_attachments.is_empty() {
        // 纯附件补一句可见正文：历史摘录、重试定位、提示词都以非空
        // 用户消息为前提，空正文会让这条在各处悄悄消失。
        trimmed = "请查看附件。".to_string();
      }
      if trimmed.is_empty() {
        return Err("发送内容不能为空".to_string());
      }
      if trimmed.chars().count() > 4000 {
        return Err("单条群聊消息不能超过 4000 字".to_string());
      }

      let (snap, user_msg_id, workflow_mode, dispatch_jobs) = {
        let mut locked = self.inner.lock().await;
        if !locked.conflicts.is_empty() {
          return Err("存在 UUID 归属冲突，请先处理冲突后再发消息".to_string());
        }
        let g_idx = locked
          .store
          .group_chats
          .iter()
          .position(|g| g.id == group_id)
          .ok_or_else(|| "未找到对应的群聊".to_string())?;

        let eligible_members = Self::collect_group_eligible_members_locked(&locked, g_idx);
        if eligible_members.is_empty() {
          return Err("没有可接收消息的可用成员（请检查成员登录或配置状态）".to_string());
        }

        let ts = now_ms();
        let target_accounts = Self::resolve_group_dispatch_targets_locked(
          &mut locked,
          &group_id,
          &trimmed,
          &eligible_members,
          target_members,
          auto_channels,
          ts,
        )?;

        let workflow_mode = locked.store.group_chats[g_idx].workflow_mode;
        // 引用在发送当下定版成快照：被引消息之后被 120 条上限挤掉
        // （甚至就是这次发送挤掉的）也不失联。引用已不在记录里或
        // 正文为空时降级成普通消息并明说，不整条报错拦下发送。
        let (reply_to_id, reply_quote) = match reply_to_id
          .map(|id| id.trim().to_string())
          .filter(|id| !id.is_empty())
        {
          Some(id) => match locked.store.group_chats[g_idx]
            .messages
            .iter()
            .find(|m| m.id == id && !m.content.trim().is_empty())
            .map(crate::group_context::make_reply_quote)
          {
            Some(quote) => (Some(id), Some(quote)),
            None => {
              let note = "引用的消息已不在记录中，已按普通消息发送";
              locked.notice = Some(match locked.notice.take() {
                Some(prev) => format!("{prev}；{note}"),
                None => note.to_string(),
              });
              (None, None)
            }
          },
          None => (None, None),
        };
        // 目标定版后才落本体：目标解析报错不留孤儿文件；本体写失败
        // 整条不入记录。持锁写最多 24MiB，换来维护/清理与写入互斥。
        crate::group_attachments::write_prepared(
          &crate::group_attachments::media_cache_dir(&locked.app_data_dir),
          &prepared_attachments,
        )?;
        let attachment_metadata: Vec<crate::storage::GroupUserAttachment> =
          prepared_attachments.iter().map(|a| a.metadata.clone()).collect();
        let user_id = Uuid::new_v4().hyphenated().to_string();
        let target_keys: Vec<AccountKey> =
          target_accounts.iter().map(|(k, _, _)| k.clone()).collect();
        locked.store.group_chats[g_idx].messages.push(GroupChatMessage {
          id: user_id.clone(),
          role: "user".to_string(),
          sender: None,
          sender_name: "我".to_string(),
          content: trimmed.clone(),
          created_at_ms: ts,
          status: GroupReplyStatus::Done,
          targets: target_keys,
          error: None,
          stage_label: None,
          hop_depth: 0,
          auto_routed_channel: None,
          media: Vec::new(),
          pending_approval: None,
          updated_at_ms: ts,
          reply_to_id,
          reply_quote,
          attachments: attachment_metadata.clone(),
        });

        let total_targets = target_accounts.len();
        let mut jobs = Vec::with_capacity(total_targets);
        for (offset, (member_key, alias, auto_ch)) in target_accounts.into_iter().enumerate() {
          let stage_label = if workflow_mode == GroupWorkflowMode::Review && total_targets >= 2 {
            if offset == 0 {
              Some("方案初稿".to_string())
            } else if offset + 1 == total_targets && total_targets >= 3 {
              Some("综合定稿".to_string())
            } else {
              Some("交叉评审".to_string())
            }
          } else {
            None
          };
          let reply_msg_id = Uuid::new_v4().hyphenated().to_string();
          locked.store.group_chats[g_idx].messages.push(GroupChatMessage {
            id: reply_msg_id.clone(),
            role: "assistant".to_string(),
            sender: Some(member_key.clone()),
            sender_name: alias,
            content: String::new(),
            created_at_ms: ts + (offset as u64) + 1,
            status: GroupReplyStatus::Queued,
            targets: Vec::new(),
            error: None,
            stage_label: stage_label.clone(),
            hop_depth: 0,
            auto_routed_channel: auto_ch.as_ref().map(|p| p.as_str().to_string()),
            media: Vec::new(),
            pending_approval: None,
            updated_at_ms: ts + (offset as u64) + 1,
            reply_to_id: None,
            reply_quote: None,
            attachments: Vec::new(),
          });
          jobs.push((offset, member_key, reply_msg_id, stage_label, auto_ch));
        }

        let msgs = &mut locked.store.group_chats[g_idx].messages;
        if msgs.len() > 120 {
          let excess = msgs.len() - 120;
          msgs.drain(..excess);
        }
        crate::group_context::prune_member_deliveries(&mut locked.store.group_chats[g_idx]);
        // 120 条挤出的无引用本体清掉、超限淘汰最旧；本轮附件受保护。
        let protected: HashSet<String> =
          attachment_metadata.iter().map(|a| a.id.clone()).collect();
        let maintenance = Self::maintain_group_attachment_cache_locked(&mut locked, &protected);
        if maintenance.evicted_referenced > 0 {
          let note = format!(
            "群附件缓存已淘汰 {} 个最旧的本体（记录与文件名还在）",
            maintenance.evicted_referenced
          );
          locked.notice = Some(match locked.notice.take() {
            Some(prev) => format!("{prev}；{note}"),
            None => note,
          });
        }

        save_store_atomic(&locked.store_path, &locked.store)?;
        (
          Self::snapshot_from_locked(&locked),
          user_id,
          workflow_mode,
          jobs,
        )
      };

      self.emit_snapshot(app, &snap);
      let stop_version = self.group_stop_version(&group_id);

      match workflow_mode {
        GroupWorkflowMode::Review if dispatch_jobs.len() >= 2 => {
          let mgr = Arc::clone(self);
          let app_handle = app.clone();
          let gid = group_id.clone();
          let uid = user_msg_id.clone();
          let raw_content = trimmed.clone();
          tauri::async_runtime::spawn(async move {
            mgr
              .run_group_review_pipeline(app_handle, gid, uid, raw_content, dispatch_jobs, stop_version)
              .await;
          });
        }
        GroupWorkflowMode::A2aRelay => {
          // 本轮所有链共享一张 (跳数, 成员) 认领表：首轮参与过的人仍可
          // 被接力 @，但同一跳内不会被两条链重复触发。
          let relay_claims: GroupA2aRelayClaims =
            Arc::new(std::sync::Mutex::new(HashSet::new()));
          for (order_idx, member_key, msg_id, _, _) in dispatch_jobs {
            let mgr = Arc::clone(self);
            let app_handle = app.clone();
            let gid = group_id.clone();
            let uid = user_msg_id.clone();
            let raw_content = trimmed.clone();
            let claims = Arc::clone(&relay_claims);
            tauri::async_runtime::spawn(async move {
              if order_idx > 0 {
                tokio::time::sleep(std::time::Duration::from_millis((order_idx as u64) * 40))
                  .await;
              }
              mgr
                .run_group_a2a_chain(
                  app_handle,
                  gid,
                  member_key,
                  msg_id,
                  uid,
                  raw_content,
                  0,
                  claims,
                  stop_version,
                )
                .await;
            });
          }
        }
        _ => {
          for (order_idx, member_key, msg_id, stage_label, auto_ch) in dispatch_jobs {
            let mgr = Arc::clone(self);
            let app_handle = app.clone();
            let gid = group_id.clone();
            let uid = user_msg_id.clone();
            let raw_content = trimmed.clone();
            tauri::async_runtime::spawn(async move {
              if order_idx > 0 {
                tokio::time::sleep(std::time::Duration::from_millis((order_idx as u64) * 40))
                  .await;
              }
              let _ = mgr
                .run_group_member_turn_with_failover(
                  &app_handle,
                  &gid,
                  &member_key,
                  &msg_id,
                  &uid,
                  &raw_content,
                  stage_label.as_deref(),
                  None,
                  None,
                  0,
                  GroupAttachmentMode::Deliver,
                  auto_ch.as_ref(),
                  stop_version,
                )
                .await;
            });
          }
        }
      }

      Ok(snap)
  }

  #[allow(clippy::too_many_arguments)]
  async fn run_group_member_turn_with_failover(
    self: &Arc<Self>,
    app: &AppHandle,
    group_id: &str,
    member_key: &AccountKey,
    msg_id: &str,
    user_msg_id: &str,
    raw_user_content: &str,
    stage_instruction: Option<&str>,
    fallback_stage_instruction: Option<&str>,
    attachment: Option<&GroupAttachment>,
    hop_depth: u8,
    attachment_mode: GroupAttachmentMode,
    auto_channel: Option<&ProviderId>,
    stop_version: u64,
  ) -> Option<(AccountKey, String)> {
    if self.group_stop_requested(group_id, stop_version) {
      return None;
    }
    let first_outcome = self
      .run_group_member_turn(
        app,
        group_id,
        member_key,
        msg_id,
        user_msg_id,
        raw_user_content,
        stage_instruction,
        fallback_stage_instruction,
        attachment,
        hop_depth,
        attachment_mode,
      )
      .await;
    if let GroupMemberTurnOutcome::Reply(reply) = first_outcome {
      let mut locked = self.inner.lock().await;
      locked.group_channel_last_account.insert(
        (group_id.to_string(), member_key.provider_id.clone()),
        member_key.clone(),
      );
      locked.account_cooldown_until_ms.remove(member_key);
      return Some((member_key.clone(), reply));
    }

    let now = now_ms();
    let failover_snap = {
      let mut locked = self.inner.lock().await;
      locked
        .account_cooldown_until_ms
        .insert(member_key.clone(), now + AUTO_ROUTE_COOLDOWN_MS);
      // 提问可能/已经到达服务端（已发送待确认或等授权）时绝不换号重发，
      // 哪怕正文还是空的；消息上已有明确状态，等用户同步或手动决定。
      if !first_outcome.allows_auto_failover() {
        return None;
      }
      // 带附件的回合不自动换号：协议失败要留在原成员气泡上可见、
      // 由用户手动重试（重试会重新带原附件），换号会把失败藏起来，
      // 也可能把文件发给用户没选的账号。
      if attachment_mode == GroupAttachmentMode::Deliver
        && locked.store.group_chats.iter().any(|g| {
          g.id == group_id
            && g.messages
              .iter()
              .any(|m| m.id == user_msg_id && !m.attachments.is_empty())
        })
      {
        return None;
      }
      if let Some(channel_pid) = auto_channel {
        let Some(g_idx) = locked
          .store
          .group_chats
          .iter()
          .position(|g| g.id == group_id)
        else {
          return None;
        };
        let can_failover = locked.store.group_chats[g_idx]
          .messages
          .iter()
          .find(|m| m.id == msg_id)
          .is_some_and(|m| m.content.trim().is_empty());
        if !can_failover {
          return None;
        }
        let eligible_members = Self::collect_group_eligible_members_locked(&locked, g_idx);
        let excluded = [member_key.clone()];
        let Ok((next_key, next_alias)) = Self::select_auto_channel_account_locked(
          &locked,
          group_id,
          channel_pid,
          &eligible_members,
          &excluded,
          now,
        ) else {
          return None;
        };

        locked
          .account_last_assigned_ms
          .insert(next_key.clone(), now);
        if let Some(m) = locked.store.group_chats[g_idx]
          .messages
          .iter_mut()
          .find(|m| m.id == msg_id)
        {
          m.sender = Some(next_key.clone());
          m.sender_name = next_alias;
          m.status = GroupReplyStatus::Queued;
          m.error = None;
          m.content.clear();
          m.updated_at_ms = now_ms();
        }
        if let Some(um) = locked.store.group_chats[g_idx]
          .messages
          .iter_mut()
          .find(|m| m.id == user_msg_id && m.role == "user")
        {
          if let Some(slot) = um.targets.iter_mut().find(|t| *t == member_key) {
            *slot = next_key.clone();
            um.updated_at_ms = now_ms();
          }
        }
        let _ = save_store_atomic(&locked.store_path, &locked.store);
        Some((next_key, Self::snapshot_from_locked(&locked)))
      } else {
        None
      }
    };

    if let Some((next_key, snap)) = failover_snap {
      if self.group_stop_requested(group_id, stop_version) {
        return None;
      }
      self.emit_snapshot(app, &snap);
      if let GroupMemberTurnOutcome::Reply(reply) = self
        .run_group_member_turn(
          app,
          group_id,
          &next_key,
          msg_id,
          user_msg_id,
          raw_user_content,
          stage_instruction,
          fallback_stage_instruction,
          attachment,
          hop_depth,
          attachment_mode,
        )
        .await
      {
        let mut locked = self.inner.lock().await;
        locked.group_channel_last_account.insert(
          (group_id.to_string(), next_key.provider_id.clone()),
          next_key.clone(),
        );
        locked.account_cooldown_until_ms.remove(&next_key);
        return Some((next_key, reply));
      } else {
        let mut locked = self.inner.lock().await;
        locked
          .account_cooldown_until_ms
          .insert(next_key, now_ms() + AUTO_ROUTE_COOLDOWN_MS);
      }
    }

    None
  }

  pub async fn retry_group_message(
    self: &Arc<Self>,
    app: &AppHandle,
    group_id: String,
    msg_id: String,
  ) -> Result<ManagerSnapshot, String> {
      let (snap, member_key, user_msg_id, raw_content, stage_label, hop_depth, auto_ch) = {
        let mut locked = self.inner.lock().await;
        if !locked.conflicts.is_empty() {
          return Err("存在 UUID 归属冲突，请先处理冲突后再重试".to_string());
        }
        let g_idx = locked
          .store
          .group_chats
          .iter()
          .position(|g| g.id == group_id)
          .ok_or_else(|| "未找到对应的群聊".to_string())?;
        let msg_idx = locked.store.group_chats[g_idx]
          .messages
          .iter()
          .position(|m| m.id == msg_id && m.role == "assistant")
          .ok_or_else(|| "未找到可重试的回复消息".to_string())?;

        let target_msg = &locked.store.group_chats[g_idx].messages[msg_idx];
        if !matches!(
          target_msg.status,
          GroupReplyStatus::Error | GroupReplyStatus::NeedsAuth
        ) {
          return Err("仅支持对失败或待授权的消息点击重试".to_string());
        }
        let member_key = target_msg
          .sender
          .clone()
          .ok_or_else(|| "找不到该消息对应的成员".to_string())?;
        let stage_label = target_msg.stage_label.clone();
        let hop_depth = target_msg.hop_depth;
        let auto_ch = target_msg
          .auto_routed_channel
          .as_deref()
          .and_then(ProviderId::parse);

        let member_available = if member_key.provider_id.is_external() {
          locked
            .store
            .external_agents
            .iter()
            .any(|e| e.account_key() == member_key)
        } else {
          locked
            .store
            .accounts
            .iter()
            .find(|a| a.provider_id == member_key.provider_id && a.uuid == member_key.uuid)
            .is_some_and(|acc| {
              acc.auth_state != AuthState::LoggedOut
                && resolve_provider(&acc.provider_id).is_some_and(|s| s.info.enabled)
            })
        };
        if !member_available {
          return Err("该成员当前未登录或配置不可用，请先检查成员状态".to_string());
        }

        let (user_msg_id, raw_content, original_attachments) =
          locked.store.group_chats[g_idx].messages[..msg_idx]
            .iter()
            .rev()
            .find(|m| m.role == "user" && !m.content.trim().is_empty())
            .map(|m| (m.id.clone(), m.content.clone(), m.attachments.clone()))
            .ok_or_else(|| "找不到对应的原始提问消息，请重新发送".to_string())?;
        // 重试带原附件（不看投递集合）；协议成员的本体不在本机就
        // 当场报错，不把消息打成排队再悄悄纯文字发。Today/API/CLI
        // 本来就只收文字，不受本体缺失拦。
        if member_key.provider_id.is_muse() || member_key.provider_id.is_hark() || member_key.provider_id.is_gemini() {
          let missing: Vec<String> = original_attachments
            .iter()
            .filter(|a| !locked.group_attachment_local_ids.contains(&a.id))
            .map(|a| a.name.clone())
            .collect();
          if !missing.is_empty() {
            return Err(format!(
              "附件本体不在本机（{}；可能来自另一台设备或已被缓存淘汰），无法带附件重试；请在原设备重试，或重新发送该文件",
              missing.join("、")
            ));
          }
        }

        let msg_mut = &mut locked.store.group_chats[g_idx].messages[msg_idx];
        let prev_status = msg_mut.status;
        let prev_content = std::mem::take(&mut msg_mut.content);
        let prev_error = msg_mut.error.take();
        let prev_updated = msg_mut.updated_at_ms;
        msg_mut.status = GroupReplyStatus::Queued;
        msg_mut.updated_at_ms = now_ms();
        if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
          let msg_revert = &mut locked.store.group_chats[g_idx].messages[msg_idx];
          msg_revert.status = prev_status;
          msg_revert.content = prev_content;
          msg_revert.error = prev_error;
          msg_revert.updated_at_ms = prev_updated;
          return Err(err);
        }

        (
          Self::snapshot_from_locked(&locked),
          member_key,
          user_msg_id,
          raw_content,
          stage_label,
          hop_depth,
          auto_ch,
        )
      };

      self.emit_snapshot(app, &snap);

      let mgr = Arc::clone(self);
      let app_handle = app.clone();
      let gid = group_id.clone();
      let mid = msg_id.clone();
      // 重试是用户新动作，捕获当前停止版本（旧停止不拦重试）。
      let stop_version = self.group_stop_version(&group_id);
      tauri::async_runtime::spawn(async move {
        let _ = mgr
          .run_group_member_turn_with_failover(
            &app_handle,
            &gid,
            &member_key,
            &mid,
            &user_msg_id,
            &raw_content,
            stage_label.as_deref(),
            None,
            None,
            hop_depth,
            GroupAttachmentMode::Deliver,
            auto_ch.as_ref(),
            stop_version,
          )
          .await;
      });

      Ok(snap)
  }

  pub async fn sync_group_message_reply(
    self: &Arc<Self>,
    app: &AppHandle,
    group_id: String,
    msg_id: String,
  ) -> Result<ManagerSnapshot, String> {
    #[cfg(not(desktop))]
    {
      let _ = (app, group_id, msg_id);
      Err("群聊功能暂仅支持桌面端".to_string())
    }

    #[cfg(desktop)]
    {
      let (member_key, raw_user_content, app_data_dir) = {
        let locked = self.inner.lock().await;
        if !locked.conflicts.is_empty() {
          return Err("存在 UUID 归属冲突，请先处理冲突后再同步".to_string());
        }
        let g_idx = locked
          .store
          .group_chats
          .iter()
          .position(|g| g.id == group_id)
          .ok_or_else(|| "未找到对应的群聊".to_string())?;
        let msg_idx = locked.store.group_chats[g_idx]
          .messages
          .iter()
          .position(|m| m.id == msg_id && m.role == "assistant")
          .ok_or_else(|| "未找到可同步的回复消息".to_string())?;

        let target_msg = &locked.store.group_chats[g_idx].messages[msg_idx];
        if matches!(
          target_msg.status,
          GroupReplyStatus::Queued | GroupReplyStatus::Sending | GroupReplyStatus::Streaming
        ) {
          return Err("该消息仍在生成中，请稍候".to_string());
        }
        let member_key = target_msg
          .sender
          .clone()
          .ok_or_else(|| "找不到该消息对应的成员".to_string())?;
        if member_key.provider_id.is_external() {
          return Err("API/CLI 成员不支持从页面同步，请使用重试".to_string());
        }
        let member_available = locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == member_key.provider_id && a.uuid == member_key.uuid)
          .is_some_and(|acc| {
            acc.auth_state != AuthState::LoggedOut
              && resolve_provider(&acc.provider_id).is_some_and(|s| s.info.enabled)
          });
        if !member_available {
          return Err("该成员当前未登录或配置不可用，请先检查成员状态".to_string());
        }
        let raw_user_content = locked.store.group_chats[g_idx].messages[..msg_idx]
          .iter()
          .rev()
          .find(|m| m.role == "user" && !m.content.trim().is_empty())
          .map(|m| m.content.clone())
          .unwrap_or_default();

        (member_key, raw_user_content, locked.app_data_dir.clone())
      };

      let (wv, _) = self
        .ensure_group_member_webview_ready(app, &member_key)
        .await?;
      Self::wake_and_settle_group_webview(&wv).await;

      let host = wv
        .url()
        .ok()
        .and_then(|u| u.host_str().map(|s| s.to_ascii_lowercase()))
        .unwrap_or_default();
      let adapter = site_adapters::resolve_adapter_for_host(&app_data_dir, &host);
      let is_hark = host.contains("hark.com");

      let sync_js = build_group_sync_latest_js(&adapter, &raw_user_content);
      let res = Self::eval_json_callback(&wv, &sync_js)
        .await
        .ok_or_else(|| "读取该账号页面内容超时，请前往原生页面确认后重试".to_string())?;
      let raw_text = res
        .get("text")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
      let mut final_text = Self::clean_extracted_reply_text(&raw_text);
      if is_hark && !final_text.trim().is_empty() {
        final_text = self
          .extract_hark_expanded_card_if_needed(&wv, &final_text)
          .await;
        final_text = Self::clean_extracted_reply_text(&final_text);
      }
      if final_text.trim().is_empty() {
        let err_hint = res
          .get("error")
          .and_then(|v| v.as_str())
          .filter(|s| !s.trim().is_empty())
          .unwrap_or("暂未从该账号原生页面读取到有效回复，请前往页面确认后再同步");
        return Err(err_hint.to_string());
      }

      let snap = {
        let mut locked = self.inner.lock().await;
        let g = locked
          .store
          .group_chats
          .iter_mut()
          .find(|g| g.id == group_id)
          .ok_or_else(|| "未找到对应的群聊".to_string())?;
        let m = g
          .messages
          .iter_mut()
          .find(|m| m.id == msg_id && m.role == "assistant")
          .ok_or_else(|| "未找到可同步的回复消息".to_string())?;
        let prev_status = m.status;
        let prev_content = std::mem::replace(&mut m.content, final_text);
        let prev_error = m.error.take();
        let prev_updated = m.updated_at_ms;
        m.status = GroupReplyStatus::Done;
        m.updated_at_ms = now_ms();
        if let Err(err) = save_store_atomic(&locked.store_path, &locked.store) {
          if let Some(g_rev) = locked.store.group_chats.iter_mut().find(|g| g.id == group_id) {
            if let Some(m_rev) = g_rev.messages.iter_mut().find(|m| m.id == msg_id) {
              m_rev.status = prev_status;
              m_rev.content = prev_content;
              m_rev.error = prev_error;
              m_rev.updated_at_ms = prev_updated;
            }
          }
          return Err(err);
        }
        Self::snapshot_from_locked(&locked)
      };

      self.emit_snapshot(app, &snap);
      Ok(snap)
    }
  }

  #[cfg(desktop)]
  async fn eval_json_callback(webview: &tauri::Webview, js: &str) -> Option<serde_json::Value> {
    let (tx, rx) = tokio::sync::oneshot::channel::<String>();
    let tx_cell = Arc::new(std::sync::Mutex::new(Some(tx)));
    let tx_inner = Arc::clone(&tx_cell);
    webview
      .eval_with_callback(js, move |raw| {
        if let Some(sender) = tx_inner.lock().unwrap().take() {
          let _ = sender.send(raw);
        }
      })
      .ok()?;
    let raw = tokio::time::timeout(std::time::Duration::from_millis(5000), rx)
      .await
      .ok()?
      .ok()?;
    if let Ok(inner_json) = serde_json::from_str::<String>(&raw) {
      if let Ok(val) = serde_json::from_str::<serde_json::Value>(&inner_json) {
        return Some(val);
      }
    }
    serde_json::from_str::<serde_json::Value>(&raw).ok()
  }

  async fn update_group_message_state(
    &self,
    app: &AppHandle,
    group_id: &str,
    msg_id: &str,
    status: GroupReplyStatus,
    content_opt: Option<String>,
    error_opt: Option<Option<String>>,
    persist: bool,
  ) -> bool {
    let snap_opt = {
      let mut locked = self.inner.lock().await;
      let Some(g) = locked.store.group_chats.iter_mut().find(|g| g.id == group_id) else {
        return false;
      };
      let Some(m) = g.messages.iter_mut().find(|m| m.id == msg_id) else {
        return false;
      };
      // 终态守卫：已手动停止的消息不被在途回合写回覆盖（重试走锁内
      // 直写 Queued 并清 error，不经此函数，不受误伤）。
      if m.status == GroupReplyStatus::Error
        && m.error.as_deref() == Some("已手动停止接力")
        && status != GroupReplyStatus::Error
      {
        return true;
      }
      let mut changed = m.status != status;
      m.status = status;
      if let Some(content) = content_opt {
        if m.content != content {
          m.content = content;
          changed = true;
        }
      }
      if let Some(err) = error_opt {
        if m.error != err {
          m.error = err;
          changed = true;
        }
      }
      if changed {
        m.updated_at_ms = now_ms();
      }
      if !changed && !persist {
        return true;
      }
      if persist {
        let _ = save_store_atomic(&locked.store_path, &locked.store);
      }
      Some(Self::snapshot_from_locked(&locked))
    };

    if let Some(snap) = snap_opt {
      self.emit_snapshot(app, &snap);
      true
    } else {
      false
    }
  }

  #[cfg(desktop)]
  async fn ensure_group_member_webview_ready(
    self: &Arc<Self>,
    app: &AppHandle,
    key: &AccountKey,
  ) -> Result<(tauri::Webview, u64), String> {
    // 群聊 Gemini 永远走协议，网页实验模式也不许群回合借网页发送。
    if key.provider_id.is_gemini() {
      return Err("Gemini 群成员走原生协议，不使用网页视图发送".to_string());
    }
    // 等的是某一个具体实例：条目消失/换代/被关/被丢弃时这个实例
    // 永远不会就绪，立刻失败，不再干等 200×250ms。协议优先、
    // sent-unconfirmed 与账号锁都在调用方，这里只管网页页就绪。
    let (account_to_start, mut expected_vid) = {
      let mut locked = self.inner.lock().await;
      if let Some(entry) = locked.warm_pool.get_mut(key) {
        if entry.paint_ready {
          entry.last_used_ms = now_ms();
          let vid = entry.view_instance_id;
          let label = entry.webview_label.clone();
          if let Some(wv) = app.get_webview(&label) {
            return Ok((wv, vid));
          }
          return Err("成员页面已关闭，请重试".to_string());
        }
        (None, Some(entry.view_instance_id))
      } else {
        let Some(acc) = locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
          .cloned()
        else {
          return Err("账号不存在或已被移除".to_string());
        };
        if acc.auth_state == AuthState::LoggedOut {
          return Err("该账号当前处于未登录状态，请先前往登录".to_string());
        }
        (Some(acc), None)
      }
    };

    if let Some(acc) = account_to_start {
      self
        .prewarm_desktop_account_with_limit(app, acc, true, false)
        .await?;
      // 建页第二道闸（上限/隔离/账号已删）可能静默跳过：没条目就
      // 直接失败，不进轮询干等。
      let locked = self.inner.lock().await;
      match locked.warm_pool.get(key) {
        Some(entry) => expected_vid = Some(entry.view_instance_id),
        None => {
          return Err(
            "成员页面未能启动（后台窗口已满或账号状态已变化），请稍后重试".to_string(),
          )
        }
      }
    }
    let expected_vid = expected_vid.expect("warm entry instance captured above");

    for _ in 0..200 {
      {
        let mut locked = self.inner.lock().await;
        let Some(acc) = locked
          .store
          .accounts
          .iter()
          .find(|a| a.provider_id == key.provider_id && a.uuid == key.uuid)
        else {
          return Err("账号已被移除".to_string());
        };
        if acc.auth_state == AuthState::LoggedOut {
          return Err("该账号未登录或会话已失效，请前往原生页面重新登录".to_string());
        }
        let Some(entry) = locked.warm_pool.get_mut(key) else {
          return Err("成员页面已关闭或加载失败，请重试".to_string());
        };
        if entry.view_instance_id != expected_vid {
          return Err("成员页面已重建，请重试".to_string());
        }
        if !entry.alive_flag.load(Ordering::SeqCst) {
          return Err("成员页面已关闭，请重试".to_string());
        }
        if entry.paint_ready {
          entry.last_used_ms = now_ms();
          let label = entry.webview_label.clone();
          return app
            .get_webview(&label)
            .map(|wv| (wv, expected_vid))
            .ok_or_else(|| "成员页面已关闭，请重试".to_string());
        }
      }
      tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }

    Err("成员页面加载超时，请切换至该账号页确认状态".to_string())
  }

  #[cfg(desktop)]
  fn normalize_url_for_thread(url: &Url) -> String {
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    let path = url.path().trim_end_matches('/');
    match url.query() {
      Some(q) if !q.is_empty() => format!("{scheme}://{host}{path}?{q}"),
      _ => format!("{scheme}://{host}{path}"),
    }
  }

  #[cfg(desktop)]
  async fn wait_webview_settled(wv: &tauri::Webview, max_ticks: usize) {
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    for _ in 0..max_ticks {
      #[cfg(target_os = "macos")]
      let loading = platform::is_macos_webview_loading(wv).await;
      #[cfg(not(target_os = "macos"))]
      let loading = false;
      if !loading {
        if let Some(val) = Self::eval_json_callback(wv, "document.readyState === 'complete'").await {
          if val.as_bool() == Some(true) {
            return;
          }
        }
      }
      tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
  }

  #[cfg(desktop)]
  async fn prepare_group_member_thread(
    &self,
    group_id: &str,
    member_key: &AccountKey,
    wv: &tauri::Webview,
  ) {
    let Ok(cur_url) = wv.url() else {
      return;
    };
    let (app_data_dir, spec_opt, bound_url) = {
      let locked = self.inner.lock().await;
      let spec = resolve_provider(&member_key.provider_id);
      let bound = locked
        .store
        .group_chats
        .iter()
        .find(|g| g.id == group_id)
        .and_then(|g| g.thread_bindings.iter().find(|tb| &tb.member == member_key))
        .map(|tb| tb.thread_url.clone());
      (locked.app_data_dir.clone(), spec, bound)
    };
    let Some(spec) = spec_opt else {
      return;
    };
    let cur_host = cur_url.host_str().unwrap_or("");
    let adapter = site_adapters::resolve_adapter_for_host(&app_data_dir, cur_host);
    if adapter.thread_url_patterns.is_empty() {
      return;
    }

    if let Some(bound_str) = bound_url {
      if let Ok(target_url) = Url::parse(&bound_str) {
        if matches!(
          classify_top_level_url(&spec, &target_url, false),
          NavigationDecision::AllowHttps
        ) && Self::normalize_url_for_thread(&target_url)
          != Self::normalize_url_for_thread(&cur_url)
        {
          if wv.navigate(target_url).is_ok() {
            Self::wait_webview_settled(wv, 24).await;
          }
        }
      }
      return;
    }

    let cur_str = cur_url.as_str();
    let on_existing_thread = adapter
      .thread_url_patterns
      .iter()
      .any(|p| !p.is_empty() && cur_str.contains(p));
    if !on_existing_thread {
      return;
    }

    if !adapter.new_chat_selectors.is_empty() {
      let click_js = build_new_chat_click_js(&adapter);
      if Self::eval_json_callback(wv, &click_js)
        .await
        .and_then(|v| v.get("clicked").and_then(|b| b.as_bool()))
        .unwrap_or(false)
      {
        Self::wait_webview_settled(wv, 14).await;
        return;
      }
    }

    if let Some(new_url) = adapter
      .new_chat_url
      .as_deref()
      .and_then(|s| Url::parse(s).ok())
    {
      if matches!(
        classify_top_level_url(&spec, &new_url, false),
        NavigationDecision::AllowHttps
      ) && Self::normalize_url_for_thread(&new_url)
        != Self::normalize_url_for_thread(&cur_url)
      {
        if wv.navigate(new_url).is_ok() {
          Self::wait_webview_settled(wv, 20).await;
        }
      }
    }
  }

  async fn save_group_thread_url_binding(
    &self,
    app: &AppHandle,
    group_id: &str,
    member_key: &AccountKey,
    thread_url: String,
  ) {
    let Ok(parsed_url) = Url::parse(&thread_url) else {
      return;
    };
    let snap_opt = {
      let mut locked = self.inner.lock().await;
      let valid_url = resolve_provider(&member_key.provider_id).is_some_and(|spec| {
        matches!(
          classify_top_level_url(&spec, &parsed_url, false),
          NavigationDecision::AllowHttps
        )
      });
      if !valid_url {
        return;
      }
      let Some(g) = locked
        .store
        .group_chats
        .iter_mut()
        .find(|g| g.id == group_id)
      else {
        return;
      };
      if let Some(existing) = g
        .thread_bindings
        .iter_mut()
        .find(|tb| &tb.member == member_key)
      {
        if existing.thread_url == thread_url {
          return;
        }
        existing.thread_url = thread_url;
        existing.updated_at_ms = now_ms();
      } else {
        g.thread_bindings.push(GroupThreadBinding {
          member: member_key.clone(),
          thread_url,
          updated_at_ms: now_ms(),
        });
      }
      let _ = save_store_atomic(&locked.store_path, &locked.store);
      Some(Self::snapshot_from_locked(&locked))
    };

    if let Some(snap) = snap_opt {
      self.emit_snapshot(app, &snap);
    }
  }

  #[cfg(desktop)]
  async fn persist_group_thread_binding(
    &self,
    app: &AppHandle,
    group_id: &str,
    member_key: &AccountKey,
    _pre_send_norm: Option<&str>,
    wv: &tauri::Webview,
    adapter: &SiteAdapterConfig,
  ) {
    if adapter.thread_url_patterns.is_empty() {
      return;
    }
    let Ok(cur_url) = wv.url() else {
      return;
    };
    let cur_str = cur_url.as_str().to_string();
    let matches_pat = adapter
      .thread_url_patterns
      .iter()
      .any(|p| !p.is_empty() && cur_str.contains(p));
    if !matches_pat {
      return;
    }

    self
      .save_group_thread_url_binding(app, group_id, member_key, cur_str)
      .await;
  }

  async fn resolve_member_transport_locked(
    locked: &InnerState,
    key: &AccountKey,
  ) -> Result<ResolvedMemberTransport, String> {
    if key.provider_id.is_external() {
      let ext = locked
        .store
        .external_agents
        .iter()
        .find(|e| e.account_key() == *key)
        .cloned()
        .ok_or_else(|| "API/CLI 成员不存在或已被移除".to_string())?;
      return Ok(match ext.kind {
        ExternalAgentKind::OpenaiApi => ResolvedMemberTransport::OpenAiApi { agent: ext },
        ExternalAgentKind::LocalCli => ResolvedMemberTransport::LocalCli { agent: ext },
      });
    }
    Ok(ResolvedMemberTransport::WebView { key: key.clone() })
  }

  #[cfg(test)]
  fn sanitize_history_assistant_text(raw: &str) -> Option<String> {
    Self::clean_history_assistant_text(raw).map(|s| s.chars().take(240).collect())
  }

  /// 历史回复清洗（不截断）：剥掉「我不和其他账号协作」类开场白，
  /// 纯状态词/任务列表残文整条不要。截断由调用方按场景预算做
  /// 头尾保留（泛互看/点名/引用各有上限）。
  fn clean_history_assistant_text(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.is_empty() {
      return None;
    }
    for prefix in [
      "我不和其他账号的助手一起协作分工，但",
      "我不和其他账号的助手一起协作分工,",
      "我不和其他账号的助手一起协作分工。",
      "群聊里替某个账号发言我做不了，不过",
      "群聊里替某个账号发言我做不了，",
      "群聊里替某个账号发言我做不了。",
    ] {
      if let Some(rest) = s.strip_prefix(prefix) {
        s = rest.trim();
      }
    }
    if s.is_empty() {
      return None;
    }
    if s.contains("2项预定任务") && s.contains("查看所有预定任务") {
      return None;
    }
    let lines: Vec<&str> = s.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if lines.is_empty() {
      return None;
    }
    if lines.len() <= 3 && s.chars().count() <= 80 {
      let all_transient = lines.iter().all(|l| {
        matches!(
          *l,
          "Muse"
            | "Hark"
            | "空闲中"
            | "已连接"
            | "连接中"
            | "正在连接"
            | "仍在发送中"
            | "发送中"
            | "努力工作中"
            | "工作中"
            | "努力思考中"
            | "正在思考"
            | "思考中"
            | "正在搜索"
            | "正在搜索网页"
            | "正在联网搜索"
            | "搜索中"
            | "检索中"
            | "正在检索"
            | "加载中"
            | "待命中"
            | "Researching channels"
        ) || l.starts_with("Searching for ")
          || l.starts_with("Researching ")
      });
      if all_transient {
        return None;
      }
    }
    Some(s.to_string())
  }

  /// 把共享上下文裁到 `max_chars` 字（按 char 计，不切坏多字节字符），
  /// 保留尾部：存盘时新结论追加在尾部、超 8000 字也留尾部，提示词再取
  /// 开头的话，上下文一长最新结论就永远进不了提示词。
  /// 切点落在条目/行中间时，尽量在尾部前四分之一内找到条目（空行）或
  /// 行边界再开始，免得注入半句话；找不到（比如一整段超长单行）就保留
  /// 原始尾部，宁可半句也不要把预算扔掉一大截。省略标记计入上限。
  fn truncate_shared_context_tail(text: &str, max_chars: usize) -> String {
    let total_chars = text.chars().count();
    if total_chars <= max_chars {
      return text.to_string();
    }
    const MARKER: &str = "…（较早的共享上下文已省略）\n";
    let budget = max_chars.saturating_sub(MARKER.chars().count());
    if budget == 0 {
      return MARKER.chars().take(max_chars).collect();
    }
    let tail_start = text
      .char_indices()
      .nth(total_chars - budget)
      .map(|(idx, _)| idx)
      .unwrap_or(text.len());
    let tail = &text[tail_start..];
    // 切点正好在行首时尾部本身就是干净的，不要再丢掉第一条完整条目。
    let starts_at_line_start = text[..tail_start].chars().next_back() == Some('\n');
    let start = if starts_at_line_start {
      0
    } else {
      let window_end = tail
        .char_indices()
        .nth(budget / 4)
        .map(|(idx, _)| idx)
        .unwrap_or(tail.len());
      let window = &tail[..window_end];
      if let Some(pos) = window.find("\n\n") {
        pos + 2
      } else if let Some(pos) = window.find('\n') {
        pos + 1
      } else {
        0
      }
    };
    format!("{MARKER}{}", tail[start..].trim_start_matches('\n'))
  }

  #[allow(clippy::too_many_arguments)]
  fn sanitize_shared_context_lines(raw: &str) -> String {
    let mut out_lines: Vec<String> = Vec::new();
    let mut idx = 0usize;
    for line in raw.trim().lines() {
      let t = line.trim();
      if let Some(inner) = t
        .strip_prefix("[本轮结论汇总")
        .and_then(|s| s.strip_suffix(']'))
      {
        idx = 0;
        let topic = inner.trim_start_matches([' ', '·']).trim();
        out_lines.push(if topic.is_empty() {
          "已有结论".to_string()
        } else {
          format!("已有结论（议题：{topic}）")
        });
        continue;
      }
      if let Some(rest) = t.strip_prefix("- ") {
        if let Some(pos) = rest.find(": ") {
          if rest[..pos].contains('@') {
            idx += 1;
            out_lines.push(format!("- 观点{idx}: {}", &rest[pos + 2..]));
            continue;
          }
        }
      }
      out_lines.push(line.to_string());
    }
    out_lines.join("\n")
  }

  fn sanitize_shared_context_for_prompt(raw: &str) -> String {
    Self::truncate_shared_context_tail(
      &Self::sanitize_shared_context_lines(raw),
      GROUP_SHARED_CONTEXT_PROMPT_CHAR_LIMIT,
    )
  }

  #[cfg_attr(not(desktop), allow(dead_code))]
  fn clean_extracted_reply_text(raw: &str) -> String {
    const SPEAKERS: [&str; 6] = ["Gemini", "ChatGPT", "Claude", "DeepSeek", "Grok", "Kimi"];
    const VERBS: [&str; 3] = ["说", "said", "says"];

    let mut s = raw.trim();
    loop {
      let mut stripped = None;
      'outer: for sp in SPEAKERS {
        if let Some(after_sp) = Self::starts_with_ignore_case(s, sp).map(|len| &s[len..]) {
          let after_sp_ws = after_sp.trim_start_matches([' ', '\t']);
          for verb in VERBS {
            if let Some(v_len) = Self::starts_with_ignore_case(after_sp_ws, verb) {
              let tail = &after_sp_ws[v_len..];
              let tail_ws = tail.trim_start_matches([' ', '\t']);
              if tail_ws.is_empty() {
                return String::new();
              }
              if let Some(after_colon) = tail_ws
                .strip_prefix(':')
                .or_else(|| tail_ws.strip_prefix('：'))
              {
                stripped = Some(after_colon.trim_start());
                break 'outer;
              }
              if tail_ws.starts_with('\n') || tail_ws.starts_with('\r') {
                stripped = Some(tail_ws.trim_start());
                break 'outer;
              }
            }
          }
        }
      }
      match stripped {
        Some(next) => s = next,
        None => break,
      }
    }
    s.trim().to_string()
  }

  #[cfg_attr(not(desktop), allow(dead_code))]
  fn adapt_question_for_hark(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    for (pat, rep) in [
      ("群里的各位", "你"),
      ("群里各位", "你"),
      ("群里大家", "你"),
      ("各位好", "你好"),
      ("大家好", "你好"),
      ("请各位", "请你"),
      ("请大家", "请你"),
      ("各位成员", "你"),
      ("各位助手", "你"),
      ("你们分别", "请你"),
      ("你们各自", "请你"),
      ("你们几个", "你"),
      ("你们", "你"),
    ] {
      s = s.replace(pat, rep);
    }

    for action in [
      "觉得", "怎么", "看看", "看下", "看", "帮忙", "帮我", "帮", "来", "说说", "说下", "说",
      "回答", "回复", "回", "能否", "能", "可以", "一起", "各自", "都", "有", "给",
    ] {
      s = s.replace(&format!("各位{action}"), &format!("你{action}"));
      s = s.replace(&format!("大家{action}"), &format!("你{action}"));
    }

    for prefix in [
      "各位，",
      "各位,",
      "各位：",
      "各位:",
      "各位、",
      "各位 ",
      "大家，",
      "大家,",
      "大家：",
      "大家:",
      "大家、",
      "大家 ",
    ] {
      if let Some(rest) = s.strip_prefix(prefix) {
        let rest_trim = rest.trim();
        if !rest_trim.is_empty() {
          s = rest_trim.to_string();
          break;
        }
      }
    }

    let cleaned = s.trim().to_string();
    if cleaned.is_empty() {
      raw.trim().to_string()
    } else {
      cleaned
    }
  }

  fn sanitize_shared_context_for_hark(raw: &str) -> String {
    // 先在未裁剪的清洗结果上做 Hark 改写，最后统一取尾部：不能先裁
    // 3000 字再改写，否则最新结论可能在改写前就被裁掉。
    let base = Self::sanitize_shared_context_lines(raw);
    let mut out_lines: Vec<String> = Vec::new();
    for line in base.lines() {
      let t = line.trim();
      if t == "已有结论" {
        out_lines.push("背景要点：".to_string());
        continue;
      }
      if let Some(inner) = t
        .strip_prefix("已有结论（议题：")
        .and_then(|s| s.strip_suffix('）'))
      {
        out_lines.push(format!("背景要点（{inner}）："));
        continue;
      }
      if let Some(rest) = t.strip_prefix("- 观点") {
        if let Some(pos) = rest.find(": ") {
          if rest[..pos].chars().all(|c| c.is_ascii_digit()) {
            out_lines.push(format!("- {}", &rest[pos + 2..]));
            continue;
          }
        }
      }
      out_lines.push(line.to_string());
    }
    Self::truncate_shared_context_tail(
      &out_lines.join("\n"),
      GROUP_SHARED_CONTEXT_PROMPT_CHAR_LIMIT,
    )
  }

  /// 测试旧签名：默认 Deliver 模式。
  #[cfg(test)]
  #[allow(clippy::too_many_arguments)]
  async fn build_turn_prompt_for_member(
    &self,
    group_id: &str,
    member_key: &AccountKey,
    view_instance_id: u64,
    msg_id: &str,
    user_msg_id: &str,
    raw_user_content: &str,
    stage_instruction: Option<&str>,
    hop_depth: u8,
  ) -> Option<(String, String, String, u64, Vec<String>)> {
    self
      .build_turn_prompt_for_member_with_mode(
        group_id,
        member_key,
        view_instance_id,
        msg_id,
        user_msg_id,
        raw_user_content,
        stage_instruction,
        hop_depth,
        GroupAttachmentMode::Deliver,
      )
      .await
  }

  /// 拼一轮回合的提示词，返回 (系统段, 用户段, 全文, 知识指纹,
  /// 成功后要记入投递集合的消息 id)。最后一项只许在回合真正成功
  /// 后交给 record_group_delivery：失败/未发送/已发送待确认都不
  /// 记，下一轮会原样再带（宁可重复一小段，也不漏）。
  ///
  /// 成员互看口径（纯逻辑在 group_context）：
  /// - Muse/Hark 按持久已投递集合增量带未看过的提问与他人回复，
  ///   最近 6 条、更旧的明确跳过并注明；Today/API/CLI 无跨机共享
  ///   会话，每轮重灌最近 6 条（API/CLI 连自己的也带）。
  /// - 并行（及 A2A 首轮）截止点钉在当轮用户消息：同轮其他成员
  ///   就算先答完也不会漏进来，同轮互看不存在是预期；重试也一样，
  ///   同轮回复留到下一轮按时序补。评审截止点同旧版（用户消息），
  ///   前稿在阶段要求/附件里，不经投递集合，永远不会被吞；A2A
  ///   接力跳截止点在本条消息，触发消息在接力正文里，同样不经集合。
  /// - 引用存在时：有会话成员整轮推迟泛互看（不标记、下一轮按
  ///   时序整段补，避免引用轮把积压切得时序错乱；引用 2000 字 +
  ///   点名摘录 + 共享上下文 + 自己会话，不算全盲），无会话成员
  ///   缩到最近 3 条（他们没有自己的记忆，完全抑制就只剩引用）。
  /// - Hark 匿名口径不变：不出现其他成员名字、不提群聊/协作，
  ///   摘录一律「已知参考/相关参考」；名字带 @ 的成员对所有人匿名。
  #[allow(clippy::too_many_arguments)]
  async fn build_turn_prompt_for_member_with_mode(
    &self,
    group_id: &str,
    member_key: &AccountKey,
    view_instance_id: u64,
    msg_id: &str,
    user_msg_id: &str,
    raw_user_content: &str,
    stage_instruction: Option<&str>,
    hop_depth: u8,
    attachment_mode: GroupAttachmentMode,
  ) -> Option<(String, String, String, u64, Vec<String>)> {
    use crate::group_context as gc;

    let locked = self.inner.lock().await;
    let group = locked.store.group_chats.iter().find(|g| g.id == group_id)?;

    let fingerprint = Self::compute_group_knowledge_fingerprint(group, member_key);
    let synced_key = (group_id.to_string(), member_key.clone());
    let needs_full_sync = member_key.provider_id.is_external()
      || locked.group_context_synced.get(&synced_key) != Some(&(view_instance_id, fingerprint));

    let member_pairs: Vec<(AccountKey, String)> = group
      .members
      .iter()
      .filter_map(|m| Self::resolve_member_alias_locked(&locked, m).map(|a| (m.clone(), a)))
      .collect();

    let is_hark = member_key.provider_id.is_hark();
    let stripped_question = Self::strip_routing_mentions(raw_user_content, &member_pairs);
    let clean_question = if is_hark {
      Self::adapt_question_for_hark(&stripped_question)
    } else {
      stripped_question.clone()
    };

    let my_role = group
      .member_roles
      .iter()
      .find(|r| &r.member == member_key)
      .map(|r| r.role.trim())
      .filter(|r| !r.is_empty());

    let enabled_skills: Vec<&GroupSharedSkill> =
      group.shared_skills.iter().filter(|s| s.enabled).collect();
    let has_shared_ctx = !group.shared_context.trim().is_empty();
    // Hark 不看模式标记：接力跳的阶段提示与重试时带回的阶段标签
    // 都不进它的提示词（触发内容本身在正文里，不受影响）。
    let stage_clean = stage_instruction
      .map(str::trim)
      .filter(|s| !s.is_empty())
      .filter(|s| !(is_hark && s.starts_with("A2A 接力")));

    let format_skill_lines = |max_chars: usize| -> Vec<String> {
      let mut skill_lines = Vec::new();
      let mut total_chars = 0usize;
      for sk in &enabled_skills {
        let line = format!("- 《{}》：{}", sk.name.trim(), sk.content.trim());
        let count = line.chars().count();
        if total_chars + count > max_chars && !skill_lines.is_empty() {
          break;
        }
        total_chars += count;
        skill_lines.push(line);
      }
      skill_lines
    };

    // ---- 互看 / 点名 / 引用（三条发送路径共用同一份上下文）----
    let msg_cutoff = group
      .messages
      .iter()
      .position(|m| m.id == msg_id)
      .unwrap_or(group.messages.len());
    let user_pos = group.messages.iter().position(|m| m.id == user_msg_id);
    let cutoff = match user_pos {
      Some(up)
        if (hop_depth == 0 && stage_clean.is_none())
          || (group.workflow_mode == GroupWorkflowMode::Review && stage_clean.is_some()) =>
      {
        up.min(msg_cutoff)
      }
      _ => msg_cutoff,
    };
    let visible = &group.messages[..cutoff];
    let user_msg = user_pos.map(|pos| &group.messages[pos]);
    let quote = user_msg.and_then(|m| m.reply_quote.as_ref());
    let persistent = gc::has_persistent_delivery(member_key);

    let speaker_name = |m: &GroupChatMessage| -> String {
      m.sender
        .as_ref()
        .and_then(|sk| Self::resolve_member_alias_locked(&locked, sk))
        .unwrap_or_else(|| m.sender_name.clone())
    };
    let anonymous = |name: &str| is_hark || name.contains('@') || name.trim().is_empty();

    // 点名：正文 @（路由剥掉之前解析）+ 剥完仍裸写着的别名
    // （至少 2 字，免得单字别名满篇误命中），最多 2 人。接力跳的
    // 正文是系统拼的接力提示、触发消息已在里面，不再点名摘录。
    let mut mentioned_keys: Vec<AccountKey> = Vec::new();
    if group.mutual_view_enabled && hop_depth == 0 {
      let (_, at_keys) = Self::parse_at_mentions(raw_user_content, &member_pairs);
      for k in at_keys {
        if &k != member_key && !mentioned_keys.contains(&k) {
          mentioned_keys.push(k);
        }
      }
      let hay = stripped_question.to_lowercase();
      let mut bare: Vec<(usize, AccountKey)> = member_pairs
        .iter()
        .filter(|(k, _)| k != member_key)
        .filter_map(|(k, alias)| {
          let alias = alias.trim();
          if alias.chars().count() < 2 {
            return None;
          }
          hay.find(&alias.to_lowercase()).map(|pos| (pos, k.clone()))
        })
        .collect();
      bare.sort_by_key(|(pos, _)| *pos);
      for (_, k) in bare {
        if !mentioned_keys.contains(&k) {
          mentioned_keys.push(k);
        }
      }
    }
    let mention_msgs: Vec<&GroupChatMessage> = mentioned_keys
      .iter()
      .filter_map(|k| gc::latest_reply_of(visible, k))
      .take(gc::MENTION_MAX_MEMBERS)
      .collect();

    let delivered = persistent.then(|| gc::delivered_ids_for(group, member_key));
    let history_max = if !group.mutual_view_enabled {
      0
    } else if quote.is_some() && persistent {
      0
    } else if quote.is_some() {
      gc::MUTUAL_QUOTE_STATELESS_MAX_MESSAGES
    } else {
      gc::MUTUAL_MAX_MESSAGES
    };
    let selection = gc::select_history(
      visible,
      member_key,
      delivered.as_ref(),
      member_key.provider_id.is_external(),
      history_max,
    );

    // 成功后才记：本轮注入的 + 明确跳过的 + 点名摘录（已给过细节，
    // 不必再在泛互看里重复）+ 当轮用户消息（Deliver 回合确实看过
    // 正文、协议成员连附件一起；接力跳看的是接力提示，原问题留着
    // 以后按未投递补）。附件记账与文本同一口：协议带附件失败整回合
    // 报错、根本走不到记账，所以不会出现「文本记了、附件永久丢」；
    // 手动重试不看集合，永远重新带原附件。
    let mut record_ids: Vec<String> = Vec::new();
    if persistent {
      record_ids.extend(selection.selected_ids.iter().cloned());
      record_ids.extend(selection.skipped_ids.iter().cloned());
      record_ids.extend(mention_msgs.iter().map(|m| m.id.clone()));
      if attachment_mode == GroupAttachmentMode::Deliver && user_msg.is_some() {
        record_ids.push(user_msg_id.to_string());
      }
    }

    let history_lines: Vec<String> = selection
      .selected_ids
      .iter()
      .filter(|id| !mention_msgs.iter().any(|m| &m.id == *id))
      .filter_map(|id| visible.iter().find(|m| &m.id == id))
      .filter_map(|m| {
        if m.role == "user" {
          let q = Self::strip_routing_mentions(&m.content, &member_pairs);
          let snip = gc::truncate_head_tail(q.trim(), gc::MUTUAL_USER_CHAR_LIMIT);
          if snip.is_empty() {
            None
          } else if m.attachments.is_empty() {
            Some(format!("- 提问: {snip}"))
          } else {
            // 摘录只有文字，明说文件内容不在里面，不让成员假装看过。
            Some(format!(
              "- 提问: {snip}（附有文件：{}；此摘录未含文件内容）",
              crate::group_attachments::attachment_name_list(&m.attachments)
            ))
          }
        } else {
          let clean = Self::clean_history_assistant_text(&m.content)?;
          let snip = gc::truncate_head_tail(&clean, gc::MUTUAL_ASSISTANT_CHAR_LIMIT);
          let name = speaker_name(m);
          let label = if anonymous(&name) {
            "已知参考".to_string()
          } else {
            format!("参考（{name}）")
          };
          Some(format!("- {label}: {snip}"))
        }
      })
      .collect();
    let history_body = if history_lines.is_empty() {
      None
    } else {
      let mut body = history_lines.join("\n");
      if persistent && !selection.skipped_ids.is_empty() {
        body = format!(
          "（另有 {} 条更早的提问/回复已省略）\n{body}",
          selection.skipped_ids.len()
        );
      }
      Some(body)
    };

    let mention_bodies: Vec<String> = mention_msgs
      .iter()
      .filter_map(|m| {
        let clean = Self::clean_history_assistant_text(&m.content)?;
        let text = gc::truncate_head_tail(&clean, gc::MENTION_EXCERPT_CHAR_LIMIT);
        let name = speaker_name(m);
        let label = if anonymous(&name) {
          "相关参考摘录".to_string()
        } else {
          format!("「{name}」最近的回复摘录")
        };
        Some(format!("{label}：\n{text}"))
      })
      .collect();

    // 引用以发送当下的快照为准：被引消息被 120 条上限挤掉也照常
    // 注入；快照不存在（旧数据/引用时已失联）就当普通消息。
    let quote_body = quote.map(|q| {
      let text = if q.role == "user" {
        Self::strip_routing_mentions(&q.text, &member_pairs)
      } else {
        Self::clean_history_assistant_text(&q.text).unwrap_or_else(|| q.text.trim().to_string())
      };
      let text = gc::truncate_head_tail(text.trim(), gc::QUOTE_CHAR_LIMIT);
      let who = if q.role == "user" {
        "我此前的问题".to_string()
      } else {
        let name = q
          .sender
          .as_ref()
          .and_then(|sk| Self::resolve_member_alias_locked(&locked, sk))
          .unwrap_or_else(|| q.sender_name.clone());
        if anonymous(&name) {
          "此前的一段回复".to_string()
        } else {
          format!("「{name}」此前的一段回复")
        }
      };
      let mut body = format!("以下是我这次引用的一段内容（{who}）：\n{text}");
      if !q.attachment_names.is_empty() {
        body.push_str(&format!(
          "\n（被引用的消息还附有文件：{}；引用本身只带文字，文件未随引用附上。）",
          q.attachment_names
            .iter()
            .map(|n| format!("「{n}」"))
            .collect::<Vec<_>>()
            .join("、")
        ));
      }
      body
    });

    // 当轮附件说明（只有文件名，永不含本机路径）。协议成员 Deliver
    // 时文件确实随消息上传；Today/API/CLI 与接力跳明说没看到本体。
    let attachment_body = user_msg
      .map(|m| m.attachments.as_slice())
      .filter(|a| !a.is_empty())
      .map(|attachments| {
        let names = crate::group_attachments::attachment_name_list(attachments);
        match attachment_mode {
          GroupAttachmentMode::Deliver
            if member_key.provider_id.is_muse()
              || member_key.provider_id.is_hark()
              || member_key.provider_id.is_gemini() =>
          {
            format!("我随这条消息附了文件：{names}。请结合文件内容回答。")
          }
          GroupAttachmentMode::Deliver => {
            // 非协议成员拿不到文件本体；文档类附件注入提取文本
            // （doc_extract），其余仍明说没看到。
            let direct = crate::group_attachments::load_upload_attachments(
              &crate::group_attachments::media_cache_dir(&locked.app_data_dir),
              attachments,
            )
            .unwrap_or_default();
            match crate::doc_extract::format_extracted_documents_block(&direct) {
              Some(block) => format!(
                "我随这条消息附了文件：{names}。文件本体无法直接发送，以下是提取出的文档文本，请结合内容回答；未提取出文本的文件你没有看到，不要假装看过。\n\n{block}"
              ),
              None => format!(
                "我这次还附了文件：{names}，但当前发送方式无法把文件本体发给你，你没有看到文件内容。请不要假装看过文件；只能依据下面文字回答，需要文件内容时直接说明。"
              ),
            }
          }
          GroupAttachmentMode::RelayNoteOnly => format!(
            "原问题附有文件：{names}。这条消息没有重新附上文件本体；如果你此前没有收到过这些文件，请不要假装看过其内容，只能依据下面文字回答，需要时直接说明。"
          ),
        }
      });

    let is_webview_parallel = !member_key.provider_id.is_external()
      && group.workflow_mode == GroupWorkflowMode::Parallel
      && stage_clean.is_none();

    if is_webview_parallel {
      let mut sys_sections: Vec<String> = Vec::new();
      if needs_full_sync {
        if let Some(role) = my_role {
          sys_sections.push(format!("请侧重从「{role}」视角回答。"));
        }
        if has_shared_ctx {
          let ctx_snip = if is_hark {
            Self::sanitize_shared_context_for_hark(&group.shared_context)
          } else {
            Self::sanitize_shared_context_for_prompt(&group.shared_context)
          };
          sys_sections.push(format!("参考背景：\n{ctx_snip}"));
        }
        if !enabled_skills.is_empty() {
          let skill_lines = format_skill_lines(4000);
          if !skill_lines.is_empty() {
            sys_sections.push(format!("回答要求：\n{}", skill_lines.join("\n")));
          }
        }
      }

      // 并行网页/协议保持旧版无方括号的素面格式（Hark 尤其），
      // 上下文只是多几段素面摘录，不提群聊与协作。
      let mut context_sections: Vec<String> = Vec::new();
      if let Some(body) = &history_body {
        context_sections.push(format!("上文纪要：\n{body}"));
      }
      context_sections.extend(mention_bodies.iter().cloned());
      if let Some(body) = &quote_body {
        context_sections.push(body.clone());
      }
      if let Some(body) = &attachment_body {
        context_sections.push(body.clone());
      }

      if sys_sections.is_empty() && context_sections.is_empty() {
        return Some((
          String::new(),
          clean_question.clone(),
          clean_question,
          fingerprint,
          record_ids,
        ));
      }

      let system_section = sys_sections.join("\n\n");
      let mut user_sections = context_sections;
      user_sections.push(format!("问题：\n{clean_question}"));
      let user_section = user_sections.join("\n\n");
      let full_prompt = if system_section.is_empty() {
        user_section.clone()
      } else {
        format!("{system_section}\n\n{user_section}")
      };
      return Some((
        system_section,
        user_section,
        full_prompt,
        fingerprint,
        record_ids,
      ));
    }

    let is_a2a_active =
      !is_hark && group.workflow_mode == GroupWorkflowMode::A2aRelay && hop_depth < group.max_relay_hops;

    let mut sys_sections: Vec<String> = Vec::new();
    if needs_full_sync {
      if let Some(role) = my_role {
        sys_sections.push(format!(
          "[回答视角偏好]\n请重点从「{role}」视角进行分析与解答。"
        ));
      }
      if has_shared_ctx {
        let ctx_snip = if is_hark {
          Self::sanitize_shared_context_for_hark(&group.shared_context)
        } else {
          Self::sanitize_shared_context_for_prompt(&group.shared_context)
        };
        sys_sections.push(format!("[背景资料]\n{ctx_snip}"));
      }
      if !enabled_skills.is_empty() {
        let skill_lines = format_skill_lines(4000);
        if !skill_lines.is_empty() {
          sys_sections.push(format!("[输出规范]\n{}", skill_lines.join("\n")));
        }
      }
    } else if has_shared_ctx || !enabled_skills.is_empty() || my_role.is_some() {
      sys_sections.push("（请继续遵循本会话已提供的背景资料与输出规范）".to_string());
    }

    if let Some(stage_inst) = stage_clean {
      sys_sections.push(format!("[阶段要求]\n{stage_inst}"));
    }

    let mut user_sections: Vec<String> = Vec::new();
    if let Some(body) = &history_body {
      user_sections.push(format!("[上文纪要]\n{body}"));
    }
    if !mention_bodies.is_empty() {
      user_sections.push(format!("[相关参考]\n{}", mention_bodies.join("\n\n")));
    }
    if let Some(body) = &quote_body {
      user_sections.push(format!("[引用内容]\n{body}"));
    }
    if let Some(body) = &attachment_body {
      user_sections.push(format!("[附件说明]\n{body}"));
    }

    if is_a2a_active {
      let other_names = group
        .members
        .iter()
        .filter(|m| *m != member_key)
        .filter_map(|m| Self::resolve_member_alias_locked(&locked, m))
        .collect::<Vec<_>>()
        .join("、");
      if !other_names.is_empty() {
        user_sections.push(format!(
          "[接力标记说明]\n如需补充复核，可在回答末尾附上 @标记（可选：{other_names}）；无需接力则不要写 @。"
        ));
      }
    }

    if sys_sections.is_empty() && user_sections.is_empty() {
      return Some((
        String::new(),
        clean_question.clone(),
        clean_question,
        fingerprint,
        record_ids,
      ));
    }

    user_sections.push(format!(
      "[当前问题]\n{}\n（请直接回答「当前问题」，不要复述上方方括号标题）",
      clean_question
    ));

    let system_section = sys_sections.join("\n\n");
    let user_section = user_sections.join("\n\n");
    let full_prompt = if system_section.is_empty() {
      user_section.clone()
    } else {
      format!("{system_section}\n\n{user_section}")
    };
    Some((
      system_section,
      user_section,
      full_prompt,
      fingerprint,
      record_ids,
    ))
  }

  /// 回合真正成功后把本轮投递记入持久集合并落盘。不打元数据戳、
  /// 不发快照（紧接着的 Done 状态更新会带上）；无会话成员的
  /// record_ids 恒为空，这里自然无操作。
  async fn record_group_delivery(&self, group_id: &str, member_key: &AccountKey, ids: &[String]) {
    if ids.is_empty() {
      return;
    }
    let mut locked = self.inner.lock().await;
    let Some(g) = locked.store.group_chats.iter_mut().find(|g| g.id == group_id) else {
      return;
    };
    if crate::group_context::record_delivery(g, member_key, ids) {
      let _ = save_store_atomic(&locked.store_path, &locked.store);
    }
  }

  async fn update_group_message_media(
    self: &Arc<Self>,
    app: &AppHandle,
    group_id: &str,
    msg_id: &str,
    media: Vec<crate::storage::GroupMediaAttachment>,
  ) {
    let media = crate::storage::sanitize_group_media(media);
    if media.is_empty() {
      return;
    }
    let snap = {
      let mut locked = self.inner.lock().await;
      let Some(g) = locked.store.group_chats.iter_mut().find(|g| g.id == group_id) else {
        return;
      };
      let Some(m) = g.messages.iter_mut().find(|m| m.id == msg_id) else {
        return;
      };
      if m.status == GroupReplyStatus::Error && m.error.as_deref() == Some("已手动停止接力") {
        return;
      }
      m.media = media;
      m.updated_at_ms = now_ms();
      crate::storage::enforce_group_media_budget(&mut locked.store.group_chats);
      let _ = save_store_atomic(&locked.store_path, &locked.store);
      Self::snapshot_from_locked(&locked)
    };
    self.emit_snapshot(app, &snap);
  }

  /// 带附件协议回合的明确失败：错误留在该成员气泡上，整回合不算
  /// 成功、不记投递、不降级纯文字网页、不自动换号（换号在
  /// run_group_member_turn_with_failover 拦），用户手动重试会重新
  /// 带原附件。
  async fn fail_group_attachment_turn(
    &self,
    app: &AppHandle,
    group_id: &str,
    msg_id: &str,
    reason: &str,
  ) -> Option<GroupMemberTurnOutcome> {
    self
      .update_group_message_state(
        app,
        group_id,
        msg_id,
        GroupReplyStatus::Error,
        None,
        Some(Some(format!(
          "带附件的协议发送失败：{reason}。未自动降级为纯文字网页发送，也未记投递；修正后可点重试重新带附件。"
        ))),
        true,
      )
      .await;
    Some(GroupMemberTurnOutcome::Failed)
  }

  #[allow(clippy::too_many_arguments)]
  async fn try_protocol_member_turn(
    self: &Arc<Self>,
    app: &AppHandle,
    group_id: &str,
    member_key: &AccountKey,
    msg_id: &str,
    user_msg_id: &str,
    raw_user_content: &str,
    stage_instruction: Option<&str>,
    fallback_stage_instruction: Option<&str>,
    attachment: Option<&GroupAttachment>,
    hop_depth: u8,
    attachment_mode: GroupAttachmentMode,
  ) -> Option<GroupMemberTurnOutcome> {
    // None = 确认提问没发出去，调用方回退网页；Some(..) = 本轮已定局。
    // 例外定死：Deliver 回合带用户附件时绝不回 None——协议未开、
    // 代理/Cookie/上传任何一关明确失败都整回合报错，不降级纯文字
    // 网页（那会假成功，且文本记了投递后附件永久补不回来）。
    let (user_attachments, app_data_dir) = {
      let locked = self.inner.lock().await;
      let metadata = if attachment_mode == GroupAttachmentMode::Deliver {
        locked
          .store
          .group_chats
          .iter()
          .find(|g| g.id == group_id)
          .and_then(|g| g.messages.iter().find(|m| m.id == user_msg_id))
          .map(|m| m.attachments.clone())
          .unwrap_or_default()
      } else {
        Vec::new()
      };
      (metadata, locked.app_data_dir.clone())
    };
    let must_deliver_attachments = !user_attachments.is_empty();
    let upload_attachments = if must_deliver_attachments {
      match crate::group_attachments::load_upload_attachments(
        &crate::group_attachments::media_cache_dir(&app_data_dir),
        &user_attachments,
      ) {
        Ok(list) => list,
        Err(err) => {
          return self
            .fail_group_attachment_turn(app, group_id, msg_id, &err)
            .await
        }
      }
    } else {
      Vec::new()
    };

    let protocol_config = {
      let locked = self.inner.lock().await;
      let acc = locked
        .store
        .accounts
        .iter()
        .find(|a| &a.provider_id == &member_key.provider_id && a.uuid == member_key.uuid);
      match acc {
        None => Err("账号记录不存在".to_string()),
        Some(acc) if !locked.store.settings.enable_protocol_transport && !acc.lightweight_chat => {
          Err("协议直连未开启（可在设置里开启协议直连，或给该账号开轻量单聊）".to_string())
        }
        Some(_) if resolve_provider(&member_key.provider_id).is_none() => {
          Err("未找到对应的服务配置".to_string())
        }
        Some(acc) => {
          // 代理解析失败绝不能当「无代理」直连协议（旧 .ok().flatten() 会绕过
          // 账号代理裸连）；无附件时回退网页，网页建页时按同一配置报错/处理。
          // [协调标记] 代理半边的 fail-closed 若也改此处，以此语义为准合并。
          match Self::resolve_account_effective_proxy(&locked.store, acc) {
            Ok(proxy) => {
              let bound = locked
                .store
                .group_chats
                .iter()
                .find(|g| g.id == group_id)
                .and_then(|g| g.thread_bindings.iter().find(|tb| &tb.member == member_key))
                .map(|tb| tb.thread_url.clone());
              Ok((proxy, acc.timezone.clone(), bound))
            }
            Err(err) => Err(err),
          }
        }
      }
    };
    let (proxy_url, timezone, bound_thread_url) = match protocol_config {
      Ok(config) => config,
      Err(err) => {
        if must_deliver_attachments {
          return self
            .fail_group_attachment_turn(app, group_id, msg_id, &err)
            .await;
        }
        return None;
      }
    };

    let inlined_stage = match attachment {
      Some(att) => {
        if let Some(fb) = fallback_stage_instruction.filter(|s| !s.trim().is_empty()) {
          Some(fb.to_string())
        } else {
          let clipped: String = att.content.trim().chars().take(6000).collect();
          let header = stage_instruction.unwrap_or("请完整阅读以下附加资料并给出回答：");
          Some(format!("{header}\n\n[{}]\n{clipped}", att.filename))
        }
      }
      None => stage_instruction.map(ToString::to_string),
    };

    let Some((_, _, prompt, fingerprint, delivery_ids)) = self
      .build_turn_prompt_for_member_with_mode(
        group_id,
        member_key,
        0,
        msg_id,
        user_msg_id,
        raw_user_content,
        inlined_stage.as_deref(),
        hop_depth,
        attachment_mode,
      )
      .await
    else {
      if must_deliver_attachments {
        return self
          .fail_group_attachment_turn(app, group_id, msg_id, "群聊或消息已不存在")
          .await;
      }
      return None;
    };
    if prompt.trim().is_empty() {
      if must_deliver_attachments {
        return self
          .fail_group_attachment_turn(app, group_id, msg_id, "提示词为空")
          .await;
      }
      return None;
    }

    // 走已有 read_protocol_cookie_header_for_key：Windows 五分钟协议 Cookie
    // 缓存（不在 warm pool 时）、macOS/移动端同原内联版；读不到回退网页
    // （带附件时不回退，整回合报错）。
    let cookie_header = match self
      .read_protocol_cookie_header_for_key(app, member_key)
      .await
    {
      Ok(header) => header,
      Err(err) => {
        if must_deliver_attachments {
          return self
            .fail_group_attachment_turn(app, group_id, msg_id, &err)
            .await;
        }
        return None;
      }
    };

    if cookie_header.trim().is_empty() {
      if must_deliver_attachments {
        return self
          .fail_group_attachment_turn(app, group_id, msg_id, "缺少登录 Cookie，请先打开该账号确认登录")
          .await;
      }
      return None;
    }

    self
      .update_group_message_state(
        app,
        group_id,
        msg_id,
        GroupReplyStatus::Sending,
        None,
        None,
        false,
      )
      .await;

    let (prog_tx, mut prog_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let mgr_prog = Arc::clone(self);
    let app_prog = app.clone();
    let gid_prog = group_id.to_string();
    let mid_prog = msg_id.to_string();
    let fwd_handle = tauri::async_runtime::spawn(async move {
      while let Some(partial) = prog_rx.recv().await {
        let _ = mgr_prog
          .update_group_message_state(
            &app_prog,
            &gid_prog,
            &mid_prog,
            GroupReplyStatus::Streaming,
            Some(partial),
            None,
            false,
          )
          .await;
      }
    });

    let initial_outcome = if member_key.provider_id.is_gemini() {
      let profile_dir = app_data_dir.join("profiles").join(&member_key.uuid);
      crate::protocol_gemini::send_and_stream_reply(
        &profile_dir,
        &member_key.uuid,
        proxy_url.as_ref(),
        &cookie_header,
        &prompt,
        &upload_attachments,
        bound_thread_url.as_deref(),
        Some(prog_tx.clone()),
      )
      .await
    } else if member_key.provider_id.is_hark() {
      crate::protocol_hark::send_and_poll_reply(
        proxy_url.as_ref(),
        &cookie_header,
        timezone.as_deref(),
        &prompt,
        &upload_attachments,
        bound_thread_url.as_deref(),
        Some(prog_tx.clone()),
      )
      .await
    } else {
      crate::protocol_muse::send_and_stream_reply(
        proxy_url.as_ref(),
        &cookie_header,
        &prompt,
        &upload_attachments,
        Some(prog_tx.clone()),
      )
      .await
    };
    let outcome = auto_resolve_protocol_approvals(
      &member_key.provider_id,
      proxy_url.as_ref(),
      &cookie_header,
      bound_thread_url.as_deref(),
      &self.auto_approve,
      true,
      initial_outcome,
      Some(prog_tx),
    )
    .await;
    let _ = fwd_handle.await;
    if member_key.provider_id.is_gemini() {
      self.sync_gemini_rotated_cookie_to_warm(app, member_key).await;
    }

    match outcome {
      crate::protocol_client::ProtocolOutcome::Ok(reply) => {
        eprintln!(
          "[protocol] {:?} {} -> Ok (text_len={}, media={})",
          member_key.provider_id,
          member_key.uuid,
          reply.text.chars().count(),
          reply.media.len()
        );
        {
          let mut locked = self.inner.lock().await;
          locked.group_context_synced.insert(
            (group_id.to_string(), member_key.clone()),
            (0, fingerprint),
          );
        }
        if let Some(new_thread_url) = reply.thread_url {
          self
            .save_group_thread_url_binding(app, group_id, member_key, new_thread_url)
            .await;
        }
        if !reply.media.is_empty() {
          self
            .update_group_message_media(app, group_id, msg_id, reply.media)
            .await;
        }
        // 只有协议 Ok 才记投递：NeedsApproval/SentUnconfirmed 虽然
        // 提问可能已到服务端，也一律不记，下一轮重复一小段好过漏看；
        // FallbackWebView 由网页路径用自己重拼的计划记。
        self
          .record_group_delivery(group_id, member_key, &delivery_ids)
          .await;
        self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::Done,
            Some(reply.text.clone()),
            Some(None),
            true,
          )
          .await;
        Some(GroupMemberTurnOutcome::Reply(reply.text))
      }
      crate::protocol_client::ProtocolOutcome::NeedsAuth(reason) => {
        self.invalidate_windows_protocol_cookie_cache(&member_key);
        eprintln!(
          "[protocol] {:?} {} -> NeedsAuth: {}",
          member_key.provider_id, member_key.uuid, reason
        );
        self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::NeedsAuth,
            None,
            Some(Some(reason)),
            true,
          )
          .await;
        // 鉴权失败都发生在提问被接受之前（或被服务端明确拒绝），
        // 自动选号仍可换号，语义同旧版。
        Some(GroupMemberTurnOutcome::Failed)
      }
      crate::protocol_client::ProtocolOutcome::NeedsApproval {
        partial_text,
        approval,
        ..
      } => {
        let err_msg = if self.auto_approve.load(Ordering::SeqCst)
          && is_dangerous_protocol_approval(&approval)
        {
          format!("检测到高危授权操作（已跳过自动审批）：{}", approval.summary)
        } else {
          format!("当前操作需要授权确认：{}", approval.summary)
        };
        let partial_opt = if partial_text.trim().is_empty() {
          None
        } else {
          Some(partial_text)
        };
        self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::Error,
            partial_opt,
            Some(Some(err_msg)),
            true,
          )
          .await;
        // 提问已发出、正等授权：不回退网页，也不许自动选号换号重发。
        Some(GroupMemberTurnOutcome::SentNoResend)
      }
      crate::protocol_client::ProtocolOutcome::SentUnconfirmed {
        partial_text,
        thread_url,
        reason,
      } => {
        eprintln!(
          "[protocol] {:?} {} -> SentUnconfirmed: {}",
          member_key.provider_id, member_key.uuid, reason
        );
        if let Some(new_thread_url) = thread_url {
          self
            .save_group_thread_url_binding(app, group_id, member_key, new_thread_url)
            .await;
        }
        // Error 状态自带现成的「重试 / 同步回复 / 前往查看」入口，且不新增
        // 持久化状态枚举（WebDAV 对端旧版不会因未知状态读坏存档）；
        // 文案把「已发送待确认」说清楚，手动重试与否由用户决定。
        let partial_opt = if partial_text.trim().is_empty() {
          None
        } else {
          Some(partial_text)
        };
        self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::Error,
            partial_opt,
            Some(Some(format!(
              "{}可先点「同步回复」或「前往查看」。",
              crate::protocol_client::sent_unconfirmed_message(&reason)
            ))),
            true,
          )
          .await;
        Some(GroupMemberTurnOutcome::SentNoResend)
      }
      crate::protocol_client::ProtocolOutcome::FallbackWebView(reason) => {
        eprintln!(
          "[protocol] {:?} {} -> FallbackWebView: {}",
          member_key.provider_id, member_key.uuid, reason
        );
        if must_deliver_attachments {
          // 确认没发出去（含附件上传被拒），但网页只能发纯文字：
          // 整回合报错等手动重试，绝不纯文字假成功。
          return self
            .fail_group_attachment_turn(app, group_id, msg_id, &reason)
            .await;
        }
        if member_key.provider_id.is_gemini() {
          // Gemini 无内置 WebView 可回退，协议失败直接定版 Error。
          self
            .update_group_message_state(
              app,
              group_id,
              msg_id,
              GroupReplyStatus::Error,
              None,
              Some(Some(reason)),
              true,
            )
            .await;
          return Some(GroupMemberTurnOutcome::Failed);
        }
        self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::Queued,
            None,
            Some(None),
            false,
          )
          .await;
        None
      }
    }
  }

  #[cfg(desktop)]
  pub async fn run_protocol_smoke_test(&self, app: &AppHandle) {
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let targets = {
      let locked = self.inner.lock().await;
      let mut picked = Vec::new();
      let range = 0..2;
      for idx_p in range {
        if let Some(acc) = locked.store.accounts.iter().find(|a| {
          a.auth_state == AuthState::Authenticated
            && match idx_p {
              0 => a.provider_id.is_hark(),
              _ => a.provider_id.is_muse(),
            }
        }) {
          if let Some(spec) = resolve_provider(&acc.provider_id) {
            // 代理解析失败跳过该目标，绝不把 Err 吞成无代理直连（冒烟测试也一样）。
            let Ok(proxy) = Self::resolve_account_effective_proxy(&locked.store, acc) else {
              continue;
            };
            picked.push((
              acc.provider_id.clone(),
              acc.uuid.clone(),
              acc.alias.clone(),
              acc.timezone.clone(),
              proxy,
              spec.info.entry_url,
            ));
          }
        }
      }
      picked
    };

    eprintln!("[smoke] found {} authenticated targets", targets.len());
    for (pid, uuid, alias, tz, proxy, entry_url) in targets {
      let Ok(url) = Url::parse(&entry_url) else { continue };
      let cookie_header = {
        #[cfg(target_os = "macos")]
        {
          let Ok(u) = Uuid::parse_str(&uuid) else { continue };
          platform::read_macos_cookies_for_url(app, u, url)
            .await
            .map(|(h, _)| h)
            .unwrap_or_default()
        }
        #[cfg(not(target_os = "macos"))]
        {
          String::new()
        }
      };
      eprintln!(
        "[smoke] testing {:?} '{}' cookie_len={} proxy={:?}",
        pid,
        alias,
        cookie_header.len(),
        proxy.as_ref().map(|u| crate::proxy_pool::redact_proxy_url(u.as_str()))
      );
      if pid.is_hark() {
        let sess = crate::protocol_hark::check_session(proxy.as_ref(), &cookie_header).await;
        eprintln!("[smoke] hark check_session => {:?}", sess);
        let reply = crate::protocol_hark::send_and_poll_reply(
          proxy.as_ref(),
          &cookie_header,
          tz.as_deref(),
          "请只回复两个字母：OK",
          &[],
          None,
          None,
        )
        .await;
        eprintln!("[smoke] hark send_and_poll_reply => {:?}", reply);
      } else {
        let auth = crate::protocol_muse::auth_check(proxy.as_ref(), &cookie_header).await;
        eprintln!("[smoke] muse auth_check => {:?}", auth);
        let reply = crate::protocol_muse::send_and_stream_reply(
          proxy.as_ref(),
          &cookie_header,
          "请只回复两个字母：OK",
          &[],
          None,
        )
        .await;
        eprintln!("[smoke] muse send_and_stream_reply => {:?}", reply);
      }
    }
    eprintln!("[smoke] done, exiting");
    app.exit(0);
  }

  #[allow(clippy::too_many_arguments)]
  async fn run_group_member_turn(
    self: &Arc<Self>,
    app: &AppHandle,
    group_id: &str,
    member_key: &AccountKey,
    msg_id: &str,
    user_msg_id: &str,
    raw_user_content: &str,
    stage_instruction: Option<&str>,
    fallback_stage_instruction: Option<&str>,
    attachment: Option<&GroupAttachment>,
    hop_depth: u8,
    attachment_mode: GroupAttachmentMode,
  ) -> GroupMemberTurnOutcome {
    let transport = {
      let locked = self.inner.lock().await;
      Self::resolve_member_transport_locked(&locked, member_key).await
    };

    let transport = match transport {
      Ok(t) => t,
      Err(err) => {
        self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::Error,
            None,
            Some(Some(err)),
            true,
          )
          .await;
        return GroupMemberTurnOutcome::Failed;
      }
    };

    // 同节点同平台群聊回合串行（协议与网页都算），避免共用出口并发。
    let _proxy_guard = self.acquire_proxy_group_lock(member_key).await;
    // 账号级锁在协议尝试前拿、协议+网页回退全程持有：直连（无代理组锁）
    // 协议、以及一个群协议与另一个群网页同账号并发，都靠它串行，避免
    // 共用主会话串话。锁序固定为代理组 -> 账号 -> 网页 worker 信号量，
    // inner 锁只在取 Arc 时短暂持有；轻量状态探针只拿代理组锁、不等账号
    // 锁，故无反序。无重入：回合内部不回调 run_group_member_turn，自动
    // 换号/评审/A2A 接力都在本回合返回（守卫已释放）后才发起下一回合。
    // API/CLI 外部成员不是站内账号，不上此锁。
    let _member_guard = if matches!(transport, ResolvedMemberTransport::WebView { .. }) {
      let member_lock = {
        let mut locked = self.inner.lock().await;
        Arc::clone(
          locked
            .group_member_locks
            .entry(member_key.clone())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
      };
      Some(member_lock.lock_owned().await)
    } else {
      None
    };

    match transport {
      ResolvedMemberTransport::WebView { .. } => {
        if member_key.provider_id.is_gemini() {
          // Gemini 纯协议：不回退网页，协议未定局也定版 Error。
          if let Some(proto_res) = self
            .try_protocol_member_turn(
              app,
              group_id,
              member_key,
              msg_id,
              user_msg_id,
              raw_user_content,
              stage_instruction,
              fallback_stage_instruction,
              attachment,
              hop_depth,
              attachment_mode,
            )
            .await
          {
            return proto_res;
          }
          self
            .update_group_message_state(
              app,
              group_id,
              msg_id,
              GroupReplyStatus::Error,
              None,
              Some(Some(
                "Gemini 协议发送未完成（请确认已登录、代理可用后重试）".to_string(),
              )),
              true,
            )
            .await;
          return GroupMemberTurnOutcome::Failed;
        }
        if member_key.provider_id.is_hark() || member_key.provider_id.is_muse() {
          if let Some(proto_res) = self
            .try_protocol_member_turn(
              app,
              group_id,
              member_key,
              msg_id,
              user_msg_id,
              raw_user_content,
              stage_instruction,
              fallback_stage_instruction,
              attachment,
              hop_depth,
              attachment_mode,
            )
            .await
          {
            return proto_res;
          }
        }
        #[cfg(desktop)]
        {
          // 账号锁已在协议尝试前持有（见上），这里不再重复获取；
          // in_flight 计数仍只覆盖网页段（保活布局只关心网页在飞）。
          {
            let mut locked = self.inner.lock().await;
            *locked
              .in_flight_group_members
              .entry(member_key.clone())
              .or_insert(0) += 1;
            Self::apply_desktop_layout_locked(app, &locked);
          }
          let reply = if let Ok(_permit) = Arc::clone(&self.group_worker_semaphore).acquire_owned().await {
            self
              .execute_webview_member_turn(
                app,
                group_id,
                member_key,
                msg_id,
                user_msg_id,
                raw_user_content,
                stage_instruction,
                fallback_stage_instruction,
                attachment,
                hop_depth,
                attachment_mode,
              )
              .await
          } else {
            None
          };

          {
            let mut locked = self.inner.lock().await;
            if let Some(cnt) = locked.in_flight_group_members.get_mut(member_key) {
              *cnt = cnt.saturating_sub(1);
              if *cnt == 0 {
                locked.in_flight_group_members.remove(member_key);
              }
            }
            if let Some(entry) = locked.warm_pool.get_mut(member_key) {
              entry.last_used_ms = now_ms();
            }
            Self::apply_desktop_layout_locked(app, &locked);
          }
          // 网页路径本次不改语义：成功/失败按原样，失败仍可自动换号。
          GroupMemberTurnOutcome::from_reply_option(reply)
        }
        #[cfg(not(desktop))]
        {
          let _ = (fallback_stage_instruction, attachment);
          self
            .update_group_message_state(
              app,
              group_id,
              msg_id,
              GroupReplyStatus::Error,
              None,
              Some(Some("移动端仅支持 Hark / Muse 协议直连或 OpenAI API 成员，请确认账号已登录并开启协议直连".to_string())),
              true,
            )
            .await;
          GroupMemberTurnOutcome::Failed
        }
      }
      ResolvedMemberTransport::OpenAiApi { agent }
      | ResolvedMemberTransport::LocalCli { agent } => {
        // API/CLI 路径本次不改语义，同网页路径。
        GroupMemberTurnOutcome::from_reply_option(
          self
            .execute_external_member_turn(
              app,
              group_id,
              member_key,
              &agent,
              msg_id,
              user_msg_id,
              raw_user_content,
              stage_instruction,
              hop_depth,
              attachment_mode,
            )
            .await,
        )
      }
    }
  }

  #[allow(clippy::too_many_arguments)]
  async fn execute_external_member_turn(
    self: &Arc<Self>,
    app: &AppHandle,
    group_id: &str,
    member_key: &AccountKey,
    agent: &ExternalAgentRecord,
    msg_id: &str,
    user_msg_id: &str,
    raw_user_content: &str,
    stage_instruction: Option<&str>,
    hop_depth: u8,
    attachment_mode: GroupAttachmentMode,
  ) -> Option<String> {
    if !self
      .update_group_message_state(
        app,
        group_id,
        msg_id,
        GroupReplyStatus::Sending,
        None,
        Some(None),
        false,
      )
      .await
    {
      return None;
    }

    let Some((system_section, user_section, full_prompt, _fingerprint, delivery_ids)) = self
      .build_turn_prompt_for_member_with_mode(
        group_id,
        member_key,
        0,
        msg_id,
        user_msg_id,
        raw_user_content,
        stage_instruction,
        hop_depth,
        attachment_mode,
      )
      .await
    else {
      return None;
    };

    if !self
      .update_group_message_state(
        app,
        group_id,
        msg_id,
        GroupReplyStatus::Streaming,
        None,
        Some(None),
        false,
      )
      .await
    {
      return None;
    }

    let (prog_tx, mut prog_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let mgr_prog = Arc::clone(self);
    let app_prog = app.clone();
    let gid_prog = group_id.to_string();
    let mid_prog = msg_id.to_string();
    let fwd_handle = tauri::async_runtime::spawn(async move {
      while let Some(partial) = prog_rx.recv().await {
        let _ = mgr_prog
          .update_group_message_state(
            &app_prog,
            &gid_prog,
            &mid_prog,
            GroupReplyStatus::Streaming,
            Some(partial),
            None,
            false,
          )
          .await;
      }
    });

    let result = match agent.kind {
      ExternalAgentKind::OpenaiApi => {
        group_transport::execute_openai_api_turn(agent, &system_section, &user_section, |partial| {
          let _ = prog_tx.send(partial);
        })
        .await
      }
      ExternalAgentKind::LocalCli => {
        #[cfg(desktop)]
        {
          let _ = &full_prompt;
          group_transport::execute_local_cli_turn(agent, &full_prompt, |partial| {
            let _ = prog_tx.send(partial);
          })
          .await
        }
        #[cfg(not(desktop))]
        {
          let _ = &full_prompt;
          Err("移动端暂不支持本地 CLI 成员".to_string())
        }
      }
    };

    drop(prog_tx);
    let _ = fwd_handle.await;

    match result {
      Ok(final_text) => {
        let ext_media = crate::protocol_client::extract_markdown_media(&final_text);
        if !ext_media.is_empty() {
          self
            .update_group_message_media(app, group_id, msg_id, ext_media)
            .await;
        }
        // API/CLI 无会话，delivery_ids 恒为空；仍走同一记账口，
        // 免得以后外部成员有了会话时漏改这里。
        self
          .record_group_delivery(group_id, member_key, &delivery_ids)
          .await;
        self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::Done,
            Some(final_text.clone()),
            Some(None),
            true,
          )
          .await;
        Some(final_text)
      }
      Err(err_msg) => {
        self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::Error,
            None,
            Some(Some(err_msg)),
            true,
          )
          .await;
        None
      }
    }
  }

  #[cfg(desktop)]
  async fn wake_and_settle_group_webview(wv: &tauri::Webview) {
    let wake_js = r#"(() => {
      try {
        window.dispatchEvent(new Event('focus'));
        document.dispatchEvent(new Event('visibilitychange'));
        window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
        const txt = (document.body && document.body.innerText) || '';
        const connecting = /(?:正在连接|连接中|正在预热|预热中|正在启动|初始化中|Connecting|Reconnecting|Warming up|Starting|离线|重连中)/i.test(txt.slice(0, 900));
        return JSON.stringify({ connecting });
      } catch (_) {
        return JSON.stringify({ connecting: false });
      }
    })()"#;
    let first = Self::eval_json_callback(wv, wake_js).await;
    tokio::time::sleep(std::time::Duration::from_millis(380)).await;
    if first
      .and_then(|v| v.get("connecting").and_then(|b| b.as_bool()))
      .unwrap_or(false)
    {
      for _ in 0..18 {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let still = Self::eval_json_callback(wv, wake_js)
          .await
          .and_then(|v| v.get("connecting").and_then(|b| b.as_bool()))
          .unwrap_or(false);
        if !still {
          break;
        }
      }
    }
  }

  #[cfg(desktop)]
  async fn discard_hung_group_webview(&self, app: &AppHandle, group_id: &str, key: &AccountKey) {
    let mut locked = self.inner.lock().await;
    locked
      .group_context_synced
      .remove(&(group_id.to_string(), key.clone()));
    if locked.active_slot.as_ref().map(|s| &s.account_key) != Some(key) {
      if let Some(entry) = locked.warm_pool.remove(key) {
        Self::close_warm_entry(app, entry);
      }
    }
  }

  #[cfg(desktop)]
  async fn try_attach_file_in_webview(
    wv: &tauri::Webview,
    adapter: &SiteAdapterConfig,
    attachment: &GroupAttachment,
  ) -> bool {
    let attach_js = build_group_attach_file_js(adapter, attachment);
    let dispatched = Self::eval_json_callback(wv, &attach_js)
      .await
      .and_then(|v| v.get("dispatched").and_then(|b| b.as_bool()))
      .unwrap_or(false);
    if !dispatched {
      return false;
    }
    let check_js = build_group_check_attached_js(adapter, &attachment.filename);
    for _ in 0..6 {
      tokio::time::sleep(std::time::Duration::from_millis(400)).await;
      if Self::eval_json_callback(wv, &check_js)
        .await
        .and_then(|v| v.get("ready").and_then(|b| b.as_bool()))
        .unwrap_or(false)
      {
        return true;
      }
    }
    false
  }

  #[cfg(desktop)]
  async fn extract_hark_expanded_card_if_needed(
    &self,
    wv: &tauri::Webview,
    preview_text: &str,
  ) -> String {
    let click_js = build_hark_click_preview_card_js(preview_text);
    let Some(click_res) = Self::eval_json_callback(wv, &click_js).await else {
      return preview_text.to_string();
    };
    if !click_res
      .get("clicked")
      .and_then(|v| v.as_bool())
      .unwrap_or(false)
    {
      return preview_text.to_string();
    }

    let intro_prefix = click_res
      .get("introPrefix")
      .and_then(|v| v.as_str())
      .unwrap_or("")
      .trim()
      .to_string();
    let card_preview = click_res
      .get("cardPreview")
      .and_then(|v| v.as_str())
      .unwrap_or(preview_text)
      .trim()
      .to_string();

    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    let read_js = build_hark_read_expanded_js(&card_preview);
    let mut best_expanded = String::new();
    let mut stable_hits = 0usize;
    for _ in 0..8 {
      if let Some(res) = Self::eval_json_callback(wv, &read_js).await {
        let cur = res
          .get("text")
          .and_then(|v| v.as_str())
          .map(Self::clean_extracted_reply_text)
          .unwrap_or_default();
        if cur.chars().count() > card_preview.chars().count() + 24 {
          if cur == best_expanded {
            stable_hits += 1;
            if stable_hits >= 1 {
              break;
            }
          } else {
            best_expanded = cur;
            stable_hits = 0;
          }
        }
      }
      tokio::time::sleep(std::time::Duration::from_millis(350)).await;
    }

    let _ = Self::eval_json_callback(wv, &build_hark_close_expanded_js()).await;
    tokio::time::sleep(std::time::Duration::from_millis(350)).await;

    if best_expanded.chars().count() <= card_preview.chars().count() + 24 {
      return preview_text.to_string();
    }
    if intro_prefix.is_empty() {
      best_expanded
    } else if best_expanded.starts_with(&intro_prefix) {
      best_expanded
    } else {
      format!("{intro_prefix}\n\n{best_expanded}")
    }
  }

  #[cfg(desktop)]
  #[allow(clippy::too_many_arguments)]
  async fn execute_webview_member_turn(
    self: &Arc<Self>,
    app: &AppHandle,
    group_id: &str,
    member_key: &AccountKey,
    msg_id: &str,
    user_msg_id: &str,
    raw_user_content: &str,
    stage_instruction: Option<&str>,
    fallback_stage_instruction: Option<&str>,
    attachment: Option<&GroupAttachment>,
    hop_depth: u8,
    attachment_mode: GroupAttachmentMode,
  ) -> Option<String> {
    if !self
      .update_group_message_state(
        app,
        group_id,
        msg_id,
        GroupReplyStatus::Sending,
        None,
        Some(None),
        false,
      )
      .await
    {
      return None;
    }

    let (mut wv, mut view_instance_id) =
      match self.ensure_group_member_webview_ready(app, member_key).await {
        Ok(pair) => pair,
        Err(err) => {
          self
            .update_group_message_state(
              app,
              group_id,
              msg_id,
              GroupReplyStatus::Error,
              Some(String::new()),
              Some(Some(err)),
              true,
            )
            .await;
          return None;
        }
      };

    self
      .prepare_group_member_thread(group_id, member_key, &wv)
      .await;

    for retry_round in 0..2usize {
      Self::wake_and_settle_group_webview(&wv).await;

      let Some((_, _, prompt_text, fingerprint, delivery_ids)) = self
        .build_turn_prompt_for_member_with_mode(
          group_id,
          member_key,
          view_instance_id,
          msg_id,
          user_msg_id,
          raw_user_content,
          stage_instruction,
          hop_depth,
          attachment_mode,
        )
        .await
      else {
        return None;
      };

      let (adapter, pre_send_norm) = {
        let locked = self.inner.lock().await;
        let app_data_dir = locked.app_data_dir.clone();
        let url_opt = wv.url().ok();
        let host = url_opt
          .as_ref()
          .and_then(|u| u.host_str())
          .unwrap_or("")
          .to_string();
        let pre = url_opt.as_ref().map(Self::normalize_url_for_thread);
        (
          site_adapters::resolve_adapter_for_host(&app_data_dir, &host),
          pre,
        )
      };

      let mut effective_stage_instruction = stage_instruction;
      let mut effective_prompt_text = prompt_text;
      // 投递计划必须跟实际发出的那份提示词走：附件回退、死页重建
      // 都会重拼，记旧计划会记下没发出去的、或漏记发出去的。
      let mut effective_delivery_ids = delivery_ids;
      if let Some(att) = attachment {
        let attached_ok = Self::try_attach_file_in_webview(&wv, &adapter, att).await;
        if !attached_ok {
          if let Some(fb_stage) = fallback_stage_instruction {
            effective_stage_instruction = Some(fb_stage);
            if let Some((_, _, fb_prompt, _, fb_delivery_ids)) = self
              .build_turn_prompt_for_member_with_mode(
                group_id,
                member_key,
                view_instance_id,
                msg_id,
                user_msg_id,
                raw_user_content,
                effective_stage_instruction,
                hop_depth,
                attachment_mode,
              )
              .await
            {
              effective_prompt_text = fb_prompt;
              effective_delivery_ids = fb_delivery_ids;
            }
          }
        }
      }

      let mut send_js = build_group_send_js(&adapter, msg_id, &effective_prompt_text);
      let mut send_res_opt = None;
      let mut send_eval_misses = 0usize;
      let mut recovered_dead_wv = false;
      for attempt in 0..24 {
        let send_res = match Self::eval_json_callback(&wv, &send_js).await {
          Some(v) => {
            send_eval_misses = 0;
            v
          }
          None => {
            send_eval_misses += 1;
            if !recovered_dead_wv && (app.get_webview(wv.label()).is_none() || send_eval_misses >= 4)
            {
              recovered_dead_wv = true;
              send_eval_misses = 0;
              self
                .discard_hung_group_webview(app, group_id, member_key)
                .await;
              if let Ok((new_wv, new_vid)) =
                self.ensure_group_member_webview_ready(app, member_key).await
              {
                wv = new_wv;
                view_instance_id = new_vid;
                Self::wake_and_settle_group_webview(&wv).await;
                if let Some((_, _, rebuilt, _, rebuilt_delivery_ids)) = self
                  .build_turn_prompt_for_member_with_mode(
                    group_id,
                    member_key,
                    view_instance_id,
                    msg_id,
                    user_msg_id,
                    raw_user_content,
                    effective_stage_instruction,
                    hop_depth,
                    attachment_mode,
                  )
                  .await
                {
                  send_js = build_group_send_js(&adapter, msg_id, &rebuilt);
                  effective_delivery_ids = rebuilt_delivery_ids;
                }
                continue;
              }
            }
            if app.get_webview(wv.label()).is_none() || send_eval_misses >= 6 || attempt == 23 {
              self
                .update_group_message_state(
                  app,
                  group_id,
                  msg_id,
                  GroupReplyStatus::Error,
                  Some(String::new()),
                  Some(Some("无法向该账号页面注入消息脚本".to_string())),
                  true,
                )
                .await;
              return None;
            }
            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
            continue;
          }
        };
        let ok = send_res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        let status_str = send_res.get("status").and_then(|v| v.as_str()).unwrap_or("error");
        if ok || status_str != "no_composer" || attempt == 23 {
          send_res_opt = Some(send_res);
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
      }
      {
        // 上游 v0.7.0：网页成员发送脚本会对成员页 composer.focus()，可能把
        // 键盘焦点从群聊输入框抢走；群聊视图（无 active_slot）且主窗口仍在
        // 前台时把焦点抢回 manager。hybrid 无 main_window_focused 标志，
        // 直接查主窗口 is_focused()。
        let should_refocus_manager = {
          let locked = self.inner.lock().await;
          locked.active_slot.is_none()
            && app
              .get_window("main")
              .map(|win| win.is_focused().unwrap_or(false))
              .unwrap_or(false)
        };
        if should_refocus_manager {
          if let Some(mgr_wv) = app.get_webview("manager") {
            let _ = mgr_wv.set_focus();
          }
        }
      }
      let send_res = send_res_opt?;

      if !send_res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let status_str = send_res.get("status").and_then(|v| v.as_str()).unwrap_or("error");
        let err_msg = send_res
          .get("error")
          .and_then(|v| v.as_str())
          .unwrap_or("向该账号发送消息失败")
          .to_string();
        let final_status = if status_str == "logged_out" || status_str == "needs_auth" {
          self
            .apply_logged_out_state(app, member_key.clone(), view_instance_id)
            .await;
          GroupReplyStatus::NeedsAuth
        } else if status_str == "page_error" {
          self
            .apply_page_error_state(app, member_key.clone(), view_instance_id, err_msg.clone())
            .await;
          GroupReplyStatus::Error
        } else {
          GroupReplyStatus::Error
        };
        self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            final_status,
            Some(String::new()),
            Some(Some(err_msg)),
            true,
          )
          .await;
        return None;
      }

      {
        let mut locked = self.inner.lock().await;
        locked.group_context_synced.insert(
          (group_id.to_string(), member_key.clone()),
          (view_instance_id, fingerprint),
        );
      }

      if !self
        .update_group_message_state(
          app,
          group_id,
          msg_id,
          GroupReplyStatus::Streaming,
          Some(String::new()),
          Some(None),
          false,
        )
        .await
      {
        return None;
      }

      let poll_js = build_group_poll_js(&adapter, msg_id);
      let mut last_pushed_text = String::new();
      let mut last_pushed_is_transient = false;
      let mut poll_eval_misses = 0usize;
      let mut trigger_reload_retry = false;
      for _ in 0..420 {
        tokio::time::sleep(std::time::Duration::from_millis(450)).await;
        let res = match Self::eval_json_callback(&wv, &poll_js).await {
          Some(v) => {
            poll_eval_misses = 0;
            v
          }
          None => {
            poll_eval_misses += 1;
            if app.get_webview(wv.label()).is_some() && poll_eval_misses < 6 {
              continue;
            }
            if retry_round == 0 && last_pushed_text.is_empty() {
              trigger_reload_retry = true;
              break;
            }
            self
              .update_group_message_state(
                app,
                group_id,
                msg_id,
                GroupReplyStatus::Error,
                Some(if last_pushed_is_transient {
                  String::new()
                } else {
                  last_pushed_text
                }),
                Some(Some("页面视图已关闭或刷新，连接中断".to_string())),
                true,
              )
              .await;
            return None;
          }
        };

        let state = res.get("state").and_then(|v| v.as_str()).unwrap_or("streaming");
        let is_transient = res.get("transient").and_then(|v| v.as_bool()).unwrap_or(false);
        let raw_text = res
          .get("text")
          .and_then(|v| v.as_str())
          .unwrap_or("")
          .trim()
          .to_string();
        let text = if is_transient {
          raw_text
        } else {
          Self::clean_extracted_reply_text(&raw_text)
        };
        let err_opt = res
          .get("error")
          .and_then(|v| v.as_str())
          .map(|s| s.trim().to_string())
          .filter(|s| !s.is_empty());

        match state {
          "stalled_retry" if retry_round == 0 => {
            trigger_reload_retry = true;
            break;
          }
          "stalled_retry" => {
            self
              .update_group_message_state(
                app,
                group_id,
                msg_id,
                GroupReplyStatus::Error,
                Some(String::new()),
                Some(Some("发送后页面仍在发送中未发出，请切换至该账号页面检查网络后重试".to_string())),
                true,
              )
              .await;
            return None;
          }
          "done" => {
            let mut final_text = if !text.is_empty() {
              text
            } else if !last_pushed_is_transient {
              last_pushed_text
            } else {
              String::new()
            };
            if adapter.id == "hark" && !final_text.trim().is_empty() {
              final_text = self.extract_hark_expanded_card_if_needed(&wv, &final_text).await;
            }
            // 网页路径只在拿到回复时记投递：发送卡住重载重试、超时、
            // 需授权都不记（提示词可能已进会话，下一轮重复一小段
            // 好过漏看；重载重试重拼时也还带得上同一份近况）。
            self
              .record_group_delivery(group_id, member_key, &effective_delivery_ids)
              .await;
            self
              .update_group_message_state(
                app,
                group_id,
                msg_id,
                GroupReplyStatus::Done,
                Some(final_text.clone()),
                Some(None),
                true,
              )
              .await;
            self
              .persist_group_thread_binding(
                app,
                group_id,
                member_key,
                pre_send_norm.as_deref(),
                &wv,
                &adapter,
              )
              .await;
            return Some(final_text);
          }
          "needs_auth" => {
            let final_text = if !text.is_empty() {
              text
            } else if !last_pushed_is_transient {
              last_pushed_text
            } else {
              String::new()
            };
            self
              .update_group_message_state(
                app,
                group_id,
                msg_id,
                GroupReplyStatus::NeedsAuth,
                Some(final_text),
                Some(Some(
                  err_opt.unwrap_or_else(|| "检测到授权确认弹窗，请前往该账号页面点击允许".to_string()),
                )),
                true,
              )
              .await;
            return None;
          }
          "error" => {
            let final_text = if !text.is_empty() {
              text
            } else if !last_pushed_is_transient {
              last_pushed_text
            } else {
              String::new()
            };
            self
              .update_group_message_state(
                app,
                group_id,
                msg_id,
                GroupReplyStatus::Error,
                Some(final_text),
                Some(Some(err_opt.unwrap_or_else(|| "生成回复失败".to_string()))),
                true,
              )
              .await;
            return None;
          }
          _ => {
            if !is_transient && !text.is_empty() && text != last_pushed_text {
              last_pushed_text = text.clone();
              last_pushed_is_transient = false;
              if !self
                .update_group_message_state(
                  app,
                  group_id,
                  msg_id,
                  GroupReplyStatus::Streaming,
                  Some(text),
                  None,
                  false,
                )
                .await
              {
                return None;
              }
            }
          }
        }
      }

      if trigger_reload_retry {
        {
          let mut locked = self.inner.lock().await;
          locked
            .group_context_synced
            .remove(&(group_id.to_string(), member_key.clone()));
        }
        let _ = self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::Sending,
            Some(String::new()),
            Some(None),
            false,
          )
          .await;
        if app.get_webview(wv.label()).is_some() {
          crate::page_obs::record_key(
            member_key,
            Some(view_instance_id),
            "life",
            "group_reload",
            serde_json::json!({}),
          );
          let _ = wv.eval("window.location.reload()");
          Self::wait_webview_settled(&wv, 18).await;
          tokio::time::sleep(std::time::Duration::from_millis(900)).await;
        } else {
          self
            .discard_hung_group_webview(app, group_id, member_key)
            .await;
          if let Ok((new_wv, new_vid)) =
            self.ensure_group_member_webview_ready(app, member_key).await
          {
            wv = new_wv;
            view_instance_id = new_vid;
          } else {
            break;
          }
        }
        continue;
      }

      if !last_pushed_text.is_empty() && !last_pushed_is_transient {
        let final_text = if adapter.id == "hark" {
          self
            .extract_hark_expanded_card_if_needed(&wv, &last_pushed_text)
            .await
        } else {
          last_pushed_text
        };
        self
          .record_group_delivery(group_id, member_key, &effective_delivery_ids)
          .await;
        self
          .update_group_message_state(
            app,
            group_id,
            msg_id,
            GroupReplyStatus::Done,
            Some(final_text.clone()),
            Some(None),
            true,
          )
          .await;
        self
          .persist_group_thread_binding(
            app,
            group_id,
            member_key,
            pre_send_norm.as_deref(),
            &wv,
            &adapter,
          )
          .await;
        return Some(final_text);
      }
      break;
    }

    self
      .update_group_message_state(
        app,
        group_id,
        msg_id,
        GroupReplyStatus::Error,
        Some(String::new()),
        Some(Some("等待回复超时，请切换至该账号页面查看详情".to_string())),
        true,
      )
      .await;
    None
  }

  /// 从一条回复的 @ 里挑下一跳目标。语义：已在首轮或更早跳数参与过
  /// 不是排除理由（否则默认发全体时首轮全员「已访问」，接力永远触发
  /// 不了）；只排除发言者自己（自 @ 不接力）、本跳已被其他链认领的
  /// 成员，以及同一条回复里的重复 @，每条回复最多触发 `max_per_hop`
  /// 人。死循环由 max_relay_hops 总跳数上限兜底：A→B→A 的往返最多
  /// 走到跳数上限就停。
  #[cfg_attr(not(desktop), allow(dead_code))]
  fn select_a2a_relay_targets(
    reply_text: &str,
    speaker: &AccountKey,
    eligible_members: &[(AccountKey, String)],
    claimed_this_hop: &[AccountKey],
    max_per_hop: usize,
  ) -> Vec<AccountKey> {
    let (mention_all, mentioned) = Self::parse_at_mentions(reply_text, eligible_members);
    let candidates: Vec<AccountKey> = if mention_all {
      eligible_members.iter().map(|(k, _)| k.clone()).collect()
    } else {
      mentioned
    };
    let mut picked: Vec<AccountKey> = Vec::new();
    for key in candidates {
      if picked.len() >= max_per_hop {
        break;
      }
      if &key != speaker && !claimed_this_hop.contains(&key) && !picked.contains(&key) {
        picked.push(key);
      }
    }
    picked
  }

  /// 在本轮发送共享的认领表上，为 `next_hop` 认领下一跳目标：同一跳内
  /// 每位成员跨所有并行链最多被触发一次（先认领者得，后来者跳过该成员、
  /// 名额顺延给回复里 @ 的下一个人）；不同跳数互不影响，所以成员可以
  /// 在后一跳被再次 @。调用方须在认领表锁内调用，保证并行链不重认。
  #[cfg_attr(not(desktop), allow(dead_code))]
  fn claim_a2a_relay_targets(
    claims: &mut HashSet<(u8, AccountKey)>,
    next_hop: u8,
    reply_text: &str,
    speaker: &AccountKey,
    eligible_members: &[(AccountKey, String)],
    max_per_hop: usize,
  ) -> Vec<AccountKey> {
    let claimed_this_hop: Vec<AccountKey> = claims
      .iter()
      .filter(|(hop, _)| *hop == next_hop)
      .map(|(_, key)| key.clone())
      .collect();
    let targets = Self::select_a2a_relay_targets(
      reply_text,
      speaker,
      eligible_members,
      &claimed_this_hop,
      max_per_hop,
    );
    for key in &targets {
      claims.insert((next_hop, key.clone()));
    }
    targets
  }

  async fn run_group_review_pipeline(
    self: Arc<Self>,
    app: AppHandle,
    group_id: String,
    user_msg_id: String,
    raw_user_content: String,
    jobs: Vec<(usize, AccountKey, String, Option<String>, Option<ProviderId>)>,
    stop_version: u64,
  ) {
    let mut completed: Vec<(String, String)> = Vec::new();
    for (pos, (idx, member_key, msg_id, stage_label, auto_ch)) in jobs.iter().enumerate() {
      if self.group_stop_requested(&group_id, stop_version) {
        return;
      }
      let is_hark = member_key.provider_id.is_hark();
      let is_external = member_key.provider_id.is_external();
      let (stage_inst, fallback_stage_inst, attachment) = if *idx == 0 {
        let s = if is_hark {
          "请针对「当前问题」给出清晰完整的初始方案与关键依据，请直接在回复正文完整输出内容，不要省略。".to_string()
        } else {
          "请针对「当前问题」给出清晰完整的初始方案与关键依据。".to_string()
        };
        (s, None, None)
      } else {
        let full_prev_summary = completed
          .iter()
          .enumerate()
          .map(|(i, (speaker, text))| {
            let clean_label = if is_hark {
              format!("草稿要点{}", i + 1)
            } else if speaker.contains('@') {
              format!("阶段{}初稿", i + 1)
            } else {
              format!("前稿（{speaker}）")
            };
            format!("### {clean_label}\n{}", text.trim())
          })
          .collect::<Vec<_>>()
          .join("\n\n");

        let format_with_body = |body: &str| -> String {
          if is_hark {
            if stage_label.as_deref() == Some("综合定稿") {
              format!(
                "请结合以下待完善方案与修改建议，为我整理输出最终可直接落地的完整结论，请直接在回复正文完整输出内容，不要省略：\n{body}"
              )
            } else {
              format!(
                "以下是一份待完善的方案要点，请直接为我指出其中的漏洞、边界风险与遗漏并给出具体修改建议，请直接在回复正文完整输出内容，不要省略：\n{body}"
              )
            }
          } else if stage_label.as_deref() == Some("综合定稿") {
            format!("请结合以下初稿与审阅意见，整合输出最终可直接落地的完整结论：\n{body}")
          } else {
            format!("请检查以下初稿中的漏洞、边界风险与遗漏，并给出具体修正建议：\n{body}")
          }
        };

        let char_count = full_prev_summary.chars().count();
        if is_external || char_count <= REVIEW_INLINE_CHAR_LIMIT {
          (format_with_body(&full_prev_summary), None, None)
        } else {
          let filename = format!("review-stage-{pos}.md");
          let attachment_note = if is_hark {
            if stage_label.as_deref() == Some("综合定稿") {
              format!(
                "请完整阅读我附带的 `{filename}` 文档（内含前期方案与修改建议），为我整理输出最终可直接落地的完整结论，请直接在回复正文完整输出内容，不要省略。"
              )
            } else {
              format!(
                "请完整阅读我附带的 `{filename}` 文档（内含待完善的方案要点），直接为我指出其中的漏洞、边界风险与遗漏并给出具体修改建议，请直接在回复正文完整输出内容，不要省略。"
              )
            }
          } else if stage_label.as_deref() == Some("综合定稿") {
            format!(
              "请完整阅读附件 `{filename}` 中的初稿与审阅意见，整合输出最终可直接落地的完整结论。"
            )
          } else {
            format!(
              "请完整阅读附件 `{filename}` 中的前期方案内容，检查其中的漏洞、边界风险与遗漏，并给出具体修正建议。"
            )
          };
          let truncated_body: String = full_prev_summary
            .chars()
            .take(REVIEW_FALLBACK_CHAR_LIMIT)
            .collect();
          let fallback_body = if char_count > REVIEW_FALLBACK_CHAR_LIMIT {
            format!("{truncated_body}\n...(后续超长内容已略)")
          } else {
            truncated_body
          };
          (
            attachment_note,
            Some(format_with_body(&fallback_body)),
            Some(GroupAttachment {
              filename,
              mime_type: "text/markdown".to_string(),
              content: full_prev_summary,
            }),
          )
        }
      };

      let reply_opt = self
        .run_group_member_turn_with_failover(
          &app,
          &group_id,
          member_key,
          msg_id,
          &user_msg_id,
          &raw_user_content,
          Some(&stage_inst),
          fallback_stage_inst.as_deref(),
          attachment.as_ref(),
          0,
          GroupAttachmentMode::Deliver,
          auto_ch.as_ref(),
          stop_version,
        )
        .await;

      if let Some((actual_key, reply_text)) = reply_opt {
        let alias = {
          let locked = self.inner.lock().await;
          Self::resolve_member_alias_locked(&locked, &actual_key)
            .unwrap_or_else(|| actual_key.uuid.chars().take(6).collect())
        };
        completed.push((alias, reply_text));
      } else {
        for (_, _, rem_msg_id, _, _) in &jobs[pos + 1..] {
          self
            .update_group_message_state(
              &app,
              &group_id,
              rem_msg_id,
              GroupReplyStatus::Error,
              None,
              Some(Some("前序评审阶段未完成，已中止后续流程".to_string())),
              true,
            )
            .await;
        }
        break;
      }
    }
  }

  #[allow(clippy::too_many_arguments)]
  fn run_group_a2a_chain(
    self: Arc<Self>,
    app: AppHandle,
    group_id: String,
    member_key: AccountKey,
    msg_id: String,
    user_msg_id: String,
    raw_user_content: String,
    hop_depth: u8,
    relay_claims: GroupA2aRelayClaims,
    stop_version: u64,
  ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    Box::pin(async move {
    if self.group_stop_requested(&group_id, stop_version) {
      return;
    }
    let stage_hint = if hop_depth > 0 {
      Some(format!("A2A 接力第 {hop_depth} 跳"))
    } else {
      None
    };
    let auto_ch = if hop_depth == 0 {
      let locked = self.inner.lock().await;
      locked
        .store
        .group_chats
        .iter()
        .find(|g| g.id == group_id)
        .and_then(|g| g.messages.iter().find(|m| m.id == msg_id))
        .and_then(|m| m.auto_routed_channel.as_deref())
        .and_then(ProviderId::parse)
    } else {
      None
    };
    let Some((actual_key, reply_text)) = self
      .run_group_member_turn_with_failover(
        &app,
        &group_id,
        &member_key,
        &msg_id,
        &user_msg_id,
        &raw_user_content,
        stage_hint.as_deref(),
        None,
        None,
        hop_depth,
        if hop_depth == 0 { GroupAttachmentMode::Deliver } else { GroupAttachmentMode::RelayNoteOnly },
        auto_ch.as_ref(),
        stop_version,
      )
      .await
    else {
      return;
    };

    if reply_text.trim().is_empty() {
      return;
    }

    let next_hops = {
      let mut locked = self.inner.lock().await;
      let Some(g_idx) = locked
        .store
        .group_chats
        .iter()
        .position(|g| g.id == group_id)
      else {
        return;
      };
      if locked.store.group_chats[g_idx].workflow_mode != GroupWorkflowMode::A2aRelay
        || hop_depth >= locked.store.group_chats[g_idx].max_relay_hops.clamp(1, 3)
      {
        return;
      }
      let eligible_members: Vec<(AccountKey, String)> = locked.store.group_chats[g_idx]
        .members
        .iter()
        .filter_map(|m| {
          if m.provider_id.is_external() {
            locked
              .store
              .external_agents
              .iter()
              .find(|e| &e.account_key() == m)
              .map(|e| (m.clone(), e.name.clone()))
          } else {
            let now = now_ms();
            locked
              .store
              .accounts
              .iter()
              .find(|a| a.provider_id == m.provider_id && a.uuid == m.uuid)
              .filter(|a| a.auth_state != AuthState::LoggedOut && a.cookie_expires_at_ms.is_none_or(|exp| exp > now))
              .filter(|a| resolve_provider(&a.provider_id).is_some_and(|s| s.info.enabled))
              .map(|a| (m.clone(), a.alias.clone()))
          }
        })
        .collect();

      let next_hop = hop_depth + 1;
      // 认领表锁内选人+认领一步完成；这里同时持有 inner 锁，认领表只在
      // 这一处上锁，不存在反序上锁的死锁路径。
      let next_targets = {
        let mut claims = relay_claims
          .lock()
          .unwrap_or_else(|err| err.into_inner());
        Self::claim_a2a_relay_targets(
          &mut claims,
          next_hop,
          &reply_text,
          &actual_key,
          &eligible_members,
          2,
        )
      };
      if next_targets.is_empty() {
        return;
      }

      let speaker_alias = Self::resolve_member_alias_locked(&locked, &actual_key)
        .unwrap_or_else(|| actual_key.uuid.chars().take(6).collect());
      let stage_label = format!("A2A 接力 #{next_hop}");

      let ts = now_ms();
      let snippet: String = reply_text.trim().chars().take(600).collect();
      let mut spawned = Vec::with_capacity(next_targets.len());
      for (offset, target_key) in next_targets.into_iter().enumerate() {
        let alias = Self::resolve_member_alias_locked(&locked, &target_key)
          .unwrap_or_else(|| target_key.uuid.chars().take(6).collect());
        let reply_msg_id = Uuid::new_v4().hyphenated().to_string();
        locked.store.group_chats[g_idx].messages.push(GroupChatMessage {
          id: reply_msg_id.clone(),
          role: "assistant".to_string(),
          sender: Some(target_key.clone()),
          sender_name: alias,
          content: String::new(),
          created_at_ms: ts + (offset as u64) + 1,
          status: GroupReplyStatus::Queued,
          targets: Vec::new(),
          error: None,
          stage_label: Some(stage_label.clone()),
          hop_depth: next_hop,
          auto_routed_channel: None,
          media: Vec::new(),
          pending_approval: None,
          updated_at_ms: ts + (offset as u64) + 1,
          reply_to_id: None,
          reply_quote: None,
          attachments: Vec::new(),
        });
        // 触发消息按目标拼：Hark（及名字带 @ 的发言者）不带名字、
        // 不提接力/协作，与互看摘录同一匿名口径；其余成员保持原样。
        let relay_prompt = if target_key.provider_id.is_hark() || speaker_alias.contains('@') {
          format!("请结合以下参考内容继续回答，并指出需要补充或修正之处：\n{snippet}")
        } else {
          format!("请接力回应上一跳「{speaker_alias}」的协作结果：\n{snippet}")
        };
        spawned.push((target_key, reply_msg_id, relay_prompt));
      }
      if save_store_atomic(&locked.store_path, &locked.store).is_err() {
        return;
      }
      let snap = Self::snapshot_from_locked(&locked);
      Some((snap, spawned, next_hop))
    };

    if let Some((snap, spawned, next_hop)) = next_hops {
      self.emit_snapshot(&app, &snap);
      for (target_key, new_msg_id, relay_prompt) in spawned {
        let mgr = Arc::clone(&self);
        let app_h = app.clone();
        let gid = group_id.clone();
        let uid = user_msg_id.clone();
        tauri::async_runtime::spawn(mgr.run_group_a2a_chain(
          app_h,
          gid,
          target_key,
          new_msg_id,
          uid,
          relay_prompt,
          next_hop,
          Arc::clone(&relay_claims),
          stop_version,
        ));
      }
    }
    })
  }
}

#[cfg(desktop)]
struct DesktopProbeResult {
  is_auth: bool,
  logged_out: bool,
  stale_session: bool,
  page_error: String,
  page_diag: String,
  typed: String,
  email: String,
  display_name: String,
  avatar: String,
  quota_text: String,
  quota_pct: Option<u8>,
  quota_detail: Option<QuotaDetail>,
  pending_hotkey: Option<u8>,
  /// 页面状态观测 drain（不可信，page_obs 白名单校验后才落盘）。
  obs: Option<serde_json::Value>,
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::storage::save_store_atomic;

  fn make_test_account(provider_id: ProviderId, uuid: &str, alias: &str) -> AccountRecord {
    AccountRecord {
      provider_id,
      uuid: uuid.to_string(),
      alias: alias.to_string(),
      created_at_ms: 1,
      auto_alias: false,
      proxy_url: None,
      proxy_pool_id: None,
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
      quota_text: None,
      quota_percent: None,
      quota_detail: None,
      auth_state: AuthState::Unknown,
      cookie_expires_at_ms: None,
      cookie_session_only: false,
      lightweight_chat: false,
      gemini_web_experiment: None,
      gemini_web_experiment_updated_at_ms: 0,
      auth_updated_at_ms: 0,
    }
  }

  #[tokio::test]
  async fn reorder_accounts_updates_only_target_provider_and_validates() {
    let temp_dir = std::env::temp_dir().join(format!("maam-reorder-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let m1 = "00000000-0000-4000-8000-000000000001";
    let h1 = "00000000-0000-4000-8000-000000000002";
    let m2 = "00000000-0000-4000-8000-000000000003";
    let m3 = "00000000-0000-4000-8000-000000000004";
    let h2 = "00000000-0000-4000-8000-000000000005";

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![
        make_test_account(ProviderId::muse(), m1, "m1"),
        make_test_account(ProviderId::hark(), h1, "h1"),
        make_test_account(ProviderId::muse(), m2, "m2"),
        make_test_account(ProviderId::muse(), m3, "m3"),
        make_test_account(ProviderId::hark(), h2, "h2"),
      ],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: Vec::new(),
      external_agents: Vec::new(),
      direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      proxy_node_health: Vec::new(),
      deleted_proxy_pool_tombstones: Vec::new(),
      deleted_group_tombstones: Vec::new(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());
    let snap = mgr
      .reorder_accounts("muse", vec![m3.to_string(), m1.to_string(), m2.to_string()])
      .await
      .unwrap();
    let aliases: Vec<&str> = snap.accounts.iter().map(|a| a.alias.as_str()).collect();
    assert_eq!(aliases, vec!["m3", "h1", "m1", "m2", "h2"]);

    let reloaded = SessionManager::new(temp_dir.clone()).get_snapshot().await;
    let reloaded_aliases: Vec<&str> = reloaded.accounts.iter().map(|a| a.alias.as_str()).collect();
    assert_eq!(reloaded_aliases, vec!["m3", "h1", "m1", "m2", "h2"]);

    assert!(mgr
      .reorder_accounts("muse", vec![m1.to_string(), m2.to_string()])
      .await
      .is_err());
    assert!(mgr
      .reorder_accounts("muse", vec![m1.to_string(), m1.to_string(), m3.to_string()])
      .await
      .is_err());
    assert!(mgr
      .reorder_accounts("muse", vec![m1.to_string(), h1.to_string(), m3.to_string()])
      .await
      .is_err());

    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn gemini_web_experiment_stage_predicate() {
    let mut acc = make_test_account(
      ProviderId::gemini(),
      "00000000-0000-4000-8000-000000000091",
      "g1",
    );
    acc.lightweight_chat = true;
    acc.auth_state = AuthState::Authenticated;
    // 默认关：原生协议舞台。
    assert!(SessionManager::uses_native_direct_stage(&acc));
    assert!(!SessionManager::gemini_web_experiment_active(&acc));
    // 开启且已登录（桌面）：网页舞台，协议不变量不变。
    acc.gemini_web_experiment = Some(true);
    #[cfg(desktop)]
    {
      assert!(SessionManager::gemini_web_experiment_active(&acc));
      assert!(!SessionManager::uses_native_direct_stage(&acc));
    }
    assert!(acc.lightweight_chat);
    // 未登录回落原生登录卡，偏好保留。
    acc.auth_state = AuthState::LoggedOut;
    assert!(!SessionManager::gemini_web_experiment_active(&acc));
    assert!(SessionManager::uses_native_direct_stage(&acc));
    // 显式关闭同样回原生。
    acc.auth_state = AuthState::Authenticated;
    acc.gemini_web_experiment = Some(false);
    assert!(SessionManager::uses_native_direct_stage(&acc));
  }

  #[test]
  fn builtin_provider_navigation_policy() {
    let muse = resolve_provider(&ProviderId::muse()).unwrap();
    let google_oauth = Url::parse("https://accounts.google.com/o/oauth2/v2/auth").unwrap();
    assert_eq!(
      classify_top_level_url(&muse, &google_oauth, false),
      NavigationDecision::ExternalGoogleOAuth
    );
    let http_url = Url::parse("http://muse.ai/").unwrap();
    assert_eq!(
      classify_top_level_url(&muse, &http_url, false),
      NavigationDecision::Deny
    );
    let blob_null = Url::parse("blob:null/12345678-90ab-cdef-1234-567890abcdef").unwrap();
    assert_eq!(
      classify_top_level_url(&muse, &blob_null, false),
      NavigationDecision::AllowBlank
    );
    let space_asset = Url::parse("https://x.s.metaaiusercontent.com/a").unwrap();
    assert_eq!(
      classify_top_level_url(&muse, &space_asset, false),
      NavigationDecision::AllowHttps
    );
    let space_worker = Url::parse("https://app.meta-agents-apps.workers.dev/").unwrap();
    assert_eq!(
      classify_top_level_url(&muse, &space_worker, false),
      NavigationDecision::AllowHttps
    );
  }

  #[tokio::test]
  async fn group_chat_eligibility_and_member_validation() {
    let temp_dir = std::env::temp_dir().join(format!("maam-group-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let valid_uuid = "00000000-0000-4000-8000-000000000101";
    let expired_uuid = "00000000-0000-4000-8000-000000000102";
    let logged_out_uuid = "00000000-0000-4000-8000-000000000103";

    let mut valid_acc = make_test_account(ProviderId::muse(), valid_uuid, "Muse1");
    valid_acc.auth_state = AuthState::Authenticated;
    valid_acc.cookie_expires_at_ms = Some(now_ms() + 86_400_000);

    let mut expired_acc = make_test_account(ProviderId::hark(), expired_uuid, "HarkExpired");
    expired_acc.auth_state = AuthState::Authenticated;
    expired_acc.cookie_expires_at_ms = Some(1_000);

    let mut logged_out_acc = make_test_account(ProviderId::muse(), logged_out_uuid, "Out");
    logged_out_acc.auth_state = AuthState::LoggedOut;

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![valid_acc.clone(), expired_acc.clone(), logged_out_acc.clone()],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: Vec::new(),
      external_agents: Vec::new(),
      direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      proxy_node_health: Vec::new(),
      deleted_proxy_pool_tombstones: Vec::new(),
      deleted_group_tombstones: Vec::new(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());
    let locked = mgr.inner.lock().await;
    let valid_key = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: valid_uuid.to_string(),
    };
    let expired_key = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: expired_uuid.to_string(),
    };
    let out_key = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: logged_out_uuid.to_string(),
    };

    let deduped = SessionManager::normalize_group_members(
      &locked,
      vec![valid_key.clone(), valid_key.clone()],
      None,
    )
    .unwrap();
    assert_eq!(deduped, vec![valid_key]);
    assert!(SessionManager::normalize_group_members(&locked, vec![expired_key], None).is_err());
    assert!(SessionManager::normalize_group_members(&locked, vec![out_key], None).is_err());
    assert!(SessionManager::normalize_group_members(&locked, vec![], None).is_err());

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn parse_at_mentions_resolves_order_longest_match_and_all() {
    let k1 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000001".to_string(),
    };
    let k2 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000002".to_string(),
    };
    let k3 = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: "00000000-0000-4000-8000-000000000003".to_string(),
    };
    let members = vec![
      (k1.clone(), "m1".to_string()),
      (k2.clone(), "m10".to_string()),
      (k3.clone(), "小脑袋".to_string()),
    ];

    assert_eq!(
      SessionManager::parse_at_mentions("test @m10 请和 @小脑袋帮我看看 @m1 @m10", &members),
      (false, vec![k2.clone(), k3.clone(), k1.clone()])
    );
    assert_eq!(
      SessionManager::parse_at_mentions("email test@m1.com 不应触发", &members),
      (false, vec![])
    );
    assert_eq!(
      SessionManager::parse_at_mentions("请 @全体成员 给出结论", &members),
      (true, vec![])
    );
    assert_eq!(
      SessionManager::parse_at_mentions("@all 总结", &members),
      (true, vec![])
    );

    let dup_muse = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000004".to_string(),
    };
    let dup_hark = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: "00000000-0000-4000-8000-000000000005".to_string(),
    };
    let dup_members = vec![
      (dup_muse.clone(), "same@gmail.com".to_string()),
      (dup_hark.clone(), "same@gmail.com".to_string()),
    ];
    assert_eq!(
      SessionManager::parse_at_mentions("@same@gmail.com(Hark) 你好", &dup_members),
      (false, vec![dup_hark.clone()])
    );
    assert_eq!(
      SessionManager::strip_routing_mentions("@same@gmail.com(Hark) 你好", &dup_members),
      "你好"
    );
  }

  #[cfg(desktop)]
  #[tokio::test]
  async fn group_turn_prompt_differential_sync_relay_and_rename() {
    let temp_dir = std::env::temp_dir().join(format!("maam-group-prompt-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let u1 = "00000000-0000-4000-8000-000000000201";
    let u2 = "00000000-0000-4000-8000-000000000202";
    let u_removed = "00000000-0000-4000-8000-000000000203";

    let mut a1 = make_test_account(ProviderId::muse(), u1, "架构师-小明");
    a1.auth_state = AuthState::Authenticated;
    let mut a2 = make_test_account(ProviderId::hark(), u2, "代码审查-小红");
    a2.auth_state = AuthState::Authenticated;

    let k1 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: u1.to_string(),
    };
    let k2 = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: u2.to_string(),
    };
    let k_removed = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: u_removed.to_string(),
    };

    let group_id = "grp-prompt-1".to_string();
    let group = GroupChatRecord {
      id: group_id.clone(),
      name: "架构评审群".to_string(),
      members: vec![k1.clone(), k2.clone()],
      created_at_ms: 100,
      shared_context: "核心约束：低内存，禁止写注释".to_string(),
      shared_skills: vec![
        GroupSharedSkill {
          id: "sk1".to_string(),
          name: "简洁输出".to_string(),
          description: String::new(),
          content: "只输出结论与风险".to_string(),
          enabled: true,
        },
        GroupSharedSkill {
          id: "sk2".to_string(),
          name: "已禁用".to_string(),
          description: String::new(),
          content: "不应注入此条技能".to_string(),
          enabled: false,
        },
      ],
      member_roles: vec![GroupMemberRole {
        member: k2.clone(),
        role: "审查并发与边界条件".to_string(),
      }],
      workflow_mode: GroupWorkflowMode::Parallel,
      max_relay_hops: 2,
      thread_bindings: Vec::new(),
      metadata_updated_at_ms: 0,
      messages_cleared_at_ms: 0,
      messages: vec![
        GroupChatMessage {
          id: "msg-old-removed".to_string(),
          role: "assistant".to_string(),
          sender: Some(k_removed),
          sender_name: "离职成员-旧名".to_string(),
          content: "历史保留正文内容".to_string(),
          created_at_ms: 90,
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
        },
        GroupChatMessage {
          id: "msg-u-1".to_string(),
          role: "user".to_string(),
          sender: None,
          sender_name: "我".to_string(),
          content: "@架构师-小明 @代码审查-小红 请评审".to_string(),
          created_at_ms: 100,
          status: GroupReplyStatus::Done,
          targets: vec![k1.clone(), k2.clone()],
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
        },
        GroupChatMessage {
          id: "msg-a-1".to_string(),
          role: "assistant".to_string(),
          sender: Some(k1.clone()),
          sender_name: "架构师-小明".to_string(),
          content: "建议保持上限 2 并发以控制内存".to_string(),
          created_at_ms: 101,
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
        },
        GroupChatMessage {
          id: "msg-a-2".to_string(),
          role: "assistant".to_string(),
          sender: Some(k2.clone()),
          sender_name: "代码审查-小红".to_string(),
          content: String::new(),
          created_at_ms: 102,
          status: GroupReplyStatus::Queued,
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
        },
      ],
      mutual_view_enabled: true,
      member_deliveries: Vec::new(),
    };

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![a1, a2],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: vec![group],
      external_agents: Vec::new(),
      direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      proxy_node_health: Vec::new(),
      deleted_proxy_pool_tombstones: Vec::new(),
      deleted_group_tombstones: Vec::new(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());

    let (_, _, p1, fp1, delivery1) = mgr
      .build_turn_prompt_for_member(
        &group_id,
        &k2,
        11,
        "msg-a-2",
        "msg-u-1",
        "@架构师-小明 @代码审查-小红 请评审",
        None,
        0,
      )
      .await
      .unwrap();
    assert!(p1.contains("请侧重从「审查并发与边界条件」视角回答。"));
    assert!(p1.contains("参考背景：\n核心约束：低内存，禁止写注释"));
    assert!(p1.contains("回答要求：\n- 《简洁输出》：只输出结论与风险"));
    assert!(!p1.contains("不应注入此条技能"));
    // 一期互看：并行也带上文，但素面格式、Hark 匿名，且同轮其他
    // 成员已答完的回复（msg-a-1）不许漏进来——同轮互看不存在。
    assert!(!p1.contains("[上文纪要]"));
    assert!(p1.contains("上文纪要：\n- 已知参考: 历史保留正文内容"));
    assert!(!p1.contains("建议保持上限 2 并发"));
    assert!(!p1.contains("离职成员-旧名"));
    assert!(p1.contains("问题：\n请评审"));
    assert!(!p1.contains("@架构师-小明"));
    assert!(!p1.contains("协同"));
    assert!(!p1.contains("分工"));

    let email_members = vec![
      (k1.clone(), "alice@example.com".to_string()),
      (k2.clone(), "bob@example.com".to_string()),
    ];
    let stripped = SessionManager::strip_routing_mentions(
      "@alice@example.com @bob@example.com 帮我分析一下市面上有哪些渠道可以免费试用该模型",
      &email_members,
    );
    assert_eq!(stripped, "帮我分析一下市面上有哪些渠道可以免费试用该模型");
    assert_eq!(SessionManager::sanitize_history_assistant_text("仍在发送中\n空闲中"), None);
    assert_eq!(
      SessionManager::sanitize_history_assistant_text("我不和其他账号的助手一起协作分工，但直接找我能查资料"),
      Some("直接找我能查资料".to_string())
    );

    {
      let mut locked = mgr.inner.lock().await;
      locked
        .group_context_synced
        .insert((group_id.clone(), k2.clone()), (11, fp1));
    }
    // 模拟回合成功才记投递；记完同一份近况不再重复注入。
    mgr.record_group_delivery(&group_id, &k2, &delivery1).await;
    let (_, _, p2, fp2, _) = mgr
      .build_turn_prompt_for_member(&group_id, &k2, 11, "msg-a-2", "msg-u-1", "继续确认", None, 0)
      .await
      .unwrap();
    assert_eq!(fp1, fp2);
    assert_eq!(p2, "继续确认");

    let (_, _, p3, _, _) = mgr
      .build_turn_prompt_for_member(&group_id, &k2, 22, "msg-a-2", "msg-u-1", "重连后继续", None, 0)
      .await
      .unwrap();
    assert!(p3.contains("参考背景：\n核心约束：低内存，禁止写注释"));

    let new_skill = vec![GroupSharedSkill {
      id: "sk1".to_string(),
      name: "简洁输出".to_string(),
      description: String::new(),
      content: "只输出结论与风险".to_string(),
      enabled: true,
    }];
    let new_roles = vec![GroupMemberRole {
      member: k2.clone(),
      role: "审查并发与边界条件".to_string(),
    }];
    mgr
      .update_group_knowledge(
        group_id.clone(),
        "新上下文：已通过压力测试".to_string(),
        new_skill,
        new_roles,
      )
      .await
      .unwrap();
    let (_, _, p4, _, _) = mgr
      .build_turn_prompt_for_member(&group_id, &k2, 11, "msg-a-2", "msg-u-1", "检查新上下文", None, 0)
      .await
      .unwrap();
    assert!(p4.contains("参考背景：\n新上下文：已通过压力测试"));

    {
      let mut locked = mgr.inner.lock().await;
      locked.store.accounts[0].alias = "资深架构-大明".to_string();
    }
    let (_, _, p5, _, _) = mgr
      .build_turn_prompt_for_member(
        &group_id,
        &k2,
        11,
        "msg-a-2",
        "msg-u-1",
        "复核备注同步",
        Some("请做交叉评审"),
        0,
      )
      .await
      .unwrap();
    assert!(p5.contains("[阶段要求]\n请做交叉评审"));
    assert!(p5.contains("[背景资料]\n新上下文：已通过压力测试"));
    assert!(p5.contains("- 已知参考: 建议保持上限 2 并发以控制内存"));
    // 历史保留正文上一轮已投递过，增量化后不再全量重灌。
    assert!(!p5.contains("历史保留正文内容"));
    assert!(!p5.contains("资深架构-大明"));

    let (_, _, p5_muse, _, _) = mgr
      .build_turn_prompt_for_member(
        &group_id,
        &k1,
        11,
        "msg-a-2",
        "msg-u-1",
        "复核备注同步",
        Some("请做交叉评审"),
        0,
      )
      .await
      .unwrap();
    // 自己的回复已在自己会话里，不回灌；他人的带现名/旧名，
    // 没投递过的用户提问也补上。
    assert!(!p5_muse.contains("建议保持上限 2 并发"));
    assert!(p5_muse.contains("- 参考（离职成员-旧名）: 历史保留正文内容"));
    assert!(p5_muse.contains("- 提问: 请评审"));

    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[tokio::test]
  async fn group_mutual_view_quote_mention_switch_and_mode_semantics() {
    let temp_dir = std::env::temp_dir().join(format!("maam-group-mutual-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());
    let ka = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000501".to_string(),
    };
    let kb = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: "00000000-0000-4000-8000-000000000502".to_string(),
    };
    let kc = AccountKey {
      provider_id: ProviderId::today(),
      uuid: "00000000-0000-4000-8000-000000000503".to_string(),
    };
    fn m(
      id: &str,
      role: &str,
      sender: Option<AccountKey>,
      name: &str,
      content: String,
      status: GroupReplyStatus,
    ) -> GroupChatMessage {
      GroupChatMessage {
        id: id.to_string(),
        role: role.to_string(),
        sender,
        sender_name: name.to_string(),
        content,
        created_at_ms: 0,
        status,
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
    let done = GroupReplyStatus::Done;
    let b_reply = m(
      "a0",
      "assistant",
      Some(kb.clone()),
      "阿乙",
      format!("乙开头{}乙结尾", "详".repeat(2000)),
      done,
    );
    let mut u1 = m("u1", "user", None, "我", "阿乙 说的对吗".to_string(), done);
    u1.reply_to_id = Some("a0".to_string());
    u1.reply_quote = Some(crate::group_context::make_reply_quote(&b_reply));
    let mut backlog: Vec<GroupChatMessage> = (0..10)
      .map(|i| {
        m(
          &format!("b{i}"),
          "assistant",
          Some(kb.clone()),
          "阿乙",
          format!("积压第{i}条"),
          done,
        )
      })
      .collect();
    backlog.push(m("bu", "user", None, "我", "新问题".to_string(), done));
    backlog.push(m(
      "br",
      "assistant",
      Some(ka.clone()),
      "阿甲",
      String::new(),
      GroupReplyStatus::Queued,
    ));
    let mk_group = |id: &str, messages: Vec<GroupChatMessage>| GroupChatRecord {
      id: id.to_string(),
      name: "群".to_string(),
      members: vec![ka.clone(), kb.clone(), kc.clone()],
      created_at_ms: 0,
      messages,
      shared_context: String::new(),
      shared_skills: Vec::new(),
      member_roles: Vec::new(),
      workflow_mode: GroupWorkflowMode::Parallel,
      max_relay_hops: 2,
      thread_bindings: Vec::new(),
      metadata_updated_at_ms: 0,
      messages_cleared_at_ms: 0,
      mutual_view_enabled: true,
      member_deliveries: Vec::new(),
    };
    {
      let mut locked = mgr.inner.lock().await;
      for (k, alias) in [(&ka, "阿甲"), (&kb, "阿乙"), (&kc, "阿丙")] {
        let mut acc = make_test_account(k.provider_id.clone(), &k.uuid, alias);
        acc.auth_state = AuthState::Authenticated;
        locked.store.accounts.push(acc);
      }
      locked.store.group_chats.push(mk_group(
        "g1",
        vec![
          m("u0", "user", None, "我", "第一问".to_string(), done),
          b_reply,
          m("a0b", "assistant", Some(ka.clone()), "阿甲", "甲的结论".to_string(), done),
          u1,
          m("r1", "assistant", Some(ka.clone()), "阿甲", String::new(), GroupReplyStatus::Queued),
        ],
      ));
      locked.store.group_chats.push(mk_group("g2", backlog));
    }

    // 积压：最近 6 条 + 明确注明跳过 4 条，成功记账包含被跳过的。
    let (_, _, pb, _, ids_b) = mgr
      .build_turn_prompt_for_member("g2", &ka, 1, "br", "bu", "新问题", None, 0)
      .await
      .unwrap();
    assert!(pb.contains("另有 4 条更早的提问/回复已省略"));
    assert!(pb.contains("积压第9条") && !pb.contains("积压第0条"));
    assert!(ids_b.contains(&"b0".to_string()) && ids_b.contains(&"bu".to_string()));

    // 引用轮（有会话成员）：泛互看整轮推迟不标记，引用与点名摘录照给，
    // 长文头尾都在。
    let (_, _, p, _, ids) = mgr
      .build_turn_prompt_for_member("g1", &ka, 1, "r1", "u1", "阿乙 说的对吗", None, 0)
      .await
      .unwrap();
    assert!(p.contains("引用的一段内容（「阿乙」此前的一段回复）"));
    assert!(p.contains("「阿乙」最近的回复摘录"));
    assert!(p.contains("乙开头") && p.contains("乙结尾"));
    assert!(!p.contains("第一问"));
    assert!(!ids.contains(&"u0".to_string()));
    assert!(ids.contains(&"a0".to_string()) && ids.contains(&"u1".to_string()));

    // Today 无持久投递：引用轮仍重灌最近几条，记账恒空。
    let (_, _, pt, _, ids_t) = mgr
      .build_turn_prompt_for_member("g1", &kc, 1, "r1", "u1", "阿乙 说的对吗", None, 0)
      .await
      .unwrap();
    assert!(pt.contains("第一问") && pt.contains("引用的一段内容"));
    assert!(ids_t.is_empty());

    // 去掉引用：泛互看回来，点名那条不重复出现在纪要里。
    {
      let mut locked = mgr.inner.lock().await;
      let g = &mut locked.store.group_chats[0];
      let u = g.messages.iter_mut().find(|x| x.id == "u1").unwrap();
      u.reply_to_id = None;
      u.reply_quote = None;
    }
    let (_, _, p2, _, _) = mgr
      .build_turn_prompt_for_member("g1", &ka, 1, "r1", "u1", "阿乙 说的对吗", None, 0)
      .await
      .unwrap();
    assert!(p2.contains("- 提问: 第一问"));
    assert_eq!(p2.matches("乙开头").count(), 1);

    // 关掉互看：泛互看与点名都没了，引用是用户当次动作、照常注入。
    {
      let mut locked = mgr.inner.lock().await;
      let g = &mut locked.store.group_chats[0];
      g.mutual_view_enabled = false;
      let quote = crate::group_context::make_reply_quote(&g.messages[1].clone());
      let u = g.messages.iter_mut().find(|x| x.id == "u1").unwrap();
      u.reply_to_id = Some("a0".to_string());
      u.reply_quote = Some(quote);
    }
    let (_, _, p3, _, _) = mgr
      .build_turn_prompt_for_member("g1", &ka, 1, "r1", "u1", "阿乙 说的对吗", None, 0)
      .await
      .unwrap();
    assert!(!p3.contains("第一问") && !p3.contains("最近的回复摘录"));
    assert!(p3.contains("引用的一段内容"));

    // 评审前稿在阶段要求里、A2A 触发消息在接力正文里：就算集合
    // 全投递过、开关关着，也不会被吞。
    {
      let mut locked = mgr.inner.lock().await;
      locked.store.group_chats[0].workflow_mode = GroupWorkflowMode::Review;
    }
    let (_, _, p4, _, _) = mgr
      .build_turn_prompt_for_member("g1", &ka, 1, "r1", "u1", "评审", Some("前稿XYZ请检查"), 0)
      .await
      .unwrap();
    assert!(p4.contains("前稿XYZ请检查"));
    {
      let mut locked = mgr.inner.lock().await;
      locked.store.group_chats[0].workflow_mode = GroupWorkflowMode::A2aRelay;
    }
    let (_, _, p5, _, ids5) = mgr
      .build_turn_prompt_for_member_with_mode(
        "g1",
        &ka,
        1,
        "r1",
        "u1",
        "请接力回应：触发内容XYZ",
        Some("A2A 接力第 1 跳"),
        1,
        GroupAttachmentMode::RelayNoteOnly,
      )
      .await
      .unwrap();
    assert!(p5.contains("触发内容XYZ"));
    // 接力跳没看过原问题正文，不把原问题记成已投递。
    assert!(!ids5.contains(&"u1".to_string()));

    // 二期附件说明：协议成员真送口径、Today 明说没看到、接力跳
    // 不重传、历史摘录与引用都标注文件内容不在里面。永不含本机路径。
    {
      let mut locked = mgr.inner.lock().await;
      let g = &mut locked.store.group_chats[0];
      g.workflow_mode = GroupWorkflowMode::Parallel;
      g.mutual_view_enabled = true;
      let meta = |id: &str, name: &str| crate::storage::GroupUserAttachment {
        id: id.to_string(),
        name: name.to_string(),
        mime_type: "application/octet-stream".to_string(),
        size: 10,
      };
      g.messages[0].attachments = vec![meta(
        "00000000-0000-4000-8000-0000000000a0",
        "旧表.xlsx",
      )];
      let quoted = crate::group_context::make_reply_quote(&g.messages[0].clone());
      let u = g.messages.iter_mut().find(|x| x.id == "u1").unwrap();
      u.reply_to_id = Some("u0".to_string());
      u.reply_quote = Some(quoted);
      u.attachments = vec![meta(
        "00000000-0000-4000-8000-0000000000a1",
        "数据.xlsx",
      )];
    }
    let (_, _, pa, _, ids_a) = mgr
      .build_turn_prompt_for_member("g1", &ka, 1, "r1", "u1", "看数据", None, 0)
      .await
      .unwrap();
    assert!(pa.contains("我随这条消息附了文件：「数据.xlsx」"));
    assert!(pa.contains("文件未随引用附上"));
    assert!(ids_a.contains(&"u1".to_string()));
    let (_, _, pt2, _, _) = mgr
      .build_turn_prompt_for_member("g1", &kc, 1, "r1", "u1", "看数据", None, 0)
      .await
      .unwrap();
    assert!(pt2.contains("无法把文件本体发给你") && pt2.contains("不要假装看过文件"));
    assert!(pt2.contains("此摘录未含文件内容"));
    let (_, _, pr, _, _) = mgr
      .build_turn_prompt_for_member_with_mode(
        "g1",
        &ka,
        1,
        "r1",
        "u1",
        "请接力回应",
        Some("A2A 接力第 1 跳"),
        1,
        GroupAttachmentMode::RelayNoteOnly,
      )
      .await
      .unwrap();
    assert!(pr.contains("没有重新附上文件本体"));
    for prompt in [&pa, &pt2, &pr] {
      assert!(!prompt.contains("media_cache") && !prompt.contains("00000000-0000-4000"));
    }

    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[cfg(desktop)]
  #[tokio::test]
  async fn hybrid_external_agents_a2a_anti_loop_and_thread_bindings() {
    let temp_dir = std::env::temp_dir().join(format!("maam-hybrid-group-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());

    let api_snap = mgr
      .upsert_external_agent(
        None,
        ExternalAgentKind::OpenaiApi,
        "DeepSeek-API".to_string(),
        "https://api.deepseek.com/v1".to_string(),
        "sk-demo".to_string(),
        "deepseek-chat".to_string(),
        String::new(),
        vec![],
        None,
      )
      .await
      .expect("create api agent");
    assert_eq!(api_snap.external_agents.len(), 1);
    let api_key = api_snap.external_agents[0].account_key();

    let cli_snap = mgr
      .upsert_external_agent(
        None,
        ExternalAgentKind::LocalCli,
        "ClaudeCLI".to_string(),
        String::new(),
        String::new(),
        String::new(),
        "claude".to_string(),
        vec!["-p".to_string()],
        None,
      )
      .await
      .expect("create cli agent");
    assert_eq!(cli_snap.external_agents.len(), 2);
    let cli_key = cli_snap.external_agents[1].account_key();

    let k3 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000333".to_string(),
    };
    let members = vec![
      (api_key.clone(), "DeepSeek-API".to_string()),
      (cli_key.clone(), "ClaudeCLI".to_string()),
      (k3.clone(), "Muse-C".to_string()),
    ];
    let picked = SessionManager::select_a2a_relay_targets(
      "我先给出初稿，请 @DeepSeek-API 自查无意义，请 @ClaudeCLI 复核，也可问 @Muse-C",
      &api_key,
      &members,
      &[api_key.clone()],
      2,
    );
    assert_eq!(picked, vec![cli_key.clone(), k3.clone()]);

    // 本跳已被其他链认领的成员不再重复触发；跨跳可再次 @ 见
    // a2a_relay_claims_allow_revisit_across_hops_but_not_within_hop。
    let claimed_blocked = SessionManager::select_a2a_relay_targets(
      "再交回 @DeepSeek-API 或 @ClaudeCLI",
      &k3,
      &members,
      &[api_key.clone(), cli_key.clone(), k3.clone()],
      2,
    );
    assert!(claimed_blocked.is_empty());

    let mut acc = make_test_account(ProviderId::muse(), &k3.uuid, "Muse-C");
    acc.auth_state = AuthState::Authenticated;
    {
      let mut locked = mgr.inner.lock().await;
      locked.store.accounts.push(acc);
      locked.store.group_chats.push(GroupChatRecord {
        id: "g-hybrid-1".to_string(),
        name: "混合群".to_string(),
        members: vec![api_key.clone(), cli_key.clone(), k3.clone()],
        created_at_ms: 1,
        messages: vec![],
        shared_context: "背景约束：低功耗".to_string(),
        shared_skills: vec![],
        member_roles: vec![],
        workflow_mode: GroupWorkflowMode::A2aRelay,
        max_relay_hops: 2,
        thread_bindings: vec![GroupThreadBinding {
          member: k3.clone(),
          thread_url: "https://muse.ai/c/bound-1".to_string(),
          updated_at_ms: 1,
        }],
        metadata_updated_at_ms: 0,
        messages_cleared_at_ms: 0,
        mutual_view_enabled: true,
        member_deliveries: Vec::new(),
      });
    }

    let (sys, usr, full, _, _) = mgr
      .build_turn_prompt_for_member("g-hybrid-1", &api_key, 0, "m1", "u1", "开始评审", None, 0)
      .await
      .unwrap();
    assert!(sys.contains("[背景资料]\n背景约束：低功耗"));
    assert!(usr.contains("[接力标记说明]"));
    assert!(full.contains("ClaudeCLI"));

    let wf_snap = mgr
      .update_group_workflow("g-hybrid-1".to_string(), GroupWorkflowMode::Review, 3, None)
      .await
      .unwrap();
    assert_eq!(wf_snap.group_chats[0].workflow_mode, GroupWorkflowMode::Review);
    assert_eq!(wf_snap.group_chats[0].max_relay_hops, 3);

    let reset_snap = mgr
      .reset_group_thread_binding("g-hybrid-1".to_string(), k3.clone())
      .await
      .unwrap();
    assert!(reset_snap.group_chats[0].thread_bindings.is_empty());

    let del_snap = mgr.delete_external_agent(api_key.uuid).await.unwrap();
    assert_eq!(del_snap.external_agents.len(), 1);
    assert!(!del_snap.group_chats[0].members.iter().any(|m| m.provider_id.is_api()));

    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[tokio::test]
  async fn evaluate_account_quota_handles_muse_extra_hark_caps_and_remaining_fallback() {
    let sanitized = SessionManager::sanitize_shared_context_for_prompt(
      "核心约束：低内存\n[本轮结论汇总 · 可以帮我做什么]\n- a@gmail.com: 回复一\n- b@x.com: 回复二\n- 备注: 保留",
    );
    assert_eq!(
      sanitized,
      "核心约束：低内存\n已有结论（议题：可以帮我做什么）\n- 观点1: 回复一\n- 观点2: 回复二\n- 备注: 保留"
    );
    let mut muse_healthy = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000401",
      "Muse-Healthy",
    );
    muse_healthy.quota_detail = Some(QuotaDetail {
      plan_label: "5小时".to_string(),
      plan_value: "剩余 80%".to_string(),
      plan_subtext: None,
      plan_used_percent: Some(20),
      extra_label: None,
      extra_value: None,
      extra_subtext: None,
      extra_used_percent: None,
    });
    let eval_healthy = evaluate_account_quota(&muse_healthy);
    assert!(!eval_healthy.depleted);
    assert!(eval_healthy.sticky_ok);
    assert_eq!(eval_healthy.tier, 0);
    assert_eq!(eval_healthy.effective_used_pct, 20);

    let mut muse_using_extra = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000402",
      "Muse-Extra",
    );
    muse_using_extra.quota_detail = Some(QuotaDetail {
      plan_label: "5小时".to_string(),
      plan_value: "用尽".to_string(),
      plan_subtext: None,
      plan_used_percent: Some(100),
      extra_label: Some("额外".to_string()),
      extra_value: Some("剩余 70%".to_string()),
      extra_subtext: None,
      extra_used_percent: Some(30),
    });
    let eval_extra = evaluate_account_quota(&muse_using_extra);
    assert!(!eval_extra.depleted);
    assert_eq!(eval_extra.tier, 1);
    assert_eq!(eval_extra.effective_used_pct, 30);

    let mut hark_monthly_full = make_test_account(
      ProviderId::hark(),
      "00000000-0000-4000-8000-000000000403",
      "Hark-MonthFull",
    );
    hark_monthly_full.quota_detail = Some(QuotaDetail {
      plan_label: "每日".to_string(),
      plan_value: "剩余 90%".to_string(),
      plan_subtext: None,
      plan_used_percent: Some(10),
      extra_label: Some("月上限".to_string()),
      extra_value: Some("已满".to_string()),
      extra_subtext: None,
      extra_used_percent: Some(100),
    });
    let eval_hark = evaluate_account_quota(&hark_monthly_full);
    assert!(eval_hark.depleted);
    assert!(!eval_hark.sticky_ok);

    let mut rem_fallback = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000404",
      "Muse-RemFallback",
    );
    rem_fallback.quota_percent = Some(10);
    let eval_rem = evaluate_account_quota(&rem_fallback);
    assert!(!eval_rem.depleted);
    assert!(!eval_rem.sticky_ok);
    assert_eq!(eval_rem.effective_used_pct, 90);
    assert_eq!(eval_rem.tier, 1);
  }

  #[tokio::test]
  async fn auto_channel_routing_sticky_quota_switch_cooldown_and_failover() {
    let temp_dir = std::env::temp_dir().join(format!("maam-auto-route-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());

    let k1 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000501".to_string(),
    };
    let k2 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000502".to_string(),
    };
    let k3 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000503".to_string(),
    };

    let mut a1 = make_test_account(ProviderId::muse(), &k1.uuid, "Muse-1");
    a1.auth_state = AuthState::Authenticated;
    a1.quota_percent = Some(60); // 40% used
    let mut a2 = make_test_account(ProviderId::muse(), &k2.uuid, "Muse-2");
    a2.auth_state = AuthState::Authenticated;
    a2.quota_percent = Some(90); // 10% used (highest remaining)
    let mut a3 = make_test_account(ProviderId::muse(), &k3.uuid, "Muse-3");
    a3.auth_state = AuthState::Authenticated;
    a3.quota_percent = Some(0); // depleted

    let mut locked = mgr.inner.lock().await;
    locked.store.accounts = vec![a1, a2, a3];
    locked.store.group_chats.push(GroupChatRecord {
      id: "g-auto-1".to_string(),
      name: "自动轮换群".to_string(),
      members: vec![k1.clone(), k2.clone(), k3.clone()],
      created_at_ms: 1,
      messages: Vec::new(),
      shared_context: String::new(),
      shared_skills: Vec::new(),
      member_roles: Vec::new(),
      workflow_mode: GroupWorkflowMode::Parallel,
      max_relay_hops: 2,
      thread_bindings: Vec::new(),
      metadata_updated_at_ms: 0,
      messages_cleared_at_ms: 0,
      mutual_view_enabled: true,
      member_deliveries: Vec::new(),
    });
    let eligible = SessionManager::collect_group_eligible_members_locked(&locked, 0);

    // 首次选择剩余额度最高的 Muse-2
    let (picked1, _) = SessionManager::select_auto_channel_account_locked(
      &locked,
      "g-auto-1",
      &ProviderId::muse(),
      &eligible,
      &[],
      1_000,
    )
    .unwrap();
    assert_eq!(picked1, k2);

    // 粘性复用：即使 Muse-2 用量涨到 70%（仍 <85%），且 Muse-1 更空闲，仍继续粘性复用 Muse-2
    locked
      .group_channel_last_account
      .insert(("g-auto-1".to_string(), ProviderId::muse()), k2.clone());
    locked.store.accounts[1].quota_percent = Some(30); // 70% used
    let (picked_sticky, _) = SessionManager::select_auto_channel_account_locked(
      &locked,
      "g-auto-1",
      &ProviderId::muse(),
      &eligible,
      &[],
      2_000,
    )
    .unwrap();
    assert_eq!(picked_sticky, k2);

    // 阈值切换：Muse-2 用量 >=85% 后自动切换到剩余最多的 Muse-1
    locked.store.accounts[1].quota_percent = Some(10); // 90% used
    let (picked_switch, _) = SessionManager::select_auto_channel_account_locked(
      &locked,
      "g-auto-1",
      &ProviderId::muse(),
      &eligible,
      &[],
      3_000,
    )
    .unwrap();
    assert_eq!(picked_switch, k1);

    // 冷却与故障转移排除：Muse-1 进入冷却后，即使 Muse-2 偏低也优先于冷却中的 Muse-1；且耗尽的 Muse-3 不会被选到
    locked
      .account_cooldown_until_ms
      .insert(k1.clone(), 50_000);
    let (picked_cooldown_avoid, _) = SessionManager::select_auto_channel_account_locked(
      &locked,
      "g-auto-1",
      &ProviderId::muse(),
      &eligible,
      &[],
      4_000,
    )
    .unwrap();
    assert_eq!(picked_cooldown_avoid, k2);

    // 仅剩耗尽账号时返回清晰错误
    let err = SessionManager::select_auto_channel_account_locked(
      &locked,
      "g-auto-1",
      &ProviderId::muse(),
      &eligible,
      &[k1, k2],
      5_000,
    )
    .unwrap_err();
    assert!(err.contains("耗尽") || err.contains("待授权"));

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[tokio::test]
  async fn resolve_group_dispatch_targets_enforces_same_channel_mutual_exclusion() {
    let temp_dir = std::env::temp_dir().join(format!("maam-auto-mutex-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());

    let m1 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000601".to_string(),
    };
    let m2 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000602".to_string(),
    };
    let h1 = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: "00000000-0000-4000-8000-000000000603".to_string(),
    };
    let h2 = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: "00000000-0000-4000-8000-000000000604".to_string(),
    };

    let mut am1 = make_test_account(ProviderId::muse(), &m1.uuid, "Muse1");
    am1.auth_state = AuthState::Authenticated;
    am1.quota_percent = Some(50);
    let mut am2 = make_test_account(ProviderId::muse(), &m2.uuid, "Muse2");
    am2.auth_state = AuthState::Authenticated;
    am2.quota_percent = Some(90);
    let mut ah1 = make_test_account(ProviderId::hark(), &h1.uuid, "Hark1");
    ah1.auth_state = AuthState::Authenticated;
    ah1.quota_percent = Some(20);
    let mut ah2 = make_test_account(ProviderId::hark(), &h2.uuid, "Hark2");
    ah2.auth_state = AuthState::Authenticated;
    ah2.quota_percent = Some(80);

    let mut locked = mgr.inner.lock().await;
    locked.store.accounts = vec![am1, am2, ah1, ah2];
    locked.store.group_chats.push(GroupChatRecord {
      id: "g-mutex-1".to_string(),
      name: "互斥测试群".to_string(),
      members: vec![m1.clone(), m2.clone(), h1.clone(), h2.clone()],
      created_at_ms: 1,
      messages: Vec::new(),
      shared_context: String::new(),
      shared_skills: Vec::new(),
      member_roles: Vec::new(),
      workflow_mode: GroupWorkflowMode::Parallel,
      max_relay_hops: 2,
      thread_bindings: Vec::new(),
      metadata_updated_at_ms: 0,
      messages_cleared_at_ms: 0,
      mutual_view_enabled: true,
      member_deliveries: Vec::new(),
    });
    let eligible = SessionManager::collect_group_eligible_members_locked(&locked, 0);

    // 显式点名 @Muse1 + 同时传 auto_channels=["muse", "hark"]：
    // Muse 渠道与 @Muse1 互斥被过滤；跨渠道的 Hark 自动按最高剩余额度选中 Hark2
    let routed = SessionManager::resolve_group_dispatch_targets_locked(
      &mut locked,
      "g-mutex-1",
      "@Muse1 请看下",
      &eligible,
      Some(vec![m2.clone()]),
      Some(vec!["muse".to_string(), "hark".to_string()]),
      10_000,
    )
    .unwrap();
    assert_eq!(routed.len(), 2);
    assert_eq!(routed[0].0, m1);
    assert_eq!(routed[0].2, None);
    assert_eq!(routed[1].0, h2);
    assert_eq!(routed[1].2, Some(ProviderId::hark()));

    // 无正文 @，仅传 target_members=[Muse1] + auto_channels=["muse", "hark"]
    let routed_chip = SessionManager::resolve_group_dispatch_targets_locked(
      &mut locked,
      "g-mutex-1",
      "对比这两种实现",
      &eligible,
      Some(vec![m1.clone()]),
      Some(vec!["muse".to_string(), "hark".to_string()]),
      11_000,
    )
    .unwrap();
    assert_eq!(routed_chip.len(), 2);
    assert_eq!(routed_chip[0].0, m1);
    assert_eq!(routed_chip[0].2, None);
    assert_eq!(routed_chip[1].0, h2);
    assert_eq!(routed_chip[1].2, Some(ProviderId::hark()));

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[tokio::test]
  async fn resolve_group_dispatch_targets_never_expands_explicit_unavailable_to_all() {
    let temp_dir = std::env::temp_dir().join(format!("maam-unavail-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let mgr = SessionManager::new(temp_dir.clone());

    let m1 = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000701".to_string(),
    };
    let m_out = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000702".to_string(),
    };
    let m_err = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000703".to_string(),
    };
    let h1 = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: "00000000-0000-4000-8000-000000000704".to_string(),
    };
    // 同名且不可用者在成员顺序里排在前面。
    let dup_out = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000705".to_string(),
    };
    let dup_ok = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: "00000000-0000-4000-8000-000000000706".to_string(),
    };
    // 账号记录已缺失的成员（前端别名显示为 uuid 前 6 位）。
    let missing = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "abcdef00-0000-4000-8000-000000000707".to_string(),
    };

    let mut am1 = make_test_account(ProviderId::muse(), &m1.uuid, "Muse1");
    am1.auth_state = AuthState::Authenticated;
    am1.quota_percent = Some(50);
    let mut am_out = make_test_account(ProviderId::muse(), &m_out.uuid, "MuseOut");
    am_out.auth_state = AuthState::LoggedOut;
    let mut am_err = make_test_account(ProviderId::muse(), &m_err.uuid, "MuseErr");
    am_err.auth_state = AuthState::Authenticated;
    let mut ah1 = make_test_account(ProviderId::hark(), &h1.uuid, "Hark1");
    ah1.auth_state = AuthState::Authenticated;
    ah1.quota_percent = Some(80);
    let mut a_dup_out = make_test_account(ProviderId::muse(), &dup_out.uuid, "同名");
    a_dup_out.auth_state = AuthState::LoggedOut;
    let mut a_dup_ok = make_test_account(ProviderId::hark(), &dup_ok.uuid, "同名");
    a_dup_ok.auth_state = AuthState::Authenticated;
    a_dup_ok.quota_percent = Some(70);

    let mut locked = mgr.inner.lock().await;
    locked.store.accounts = vec![am1, am_out, am_err, ah1, a_dup_out, a_dup_ok];
    locked
      .account_page_errors
      .insert(m_err.clone(), "页面异常".to_string());
    locked.store.group_chats.push(GroupChatRecord {
      id: "g-unavail-1".to_string(),
      name: "不可用成员测试群".to_string(),
      members: vec![
        m1.clone(),
        m_out.clone(),
        m_err.clone(),
        h1.clone(),
        dup_out.clone(),
        dup_ok.clone(),
        missing,
      ],
      created_at_ms: 1,
      messages: Vec::new(),
      shared_context: String::new(),
      shared_skills: Vec::new(),
      member_roles: Vec::new(),
      workflow_mode: GroupWorkflowMode::Parallel,
      max_relay_hops: 2,
      thread_bindings: Vec::new(),
      metadata_updated_at_ms: 0,
      messages_cleared_at_ms: 0,
      mutual_view_enabled: true,
      member_deliveries: Vec::new(),
    });
    let eligible = SessionManager::collect_group_eligible_members_locked(&locked, 0);
    let eligible_keys: Vec<AccountKey> = eligible.iter().map(|(k, _)| k.clone()).collect();
    assert_eq!(eligible_keys, vec![m1.clone(), h1.clone(), dup_ok.clone()]);

    fn resolve(
      locked: &mut InnerState,
      eligible: &[(AccountKey, String)],
      content: &str,
      targets: Option<Vec<AccountKey>>,
      auto: Option<Vec<String>>,
    ) -> Result<Vec<(AccountKey, String, Option<ProviderId>)>, String> {
      SessionManager::resolve_group_dispatch_targets_locked(
        locked,
        "g-unavail-1",
        content,
        eligible,
        targets,
        auto,
        20_000,
      )
    }
    fn keys(routed: &[(AccountKey, String, Option<ProviderId>)]) -> Vec<AccountKey> {
      routed.iter().map(|(k, _, _)| k.clone()).collect()
    }

    // 正文只 @ 未登录 / 状态异常成员：报错点名，绝不扩成全体。
    let err = resolve(&mut locked, &eligible, "@MuseOut 请看下", None, None).unwrap_err();
    assert!(err.contains("MuseOut"), "{err}");
    let err = resolve(&mut locked, &eligible, "@MuseErr 请看下", None, None).unwrap_err();
    assert!(err.contains("MuseErr"), "{err}");
    let err = resolve(&mut locked, &eligible, "@abcdef 请看下", None, None).unwrap_err();
    assert!(err.contains("abcdef"), "{err}");
    // 正文 @ 优先于芯片：@ 的人不可用时也不能偷偷改发芯片里的人。
    assert!(resolve(
      &mut locked,
      &eligible,
      "@MuseOut 请看下",
      Some(vec![m1.clone()]),
      None,
    )
    .is_err());

    // 正文 @ 混合：可用者照常，跳过谁要提示。
    locked.notice = None;
    let routed = resolve(&mut locked, &eligible, "@MuseOut @Hark1 请看下", None, None).unwrap();
    assert_eq!(keys(&routed), vec![h1.clone()]);
    assert!(locked
      .notice
      .as_deref()
      .is_some_and(|n| n.contains("MuseOut")));

    // 芯片（含前端展开的分类芯片）：全不可用报错，混合则跳过并提示。
    assert!(resolve(
      &mut locked,
      &eligible,
      "请看下",
      Some(vec![m_out.clone()]),
      None,
    )
    .is_err());
    locked.notice = None;
    let routed = resolve(
      &mut locked,
      &eligible,
      "请看下",
      Some(vec![m_out.clone(), m_err.clone(), m1.clone()]),
      None,
    )
    .unwrap();
    assert_eq!(keys(&routed), vec![m1.clone()]);
    assert!(locked
      .notice
      .as_deref()
      .is_some_and(|n| n.contains("MuseOut") && n.contains("MuseErr")));
    // 格式非法 / 不在本群的指定也不能静默落空。
    assert!(resolve(
      &mut locked,
      &eligible,
      "请看下",
      Some(vec![AccountKey {
        provider_id: ProviderId::muse(),
        uuid: "not-a-uuid".to_string(),
      }]),
      None,
    )
    .is_err());
    assert!(resolve(
      &mut locked,
      &eligible,
      "请看下",
      Some(vec![AccountKey {
        provider_id: ProviderId::muse(),
        uuid: "00000000-0000-4000-8000-000000000799".to_string(),
      }]),
      None,
    )
    .is_err());

    // @不可用者 + 跨渠道自动选号：自动那位照常并提示跳过；
    // 同渠道自动选号与明确 @ 互斥，不能换一个人顶上。
    locked.notice = None;
    let routed = resolve(
      &mut locked,
      &eligible,
      "@MuseOut 请看下",
      None,
      Some(vec!["hark".to_string()]),
    )
    .unwrap();
    assert_eq!(keys(&routed), vec![h1.clone()]);
    assert_eq!(routed[0].2, Some(ProviderId::hark()));
    assert!(locked
      .notice
      .as_deref()
      .is_some_and(|n| n.contains("MuseOut")));
    assert!(resolve(
      &mut locked,
      &eligible,
      "@MuseOut 请看下",
      None,
      Some(vec!["muse".to_string()]),
    )
    .is_err());
    let err = resolve(
      &mut locked,
      &eligible,
      "请看下",
      None,
      Some(vec!["nope".to_string()]),
    )
    .unwrap_err();
    assert!(err.contains("渠道不存在"), "{err}");

    // 重复别名：裸 @ 优先可用者（不被排在前面的不可用同名挡住）；
    // 带渠道的明确写法点到不可用者时仍报错，不改派同名可用者。
    let routed = resolve(&mut locked, &eligible, "@同名 请看下", None, None).unwrap();
    assert_eq!(keys(&routed), vec![dup_ok.clone()]);
    assert!(resolve(&mut locked, &eligible, "@同名(Muse) 请看下", None, None).is_err());

    // 正常语义不破坏：@全体 / 不点名发全部可用成员，纯自动选号只选一位，
    // @ 的不是群成员时仍按没点名处理。
    locked.notice = None;
    let routed = resolve(&mut locked, &eligible, "@全体成员 请看下", None, None).unwrap();
    assert_eq!(keys(&routed), eligible_keys.clone());
    assert!(locked.notice.is_none());
    let routed = resolve(&mut locked, &eligible, "请看下这个方案", None, None).unwrap();
    assert_eq!(keys(&routed), eligible_keys.clone());
    let routed = resolve(&mut locked, &eligible, "@路人 你好", None, None).unwrap();
    assert_eq!(keys(&routed), eligible_keys);
    let routed = resolve(
      &mut locked,
      &eligible,
      "请看下",
      None,
      Some(vec!["hark".to_string()]),
    )
    .unwrap();
    assert_eq!(keys(&routed), vec![h1]);

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn shared_context_prompt_keeps_latest_conclusion_and_fingerprint_tracks_injected() {
    // 短上下文原样保留。
    assert_eq!(
      SessionManager::sanitize_shared_context_for_prompt("核心约束：低内存"),
      "核心约束：低内存"
    );

    // 旧条目把上下文撑长后，尾部最新结论必须进提示词（普通与 Hark 两路）。
    let old_entries = (0..80)
      .map(|i| format!("旧条目{i}：{}", "旧".repeat(90)))
      .collect::<Vec<_>>()
      .join("\n\n");
    let long_ctx = format!(
      "{old_entries}\n\n[本轮结论汇总 · 新议题]\n- a@gmail.com: 最新结论XYZ"
    );
    let prompt_ctx = SessionManager::sanitize_shared_context_for_prompt(&long_ctx);
    assert!(prompt_ctx.chars().count() <= GROUP_SHARED_CONTEXT_PROMPT_CHAR_LIMIT);
    assert!(prompt_ctx.starts_with("…（较早的共享上下文已省略）\n"));
    assert!(prompt_ctx.contains("已有结论（议题：新议题）"));
    assert!(prompt_ctx.ends_with("最新结论XYZ"));
    assert!(!prompt_ctx.contains("旧条目0："));
    let hark_ctx = SessionManager::sanitize_shared_context_for_hark(&long_ctx);
    assert!(hark_ctx.chars().count() <= GROUP_SHARED_CONTEXT_PROMPT_CHAR_LIMIT);
    assert!(hark_ctx.contains("背景要点（新议题）："));
    assert!(hark_ctx.ends_with("最新结论XYZ"));

    // 切点落在条目中间且附近有条目边界时，从下一条完整条目开始。
    let entries = format!(
      "{}\n\n{}\n\n{}",
      "甲".repeat(40),
      "乙".repeat(40),
      "丙".repeat(40)
    );
    let cut = SessionManager::truncate_shared_context_tail(&entries, 115);
    assert!(cut.chars().count() <= 115);
    assert!(!cut.contains('甲'));
    assert!(cut.contains(&"乙".repeat(40)));
    assert!(cut.ends_with(&"丙".repeat(40)));

    // 一整段超长单行（多字节）没有边界可用：保留原始尾部且不切坏字符。
    let one_line = format!("{}最新", "😀".repeat(4000));
    let cut = SessionManager::sanitize_shared_context_for_prompt(&one_line);
    assert_eq!(cut.chars().count(), GROUP_SHARED_CONTEXT_PROMPT_CHAR_LIMIT);
    assert!(cut.ends_with("最新"));

    // 指纹基于实际注入内容：只改被裁掉的头部不变，改尾部结论必变。
    let member = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000801".to_string(),
    };
    let mut group = GroupChatRecord {
      id: "g-ctx-1".to_string(),
      name: "上下文测试群".to_string(),
      members: vec![member.clone()],
      created_at_ms: 1,
      messages: Vec::new(),
      shared_context: format!("{}{}\n\n最新结论", "甲".repeat(100), "旧".repeat(5000)),
      shared_skills: Vec::new(),
      member_roles: Vec::new(),
      workflow_mode: GroupWorkflowMode::Parallel,
      max_relay_hops: 2,
      thread_bindings: Vec::new(),
      metadata_updated_at_ms: 0,
      messages_cleared_at_ms: 0,
      mutual_view_enabled: true,
      member_deliveries: Vec::new(),
    };
    let fp_a = SessionManager::compute_group_knowledge_fingerprint(&group, &member);
    group.shared_context = format!("{}{}\n\n最新结论", "乙".repeat(100), "旧".repeat(5000));
    assert_eq!(
      fp_a,
      SessionManager::compute_group_knowledge_fingerprint(&group, &member)
    );
    group.shared_context = format!("{}{}\n\n另一结论", "乙".repeat(100), "旧".repeat(5000));
    assert_ne!(
      fp_a,
      SessionManager::compute_group_knowledge_fingerprint(&group, &member)
    );
  }

  #[test]
  fn a2a_relay_claims_allow_revisit_across_hops_but_not_within_hop() {
    let key = |n: u32| AccountKey {
      provider_id: ProviderId::muse(),
      uuid: format!("00000000-0000-4000-8000-{n:012}"),
    };
    let (a, b, c, d, e) = (key(901), key(902), key(903), key(904), key(905));
    let members = vec![
      (a.clone(), "Aone".to_string()),
      (b.clone(), "Bone".to_string()),
      (c.clone(), "Cone".to_string()),
      (d.clone(), "Done".to_string()),
      (e.clone(), "Eone".to_string()),
    ];
    let mut claims: HashSet<(u8, AccountKey)> = HashSet::new();

    // 首轮全体参与过的人仍可被接力：认领表里没有「已参与」排除。
    assert_eq!(
      SessionManager::claim_a2a_relay_targets(
        &mut claims,
        1,
        "初稿好了 @Bone @Cone 复核",
        &a,
        &members,
        2,
      ),
      vec![b.clone(), c.clone()]
    );
    // 同一跳另一条链再 @ Bone：不重复触发，名额顺延给后面 @ 的人。
    assert_eq!(
      SessionManager::claim_a2a_relay_targets(
        &mut claims,
        1,
        "也请 @Bone @Eone @Aone 看看",
        &d,
        &members,
        2,
      ),
      vec![e.clone(), a.clone()]
    );
    // 跨跳可以往返：B 在第 2 跳把 A 再叫回来；自 @ 自己不触发。
    assert_eq!(
      SessionManager::claim_a2a_relay_targets(
        &mut claims,
        2,
        "交回 @Aone 定稿，@Bone 自查无意义",
        &b,
        &members,
        2,
      ),
      vec![a.clone()]
    );
    // @全体 同样排除发言者与本跳已认领者，并受每跳人数上限约束。
    assert_eq!(
      SessionManager::claim_a2a_relay_targets(
        &mut claims,
        2,
        "@全体成员 都看看",
        &a,
        &members,
        2,
      ),
      vec![b.clone(), c.clone()]
    );
    // 同一条回复重复 @ 只算一次；只 @ 自己则不接力。
    assert_eq!(
      SessionManager::select_a2a_relay_targets("@Bone @Bone @Cone", &a, &members, &[], 2),
      vec![b, c]
    );
    assert!(
      SessionManager::select_a2a_relay_targets("@Aone 我再想想", &a, &members, &[], 2).is_empty()
    );
  }

  #[test]
  fn clean_reply_text_and_hark_prompt_adaptation() {
    assert_eq!(
      SessionManager::clean_extracted_reply_text("Gemini 说\n收到！你好，有什么我可以帮你的吗？"),
      "收到！你好，有什么我可以帮你的吗？"
    );
    assert_eq!(
      SessionManager::clean_extracted_reply_text("Gemini said: Hello there"),
      "Hello there"
    );
    assert_eq!(
      SessionManager::clean_extracted_reply_text("Gemini 说"),
      ""
    );
    assert_eq!(
      SessionManager::clean_extracted_reply_text("Gemini 说的是对的，确实如此。"),
      "Gemini 说的是对的，确实如此。"
    );

    assert_eq!(
      SessionManager::adapt_question_for_hark("各位好，收到请回复"),
      "你好，收到请回复"
    );
    assert_eq!(
      SessionManager::adapt_question_for_hark("大家觉得这个方案怎么样"),
      "你觉得这个方案怎么样"
    );
    assert_eq!(
      SessionManager::adapt_question_for_hark("大部分情况不受影响"),
      "大部分情况不受影响"
    );

    let hark_ctx = SessionManager::sanitize_shared_context_for_hark(
      "[本轮结论汇总 · API方案]\n- a@gmail.com: 使用 REST\n- 约束: 低内存",
    );
    assert!(hark_ctx.contains("背景要点（API方案）："));
    assert!(hark_ctx.contains("- 使用 REST"));
    assert!(!hark_ctx.contains("观点1"));
  }

  #[tokio::test]
  async fn page_error_state_tracks_excludes_group_members_and_clears_on_recovery_or_logout() {
    let temp_dir = std::env::temp_dir().join(format!("maam-page-err-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let mut a1 = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000901",
      "Muse-Err",
    );
    a1.auth_state = AuthState::Authenticated;
    let mut a2 = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000902",
      "Muse-Ok",
    );
    a2.auth_state = AuthState::Authenticated;

    let k1 = AccountKey {
      provider_id: a1.provider_id.clone(),
      uuid: a1.uuid.clone(),
    };
    let k2 = AccountKey {
      provider_id: a2.provider_id.clone(),
      uuid: a2.uuid.clone(),
    };

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![a1, a2],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: vec![GroupChatRecord {
        id: "g-err-1".to_string(),
        name: "异常状态测试群".to_string(),
        members: vec![k1.clone(), k2.clone()],
        created_at_ms: 1,
        messages: vec![],
        shared_context: String::new(),
        shared_skills: vec![],
        member_roles: vec![],
        workflow_mode: GroupWorkflowMode::Parallel,
        max_relay_hops: 2,
        thread_bindings: vec![],
        metadata_updated_at_ms: 0,
        messages_cleared_at_ms: 0,
        mutual_view_enabled: true,
        member_deliveries: Vec::new(),
      }],
      external_agents: Vec::new(),
      direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      proxy_node_health: Vec::new(),
      deleted_proxy_pool_tombstones: Vec::new(),
      deleted_group_tombstones: Vec::new(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());
    let vid = 42u64;
    let mut locked = mgr.inner.lock().await;
    #[cfg(desktop)]
    locked.warm_pool.insert(
      k1.clone(),
      WarmDesktopEntry {
        account_key: k1.clone(),
        view_instance_id: vid,
        webview_label: "wv-err-test".to_string(),
        popup_label: None,
        paint_ready: true,
        staged_painted: true,
        navigation_reached: true,
        load_gen: Arc::new(AtomicU64::new(1)),
        last_url: None,
        captured_identity_hint: None,
        watcher_running: false,
        probe_notify: Arc::new(tokio::sync::Notify::new()),
        last_used_ms: 1,
        created_ms: 1,
        alive_flag: Arc::new(AtomicBool::new(true)),
        page_error_retries: 0,
        page_error_retry_pending: None,
        page_error_retry_seq: 0,
      },
    );
    #[cfg(not(desktop))]
    {
      locked.active_slot = Some(ActiveSessionSlot {
        account_key: k1.clone(),
        view_instance_id: vid,
        switch_seq: 1,
        committed: true,
      });
    }

    let snap_err = SessionManager::apply_page_error_state_locked(
      &mut locked,
      k1.clone(),
      vid,
      "页面出错，请检查代理或清理重登",
    )
    .expect("should emit snapshot on page error");
    assert_eq!(snap_err.account_errors.len(), 1);
    assert_eq!(snap_err.account_errors[0].uuid, k1.uuid);
    assert_eq!(
      snap_err.account_errors[0].message,
      "页面出错，请检查代理或清理重登"
    );

    let eligible = SessionManager::collect_group_eligible_members_locked(&locked, 0);
    assert_eq!(eligible, vec![(k2.clone(), "Muse-Ok".to_string())]);

    let (snap_recovered, became_auth, _, _) = SessionManager::apply_detected_metadata_locked(
      &mut locked,
      &k1,
      vid,
      None,
      None,
      None,
      None,
      None,
      None,
    );
    assert!(!became_auth);
    let snap_recovered = snap_recovered.expect("should emit snapshot when clearing page error");
    assert!(snap_recovered.account_errors.is_empty());
    assert_eq!(
      SessionManager::collect_group_eligible_members_locked(&locked, 0).len(),
      2
    );

    SessionManager::apply_page_error_state_locked(
      &mut locked,
      k1.clone(),
      vid,
      "登录态异常，请退出或清理重登",
    )
    .expect("re-insert page error");
    let snap_logged_out = SessionManager::apply_logged_out_state_locked(&mut locked, &k1, vid)
      .expect("should emit snapshot when transitioning to logged_out");
    assert!(snap_logged_out.account_errors.is_empty());
    assert_eq!(
      snap_logged_out
        .accounts
        .iter()
        .find(|a| a.uuid == k1.uuid)
        .unwrap()
        .auth_state,
      AuthState::LoggedOut
    );

    let _ = SessionManager::apply_page_error_state_locked(
      &mut locked,
      k1.clone(),
      vid,
      "二次异常",
    )
    .expect("insert page error while already logged out");
    let snap_still_logged_out =
      SessionManager::apply_logged_out_state_locked(&mut locked, &k1, vid)
        .expect("clearing error on already logged_out account must still emit snapshot");
    assert!(snap_still_logged_out.account_errors.is_empty());

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[tokio::test]
  async fn soft_identity_upgrades_to_strong_email_and_reverts_placeholder_on_logout() {
    let temp_dir = std::env::temp_dir().join(format!("maam-soft-id-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let store_path = temp_dir.join("accounts.json");

    let mut acc = make_test_account(
      ProviderId::muse(),
      "00000000-0000-4000-8000-000000000903",
      "待登录账号",
    );
    acc.auto_alias = true;
    acc.auth_state = AuthState::Unknown;

    let key = AccountKey {
      provider_id: acc.provider_id.clone(),
      uuid: acc.uuid.clone(),
    };

    let initial = AccountsStoreFile {
      version: crate::storage::STORE_VERSION,
      accounts: vec![acc],
      last_committed: None,
      pending_cleanup: Vec::new(),
      group_chats: Vec::new(),
      external_agents: Vec::new(),
      direct_chats: Vec::new(),
      proxy_pools: Vec::new(),
      proxy_node_health: Vec::new(),
      deleted_proxy_pool_tombstones: Vec::new(),
      deleted_group_tombstones: Vec::new(),
      settings: AppSettings::default(),
    };
    save_store_atomic(&store_path, &initial).unwrap();

    let mgr = SessionManager::new(temp_dir.clone());
    let vid = 77u64;
    let mut locked = mgr.inner.lock().await;
    #[cfg(desktop)]
    locked.warm_pool.insert(
      key.clone(),
      WarmDesktopEntry {
        account_key: key.clone(),
        view_instance_id: vid,
        webview_label: "wv-soft-test".to_string(),
        popup_label: None,
        paint_ready: true,
        staged_painted: true,
        navigation_reached: true,
        load_gen: Arc::new(AtomicU64::new(1)),
        last_url: None,
        captured_identity_hint: None,
        watcher_running: false,
        probe_notify: Arc::new(tokio::sync::Notify::new()),
        last_used_ms: 1,
        created_ms: 1,
        alive_flag: Arc::new(AtomicBool::new(true)),
        page_error_retries: 0,
        page_error_retry_pending: None,
        page_error_retry_seq: 0,
      },
    );
    #[cfg(not(desktop))]
    {
      locked.active_slot = Some(ActiveSessionSlot {
        account_key: key.clone(),
        view_instance_id: vid,
        switch_seq: 1,
        committed: true,
      });
    }

    // 1. Soft fallback updates alias to "已登录账号" while keeping auto_alias = true.
    let (snap1, became_auth1, _, _) = SessionManager::apply_detected_metadata_locked(
      &mut locked,
      &key,
      vid,
      None,
      Some("已登录账号".to_string()),
      None,
      None,
      None,
      None,
    );
    assert!(became_auth1);
    assert!(snap1.is_some());
    assert_eq!(locked.store.accounts[0].alias, "已登录账号");
    assert!(locked.store.accounts[0].auto_alias);

    // 2. Display name replaces generic "已登录账号" while still keeping auto_alias = true.
    let (snap2, _, _, _) = SessionManager::apply_detected_metadata_locked(
      &mut locked,
      &key,
      vid,
      None,
      Some("Alice Meta".to_string()),
      None,
      None,
      None,
      None,
    );
    assert!(snap2.is_some());
    assert_eq!(locked.store.accounts[0].alias, "Alice Meta");
    assert!(locked.store.accounts[0].auto_alias);

    // 3. Strong email overrides soft identity and clears auto_alias.
    let (snap3, _, _, _) = SessionManager::apply_detected_metadata_locked(
      &mut locked,
      &key,
      vid,
      Some("alice@gmail.com".to_string()),
      None,
      None,
      None,
      None,
      None,
    );
    assert!(snap3.is_some());
    assert_eq!(locked.store.accounts[0].alias, "alice@gmail.com");
    assert!(!locked.store.accounts[0].auto_alias);

    // 4. Logout on a soft-fallback placeholder reverts "已登录账号" -> "待登录账号".
    locked.store.accounts[0].alias = "已登录账号".to_string();
    locked.store.accounts[0].auto_alias = true;
    let snap_out = SessionManager::apply_logged_out_state_locked(&mut locked, &key, vid)
      .expect("logout should emit snapshot");
    let out_acc = &snap_out.accounts[0];
    assert_eq!(out_acc.auth_state, AuthState::LoggedOut);
    assert_eq!(out_acc.alias, "待登录账号");
    assert!(out_acc.auto_alias);

    drop(locked);
    let _ = std::fs::remove_dir_all(&temp_dir);
  }

  #[test]
  fn approval_resume_failure_never_falls_back_to_web_resend() {
    use crate::protocol_client::{ProtocolOutcome, ProtocolReply};

    // 没批过审批时，确认没发出去仍可回退网页（原行为）。
    let pre_send = finalize_protocol_approval_outcome(
      ProtocolOutcome::FallbackWebView("连接失败".to_string()),
      0,
      String::new(),
      None,
    );
    assert!(matches!(pre_send, ProtocolOutcome::FallbackWebView(_)));

    // 批过一轮后原提问早已发出：续跑建连失败、且审批前正文为空时，
    // 旧版会漏过「正文非空」守卫回退网页整轮重发，现在必须待确认。
    let resume_failed = finalize_protocol_approval_outcome(
      ProtocolOutcome::FallbackWebView("Noise 连接失败".to_string()),
      1,
      String::new(),
      Some("https://app.hark.com/chat/1".to_string()),
    );
    match resume_failed {
      ProtocolOutcome::SentUnconfirmed {
        partial_text,
        thread_url,
        reason,
      } => {
        assert!(partial_text.is_empty());
        assert_eq!(thread_url.as_deref(), Some("https://app.hark.com/chat/1"));
        assert!(reason.contains("审批续跑失败"));
      }
      other => panic!("审批后失败绝不能回退网页: {other:?}"),
    }

    // 审批前已有正文也不许冒充完成：保留正文并标待确认。
    let auth_lost = finalize_protocol_approval_outcome(
      ProtocolOutcome::NeedsAuth("登录已过期".to_string()),
      2,
      "审批前正文".to_string(),
      None,
    );
    assert!(matches!(
      auth_lost,
      ProtocolOutcome::SentUnconfirmed { ref partial_text, .. } if partial_text == "审批前正文"
    ));

    // 续跑已发送待确认：审批前后的部分正文合并，会话地址不丢。
    let unconfirmed = finalize_protocol_approval_outcome(
      ProtocolOutcome::SentUnconfirmed {
        partial_text: "续跑正文".to_string(),
        thread_url: None,
        reason: "等待回复超时".to_string(),
      },
      1,
      "审批前正文".to_string(),
      Some("https://app.hark.com/chat/2".to_string()),
    );
    match unconfirmed {
      ProtocolOutcome::SentUnconfirmed {
        partial_text,
        thread_url,
        ..
      } => {
        assert_eq!(partial_text, "审批前正文\n\n续跑正文");
        assert_eq!(thread_url.as_deref(), Some("https://app.hark.com/chat/2"));
      }
      other => panic!("待确认不能被改写成别的结局: {other:?}"),
    }

    // 正常完成不受影响。
    let done = finalize_protocol_approval_outcome(
      ProtocolOutcome::Ok(ProtocolReply {
        text: "续跑正文".to_string(),
        media: Vec::new(),
        thread_url: None,
      }),
      1,
      "审批前正文".to_string(),
      None,
    );
    assert!(matches!(
      done,
      ProtocolOutcome::Ok(ref reply) if reply.text == "审批前正文\n\n续跑正文"
    ));
  }

  #[test]
  fn group_sent_no_resend_blocks_auto_failover() {
    assert!(GroupMemberTurnOutcome::Failed.allows_auto_failover());
    assert!(!GroupMemberTurnOutcome::SentNoResend.allows_auto_failover());
    assert!(!GroupMemberTurnOutcome::Reply("好".to_string()).allows_auto_failover());
    assert_eq!(
      GroupMemberTurnOutcome::from_reply_option(None),
      GroupMemberTurnOutcome::Failed
    );
    assert_eq!(
      GroupMemberTurnOutcome::from_reply_option(Some("好".to_string())),
      GroupMemberTurnOutcome::Reply("好".to_string())
    );
  }
  #[cfg(desktop)]
  #[test]
  fn idle_reclaim_keeps_recent_and_reclaims_prewarm_first() {
    const MIN: u64 = 60_000;
    let now = 100 * MIN;
    let idle = 10 * MIN;
    let used = |key: &str, left_ago: u64, vid: u64| IdleReclaimEntry {
      key: key.to_string(),
      last_used_ms: now - left_ago,
      created_ms: now - 90 * MIN,
      view_instance_id: vid,
      protected: false,
      is_active: false,
      proxy_group: format!("g-{key}"),
    };
    let prewarm = |key: &str, created_ago: u64, vid: u64| IdleReclaimEntry {
      key: key.to_string(),
      last_used_ms: 0,
      created_ms: now - created_ago,
      view_instance_id: vid,
      protected: false,
      is_active: false,
      proxy_group: format!("g-{key}"),
    };
    let active = |mut e: IdleReclaimEntry<String>| {
      e.protected = true;
      e.is_active = true;
      e
    };

    // 停留 15 分钟刚切走：hide 时 last_used=离开时刻（now），池被
    // 预热页填到 10 个也不回收它——旧 bug 里它是唯一候选必死。
    let mut pool = vec![active(used("hark", 0, 10)), used("muse", 0, 9)];
    pool.extend((0..8).map(|i| prewarm(&format!("p{i}"), 30 * MIN, i)));
    let v = select_idle_reclaim_victims(&pool, now, idle, 6, false, None);
    assert_eq!(v.len(), 4, "只收超额数: {v:?}");
    assert!(v.iter().all(|k| k.starts_with('p')), "先收预热页: {v:?}");
    assert!(!v.contains(&"muse".to_string()));

    // 预热宽限内不收（防抖动）：刚预热的页至少活满一个 idle 周期。
    let mut pool = vec![active(used("a", 0, 10))];
    pool.extend((0..9).map(|i| prewarm(&format!("p{i}"), 9 * MIN, i)));
    assert!(select_idle_reclaim_victims(&pool, now, idle, 6, false, None).is_empty());

    // 最近用过的 6 个保留，真正闲置超时的旧号仍回收（预热优先于旧号）。
    let mut pool = vec![active(used("cur", 0, 20))];
    pool.extend((1..6).map(|i| used(&format!("recent{i}"), i * 15 * MIN, 20 - i)));
    pool.push(used("old", 95 * MIN, 1));
    pool.extend((0..3).map(|i| prewarm(&format!("p{i}"), 30 * MIN, i)));
    let v = select_idle_reclaim_victims(&pool, now, idle, 6, false, None);
    assert_eq!(v, vec!["p0", "p1", "p2", "old"], "{v:?}");

    // 池子不超 N：再旧也不收（keep_recent 是保留名额，不是定时清仓）。
    let pool: Vec<_> = (0..6).map(|i| used(&format!("u{i}"), 90 * MIN, i)).collect();
    assert!(select_idle_reclaim_victims(&pool, now, idle, 6, false, None).is_empty());

    // idle=0 不自动回收。
    let pool: Vec<_> = (0..10).map(|i| prewarm(&format!("p{i}"), 90 * MIN, i)).collect();
    assert!(select_idle_reclaim_victims(&pool, now, 0, 6, true, None).is_empty());

    // 同代理重复组：没用过的预热页不能挤掉刚切走的号；当前号在组里时
    // 超时的旧重复页回收。预热正常路径有冲突闸，这里是群聊绕过/改派后的残留。
    let mut just_left = used("just", 0, 5);
    just_left.proxy_group = "same".into();
    let mut dup_prewarm = prewarm("dup", 30 * MIN, 6);
    dup_prewarm.proxy_group = "same".into();
    let v = select_idle_reclaim_victims(
      &[just_left, dup_prewarm],
      now,
      idle,
      6,
      true,
      None,
    );
    assert_eq!(v, vec!["dup"]);
    let mut cur = active(used("cur", 0, 7));
    cur.proxy_group = "same".into();
    let mut stale = used("stale", 30 * MIN, 5);
    stale.proxy_group = "same".into();
    let v = select_idle_reclaim_victims(&[cur, stale], now, idle, 6, true, None);
    assert_eq!(v, vec!["stale"]);
  }

  #[cfg(desktop)]
  #[test]
  fn auto_prewarm_only_selects_current_provider_authenticated_first() {
    let candidate = |provider_id: ProviderId, authenticated: bool, eligible: bool| {
      AutoPrewarmCandidate {
        provider_id,
        authenticated,
        eligible,
      }
    };
    let muse = ProviderId::muse();
    let hark = ProviderId::hark();

    // 当前平台无候选就停，其他平台已登录号也不能拿来填池子。
    let only_hark = vec![
      candidate(hark.clone(), true, true),
      candidate(muse.clone(), true, false),
    ];
    assert_eq!(select_auto_prewarm_candidate(&only_hark, &muse), None);

    // 当前平台内已登录优先；排在前面的其他平台与未登录号都跳过。
    let mixed = vec![
      candidate(hark.clone(), true, true),
      candidate(muse.clone(), false, true),
      candidate(muse.clone(), true, true),
    ];
    assert_eq!(select_auto_prewarm_candidate(&mixed, &muse), Some(2));
    // 切到 Hark 后同一组候选按醒来时的当前平台重新选。
    assert_eq!(select_auto_prewarm_candidate(&mixed, &hark), Some(0));

    // 当前平台只有未登录候选时保留原语义，仍可预热它。
    let logged_out = vec![
      candidate(hark, true, true),
      candidate(muse.clone(), false, true),
    ];
    assert_eq!(select_auto_prewarm_candidate(&logged_out, &muse), Some(1));
  }

  #[cfg(desktop)]
  #[test]
  fn auto_prewarm_keeps_pages_until_full_then_reclaims_minimum_unused_other() {
    let muse = ProviderId::muse();
    let hark = ProviderId::hark();
    let entry = |key: &str,
                 provider_id: ProviderId,
                 paint_ready: bool,
                 last_used_ms: u64,
                 created_ms: u64,
                 view_instance_id: u64,
                 protected: bool| UnusedPrewarmEntry {
      key: key.to_string(),
      provider_id,
      paint_ready,
      last_used_ms,
      created_ms,
      view_instance_id,
      protected,
    };
    let pool = vec![
      entry("hark-unused-old", hark.clone(), true, 0, 10, 1, false),
      entry("hark-unused-new", hark.clone(), true, 0, 20, 2, false),
      entry("hark-used", hark.clone(), true, 50, 1, 3, false),
      entry("hark-loading", hark.clone(), false, 0, 1, 4, false),
      // protected 在调用方合并当前号 / 群聊在飞 / 待授权。
      entry("hark-group", hark.clone(), true, 0, 1, 5, true),
      entry("muse-unused", muse.clone(), true, 0, 1, 6, false),
    ];

    // 切平台本身不清页：池子有空位时 needed=0，一页也不回收。
    assert_eq!(auto_prewarm_slots_needed(9, 10), 0);
    assert_eq!(
      select_other_provider_unused_prewarm_victims(
        &pool,
        &muse,
        auto_prewarm_slots_needed(9, 10),
      ),
      Some(Vec::<String>::new())
    );

    // 确实满额才让必要空位：10/10 建一页只回收最旧的一页其他
    // 平台未用预热页，不批量清仓；用过/加载中/受保护/当前平台不动。
    assert_eq!(auto_prewarm_slots_needed(10, 10), 1);
    assert_eq!(
      select_other_provider_unused_prewarm_victims(
        &pool,
        &muse,
        auto_prewarm_slots_needed(10, 10),
      ),
      Some(vec!["hark-unused-old".to_string()])
    );

    // 只有两页可让位却需要三页时整次放弃，不先关掉一部分。
    assert_eq!(
      select_other_provider_unused_prewarm_victims(&pool, &muse, 3),
      None
    );
  }

  #[cfg(desktop)]
  #[test]
  fn page_error_retry_only_muse_generic_and_capped_at_two() {
    let muse = AccountKey {
      provider_id: ProviderId::muse(),
      uuid: "00000000-0000-4000-8000-000000000999".into(),
    };
    let hark = AccountKey {
      provider_id: ProviderId::hark(),
      uuid: muse.uuid.clone(),
    };
    assert!(is_retryable_page_error(&muse, MUSE_GENERIC_PAGE_ERROR));
    assert!(!is_retryable_page_error(&hark, MUSE_GENERIC_PAGE_ERROR));
    // /blocked 受限与登录态异常不自动刷。
    assert!(!is_retryable_page_error(&muse, "账号需安全验证或受限，请在右侧处理"));
    assert!(!is_retryable_page_error(&muse, "登录态异常，请退出或清理重登"));
    assert!(!is_retryable_page_error(&muse, ""));
    assert_eq!(page_error_retry_delay_secs(0), Some(20));
    assert_eq!(page_error_retry_delay_secs(1), Some(180));
    assert_eq!(page_error_retry_delay_secs(2), None);
    assert_eq!(page_error_retry_delay_secs(9), None);
  }

  #[cfg(desktop)]
  #[test]
  fn page_error_summary_is_specific_and_sanitized() {
    let diag = r#"{"net":[{"m":"POST","u":"https://muse.ai/api/hatch/vm/wake?token=SECRET","s":503,"err":"body SECRET"}],"errors":[]}"#;
    let out = summarize_page_error_diag(diag);
    assert_eq!(out, "VM 唤醒接口返回 503（服务端错误）");
    assert!(!out.contains("SECRET") && !out.contains("?"));
    assert_eq!(
      summarize_page_error_diag(r#"{"net":[{"u":"https://muse.ai/api/x?a=1","s":429}]}"#),
      "接口返回 429（限流）"
    );
    assert_eq!(
      summarize_page_error_diag(r#"{"net":[{"u":"https://muse.ai/api/hatch/lease-vm","s":0,"err":"TypeError: Failed to fetch"}]}"#),
      "VM 分配接口网络失败"
    );
    assert_eq!(
      summarize_page_error_diag(r#"{"net":[],"errors":[{"k":"error","m":"boom SECRET"}]}"#),
      "前端脚本错误"
    );
    assert_eq!(summarize_page_error_diag("{}"), "原因不明");
    assert_eq!(summarize_page_error_diag("not json"), "原因不明");
  }
  #[cfg(desktop)]
  #[test]
  fn pairing_evidence_summary_cap_and_retry_decision() {
    let net = |entries: serde_json::Value| {
      serde_json::json!({"auth":{"status":"ok"},"bootTs":1000,"net":entries}).to_string()
    };
    let e = |id: u64, u: &str, s: u64, t: u64, done: bool| {
      serde_json::json!({"id":id,"u":u,"s":s,"startedAt":t,"updatedAt":t+10,"done":done})
    };
    let wake = e(1, "/api/vm/wake", 200, 1100, true);
    let good = net(serde_json::json!([
      wake.clone(),
      e(2, "/api/hatch/token?x=secret", 401, 1200, true),
      e(3, "/api/hatch/token", 401, 1300, true)
    ]));
    assert_eq!(bad_pairing_evidence(&good, 0), Some("gateway_token"));
    // 摘要：相对 URL 认得出、拆 gateway/notary、401 文案准确且不带参数。
    let summary = summarize_page_error_diag(&good);
    assert!(summary.contains("VM 令牌接口（gateway）返回 401"), "{summary}");
    assert!(summary.contains("主会话未判失效，当前出口可能不适配"));
    assert!(!summary.contains("secret"));
    let notary = net(serde_json::json!([
      wake.clone(),
      e(2, "/api/hatch/noise-notary-token", 401, 1200, true),
      e(3, "/api/hatch/noise-notary-token", 401, 1300, true)
    ]));
    assert_eq!(bad_pairing_evidence(&notary, 0), Some("notary_token"));
    assert!(summarize_page_error_diag(&notary).contains("（notary）"));
    // 门槛逐项：无 wake / 只有一条 / 未完成 / 成功在后 / 混合类别凑数。
    for diag in [
      net(serde_json::json!([e(2,"/api/hatch/token",401,1200,true),e(3,"/api/hatch/token",401,1300,true)])),
      net(serde_json::json!([wake.clone(),e(2,"/api/hatch/token",401,1200,true)])),
      net(serde_json::json!([wake.clone(),e(2,"/api/hatch/token",401,1200,true),e(3,"/api/hatch/token",401,1300,false)])),
      net(serde_json::json!([wake.clone(),e(2,"/api/hatch/token",401,1200,true),e(3,"/api/hatch/token",401,1300,true),e(4,"/api/hatch/token",200,1400,true)])),
      net(serde_json::json!([wake.clone(),e(2,"/api/hatch/token",401,1200,true),e(3,"/api/hatch/noise-notary-token",401,1300,true)])),
    ] {
      assert_eq!(bad_pairing_evidence(&diag, 0), None, "{diag}");
    }
    // 主会话非 ok、条目早于 boot、分配晚于 boot 时只收分配后。
    let bad_auth = serde_json::json!({"auth":{"status":"unknown"},"bootTs":1000,"net":[
      wake.clone(), e(2,"/api/hatch/token",401,1200,true), e(3,"/api/hatch/token",401,1300,true)
    ]}).to_string();
    assert_eq!(bad_pairing_evidence(&bad_auth, 0), None);
    assert_eq!(bad_pairing_evidence(&good, 1250), None, "分配后只剩一条 401 且 wake 在分配前");
    // 上限：6 小时内 3 个生效指纹后第 4 个不再自动；当前指纹/墓碑/旧记录不计数。
    let now = 100 * 60 * 60 * 1000u64;
    let b = |c: char, updated: u64, over: bool| crate::storage::ProxyPairingBlock {
      fingerprint: c.to_string().repeat(64),
      blocked_until_ms: if over { 0 } else { now + 1000 },
      updated_at_ms: updated,
      manual_override: over,
    };
    let cur = "d".repeat(64);
    assert!(!pairing_cap_reached(&[b('a',now,false),b('b',now,false)], &cur, now));
    assert!(pairing_cap_reached(&[b('a',now,false),b('b',now,false),b('c',now,false)], &cur, now));
    assert!(!pairing_cap_reached(
      &[b('a',now,false),b('b',now,true),b('c',now-7*60*60*1000,false),b('d',now,false)],
      &cur, now
    ));
    // 竞态纯决策：loading 有界复探，正常/掉登录/受限立即定性。
    assert_eq!(page_error_retry_decision(Some((false,false,false,false)), 0), PageErrorRetryDecision::Reprobe);
    assert_eq!(page_error_retry_decision(None, 2), PageErrorRetryDecision::Reprobe);
    assert_eq!(page_error_retry_decision(Some((false,false,false,false)), 3), PageErrorRetryDecision::Skip("skipped_loading"));
    assert_eq!(page_error_retry_decision(Some((false,false,true,true)), 0), PageErrorRetryDecision::Reload);
    assert_eq!(page_error_retry_decision(Some((true,false,false,false)), 0), PageErrorRetryDecision::Skip("skipped_auth"));
    assert_eq!(page_error_retry_decision(Some((false,true,false,false)), 0), PageErrorRetryDecision::Skip("skipped_logged_out"));
    assert_eq!(page_error_retry_decision(Some((false,false,false,true)), 0), PageErrorRetryDecision::Skip("skipped_other"));
  }
}
