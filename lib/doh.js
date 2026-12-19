'use strict';
// ============================================================================
// 平台无关的 DoH 中转核心
// ----------------------------------------------------------------------------
// 只依赖 Web 标准：fetch / TextEncoder / TextDecoder / atob / AbortController /
// DataView / Map。不碰 Buffer、不读 process.env、不用任何 Node API。
// 因此同一份逻辑可以原样跑在 Vercel Node 函数和 Cloudflare Workers 里。
//
// 两个极薄适配层负责把平台差异挡在外面：
//   api/dns-query.js   Vercel：Node (req, res) → ctx → res
//   worker/index.mjs   Workers：Request → ctx → Response
//
// 核心只认这个 ctx 形状（适配层负责填好）：
//   {
//     url: URL,                              // 完整 URL，带 query
//     method: 'GET' | 'POST' | ...,
//     header(name) -> string | null,         // 大小写不敏感
//     body() -> Promise<Uint8Array | null>,  // 只在 POST 时调用
//     secret: string,                        // 从路径或 query 解析出的 secret
//     env: object,                           // process.env 或 Workers env
//     platform?: string,                     // 仅 /health 用
//     region?: string,                       // 仅 /health 用
//   }
//
// 返回统一结构（适配层再转成 res.send 或 Response）：
//   { status: number, headers: object, body: Uint8Array | string }
//
// 纯海外 DoH 直通：不做区域分流（分流交由调用方处理）。
// ECS（EDNS Client Subnet）默认只透传调用方自带的选项，不主动注入；
// 需要时可按请求或环境变量开启 client / fixed 模式。缓存键包含 ECS，
// 同一域名在“不带 ECS、带不同 ECS 网段”之间不会串缓存。
// ============================================================================

const DEFAULTS = {
  UPSTREAM_PRIMARY: 'https://dns.google/dns-query',
  UPSTREAM_FALLBACK: 'https://dns12.quad9.net/dns-query',
  UPSTREAM_TIMEOUT_MS: 3000,
  RATE_PER_MIN: 120,
  ECS_MODE: 'off', // off | client | fixed
  ECS_IPV4_PREFIX: 24,
  ECS_IPV6_PREFIX: 48,
  CDN_TTL_MIN: 30,
  CDN_TTL_MAX: 300,
};
const MAX_BODY = 65535; // TCP DNS 上限，超过基本就是误用

const QTYPE = { 1: 'A', 28: 'AAAA', 5: 'CNAME', 15: 'MX', 16: 'TXT', 65: 'HTTPS', 2: 'NS', 6: 'SOA' };

const textDecoder = new TextDecoder();
const textEncoder = new TextEncoder();

const { buildTestQuery } = require('./test-query');

// ---------------------------------------------------------------------------
// 配置：每次请求现读，适配层只负责把对象递进来
// ---------------------------------------------------------------------------
function readConfig(env) {
  const e = env || {};
  const num = (v, d) => {
    const n = parseInt(v, 10);
    return Number.isFinite(n) && n > 0 ? n : d;
  };
  const ecsModeRaw = String(e.ECS_MODE || DEFAULTS.ECS_MODE).trim().toLowerCase();
  return {
    primary: e.UPSTREAM_PRIMARY || DEFAULTS.UPSTREAM_PRIMARY,
    fallback: e.UPSTREAM_FALLBACK || DEFAULTS.UPSTREAM_FALLBACK,
    timeoutMs: num(e.UPSTREAM_TIMEOUT_MS, DEFAULTS.UPSTREAM_TIMEOUT_MS),
    ratePerMin: num(e.RATE_PER_MIN, DEFAULTS.RATE_PER_MIN),
    secret: e.DOH_SECRET || '',
    ecsMode: ['off', 'client', 'fixed'].includes(ecsModeRaw) ? ecsModeRaw : 'invalid',
    ecsSubnet: String(e.ECS_SUBNET || '').trim(),
    cdnTtlMin: num(e.CDN_TTL_MIN, DEFAULTS.CDN_TTL_MIN),
    cdnTtlMax: num(e.CDN_TTL_MAX, DEFAULTS.CDN_TTL_MAX),
  };
}

// ---------------------------------------------------------------------------
// DNS wireformat 解析（只用 DataView，不依赖 Buffer）
// ---------------------------------------------------------------------------
function view(buf) {
  return new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
}

function skipName(buf, off) {
  for (;;) {
    if (off >= buf.length) throw new Error('truncated name');
    const len = buf[off++];
    if (len === 0) return off;
    if ((len & 0xc0) === 0xc0) {
      if (off >= buf.length) throw new Error('truncated compression pointer');
      return off + 1;
    }
    if (len & 0xc0) throw new Error('invalid label type');
    off += len;
    if (off > buf.length) throw new Error('truncated label');
  }
}

function maskedAddress(bytes, prefix) {
  const out = new Uint8Array(bytes.subarray(0, Math.ceil(prefix / 8)));
  const excess = out.length * 8 - prefix;
  if (excess > 0 && out.length > 0) {
    out[out.length - 1] &= (0xff << excess) & 0xff;
  }
  return out;
}

function ecsKey(family, prefix, address) {
  const hex = Array.from(address, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${family}/${prefix}/${hex}`;
}

function parseQuery(buf) {
  if (!buf || buf.length < 12) throw new Error('query too short');
  const dv = view(buf);
  const id = dv.getUint16(0);
  const flags = dv.getUint16(2);
  if (dv.getUint16(4) !== 1) throw new Error('only QDCOUNT=1 supported');
  let off = 12;
  const labels = [];
  for (;;) {
    if (off >= buf.length) throw new Error('truncated qname');
    const len = buf[off++];
    if (len === 0) break;
    if (len >= 0xc0) throw new Error('compressed qname in query');
    if (off + len > buf.length) throw new Error('truncated label');
    labels.push(textDecoder.decode(buf.subarray(off, off + len)));
    off += len;
  }
  if (off + 4 > buf.length) throw new Error('truncated question');
  const qtype = dv.getUint16(off);
  const qclass = dv.getUint16(off + 2);
  const questionEnd = off + 4;

  const parsed = {
    id,
    flags,
    name: labels.join('.'),
    qtype,
    qclass,
    questionEnd,
    ecs: null,
    opt: null,
    malformed: false,
  };

  // 继续遍历 Answer / Authority / Additional，只为定位 EDNS OPT 与 ECS。
  // 报文其余部分不改写；结构异常时标记 malformed，上层会原样透传且不缓存，
  // 避免把无法确认 ECS 的响应放进某个网段的缓存槽。
  try {
    let pos = questionEnd;
    const counts = [dv.getUint16(6), dv.getUint16(8), dv.getUint16(10)];
    for (let section = 0; section < counts.length; section++) {
      for (let i = 0; i < counts[section]; i++) {
        const start = pos;
        pos = skipName(buf, pos);
        if (pos + 10 > buf.length) throw new Error('truncated record');
        const type = dv.getUint16(pos);
        const rrClass = dv.getUint16(pos + 2);
        const ttl = dv.getUint32(pos + 4);
        const rdlenOffset = pos + 8;
        const rdlen = dv.getUint16(rdlenOffset);
        const rdStart = pos + 10;
        const rdEnd = rdStart + rdlen;
        if (rdEnd > buf.length) throw new Error('truncated rdata');
        pos = rdEnd;

        if (section !== 2 || type !== 41) continue;
        if (parsed.opt) throw new Error('multiple OPT records');
        parsed.opt = {
          start,
          end: rdEnd,
          rdStart,
          rdEnd,
          rdlen,
          rdlenOffset,
          udpSize: rrClass,
          ttl,
          dnssecOk: (ttl & 0x8000) !== 0,
        };

        let optPos = rdStart;
        while (optPos < rdEnd) {
          if (optPos + 4 > rdEnd) throw new Error('truncated EDNS option');
          const code = dv.getUint16(optPos);
          const len = dv.getUint16(optPos + 2);
          const dataStart = optPos + 4;
          const dataEnd = dataStart + len;
          if (dataEnd > rdEnd) throw new Error('truncated EDNS option data');
          if (code === 8) {
            if (parsed.ecs) throw new Error('multiple ECS options');
            if (len < 4) throw new Error('truncated ECS option');
            const family = dv.getUint16(dataStart);
            const sourcePrefix = buf[dataStart + 2];
            const scopePrefix = buf[dataStart + 3];
            const maxPrefix = family === 1 ? 32 : family === 2 ? 128 : -1;
            if (maxPrefix < 0 || sourcePrefix > maxPrefix || scopePrefix > maxPrefix) {
              throw new Error('invalid ECS family or prefix');
            }
            const addressBytes = buf.subarray(dataStart + 4, dataEnd);
            if (addressBytes.length < Math.ceil(sourcePrefix / 8)) {
              throw new Error('truncated ECS address');
            }
            const address = maskedAddress(addressBytes, sourcePrefix);
            parsed.ecs = {
              start: optPos,
              end: dataEnd,
              family,
              sourcePrefix,
              scopePrefix,
              address,
              key: ecsKey(family, sourcePrefix, address),
            };
          }
          optPos = dataEnd;
        }
      }
    }
    if (pos !== buf.length) throw new Error('trailing bytes');
  } catch {
    parsed.ecs = null;
    parsed.opt = null;
    parsed.malformed = true;
  }
  return parsed;
}

// ---------------------------------------------------------------------------
// ECS：解析客户端 / 固定网段，注入或移除 EDNS Client Subnet 选项
// ---------------------------------------------------------------------------
function parseIPv4(s) {
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  const bytes = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    if (!/^(0|[1-9]\d{0,2})$/.test(parts[i])) return null;
    const n = Number(parts[i]);
    if (n > 255) return null;
    bytes[i] = n;
  }
  return { family: 1, bytes };
}

function parseIPv6(s) {
  let input = s.split('%')[0];
  if (!input.includes(':')) return null;

  // 末尾内嵌 IPv4，例如 ::ffff:192.0.2.1，先换成两个 16 位组。
  const lastColon = input.lastIndexOf(':');
  const tail = input.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = parseIPv4(tail);
    if (!v4) return null;
    const hi = ((v4.bytes[0] << 8) | v4.bytes[1]).toString(16);
    const lo = ((v4.bytes[2] << 8) | v4.bytes[3]).toString(16);
    input = `${input.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = input.split('::');
  if (halves.length > 2) return null;
  const parseGroups = (text) => {
    if (text === '') return [];
    const groups = text.split(':');
    const out = [];
    for (const g of groups) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };

  let groups;
  if (halves.length === 1) {
    groups = parseGroups(halves[0]);
    if (!groups || groups.length !== 8) return null;
  } else {
    const left = parseGroups(halves[0]);
    const right = parseGroups(halves[1]);
    if (!left || !right || left.length + right.length >= 8) return null;
    groups = [...left, ...Array(8 - left.length - right.length).fill(0), ...right];
  }

  const bytes = new Uint8Array(16);
  groups.forEach((g, i) => {
    bytes[i * 2] = g >> 8;
    bytes[i * 2 + 1] = g & 0xff;
  });

  // IPv4-mapped IPv6 按 IPv4 处理，避免同一客户端出现两套 ECS。
  if (bytes.subarray(0, 10).every((b) => b === 0) && bytes[10] === 0xff && bytes[11] === 0xff) {
    return { family: 1, bytes: bytes.slice(12) };
  }
  return { family: 2, bytes };
}

function parseIP(value) {
  let s = String(value || '').trim();
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  return s.includes(':') ? parseIPv6(s) : parseIPv4(s);
}

function subnetFromIP(ip, prefix) {
  const maxPrefix = ip.family === 1 ? 32 : 128;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxPrefix) return null;
  const address = maskedAddress(ip.bytes, prefix);
  return {
    family: ip.family,
    sourcePrefix: prefix,
    address,
    key: ecsKey(ip.family, prefix, address),
  };
}

function parseSubnet(spec) {
  const s = String(spec || '').trim();
  const parts = s.split('/');
  if (parts.length > 2 || !parts[0]) return null;
  const ip = parseIP(parts[0]);
  if (!ip) return null;
  const prefix = parts.length === 2
    ? (/^\d{1,3}$/.test(parts[1]) ? Number(parts[1]) : NaN)
    : (ip.family === 1 ? DEFAULTS.ECS_IPV4_PREFIX : DEFAULTS.ECS_IPV6_PREFIX);
  return subnetFromIP(ip, prefix);
}

function isPublicIP(ip) {
  const b = ip.bytes;
  if (ip.family === 1) {
    if (b[0] === 0 || b[0] === 10 || b[0] === 127 || b[0] >= 224) return false;
    if (b[0] === 100 && b[1] >= 64 && b[1] <= 127) return false; // CGNAT
    if (b[0] === 169 && b[1] === 254) return false;
    if (b[0] === 172 && b[1] >= 16 && b[1] <= 31) return false;
    if (b[0] === 192 && b[1] === 168) return false;
    if (b[0] === 192 && b[1] === 0 && (b[2] === 0 || b[2] === 2)) return false;
    if (b[0] === 198 && (b[1] === 18 || b[1] === 19 || (b[1] === 51 && b[2] === 100))) return false;
    if (b[0] === 203 && b[1] === 0 && b[2] === 113) return false;
    return true;
  }
  if (b.every((x) => x === 0)) return false; // ::
  if (b.subarray(0, 15).every((x) => x === 0) && b[15] === 1) return false; // ::1
  if ((b[0] & 0xfe) === 0xfc) return false; // fc00::/7
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) return false; // fe80::/10
  if (b[0] === 0xff) return false; // multicast
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x0d && b[3] === 0xb8) return false; // documentation
  if (b[0] === 0x01 && b[1] === 0x00 && b[2] === 0 && b[3] === 0) return false; // 100::/64
  return true;
}

function clientSubnet(ipText) {
  const ip = parseIP(ipText);
  if (!ip || !isPublicIP(ip)) return null;
  return subnetFromIP(
    ip,
    ip.family === 1 ? DEFAULTS.ECS_IPV4_PREFIX : DEFAULTS.ECS_IPV6_PREFIX,
  );
}

function concatBytes(parts) {
  const len = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const part of parts) {
    out.set(part, off);
    off += part.length;
  }
  return out;
}

function ecsOption(subnet) {
  const out = new Uint8Array(8 + subnet.address.length);
  const dv = view(out);
  dv.setUint16(0, 8); // ECS option code
  dv.setUint16(2, 4 + subnet.address.length);
  dv.setUint16(4, subnet.family);
  out[6] = subnet.sourcePrefix;
  out[7] = 0; // scope 在查询中必须为 0
  out.set(subnet.address, 8);
  return out;
}

// subnet=null 表示移除已有 ECS；replaceExisting=false 时保留调用方自带 ECS
// （包括 source-prefix=0 的明确 opt-out），只在缺失时注入。
function applyEcs(buf, parsed, subnet, replaceExisting = false) {
  if (!parsed || parsed.malformed) return buf;

  if (!subnet) {
    if (!parsed.ecs) return buf;
    const out = concatBytes([
      buf.subarray(0, parsed.ecs.start),
      buf.subarray(parsed.ecs.end),
    ]);
    const dv = view(out);
    dv.setUint16(parsed.opt.rdlenOffset, parsed.opt.rdlen - (parsed.ecs.end - parsed.ecs.start));
    return out;
  }

  if (parsed.ecs && !replaceExisting) return buf;
  const option = ecsOption(subnet);
  let out;
  if (parsed.ecs) {
    out = concatBytes([
      buf.subarray(0, parsed.ecs.start),
      option,
      buf.subarray(parsed.ecs.end),
    ]);
    view(out).setUint16(
      parsed.opt.rdlenOffset,
      parsed.opt.rdlen + option.length - (parsed.ecs.end - parsed.ecs.start),
    );
  } else if (parsed.opt) {
    out = concatBytes([
      buf.subarray(0, parsed.opt.rdEnd),
      option,
      buf.subarray(parsed.opt.rdEnd),
    ]);
    view(out).setUint16(parsed.opt.rdlenOffset, parsed.opt.rdlen + option.length);
  } else {
    const opt = new Uint8Array(11 + option.length);
    const dv = view(opt);
    opt[0] = 0; // root name
    dv.setUint16(1, 41); // OPT
    dv.setUint16(3, 1232); // EDNS UDP payload size
    dv.setUint32(5, 0); // extended RCODE / version / flags
    dv.setUint16(9, option.length);
    opt.set(option, 11);
    out = concatBytes([buf, opt]);
    const outDv = view(out);
    outDv.setUint16(10, outDv.getUint16(10) + 1); // ARCOUNT
  }
  return out.length <= MAX_BODY ? out : buf;
}

function resolveEcs(ctx, conf, ip) {
  const requested = ctx.url.searchParams.get('ecs');
  if (requested !== null) {
    const value = requested.trim().toLowerCase();
    if (['off', '0', 'false', 'none'].includes(value)) return { action: 'strip' };
    if (['client', '1', 'true'].includes(value)) {
      const subnet = clientSubnet(ip);
      return subnet ? { action: 'set', subnet, replaceExisting: false } : { action: 'passthrough' };
    }
    const subnet = parseSubnet(requested);
    if (!subnet) {
      const err = new Error('invalid ecs parameter');
      err.status = 400;
      throw err;
    }
    return { action: 'set', subnet, replaceExisting: true };
  }

  if (conf.ecsMode === 'invalid') {
    const err = new Error('invalid ECS_MODE');
    err.status = 500;
    throw err;
  }
  if (conf.ecsMode === 'client') {
    const subnet = clientSubnet(ip);
    return subnet ? { action: 'set', subnet, replaceExisting: false } : { action: 'passthrough' };
  }
  if (conf.ecsMode === 'fixed') {
    const subnet = parseSubnet(conf.ecsSubnet);
    if (!subnet) {
      const err = new Error('invalid or missing ECS_SUBNET');
      err.status = 500;
      throw err;
    }
    return { action: 'set', subnet, replaceExisting: false };
  }
  return { action: 'passthrough' };
}

function cacheKey(parsed) {
  if (!parsed || parsed.malformed) return null;
  const dnssecOk = parsed.opt && parsed.opt.dnssecOk ? 1 : 0;
  const checkingDisabled = (parsed.flags & 0x0010) !== 0 ? 1 : 0;
  return [
    parsed.name.toLowerCase(),
    parsed.qtype,
    parsed.qclass,
    parsed.ecs ? parsed.ecs.key : '-',
    dnssecOk,
    checkingDisabled,
  ].join('|');
}

function minTtl(buf) {
  try {
    const dv = view(buf);
    const an = dv.getUint16(6);
    let off = 12;
    const skipName = () => {
      for (;;) {
        const len = buf[off++];
        if (len === 0) break;
        if ((len & 0xc0) === 0xc0) { off++; break; }
        off += len;
      }
    };
    skipName(); off += 4;
    let min = Infinity;
    for (let i = 0; i < an; i++) {
      skipName();
      off += 4; // TYPE + CLASS
      const ttl = dv.getUint32(off); off += 4;
      const rdlen = dv.getUint16(off); off += 2 + rdlen;
      if (ttl > 0 && ttl < min) min = ttl;
    }
    return min === Infinity ? 60 : min;
  } catch { return 60; }
}

function servfail(id) {
  const buf = new Uint8Array(12);
  const dv = view(buf);
  dv.setUint16(0, id);
  dv.setUint16(2, 0x8182); // QR=1, RCODE=SERVFAIL
  dv.setUint16(4, 1);      // QDCOUNT=1
  return buf;
}

function b64urlDecode(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// ---------------------------------------------------------------------------
// 上游转发
// ---------------------------------------------------------------------------
async function upstreamQuery(url, wire, timeoutMs) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: 'POST',
      body: wire,
      signal: ctrl.signal,
      // 注意：不要设 Connection: close —— Workers 会忽略/拒绝这类逐跳头部，
      // 而 Node 侧响应体被完整读完也就自然释放了，不需要它。
      headers: {
        'Content-Type': 'application/dns-message',
        'Accept': 'application/dns-message',
        'User-Agent': 'doh-relay/1.3',
      },
    });
    if (!res.ok) throw new Error(`upstream ${res.status}`);
    return new Uint8Array(await res.arrayBuffer());
  } finally {
    clearTimeout(t);
  }
}

async function tryUpstreams(wire, conf) {
  // 最坏 ~6s（3s + 3s），需小于调用方设置的查询超时。
  // 每个上游只试一次：serverless 里重试同一条上游收益很小，反而会超时。
  let lastErr = null;
  for (const url of [conf.primary, conf.fallback]) {
    try {
      return await upstreamQuery(url, wire, conf.timeoutMs);
    } catch (e) {
      lastErr = e;
      console.warn(`[warn] upstream ${url} failed: ${e.message}`);
    }
  }
  throw lastErr || new Error('all upstreams failed');
}

// ---------------------------------------------------------------------------
// 实例内缓存 / 限流（模块级，Worker isolate 与 Lambda 实例存活期一致）
// 跨实例不共享，属预期行为；调用方通常也有自己的缓存，这层只是减少上游调用。
// ---------------------------------------------------------------------------
const cache = new Map();
const rate = new Map();

function cacheGet(key, qid) {
  const hit = cache.get(key);
  if (!hit) return null;
  if (Date.now() > hit.expiresAt) { cache.delete(key); return null; }
  if (view(hit.buf).getUint16(0) === qid) return { buf: hit.buf, ttl: hit.ttl };
  const buf = new Uint8Array(hit.buf); // ID 不同才复制，避免改到缓存本体
  view(buf).setUint16(0, qid);
  return { buf, ttl: hit.ttl };
}

function cachePut(key, buf) {
  if (cache.size > 5000) cache.delete(cache.keys().next().value);
  const ttl = Math.max(30, Math.min(minTtl(buf), 3600));
  cache.set(key, { buf: new Uint8Array(buf), ttl, expiresAt: Date.now() + ttl * 1000 });
  return ttl;
}

function rateLimited(ip, perMin) {
  const now = Date.now();
  const w = rate.get(ip);
  if (!w || now - w.start > 60000) { rate.set(ip, { start: now, count: 1 }); return false; }
  w.count++;
  return w.count > perMin;
}

function clientIP(header) {
  const cf = header('cf-connecting-ip');
  if (cf) return cf.split(',')[0].trim();
  const xff = header('x-forwarded-for');
  if (xff) return xff.split(',')[0].trim();
  return 'unknown';
}

// ---------------------------------------------------------------------------
// 响应构造
// ---------------------------------------------------------------------------
function textResponse(status, text) {
  return {
    status,
    headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' },
    body: text,
  };
}

function dnsResponse(buf, options = {}) {
  const { ttl = 0, cacheable = false } = options;
  const headers = { 'Content-Type': 'application/dns-message' };
  if (cacheable && ttl > 0) {
    // Vercel 边缘缓存：重复查询直接在离用户最近的边缘节点返回，不再回源函数。
    // s-maxage 用 DNS TTL，上限由 CDN_TTL_MAX 控制；浏览器侧仍然不缓存。
    headers['Cache-Control'] = `public, max-age=0, s-maxage=${ttl}`;
    headers['Vercel-CDN-Cache-Control'] = `s-maxage=${ttl}, stale-while-revalidate=${ttl * 2}`;
  } else {
    headers['Cache-Control'] = 'no-store';
  }
  return { status: 200, headers, body: buf };
}

// ---------------------------------------------------------------------------
// 主处理
// ---------------------------------------------------------------------------
async function handleDnsQuery(ctx) {
  const conf = readConfig(ctx.env);

  const got = ctx.secret != null ? ctx.secret : (ctx.url.searchParams.get('secret') || '');
  if (!conf.secret) {
    console.warn('[warn] DOH_SECRET not set — path is unprotected');
  } else if (got !== conf.secret) {
    return textResponse(404, 'not found');
  }

  const ip = clientIP(ctx.header);
  if (rateLimited(ip, conf.ratePerMin)) return textResponse(429, 'rate limited');

  let wire = null;
  try {
    if (ctx.method === 'POST') {
      const ct = ctx.header('content-type') || '';
      if (!ct.includes('application/dns-message')) return textResponse(415, 'need application/dns-message');
      wire = await ctx.body();
    } else if (ctx.method === 'GET') {
      const sp = ctx.url.searchParams;
      const dns = sp.get('dns');
      if (dns) {
        wire = b64urlDecode(dns);
      } else if (sp.get('name') && sp.get('type')) {
        // 测试用：?name=google.com&type=A
        wire = buildTestQuery(sp.get('name'), sp.get('type'));
      } else {
        return textResponse(400, 'use POST application/dns-message, GET ?dns=, or GET ?name=&type=');
      }
    } else {
      return textResponse(405, 'method not allowed');
    }
    if (!wire || wire.length < 12) throw new Error('empty/invalid query');
    if (wire.length > MAX_BODY) throw new Error('body too large');
  } catch (e) {
    return textResponse(400, 'bad request: ' + e.message);
  }

  let parsed = null;
  try { parsed = parseQuery(wire); } catch { /* 解析不了就原样透传 */ }

  let ecs;
  try {
    ecs = resolveEcs(ctx, conf, ip);
  } catch (e) {
    return textResponse(e.status || 400, e.message);
  }
  if (parsed && !parsed.malformed && ecs.action !== 'passthrough') {
    wire = applyEcs(
      wire,
      parsed,
      ecs.action === 'set' ? ecs.subnet : null,
      ecs.replaceExisting,
    );
    // applyEcs 只动 ECS 选项，不再整包 parseQuery 一次：
    // cacheKey 依赖的 name/qtype/qclass/DO/CD 都不变，ECS 直接由已知 subnet 给出。
    if (ecs.action === 'strip') {
      parsed.ecs = null;
    } else if (ecs.action === 'set') {
      if (!parsed.ecs || ecs.replaceExisting) parsed.ecs = { key: ecs.subnet.key };
    }
  }

  // ECS 是缓存键的一部分：代理组（无 ECS，要海外节点）与 ECS 组
  // （要就近节点）即使共用同一部署，也不会拿到彼此的缓存响应。
  const key = cacheKey(parsed);

  // Vercel 边缘缓存只放行安全的请求：
  // - GET：CDN 只能按 URL 做缓存键，POST 不行
  // - 无 ecs=client / ECS_MODE=client：它们按客户端 IP 注入，URL 里看不出来，缓存会串
  // - DNS ID=0：CDN 缓存的是二进制报文，没法按请求改写 ID
  const requestedEcs = ctx.url.searchParams.get('ecs');
  const clientDerivedEcs =
    conf.ecsMode === 'client' ||
    (requestedEcs != null && ['client', '1', 'true'].includes(requestedEcs.trim().toLowerCase()));
  const cdnCacheable =
    ctx.platform === 'vercel' &&
    ctx.method === 'GET' &&
    !clientDerivedEcs &&
    Boolean(parsed) && !parsed.malformed && parsed.id === 0;

  if (key) {
    const hit = cacheGet(key, parsed.id);
    if (hit) {
      const ttl = Math.max(conf.cdnTtlMin, Math.min(hit.ttl, conf.cdnTtlMax));
      return dnsResponse(hit.buf, { ttl, cacheable: cdnCacheable });
    }
  }

  let out;
  try {
    out = await tryUpstreams(wire, conf);
  } catch (e) {
    console.error('[error] all upstreams failed:', e.message);
    return dnsResponse(servfail(parsed ? parsed.id : 0));
  }

  const ttl = key ? cachePut(key, out) : Math.max(30, Math.min(minTtl(out), 3600));
  return dnsResponse(out, {
    ttl: Math.max(conf.cdnTtlMin, Math.min(ttl, conf.cdnTtlMax)),
    cacheable: cdnCacheable,
  });
}

function handleHealth(ctx) {
  const conf = readConfig(ctx.env);
  return {
    status: 200,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
    body: JSON.stringify({
      ok: true,
      platform: ctx.platform || 'unknown',
      region: ctx.region || 'unknown',
      upstream: conf.primary,
      fallback: conf.fallback,
      ecs_mode: conf.ecsMode,
      ecs_subnet_configured: Boolean(conf.ecsSubnet),
    }),
  };
}

module.exports = {
  QTYPE,
  DEFAULTS,
  readConfig,
  parseQuery,
  parseSubnet,
  clientSubnet,
  applyEcs,
  cacheKey,
  minTtl,
  servfail,
  b64urlDecode,
  tryUpstreams,
  clientIP,
  handleDnsQuery,
  handleHealth,
  textEncoder,
};
