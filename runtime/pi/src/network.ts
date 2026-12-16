import { execFileSync } from "node:child_process";
import { lookup as defaultDnsLookup } from "node:dns";
import { Resolver } from "node:dns/promises";
import { EventEmitter } from "node:events";
import { isIP } from "node:net";
import { Client, EnvHttpProxyAgent, Pool, install, setGlobalDispatcher, type Dispatcher } from "undici";

// Model credentials may use arbitrary custom header names. Fetch's default
// redirect handling only protects selected standard headers, so the isolated
// worker follows redirects explicitly and only within the original origin.
const redirects = new Set([301, 302, 303, 307, 308]);
const PRE_TLS_RETRY_DELAYS_MS = [150, 350, 600];
const AUTO_SELECT_FAMILY_TIMEOUT_MS = 2_000;
const CONNECT_TIMEOUT_MS = 20_000;
const DEFAULT_PUBLIC_DNS_SERVERS = ["223.5.5.5", "119.29.29.29", "1.1.1.1"];
// OpenSSL 3.5+/4.x sends a >1.6KB post-quantum (X25519MLKEM768) TLS 1.3 ClientHello
// that fragments across TCP segments and triggers deterministic ECONNRESET on many
// middleboxes, SNI routers, SLBs, and proxy tunnels. Classic ECDH curves keep the
// ClientHello ~386B in a single TCP segment.
const CLASSIC_ECDH_CURVES = "X25519:prime256v1:secp384r1";

interface ProxySettings {
  httpProxy?: string;
  httpsProxy?: string;
  noProxy?: string;
  source: "env" | "os" | "none";
}

interface TransportProfile {
  id: "default" | "ipv4-h2" | "ipv4-tls12" | "direct-clean-dns" | "os-proxy";
  allowH2: boolean;
  ipv4Only: boolean;
  tls12Compat: boolean;
  disableSessionReuse: boolean;
  useOsProxy?: boolean;
  useCleanPublicDns?: boolean;
}

const BASE_PROFILES: readonly TransportProfile[] = [
  { id: "default", allowH2: false, ipv4Only: false, tls12Compat: false, disableSessionReuse: false },
  { id: "ipv4-h2", allowH2: true, ipv4Only: true, tls12Compat: false, disableSessionReuse: true },
  { id: "ipv4-tls12", allowH2: false, ipv4Only: true, tls12Compat: true, disableSessionReuse: true },
];

const DIRECT_CLEAN_DNS_PROFILE: TransportProfile = {
  id: "direct-clean-dns",
  allowH2: false,
  ipv4Only: true,
  tls12Compat: false,
  disableSessionReuse: true,
  useCleanPublicDns: true,
};

const DIRECT_PROXY_SETTINGS: ProxySettings = {
  noProxy: "*",
  source: "none",
};

const OS_PROXY_PROFILE: TransportProfile = {
  id: "os-proxy",
  allowH2: false,
  ipv4Only: false,
  tls12Compat: false,
  disableSessionReuse: true,
  useOsProxy: true,
};

const dispatcherCache = new Map<string, Dispatcher>();
const preferredProfileByOrigin = new Map<string, TransportProfile["id"]>();
const cleanDnsCache = new Map<string, { expiresAt: number; addresses: string[] }>();
const preConnectErrors = new WeakSet<object>();
let cachedOsProxy: { expiresAt: number; value: ProxySettings | undefined } | undefined;

function blocked(message: string): Response {
  return new Response(JSON.stringify({ error: { type: "invalid_request_error", message: "Local model transport: " + message } }),
    { status: 400, headers: { "Content-Type": "application/json" } });
}

export function normalizeProxyUrl(raw: string | undefined, defaultScheme = "http"): string | undefined {
  const trimmed = raw?.trim();
  if (!trimmed) return undefined;
  let candidate = trimmed;
  if (/^socks5h:\/\//i.test(candidate)) {
    candidate = "socks5://" + candidate.slice("socks5h://".length);
  } else if (/^socks4a?:\/\//i.test(candidate)) {
    candidate = "socks://" + candidate.replace(/^socks4a?:\/\//i, "");
  } else if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) {
    candidate = `${defaultScheme}://${candidate}`;
  }
  if (!URL.canParse(candidate)) return undefined;
  const parsed = new URL(candidate);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:" && parsed.protocol !== "socks5:" && parsed.protocol !== "socks:") {
    return undefined;
  }
  return candidate;
}

export function resolveEnvProxySettings(env: NodeJS.ProcessEnv = process.env): ProxySettings {
  const allProxy = normalizeProxyUrl(env.all_proxy ?? env.ALL_PROXY);
  const httpProxy = normalizeProxyUrl(env.http_proxy ?? env.HTTP_PROXY) ?? allProxy;
  const httpsProxy = normalizeProxyUrl(env.https_proxy ?? env.HTTPS_PROXY) ?? httpProxy ?? allProxy;
  const noProxy = env.no_proxy ?? env.NO_PROXY;
  return {
    httpProxy,
    httpsProxy,
    noProxy,
    source: httpProxy || httpsProxy ? "env" : "none",
  };
}

export function isLoopbackOrPrivateHost(rawHostname: string): boolean {
  const host = rawHostname.replace(/^\[(.+)\]$/, "$1").replace(/\.$/, "").toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
    return true;
  }
  const family = isIP(host);
  if (family === 4) {
    const parts = host.split(".").map(Number);
    if (parts[0] === 127 || parts[0] === 10 || parts[0] === 0) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    return false;
  }
  if (family === 6) {
    return host === "::1" || host === "::" || host.startsWith("fc") || host.startsWith("fd") || host.startsWith("fe80:");
  }
  return false;
}

// RFC 2544 benchmark range (198.18.0.0/15) and ULA (fc00::/7) are used as TUN Fake-IPs
// by Clash, Mihomo, Surge, and sing-box. When those tools are turned off, stale Fake-IP
// entries cached in OS or VMware NAT DNS fail with ECONNRESET until real DNS is queried.
export function isFakeIpAddress(rawAddress: string): boolean {
  const addr = rawAddress.replace(/^\[(.+)\]$/, "$1").toLowerCase();
  const family = isIP(addr);
  if (family === 4) {
    const parts = addr.split(".").map(Number);
    return parts[0] === 198 && (parts[1] === 18 || parts[1] === 19);
  }
  if (family === 6) {
    return addr.startsWith("fc") || addr.startsWith("fd");
  }
  return false;
}

const DOMESTIC_MODEL_HOST_SUFFIXES = [
  ".cn",
  ".deepseek.com",
  ".aliyuncs.com",
  ".volces.com",
  ".baidubce.com",
  ".tencentcloudapi.com",
  ".myqcloud.com",
  ".minimaxi.com",
  ".minimax.chat",
  ".stepfun.com",
  ".lingyiwanwu.com",
  ".xf-yun.com",
];

const DOMESTIC_MODEL_EXACT_HOSTS = new Set([
  "api.deepseek.com",
  "dashscope.aliyuncs.com",
  "api.lkeap.cloud.tencent.com",
  "api.minimaxi.com",
  "api.minimax.chat",
  "api.stepfun.com",
  "api.lingyiwanwu.com",
  "spark-api-open.xf-yun.com",
]);

export function isDomesticModelHost(rawHostname: string): boolean {
  const host = rawHostname.replace(/^\[(.+)\]$/, "$1").replace(/\.$/, "").toLowerCase();
  if (!host || isIP(host) !== 0 || isLoopbackOrPrivateHost(host)) return false;
  if (DOMESTIC_MODEL_EXACT_HOSTS.has(host)) return true;
  return DOMESTIC_MODEL_HOST_SUFFIXES.some(suffix => host.endsWith(suffix));
}

export function isLocalClientProxy(proxy: ProxySettings): boolean {
  const urls = [proxy.httpProxy, proxy.httpsProxy].filter((v): v is string => Boolean(v));
  if (urls.length === 0) return false;
  return urls.every(raw => {
    if (!URL.canParse(raw)) return false;
    return isLoopbackOrPrivateHost(new URL(raw).hostname);
  });
}

async function resolveCleanPublicIpv4(hostname: string): Promise<string[]> {
  const now = Date.now();
  const cached = cleanDnsCache.get(hostname);
  if (cached && now < cached.expiresAt) return cached.addresses;

  const customServers = process.env.CYBERSTRIKE_CLEAN_DNS_SERVERS
    ?.split(/[,\s]+/)
    .map(s => s.trim())
    .filter(Boolean);
  const resolver = new Resolver();
  resolver.setServers(customServers?.length ? customServers : DEFAULT_PUBLIC_DNS_SERVERS);

  let timer: NodeJS.Timeout | undefined;
  try {
    const resolved = await Promise.race([
      resolver.resolve4(hostname),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          resolver.cancel();
          reject(new Error("Clean DNS resolution timed out"));
        }, 2_500);
      }),
    ]);
    const valid = resolved.filter(ip => isIP(ip) === 4 && !isFakeIpAddress(ip));
    if (valid.length > 0) {
      cleanDnsCache.set(hostname, { expiresAt: now + 60_000, addresses: valid });
      return valid;
    }
  } catch {
    // Fall back to system DNS lookup below if UDP 53 to public resolvers is blocked.
  } finally {
    if (timer) clearTimeout(timer);
  }
  return [];
}

function cleanPublicDnsLookup(
  hostname: string,
  options: { all?: boolean },
  callback: (err: NodeJS.ErrnoException | null, address: string | { address: string; family: number }[], family?: number) => void,
): void {
  if (isIP(hostname) !== 0 || isLoopbackOrPrivateHost(hostname)) {
    defaultDnsLookup(hostname, options as any, callback as any);
    return;
  }
  void resolveCleanPublicIpv4(hostname).then(addresses => {
    if (addresses.length > 0) {
      if (options?.all) {
        callback(null, addresses.map(address => ({ address, family: 4 })));
      } else {
        callback(null, addresses[0], 4);
      }
      return;
    }
    defaultDnsLookup(hostname, options as any, callback as any);
  });
}

export function parseDarwinScutilProxy(output: string): ProxySettings | undefined {
  const field = (name: string): string | undefined => {
    const match = output.match(new RegExp(`^\\s*${name}\\s*:\\s*(.+?)\\s*$`, "m"));
    return match?.[1]?.trim();
  };
  let httpProxy: string | undefined;
  let httpsProxy: string | undefined;
  if (field("HTTPEnable") === "1" && field("HTTPProxy")) {
    const port = field("HTTPPort") || "80";
    httpProxy = normalizeProxyUrl(`${field("HTTPProxy")}:${port}`, "http");
  }
  if (field("HTTPSEnable") === "1" && field("HTTPSProxy")) {
    const port = field("HTTPSPort") || "443";
    httpsProxy = normalizeProxyUrl(`${field("HTTPSProxy")}:${port}`, "http");
  }
  if (!httpProxy && !httpsProxy && field("SOCKSEnable") === "1" && field("SOCKSProxy")) {
    const port = field("SOCKSPort") || "1080";
    const socks = normalizeProxyUrl(`socks5://${field("SOCKSProxy")}:${port}`);
    httpProxy = socks;
    httpsProxy = socks;
  }
  if (!httpProxy && !httpsProxy) return undefined;
  return { httpProxy: httpProxy ?? httpsProxy, httpsProxy: httpsProxy ?? httpProxy, source: "os" };
}

export function parseWindowsRegProxy(output: string): ProxySettings | undefined {
  const enabledMatch = output.match(/^\s*ProxyEnable\s+REG_DWORD\s+(0x[0-9a-fA-F]+|\d+)\s*$/m);
  if (!enabledMatch || Number(enabledMatch[1]) !== 1) return undefined;
  const serverMatch = output.match(/^\s*ProxyServer\s+REG_SZ\s+(.+?)\s*$/m);
  const rawServer = serverMatch?.[1]?.trim();
  if (!rawServer) return undefined;
  let httpProxy: string | undefined;
  let httpsProxy: string | undefined;
  let socksProxy: string | undefined;
  if (rawServer.includes("=")) {
    for (const part of rawServer.split(";")) {
      const [k, v] = part.split("=", 2).map(s => s?.trim());
      if (!k || !v) continue;
      const lower = k.toLowerCase();
      if (lower === "http") httpProxy = normalizeProxyUrl(v, "http");
      else if (lower === "https") httpsProxy = normalizeProxyUrl(v, "http");
      else if (lower === "socks") socksProxy = normalizeProxyUrl(v, "socks5");
    }
  } else {
    httpProxy = normalizeProxyUrl(rawServer, "http");
    httpsProxy = httpProxy;
  }
  httpProxy = httpProxy ?? httpsProxy ?? socksProxy;
  httpsProxy = httpsProxy ?? httpProxy ?? socksProxy;
  if (!httpProxy && !httpsProxy) return undefined;
  const overrideMatch = output.match(/^\s*ProxyOverride\s+REG_SZ\s+(.+?)\s*$/m);
  const noProxy = overrideMatch?.[1]
    ?.split(";")
    .map(s => s.trim())
    .filter(s => s && s.toLowerCase() !== "<local>" && !s.includes("*"))
    .join(",");
  return { httpProxy, httpsProxy, noProxy: noProxy || undefined, source: "os" };
}

function readOsSystemProxy(): ProxySettings | undefined {
  const override = process.env.CYBERSTRIKE_OS_SYSTEM_PROXY_OVERRIDE;
  if (override !== undefined) {
    const normalized = normalizeProxyUrl(override);
    return normalized ? { httpProxy: normalized, httpsProxy: normalized, source: "os" } : undefined;
  }
  if (process.env.CYBERSTRIKE_DISABLE_OS_PROXY === "1") return undefined;
  const now = Date.now();
  if (cachedOsProxy && now < cachedOsProxy.expiresAt) return cachedOsProxy.value;
  let detected: ProxySettings | undefined;
  try {
    if (process.platform === "darwin") {
      const out = execFileSync("scutil", ["--proxy"], { encoding: "utf8", timeout: 1_500, stdio: ["ignore", "pipe", "ignore"] });
      detected = parseDarwinScutilProxy(out);
    } else if (process.platform === "win32") {
      const out = execFileSync("reg", ["query", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"], {
        encoding: "utf8",
        timeout: 1_500,
        stdio: ["ignore", "pipe", "ignore"],
        windowsHide: true,
      });
      detected = parseWindowsRegProxy(out);
    }
  } catch {
    detected = undefined;
  }
  cachedOsProxy = { expiresAt: now + 30_000, value: detected };
  return detected;
}

// Only retry errors that provably occurred before TLS handshake completion or
// TCP/CONNECT tunnel setup, where zero HTTP request bytes reached the origin.
export function isPreResponseConnectError(error: unknown): boolean {
  const seen = new Set<unknown>();
  let current: unknown = error;
  while (typeof current === "object" && current !== null && !seen.has(current)) {
    seen.add(current);
    const err = current as { message?: unknown; code?: unknown; name?: unknown; cause?: unknown };
    const message = typeof err.message === "string" ? err.message.toLowerCase() : "";
    const code = typeof err.code === "string" ? err.code.toLowerCase() : "";
    const name = typeof err.name === "string" ? err.name.toLowerCase() : "";
    if (/cert_|certificate|self[- ]signed|altname|untrusted/.test(message + " " + code)) {
      return false;
    }
    if (preConnectErrors.has(current)) {
      return true;
    }
    if (
      message.includes("before secure tls connection was established") ||
      message.includes("tls handshake") ||
      message.includes("ssl routines") ||
      message.includes("reset before headers") ||
      message.includes("upstream connect") ||
      code === "und_err_connect_timeout" ||
      code === "econnrefused" ||
      code === "eai_again" ||
      name === "connecttimeouterror" ||
      name === "proxyconnectionerror" ||
      /\bconnect\s+(?:econnreset|econnaborted|econnrefused|etimedout)\b/.test(message)
    ) {
      return true;
    }
    current = err.cause;
  }
  return false;
}

function abortableDelay(ms: number, signal?: AbortSignal | null): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new DOMException("The operation was aborted.", "AbortError"));
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason ?? new DOMException("The operation was aborted.", "AbortError"));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

const ignoreUndiciDispatcherError = () => {};

function withUndiciErrorListener<T extends Dispatcher>(dispatcher: T): T {
  if (dispatcher instanceof EventEmitter) {
    EventEmitter.prototype.on.call(dispatcher, "error", ignoreUndiciDispatcherError);
  }
  return dispatcher;
}

function createUndiciClient(origin: URL | string, options: Client.Options): Dispatcher {
  const client = withUndiciErrorListener(new Client(origin, options));
  client.on("connectionError", (_origin, _targets, err) => {
    if (typeof err === "object" && err !== null) {
      preConnectErrors.add(err);
    }
  });
  return client;
}

function createUndiciOriginDispatcher(origin: URL | string, options: Pool.Options): Dispatcher {
  if (options.connections === 1) {
    return createUndiciClient(origin, options);
  }
  return withUndiciErrorListener(new Pool(origin, {
    ...options,
    factory: createUndiciClient,
  }));
}

function getDispatcherForProfile(profile: TransportProfile, proxy: ProxySettings): Dispatcher {
  const key = `${profile.id}|${proxy.httpProxy ?? ""}|${proxy.httpsProxy ?? ""}|${proxy.noProxy ?? ""}`;
  const existing = dispatcherCache.get(key);
  if (existing) return existing;

  const directConnectOpts = {
    autoSelectFamilyAttemptTimeout: AUTO_SELECT_FAMILY_TIMEOUT_MS,
    ecdhCurve: CLASSIC_ECDH_CURVES,
    ...(profile.ipv4Only ? { family: 4, autoSelectFamily: false } : {}),
    ...(profile.allowH2 ? { preferH2: true } : {}),
    ...(profile.tls12Compat ? { maxVersion: "TLSv1.2" as const, ciphers: "DEFAULT:@SECLEVEL=1" } : {}),
    ...(profile.disableSessionReuse ? { maxCachedSessions: 0 } : {}),
    ...(profile.useCleanPublicDns ? { lookup: cleanPublicDnsLookup } : {}),
  };

  // Used by ProxyAgent / Socks5ProxyAgent when upgrading a tunnel socket to TLS.
  const requestTlsOpts = {
    ecdhCurve: CLASSIC_ECDH_CURVES,
    ALPNProtocols: profile.allowH2 ? ["h2", "http/1.1"] : ["http/1.1"],
    ...(profile.allowH2 ? { preferH2: true } : {}),
    ...(profile.tls12Compat ? { maxVersion: "TLSv1.2" as const, ciphers: "DEFAULT:@SECLEVEL=1" } : {}),
    ...(profile.disableSessionReuse ? { maxCachedSessions: 0 } : {}),
  } as unknown as EnvHttpProxyAgent.Options["requestTls"];

  // Never set proxyTls unless the proxy itself uses https://. Undici's Socks5ProxyAgent
  // treats any truthy proxyTls object as "connect to the SOCKS5 proxy over TLS".
  const usesHttpsProxyServer = Boolean(
    proxy.httpProxy?.toLowerCase().startsWith("https://") ||
    proxy.httpsProxy?.toLowerCase().startsWith("https://"),
  );
  const proxyTlsOpts = usesHttpsProxyServer
    ? ({ autoSelectFamilyAttemptTimeout: AUTO_SELECT_FAMILY_TIMEOUT_MS, ecdhCurve: CLASSIC_ECDH_CURVES } as unknown as EnvHttpProxyAgent.Options["proxyTls"])
    : undefined;

  const created = withUndiciErrorListener(new EnvHttpProxyAgent({
    allowH2: profile.allowH2,
    proxyTunnel: true,
    connectTimeout: CONNECT_TIMEOUT_MS,
    headersTimeout: 180_000,
    bodyTimeout: 180_000,
    httpProxy: proxy.httpProxy,
    httpsProxy: proxy.httpsProxy,
    ...(proxy.noProxy !== undefined ? { noProxy: proxy.noProxy } : {}),
    connect: directConnectOpts as unknown as EnvHttpProxyAgent.Options["connect"],
    requestTls: requestTlsOpts,
    ...(proxyTlsOpts ? { proxyTls: proxyTlsOpts } : {}),
    clientFactory: (origin, opts) => createUndiciOriginDispatcher(origin, opts as Pool.Options),
    factory: createUndiciOriginDispatcher,
  }));
  dispatcherCache.set(key, created);
  return created;
}

function matchesNoProxy(hostname: string, port: number, noProxy?: string): boolean {
  if (!noProxy?.trim()) return false;
  const host = hostname.replace(/^\[(.+)\]$/, "$1").replace(/\.$/, "").toLowerCase();
  for (const raw of noProxy.split(/[,\s]+/)) {
    if (!raw) continue;
    if (raw === "*") return true;
    const m = raw.match(/^\*?\.?([^:]+?)(?::(\d+))?$/);
    if (!m) continue;
    const entryHost = m[1].replace(/\.$/, "").toLowerCase();
    const entryPort = m[2] ? Number(m[2]) : 0;
    if (entryPort && entryPort !== port) continue;
    if (!raw.startsWith("*.") && host === entryHost) return true;
    if (host.endsWith("." + entryHost)) return true;
  }
  return false;
}

function describeRoute(target: URL, proxy: ProxySettings): string {
  const defaultPort = target.protocol === "https:" ? 443 : 80;
  if (matchesNoProxy(target.hostname, Number(target.port) || defaultPort, proxy.noProxy)) {
    return "direct";
  }
  const chosen = target.protocol === "https:" ? proxy.httpsProxy : proxy.httpProxy;
  if (!chosen) return "direct";
  try {
    const parsed = new URL(chosen);
    return `proxy ${parsed.protocol}//${parsed.host}`;
  } catch {
    return "proxy";
  }
}

function annotateConnectError(error: unknown, target: URL, proxy: ProxySettings): unknown {
  if (!(error instanceof Error)) return error;
  const tag = `[endpoint=${target.host}, route=${describeRoute(target, proxy)}]`;
  if (error.message.includes("[endpoint=")) return error;
  const causeText = error.cause instanceof Error && error.cause.message && !error.message.includes(error.cause.message)
    ? `: ${error.cause.message}`
    : "";
  const wrapped = new Error(`${error.message}${causeText} ${tag}`, { cause: error });
  const code = (error as NodeJS.ErrnoException).code ?? (error.cause as NodeJS.ErrnoException | undefined)?.code;
  if (code) (wrapped as NodeJS.ErrnoException).code = code;
  return wrapped;
}

function candidateStages(url: URL, envProxy: ProxySettings): { profile: TransportProfile; proxy: ProxySettings }[] {
  const stages: { profile: TransportProfile; proxy: ProxySettings }[] = BASE_PROFILES.map(profile => ({ profile, proxy: envProxy }));
  if (envProxy.source === "none" && !isLoopbackOrPrivateHost(url.hostname)) {
    // Bypass stale Clash/Mihomo TUN Fake-IP (198.18.0.0/15) cached in OS or VMware NAT DNS
    // after the user turns off their proxy client.
    stages.push({ profile: DIRECT_CLEAN_DNS_PROFILE, proxy: DIRECT_PROXY_SETTINGS });
    const osProxy = readOsSystemProxy();
    if (osProxy) {
      stages.push({ profile: OS_PROXY_PROFILE, proxy: osProxy });
    }
  } else if (
    envProxy.source === "env" &&
    isLocalClientProxy(envProxy) &&
    isDomesticModelHost(url.hostname) &&
    !matchesNoProxy(url.hostname, Number(url.port) || (url.protocol === "https:" ? 443 : 80), envProxy.noProxy)
  ) {
    // When a local/LAN proxy client (e.g. Clash on 127.0.0.1 or VMware host 192.168.x.1)
    // is turned off while HTTP_PROXY/HTTPS_PROXY remains in the shell environment, fall back
    // to direct connection for official domestic model APIs such as DeepSeek.
    stages.push({ profile: DIRECT_CLEAN_DNS_PROFILE, proxy: DIRECT_PROXY_SETTINGS });
  }
  const preferred = preferredProfileByOrigin.get(url.origin);
  if (!preferred) return stages;
  const idx = stages.findIndex(s => s.profile.id === preferred);
  if (idx <= 0) return stages;
  return [stages[idx], ...stages.slice(0, idx), ...stages.slice(idx + 1)];
}

async function fetchHop(
  upstreamFetch: typeof fetch,
  url: URL,
  method: string,
  headers: Headers,
  body: ArrayBuffer | undefined,
  signal: AbortSignal | undefined,
): Promise<Response> {
  const envProxy = resolveEnvProxySettings();
  const stages = candidateStages(url, envProxy);
  let lastProxy = envProxy;
  for (let attempt = 0; attempt < stages.length; attempt++) {
    signal?.throwIfAborted?.();
    const { profile, proxy } = stages[attempt];
    lastProxy = proxy;
    const dispatcher = getDispatcherForProfile(profile, proxy);
    const request = new Request(url, {
      method,
      headers,
      body: method === "GET" || method === "HEAD" ? undefined : body,
      signal,
      redirect: "manual",
    });
    try {
      const response = await upstreamFetch(request, { dispatcher } as RequestInit);
      if (profile.id !== "default") {
        preferredProfileByOrigin.set(url.origin, profile.id);
      }
      return response;
    } catch (error) {
      if (signal?.aborted || !isPreResponseConnectError(error)) {
        throw error;
      }
      if (attempt >= stages.length - 1) {
        const diagnosticProxy = envProxy.source === "env" ? envProxy : lastProxy;
        throw annotateConnectError(error, url, diagnosticProxy);
      }
      const delay = PRE_TLS_RETRY_DELAYS_MS[Math.min(attempt, PRE_TLS_RETRY_DELAYS_MS.length - 1)];
      await abortableDelay(delay, signal);
    }
  }
  throw new Error(`Model connection failed [endpoint=${url.host}, route=${describeRoute(url, lastProxy)}]`);
}

async function modelFetch(upstreamFetch: typeof fetch, input: string | URL | Request, init?: RequestInit): Promise<Response> {
  const initial = new Request(input, { ...init, redirect: "manual" });
  let currentUrl = new URL(initial.url);
  const origin = currentUrl.origin;
  let method = initial.method;
  let headers = new Headers(initial.headers);
  const signal = initial.signal;
  const body = initial.body ? await initial.clone().arrayBuffer() : undefined;
  for (let hop = 0; hop <= 10; hop++) {
    const response = await fetchHop(upstreamFetch, currentUrl, method, headers, body, signal);
    if (!redirects.has(response.status)) return response;
    const location = response.headers.get("location");
    if (!location) return response;
    const target = new URL(location, currentUrl);
    await response.body?.cancel();
    if (target.origin !== origin) return blocked("cross-origin redirect blocked; use the final trusted model endpoint");
    if (hop === 10) return blocked("redirect limit exceeded");
    const dropBody = response.status === 303 || ((response.status === 301 || response.status === 302) && method === "POST");
    method = dropBody && method !== "HEAD" ? "GET" : method;
    headers = new Headers(headers);
    if (dropBody) { headers.delete("content-type"); headers.delete("content-length"); }
    currentUrl = target;
  }
  return blocked("redirect limit exceeded");
}

export function installModelFetchPolicy(): void {
  const envProxy = resolveEnvProxySettings();
  setGlobalDispatcher(getDispatcherForProfile(BASE_PROFILES[0], envProxy));
  // The Pi SDK does not run its CLI dispatcher setup. Install npm Undici's
  // fetch and matching web types before wrapping fetch for the model SDKs.
  install();
  const upstreamFetch = globalThis.fetch;
  globalThis.fetch = (input, init) => modelFetch(upstreamFetch, input, init);
}
