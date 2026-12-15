import dns from 'node:dns/promises';
import net from 'node:net';
import { OuterheavenError, sanitizeHttpBody, scrubSecrets } from '../runner/errors.js';

export type IpClassification =
  | 'public'
  | 'loopback'
  | 'private'
  | 'link_local'
  | 'metadata'
  | 'multicast'
  | 'unspecified'
  | 'reserved';

export interface DnsLookupResult {
  address: string;
  family: number;
}

export type DnsResolverFn = (hostname: string) => Promise<DnsLookupResult[]>;

export interface EndpointPolicyOptions {
  allowLocalHttp?: boolean;
  allowPrivate?: boolean;
  maxRedirects?: number;
  timeoutMs?: number;
  maxResponseBytes?: number;
  dnsResolver?: DnsResolverFn;
}

export interface ValidatedEndpoint {
  url: URL;
  resolvedIps: string[];
  classification: IpClassification;
  isLocalDev: boolean;
}

const METADATA_HOSTNAMES = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'metadata.azure.com',
  'metadata.aws.internal',
  'instance-data',
  'instance-data.ec2.internal',
]);

const LOCAL_DEV_HOSTNAMES = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

function parseIpv4ToUint32(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    value = ((value << 8) | n) >>> 0;
  }
  return value;
}

function inCidrV4(ipNum: number, network: string, prefixLen: number): boolean {
  const netNum = parseIpv4ToUint32(network);
  if (netNum === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipNum & mask) === (netNum & mask);
}

function expandIpv6(ip: string): string[] | null {
  const cleaned = ip.toLowerCase().split('%')[0];
  if (!cleaned) return null;

  // Handle IPv4-mapped IPv6 like ::ffff:169.254.169.254
  const lastColon = cleaned.lastIndexOf(':');
  let working = cleaned;
  if (lastColon !== -1 && cleaned.slice(lastColon + 1).includes('.')) {
    const v4Part = cleaned.slice(lastColon + 1);
    const v4Num = parseIpv4ToUint32(v4Part);
    if (v4Num === null) return null;
    const hi = ((v4Num >>> 16) & 0xffff).toString(16);
    const lo = (v4Num & 0xffff).toString(16);
    working = `${cleaned.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const sides = working.split('::');
  if (sides.length > 2) return null;
  const left = sides[0] ? sides[0].split(':') : [];
  const right = sides.length === 2 && sides[1] ? sides[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (sides.length === 1 && left.length !== 8) return null;
  if (sides.length === 2 && missing < 1) return null;

  const full = [
    ...left,
    ...Array.from({ length: Math.max(0, missing) }, () => '0'),
    ...right,
  ];
  if (full.length !== 8) return null;
  for (const h of full) {
    if (!/^[0-9a-f]{1,4}$/.test(h)) return null;
  }
  return full.map((h) => h.padStart(4, '0'));
}

export function classifyIpAddress(rawIp: string): IpClassification {
  const ip = rawIp.trim().replace(/^\[|\]$/g, '');
  const version = net.isIP(ip);

  if (version === 4) {
    const num = parseIpv4ToUint32(ip);
    if (num === null) return 'reserved';
    if (ip === '169.254.169.254' || ip === '100.100.100.200' || ip === '169.254.170.2') {
      return 'metadata';
    }
    if (inCidrV4(num, '0.0.0.0', 8)) return 'unspecified';
    if (inCidrV4(num, '127.0.0.0', 8)) return 'loopback';
    if (inCidrV4(num, '169.254.0.0', 16)) return 'link_local';
    if (inCidrV4(num, '10.0.0.0', 8)) return 'private';
    if (inCidrV4(num, '172.16.0.0', 12)) return 'private';
    if (inCidrV4(num, '192.168.0.0', 16)) return 'private';
    if (inCidrV4(num, '100.64.0.0', 10)) return 'private'; // CGNAT
    if (inCidrV4(num, '224.0.0.0', 4)) return 'multicast';
    if (inCidrV4(num, '240.0.0.0', 4)) return 'reserved';
    if (inCidrV4(num, '192.0.0.0', 24) || inCidrV4(num, '198.18.0.0', 15)) return 'reserved';
    return 'public';
  }

  if (version === 6) {
    const groups = expandIpv6(ip);
    if (!groups) return 'reserved';

    // Check IPv4-mapped IPv6 ::ffff:a.b.c.d
    if (
      groups[0] === '0000' &&
      groups[1] === '0000' &&
      groups[2] === '0000' &&
      groups[3] === '0000' &&
      groups[4] === '0000' &&
      groups[5] === 'ffff'
    ) {
      const hi = parseInt(groups[6], 16);
      const lo = parseInt(groups[7], 16);
      const mappedV4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      return classifyIpAddress(mappedV4);
    }

    const joined = groups.join(':');
    if (joined === '0000:0000:0000:0000:0000:0000:0000:0000') return 'unspecified';
    if (joined === '0000:0000:0000:0000:0000:0000:0000:0001') return 'loopback';
    if (joined === 'fd00:0ec2:0000:0000:0000:0000:0000:0254') return 'metadata';

    const firstWord = parseInt(groups[0], 16);
    if ((firstWord & 0xff00) === 0xff00) return 'multicast'; // ff00::/8
    if ((firstWord & 0xffc0) === 0xfe80) return 'link_local'; // fe80::/10
    if ((firstWord & 0xfe00) === 0xfc00) return 'private'; // fc00::/7 ULA
    if (groups[0] === '2001' && groups[1] === '0db8') return 'reserved';
    return 'public';
  }

  return 'reserved';
}

const defaultDnsResolver: DnsResolverFn = async (hostname: string) => {
  const results = await dns.lookup(hostname, { all: true, verbatim: true });
  return results.map((r) => ({ address: r.address, family: r.family }));
};

export async function validateEndpointUrl(
  rawUrl: string,
  options: EndpointPolicyOptions = {}
): Promise<ValidatedEndpoint> {
  const allowLocalHttp = options.allowLocalHttp ?? true;
  const allowPrivate = options.allowPrivate ?? false;
  const resolver = options.dnsResolver ?? defaultDnsResolver;

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new OuterheavenError('ENDPOINT_POLICY_DENIED', `Malformed target URL: "${rawUrl}".`);
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new OuterheavenError(
      'ENDPOINT_POLICY_DENIED',
      `Disallowed URL scheme "${parsed.protocol}". Only https:// (or local dev http://) is permitted.`
    );
  }

  if (parsed.username || parsed.password) {
    throw new OuterheavenError(
      'ENDPOINT_POLICY_DENIED',
      'Credentials embedded in endpoint URLs are forbidden. Use apiKeyEnv instead.'
    );
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!hostname) {
    throw new OuterheavenError('ENDPOINT_POLICY_DENIED', 'Endpoint URL must include a valid hostname.');
  }

  if (METADATA_HOSTNAMES.has(hostname)) {
    throw new OuterheavenError(
      'ENDPOINT_POLICY_DENIED',
      `Endpoint hostname "${hostname}" is a blocked cloud metadata host.`
    );
  }

  const isLocalHostName = LOCAL_DEV_HOSTNAMES.has(hostname) || LOCAL_DEV_HOSTNAMES.has(`[${hostname}]`);

  let resolvedIps: string[] = [];
  const bareHost = hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(bareHost) !== 0) {
    resolvedIps = [bareHost];
  } else {
    let records: DnsLookupResult[];
    try {
      records = await resolver(bareHost);
    } catch (err) {
      throw new OuterheavenError(
        'ENDPOINT_POLICY_DENIED',
        `DNS resolution failed for "${hostname}": ${(err as Error).message}`
      );
    }
    if (!records || records.length === 0) {
      throw new OuterheavenError(
        'ENDPOINT_POLICY_DENIED',
        `DNS resolution returned zero addresses for "${hostname}".`
      );
    }
    resolvedIps = Array.from(new Set(records.map((r) => r.address)));
  }

  let primaryClassification: IpClassification = 'public';
  let allLoopback = true;

  for (const ip of resolvedIps) {
    const cls = classifyIpAddress(ip);
    if (cls !== 'loopback') allLoopback = false;

    if (cls === 'metadata' || cls === 'link_local' || cls === 'multicast' || cls === 'unspecified' || cls === 'reserved') {
      throw new OuterheavenError(
        'ENDPOINT_POLICY_DENIED',
        `Blocked endpoint IP "${ip}" (${cls}) for host "${hostname}".`
      );
    }

    if (cls === 'private') {
      if (!allowPrivate) {
        throw new OuterheavenError(
          'ENDPOINT_POLICY_DENIED',
          `Blocked private/internal endpoint IP "${ip}" for host "${hostname}". Explicit allowPrivateEndpoint is required.`
        );
      }
      primaryClassification = 'private';
    }

    if (cls === 'loopback') {
      if (!allowLocalHttp && !allowPrivate) {
        throw new OuterheavenError(
          'ENDPOINT_POLICY_DENIED',
          `Blocked loopback endpoint IP "${ip}" for host "${hostname}".`
        );
      }
      if (primaryClassification === 'public') {
        primaryClassification = 'loopback';
      }
    }
  }

  const isLocalDev = allLoopback && (isLocalHostName || primaryClassification === 'loopback');

  if (parsed.protocol === 'http:') {
    const allowedPlainHttp = (allowLocalHttp && isLocalDev) || (allowPrivate && (primaryClassification === 'private' || primaryClassification === 'loopback'));
    if (!allowedPlainHttp) {
      throw new OuterheavenError(
        'ENDPOINT_POLICY_DENIED',
        `Remote endpoint "${hostname}" requires https://. Plain http:// is only permitted for approved local development targets.`
      );
    }
  }

  return {
    url: parsed,
    resolvedIps,
    classification: primaryClassification,
    isLocalDev,
  };
}

export interface PolicyFetchResult {
  status: number;
  headers: Record<string, string>;
  bodyText: string;
  finalUrl: string;
  redirectsFollowed: number;
}

const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'set-cookie',
  'cookie',
  'x-api-key',
]);

export function sanitizeHeaders(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (SENSITIVE_HEADER_NAMES.has(lower)) {
      out[lower] = '[REDACTED]';
    } else {
      out[lower] = scrubSecrets(value);
    }
  });
  return out;
}

async function readBoundedResponseText(res: Response, maxBytes: number): Promise<string> {
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new OuterheavenError(
          'ENDPOINT_POLICY_DENIED',
          `Upstream response exceeded maximum allowed size of ${maxBytes} bytes.`
        );
      }
      chunks.push(value);
    }
  }

  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
}

export async function fetchWithEndpointPolicy(
  rawUrl: string,
  init: {
    method: string;
    headers?: Record<string, string>;
    body?: string;
    signal?: AbortSignal;
    extraSecrets?: string[];
  },
  policy: EndpointPolicyOptions = {},
  fetchImpl: typeof fetch = fetch
): Promise<PolicyFetchResult> {
  const maxRedirects = policy.maxRedirects ?? 5;
  const timeoutMs = policy.timeoutMs ?? 15_000;
  const maxResponseBytes = policy.maxResponseBytes ?? 2 * 1024 * 1024;
  const extraSecrets = init.extraSecrets ?? [];

  let currentUrl = rawUrl;
  let initialClassification: IpClassification | null = null;
  let redirectsFollowed = 0;

  while (true) {
    const validated = await validateEndpointUrl(currentUrl, policy);
    if (initialClassification === null) {
      initialClassification = validated.classification;
    } else if (
      initialClassification === 'public' &&
      validated.classification !== 'public'
    ) {
      throw new OuterheavenError(
        'ENDPOINT_POLICY_DENIED',
        `Redirect blocked: public endpoint attempted redirect to non-public target "${validated.url.hostname}" (${validated.classification}).`
      );
    }

    // Re-check DNS resolution immediately prior to request (mitigates DNS rebinding between checks)
    if (policy.dnsResolver) {
      const recheck = await validateEndpointUrl(currentUrl, policy);
      if (
        initialClassification === 'public' &&
        recheck.classification !== 'public'
      ) {
        throw new OuterheavenError(
          'ENDPOINT_POLICY_DENIED',
          `DNS rebinding detected for "${validated.url.hostname}": switched from public to ${recheck.classification}.`
        );
      }
      const prevSet = new Set(validated.resolvedIps);
      const changed = recheck.resolvedIps.some((ip) => !prevSet.has(ip));
      if (changed && recheck.classification !== 'public') {
        throw new OuterheavenError(
          'ENDPOINT_POLICY_DENIED',
          `DNS rebinding detected for "${validated.url.hostname}": resolved IPs mutated to non-public address.`
        );
      }
    }

    const timeoutSignal = AbortSignal.timeout(timeoutMs);
    const combinedSignal = init.signal
      ? AbortSignal.any([init.signal, timeoutSignal])
      : timeoutSignal;

    let res: Response;
    try {
      res = await fetchImpl(currentUrl, {
        method: init.method,
        headers: init.headers,
        body: init.body,
        redirect: 'manual',
        signal: combinedSignal,
      });
    } catch (err) {
      if (init.signal?.aborted) {
        throw new OuterheavenError('RUN_CANCELLED', 'Target request cancelled by user.');
      }
      const errName = (err as Error)?.name ?? '';
      const errMsg = (err as Error)?.message ?? String(err);
      if (errName === 'TimeoutError' || errName === 'AbortError' || /timeout|aborted/i.test(errMsg)) {
        throw new OuterheavenError(
          'TARGET_TIMEOUT',
          `Target request timed out after ${timeoutMs}ms.`,
          { retryable: true, cause: err }
        );
      }
      throw new OuterheavenError(
        'TARGET_UNAVAILABLE',
        `Network error calling target: ${sanitizeHttpBody(errMsg, extraSecrets)}`,
        { retryable: true, cause: err }
      );
    }

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location');
      if (!location) {
        throw new OuterheavenError(
          'ENDPOINT_POLICY_DENIED',
          `Upstream returned redirect HTTP ${res.status} without Location header.`
        );
      }
      redirectsFollowed += 1;
      if (redirectsFollowed > maxRedirects) {
        throw new OuterheavenError(
          'ENDPOINT_POLICY_DENIED',
          `Exceeded maximum redirect hops (${maxRedirects}).`
        );
      }
      currentUrl = new URL(location, validated.url).toString();
      continue;
    }

    const bodyText = await readBoundedResponseText(res, maxResponseBytes);
    return {
      status: res.status,
      headers: sanitizeHeaders(res.headers),
      bodyText,
      finalUrl: currentUrl,
      redirectsFollowed,
    };
  }
}
