import { addCoverageGap, annotateCoverage } from './coverage.mjs';

export const LIMITS = Object.freeze({ files: 18, fileBytes: 750_000, packages: 200, sourceBytes: 2_000_000, findings: 100 });
export class ScanError extends Error {
  constructor(message, status = 400) { super(message); this.name = 'ScanError'; this.status = status; }
}
export const finding = (id, severity, category, title, evidence, impact, remediation, extra = {}) => ({ id, severity, category, title, evidence, impact, remediation, confidence: 'observed', ...extra });
export function report(kind, target) {
  return { id: crypto.randomUUID(), kind, target, scannedAt: new Date().toISOString(), findings: [], checks: [], warnings: [], coverage: {}, durationMs: 0 };
}
export function finish(r, start) {
  const rank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  r.findings.sort((a, b) => (rank[a.severity] ?? 4) - (rank[b.severity] ?? 4));
  if (r.findings.length > LIMITS.findings) {
    const message = `Only the first ${LIMITS.findings} findings are displayed.`;
    r.warnings.push(message); addCoverageGap(r, 'report', message);
  }
  r.findings = r.findings.slice(0, LIMITS.findings);
  r.durationMs = Date.now() - start;
  return annotateCoverage(r);
}
/** @param {Response} response @param {number} max */
export async function readLimited(response, max = LIMITS.fileBytes) {
  if (Number(response.headers.get('content-length')) > max) { await response.body?.cancel(); throw new ScanError('Response exceeds the scan size limit.', 422); }
  if (!response.body) return '';
  const reader = response.body.getReader(); const decoder = new TextDecoder(); let size = 0, text = '';
  try {
    for (;;) { const { done, value } = await reader.read(); if (done) break; size += value.byteLength;
      if (size > max) throw new ScanError('Response exceeds the scan size limit.', 422);
      text += decoder.decode(value, { stream: true }); }
    return text + decoder.decode();
  } finally { await reader.cancel().catch(() => {}); }
}
export async function fetchBounded(url, init = {}, fetcher = fetch) {
  const signal = init.signal ? AbortSignal.any([init.signal, AbortSignal.timeout(12_000)]) : AbortSignal.timeout(12_000);
  try { return await fetcher(url, { ...init, signal, redirect: 'manual' }); }
  catch { throw new ScanError('An upstream service did not respond. Please retry in a moment.', 502); }
}
export async function getJSON(url, init = {}, fetcher = fetch, max = LIMITS.sourceBytes) {
  const res = await fetchBounded(url, init, fetcher);
  if (!res.ok) { await res.body?.cancel(); throw new ScanError(`Upstream service returned HTTP ${res.status}.`, res.status === 429 || res.status === 403 ? 429 : 502); }
  try { return JSON.parse(await readLimited(res, max)); }
  catch (e) { if (e instanceof ScanError) throw e; throw new ScanError('Upstream service returned invalid data.', 502); }
}
export function normalizeRepo(input) {
  let value = String(input ?? '').trim();
  if (value.startsWith('https://')) {
    const url = new URL(value);
    if (url.hostname !== 'github.com' || url.username || url.password || url.port || url.search || url.hash) throw new ScanError('Enter a public github.com repository URL without credentials, query parameters, or fragments.');
    value = url.pathname.replace(/^\/+|\/+$/g, '');
  }
  value = value.replace(/\.git$/, '');
  if (!/^[a-zA-Z0-9][a-zA-Z0-9-]{0,38}\/[a-zA-Z0-9_.-]{1,100}$/.test(value) || ['.', '..'].includes(value.split('/')[1])) throw new ScanError('Use owner/repository or https://github.com/owner/repository.');
  return value;
}
export function normalizeWebsite(input) {
  const raw = String(input ?? '').trim();
  let u;
  try { u = new URL(raw.includes('://') ? raw : `https://${raw}`); } catch { throw new ScanError('Enter a valid public website URL.'); }
  if (!['https:', 'http:'].includes(u.protocol) || u.username || u.password || u.port || u.search || u.hash) throw new ScanError('Use an HTTP(S) URL with no credentials, custom port, query string, or fragment.');
  const host = u.hostname.toLowerCase();
  if (host.length > 253 || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host) || /(?:^|\.)(localhost|local|internal|lan|home|test|invalid|onion)$/.test(host)) throw new ScanError('Only public DNS hostnames are supported. IP addresses and private hosts are blocked.');
  if (raw.length > 2048) throw new ScanError('URL is too long.');
  return u;
}
export function isPublicIP(ip) {
  if (/^\d+\.\d+\.\d+\.\d+$/.test(ip)) {
    const p = ip.split('.').map(Number); if (p.some(n => n > 255)) return false;
    const [a,b,c] = p;
    return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && (b === 168 || b === 0 || (b === 88 && c === 99))) || (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) || (a === 203 && b === 0 && c === 113));
  }
  // Conservatively allow only ordinary global-unicast IPv6, excluding transition and documentation ranges.
  if (!/^[23][0-9a-f]{3}:[0-9a-f:]+$/i.test(ip) || ip.includes('.')) return false;
  const parts = ip.toLowerCase().split(':'); const first = parseInt(parts[0],16), second = parseInt(parts[1] || '0',16);
  return !(first === 0x2002 || (first === 0x2001 && (second < 0x200 || second === 0xdb8)) || first >= 0x3ff0);
}
export async function assertPublicDNS(hostname, fetcher = fetch) {
  const answers = await Promise.all(['A','AAAA'].map(type => getJSON(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=${type}`, { headers: { accept: 'application/dns-json' } }, fetcher, 32_000)));
  if (answers.some(d => d.Status !== 0 || d.TC)) throw new ScanError('The hostname could not be safely resolved. Check the domain and try again.', 422);
  const ips = answers.flatMap(d => (d.Answer ?? []).filter(a => a.type === 1 || a.type === 28).map(a => a.data));
  if (!ips.length || ips.some(ip => !isPublicIP(ip))) throw new ScanError('This target resolves to a private, reserved, or unsupported address and cannot be scanned.', 422);
}
