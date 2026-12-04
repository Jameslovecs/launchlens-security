import { runScan } from '@/lib/scanner/index.mjs';
import { readLimited, ScanError } from '@/lib/scanner/core.mjs';

const buckets = new Map<string, { count: number; until: number }>();
const WINDOW = 10 * 60 * 1000;
const headers = { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' };
export async function POST(request: Request) {
  try {
    const origin = request.headers.get('origin');
    if (origin && origin !== new URL(request.url).origin) throw new ScanError('Cross-origin scan requests are not accepted.', 403);
    if (!request.headers.get('content-type')?.startsWith('application/json')) throw new ScanError('Send an application/json request.', 415);
    const now = Date.now();
    for (const [key, bucket] of buckets) if (bucket.until < now) buckets.delete(key);
    const key = request.headers.get('cf-connecting-ip') ?? 'anonymous';
    const bucket = buckets.get(key) ?? { count: 0, until: now + WINDOW };
    if (bucket.count >= 8 || (!buckets.has(key) && buckets.size >= 1000)) return new Response(JSON.stringify({error:'The free scan allowance is 8 requests per 10 minutes. Please try again shortly.'}),{status:429,headers:{...headers,'retry-after':String(Math.max(1,Math.ceil((bucket.until-now)/1000)))}});
    bucket.count++;buckets.set(key,bucket);
    const text = await readLimited(new Response(request.body), 900_000);
    let input;try{input=JSON.parse(text);}catch{throw new ScanError('Request body must be valid JSON.');}
    if (input?.authorized !== true) throw new ScanError('Confirm that you own the target or have permission to review it.');
    const timeout = AbortSignal.timeout(45_000);
    const boundedFetch: typeof fetch = (url, init = {}) => fetch(url, {...init, signal: init.signal ? AbortSignal.any([init.signal,timeout]) : timeout});
    const result = await runScan(input, boundedFetch);
    return new Response(JSON.stringify(result),{headers});
  } catch (e) {
    const known = e instanceof ScanError;
    return new Response(JSON.stringify({error:known?e.message:'The scan could not complete. Please retry or choose a smaller input.'}),{status:known?e.status:500,headers});
  }
}
export function GET() {return new Response(JSON.stringify({service:'LaunchLens',version:'1.0.0',modes:['repository','website','lockfile']}),{headers});}
