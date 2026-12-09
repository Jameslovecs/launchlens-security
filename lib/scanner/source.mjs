import { finding } from './core.mjs';

const rules = [
  {id:'tls-node', re:/NODE_TLS_REJECT_UNAUTHORIZED\s*(?:=|:)\s*["']?0|rejectUnauthorized\s*:\s*false/, severity:'high',category:'Transport',title:'TLS certificate verification is disabled',impact:'Connections may accept an attacker-controlled certificate, allowing interception.',fix:'Remove the override and use the platform trust store or an explicitly configured trusted CA.'},
  {id:'tls-python', re:/\bverify\s*=\s*False/,severity:'high',category:'Transport',title:'Potentially disabled certificate verification',impact:'If this is an HTTP client request, server identity is not verified.',fix:'Review the call and enable certificate verification. Configure a CA bundle when needed.',confidence:'needs review'},
  {id:'shell', re:/\bshell\s*=\s*True/,severity:'medium',category:'Injection',title:'Shell execution needs input review',impact:'Shell interpretation can enable command injection if any argument is influenced by an untrusted user.',fix:'Use a list of arguments with shell=False and validate inputs. Trace the input path before treating this as exploitable.',confidence:'needs review'},
  {id:'raw-html', re:/dangerouslySetInnerHTML\s*=|\.innerHTML\s*=/,severity:'medium',category:'Injection',title:'Raw HTML rendering needs review',impact:'Rendering untrusted HTML can cause cross-site scripting. Static trusted content is not necessarily vulnerable.',fix:'Use normal text rendering. If HTML is required, sanitize untrusted content using a maintained sanitizer and restrict allowed tags.',confidence:'needs review'},
  {id:'jwt-unverified',re:/verify_signature["']?\s*:\s*False|jwt\.decode\(/,severity:'high',category:'Authentication',title:'JWT decoding may bypass signature verification',impact:'Decoding alone does not authenticate a token. Check whether verification occurs before claims are trusted.',fix:'Verify signatures, allowed algorithms, issuer, audience, and expiry before authorizing a request.',confidence:'needs review'},
  {id:'weak-rsa',re:/modulusLength\s*:\s*(?:512|1024)\b|key_size\s*=\s*(?:512|1024)\b/,severity:'high',category:'Cryptography',title:'Small asymmetric key size configured',impact:'A 512- or 1024-bit RSA key does not provide an adequate modern security margin.',fix:'Confirm the algorithm. Replace undersized RSA keys with at least 2048-bit RSA under your organization’s policy; inventory dependencies for a planned post-quantum migration.',confidence:'needs review'},
  {id:'rsa-v15',re:/\bpadding["']?\s*:\s*(?:[A-Za-z_$][\w$]*\.)*RSA_PKCS1_PADDING\b/,severity:'medium',category:'Cryptography',title:'RSA PKCS#1 v1.5 padding requires review',impact:'Legacy RSA encryption padding can be vulnerable to padding-oracle attacks when decryption errors are distinguishable.',fix:'Review the operation and protocol. Prefer a vetted protocol and RSA-OAEP for new RSA encryption. Do not change signature padding without checking interoperability.',confidence:'needs review'},
  {id:'debug',re:/app\.run\([^\n]*debug\s*=\s*True/,severity:'high',category:'Configuration',title:'Debug server enabled in source',impact:'An exposed development debugger can reveal sensitive data or permit code execution.',fix:'Disable debug mode in production and deploy with a production server. Verify whether this file is production-reachable.',confidence:'needs review'},
];
const secretPatterns = [
  ['private key',/-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/],
  ['GitHub token',/\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b/],
  ['AWS access key ID',/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/],
  ['Stripe live secret',/\bsk_live_[A-Za-z0-9]{20,}\b/],
];
export function scanSource(path, content) {
  const findings=[]; const lines=content.split(/\r?\n/); const seen=new Set();
  lines.forEach((line,i)=>{
    for(const [type,re] of secretPatterns) if(re.test(line) && !seen.has(type)) {
      seen.add(type); findings.push(finding(`secret-${path}-${type}`,'high','Secrets',`Possible ${type} committed`,`${path}:${i+1} — matching value withheld.`, 'A credential-like value is present in the inspected source. It may be a fixture; validity has not been tested.', 'Confirm whether this is a real credential. If it is, revoke or rotate it first, remove it from source and history, and use a server-side secret store.', {confidence:'needs review',location:`${path}:${i+1}`}));
    }
    if(/^\s*(?:\/\/|#|\*)/.test(line)) return;
    for(const rule of rules) if(rule.re.test(line) && !seen.has(rule.id)) {
      seen.add(rule.id); findings.push(finding(`${rule.id}-${path}`,rule.severity,rule.category,rule.title,`${path}:${i+1} — matched rule ${rule.id}. Source text withheld to avoid leaking sensitive values.`,rule.impact,rule.fix,{confidence:rule.confidence??'observed',location:`${path}:${i+1}`}));
    }
  });
  return findings;
}

export function sourcePriority(path) {
  if(/(?:^|\/)(?:node_modules|vendor|dist|build|coverage|\.git)\//.test(path))return -1;
  if(/(?:^|\/)(package-lock\.json|npm-shrinkwrap\.json|requirements[^/]*\.txt)$/.test(path))return 100;
  if(/(?:^|\/)(?:\.env(?:\.[\w-]+)?|[^/]+\.(?:pem|key))$/.test(path) && !/example|sample|template/i.test(path))return 95;
  if(/(?:^|\/)(?:next\.config\.[cm]?[jt]s|middleware\.[jt]s|Dockerfile|docker-compose\.ya?ml|vercel\.json|wrangler\.(?:toml|json))$/.test(path))return 85;
  if(/\.(?:js|mjs|cjs|jsx|ts|tsx|py|go|rb|php|ya?ml)$/.test(path)) {
    if(/(?:^|\/)(?:test|tests|__tests__|fixtures|examples|scripts)\/|\.(?:test|spec)\./.test(path))return 10;
    if(/auth|login|session|crypto|api\/|route\.|server\.|app\.py|main\.py/.test(path))return 75;
    return 50;
  }
  return -1;
}
