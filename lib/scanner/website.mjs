import { normalizeWebsite, assertPublicDNS, fetchBounded, finding, ScanError } from './core.mjs';

export function analyzeHeaders(headers, url, status) {
  const findings=[], checks=[]; const html=/text\/html|application\/xhtml/.test(headers.get('content-type')??'');
  const check=(name,ok,detail)=>checks.push({name,status:ok?'passed':'attention',detail});
  const add=(...args)=>findings.push(finding(...args));
  check('HTTPS transport',url.protocol==='https:',`Final response uses ${url.protocol.slice(0,-1).toUpperCase()}.`);
  if(url.protocol!=='https:')add('https','high','Transport','Page is served over unencrypted HTTP',`${url.origin} returned HTTP ${status}.`,'Network observers can read or modify this response.','Enable HTTPS with a valid certificate and redirect HTTP to HTTPS.');
  const hsts=headers.get('strict-transport-security'); const age=Number(hsts?.match(/(?:^|;)\s*max-age\s*=\s*(\d+)/i)?.[1]??0);
  if(url.protocol==='https:') {
    check('HTTP Strict Transport Security',age>0,age>0?`HSTS max-age is ${age} seconds.`:'No active HSTS policy in the response.');
    if(age<=0)add('hsts','medium','Headers','No active HSTS policy',hsts?'The HSTS header has no positive max-age.':'Strict-Transport-Security was absent.','Browsers are not instructed to require HTTPS on later visits.','After verifying HTTPS works across the intended scope, add Strict-Transport-Security: max-age=31536000. Add includeSubDomains only when all subdomains support HTTPS.');
  }
  const csp=headers.get('content-security-policy');
  if(html){
    check('Content Security Policy',Boolean(csp),csp?'An enforcing CSP response header is present. Its effectiveness is not fully evaluated.':'No enforcing CSP response header.');
    if(!csp)add('csp','medium','Headers','Content Security Policy header is missing','No Content-Security-Policy response header.','A restrictive CSP can reduce the impact of injected scripts. A meta-tag policy may exist but is not inspected.','Create a policy for your application, trial it with Content-Security-Policy-Report-Only, then enforce it. Prefer nonces or hashes for scripts; avoid copying a policy without testing.');
    else if(/(?:^|;)\s*(?:script-src(?:-elem)?|default-src)[^;]*'unsafe-eval'/i.test(csp))add('csp-eval','low','Headers','CSP permits dynamic code evaluation',"A script/default source directive contains 'unsafe-eval'.",'This weakens protection against some script-injection techniques.','Remove unsafe-eval when your production build permits it. Review effective script directives and test application behavior.',{confidence:'needs review'});
    const xfo=headers.get('x-frame-options')??''; const frame=/(?:^|;)\s*frame-ancestors\s+[^;]+/i.test(csp??'') || /^(DENY|SAMEORIGIN)$/i.test(xfo.trim());
    check('Framing protection',frame,frame?'A framing control is present; allowed ancestors still require review.':'No supported framing control found.');
    if(!frame)add('framing','medium','Headers','Framing protection is missing','No valid X-Frame-Options or CSP frame-ancestors directive.','Other sites may embed the page. Sensitive click actions could be exposed to clickjacking.','Set CSP frame-ancestors to the origins that may embed your page, or use X-Frame-Options: DENY / SAMEORIGIN when appropriate.');
  }else checks.push({name:'HTML-specific protections',status:'skipped',detail:'The response was not identified as HTML; CSP and framing checks were skipped.'});
  const nosniff=headers.get('x-content-type-options')?.toLowerCase()==='nosniff';
  check('MIME sniffing protection',nosniff,nosniff?'X-Content-Type-Options: nosniff is present.':'No nosniff response header.');
  if(!nosniff)add('nosniff','low','Headers','MIME sniffing protection is missing','X-Content-Type-Options: nosniff was not present.','Browsers may interpret some resources differently from the declared content type.','Serve accurate Content-Type values and set X-Content-Type-Options: nosniff.');
  const ref=headers.get('referrer-policy'); const restrictive=ref?.split(',').some(x=>['no-referrer','same-origin','strict-origin','strict-origin-when-cross-origin'].includes(x.trim()));
  check('Explicit referrer policy',Boolean(restrictive),ref?'A referrer policy was returned.':'No explicit referrer policy; modern browser defaults still apply.');
  if(!restrictive)add('referrer','low','Privacy','Review the explicit referrer policy',ref?'The response did not declare a recognized restrictive policy.':'Referrer-Policy was absent.','An explicit policy makes referrer handling predictable across clients. Missing the header alone does not prove data leakage.','Use Referrer-Policy: strict-origin-when-cross-origin, or no-referrer for stricter privacy.',{confidence:'needs review'});
  const cookies=typeof headers.getSetCookie==='function'?headers.getSetCookie():[];
  if(cookies.length){
    let weak=0;
    cookies.forEach((cookie,i)=>{
      const missing=[]; if(!/;\s*Secure(?:;|$)/i.test(cookie))missing.push('Secure'); if(!/;\s*HttpOnly(?:;|$)/i.test(cookie))missing.push('HttpOnly'); if(!/;\s*SameSite\s*=\s*(?:Lax|Strict|None)(?:;|$)/i.test(cookie))missing.push('SameSite');
      if(missing.length){weak++;add(`cookie-${i}`,'medium','Cookies',`Response cookie ${i+1} needs attribute review`,`Missing attributes: ${missing.join(', ')}. Cookie name and value withheld.`,'Session cookies need appropriate transport, script-access, and cross-site controls. Some non-session cookies intentionally allow JavaScript access.','For session cookies, set Secure, HttpOnly, and an appropriate SameSite value. Verify application and sign-in behavior.',{confidence:'needs review'});}
    });
    check('Cookie attributes',weak===0,`${cookies.length} response cookies inspected; ${weak} need review.`);
  }else checks.push({name:'Cookie attributes',status:'skipped',detail:'No individually readable Set-Cookie headers were available on this response.'});
  if(headers.get('access-control-allow-origin')==='*')add('cors','info','Configuration','Cross-origin response access is public','Access-Control-Allow-Origin: * was present.','This can be correct for public resources. It requires review if the response contains sensitive data.','Confirm that unauthenticated cross-origin access is intentional. Use a validated origin allowlist for sensitive resources.',{confidence:'needs review'});
  return {findings,checks};
}

export async function scanWebsite(input,r,fetcher=fetch){
  let u=normalizeWebsite(input); const hops=[]; let response;
  for(let i=0;i<4;i++){
    await assertPublicDNS(u.hostname,fetcher);
    response=await fetchBounded(u.href,{method:'GET',headers:{'user-agent':'LaunchLens/1.0 (passive security header check)','accept':'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5'},credentials:'omit'},fetcher);
    await response.body?.cancel();
    hops.push({url:u.href,status:response.status});
    if([301,302,303,307,308].includes(response.status)){
      const loc=response.headers.get('location'); if(!loc)throw new ScanError('The target returned a redirect without a destination.',422);
      if(i===3)throw new ScanError('The website exceeds the limit of three redirects. Scan its final URL directly.',422);
      try {u=normalizeWebsite(new URL(loc,u).href);}catch{throw new ScanError('A redirect points to an unsupported or unsafe URL. Scan the final public URL directly.',422);}
      continue;
    }
    break;
  }
  if(response.status<200 || response.status>=300) throw new ScanError(`The target returned HTTP ${response.status}. A WAF, login page, or unavailable endpoint may be blocking the check; no security verdict was produced.`,422);
  const result=analyzeHeaders(response.headers,u,response.status); r.findings.push(...result.findings);r.checks.push(...result.checks);
  r.target=u.href; r.coverage={...r.coverage,httpStatus:response.status,redirects:hops,requests:hops.length,scope:'Response headers on one public URL; no authenticated session, crawling, exploit testing, TLS cipher analysis, or application authorization testing.'};
  r.warnings.push('A header check cannot establish that a website is secure. Findings describe the response received from this scanner’s location; headers may differ by route, user, or CDN region.');
}
