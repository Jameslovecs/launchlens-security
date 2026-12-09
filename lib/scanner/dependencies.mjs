import { LIMITS, ScanError, finding, getJSON } from './core.mjs';
import { addCoverageGap } from './coverage.mjs';

export function parseDependencies(filename, content) {
  const name = filename.split('/').pop(); const packages = []; const warnings = []; let skipped = 0;
  const add = (name, version, ecosystem, dev = false) => {
    if (!name || !version || !/^[a-zA-Z0-9@_./-]{1,214}$/.test(name) || !/^[0-9][a-zA-Z0-9.+_-]{0,100}$/.test(version)) { skipped++; return; }
    packages.push({ name, version, ecosystem, dev, source: filename });
  };
  if (name === 'package-lock.json' || name === 'npm-shrinkwrap.json') {
    let data; try { data = JSON.parse(content); } catch { throw new ScanError('The lockfile is not valid JSON.'); }
    if (!data || typeof data !== 'object' || Array.isArray(data)) throw new ScanError('Expected an npm lockfile JSON object.');
    if (data.packages && typeof data.packages === 'object') {
      for (const [path, p] of Object.entries(data.packages)) {
        if (!path || !p || typeof p !== 'object' || p.link) continue;
        if (p.resolved && !/^https:\/\/registry\.npmjs\.org\//.test(p.resolved)) { skipped++; continue; }
        const derived = path.split('node_modules/').pop(); add(p.name || derived, p.version, 'npm', Boolean(p.dev));
      }
    } else if (data.dependencies && typeof data.dependencies === 'object') {
      const walk = (deps, depth = 0) => { if (depth > 30) return; for (const [n,p] of Object.entries(deps)) { if (!p || typeof p !== 'object') continue; add(n,p.version,'npm',Boolean(p.dev)); if(p.dependencies) walk(p.dependencies, depth+1); } }; walk(data.dependencies);
    } else throw new ScanError('Expected an npm package-lock.json or npm-shrinkwrap.json with resolved dependencies.');
  } else if (/^requirements[^/]*\.txt$/.test(name)) {
    for (const line of content.split(/\r?\n/)) {
      const s = line.trim(); if (!s || s.startsWith('#') || s.startsWith('--hash=')) continue;
      const m = s.match(/^([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[\w, -]+\])?==([0-9][\w.+-]*)(?:\s*(?:;|#|\\).*)?$/);
      if (m) add(m[1].toLowerCase().replace(/[-_.]+/g,'-'),m[2],'PyPI'); else skipped++;
    }
    warnings.push('Python checks cover exact == pins only; transitive packages are covered only if they are listed. Environment markers are not evaluated.');
  } else throw new ScanError('Supported files: package-lock.json, npm-shrinkwrap.json, or requirements*.txt.');
  const unique = [...new Map(packages.map(p => [`${p.ecosystem}:${p.name}@${p.version}`,p])).values()];
  if (skipped) warnings.push(`${skipped} entries were skipped (unpinned versions, non-registry dependencies, or unsupported syntax).`);
  return { packages: unique, warnings, skipped };
}

export async function auditDependencies(packages, r, fetcher = fetch) {
  const unique = [...new Map(packages.map(p => [`${p.ecosystem}:${p.name}@${p.version}`,p])).values()];
  const selected = unique.slice(0,LIMITS.packages);
  r.coverage.packagesDiscovered = unique.length;
  r.coverage.packagesChecked = 0;
  if (!selected.length) { r.checks.push({name:'Known dependency vulnerabilities',status:'skipped',detail:'No supported exact dependency versions were available.'}); return; }
  if(unique.length > selected.length) {r.warnings.push(`Dependency coverage is limited to ${selected.length} of ${unique.length} unique package versions. Run OSV-Scanner locally to check the remaining versions.`);addCoverageGap(r,'dependencies',`${selected.length} of ${unique.length} discovered package versions checked (${Math.round(selected.length/unique.length*100)}%); ${unique.length-selected.length} were not checked.`);}
  let data;
  try { data = await getJSON('https://api.osv.dev/v1/querybatch', { method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({queries:selected.map(p=>({package:{name:p.name,ecosystem:p.ecosystem},version:p.version}))}) },fetcher); }
  catch { r.warnings.push('OSV was unavailable. Dependency vulnerability checking did not complete.'); r.checks.push({name:'Known dependency vulnerabilities',status:'skipped',detail:'OSV lookup failed. Retry this scan.'}); return; }
  if(!Array.isArray(data.results) || data.results.length !== selected.length) { r.warnings.push('OSV returned incomplete results. Dependency checking did not complete.'); r.checks.push({name:'Known dependency vulnerabilities',status:'skipped',detail:'Incomplete upstream response.'}); return; }
  r.coverage.packagesChecked = selected.length;
  const ids=[...new Set(data.results.flatMap(x=>(x.vulns??[]).map(v=>v.id)))];
  // Round-robin across packages so the first vulnerable package cannot consume all enrichment.
  const fairIDs=[];for(let round=0;round<10;round++){for(const result of data.results){const id=result.vulns?.[round]?.id;if(id&&!fairIDs.includes(id))fairIDs.push(id);if(fairIDs.length>=10)break;}if(fairIDs.length>=10)break;}
  const detailedIDs=fairIDs; const details = new Map();
  await Promise.all(detailedIDs.map(async id=>{try{details.set(id, await getJSON(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`,{},fetcher,500_000));}catch{/* IDs still provide useful evidence. */}}));
  if(ids.length>details.size){r.warnings.push(`Matched ${ids.length} advisory records; detailed severity and fix metadata was retrieved for ${details.size}. Displayed severity reflects only retrieved records and may understate the highest severity. Review all linked advisories.`);addCoverageGap(r,'dependencies',`Severity and fix details retrieved for ${details.size} of ${ids.length} matched advisories.`);}
  if(data.results.some(x=>x.next_page_token)){r.warnings.push('Some OSV results are paginated. Additional advisories may exist; follow the package advisory links or run OSV-Scanner.');addCoverageGap(r,'dependencies','Additional pages of OSV advisories were not retrieved.');}
  let affected=0;
  data.results.forEach((result,i)=>{
    const vulns=result.vulns??[]; if(!vulns.length)return; affected++;
    const p=selected[i]; const records=vulns.map(v=>details.get(v.id)).filter(Boolean);
    const severities=records.map(v=>String(v.database_specific?.severity??'').toLowerCase());
    const severity=['critical','high','medium','low'].find(s=>severities.includes(s)) ?? 'info';
    const fixes=[...new Set(records.flatMap(v=>(v.affected??[]).filter(a=>a.package?.name===p.name && a.package?.ecosystem===p.ecosystem).flatMap(a=>(a.ranges??[]).filter(x=>x.type!=='GIT').flatMap(x=>(x.events??[]).filter(e=>e.fixed).map(e=>e.fixed)))))];
    r.findings.push(finding(`dep-${i}`,severity,'Dependencies',`${p.name}@${p.version} has known advisories`, `${p.ecosystem} · ${p.source}${p.dev?' · development dependency':''}. Matched ${vulns.length} OSV advisor${vulns.length===1?'y':'ies'} by exact package version.`, records[0]?.summary ?? 'A vulnerability database matches this version. Exploitability depends on how the package is used; runtime reachability has not been tested.', `Review the linked advisories and upgrade to a supported patched version. ${fixes.length?`Fixed versions mentioned by retrieved advisories: ${fixes.slice(0,6).join(', ')}. These may belong to different release branches; verify every advisory before choosing a version. `:''}Regenerate the lockfile and run your application tests.`, {confidence:'version match',location:p.source, references:vulns.slice(0,15).map(v=>({label:v.id,url:`https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`})), notes: severity==='info'?'Severity unavailable in retrieved metadata; this does not mean low risk.':'Advisory severity is not an assessment of runtime exploitability.'}));
  });
  r.checks.push({name:'Known dependency vulnerabilities',status:affected?'attention':'passed',detail:`${selected.length} of ${unique.length} discovered exact package versions checked against OSV; ${affected} affected package versions in the checked subset.`});
}
