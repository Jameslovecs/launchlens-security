import { LIMITS, ScanError, report, finish, normalizeRepo, getJSON, fetchBounded, readLimited } from './core.mjs';
import { parseDependencies, auditDependencies } from './dependencies.mjs';
import { scanSource, sourcePriority } from './source.mjs';
import { scanWebsite } from './website.mjs';

export async function scanRepository(input,r,fetcher=fetch){
  const repo=normalizeRepo(input);r.target=`https://github.com/${repo}`;
  let tree,commit;
  const githubHeaders={accept:'application/vnd.github+json','user-agent':'LaunchLens-Security','x-github-api-version':'2022-11-28'};
  try{
    const commits=await getJSON(`https://api.github.com/repos/${repo}/commits?per_page=1`,{headers:githubHeaders},fetcher);
    commit=commits[0]?.sha;const treeId=commits[0]?.commit?.tree?.sha;
    if(!/^[0-9a-f]{40,64}$/i.test(commit??'')||!/^[0-9a-f]{40,64}$/i.test(treeId??''))throw new ScanError('No commit found.');
    tree=await getJSON(`https://api.github.com/repos/${repo}/git/trees/${treeId}?recursive=1`,{headers:githubHeaders},fetcher);
  }
  catch(e){if(e.status===429)throw new ScanError('GitHub’s shared anonymous API allowance is temporarily exhausted. Upload a lockfile instead, or retry later.',429);throw new ScanError('Could not read this public repository. Check the name and confirm it is public, non-empty, and accessible. Very large trees may exceed the scan limit.',422);}
  if(!Array.isArray(tree.tree)||! /^[0-9a-f]{40,64}$/i.test(tree.sha??''))throw new ScanError('GitHub did not return a usable repository tree.',502);
  // Pin raw file reads to the same immutable commit used to list the tree.
  const candidates=tree.tree.filter(x=>x.type==='blob' && x.mode!=='120000' && typeof x.path==='string' && sourcePriority(x.path)>=0).sort((a,b)=>sourcePriority(b.path)-sourcePriority(a.path)||a.path.localeCompare(b.path));
  const selected=[];let bytes=0;
  for(const file of candidates){if(selected.length>=LIMITS.files)break;if(file.size>LIMITS.fileBytes||bytes+file.size>LIMITS.sourceBytes)continue;if(!/^[0-9a-f]{40,64}$/i.test(file.sha))continue;selected.push(file);bytes+=file.size||0;}
  if(tree.truncated)r.warnings.push('GitHub truncated the repository tree. Files omitted by GitHub were not scanned.');
  if(selected.length<candidates.length)r.warnings.push(`${selected.length} of ${candidates.length} candidate files selected. Auth, API, configuration, and supported dependency files are prioritized; this is not a full-repository audit.`);
  const packages=[];const inspected=[];
  const outcomes=await Promise.all(selected.map(async file=>{
    try{
      const res=await fetchBounded(`https://raw.githubusercontent.com/${repo}/${commit}/${file.path.split('/').map(encodeURIComponent).join('/')}`,{headers:{'user-agent':'LaunchLens-Security'}},fetcher);
      if(!res.ok){await res.body?.cancel();return {file,error:true};}
      const text=await readLimited(res);return {file,text};
    }catch{return {file,error:true};}
  }));
  for(const {file,text,error} of outcomes){
    if(error){r.warnings.push(`Could not inspect ${file.path}; it was excluded from results.`);continue;}
    inspected.push(file.path);
    if(/(?:package-lock\.json|npm-shrinkwrap\.json|requirements[^/]*\.txt)$/.test(file.path)){
      try{const result=parseDependencies(file.path,text);packages.push(...result.packages);r.warnings.push(...result.warnings);}catch(e){r.warnings.push(`${file.path}: ${e.message}`);}
    }else {
      const found=scanSource(file.path,text);
      for(const f of found)f.references=[{label:'View source at scanned commit',url:`https://github.com/${repo}/blob/${commit}/${file.path.split('/').map(encodeURIComponent).join('/')}#L${f.location.split(':').pop()}`}];
      r.findings.push(...found);
    }
  }
  if(!inspected.length && selected.length)throw new ScanError('No selected files could be downloaded. GitHub may be rate-limiting anonymous requests. Try uploading a lockfile instead.',429);
  r.coverage={commit,treeSha:tree.sha,filesDiscovered:tree.tree.filter(x=>x.type==='blob').length,filesInspected:inspected.length,files:inspected,scope:'A bounded, prioritized file sample from the default branch. Heuristic source checks; no execution, Git history, data-flow analysis, or authorization testing.'};
  r.checks.push({name:'Source pattern checks',status:r.findings.length?'attention':inspected.some(p=>!/(package-lock\.json|npm-shrinkwrap\.json|requirements[^/]*\.txt)$/.test(p))?'passed':'skipped',detail:`${inspected.length} files read. Pattern matches need human verification; clean results do not prove absence of vulnerabilities.`});
  await auditDependencies(packages,r,fetcher);
  r.warnings.push('Only public repositories are supported. Credentials are never tested. Source checks use text patterns and can miss vulnerabilities or flag safe code.');
}

export async function runScan(input,fetcher=fetch){
  const start=Date.now(); if(!input || !['repository','website','lockfile'].includes(input.kind))throw new ScanError('Choose a repository, website, or lockfile scan.');
  const r=report(input.kind,String(input.target??input.filename??''));
  if(input.kind==='repository')await scanRepository(input.target,r,fetcher);
  if(input.kind==='website')await scanWebsite(input.target,r,fetcher);
  if(input.kind==='lockfile'){
    if(typeof input.content!=='string' || new TextEncoder().encode(input.content).length>LIMITS.fileBytes)throw new ScanError('Choose a supported lockfile smaller than 750 KB.');
    if(typeof input.filename!=='string'||input.filename.length>200)throw new ScanError('A supported filename is required.');
    const parsed=parseDependencies(input.filename,input.content);r.target=input.filename;r.warnings.push(...parsed.warnings);r.coverage.scope='Exact versions from one uploaded dependency file; no source code, credentials, or runtime reachability analysis.';
    if(!parsed.packages.length)throw new ScanError('No supported exact package versions were found in this file.');
    await auditDependencies(parsed.packages,r,fetcher);
  }
  return finish(r,start);
}
