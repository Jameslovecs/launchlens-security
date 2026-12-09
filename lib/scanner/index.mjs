import { LIMITS, ScanError, report, finish, normalizeRepo, getJSON, fetchBounded, readLimited } from './core.mjs';
import { parseDependencies, auditDependencies } from './dependencies.mjs';
import { scanSource, sourcePriority } from './source.mjs';
import { scanWebsite } from './website.mjs';
import { addCoverageGap } from './coverage.mjs';

export async function scanRepository(input,r,fetcher=fetch){
  const repo=normalizeRepo(input);r.target=`https://github.com/${repo}`;
  let tree,commit,fallback=false,discoveryFailure;
  const githubHeaders={accept:'application/vnd.github+json','user-agent':'LaunchLens-Security','x-github-api-version':'2022-11-28'};
  try{
    const commits=await getJSON(`https://api.github.com/repos/${repo}/commits?per_page=1`,{headers:githubHeaders},fetcher);
    commit=commits[0]?.sha;const treeId=commits[0]?.commit?.tree?.sha;
    if(!/^[0-9a-f]{40,64}$/i.test(commit??'')||!/^[0-9a-f]{40,64}$/i.test(treeId??''))throw new ScanError('No commit found.');
    tree=await getJSON(`https://api.github.com/repos/${repo}/git/trees/${treeId}?recursive=1`,{headers:githubHeaders},fetcher);
  }
  catch(e){fallback=true;const status=e instanceof ScanError?e.message.match(/HTTP (\d{3})/)?.[1]:undefined;discoveryFailure=status?`GitHub returned HTTP ${status}.`:'GitHub discovery did not return a usable repository tree.';}
  if(!fallback&&(!Array.isArray(tree.tree)||! /^[0-9a-f]{40,64}$/i.test(tree.sha??''))){fallback=true;discoveryFailure='GitHub returned an invalid repository tree.';}
  const commonPaths=['package-lock.json','npm-shrinkwrap.json','requirements.txt','requirements-prod.txt','next.config.ts','next.config.js','middleware.ts','src/middleware.ts','app/api/auth/route.ts','src/app/api/auth/route.ts','src/server.ts','server.js','app.py','main.py','Dockerfile','docker-compose.yml','.env','.github/workflows/ci.yml'];
  const candidates=fallback?commonPaths.map(path=>({path,size:0})):tree.tree.filter(x=>x.type==='blob' && x.mode!=='120000' && typeof x.path==='string' && sourcePriority(x.path)>=0).sort((a,b)=>sourcePriority(b.path)-sourcePriority(a.path)||a.path.localeCompare(b.path));
  if(fallback){r.warnings.push(`GitHub tree discovery was unavailable. ${discoveryFailure} Fallback checks only ${commonPaths.length} common paths, not the whole repository. ${commit?'Files are pinned to the resolved commit.':'Files are read from HEAD without commit pinning and may change during the scan.'}`);addCoverageGap(r,'source',`${discoveryFailure} Only ${commonPaths.length} common paths were attempted; repository coverage is unknown.`);}
  const ref=commit||'HEAD';
  const selected=[];let bytes=0;
  for(const file of candidates){if(selected.length>=LIMITS.files)break;if(file.size>LIMITS.fileBytes||bytes+file.size>LIMITS.sourceBytes)continue;if(!fallback&&!/^[0-9a-f]{40,64}$/i.test(file.sha))continue;selected.push(file);bytes+=file.size||0;}
  if(tree?.truncated){r.warnings.push('GitHub truncated the repository tree. Files omitted by GitHub were not scanned.');addCoverageGap(r,'source','GitHub truncated the repository tree; some files could not be discovered.');}
  if(selected.length<candidates.length){r.warnings.push(`${selected.length} of ${candidates.length} candidate files selected. Auth, API, configuration, and supported dependency files are prioritized; this is not a full-repository audit.`);addCoverageGap(r,'source',`${selected.length} of ${candidates.length} candidate files selected within the scan limits.`);}
  const packages=[];const inspected=[];
  const outcomes=await Promise.all(selected.map(async file=>{
    try{
      const res=await fetchBounded(`https://raw.githubusercontent.com/${repo}/${ref}/${file.path.split('/').map(encodeURIComponent).join('/')}`,{headers:{'user-agent':'LaunchLens-Security'}},fetcher);
      if(!res.ok){await res.body?.cancel();return {file,error:true,missing:fallback&&res.status===404};}
      const text=await readLimited(res);return {file,text};
    }catch{return {file,error:true};}
  }));
  let inspectedBytes=0;
  for(const {file,text,error,missing} of outcomes){
    if(missing)continue;
    if(error){const message=`Could not inspect ${file.path}; it was excluded from results.`;r.warnings.push(message);addCoverageGap(r,'source',message);continue;}
    const size=new TextEncoder().encode(text).length;
    if(inspectedBytes+size>LIMITS.sourceBytes){const message=`${file.path} was skipped because the 2 MB inspection budget was reached.`;r.warnings.push(message);addCoverageGap(r,'source',message);continue;}
    inspectedBytes+=size;
    inspected.push(file.path);
    if(/(?:package-lock\.json|npm-shrinkwrap\.json|requirements[^/]*\.txt)$/.test(file.path)){
      try{const result=parseDependencies(file.path,text);packages.push(...result.packages);r.warnings.push(...result.warnings);if(result.skipped)addCoverageGap(r,'dependencies',`${result.skipped} unsupported dependency entries were skipped in ${file.path}.`);}catch(e){const message=`${file.path}: ${e.message}`;r.warnings.push(message);addCoverageGap(r,'dependencies',message);}
    }else {
      const found=scanSource(file.path,text);
      for(const f of found)f.references=[{label:commit?'View source at scanned commit':'View source (HEAD may have changed)',url:`https://github.com/${repo}/blob/${ref}/${file.path.split('/').map(encodeURIComponent).join('/')}#L${f.location.split(':').pop()}`}];
      r.findings.push(...found);
    }
  }
  if(!inspected.length && selected.length)throw new ScanError('No supported files could be read. Verify that the repo is public and contains supported files. If GitHub is limiting requests, upload a lockfile instead.',422);
  const sourceFiles=inspected.filter(p=>!/(package-lock\.json|npm-shrinkwrap\.json|requirements[^/]*\.txt)$/.test(p));
  r.coverage={...r.coverage,commit,treeSha:tree?.sha,discoveryMode:fallback?'common-path fallback':'repository tree',discoveryFailure,filesDiscovered:tree?.tree?.filter(x=>x.type==='blob').length,filesInspected:inspected.length,sourceFilesInspected:sourceFiles.length,files:inspected,scope:`${fallback?'Common-path fallback: only known root/configuration paths were checked.':'A bounded, prioritized file sample from the default branch.'} ${commit?'Files pinned to a resolved commit.':'HEAD was not commit-pinned.'} Heuristic source checks; no execution, Git history, data-flow analysis, or authorization testing.`};
  r.checks.push({name:'Source pattern checks',status:r.findings.length?'attention':sourceFiles.length?'passed':'skipped',detail:`${sourceFiles.length} source/configuration files checked (${inspected.length} files read in total). Pattern matches need human verification; clean results do not prove absence of vulnerabilities.`});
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
    const parsed=parseDependencies(input.filename,input.content);r.target=input.filename;r.warnings.push(...parsed.warnings);if(parsed.skipped)addCoverageGap(r,'dependencies',`${parsed.skipped} unsupported dependency entries were skipped.`);r.coverage.scope='Exact versions from one uploaded dependency file; no source code, credentials, or runtime reachability analysis.';
    if(!parsed.packages.length)throw new ScanError('No supported exact package versions were found in this file.');
    await auditDependencies(parsed.packages,r,fetcher);
  }
  return finish(r,start);
}
