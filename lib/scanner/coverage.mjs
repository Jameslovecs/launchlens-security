// Keep coverage separate from findings: zero matches cannot turn a partial scan into a pass.
export function addCoverageGap(r, area, message) {
  (r.coverage.gaps ??= []).push({ area, message });
}

export function summarizeCoverage(r) {
  const coverage = r.coverage ?? {};
  const gaps = [...(coverage.gaps ?? [])];
  const add = (area, message) => {
    if (!gaps.some(g => g.message === message)) gaps.push({ area, message });
  };

  // Older reports live in browser storage. Derive their missing coverage state too.
  if (!Array.isArray(coverage.gaps)) {
    for (const warning of r.warnings ?? []) {
      if (/^GitHub tree discovery|^GitHub truncated|^\d+ of \d+ candidate files|^Could not inspect|inspection budget/.test(warning)) add('source', warning);
      else if (/^Dependency coverage|^OSV |^Some OSV |^Matched \d+ advisory|^\d+ entries were skipped|(?:package-lock\.json|npm-shrinkwrap\.json|requirements[^/]*\.txt):/.test(warning)) add('dependencies', warning);
      else if (/^Only the first \d+ findings/.test(warning)) add('report', warning);
    }
  }
  if (coverage.discoveryMode === 'common-path fallback' && !gaps.some(g => g.area === 'source')) {
    add('source', 'Repository discovery was unavailable; only common paths were checked.');
  }
  if (Number.isFinite(coverage.packagesDiscovered) && coverage.packagesChecked < coverage.packagesDiscovered && !gaps.some(g => g.area === 'dependencies')) {
    add('dependencies', `${coverage.packagesChecked ?? 0} of ${coverage.packagesDiscovered} discovered package versions checked.`);
  }
  for (const check of r.checks ?? []) {
    if (check.status === 'skipped') add(checkArea(check), `${check.name}: ${check.detail}`);
    if (check.status === 'partial' && !gaps.some(g => g.area === checkArea(check))) add(checkArea(check), `${check.name}: coverage was incomplete.`);
  }
  if (!(r.checks ?? []).length) add('report', 'No checks completed.');
  return { partial: gaps.length > 0, reasons: [...new Set(gaps.map(g => g.message))], gaps };
}

function checkArea(check) {
  if (check.name === 'Source pattern checks') return 'source';
  if (check.name === 'Known dependency vulnerabilities') return 'dependencies';
  return check.name;
}

export function annotateCoverage(r) {
  const summary = summarizeCoverage(r);
  return {
    ...r,
    coverage: { ...r.coverage, status: summary.partial ? 'partial' : 'bounded', reasons: summary.reasons },
    checks: r.checks.map(check => {
      const partial = summary.gaps.some(g => g.area === checkArea(check));
      return { ...check, status: partial && check.status === 'passed' ? 'partial' : check.status, coverage: check.status === 'skipped' ? 'skipped' : partial ? 'partial' : 'bounded' };
    }),
  };
}

export function reportHeadline(r) {
  const count = r.findings.length;
  if (summarizeCoverage(r).partial) return count ? `${count} ${count===1?'finding':'findings'} · partial scan` : 'Partial scan — no findings in checked items';
  return count ? `${count} ${count===1?'finding':'findings'} to review` : 'No findings in completed checks';
}
