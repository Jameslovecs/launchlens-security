type CoverageReport = {
  checks: { name: string; status: string; detail: string; coverage?: string }[];
  warnings: string[];
  coverage: Record<string, unknown>;
};
type Gap = { area: string; message: string };
export function addCoverageGap(report: CoverageReport, area: string, message: string): void;
export function summarizeCoverage(report: CoverageReport): { partial: boolean; reasons: string[]; gaps: Gap[] };
export function annotateCoverage<T extends CoverageReport>(report: T): T;
export function reportHeadline(report: CoverageReport & { findings: unknown[] }): string;
