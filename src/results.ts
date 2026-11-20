import type { Finding, Grade, Pass, ScanResult, ScanSummary, ScanType, Severity } from './types.ts';

/** Builds a passed check, filling in the default text. */
export function pass(partial: Partial<Pass> & Pick<Pass, 'id' | 'category' | 'title'>): Pass {
  return {
    id: partial.id,
    category: partial.category,
    title: partial.title,
    severity: 'pass',
    description: partial.description || 'This check passed.',
    evidence: partial.evidence || 'OK',
    remediation: partial.remediation || 'No action required.',
    owasp: partial.owasp ?? null,
  };
}

/** Builds a finding. `owasp` is null unless the check sets one. */
export function issue(partial: Omit<Finding, 'owasp'> & { owasp?: string | null }): Finding {
  return { owasp: null, ...partial };
}

function dedupeById<T extends { id: string }>(items: T[]): T[] {
  const seen = new Set<string>();
  return items.filter((item) => {
    if (seen.has(item.id)) return false;
    seen.add(item.id);
    return true;
  });
}

/** Keeps the first finding for each id. */
export function uniqueFindings(findings: Finding[]): Finding[] {
  return dedupeById(findings);
}

const SEVERITY_ORDER: Record<Severity | 'pass', number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4, pass: 5 };

/**
 * Score = share of scored checks that passed.
 * - "Info" findings are advisory and do not lower the score.
 * - Small extra penalty for critical/high only (capped) so serious issues still matter.
 */
export function computeScore(issues: Finding[], passed: Pass[]): number {
  const scoreIssues = issues.filter((f) => f.severity !== 'info');
  const total = scoreIssues.length + passed.length;
  if (total === 0) return 100;

  const score = Math.round((passed.length / total) * 100);

  const criticalCount = scoreIssues.filter((f) => f.severity === 'critical').length;
  const highCount = scoreIssues.filter((f) => f.severity === 'high').length;
  const extraPenalty = Math.min(criticalCount * 4 + highCount * 2, 12);

  return Math.max(0, Math.min(100, score - extraPenalty));
}

function gradeFor(score: number): Grade {
  return score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 55 ? 'D' : 'F';
}

/** Dedupes, sorts and scores the findings of one scan. */
export function finalizeScan<T extends ScanType, M = undefined>(
  issues: Finding[],
  passed: Pass[],
  scanType: T,
  extra: { target: string; scanned_at?: string; metrics?: M },
): ScanResult<T> & { metrics: M } {
  const uniqueIssues = dedupeById(issues);
  const uniquePassed = dedupeById(passed);

  uniqueIssues.sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 5) - (SEVERITY_ORDER[b.severity] ?? 5));
  uniquePassed.sort((a, b) => a.category.localeCompare(b.category) || a.title.localeCompare(b.title));

  const count = (severity: Severity) => uniqueIssues.filter((f) => f.severity === severity).length;
  const summary: ScanSummary = {
    critical: count('critical'),
    high: count('high'),
    medium: count('medium'),
    low: count('low'),
    info: count('info'),
    passed: uniquePassed.length,
    failed: uniqueIssues.length,
    total: uniqueIssues.length + uniquePassed.length,
  };

  const score = computeScore(uniqueIssues, uniquePassed);

  return {
    target: extra.target,
    scanned_at: extra.scanned_at || new Date().toISOString(),
    scan_type: scanType,
    summary,
    score,
    grade: gradeFor(score),
    findings: uniqueIssues,
    passed: uniquePassed,
    ...(extra.metrics === undefined ? {} : { metrics: extra.metrics }),
  } as ScanResult<T> & { metrics: M };
}

/** Describes one passing check and when it applies. */
export interface PassDef<C> {
  id: string;
  category: string;
  title: string;
  description?: string;
  evidence?: string | ((ctx: C) => string);
  remediation?: string;
  owasp?: string | null;
  /** Skip the pass if any of these finding ids was reported. */
  failIds?: string[];
  /** Skip the pass if this returns true. */
  failIf?: (issues: Finding[]) => boolean;
  /** Skip the pass if this returns true. */
  skip?: (ctx: C, issues: Finding[]) => boolean;
  /** Only pass when this is truthy. */
  when?: (ctx: C, issues: Finding[]) => unknown;
}

/** Turns the pass definitions that apply, and didn't fail, into passed checks. */
export function complementPasses<C>(passDefs: PassDef<C>[], issues: Finding[], ctx: C): Pass[] {
  const failedIds = new Set(issues.map((f) => f.id));
  const passed: Pass[] = [];

  for (const def of passDefs) {
    if (def.skip?.(ctx, issues)) continue;
    if (def.failIds?.some((id) => failedIds.has(id))) continue;
    if (def.failIf?.(issues)) continue;
    if (def.when && !def.when(ctx, issues)) continue;
    passed.push(
      pass({
        id: def.id,
        category: def.category,
        title: def.title,
        description: def.description,
        evidence: typeof def.evidence === 'function' ? def.evidence(ctx) : def.evidence,
        remediation: def.remediation,
        owasp: def.owasp ?? null,
      }),
    );
  }

  return passed;
}

/** The info finding every scan adds when the page itself was longer than `maxBodyBytes`. */
export function truncatedFinding(maxBodyBytes: number): Finding {
  return issue({
    id: 'body-truncated',
    category: 'Scan Coverage',
    title: `Page is larger than the ${maxBodyBytes} byte read limit`,
    description:
      'Only the first part of the page was read, so checks that look for something missing (a tag, a header in the markup, a form) may have missed what comes later, and a pass here only covers the part that was read.',
    severity: 'info',
    evidence: `The response body was cut off after ${maxBodyBytes} bytes.`,
    remediation: 'Raise maxBodyBytes (--max-body) if you want the whole page scanned.',
  });
}
