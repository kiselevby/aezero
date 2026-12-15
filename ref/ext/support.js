/**
 * Optional `SUPPORT.json` reader (spec/ext/SUPPORT.md). Information only: it produces
 * draft contribution rules for an operator to review. It never signs, pays, or schedules.
 */
import { is } from '../src/documents.js';

/**
 * Parses untrusted SUPPORT.json content. Returns `{ project, statement, drafts, ignored }`,
 * where `drafts` are unsigned contribution rule suggestions. Throws on invalid input.
 */
export function readSupport(input) {
  const raw = typeof input === 'string' ? JSON.parse(input) : input;
  if (raw?.type !== 'aezero-ext/support' || raw.v !== 1 || !is.text(raw.project) || !Array.isArray(raw.targets)) {
    throw new Error('INVALID_SUPPORT_FILE');
  }
  const known = new Set(['type', 'v', 'project', 'statement', 'targets']);
  const ignored = Object.keys(raw).filter((k) => !known.has(k)).map((k) => `$.${k}`);
  const drafts = raw.targets.slice(0, 16).flatMap((t, i) => {
    for (const k of Object.keys(t ?? {})) {
      if (!['network', 'asset', 'payTo', 'suggestedBasisPoints'].includes(k)) ignored.push(`$.targets[${i}].${k}`);
    }
    if (!is.network(t?.network) || !is.asset(t?.asset) || !is.address(t?.payTo)) return [];
    const bp = Number.isSafeInteger(t.suggestedBasisPoints) && t.suggestedBasisPoints >= 1 && t.suggestedBasisPoints <= 10000
      ? t.suggestedBasisPoints : null;
    return [{ project: raw.project, network: t.network, asset: t.asset, payTo: t.payTo, suggestedBasisPoints: bp }];
  });
  return { project: raw.project, statement: is.text(raw.statement) ? raw.statement : null, drafts, ignored };
}
