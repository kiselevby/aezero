/**
 * What an operator reviews before approving one payment (SPEC §3.4). Both operator tools
 * (`aezero-operator approve` and `aezero operator-approve`) use this one function. The input
 * was produced by the agent, so nothing in it is trusted until its signatures are checked,
 * and none of its free text reaches the operator's terminal.
 */
import { parse, verifyDoc } from '../src/index.js';
import { ProtocolError } from '../src/errors.js';

/** Reason codes as in SPEC §3.3 and §4.4. Anything else is free text and is only counted. */
const REASON_CODE = /^[A-Z][A-Z0-9_]{0,63}$/;

/**
 * Takes an operator request of kind `approval`, or a bare intent. Returns the signed `intent`
 * and the `text` to show. Throws INVALID_REQUEST unless the request is signed by the agent of
 * its intent, and INVALID_INTENT unless that agent signed the intent.
 */
export function reviewApproval(input) {
  const request = input?.type === 'aezero/operator-request' ? input : null;
  const intent = request ? request.intent : input;
  if (request && (parse('aezero/operator-request', request).doc.kind !== 'approval'
    || !verifyDoc(request, request.agent) || request.agent !== intent?.agent)) {
    throw new ProtocolError('INVALID_REQUEST', 'not an approval request signed by its agent');
  }
  const { doc } = parse('aezero/intent', intent);
  if (!verifyDoc(intent, doc.agent)) throw new ProtocolError('INVALID_INTENT', 'intent not signed by its agent');
  const lines = [`Agent ${doc.agent}`, `Pay ${doc.amount} of ${doc.asset}`, `on ${doc.network}`, `to ${doc.payTo}`];
  if (request) {
    const codes = request.reasons.filter((r) => REASON_CODE.test(r));
    const hidden = request.reasons.length - codes.length;
    lines.push(`reasons: ${codes.join(', ') || 'none'}${hidden ? ` (${hidden} not shown: not a reason code)` : ''}`);
  }
  return { intent, text: lines.join('\n') };
}
