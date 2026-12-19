'use strict';
// LATE-INCOMING RECIPIENT HEAD (Immunefi #105082).
//
// A late-incoming claim (`CloseFundingMaterializer.claimLateIncoming`) pays the holder of the
// Regev key the sender named, at the L1 exit address of that key's slot leaf. The leaf is opened
// under an H1, and L1 (`_requireLateRecipientHead`) accepts exactly two authorities for it:
//
//   * CLOSED HEAD: statement limbs 58..66 are zero and the H1 is the Manager's
//     `finalizedBalanceStateH1`;
//   * SIGNED HEAD: limbs 58..66 are the member-set commitment of the co-signers of an N-of-N
//     signed head of the channel, and it equals `rollup.channelMemberSetCommitment(channelId)`.
//     This is the only way to pay a delegate that joined on a signed head which never became the
//     close head: it has no slot leaf under the closed H1.
//     Since statement version 3 (hunt-2 T1-7) L1 ALSO requires limbs 67..75, the deployment word
//     of that signed head, to equal its own deployment digest (and to be zero for a closed-head
//     claim). That half is NOT mirrored here: this module compares the member set only, so a
//     head signed on another Rollup or chain passes this pre-check and is refused by L1. The
//     prepared artifact carries the word as `signedHeadDeployment` for a host that wants to
//     compare it with `IntmaxRollup.deploymentDigest()` first.
//
// Which one a claim uses is decided where the recipient binding is built (the wallet opens the
// closed head when it has the payee's slot, otherwise the signed head the payee joined on). This
// module is the client-side mirror of the L1 rule: it refuses, with a precise reason and before
// any proof is built or any transaction is sent, a claim L1 would answer with the opaque
// `InvalidLateIncoming()`. No dependency: the wallet relay loads it too.
const WORD_RE = /^0x[0-9a-fA-F]{64}$/;
const ZERO_WORD_RE = /^0x0{64}$/;
const NOT_CLOSED_HEAD = 'LATE_RECIPIENT_HEAD_NOT_CLOSED_HEAD';
const NOT_REGISTERED_MEMBER_SET = 'LATE_SIGNED_HEAD_NOT_REGISTERED_MEMBER_SET';

const lower = (value) => String(value).toLowerCase();
function word(value, what) {
  if (typeof value !== 'string' || !WORD_RE.test(value)) {
    throw Object.assign(new Error(`${what} must be 0x + 64 hex, got ${JSON.stringify(value ?? null)}`), { status: 400 });
  }
  return value;
}
function refuse(code, message) {
  return Object.assign(new Error(message), { status: 409, code });
}

// The head a recipient-binding artifact (`channel_member late-incoming-binding`, or the payee's
// own wallet) makes the claim use: `{ headBalanceStateH1, signedHeadMemberSet }`, with
// `signedHeadMemberSet` null for a closed-head claim. A binding that opens the closed head is a
// closed-head claim whatever else the artifact carries; one that opens another head must carry
// that head's proof.
function bindingClaimHead(binding, finalBalanceStateH1) {
  if (!binding || typeof binding !== 'object') {
    throw Object.assign(new Error('a late recipient binding artifact is required'), { status: 400 });
  }
  const headBalanceStateH1 = word(binding.headBalanceStateH1, 'binding.headBalanceStateH1');
  if (lower(headBalanceStateH1) === lower(word(finalBalanceStateH1, 'finalizedBalanceStateH1'))) {
    return { headBalanceStateH1, signedHeadMemberSet: null };
  }
  if (!binding.signedHead) {
    throw refuse(NOT_CLOSED_HEAD,
      `the recipient binding opens H1 ${headBalanceStateH1}, which is not the closed head's H1 ${finalBalanceStateH1}, ` +
      'and carries no signed-head proof. A payee without a slot in the closed head must open the N-of-N signed head it ' +
      'joined on and attach that head\'s proof.');
  }
  return { headBalanceStateH1, signedHeadMemberSet: word(binding.signedHead.memberSetCommitment, 'binding.signedHead.memberSetCommitment') };
}

// Mirror of `_requireLateRecipientHead` for one claim. `l1.registeredMemberSetCommitment` is a
// function reading `rollup.channelMemberSetCommitment(channelId)`; it is called only for a
// signed-head claim. Returns 'closedHead' or 'signedHead'; throws a 409 with a `code` otherwise.
function requireLateRecipientHead(claim, l1) {
  const headBalanceStateH1 = word(claim.headBalanceStateH1, 'the claim\'s recipient-binding H1');
  const finalBalanceStateH1 = word(l1.finalBalanceStateH1, 'finalizedBalanceStateH1');
  const signedHeadMemberSet = claim.signedHeadMemberSet == null ? null
    : word(claim.signedHeadMemberSet, 'the claim\'s signed-head member-set commitment');
  if (signedHeadMemberSet === null || ZERO_WORD_RE.test(signedHeadMemberSet)) {
    if (lower(headBalanceStateH1) !== lower(finalBalanceStateH1)) {
      throw refuse(NOT_CLOSED_HEAD,
        `closed-head late claim opens H1 ${headBalanceStateH1}, but the channel closed on H1 ${finalBalanceStateH1} ` +
        '(finalizedBalanceStateH1). L1 would refuse it. A payee without a slot in the closed head needs a signed-head claim.');
    }
    return 'closedHead';
  }
  const registered = word(l1.registeredMemberSetCommitment(), 'rollup.channelMemberSetCommitment');
  if (ZERO_WORD_RE.test(registered)) {
    throw refuse(NOT_REGISTERED_MEMBER_SET, 'the rollup has no registered member set for this channel (channelMemberSetCommitment is zero)');
  }
  if (lower(signedHeadMemberSet) !== lower(registered)) {
    throw refuse(NOT_REGISTERED_MEMBER_SET,
      `the signed head the recipient binding opens was signed by member set ${signedHeadMemberSet}, but the channel's ` +
      `registered member set on L1 is ${registered} (rollup.channelMemberSetCommitment). L1 would refuse the claim: only a ` +
      'head that ALL registered co-signers signed fixes a payee\'s exit address.');
  }
  return 'signedHead';
}

module.exports = { NOT_CLOSED_HEAD, NOT_REGISTERED_MEMBER_SET, bindingClaimHead, requireLateRecipientHead };
