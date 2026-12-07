import {
  deriveInitiatorX3dh,
  deriveResponderX3dh,
} from '../../x3dh-agreement/src/x3dh.mjs';
import {
  completeResponderInitialReceive,
  initializeInitiator,
  initializeResponder,
} from '../../ratchet-init/src/ratchet-init.mjs';
import { advanceDhRatchet } from '../../ratchet-advance/src/ratchet-advance.mjs';
import { deriveSkippedMessageKeys } from '../../ratchet-skip/src/ratchet-skip.mjs';

export function derivePreviousChainSkips({
  preAdvanceState,
  advanceResult,
  previousSendingCount,
}) {
  const input = {
    chainKey: preAdvanceState.CKr,
    startMessageNumber: advanceResult.previousNr,
    skipCount: previousSendingCount - advanceResult.previousNr,
  };
  return {
    input,
    result: deriveSkippedMessageKeys(input),
  };
}

export function establishInitialSessionIntegration({
  aliceX3dh,
  bobX3dh,
  aliceInitialDhKeyPair,
  bobSpkKeyPair,
  bobNextDhKeyPair,
}) {
  const aliceAgreement = deriveInitiatorX3dh(aliceX3dh);
  const bobAgreement = deriveResponderX3dh(bobX3dh);

  const aliceInitial = initializeInitiator({
    rootKey: aliceAgreement.rootKey,
    responderSpkPublic: bobSpkKeyPair.publicKey,
    initiatorDhKeyPair: aliceInitialDhKeyPair,
  });
  const bobInitial = initializeResponder({
    rootKey: bobAgreement.rootKey,
    responderSpkKeyPair: bobSpkKeyPair,
  });
  const bobAfterInitialReceive = completeResponderInitialReceive({
    responderState: bobInitial,
    initiatorDhPublic: aliceInitial.DHs.publicKey,
    responderNextDhKeyPair: bobNextDhKeyPair,
  });

  return {
    x3dh: {
      alice: aliceAgreement,
      bob: bobAgreement,
    },
    initial: {
      alice: aliceInitial,
      bob: bobInitial,
    },
    afterInitialReceive: {
      bob: bobAfterInitialReceive,
    },
  };
}

export function establishSessionIntegration({
  aliceX3dh,
  bobX3dh,
  aliceInitialDhKeyPair,
  bobSpkKeyPair,
  bobNextDhKeyPair,
  aliceNextDhKeyPair,
  bobFollowingDhKeyPair,
  previousSendingCount,
}) {
  const aliceAgreement = deriveInitiatorX3dh(aliceX3dh);
  const bobAgreement = deriveResponderX3dh(bobX3dh);

  const aliceInitial = initializeInitiator({
    rootKey: aliceAgreement.rootKey,
    responderSpkPublic: bobSpkKeyPair.publicKey,
    initiatorDhKeyPair: aliceInitialDhKeyPair,
  });
  const bobInitial = initializeResponder({
    rootKey: bobAgreement.rootKey,
    responderSpkKeyPair: bobSpkKeyPair,
  });
  const bobAfterInitialReceive = completeResponderInitialReceive({
    responderState: bobInitial,
    initiatorDhPublic: aliceInitial.DHs.publicKey,
    responderNextDhKeyPair: bobNextDhKeyPair,
  });

  const aliceAdvance = advanceDhRatchet({
    state: aliceInitial,
    remoteDhPublic: bobAfterInitialReceive.DHs.publicKey,
    nextLocalDhKeyPair: aliceNextDhKeyPair,
  });
  const bobAdvance = advanceDhRatchet({
    state: bobAfterInitialReceive,
    remoteDhPublic: aliceAdvance.state.DHs.publicKey,
    nextLocalDhKeyPair: bobFollowingDhKeyPair,
  });
  const skipped = derivePreviousChainSkips({
    preAdvanceState: bobAfterInitialReceive,
    advanceResult: bobAdvance,
    previousSendingCount,
  });

  return {
    x3dh: {
      alice: aliceAgreement,
      bob: bobAgreement,
    },
    initial: {
      alice: aliceInitial,
      bob: bobInitial,
    },
    afterInitialReceive: {
      bob: bobAfterInitialReceive,
    },
    advances: {
      alice: aliceAdvance,
      bob: bobAdvance,
    },
    skipped,
  };
}

// Side-scoped entry points. `establishInitialSessionIntegration` above computes
// both endpoints in one call and therefore receives both endpoints' private key
// material in a single argument object. That shape cannot demonstrate §16.2's
// "computed identically by both participants" property, because nothing stops a
// future edit from feeding one side a value only the other side knows.
//
// The two functions below accept exactly the inputs §16.3.3 grants their own
// endpoint: `RatchetInitAlice(SK_x3dh, bob_spk_public)` takes Bob's Signed
// PreKey *public* only, and `RatchetInitBob(SK_x3dh, bob_spk_pair)` takes Bob's
// own pair plus Alice's transmitted header key. Neither signature can express a
// counterparty private key, so the information partition is enforced by shape
// rather than by convention. Both reuse the same audited X3DH and ratchet-init
// exports and add no primitive, KDF, DH, or state-field logic.

export function deriveInitiatorSessionState({
  x3dh,
  responderSpkPublic,
  initiatorDhKeyPair,
}) {
  const agreement = deriveInitiatorX3dh(x3dh);
  return {
    agreement,
    state: initializeInitiator({
      rootKey: agreement.rootKey,
      responderSpkPublic,
      initiatorDhKeyPair,
    }),
  };
}

export function deriveResponderSessionState({
  x3dh,
  responderSpkKeyPair,
  initiatorDhPublic,
  responderNextDhKeyPair,
}) {
  const agreement = deriveResponderX3dh(x3dh);
  const initial = initializeResponder({
    rootKey: agreement.rootKey,
    responderSpkKeyPair,
  });
  return {
    agreement,
    initial,
    afterInitialReceive: completeResponderInitialReceive({
      responderState: initial,
      initiatorDhPublic,
      responderNextDhKeyPair,
    }),
  };
}
