// SPDX-License-Identifier: Apache-2.0
package org.hiero.block.node.block.verification.verifier;

import com.hedera.cryptography.tss.TSS;
import com.hedera.pbj.runtime.io.buffer.Bytes;
import java.util.Objects;
import org.hiero.block.common.hasher.HashingUtilities;
import org.hiero.block.node.block.verification.TSSParameters;
import org.hiero.block.node.block.verification.TSSParametersProvider;
import org.hiero.block.node.block.verification.metrics.ProofVerificationMetrics;
import org.hiero.block.node.block.verification.session.SessionFailureType;

/// todo(2528) add documentation
public class TSSVerifier implements ProofVerifier {
    private static final int HASH_LENGTH = 48;
    private final ProofVerificationMetrics proofVerificationMetrics;
    private final Bytes hashToVerify;
    private final Bytes signature;
    private final TSSParametersProvider tssParametersProvider;

    public TSSVerifier(
            final ProofVerificationMetrics proofVerificationMetrics,
            final Bytes hashToVerify,
            final Bytes signature,
            final TSSParametersProvider tssParametersProvider) {
        this.proofVerificationMetrics = Objects.requireNonNull(proofVerificationMetrics);
        this.hashToVerify = Objects.requireNonNull(hashToVerify);
        this.signature = Objects.requireNonNull(signature);
        this.tssParametersProvider = Objects.requireNonNull(tssParametersProvider);
    }

    @Override
    public SessionFailureType verify() {
        final SessionFailureType result;
        if (signature.length() == HASH_LENGTH) {
            // Legacy path: non-TSS blocks carry SHA384(blockHash) as the signature (48 bytes).
            // TODO: Remove this path before production — real network block proofs are never hash-of-hash.
            if (!signature.equals(HashingUtilities.noThrowSha384HashOf(hashToVerify))) {
                result = SessionFailureType.BAD_BLOCK_PROOF;
            } else {
                result = null;
            }
        } else {
            final TSSParameters tssParameters = this.tssParametersProvider.getTssParameters();
            if (tssParameters == null) {
                result = SessionFailureType.MISSING_TSS_PARAMETERS;
            } else {
                // TSS.verifyTSS() handles both the genesis (Schnorr aggregate) and post-genesis (WRAPS) paths.
                // Signatures without a recognized proof suffix are rejected by the library.
                try {
                    if (!TSS.verifyTSS(
                            tssParameters.activeLedgerId().toByteArray(),
                            signature.toByteArray(),
                            hashToVerify.toByteArray())) {
                        result = SessionFailureType.BAD_BLOCK_PROOF;
                    } else {
                        result = null;
                    }
                } catch (final IllegalArgumentException | IllegalStateException e) {
                    proofVerificationMetrics.tssFailure().increment();
                    return SessionFailureType.BAD_BLOCK_PROOF;
                }
            }
        }
        if (result != null) {
            proofVerificationMetrics.tssFailure().increment();
        } else {
            proofVerificationMetrics.tssSuccess().increment();
        }
        return result;
    }
}
