// SPDX-License-Identifier: Apache-2.0
package org.hiero.block.node.block.verification.verifier;

import static java.lang.System.Logger.Level.WARNING;
import static org.hiero.block.node.block.verification.VerificationHelper.V_0_73_0;
import static org.hiero.block.node.block.verification.VerificationHelper.isVersionGreaterOrEqualTo;

import com.hedera.hapi.block.stream.BlockProof;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;
import org.hiero.block.node.block.verification.TSSParametersProvider;
import org.hiero.block.node.block.verification.hasher.HashingResult;
import org.hiero.block.node.block.verification.metrics.ProofVerificationMetrics;
import org.hiero.block.node.block.verification.session.SessionFailureType;
import org.hiero.block.node.block.verification.session.VerificationSessionFailedException;

/// todo(2528) add documentation
public final class BlockVerifier implements Function<HashingResult, BlockVerificationResult> {
    private static final System.Logger LOGGER = System.getLogger(BlockVerifier.class.getName());
    private final ProofVerificationMetrics proofVerificationMetrics;
    private final long sessionStartTime;
    private final Map<Long, PublicKey> rsaKeyByNodeId;
    private final TSSParametersProvider tssParametersProvider;

    public BlockVerifier(
            final AtomicBoolean isCanceled, // todo(2528) utilize isCanceled?
            final ProofVerificationMetrics proofVerificationMetrics,
            final long sessionStartTime,
            final Map<Long, PublicKey> keyByNodeId,
            final TSSParametersProvider tssParametersProvider) {
        this.proofVerificationMetrics = Objects.requireNonNull(proofVerificationMetrics);
        this.sessionStartTime = sessionStartTime;
        this.rsaKeyByNodeId = Objects.requireNonNull(keyByNodeId);
        this.tssParametersProvider = Objects.requireNonNull(tssParametersProvider);
    }

    @Override
    public BlockVerificationResult apply(final HashingResult hashingResult) {
        try {
            if (isVersionGreaterOrEqualTo(hashingResult.hapiProtoVersion(), V_0_73_0)) {
                final List<ProofVerifier> verifiers = createVerifiers(hashingResult);
                if (verifiers.isEmpty()) {
                    // todo(2528) consider another failure type like unrecognized/unsupported proof type
                    throw new VerificationSessionFailedException(
                            hashingResult.blockNumber(),
                            SessionFailureType.MISSING_MANDATORY_ITEM,
                            hashingResult.blockSource());
                } else {
                    for (final ProofVerifier verifier : verifiers) {
                        final SessionFailureType result = verifier.verify();
                        if (result != null) {
                            throw new VerificationSessionFailedException(
                                    hashingResult.blockNumber(), result, hashingResult.blockSource());
                        }
                    }
                    // todo(2528) consider the below metric to only calculate verification time, not since
                    //    session start? It now does what the other plugin does
                    final long verificationTimeElapsed = System.nanoTime() - sessionStartTime;
                    proofVerificationMetrics.verificationBlockTime().increment(verificationTimeElapsed);
                    return createVerificationResult(hashingResult);
                }
            } else {
                throw new VerificationSessionFailedException(
                        hashingResult.blockNumber(),
                        SessionFailureType.UNSUPPORTED_HAPI_VERSION,
                        hashingResult.blockSource());
            }
        } catch (final NoSuchAlgorithmException e) {
            // todo(2528) type of failure could be unable to verify?
            throw new VerificationSessionFailedException(
                    hashingResult.blockNumber(), SessionFailureType.UNKNOWN_ERROR, hashingResult.blockSource());
        }
    }

    private List<ProofVerifier> createVerifiers(final HashingResult hashingResult) throws NoSuchAlgorithmException {
        final List<ProofVerifier> verifiers = new ArrayList<>();
        for (final BlockProof proof : hashingResult.blockProofs()) {
            if (proof.hasSignedBlockProof()) {
                verifiers.add(new TSSVerifier(
                        proofVerificationMetrics,
                        hashingResult.rootHash(),
                        proof.signedBlockProof().blockSignature(),
                        tssParametersProvider));
            } else if (proof.hasSignedRecordFileProof()) {
                final Signature sha384WithRSASig = Signature.getInstance("SHA384withRSA");
                verifiers.add(new RSAProofVerifier(
                        proofVerificationMetrics,
                        hashingResult.blockNumber(),
                        rsaKeyByNodeId,
                        proof.signedRecordFileProof(),
                        hashingResult.signedWRBPayload(),
                        sha384WithRSASig));
            } else if (proof.hasBlockStateProof()) {
                verifiers.add(new StateProofVerifier(
                        proofVerificationMetrics,
                        hashingResult.blockNumber(),
                        proof.blockStateProof(),
                        hashingResult.rootHash(),
                        tssParametersProvider));
            } else {
                // No recognized proof type found — reject
                LOGGER.log(WARNING, "No recognised proof type in block {0} — rejecting", hashingResult.blockNumber());
                // todo(2528) increment a metric here
            }
        }
        return verifiers;
    }

    private BlockVerificationResult createVerificationResult(final HashingResult hashingResult) {
        return new BlockVerificationResult(
                hashingResult.blockNumber(),
                hashingResult.rootHash(),
                hashingResult.block(),
                hashingResult.blockSource());
    }
}
