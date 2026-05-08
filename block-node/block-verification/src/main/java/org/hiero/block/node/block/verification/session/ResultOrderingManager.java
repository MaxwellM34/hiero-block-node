// SPDX-License-Identifier: Apache-2.0
package org.hiero.block.node.block.verification.session;

import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Function;
import org.hiero.block.node.block.verification.verifier.BlockVerificationResult;

/// todo(2528) add documentation
public class ResultOrderingManager implements Function<BlockVerificationResult, BlockVerificationResult> {
    private final AtomicLong lastVerifiedBlock;
    private final AtomicBoolean isCanceled;

    public ResultOrderingManager(final AtomicBoolean isCanceled, final AtomicLong lastVerifiedBlock) {
        this.isCanceled = Objects.requireNonNull(isCanceled);
        this.lastVerifiedBlock = Objects.requireNonNull(lastVerifiedBlock);
    }

    @Override
    public BlockVerificationResult apply(final BlockVerificationResult blockVerificationResult) {
        while (!isCanceled()) {
            final long nextExpectedBlock = lastVerifiedBlock.get() + 1;
            if (blockVerificationResult.blockNumber() > nextExpectedBlock) {
                // Shortly park to avoid busy-waiting
                LockSupport.parkNanos(TimeUnit.MICROSECONDS.toNanos(500));
            } else {
                return blockVerificationResult;
            }
        }
        // todo(2528) rethink throwing here, if we are cancelled, we should be simply able to exit this
        throw new VerificationSessionFailedException(
                blockVerificationResult.blockNumber(), SessionFailureType.CANCELLED, blockVerificationResult.source());
    }

    private boolean isCanceled() {
        return isCanceled.get() || Thread.currentThread().isInterrupted();
    }
}
