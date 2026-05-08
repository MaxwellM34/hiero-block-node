// SPDX-License-Identifier: Apache-2.0
package org.hiero.block.node.block.verification.session;

import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.util.Objects;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentSkipListSet;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiConsumer;
import org.hiero.block.node.block.verification.metrics.SessionResultMetrics;
import org.hiero.block.node.block.verification.verifier.BlockVerificationResult;
import org.hiero.block.node.spi.BlockNodeContext;
import org.hiero.block.node.spi.blockmessaging.BlockSource;
import org.hiero.block.node.spi.blockmessaging.VerificationNotification;
import org.hiero.block.node.spi.blockmessaging.VerificationNotification.FailureInfo;
import org.hiero.block.node.spi.blockmessaging.VerificationNotification.FailureType;

/// todo(2528) add documentation
public class SessionResultHandler implements BiConsumer<BlockVerificationResult, Throwable> {
    private static final Logger LOGGER = System.getLogger(SessionResultHandler.class.getName());
    private final BlockNodeContext context;
    private final SessionResultMetrics sessionResultMetrics;
    private final AtomicBoolean isHandlerShuttingDown;
    final AtomicLong lastVerifiedBlock;
    final long blockNumber;
    final BlockSource blockSource;
    // todo(2528) add set of recently verified blocks for informational notifications
    final ConcurrentSkipListSet<Long> recentlyVerifiedBlocks;

    public SessionResultHandler(
            final BlockNodeContext context,
            final SessionResultMetrics sessionResultMetrics,
            final AtomicBoolean isHandlerShuttingDown,
            final AtomicLong lastVerifiedBlock,
            final ConcurrentSkipListSet<Long> recentlyVerifiedBlocks,
            final long blockNumber,
            final BlockSource blockSource) {
        this.context = Objects.requireNonNull(context);
        this.sessionResultMetrics = Objects.requireNonNull(sessionResultMetrics);
        this.isHandlerShuttingDown = Objects.requireNonNull(isHandlerShuttingDown);
        this.lastVerifiedBlock = Objects.requireNonNull(lastVerifiedBlock);
        this.blockSource = Objects.requireNonNull(blockSource);
        this.recentlyVerifiedBlocks = Objects.requireNonNull(recentlyVerifiedBlocks);
        if (blockNumber < 0) {
            throw new IllegalArgumentException("Block number must be non-negative");
        } else {
            this.blockNumber = blockNumber;
        }
    }

    @Override
    public void accept(final BlockVerificationResult verificationResult, final Throwable throwable) {
        if (!isHandlerShuttingDown.get()) {
            try {
                if (handle(verificationResult, throwable)) {
                    sessionResultMetrics.verificationBlocksError().increment();
                }
            } catch (final Exception e) {
                // todo(2528) this try-catch is to be resilient in case of unhandled cases
                //    we can reconsider it, but this should never happen. We can consider to continue, as we do now
                //    by sending a notification, or simply fail
                final String message = "Failed to handle verification result for block %d with source %s"
                        .formatted(blockNumber, blockSource);
                LOGGER.log(Level.WARNING, message, e);
                final VerificationNotification notification = new VerificationNotification(
                        false,
                        getFailureInfo(blockNumber, SessionFailureType.UNKNOWN_ERROR),
                        blockNumber,
                        null,
                        null,
                        blockSource);
                sendNotification(notification);
                sessionResultMetrics.verificationBlocksError().increment();
            }
        }
    }

    private void sendNotification(final VerificationNotification notification) {
        if (!isHandlerShuttingDown.get()) {
            context.blockMessaging().sendBlockVerification(notification);
        }
    }

    private boolean handle(final BlockVerificationResult verificationResult, final Throwable throwable) {
        final boolean hasUnknownErrorOccurred;
        if (throwable != null) {
            hasUnknownErrorOccurred = handleThrowable(throwable);
        } else if (verificationResult != null) {
            hasUnknownErrorOccurred = handleResult(verificationResult);
        } else {
            // This should not happen
            final String message =
                    "Received neither result, nor throwable for a verification session for block %d with source %s"
                            .formatted(blockNumber, blockSource);
            LOGGER.log(Level.WARNING, message);
            hasUnknownErrorOccurred = handleThrowable(
                    new VerificationSessionFailedException(blockNumber, SessionFailureType.UNKNOWN_ERROR, blockSource));
        }
        return hasUnknownErrorOccurred;
    }

    private boolean handleThrowable(final Throwable throwable) {
        final String message =
                "Session for block %d with source %s completed exceptionally".formatted(blockNumber, blockSource);
        final VerificationNotification notification =
                switch (throwable) {
                    case CancellationException ignored ->
                        new VerificationNotification(
                                false,
                                getFailureInfo(blockNumber, SessionFailureType.CANCELLED),
                                blockNumber,
                                null,
                                null,
                                blockSource);
                    case CompletionException ce -> {
                        LOGGER.log(Level.INFO, message, ce);
                        yield processCompletionException(ce);
                    }
                    default -> {
                        LOGGER.log(Level.WARNING, message, throwable);
                        yield new VerificationNotification(
                                false,
                                getFailureInfo(blockNumber, SessionFailureType.UNKNOWN_ERROR),
                                blockNumber,
                                null,
                                null,
                                blockSource);
                    }
                };
        sendNotification(notification);
        sessionResultMetrics.verificationBlocksFailed().increment();
        return notification.failureInfo().failureType() == FailureType.UNKNOWN_ERROR;
    }

    private VerificationNotification processCompletionException(final CompletionException ce) {
        final Throwable cause = ce.getCause();
        if (cause instanceof VerificationSessionFailedException vfe) {
            // instanceof covers null also
            return new VerificationNotification(
                    false,
                    getFailureInfo(vfe.getBlockNumber(), vfe.getFailureType()),
                    vfe.getBlockNumber(),
                    null,
                    null,
                    vfe.getBlockSource());
        } else {
            return new VerificationNotification(
                    false,
                    getFailureInfo(blockNumber, SessionFailureType.UNKNOWN_ERROR),
                    blockNumber,
                    null,
                    null,
                    blockSource);
        }
    }

    private boolean handleResult(final BlockVerificationResult verificationResult) {
        final long lastVerified = lastVerifiedBlock.get();
        final VerificationNotification notification = new VerificationNotification(
                true,
                null,
                verificationResult.blockNumber(),
                verificationResult.blockHash(),
                verificationResult.block(),
                verificationResult.source());
        sendNotification(notification);
        // todo(2528) ensure the correct CAS and sequence of actions
        if (verificationResult.blockNumber() > lastVerified) {
            final boolean incremented = lastVerifiedBlock.compareAndSet(lastVerified, lastVerified + 1);
            if (!incremented) {
                // todo(2528) think about this case
                LOGGER.log(Level.INFO, "Failed to increment last verified block number");
            }
        }
        sessionResultMetrics.verificationBlocksVerified().increment();
        return false;
    }

    /// Construct a [FailureInfo] in case of a failed session.
    /// If the block that just failed was recently verified, the failure is considered `informational`.
    private FailureInfo getFailureInfo(final long blockNumber, final SessionFailureType sessionFailureType) {
        final FailureType failureType = sessionFailureType.asFailureType();
        return recentlyVerifiedBlocks.contains(blockNumber)
                ? FailureInfo.informational(failureType)
                : FailureInfo.standard(failureType);
    }
}
