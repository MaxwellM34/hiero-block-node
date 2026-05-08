// SPDX-License-Identifier: Apache-2.0
package org.hiero.block.node.block.verification.session;

import java.security.PublicKey;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.ConcurrentSkipListSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import org.hiero.block.node.block.verification.TSSParametersProvider;
import org.hiero.block.node.block.verification.hasher.BlockHasher;
import org.hiero.block.node.block.verification.metrics.MetricsHolder;
import org.hiero.block.node.block.verification.verifier.BlockVerificationResult;
import org.hiero.block.node.block.verification.verifier.BlockVerifier;
import org.hiero.block.node.spi.BlockNodeContext;
import org.hiero.block.node.spi.blockmessaging.BlockItems;
import org.hiero.block.node.spi.blockmessaging.BlockSource;

/// todo(2528) add documentation
public class CompletableVerificationSession implements BlockVerificationSession {
    private final long id;
    private final MetricsHolder metricsHolder;
    private final long blockNumber;
    private final BlockSource blockSource;
    private final ExecutorService executor;
    private final AtomicBoolean isCancelled;
    private final BlockNodeContext context;
    private final Map<Long, PublicKey> keyByNodeId;
    private final AtomicLong lastVerifiedBlock;
    private final ConcurrentSkipListSet<Long> recentlyVerifiedBlocks;
    private final TSSParametersProvider tssParametersProvider;
    private final AtomicBoolean isHandlerShuttingDown;
    private final ConcurrentLinkedDeque<BlockItems> blockItemsDeque;
    private volatile CompletableFuture<BlockVerificationResult> sessionCompletionChain;

    public CompletableVerificationSession(
            final long id,
            final long blockNumber,
            final MetricsHolder metricsHolder,
            final BlockSource blockSource,
            final Map<Long, PublicKey> keyByNodeId,
            final TSSParametersProvider tssParametersProvider,
            final AtomicLong lastVerifiedBlock,
            final ConcurrentSkipListSet<Long> recentlyVerifiedBlocks,
            final ExecutorService executor,
            final AtomicBoolean isHandlerShuttingDown,
            final BlockNodeContext context) {
        this.id = id;
        if (blockNumber < 0) {
            throw new IllegalArgumentException("Block number must be non-negative");
        }
        this.blockNumber = blockNumber;
        this.context = Objects.requireNonNull(context);
        this.keyByNodeId = Objects.requireNonNull(keyByNodeId);
        this.lastVerifiedBlock = Objects.requireNonNull(lastVerifiedBlock);
        this.recentlyVerifiedBlocks = Objects.requireNonNull(recentlyVerifiedBlocks);
        this.tssParametersProvider = Objects.requireNonNull(tssParametersProvider);
        this.isHandlerShuttingDown = Objects.requireNonNull(isHandlerShuttingDown);
        this.metricsHolder = Objects.requireNonNull(metricsHolder);
        this.blockSource = Objects.requireNonNull(blockSource);
        this.executor = Objects.requireNonNull(executor);
        this.isCancelled = new AtomicBoolean(false);
        this.blockItemsDeque = new ConcurrentLinkedDeque<>();
    }

    @Override
    public long id() {
        return id;
    }

    @Override
    public void start() {
        final BlockHasher hasher = new BlockHasher(
                isCancelled,
                blockItemsDeque,
                metricsHolder.hashingMetrics(),
                blockNumber,
                blockSource,
                tssParametersProvider);
        final BlockVerifier verifier = new BlockVerifier(
                isCancelled,
                metricsHolder.proofVerificationMetrics(),
                System.nanoTime(),
                keyByNodeId,
                tssParametersProvider);
        final ResultOrderingManager resultOrderManager = new ResultOrderingManager(isCancelled, lastVerifiedBlock);
        final SessionResultHandler sessionResultHandler = new SessionResultHandler(
                context,
                metricsHolder.sessionResultMetrics(),
                isHandlerShuttingDown,
                lastVerifiedBlock,
                recentlyVerifiedBlocks,
                blockNumber,
                blockSource);
        final CompletableFuture<BlockVerificationResult> completionChain = CompletableFuture.supplyAsync(
                        hasher, executor)
                .thenApply(verifier)
                .thenApply(resultOrderManager);
        completionChain.whenComplete(sessionResultHandler);
        sessionCompletionChain = completionChain;
    }

    @Override
    public void cancel() {
        // todo(2528) verify correct cancellation of session
        final CompletableFuture<BlockVerificationResult> localChain = sessionCompletionChain;
        try {
            if (localChain != null) {
                localChain.cancel(true);
            } else {
                throw new IllegalStateException("Session canceled before it was started");
            }
        } finally {
            isCancelled.set(true);
        }
    }

    @Override
    public long getBlockNumber() {
        return blockNumber;
    }

    @Override
    public BlockSource getBlockSource() {
        return blockSource;
    }

    @Override
    public ConcurrentLinkedDeque<BlockItems> getBlockItemsDeque() {
        return blockItemsDeque;
    }
}
