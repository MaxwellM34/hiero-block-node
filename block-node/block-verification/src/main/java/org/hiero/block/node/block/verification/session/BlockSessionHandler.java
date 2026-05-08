// SPDX-License-Identifier: Apache-2.0
package org.hiero.block.node.block.verification.session;

import static java.lang.System.Logger.Level.INFO;

import java.security.PublicKey;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentSkipListMap;
import java.util.concurrent.ConcurrentSkipListSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import org.hiero.block.node.block.verification.TSSParametersProvider;
import org.hiero.block.node.block.verification.VerificationConfig;
import org.hiero.block.node.block.verification.metrics.MetricsHolder;
import org.hiero.block.node.block.verification.metrics.SessionHandlerMetrics;
import org.hiero.block.node.spi.BlockNodeContext;
import org.hiero.block.node.spi.blockmessaging.BlockItems;
import org.hiero.block.node.spi.blockmessaging.BlockSource;

/// todo(2528) add documentation
public class BlockSessionHandler {
    private static final System.Logger LOGGER = System.getLogger(BlockSessionHandler.class.getName());
    private final BlockNodeContext context;
    private final MetricsHolder metricsHolder;
    private final SessionHandlerMetrics sessionHandlerMetrics;
    private final VerificationConfig verificationConfig;
    private final AtomicLong lastVerifiedBlock;
    private final ConcurrentSkipListSet<Long> recentlyVerifiedBlocks;
    private final AtomicLong nextSessionId;
    private final ExecutorService executor;
    private final TSSParametersProvider tssParametersProvider;
    private final ConcurrentSkipListMap<Long, BlockVerificationSession> activeSessions;
    private volatile Map<Long, PublicKey> keyByNodeId;
    private volatile BlockVerificationSession activePublisherSession;
    private final AtomicBoolean isHandlerShuttingDown;

    public BlockSessionHandler(
            final BlockNodeContext context,
            final MetricsHolder metricsHolder,
            final VerificationConfig verificationConfig,
            final AtomicLong lastVerifiedBlock,
            final ConcurrentSkipListSet<Long> recentlyVerifiedBlocks,
            final TSSParametersProvider tssParametersProvider,
            final ExecutorService executor) {
        this.context = Objects.requireNonNull(context);
        this.metricsHolder = Objects.requireNonNull(metricsHolder);
        this.sessionHandlerMetrics = metricsHolder.sessionHandlerMetrics();
        this.verificationConfig = Objects.requireNonNull(verificationConfig);
        this.lastVerifiedBlock = Objects.requireNonNull(lastVerifiedBlock);
        this.recentlyVerifiedBlocks = Objects.requireNonNull(recentlyVerifiedBlocks);
        this.executor = Objects.requireNonNull(executor);
        this.tssParametersProvider = Objects.requireNonNull(tssParametersProvider);
        // todo(2528) consider adding a session id to sessions and then comparing to that below
        //    map is session id and session, sorted by block number then id for recency
        this.activeSessions = new ConcurrentSkipListMap<>();
        this.keyByNodeId = Map.of();
        this.nextSessionId = new AtomicLong(0);
        this.isHandlerShuttingDown = new AtomicBoolean(false);
    }

    /// Process the supplied [BlockItems]. Items supplied here must be validated beforehand.
    public void processBlockItems(final BlockItems blockItems, final BlockSource blockSource) {
        switch (blockSource) {
            case PUBLISHER -> processPublisherLiveItems(blockItems);
            case BACKFILL -> processBackfilledItems(blockItems);
            case null, default ->
                LOGGER.log(INFO, "Received block items from unknown or unsupported source: {0}", blockSource);
        }
        // todo(2528) there are metrics associated when starting a session, see previous implementation
        //    and add the metrics
    }

    /// Process the reception of live blocks from the publisher. Publisher supplied [BlockItems] can only
    /// be received in series, this means that it is safe to assume changes made in this invocation will
    /// be visible in the next one, but it also means that publisher supplied items will not race.
    /// The publisher guarantees that when a block starts, items received will be in order. It cannot,
    /// however, guarantee that a block will finish. If a new block starts prematurely (this can be detected
    /// because we can follow along an active session), the current session must be canceled as we can safely
    /// assume we have moved on.
    private void processPublisherLiveItems(final BlockItems blockItems) {
        if (blockItems.isStartOfNewBlock()) {
            // no need for a local copy of the volatile active session, this method must always be invoked in series
            if (activePublisherSession != null) {
                activePublisherSession.cancel();
            }
            activePublisherSession = startNewSession(blockItems, BlockSource.PUBLISHER);
        }
        // check if we have an active publisher session, if not, then disregard the items
        if (activePublisherSession != null) {
            activePublisherSession.getBlockItemsDeque().offer(blockItems);
        }
        if (blockItems.isEndOfBlock()) {
            // drop the reference to the active session, it is no longer needed
            activePublisherSession = null;
        }
    }

    /// Process the reception of backfilled blocks. Backfilled blocks always come complete in a single batch of
    /// [BlockItems]. We must simply start a session for the block we just received.
    ///
    /// @param blockItems to process
    private void processBackfilledItems(final BlockItems blockItems) {
        final BlockVerificationSession session = startNewSession(blockItems, BlockSource.BACKFILL);
        session.getBlockItemsDeque().offer(blockItems);
    }

    private BlockVerificationSession startNewSession(final BlockItems blockItems, final BlockSource blockSource) {
        // todo(2528) add a configurable amount of blocks we are ahead and if so, we need to cancel the oldest
        final BlockVerificationSession session = createSession(blockItems, blockSource);
        session.start();
        activateSession(session);
        sessionHandlerMetrics.verificationBlocksReceived().increment();
        return session;
    }

    /// Create a new [CompletableVerificationSession].
    private CompletableVerificationSession createSession(final BlockItems blockItems, final BlockSource blockSource) {
        final Map<Long, PublicKey> localKeyByNodeId = keyByNodeId;
        return new CompletableVerificationSession(
                nextSessionId.getAndIncrement(),
                blockItems.blockNumber(),
                metricsHolder,
                blockSource,
                localKeyByNodeId == null ? Map.of() : localKeyByNodeId,
                tssParametersProvider,
                lastVerifiedBlock,
                recentlyVerifiedBlocks,
                executor,
                isHandlerShuttingDown,
                context);
    }

    private void activateSession(final BlockVerificationSession session) {
        activeSessions.put(session.id(), session);
        if (activeSessions.size() > verificationConfig.activeSessionsBufferSize()) {
            final BlockVerificationSession removed =
                    activeSessions.pollFirstEntry().getValue();
            if (removed != null) {
                removed.cancel();
            }
        }
    }

    public void updateRSAKeysMap(final Map<Long, PublicKey> updatedKeys) {
        this.keyByNodeId = Objects.requireNonNull(updatedKeys, "updatedKeys must not be null");
    }

    public void shutdown() {
        isHandlerShuttingDown.set(true);
        // todo(2528) consider cancelling all active sessions?
    }
}
