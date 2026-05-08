// SPDX-License-Identifier: Apache-2.0
package org.hiero.block.node.block.verification;

import static java.lang.System.Logger.Level.DEBUG;
import static java.lang.System.Logger.Level.INFO;
import static java.lang.System.Logger.Level.WARNING;

import com.hedera.hapi.node.base.NodeAddressBook;
import edu.umd.cs.findbugs.annotations.NonNull;
import java.security.PublicKey;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentSkipListSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicLong;
import org.hiero.block.internal.BlockUnparsed;
import org.hiero.block.node.block.verification.metrics.MetricsHolder;
import org.hiero.block.node.block.verification.session.BlockSessionHandler;
import org.hiero.block.node.spi.BlockNodeContext;
import org.hiero.block.node.spi.BlockNodePlugin;
import org.hiero.block.node.spi.ServiceBuilder;
import org.hiero.block.node.spi.blockmessaging.BackfilledBlockNotification;
import org.hiero.block.node.spi.blockmessaging.BlockItemHandler;
import org.hiero.block.node.spi.blockmessaging.BlockItems;
import org.hiero.block.node.spi.blockmessaging.BlockNotificationHandler;
import org.hiero.block.node.spi.blockmessaging.BlockSource;
import org.hiero.block.node.spi.blockmessaging.PersistedNotification;

/// todo: add documentation
@SuppressWarnings("unused")
public class VerificationServicePlugin implements BlockNodePlugin, BlockItemHandler, BlockNotificationHandler {
    /// Logger for the plugin.
    private static final System.Logger LOGGER = System.getLogger(VerificationServicePlugin.class.getName());
    /// The last successfully verified block.
    private final AtomicLong lastVerifiedBlock;
    /// The set of recently verified blocks.
    private final ConcurrentSkipListSet<Long> recentlyVerifiedBlocks;
    /// The block node context, for access to core facilities.
    private BlockNodeContext context;
    /// The metrics holder for all plugin metrics.
    private MetricsHolder metricsHolder;
    /// The configuration for verification.
    @SuppressWarnings("FieldCanBeLocal")
    private VerificationConfig verificationConfig;
    /// The verification sessions handler.
    private BlockSessionHandler sessionHandler;
    /// The executor used for sessions.
    private ExecutorService executor;

    /// Constructor.
    public VerificationServicePlugin() {
        this.lastVerifiedBlock = new AtomicLong(-1);
        this.recentlyVerifiedBlocks = new ConcurrentSkipListSet<>();
    }

    /// {@inheritDoc}
    /// Exposes [VerificationConfig] as a configuration data type.
    @NonNull
    @Override
    public List<Class<? extends Record>> configDataTypes() {
        return List.of(VerificationConfig.class);
    }

    /// {@inheritDoc}
    @Override
    public void init(BlockNodeContext context, ServiceBuilder serviceBuilder) {
        this.context = context;
        this.verificationConfig = context.configuration().getConfigData(VerificationConfig.class);
        // todo(2528) Bootstrap TSS parameters from persisted file if available. The file contains a
        // serialized LedgerIdPublicationTransactionBody with ledger ID, address book, and WRAPS VK.
        this.executor = context.threadPoolManager()
                .getVirtualThreadExecutor(
                        "VerificationSession", VerificationServicePlugin::getUncaughtExceptionHandler);
        // todo(2528) initialize tss parameter before passing them
        this.sessionHandler = new BlockSessionHandler(
                context,
                metricsHolder,
                verificationConfig,
                lastVerifiedBlock,
                recentlyVerifiedBlocks,
                new TSSParametersProvider(verificationConfig),
                executor);
        // register the service
        this.context.blockMessaging().registerBlockNotificationHandler(this, false, "VerificationServicePlugin");
        // initialize metrics
        this.metricsHolder = MetricsHolder.create(context.metricRegistry());
        LOGGER.log(DEBUG, "VerificationServicePlugin has initialized successfully.");
    }

    /// {@inheritDoc}
    @Override
    public void start() {
        this.lastVerifiedBlock.set(
                context.historicalBlockProvider().availableBlocks().max());
        // register to listen to incoming block items
        // specify that we are cpu intensive and should be run on a separate non-virtual thread
        this.context
                .blockMessaging()
                .registerBlockItemHandler(this, true, VerificationServicePlugin.class.getSimpleName());
        LOGGER.log(DEBUG, "VerificationServicePlugin has started successfully.");
    }

    /// {@inheritDoc}
    @Override
    public String name() {
        return VerificationServicePlugin.class.getSimpleName();
    }

    /// {@inheritDoc}
    @Override
    public void stop() {
        // unregister from listening to incoming block items
        context.blockMessaging().unregisterBlockItemHandler(this);
        context.blockMessaging().unregisterBlockNotificationHandler(this);
        // shutdown the session handler
        sessionHandler.shutdown();
        // immediately shutdown the executor
        executor.shutdownNow();
    }

    /// {@inheritDoc}
    ///
    /// Called by the framework whenever `BlockNodeApp.updateAddressBook()` fires — typically once
    /// at startup by `RsaRosterBootstrapPlugin`. Rebuilds the `node_id → PublicKey` map used by
    /// subsequent WRB verification sessions. A volatile write ensures visibility to the
    /// block-handler thread without a lock.
    @Override
    public void onContextUpdate(final BlockNodeContext updatedContext) {
        try {
            final NodeAddressBook book = updatedContext.nodeAddressBook();
            if (book == null || book.nodeAddress().isEmpty()) {
                LOGGER.log(
                        WARNING,
                        "onContextUpdate called with a null or empty NodeAddressBook — RSA key map not updated."
                                + " WRB blocks will fail verification until a valid address book is delivered.");
                return;
            }
            // Count non-blank address book entries — these are the nodes that should be signable.
            final int declaredCount = (int) book.nodeAddress().stream()
                    .filter(a -> !a.rsaPubKey().isBlank())
                    .count();
            final Map<Long, PublicKey> updatedKeys = RsaKeyDecoder.buildKeyMap(book);
            sessionHandler.updateRSAKeysMap(updatedKeys);
            final int effectiveCount = updatedKeys.size();
            LOGGER.log(
                    INFO, "RSA key map updated: {0}/{1} nodes loaded from address book", effectiveCount, declaredCount);
            if (effectiveCount < declaredCount) {
                // Malformed DER keys were skipped; threshold is calculated against effectiveCount.
                // Fix the address book so all declared nodes can contribute signatures.
                LOGGER.log(
                        WARNING,
                        "RSA key map: {0}/{1} keys decoded successfully; {2} node(s) had malformed"
                                + " hex-DER bytes and cannot contribute signatures. Verification"
                                + " threshold is calculated against the {0} decodable keys.",
                        effectiveCount,
                        declaredCount,
                        declaredCount - effectiveCount);
            }
        } catch (final Exception e) {
            LOGGER.log(WARNING, "Failed to update RSA key map in verification ", e);
        }
    }

    // ==== BlockItemHandler Methods ===================================================================================

    /// This is called on a separate thread for this handler. It should use the thread and keep it busy verifying the
    /// block items till they are done. By doing that it applies back pressure to the block item producer.
    ///
    /// @param blockItems the immutable list of block items to handle
    @Override
    public void handleBlockItemsReceived(final BlockItems blockItems) {
        try {
            if (blockItems != null && context.serverHealth().isRunning()) {
                sessionHandler.processBlockItems(blockItems, BlockSource.PUBLISHER);
            } else {
                LOGGER.log(INFO, "Received invalid block items: {0}", blockItems);
            }
        } catch (final Exception e) {
            LOGGER.log(WARNING, "Failed to handle live block items in verification ", e);
        }
    }

    @Override
    public void handlePersisted(final PersistedNotification notification) {
        if (notification != null) {
            if (!notification.succeeded()) {
                recentlyVerifiedBlocks.remove(notification.blockNumber());
            }
        }
    }

    private static void getUncaughtExceptionHandler(final Thread thread, final Throwable throwable) {
        LOGGER.log(INFO, "Uncaught exception", throwable);
    }

    /// {@inheritDoc}
    ///
    /// This method is called when a block backfilled notification is received. It is called on the block
    /// notification thread.
    @Override
    public void handleBackfilled(final BackfilledBlockNotification notification) {
        try {
            if (notification != null
                    && notification.blockNumber() >= 0L
                    && notification.block() != null
                    && notification.block().blockItems() != null
                    && !notification.block().blockItems().isEmpty()
                    && context.serverHealth().isRunning()) {
                LOGGER.log(DEBUG, "Received backfill notification for block={0}", notification.blockNumber());
                final BlockUnparsed block = notification.block();
                // It is assumed that we have the complete block, hence we flag start and end true.
                // If the block is incomplete, it will fail verification and the notification will be
                // ordered and sent correctly.
                final BlockItems blockItems =
                        new BlockItems(block.blockItems(), notification.blockNumber(), true, true);
                sessionHandler.processBlockItems(blockItems, BlockSource.BACKFILL);
            } else {
                LOGGER.log(INFO, "Received invalid backfill notification: {0}", notification);
            }
        } catch (final Exception e) {
            LOGGER.log(WARNING, "Failed to handle backfill notification in verification ", e);
        }
    }
}
