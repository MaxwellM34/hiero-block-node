// SPDX-License-Identifier: Apache-2.0
package org.hiero.block.node.block.verification.session;

import java.util.concurrent.ConcurrentLinkedDeque;
import org.hiero.block.node.spi.blockmessaging.BlockItems;
import org.hiero.block.node.spi.blockmessaging.BlockSource;

/// todo(2528) add documentation
public interface BlockVerificationSession {
    long id();

    void start();

    void cancel();

    long getBlockNumber();

    BlockSource getBlockSource();

    ConcurrentLinkedDeque<BlockItems> getBlockItemsDeque();
}
