// SPDX-License-Identifier: Apache-2.0
package org.hiero.block.node.block.verification.verifier;

import com.hedera.pbj.runtime.io.buffer.Bytes;
import java.util.Objects;
import org.hiero.block.internal.BlockUnparsed;
import org.hiero.block.node.spi.blockmessaging.BlockSource;

/// todo(2528) add documentation
public record BlockVerificationResult(long blockNumber, Bytes blockHash, BlockUnparsed block, BlockSource source) {
    public BlockVerificationResult {
        if (blockNumber < 0) {
            throw new IllegalArgumentException("blockNumber cannot be negative for a block verification result");
        }
        Objects.requireNonNull(blockHash, "blockHash cannot be null for a block verification result");
        Objects.requireNonNull(block, "block cannot be null for a block verification result");
        Objects.requireNonNull(source, "blockSource cannot be null for a block verification result");
    }
}
