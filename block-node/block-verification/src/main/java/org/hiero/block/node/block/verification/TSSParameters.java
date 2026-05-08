// SPDX-License-Identifier: Apache-2.0
package org.hiero.block.node.block.verification;

import com.hedera.hapi.node.tss.LedgerIdPublicationTransactionBody;
import com.hedera.pbj.runtime.io.buffer.Bytes;
import java.util.Objects;

/// todo(2528) add documentation
public record TSSParameters(LedgerIdPublicationTransactionBody activeTssPublication, Bytes activeLedgerId) {
    public TSSParameters {
        Objects.requireNonNull(activeTssPublication);
        Objects.requireNonNull(activeLedgerId);
    }
}
