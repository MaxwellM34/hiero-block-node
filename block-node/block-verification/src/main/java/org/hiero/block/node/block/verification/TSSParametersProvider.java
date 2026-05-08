// SPDX-License-Identifier: Apache-2.0
package org.hiero.block.node.block.verification;

import static java.lang.System.Logger.Level.INFO;
import static java.lang.System.Logger.Level.WARNING;

import com.hedera.cryptography.tss.TSS;
import com.hedera.cryptography.wraps.WRAPSVerificationKey;
import com.hedera.hapi.node.tss.LedgerIdNodeContribution;
import com.hedera.hapi.node.tss.LedgerIdPublicationTransactionBody;
import com.hedera.pbj.runtime.io.buffer.Bytes;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;

/// todo add documentation
public class TSSParametersProvider {
    private static final System.Logger LOGGER = System.getLogger(TSSParametersProvider.class.getName());
    private final VerificationConfig verificationConfig;
    private volatile boolean tssParametersPersisted = false;
    private volatile TSSParameters tssParameters;

    public TSSParametersProvider(final VerificationConfig verificationConfig) {
        this.verificationConfig = Objects.requireNonNull(verificationConfig);
    }

    /// Initializes native TSS state (address book, WRAPS VK) and sets the active ledger ID
    /// and TSS publication. Called from file bootstrap, block 0 processing, and tests.
    public boolean initializeTssParameters(final LedgerIdPublicationTransactionBody publication) {
        // todo consider this updatable, we can have another publication transaction body,
        //    for now just match existing code
        if (publication != null && !tssParametersPersisted) {
            final List<LedgerIdNodeContribution> contributions = publication.nodeContributions();
            final int nodeCount = contributions.size();
            byte[][] publicKeys = new byte[nodeCount][];
            long[] nodeIds = new long[nodeCount];
            long[] weights = new long[nodeCount];
            for (int i = 0; i < nodeCount; i++) {
                final LedgerIdNodeContribution contribution = contributions.get(i);
                publicKeys[i] = contribution.historyProofKey().toByteArray();
                nodeIds[i] = contribution.nodeId();
                weights[i] = contribution.weight();
            }
            TSS.setAddressBook(publicKeys, weights, nodeIds);
            final Bytes historyProofVk = publication.historyProofVerificationKey();
            if (historyProofVk.length() > 0) {
                WRAPSVerificationKey.setCurrentKey(historyProofVk.toByteArray());
            }
            // todo(2528) see if ledgerId is not null or Bytes.EMPTY
            tssParameters = new TSSParameters(publication, publication.ledgerId());
            return true;
        } else {
            return false;
        }
    }

    // todo(2528) we have to persist the parameters. We might use app state facility
    public void persistTssParameters() {
        final TSSParameters localParameters = tssParameters;
        if (localParameters != null) {
            final LedgerIdPublicationTransactionBody publication = tssParameters.activeTssPublication();
            final Path tssParametersFile = verificationConfig.tssParametersFilePath();
            try {
                Files.createDirectories(tssParametersFile.getParent());
                Bytes serialized = LedgerIdPublicationTransactionBody.PROTOBUF.toBytes(publication);
                Files.write(tssParametersFile, serialized.toByteArray());
                tssParametersPersisted = true;
                LOGGER.log(INFO, "Persisted TSS parameters to file: {0}", tssParametersFile);
            } catch (final IOException e) {
                LOGGER.log(WARNING, "Failed to persist TSS parameters to %s".formatted(tssParametersFile), e);
            }
        }
    }

    public TSSParameters getTssParameters() {
        return tssParameters;
    }
}
