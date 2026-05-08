// SPDX-License-Identifier: Apache-2.0
package org.hiero.block.node.block.verification.verifier;

import org.hiero.block.node.block.verification.session.SessionFailureType;

/// todo(2528) add documentation
public interface ProofVerifier {
    SessionFailureType verify();
}
