// SPDX-License-Identifier: Apache-2.0
package org.hiero.block.node.block.verification.session;

import org.hiero.block.node.spi.blockmessaging.VerificationNotification.FailureType;

/// todo(2528) add documentation
public enum SessionFailureType {
    /// This type indicates that the proof was bad
    BAD_BLOCK_PROOF,
    /// This type indicates that the block could not be parsed
    UNABLE_TO_PARSE,
    /// This type indicates that the block is missing a mandatory item
    MISSING_MANDATORY_ITEM,
    /// This type indicates that the block is missing a mandatory field (null)
    MISSING_MANDATORY_FIELD,
    /// Missing RSA Roster Keys
    MISSING_RSA_ROSTER_KEYS,
    /// This type indicates missing TSS parameters
    MISSING_TSS_PARAMETERS,
    /// This type indicates that the proof(s) provided for the block are not recognized
    UNRECOGNIZED_PROOF_TYPE,
    /// This type indicates that the block is of unsupported HAPI version
    UNSUPPORTED_HAPI_VERSION,
    /// This type indicates that the session was cancelled
    CANCELLED,
    /// This type indicates that an unknown error occurred
    UNKNOWN_ERROR;

    public FailureType asFailureType() {
        return switch (this) {
            case BAD_BLOCK_PROOF -> FailureType.BAD_BLOCK_PROOF;
            case UNABLE_TO_PARSE -> FailureType.UNABLE_TO_PARSE;
            case MISSING_MANDATORY_ITEM -> FailureType.MISSING_MANDATORY_ITEM;
            case MISSING_MANDATORY_FIELD -> FailureType.MISSING_MANDATORY_FIELD;
            case MISSING_RSA_ROSTER_KEYS -> FailureType.MISSING_RSA_ROSTER_KEYS;
            case MISSING_TSS_PARAMETERS -> FailureType.MISSING_TSS_PARAMETERS;
            case UNRECOGNIZED_PROOF_TYPE -> FailureType.UNRECOGNIZED_PROOF_TYPE;
            case UNSUPPORTED_HAPI_VERSION -> FailureType.UNSUPPORTED_HAPI_VERSION;
            case CANCELLED -> FailureType.CANCELLED;
            case UNKNOWN_ERROR -> FailureType.UNKNOWN_ERROR;
        };
    }
}
