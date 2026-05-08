// SPDX-License-Identifier: Apache-2.0
package org.hiero.block.node.block.verification;

import com.hedera.hapi.node.base.SemanticVersion;

/// todo(2528) add documentation
public final class VerificationHelper {
    public static final SemanticVersion V_0_73_0 = semanticVersion(0, 73, 0);
    public static final SemanticVersion V_0_72_0 = semanticVersion(0, 72, 0);
    public static final SemanticVersion V_0_64_0 = semanticVersion(0, 64, 0);

    private VerificationHelper() {}

    /// toCompare >= base ? (lexicographic by major, minor, patch)
    public static boolean isVersionGreaterOrEqualTo(final SemanticVersion toCompare, final SemanticVersion base) {
        if (toCompare.major() != base.major()) return toCompare.major() > base.major();
        if (toCompare.minor() != base.minor()) return toCompare.minor() > base.minor();
        return toCompare.patch() >= base.patch();
    }

    /// Tiny helper to build a SemanticVersion constant
    private static SemanticVersion semanticVersion(final int major, final int minor, final int patch) {
        return SemanticVersion.newBuilder()
                .major(major)
                .minor(minor)
                .patch(patch)
                .build();
    }
    /// Convert to a short string "major.minor.patch"
    private static String toShortString(final SemanticVersion v) {
        return "%02d.%03d.%04d".formatted(v.major(), v.minor(), v.patch());
    }
}
