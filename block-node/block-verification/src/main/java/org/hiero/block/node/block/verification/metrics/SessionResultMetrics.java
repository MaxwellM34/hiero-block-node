// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (C) 2026 Hedera Hashgraph, LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.hiero.block.node.block.verification.metrics;

import static org.hiero.block.node.spi.BlockNodePlugin.METRICS_CATEGORY;

import org.hiero.metrics.LongCounter;
import org.hiero.metrics.LongCounter.Measurement;
import org.hiero.metrics.core.MetricKey;
import org.hiero.metrics.core.MetricRegistry;

/// todo(2528) add documentation
public record SessionResultMetrics(
        Measurement verificationBlocksVerified,
        Measurement verificationBlocksFailed,
        Measurement verificationBlocksError) {
    /// Metric key for the number of blocks that passed verification
    private static final MetricKey<LongCounter> METRIC_VERIFICATION_BLOCKS_VERIFIED =
            MetricKey.of("verification_blocks_verified", LongCounter.class).addCategory(METRICS_CATEGORY);
    /// Metric key for the number of blocks that failed verification
    private static final MetricKey<LongCounter> METRIC_VERIFICATION_BLOCKS_FAILED =
            MetricKey.of("verification_blocks_failed", LongCounter.class).addCategory(METRICS_CATEGORY);
    /// Metric key for the number of internal errors during verification
    private static final MetricKey<LongCounter> METRIC_VERIFICATION_BLOCKS_ERROR =
            MetricKey.of("verification_blocks_error", LongCounter.class).addCategory(METRICS_CATEGORY);

    /// Initialize and return a new [SessionResultMetrics] instance.
    public static SessionResultMetrics create(final MetricRegistry metricRegistry) {
        final Measurement verificationBlocksVerified = metricRegistry
                .register(LongCounter.builder(METRIC_VERIFICATION_BLOCKS_VERIFIED)
                        .setDescription("Blocks that passed verification"))
                .getOrCreateNotLabeled();
        final Measurement verificationBlocksFailed = metricRegistry
                .register(LongCounter.builder(METRIC_VERIFICATION_BLOCKS_FAILED)
                        .setDescription("Blocks that failed verification"))
                .getOrCreateNotLabeled();
        final Measurement verificationBlocksError = metricRegistry
                .register(LongCounter.builder(METRIC_VERIFICATION_BLOCKS_ERROR)
                        .setDescription("Internal errors during verification"))
                .getOrCreateNotLabeled();
        return new SessionResultMetrics(verificationBlocksVerified, verificationBlocksFailed, verificationBlocksError);
    }
}
