// SPDX-License-Identifier: Apache-2.0
package org.hiero.block.node.block.verification.metrics;

import org.hiero.metrics.core.MetricRegistry;

/// todo(2528) add documentation
public record MetricsHolder(
        SessionHandlerMetrics sessionHandlerMetrics,
        HashingMetrics hashingMetrics,
        ProofVerificationMetrics proofVerificationMetrics,
        SessionResultMetrics sessionResultMetrics) {
    /// Initialize and return a new [MetricsHolder] instance.
    public static MetricsHolder create(MetricRegistry metricRegistry) {
        return new MetricsHolder(
                SessionHandlerMetrics.create(metricRegistry),
                HashingMetrics.create(metricRegistry),
                ProofVerificationMetrics.create(metricRegistry),
                SessionResultMetrics.create(metricRegistry));
    }
}
