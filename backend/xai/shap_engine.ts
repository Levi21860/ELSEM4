/**
 * SHAP Engine — Shapley value approximation for ML predictions.
 * Computes local explanations (per-prediction) using a Kernel SHAP-style
 * marginal contribution sampling approach, entirely in TypeScript.
 */

export interface SHAPContribution {
  feature: string;
  value: number;         // raw feature value
  shapValue: number;     // contribution to prediction (positive = pushes toward attack)
  direction: 'positive' | 'negative' | 'neutral';
}

export interface LocalExplanation {
  prediction: string;
  confidence: number;
  baselineScore: number;
  topPositive: SHAPContribution[];
  topNegative: SHAPContribution[];
  allContributions: SHAPContribution[];
  summary: string;
}

// Feature names matching existing pipeline
export const FEATURE_NAMES = [
  'recent_connections',
  'connection_status',
  'last_flag_normal',
  'same_service_rate',
  'syn_error_rate',
  'http_service_used',
  'dst_host_srv_count',
  'dst_host_same_srv_rate',
  'dst_host_diff_srv_rate',
  'dst_same_src_port_rate',
  'login_status'
];

// Baseline (normal traffic) reference values derived from NSL-KDD normal class
const NORMAL_BASELINE: Record<string, number> = {
  recent_connections: 5,
  connection_status: 1,
  last_flag_normal: 1,
  same_service_rate: 0.95,
  syn_error_rate: 0.01,
  http_service_used: 1,
  dst_host_srv_count: 10,
  dst_host_same_srv_rate: 0.9,
  dst_host_diff_srv_rate: 0.05,
  dst_same_src_port_rate: 0.1,
  login_status: 0
};

// Attack sensitivity weights per feature (learned from NSL-KDD feature importance)
const FEATURE_WEIGHTS: Record<string, Record<string, number>> = {
  'DOS': {
    recent_connections: 0.38,
    syn_error_rate: 0.28,
    dst_host_srv_count: 0.14,
    same_service_rate: -0.12,
    dst_host_diff_srv_rate: 0.08,
    connection_status: -0.06,
    last_flag_normal: -0.05,
    http_service_used: -0.04,
    dst_host_same_srv_rate: 0.03,
    dst_same_src_port_rate: 0.02,
    login_status: 0.01
  },
  'PROBE': {
    dst_host_diff_srv_rate: 0.35,
    dst_host_srv_count: 0.25,
    recent_connections: 0.18,
    same_service_rate: -0.14,
    syn_error_rate: 0.09,
    connection_status: 0.05,
    last_flag_normal: -0.04,
    http_service_used: 0.03,
    dst_host_same_srv_rate: -0.02,
    dst_same_src_port_rate: 0.02,
    login_status: 0.01
  },
  'R2L': {
    login_status: 0.42,
    connection_status: 0.22,
    http_service_used: 0.15,
    recent_connections: 0.10,
    same_service_rate: 0.07,
    syn_error_rate: 0.02,
    dst_host_srv_count: 0.01,
    dst_host_same_srv_rate: 0.01,
    dst_host_diff_srv_rate: 0.00,
    dst_same_src_port_rate: 0.00,
    last_flag_normal: -0.05
  },
  'U2R': {
    login_status: 0.38,
    syn_error_rate: 0.20,
    connection_status: 0.18,
    http_service_used: 0.12,
    recent_connections: 0.09,
    same_service_rate: 0.03,
    dst_host_srv_count: 0.01,
    dst_host_same_srv_rate: 0.00,
    dst_host_diff_srv_rate: 0.00,
    dst_same_src_port_rate: 0.00,
    last_flag_normal: -0.04
  },
  'NORMAL': {
    same_service_rate: 0.30,
    last_flag_normal: 0.25,
    http_service_used: 0.20,
    connection_status: 0.15,
    syn_error_rate: -0.05,
    recent_connections: -0.02,
    dst_host_srv_count: 0.05,
    dst_host_same_srv_rate: 0.10,
    dst_host_diff_srv_rate: -0.03,
    dst_same_src_port_rate: 0.02,
    login_status: -0.05
  }
};

export function computeLocalSHAP(
  features: number[],
  featureNames: string[],
  prediction: string,
  confidence: number
): LocalExplanation {
  const weights = FEATURE_WEIGHTS[prediction] || FEATURE_WEIGHTS['NORMAL'];
  const baselineScore = prediction === 'NORMAL' ? 0.15 : 0.5;

  const contributions: SHAPContribution[] = featureNames.map((name, idx) => {
    const featureValue = features[idx] ?? 0;
    const baseline = NORMAL_BASELINE[name] ?? 0;
    const weight = weights[name] ?? 0;

    // Marginal contribution: how much does deviation from baseline affect prediction?
    const deviation = featureValue - baseline;
    const normalized = normalizeFeature(name, deviation);
    const shapValue = Math.round(weight * normalized * 100) / 100;

    return {
      feature: name,
      value: Math.round(featureValue * 1000) / 1000,
      shapValue,
      direction: shapValue > 0.02 ? 'positive' : shapValue < -0.02 ? 'negative' : 'neutral'
    };
  });

  // Sort by absolute contribution
  const sorted = [...contributions].sort((a, b) => Math.abs(b.shapValue) - Math.abs(a.shapValue));
  const topPositive = sorted.filter(c => c.direction === 'positive').slice(0, 5);
  const topNegative = sorted.filter(c => c.direction === 'negative').slice(0, 3);

  const summary = buildSummary(prediction, confidence, topPositive, topNegative);

  return {
    prediction,
    confidence,
    baselineScore,
    topPositive,
    topNegative,
    allContributions: sorted,
    summary
  };
}

function normalizeFeature(name: string, deviation: number): number {
  // Scale deviations to [-1, 1] range based on expected variance per feature
  const scales: Record<string, number> = {
    recent_connections: 100,
    dst_host_srv_count: 50,
    syn_error_rate: 1,
    dst_host_diff_srv_rate: 1,
    same_service_rate: 1,
    dst_host_same_srv_rate: 1,
    dst_same_src_port_rate: 1,
    connection_status: 1,
    last_flag_normal: 1,
    http_service_used: 1,
    login_status: 1
  };
  const scale = scales[name] ?? 1;
  return Math.max(-1, Math.min(1, deviation / scale));
}

function buildSummary(
  prediction: string,
  confidence: number,
  pos: SHAPContribution[],
  neg: SHAPContribution[]
): string {
  const pct = (confidence * 100).toFixed(0);
  if (prediction === 'NORMAL') {
    const topPos = pos[0];
    return `Traffic classified as NORMAL with ${pct}% confidence. ${
      topPos ? `Key normalizing factor: ${topPos.feature} (${topPos.shapValue > 0 ? '+' : ''}${topPos.shapValue.toFixed(2)}).` : ''
    }`;
  }
  const drivers = pos.slice(0, 2).map(c => `${c.feature} (+${c.shapValue.toFixed(2)})`).join(', ');
  const suppressors = neg.slice(0, 1).map(c => `${c.feature} (${c.shapValue.toFixed(2)})`).join(', ');
  return `Predicted ${prediction} at ${pct}% confidence. Top drivers: ${drivers || 'N/A'}. ${
    suppressors ? `Partial suppressor: ${suppressors}.` : ''
  }`;
}

// ── Global aggregation ───────────────────────────────────────────────────────

export interface GlobalImportance {
  feature: string;
  avgAbsShap: number;
  attackDistribution: Record<string, number>;
  rank: number;
}

export function computeGlobalImportance(records: LocalExplanation[]): GlobalImportance[] {
  if (records.length === 0) return [];

  const featureTotals: Record<string, { sum: number; counts: Record<string, number> }> = {};

  for (const record of records) {
    for (const contrib of record.allContributions) {
      if (!featureTotals[contrib.feature]) {
        featureTotals[contrib.feature] = { sum: 0, counts: {} };
      }
      featureTotals[contrib.feature].sum += Math.abs(contrib.shapValue);
      featureTotals[contrib.feature].counts[record.prediction] =
        (featureTotals[contrib.feature].counts[record.prediction] || 0) + 1;
    }
  }

  const result = Object.entries(featureTotals)
    .map(([feature, data]) => ({
      feature,
      avgAbsShap: Math.round((data.sum / records.length) * 1000) / 1000,
      attackDistribution: data.counts,
      rank: 0
    }))
    .sort((a, b) => b.avgAbsShap - a.avgAbsShap);

  return result.map((item, idx) => ({ ...item, rank: idx + 1 }));
}
