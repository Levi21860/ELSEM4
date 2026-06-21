import { RagCollection, RagDocument, RagMetadata, SecuritySnapshot } from './types.ts';

const IMPORTANT_ATTACKS = new Set(['DOS', 'PROBE', 'R2L', 'U2R']);

export function stableId(prefix: string, timestamp = new Date().toISOString()) {
  return `${prefix}_${timestamp.replace(/[:.]/g, '-')}_${Math.random().toString(36).slice(2, 8)}`;
}

export function compactStructuredText(payload: Record<string, unknown>) {
  return Object.entries(payload)
    .filter(([, value]) => value !== undefined && value !== null && value !== '')
    .map(([key, value]) => `${key}:${typeof value === 'object' ? JSON.stringify(value) : String(value)}`)
    .join(' | ');
}

export function buildSnapshotDocument(snapshot: SecuritySnapshot): RagDocument {
  const attackType = String(snapshot.dominant_attack || 'NORMAL').toUpperCase();
  const timestamp = snapshot.timestamp || new Date().toISOString();

  return {
    id: stableId('snapshot', timestamp),
    collection: 'hourly_snapshots',
    documentType: 'structured_snapshot',
    text: compactStructuredText(snapshot as unknown as Record<string, unknown>),
    payload: snapshot as unknown as Record<string, unknown>,
    metadata: {
      timestamp,
      attackType,
      anomalyScore: snapshot.anomaly_score,
      sourceIp: snapshot.source_ip,
      destinationIp: snapshot.destination_ip || snapshot.top_suspicious_ip,
      protocol: snapshot.protocol,
      documentType: 'structured_snapshot',
      retention: 'rolling'
    },
    createdAt: timestamp
  };
}

export function buildAttackDocument(snapshot: SecuritySnapshot, documentType = 'attack_event'): RagDocument | null {
  const attackType = String(snapshot.dominant_attack || 'NORMAL').toUpperCase();
  const isImportant = IMPORTANT_ATTACKS.has(attackType) || snapshot.anomaly_score >= 0.75 || snapshot.alert_count > 0;
  if (!isImportant) return null;

  const severity = snapshot.anomaly_score >= 0.9 || attackType === 'DOS' || attackType === 'U2R'
    ? 'Critical'
    : snapshot.anomaly_score >= 0.75 || attackType === 'R2L'
      ? 'High'
      : 'Medium';

  return {
    id: stableId(documentType, snapshot.timestamp),
    collection: documentType === 'attack_transition' ? 'attack_transitions' : 'anomaly_events',
    documentType,
    text: compactStructuredText(snapshot as unknown as Record<string, unknown>),
    payload: snapshot as unknown as Record<string, unknown>,
    metadata: {
      timestamp: snapshot.timestamp,
      attackType,
      severity,
      anomalyScore: snapshot.anomaly_score,
      sourceIp: snapshot.source_ip,
      destinationIp: snapshot.destination_ip || snapshot.top_suspicious_ip,
      protocol: snapshot.protocol,
      documentType,
      retention: 'permanent'
    },
    createdAt: snapshot.timestamp
  };
}

export function buildImportedDocument(row: Record<string, unknown>, fileName: string, index: number): RagDocument {
  const normalized: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(row)) {
    const cleanKey = key.trim().toLowerCase().replace(/\s+/g, '_');
    normalized[cleanKey] = value;
  }

  const attackType = String(normalized.attack_type || normalized.prediction || normalized.label || normalized.class || 'UNKNOWN').toUpperCase();
  const anomalyScore = Number(normalized.anomaly_score || normalized.confidence || normalized.score || 0);
  const timestamp = String(normalized.timestamp || normalized.time || normalized.date || new Date().toISOString());
  const metadata: RagMetadata = {
    timestamp,
    attackType,
    anomalyScore: Number.isFinite(anomalyScore) ? anomalyScore : 0,
    sourceIp: String(normalized.source_ip || normalized.src_ip || normalized.src || ''),
    destinationIp: String(normalized.destination_ip || normalized.dest_ip || normalized.dst || ''),
    documentType: 'imported_csv_row',
    importedFile: fileName,
    retention: 'permanent'
  };

  return {
    id: stableId(`csv_${index}`, timestamp),
    collection: 'imported_attack_history',
    documentType: 'imported_csv_row',
    text: compactStructuredText(normalized),
    payload: normalized,
    metadata,
    createdAt: new Date().toISOString()
  };
}

export function buildShapPlaceholderDocument(payload: Record<string, unknown>): RagDocument {
  const timestamp = String(payload.timestamp || new Date().toISOString());
  return {
    id: stableId('shap', timestamp),
    collection: 'shap_explanations_future',
    documentType: 'shap_explanation_future',
    text: compactStructuredText(payload),
    payload,
    metadata: {
      timestamp,
      attackType: String(payload.attackType || payload.prediction || 'UNKNOWN'),
      anomalyScore: Number(payload.anomalyScore || 0),
      documentType: 'shap_explanation_future',
      retention: 'permanent'
    },
    createdAt: timestamp
  };
}
