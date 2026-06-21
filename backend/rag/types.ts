export type AttackType = 'NORMAL' | 'DOS' | 'PROBE' | 'R2L' | 'U2R' | string;

export type RagCollection =
  | 'hourly_snapshots'
  | 'anomaly_events'
  | 'attack_transitions'
  | 'session_patterns'
  | 'imported_attack_history'
  | 'shap_explanations_future';

export type SecuritySnapshot = {
  timestamp: string;
  packet_rate: number;
  active_sessions: number;
  top_protocol: string;
  recent_connections: number;
  syn_error_rate: number;
  same_service_rate: number;
  dst_host_srv_count: number;
  dst_host_same_srv_rate: number;
  dst_host_diff_srv_rate: number;
  dst_same_src_port_rate: number;
  prediction_distribution: Record<string, number>;
  dominant_attack: AttackType;
  anomaly_score: number;
  top_suspicious_ip: string;
  alert_count: number;
  heatmap_intensity: number;
  source_ip?: string;
  destination_ip?: string;
  protocol?: string;
  service?: string;
  is_simulation?: boolean;
};

export type RagDocument = {
  id: string;
  collection: RagCollection;
  documentType: string;
  text: string;
  payload: Record<string, unknown>;
  metadata: RagMetadata;
  createdAt: string;
};

export type RagMetadata = {
  timestamp?: string;
  expiresAt?: string;
  attackType?: AttackType;
  severity?: string;
  anomalyScore?: number;
  sourceIp?: string;
  destinationIp?: string;
  protocol?: string;
  documentType?: string;
  importedFile?: string;
  retention?: 'rolling' | 'permanent';
  [key: string]: unknown;
};

export type SearchFilters = {
  collection?: RagCollection;
  collections?: RagCollection[];
  attackType?: string;
  minAnomalyScore?: number;
  sourceIp?: string;
  destinationIp?: string;
  from?: string;
  to?: string;
  limit?: number;
};

export type SearchResult = RagDocument & {
  score: number;
};
