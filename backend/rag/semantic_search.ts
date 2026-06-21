import { RetrievalEngine } from './retrieval_engine.ts';
import { SearchFilters } from './types.ts';

export class SemanticSearch {
  constructor(private readonly retrieval: RetrievalEngine) {}

  global(query: string, filters: SearchFilters = {}) {
    return this.retrieval.search(query, filters);
  }

  anomalies(query = 'high anomaly suspicious critical alert', filters: SearchFilters = {}) {
    return this.retrieval.search(query, {
      ...filters,
      collections: ['hourly_snapshots', 'anomaly_events', 'imported_attack_history'],
      minAnomalyScore: filters.minAnomalyScore ?? 0.7
    });
  }

  attacks(query = 'attack incident DOS PROBE R2L U2R', filters: SearchFilters = {}) {
    return this.retrieval.search(query, {
      ...filters,
      collections: ['anomaly_events', 'attack_transitions', 'imported_attack_history']
    });
  }

  similar(query: string, filters: SearchFilters = {}) {
    return this.retrieval.search(query, {
      ...filters,
      collections: filters.collections || ['anomaly_events', 'session_patterns', 'imported_attack_history']
    });
  }
}
