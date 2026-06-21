import { RetrievalEngine } from './retrieval_engine.ts';

export class ChatbotEngine {
  constructor(private readonly retrieval: RetrievalEngine) {}

  async answer(message: string) {
    const lower = message.toLowerCase();
    const filters: any = { limit: 8 };
    if (lower.includes('dos')) filters.attackType = 'DOS';
    if (lower.includes('probe')) filters.attackType = 'PROBE';
    if (lower.includes('r2l')) filters.attackType = 'R2L';
    if (lower.includes('u2r')) filters.attackType = 'U2R';
    if (lower.includes('anomaly') || lower.includes('critical') || lower.includes('spike')) filters.minAnomalyScore = 0.7;
    if (lower.includes('imported') || lower.includes('csv')) filters.collections = ['imported_attack_history', 'anomaly_events', 'attack_transitions'];

    const results = await this.retrieval.search(message, filters);
    const attackCounts = results.reduce((acc: Record<string, number>, item) => {
      const type = String(item.metadata.attackType || 'UNKNOWN');
      acc[type] = (acc[type] || 0) + 1;
      return acc;
    }, {});

    const top = results[0];
    const answer = results.length
      ? [
          `I found ${results.length} relevant security memory records.`,
          `Attack mix: ${Object.entries(attackCounts).map(([type, count]) => `${type}=${count}`).join(', ')}.`,
          top ? `Top match: ${top.metadata.attackType || 'UNKNOWN'} at ${top.metadata.timestamp || top.createdAt} with anomaly ${Number(top.metadata.anomalyScore || 0).toFixed(2)}.` : '',
          'Use the retrieved records below for exact feature values, IPs, and timeline context.'
        ].filter(Boolean).join(' ')
      : 'No matching security memory records were found yet. Live rolling snapshots and imported CSV intelligence will appear here once indexed.';

    return {
      answer,
      results
    };
  }
}
