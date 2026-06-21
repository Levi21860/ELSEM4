import { ChromaManager } from './chroma_manager.ts';
import { EmbeddingPipeline } from './embedding_pipeline.ts';
import { SearchFilters } from './types.ts';

export class RetrievalEngine {
  constructor(
    private readonly chroma: ChromaManager,
    private readonly embeddings: EmbeddingPipeline
  ) {}

  async search(query: string, filters: SearchFilters = {}) {
    const queryEmbedding = await this.embeddings.embed(query || JSON.stringify(filters));
    const collections = filters.collections || (filters.collection ? [filters.collection] : undefined);
    return this.chroma.search(queryEmbedding, { ...filters, collections }, query,);
  }

  history(limit = 50) {
    return {
      attacks: this.chroma.list('anomaly_events', limit),
      transitions: this.chroma.list('attack_transitions', Math.min(limit, 25)),
      imported: this.chroma.list('imported_attack_history', Math.min(limit, 25))
    };
  }
}
