import { buildAttackDocument } from './document_builder.ts';
import { EmbeddingPipeline } from './embedding_pipeline.ts';
import { ChromaManager } from './chroma_manager.ts';
import { SecuritySnapshot } from './types.ts';

export class AttackMemoryStore {
  private lastAttackType = 'NORMAL';

  constructor(
    private readonly chroma: ChromaManager,
    private readonly embeddings: EmbeddingPipeline
  ) {}

  async ingestSnapshot(snapshot: SecuritySnapshot) {
    const docs = [];
    const attackDoc = buildAttackDocument(snapshot);
    if (attackDoc) docs.push(attackDoc);

    const currentAttackType = String(snapshot.dominant_attack || 'NORMAL').toUpperCase();
    if (this.lastAttackType !== currentAttackType && currentAttackType !== 'NORMAL') {
      const transitionDoc = buildAttackDocument(snapshot, 'attack_transition');
      if (transitionDoc) {
        transitionDoc.payload = {
          ...transitionDoc.payload,
          transition: `${this.lastAttackType}->${currentAttackType}`
        };
        docs.push(transitionDoc);
      }
    }
    this.lastAttackType = currentAttackType;

    if (!docs.length) return 0;
    const vectors = await this.embeddings.embedBatch(docs.map(doc => doc.text));
    this.chroma.addDocuments(docs, vectors);
    return docs.length;
  }
}
