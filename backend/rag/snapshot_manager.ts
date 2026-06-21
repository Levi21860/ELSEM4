import { ChromaManager } from './chroma_manager.ts';
import { EmbeddingPipeline } from './embedding_pipeline.ts';
import { RollingMemoryBuffer } from './rolling_memory.ts';
import { buildSnapshotDocument } from './document_builder.ts';
import { chunkStructuredSnapshot } from './chunking_engine.ts';
import { RetentionCleaner } from './retention_cleaner.ts';
import { AttackMemoryStore } from './attack_memory_store.ts';
import { SecuritySnapshot } from './types.ts';

export class SnapshotManager {
  private readonly memory = new RollingMemoryBuffer(360);
  private readonly cleaner: RetentionCleaner;
  private readonly attackStore: AttackMemoryStore;

  constructor(
    private readonly chroma: ChromaManager,
    private readonly embeddings: EmbeddingPipeline
  ) {
    this.cleaner = new RetentionCleaner(chroma);
    this.attackStore = new AttackMemoryStore(chroma, embeddings);
  }

  async ingest(snapshot: SecuritySnapshot) {
    const evicted = this.memory.push(snapshot);
    const doc = buildSnapshotDocument(snapshot);
    const chunks = chunkStructuredSnapshot(doc);
    const vectors = await this.embeddings.embedBatch(chunks.map(chunk => chunk.text));
    this.chroma.addDocuments(chunks, vectors);
    await this.attackStore.ingestSnapshot(snapshot);

    if (evicted) {
      this.cleaner.cleanRollingOlderThan(1);
    }

    return {
      memorySize: this.memory.size(),
      memoryCapacity: this.memory.capacity(),
      evicted: Boolean(evicted)
    };
  }

  state() {
    return {
      memorySize: this.memory.size(),
      memoryCapacity: this.memory.capacity(),
      snapshots: this.memory.list()
    };
  }
}
