import Database from 'better-sqlite3';
import { ChromaManager } from './chroma_manager.ts';
import { EmbeddingPipeline } from './embedding_pipeline.ts';
import { SnapshotManager } from './snapshot_manager.ts';
import { RetrievalEngine } from './retrieval_engine.ts';
import { SemanticSearch } from './semantic_search.ts';
import { CsvIngestion } from './csv_ingestion.ts';
import { ChatbotEngine } from './chatbot_engine.ts';

export function createRagSystem(db: Database.Database) {
  const chroma = new ChromaManager(db);
  const embeddings = new EmbeddingPipeline();
  const snapshots = new SnapshotManager(chroma, embeddings);
  const retrieval = new RetrievalEngine(chroma, embeddings);
  const search = new SemanticSearch(retrieval);
  const csv = new CsvIngestion(chroma, embeddings);
  const chatbot = new ChatbotEngine(retrieval);

  return {
    chroma,
    embeddings,
    snapshots,
    retrieval,
    search,
    csv,
    chatbot
  };
}
