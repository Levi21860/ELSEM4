import Database from 'better-sqlite3';
import { RagCollection, RagDocument, RagMetadata, SearchResult } from './types.ts';

const COLLECTIONS: RagCollection[] = [
  'hourly_snapshots',
  'anomaly_events',
  'attack_transitions',
  'session_patterns',
  'imported_attack_history',
  'shap_explanations_future'
];

function cosineSimilarity(a: number[], b: number[]) {
  const length = Math.min(a.length, b.length);
  let dot = 0;
  let aMag = 0;
  let bMag = 0;
  for (let i = 0; i < length; i++) {
    dot += a[i] * b[i];
    aMag += a[i] * a[i];
    bMag += b[i] * b[i];
  }
  return dot / ((Math.sqrt(aMag) * Math.sqrt(bMag)) || 1);
}

export class ChromaManager {
  constructor(private readonly db: Database.Database) {
    this.init();
  }

  init() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS rag_documents (
        id TEXT PRIMARY KEY,
        collection TEXT NOT NULL,
        document_type TEXT NOT NULL,
        text TEXT NOT NULL,
        payload TEXT NOT NULL,
        metadata TEXT NOT NULL,
        embedding TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_rag_collection ON rag_documents(collection);
      CREATE INDEX IF NOT EXISTS idx_rag_created ON rag_documents(created_at);
      CREATE INDEX IF NOT EXISTS idx_rag_document_type ON rag_documents(document_type);
    `);
  }

  collections() {
    return COLLECTIONS;
  }

  addDocuments(documents: RagDocument[], embeddings: number[][]) {
    const insert = this.db.prepare(`
      INSERT OR REPLACE INTO rag_documents
      (id, collection, document_type, text, payload, metadata, embedding, created_at)
      VALUES (@id, @collection, @documentType, @text, @payload, @metadata, @embedding, @createdAt)
    `);
    const transaction = this.db.transaction((items: Array<{ document: RagDocument; embedding: number[] }>) => {
      for (const item of items) {
        insert.run({
          ...item.document,
          payload: JSON.stringify(item.document.payload),
          metadata: JSON.stringify(item.document.metadata),
          embedding: JSON.stringify(item.embedding)
        });
      }
    });
    transaction(documents.map((document, index) => ({ document, embedding: embeddings[index] })));
  }

  deleteById(ids: string[]) {
    if (!ids.length) return;
    const remove = this.db.prepare('DELETE FROM rag_documents WHERE id = ? AND json_extract(metadata, \'$.retention\') = \'rolling\'');
    const transaction = this.db.transaction((values: string[]) => values.forEach(id => remove.run(id)));
    transaction(ids);
  }

  deleteExpiredRolling(cutoffIso: string) {
    return this.db.prepare(`
      DELETE FROM rag_documents
      WHERE collection = 'hourly_snapshots'
      AND json_extract(metadata, '$.retention') = 'rolling'
      AND created_at < ?
    `).run(cutoffIso).changes;
  }

  search(queryEmbedding: number[], filters: RagMetadata & { collections?: RagCollection[]; limit?: number; from?: string; to?: string }, queryText = ''): SearchResult[] {
    const collections = filters.collections?.length ? filters.collections : COLLECTIONS;
    const rows = this.db.prepare(`SELECT * FROM rag_documents WHERE collection IN (${collections.map(() => '?').join(',')})`).all(...collections) as any[];
    const queryTerms = new Set(queryText.toLowerCase().split(/[^a-z0-9_.:-]+/).filter(Boolean));

    return rows
      .map(row => {
        const metadata = JSON.parse(row.metadata);
        return {
          row,
          metadata,
          document: {
            id: row.id,
            collection: row.collection,
            documentType: row.document_type,
            text: row.text,
            payload: JSON.parse(row.payload),
            metadata,
            createdAt: row.created_at
          } as RagDocument
        };
      })
      .filter(({ metadata }) => {
        if (filters.attackType && String(metadata.attackType || '').toUpperCase() !== String(filters.attackType).toUpperCase()) return false;
        if (filters.sourceIp && !String(metadata.sourceIp || '').includes(String(filters.sourceIp))) return false;
        if (filters.destinationIp && !String(metadata.destinationIp || '').includes(String(filters.destinationIp))) return false;
        if (filters.minAnomalyScore !== undefined && Number(metadata.anomalyScore || 0) < Number(filters.minAnomalyScore)) return false;
        if (filters.from && String(metadata.timestamp || '') < filters.from) return false;
        if (filters.to && String(metadata.timestamp || '') > filters.to) return false;
        return true;
      })
      .map(({ row, document }) => {
        const vectorScore = cosineSimilarity(queryEmbedding, JSON.parse(row.embedding));
        const lexicalScore = [...queryTerms].reduce((score, term) => score + (row.text.toLowerCase().includes(term) ? 0.04 : 0), 0);
        return { ...document, score: Number((vectorScore + lexicalScore).toFixed(6)) };
      })
      .sort((a, b) => b.score - a.score)
      .slice(0, filters.limit || 10);
  }

  list(collection: RagCollection, limit = 50): RagDocument[] {
    return (this.db.prepare('SELECT * FROM rag_documents WHERE collection = ? ORDER BY created_at DESC LIMIT ?').all(collection, limit) as any[])
      .map(row => ({
        id: row.id,
        collection: row.collection,
        documentType: row.document_type,
        text: row.text,
        payload: JSON.parse(row.payload),
        metadata: JSON.parse(row.metadata),
        createdAt: row.created_at
      }));
  }

  stats() {
    return (this.db.prepare('SELECT collection, COUNT(*) as count FROM rag_documents GROUP BY collection').all() as any[])
      .reduce((acc, row) => ({ ...acc, [row.collection]: row.count }), {});
  }
}
