import { buildImportedDocument } from './document_builder.ts';
import { chunkTemporalDocument } from './chunking_engine.ts';
import { ChromaManager } from './chroma_manager.ts';
import { EmbeddingPipeline } from './embedding_pipeline.ts';

function parseCsvLine(line: string) {
  const values: string[] = [];
  let current = '';
  let quoted = false;

  for (let i = 0; i < line.length; i++) {
    const char = line[i];
    const next = line[i + 1];
    if (char === '"' && quoted && next === '"') {
      current += '"';
      i++;
    } else if (char === '"') {
      quoted = !quoted;
    } else if (char === ',' && !quoted) {
      values.push(current.trim());
      current = '';
    } else {
      current += char;
    }
  }
  values.push(current.trim());
  return values;
}

export function parseCsv(csv: string) {
  const lines = csv.replace(/^\uFEFF/, '').split(/\r?\n/).filter(line => line.trim().length > 0);
  if (lines.length < 2) return [];
  const headers = parseCsvLine(lines[0]);
  return lines.slice(1).map(line => {
    const values = parseCsvLine(line);
    return headers.reduce((row: Record<string, string>, header, index) => {
      row[header] = values[index] || '';
      return row;
    }, {});
  });
}

export class CsvIngestion {
  constructor(
    private readonly chroma: ChromaManager,
    private readonly embeddings: EmbeddingPipeline
  ) {}

  async ingest(csv: string, fileName = 'uploaded.csv') {
    const rows = parseCsv(csv);
    const docs = rows.flatMap((row, index) => {
      const document = buildImportedDocument(row, fileName, index);
      return chunkTemporalDocument(document);
    });

    for (let i = 0; i < docs.length; i += 64) {
      const batch = docs.slice(i, i + 64);
      const vectors = await this.embeddings.embedBatch(batch.map(doc => doc.text));
      this.chroma.addDocuments(batch, vectors);
    }

    return {
      fileName,
      rows: rows.length,
      documents: docs.length
    };
  }
}
