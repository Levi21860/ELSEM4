import { RagDocument } from './types.ts';
import { stableId } from './document_builder.ts';

export function chunkStructuredSnapshot(document: RagDocument): RagDocument[] {
  return [document];
}

export function chunkTemporalDocument(document: RagDocument, chunkSize = 40, overlapRatio = 0.4): RagDocument[] {
  const tokens = document.text.split(/\s+/).filter(Boolean);
  if (tokens.length <= chunkSize) return [document];

  const overlap = Math.max(1, Math.floor(chunkSize * overlapRatio));
  const step = Math.max(1, chunkSize - overlap);
  const chunks: RagDocument[] = [];

  for (let start = 0, index = 0; start < tokens.length; start += step, index++) {
    const slice = tokens.slice(start, start + chunkSize);
    chunks.push({
      ...document,
      id: stableId(`${document.id}_chunk_${index}`, document.createdAt),
      text: slice.join(' '),
      payload: {
        ...document.payload,
        chunk: {
          index,
          start,
          end: start + slice.length,
          overlapRatio
        }
      },
      metadata: {
        ...document.metadata,
        chunkIndex: index,
        chunkStrategy: 'fixed_40_percent_overlap'
      }
    });
    if (start + chunkSize >= tokens.length) break;
  }

  return chunks;
}
