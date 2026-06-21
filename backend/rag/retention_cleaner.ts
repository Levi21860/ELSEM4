import { ChromaManager } from './chroma_manager.ts';

export class RetentionCleaner {
  constructor(private readonly chroma: ChromaManager) {}

  cleanRollingOlderThan(hours = 1) {
    const cutoff = new Date(Date.now() - hours * 60 * 60 * 1000).toISOString();
    return this.chroma.deleteExpiredRolling(cutoff);
  }
}
