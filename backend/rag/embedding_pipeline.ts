import crypto from 'crypto';

export class EmbeddingPipeline {
  private readonly dimensions = 128;
  private readonly jinaUrl = 'https://api.jina.ai/v1/embeddings';

  async embedBatch(texts: string[]): Promise<number[][]> {
    const apiKey = process.env.JINA_API_KEY;
    if (apiKey) {
      try {
        const response = await fetch(this.jinaUrl, {
          method: 'POST',
          headers: {
            'Authorization': `Bearer ${apiKey}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            model: process.env.JINA_EMBEDDING_MODEL || 'jina-embeddings-v4',
            input: texts
          })
        });
        if (response.ok) {
          const json: any = await response.json();
          return json.data.map((item: any) => item.embedding);
        }
        console.warn('Jina embeddings unavailable, using local fallback:', response.status, await response.text());
      } catch (error) {
        console.warn('Jina embeddings failed, using local fallback:', error);
      }
    }

    return texts.map(text => this.localEmbedding(text));
  }

  async embed(text: string) {
    const [embedding] = await this.embedBatch([text]);
    return embedding;
  }

  private localEmbedding(text: string) {
    const vector = new Array(this.dimensions).fill(0);
    const tokens = text.toLowerCase().split(/[^a-z0-9_.:-]+/).filter(Boolean);
    for (const token of tokens) {
      const hash = crypto.createHash('sha256').update(token).digest();
      for (let i = 0; i < hash.length; i++) {
        const index = hash[i] % this.dimensions;
        vector[index] += i % 2 === 0 ? 1 : -1;
      }
    }
    const magnitude = Math.sqrt(vector.reduce((sum, value) => sum + value * value, 0)) || 1;
    return vector.map(value => Number((value / magnitude).toFixed(6)));
  }
}
