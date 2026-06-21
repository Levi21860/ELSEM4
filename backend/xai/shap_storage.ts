/**
 * SHAP Storage — persists SHAP explanations to SQLite and RAG ChromaDB.
 */

import type Database from 'better-sqlite3';
import type { LocalExplanation, GlobalImportance } from './shap_engine.ts';
import { computeGlobalImportance } from './shap_engine.ts';

export interface SHAPRecord {
  id: number;
  timestamp: string;
  node_id: string;
  node_name: string;
  prediction: string;
  confidence: number;
  feature_contributions: string; // JSON
  summary: string;
}

const MAX_RECORDS = 500;

export function createShapStorage(db: Database.Database) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS shap_records (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
      node_id TEXT DEFAULT 'local',
      node_name TEXT DEFAULT 'Central Server',
      prediction TEXT NOT NULL,
      confidence REAL NOT NULL,
      feature_contributions TEXT NOT NULL,
      summary TEXT DEFAULT ''
    );
  `);

  const store = {
    save(explanation: LocalExplanation, nodeId = 'local', nodeName = 'Central Server') {
      try {
        // Keep rolling window
        const count = (db.prepare('SELECT COUNT(*) as c FROM shap_records').get() as any).c;
        if (count >= MAX_RECORDS) {
          db.prepare('DELETE FROM shap_records WHERE id IN (SELECT id FROM shap_records ORDER BY id ASC LIMIT 50)').run();
        }
        db.prepare(
          'INSERT INTO shap_records (node_id,node_name,prediction,confidence,feature_contributions,summary) VALUES (?,?,?,?,?,?)'
        ).run(
          nodeId,
          nodeName,
          explanation.prediction,
          explanation.confidence,
          JSON.stringify(explanation.allContributions),
          explanation.summary
        );
      } catch (err) {
        console.error('[SHAP Storage] Save failed:', err);
      }
    },

    getLatest(limit = 20): SHAPRecord[] {
      try {
        return db.prepare(
          'SELECT * FROM shap_records ORDER BY id DESC LIMIT ?'
        ).all(limit) as SHAPRecord[];
      } catch {
        return [];
      }
    },

    getByPrediction(prediction: string, limit = 10): SHAPRecord[] {
      try {
        return db.prepare(
          'SELECT * FROM shap_records WHERE prediction=? ORDER BY id DESC LIMIT ?'
        ).all(prediction, limit) as SHAPRecord[];
      } catch {
        return [];
      }
    },

    getByNode(nodeId: string, limit = 20): SHAPRecord[] {
      try {
        return db.prepare(
          'SELECT * FROM shap_records WHERE node_id=? ORDER BY id DESC LIMIT ?'
        ).all(nodeId, limit) as SHAPRecord[];
      } catch {
        return [];
      }
    },

    getGlobalImportance(): GlobalImportance[] {
      try {
        const rows = db.prepare('SELECT * FROM shap_records ORDER BY id DESC LIMIT 200').all() as SHAPRecord[];
        const explanations = rows.map(row => {
          const contributions = JSON.parse(row.feature_contributions || '[]');
          return {
            prediction: row.prediction,
            confidence: row.confidence,
            baselineScore: 0.15,
            topPositive: contributions.filter((c: any) => c.direction === 'positive').slice(0, 5),
            topNegative: contributions.filter((c: any) => c.direction === 'negative').slice(0, 3),
            allContributions: contributions,
            summary: row.summary
          };
        });
        return computeGlobalImportance(explanations);
      } catch {
        return [];
      }
    },

    getTimeline(limit = 50): Array<{ timestamp: string; prediction: string; confidence: number; node_name: string; topFeature: string; topShap: number }> {
      try {
        const rows = db.prepare('SELECT * FROM shap_records ORDER BY id DESC LIMIT ?').all(limit) as SHAPRecord[];
        return rows.map(row => {
          let topFeature = '';
          let topShap = 0;
          try {
            const contribs = JSON.parse(row.feature_contributions || '[]');
            if (contribs.length > 0) {
              topFeature = contribs[0].feature;
              topShap = contribs[0].shapValue;
            }
          } catch { /* */ }
          return {
            timestamp: row.timestamp,
            prediction: row.prediction,
            confidence: row.confidence,
            node_name: row.node_name,
            topFeature,
            topShap
          };
        });
      } catch {
        return [];
      }
    },

    getStats(): { total: number; byPrediction: Record<string, number>; avgConfidence: number } {
      try {
        const rows = db.prepare('SELECT prediction, confidence FROM shap_records').all() as Array<{ prediction: string; confidence: number }>;
        const byPrediction: Record<string, number> = {};
        let totalConf = 0;
        for (const row of rows) {
          byPrediction[row.prediction] = (byPrediction[row.prediction] || 0) + 1;
          totalConf += row.confidence;
        }
        return {
          total: rows.length,
          byPrediction,
          avgConfidence: rows.length > 0 ? totalConf / rows.length : 0
        };
      } catch {
        return { total: 0, byPrediction: {}, avgConfidence: 0 };
      }
    }
  };

  return store;
}
