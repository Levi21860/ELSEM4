/**
 * NetworkX-equivalent Graph Intelligence Engine.
 * Pure TypeScript in-process graph with centrality analytics,
 * community detection, and attack path analysis.
 */

import type Database from 'better-sqlite3';

export interface GraphNode {
  id: string;
  label: string;
  type: 'agent' | 'host' | 'service' | 'ip';
  threatScore: number;     // 0-1
  trafficVolume: number;   // bytes/sec or connection count
  color: 'green' | 'yellow' | 'red';
  degreeCentrality: number;
  betweenness: number;
  pageRank: number;
  community: number;
  connectionCount: number;
  lastSeen: string;
  prediction: string;
  shapSummary?: string;
}

export interface GraphEdge {
  source: string;
  target: string;
  weight: number;          // connection count
  threatLevel: number;     // 0-1 max threat across flows
  protocol: string;
  label: string;
}

export interface GraphSnapshot {
  nodes: GraphNode[];
  edges: GraphEdge[];
  communities: Record<number, string[]>;
  stats: {
    nodeCount: number;
    edgeCount: number;
    communityCount: number;
    highThreatNodes: number;
    attackPaths: string[][];
  };
  timestamp: string;
}

// ── Adjacency representation ─────────────────────────────────────────────────

interface InternalEdge { weight: number; threat: number; protocol: string }
type AdjMap = Map<string, Map<string, InternalEdge>>;

export function createGraphEngine(db: Database.Database) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS graph_snapshots (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
      nodes TEXT NOT NULL,
      edges TEXT NOT NULL,
      stats TEXT NOT NULL
    );
  `);

  // In-memory graph state
  const nodes = new Map<string, GraphNode>();
  const adj: AdjMap = new Map();

  // ── Node management ────────────────────────────────────────────────────────
  function upsertNode(
    id: string,
    label: string,
    type: GraphNode['type'],
    threatScore: number,
    volume: number,
    prediction: string,
    shapSummary?: string
  ) {
    const existing = nodes.get(id);
    const color = threatScore > 0.65 ? 'red' : threatScore > 0.3 ? 'yellow' : 'green';
    nodes.set(id, {
      id, label, type,
      threatScore: Math.max(existing?.threatScore || 0, threatScore),
      trafficVolume: volume,
      color,
      degreeCentrality: 0,
      betweenness: 0,
      pageRank: 0,
      community: 0,
      connectionCount: (existing?.connectionCount || 0) + 1,
      lastSeen: new Date().toISOString(),
      prediction,
      shapSummary: shapSummary || existing?.shapSummary
    });
  }

  function upsertEdge(source: string, target: string, weight: number, threat: number, protocol: string) {
    if (!adj.has(source)) adj.set(source, new Map());
    const existing = adj.get(source)!.get(target);
    adj.get(source)!.set(target, {
      weight: (existing?.weight || 0) + weight,
      threat: Math.max(existing?.threat || 0, threat),
      protocol
    });
  }

  // ── Analytics ──────────────────────────────────────────────────────────────
  function computeDegreeCentrality() {
    const n = nodes.size;
    if (n <= 1) return;
    for (const [id, node] of nodes) {
      const outDegree = adj.get(id)?.size || 0;
      let inDegree = 0;
      for (const [, targets] of adj) {
        if (targets.has(id)) inDegree++;
      }
      node.degreeCentrality = Math.round(((outDegree + inDegree) / (2 * (n - 1))) * 1000) / 1000;
    }
  }

  function computePageRank(iterations = 20, damping = 0.85) {
    const n = nodes.size;
    if (n === 0) return;
    const ids = [...nodes.keys()];
    const pr: Record<string, number> = {};
    for (const id of ids) pr[id] = 1 / n;

    for (let iter = 0; iter < iterations; iter++) {
      const newPr: Record<string, number> = {};
      for (const id of ids) newPr[id] = (1 - damping) / n;
      for (const [src, targets] of adj) {
        const outDegree = targets.size;
        if (outDegree === 0) continue;
        for (const [tgt, edge] of targets) {
          newPr[tgt] = (newPr[tgt] || 0) + damping * (pr[src] / outDegree) * (1 + edge.weight * 0.01);
        }
      }
      for (const id of ids) pr[id] = newPr[id];
    }
    for (const [id, node] of nodes) {
      node.pageRank = Math.round((pr[id] || 0) * 1000) / 1000;
    }
  }

  function detectCommunities(): Record<number, string[]> {
    // Label propagation community detection
    const ids = [...nodes.keys()];
    const labels: Record<string, number> = {};
    ids.forEach((id, i) => labels[id] = i);

    for (let round = 0; round < 10; round++) {
      let changed = false;
      for (const id of ids) {
        const neighborLabels: Record<number, number> = {};
        const neighbors = adj.get(id);
        if (!neighbors) continue;
        for (const [nId] of neighbors) {
          const lbl = labels[nId];
          neighborLabels[lbl] = (neighborLabels[lbl] || 0) + 1;
        }
        if (Object.keys(neighborLabels).length === 0) continue;
        const dominant = Number(Object.entries(neighborLabels).sort((a, b) => b[1] - a[1])[0][0]);
        if (labels[id] !== dominant) { labels[id] = dominant; changed = true; }
      }
      if (!changed) break;
    }

    // Normalize community IDs to sequential numbers
    const uniqueLabels = [...new Set(Object.values(labels))];
    const labelMap: Record<number, number> = {};
    uniqueLabels.forEach((l, i) => labelMap[l] = i);
    const communities: Record<number, string[]> = {};
    for (const [id] of nodes) {
      const community = labelMap[labels[id]] || 0;
      nodes.get(id)!.community = community;
      communities[community] = communities[community] || [];
      communities[community].push(id);
    }
    return communities;
  }

  function findAttackPaths(): string[][] {
    const highThreat = [...nodes.entries()].filter(([, n]) => n.threatScore > 0.65).map(([id]) => id);
    const paths: string[][] = [];
    for (const src of highThreat) {
      const visited = new Set<string>();
      const queue: string[][] = [[src]];
      while (queue.length > 0 && paths.length < 10) {
        const path = queue.shift()!;
        const last = path[path.length - 1];
        if (visited.has(last)) continue;
        visited.add(last);
        const targets = adj.get(last);
        if (!targets) continue;
        for (const [tgt, edge] of targets) {
          if (edge.threat > 0.4) {
            const newPath = [...path, tgt];
            paths.push(newPath);
            if (newPath.length < 4) queue.push(newPath);
          }
        }
      }
    }
    return paths.slice(0, 10);
  }

  // ── Public API ─────────────────────────────────────────────────────────────
  const engine = {
    addTrafficEvent(params: {
      sourceId: string;
      sourceName: string;
      sourceType: GraphNode['type'];
      destId: string;
      destName: string;
      destType: GraphNode['type'];
      threatScore: number;
      volume: number;
      protocol: string;
      prediction: string;
      shapSummary?: string;
    }) {
      upsertNode(params.sourceId, params.sourceName, params.sourceType, params.threatScore, params.volume, params.prediction, params.shapSummary);
      upsertNode(params.destId, params.destName, params.destType, params.threatScore, params.volume, params.prediction);
      upsertEdge(params.sourceId, params.destId, 1, params.threatScore, params.protocol);

      // Keep graph bounded
      if (nodes.size > 200) {
        const oldest = [...nodes.entries()].sort((a, b) =>
          a[1].lastSeen.localeCompare(b[1].lastSeen)
        ).slice(0, 20).map(([id]) => id);
        for (const id of oldest) {
          nodes.delete(id);
          adj.delete(id);
        }
      }
    },

    getSnapshot(): GraphSnapshot {
      computeDegreeCentrality();
      computePageRank();
      const communities = detectCommunities();
      const attackPaths = findAttackPaths();

      const nodesArr = [...nodes.values()];
      const edgesArr: GraphEdge[] = [];
      for (const [src, targets] of adj) {
        for (const [tgt, edge] of targets) {
          edgesArr.push({
            source: src,
            target: tgt,
            weight: edge.weight,
            threatLevel: edge.threat,
            protocol: edge.protocol,
            label: `${edge.protocol} × ${edge.weight}`
          });
        }
      }

      return {
        nodes: nodesArr,
        edges: edgesArr,
        communities,
        stats: {
          nodeCount: nodesArr.length,
          edgeCount: edgesArr.length,
          communityCount: Object.keys(communities).length,
          highThreatNodes: nodesArr.filter(n => n.color === 'red').length,
          attackPaths
        },
        timestamp: new Date().toISOString()
      };
    },

    saveSnapshot() {
      try {
        const snap = engine.getSnapshot();
        db.prepare('INSERT INTO graph_snapshots (nodes,edges,stats) VALUES (?,?,?)')
          .run(JSON.stringify(snap.nodes), JSON.stringify(snap.edges), JSON.stringify(snap.stats));
        // Keep last 100 snapshots
        db.prepare('DELETE FROM graph_snapshots WHERE id NOT IN (SELECT id FROM graph_snapshots ORDER BY id DESC LIMIT 100)').run();
      } catch (err) {
        console.error('[Graph] Snapshot save failed:', err);
      }
    },

    getHistoricalSnapshots(limit = 10) {
      try {
        return db.prepare('SELECT * FROM graph_snapshots ORDER BY id DESC LIMIT ?').all(limit);
      } catch {
        return [];
      }
    },

    getNodeInfo(nodeId: string): GraphNode | null {
      return nodes.get(nodeId) || null;
    },

    clear() {
      nodes.clear();
      adj.clear();
    }
  };

  // Auto-save graph snapshot every 30 seconds
  setInterval(() => engine.saveSnapshot(), 30_000);

  return engine;
}
