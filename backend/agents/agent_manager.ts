/**
 * Agent Manager — manages distributed monitoring node registration,
 * heartbeat tracking, and telemetry routing.
 */

import { Router } from 'express';
import type Database from 'better-sqlite3';
import type { Server as SocketServer } from 'socket.io';
import { randomUUID } from 'crypto';

export interface AgentRecord {
  id: string;
  name: string;
  ip: string;
  status: 'online' | 'offline' | 'warning';
  registered_at: string;
  last_seen: string;
  uptime: number;           // seconds
  traffic_volume: number;   // bytes/sec
  threat_score: number;     // 0-1
  version: string;
  os_info: string;
}

interface AgentStore {
  [id: string]: AgentRecord & { _registeredMs: number; _lastHeartbeatMs: number };
}

const HEARTBEAT_TIMEOUT_MS = 30_000; // 30 s — agent considered offline
const WARN_TIMEOUT_MS = 15_000;      // 15 s — agent considered warning

export function createAgentManager(db: Database.Database, io: SocketServer) {
  // ── Schema ──────────────────────────────────────────────────────────────
  db.exec(`
    CREATE TABLE IF NOT EXISTS agents (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      ip TEXT NOT NULL,
      status TEXT DEFAULT 'online',
      registered_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      last_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
      uptime INTEGER DEFAULT 0,
      traffic_volume REAL DEFAULT 0,
      threat_score REAL DEFAULT 0,
      version TEXT DEFAULT '1.0.0',
      os_info TEXT DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS agent_telemetry_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      agent_id TEXT,
      timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
      rx_sec REAL DEFAULT 0,
      tx_sec REAL DEFAULT 0,
      connection_count INTEGER DEFAULT 0,
      prediction TEXT DEFAULT 'NORMAL',
      anomaly_score REAL DEFAULT 0
    );
  `);

  // ── In-memory fast-path store ────────────────────────────────────────────
  const agentStore: AgentStore = {};

  // Restore surviving agents from DB on start
  try {
    const rows = db.prepare('SELECT * FROM agents').all() as AgentRecord[];
    for (const row of rows) {
      agentStore[row.id] = {
        ...row,
        status: 'offline',
        _registeredMs: Date.now(),
        _lastHeartbeatMs: 0
      };
    }
  } catch { /* first boot */ }

  // ── Heartbeat watcher ────────────────────────────────────────────────────
  setInterval(() => {
    const now = Date.now();
    for (const id in agentStore) {
      const agent = agentStore[id];
      const elapsed = now - agent._lastHeartbeatMs;
      const prevStatus = agent.status;
      if (elapsed > HEARTBEAT_TIMEOUT_MS) {
        agent.status = 'offline';
      } else if (elapsed > WARN_TIMEOUT_MS) {
        agent.status = 'warning';
      } else {
        agent.status = 'online';
      }
      if (agent.status !== prevStatus) {
        db.prepare('UPDATE agents SET status=? WHERE id=?').run(agent.status, id);
        io.emit('agent_status_change', { id, status: agent.status });
      }
    }
  }, 5_000);

  // ── Helpers ──────────────────────────────────────────────────────────────
  const getAll = (): AgentRecord[] =>
    Object.values(agentStore).map(({ _registeredMs, _lastHeartbeatMs, ...a }) => a);

  const getById = (id: string): AgentRecord | null => {
    const a = agentStore[id];
    if (!a) return null;
    const { _registeredMs, _lastHeartbeatMs, ...rest } = a;
    return rest;
  };

  const upsertFromTelemetry = (telemetry: {
    agentId?: string | null;
    agentName?: string;
    localIp?: string;
    uptime?: number;
    trafficVolume?: number;
    rxSec?: number;
    txSec?: number;
    threatScore?: number;
    anomalyScore?: number;
    platform?: string;
    osRelease?: string;
  }): AgentRecord => {
    const name = telemetry.agentName || 'Remote Agent';
    const ip = telemetry.localIp || 'remote';
    const id = telemetry.agentId || Object.values(agentStore).find(a => a.name === name && a.ip === ip)?.id || randomUUID();
    const now = new Date().toISOString();
    const trafficVolume = Number(telemetry.trafficVolume ?? ((telemetry.rxSec || 0) + (telemetry.txSec || 0)));
    const threatScore = Number(telemetry.threatScore ?? telemetry.anomalyScore ?? 0);
    const osInfo = [telemetry.platform, telemetry.osRelease].filter(Boolean).join(' ') || '';

    if (agentStore[id]) {
      const agent = agentStore[id];
      agent._lastHeartbeatMs = Date.now();
      agent.status = 'online';
      agent.last_seen = now;
      agent.uptime = Number(telemetry.uptime || 0);
      agent.traffic_volume = trafficVolume;
      agent.threat_score = threatScore;
      if (osInfo) agent.os_info = osInfo;
      db.prepare('UPDATE agents SET status=?,last_seen=CURRENT_TIMESTAMP,uptime=?,traffic_volume=?,threat_score=?,os_info=? WHERE id=?')
        .run('online', agent.uptime, trafficVolume, threatScore, agent.os_info, id);
      io.emit('agent_heartbeat', { id, uptime: agent.uptime, traffic_volume: trafficVolume, threat_score: threatScore, status: 'online' });
      return getById(id)!;
    }

    const record: AgentStore[string] = {
      id, name, ip, status: 'online',
      registered_at: now, last_seen: now,
      uptime: Number(telemetry.uptime || 0),
      traffic_volume: trafficVolume,
      threat_score: threatScore,
      version: 'socket',
      os_info: osInfo,
      _registeredMs: Date.now(),
      _lastHeartbeatMs: Date.now()
    };
    agentStore[id] = record;
    db.prepare('INSERT INTO agents (id,name,ip,status,registered_at,last_seen,uptime,traffic_volume,threat_score,version,os_info) VALUES (?,?,?,?,?,?,?,?,?,?,?)')
      .run(id, name, ip, 'online', now, now, record.uptime, trafficVolume, threatScore, record.version, osInfo);
    io.emit('agent_registered', getById(id));
    return getById(id)!;
  };

  // ── Router ───────────────────────────────────────────────────────────────
  const router = Router();

  // POST /api/agents/register
  router.post('/register', (req, res) => {
    try {
      const { name, ip, version = '1.0.0', os_info = '' } = req.body || {};
      if (!name || !ip) {
        res.status(400).json({ error: 'name and ip are required' });
        return;
      }

      // Idempotent — find existing by name+ip
      const existing = Object.values(agentStore).find(a => a.name === name && a.ip === ip);
      if (existing) {
        existing._lastHeartbeatMs = Date.now();
        existing.status = 'online';
        existing.version = version;
        existing.os_info = os_info;
        db.prepare('UPDATE agents SET status=?, last_seen=CURRENT_TIMESTAMP, version=?, os_info=? WHERE id=?')
          .run('online', version, os_info, existing.id);
        io.emit('agent_registered', getById(existing.id));
        res.json({ id: existing.id, status: 'reconnected' });
        return;
      }

      const id = randomUUID();
      const now = new Date().toISOString();
      const record: AgentStore[string] = {
        id, name, ip, status: 'online',
        registered_at: now, last_seen: now,
        uptime: 0, traffic_volume: 0, threat_score: 0,
        version, os_info,
        _registeredMs: Date.now(),
        _lastHeartbeatMs: Date.now()
      };
      agentStore[id] = record;
      db.prepare('INSERT INTO agents (id,name,ip,status,registered_at,last_seen,version,os_info) VALUES (?,?,?,?,?,?,?,?)')
        .run(id, name, ip, 'online', now, now, version, os_info);
      io.emit('agent_registered', getById(id));
      res.json({ id, status: 'registered' });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  });

  // POST /api/agents/heartbeat
  router.post('/heartbeat', (req, res) => {
    try {
      const { id, uptime = 0, traffic_volume = 0, threat_score = 0 } = req.body || {};
      const agent = agentStore[id];
      if (!agent) {
        res.status(404).json({ error: 'Unknown agent — re-register' });
        return;
      }
      agent._lastHeartbeatMs = Date.now();
      agent.status = 'online';
      agent.uptime = uptime;
      agent.traffic_volume = traffic_volume;
      agent.threat_score = threat_score;
      agent.last_seen = new Date().toISOString();
      db.prepare('UPDATE agents SET status=?,last_seen=CURRENT_TIMESTAMP,uptime=?,traffic_volume=?,threat_score=? WHERE id=?')
        .run('online', uptime, traffic_volume, threat_score, id);
      io.emit('agent_heartbeat', { id, uptime, traffic_volume, threat_score, status: 'online' });
      res.json({ status: 'ok' });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  });

  // GET /api/agents/list
  router.get('/list', (_req, res) => {
    res.json(getAll());
  });

  // GET /api/agents/:id
  router.get('/:id', (req, res) => {
    const a = getById(req.params.id);
    if (!a) { res.status(404).json({ error: 'Not found' }); return; }
    res.json(a);
  });

  // DELETE /api/agents/:id
  router.delete('/:id', (req, res) => {
    const { id } = req.params;
    if (!agentStore[id]) { res.status(404).json({ error: 'Not found' }); return; }
    delete agentStore[id];
    db.prepare('DELETE FROM agents WHERE id=?').run(id);
    io.emit('agent_removed', { id });
    res.json({ status: 'removed' });
  });

  return { router, getAll, getById, upsertFromTelemetry, agentStore };
}
