import express from 'express';
import { createServer } from 'http';
import { Server } from 'socket.io';
import path from 'path';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';
import Database from 'better-sqlite3';
import os from 'os';
import { execFile } from 'child_process';
import { createRagSystem } from './backend/rag/index.ts';
import { buildStructuredSnapshot } from './backend/rag/structured_snapshot_builder.ts';
import { createAgentManager } from './backend/agents/agent_manager.ts';
import { computeLocalSHAP, FEATURE_NAMES } from './backend/xai/shap_engine.ts';
import { createShapStorage } from './backend/xai/shap_storage.ts';
import { createGraphEngine } from './backend/graph/networkx_engine.ts';
import { createNS3Manager } from './backend/ns3/simulation_manager.ts';
import { createTrafficGenerator } from './backend/agents/traffic_gen.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function startServer() {
  const app = express();
  const httpServer = createServer(app);
  const io = new Server(httpServer, {
    cors: {
      origin: "*",
      methods: ["GET", "POST"]
    },
    transports: ['polling', 'websocket']
  });

  const PORT = 3000;

  // State
  let currentSimulation: string | null = null;
  let statsHistory: any[] = [];
  const MAX_HISTORY = 50;

  // Database setup
  const db = new Database(path.join(__dirname, 'cyberguardian.db'));
  const rag = createRagSystem(db);
  let lastSnapshotAt = 0;
  console.log('Database initialized at:', path.join(__dirname, 'cyberguardian.db'));
  db.exec(`
    CREATE TABLE IF NOT EXISTS alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
      source_ip TEXT,
      destination_ip TEXT,
      attack_type TEXT,
      severity TEXT,
      confidence REAL
    );
    CREATE TABLE IF NOT EXISTS traffic_stats (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
      packet_rate REAL,
      protocol TEXT,
      prediction TEXT,
      anomaly_score REAL
    );
  `);

  // ── New subsystems ─────────────────────────────────────────────────────
  const agentManager = createAgentManager(db, io);
  const shapStorage  = createShapStorage(db);
  const graphEngine  = createGraphEngine(db);
  const ns3Manager   = createNS3Manager(db, io);
  const trafficGen   = createTrafficGenerator(io);
  console.log('[Server] Distributed subsystems initialized');

  // Session Tracker
  const sessions = new Map<string, any>();
  let telemetryBusy = false;

  type HostTelemetry = {
    iface: string;
    localIp: string;
    rxSec: number;
    txSec: number;
    connectionCount: number;
    tcpCount: number;
    udpCount: number;
    synLikeCount: number;
    remoteAddress: string;
    remotePort: string;
    protocol: string;
    uniqueRemotePorts: number;
    establishedCount: number;
  };

  type AdapterSample = {
    name: string;
    description: string;
    receivedBytes: number;
    sentBytes: number;
    sampledAt: number;
  };

  let previousAdapterSample: AdapterSample | null = null;
  let previousNetstatBytes: { receivedBytes: number; sentBytes: number; sampledAt: number } | null = null;
  let cachedHostTelemetry: HostTelemetry | null = null;
  let telemetryRefreshPromise: Promise<HostTelemetry> | null = null;

  // Deep Packet Inspection (DPI) Module
  const inspectPacket = (packet: any) => {
    const findings = [];
    if (packet.protocol === 'TCP' && packet.syn_error_rate > 0.8) {
      findings.push('SYN Flood Pattern Detected');
    }
    if (packet.dst_host_diff_srv_rate > 0.7) {
      findings.push('Port Scanning Activity');
    }
    if (packet.login_status === 1) {
      findings.push('Unauthorized Access Attempt');
    }
    return findings;
  };

  const fallbackTelemetry = (iface = 'unavailable'): HostTelemetry => ({
    iface,
    localIp: getPrimaryLocalIp(),
    rxSec: 0,
    txSec: 0,
    connectionCount: 0,
    tcpCount: 0,
    udpCount: 0,
    synLikeCount: 0,
    remoteAddress: 'local-network',
    remotePort: 'mixed',
    protocol: 'TCP',
    uniqueRemotePorts: 0,
    establishedCount: 0
  });

  const getPrimaryLocalIp = (ifaceName?: string) => {
    const interfaces = os.networkInterfaces();
    const candidates = ifaceName && interfaces[ifaceName] ? interfaces[ifaceName] : Object.values(interfaces).flat();
    const primary = candidates?.find((entry: any) => entry?.family === 'IPv4' && !entry.internal)
      || Object.values(interfaces).flat().find((entry: any) => entry?.family === 'IPv4' && !entry.internal);
    return primary?.address || 'unknown';
  };

  const runPowerShellJson = async <T,>(script: string, timeoutMs = 1800): Promise<T> => {
    return new Promise((resolve, reject) => {
      const child = execFile(
        'powershell.exe',
        ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', script],
        { windowsHide: true, maxBuffer: 1024 * 1024 },
        (error, stdout, stderr) => {
          clearTimeout(timer);
          if (error) {
            reject(new Error(stderr || error.message));
            return;
          }
          try {
            resolve(JSON.parse(stdout.trim() || 'null'));
          } catch (parseError) {
            reject(parseError);
          }
        }
      );
      const timer = setTimeout(() => {
        child.kill();
        reject(new Error(`Telemetry timeout after ${timeoutMs}ms`));
      }, timeoutMs);
    });
  };

  const runCommand = async (file: string, args: string[], timeoutMs = 8000) => {
    return new Promise<string>((resolve, reject) => {
      const child = execFile(file, args, { windowsHide: true, maxBuffer: 1024 * 1024 }, (error, stdout, stderr) => {
        clearTimeout(timer);
        if (error) {
          reject(new Error(stderr || error.message));
          return;
        }
        resolve(stdout);
      });
      const timer = setTimeout(() => {
        child.kill();
        reject(new Error(`${file} timed out after ${timeoutMs}ms`));
      }, timeoutMs);
    });
  };

  const parseNetstatBytes = (output: string) => {
    const bytesLine = output.split(/\r?\n/).find(line => /^\s*Bytes\s+/i.test(line));
    const numbers = bytesLine?.match(/\d+/g)?.map(Number) || [];
    return {
      receivedBytes: numbers[0] || 0,
      sentBytes: numbers[1] || 0,
      sampledAt: Date.now()
    };
  };

  const parseEndpoint = (value = '') => {
    const lastColon = value.lastIndexOf(':');
    if (lastColon === -1) return { address: value, port: 'mixed' };
    return {
      address: value.slice(0, lastColon).replace(/^\[|\]$/g, ''),
      port: value.slice(lastColon + 1)
    };
  };

  const parseNetstatConnections = (output: string) => {
    const rows = output.split(/\r?\n/).map(line => line.trim()).filter(line => /^(TCP|UDP)\s+/i.test(line));
    const usable = rows.map(line => {
      const parts = line.split(/\s+/);
      const protocol = parts[0].toUpperCase();
      const local = parseEndpoint(parts[1]);
      const remote = protocol === 'TCP' ? parseEndpoint(parts[2]) : { address: 'local-network', port: 'mixed' };
      const state = protocol === 'TCP' ? parts[3] || '' : 'OPEN';
      return { protocol, local, remote, state };
    }).filter(conn => {
      const local = conn.local.address;
      const remote = conn.remote.address;
      return !local.startsWith('127.')
        && local !== '::1'
        && remote !== '127.0.0.1'
        && remote !== '::1'
        && remote !== '0.0.0.0'
        && remote !== '::'
        && conn.state !== 'LISTENING';
    });

    const tcpRows = usable.filter(conn => conn.protocol === 'TCP');
    const udpRows = usable.filter(conn => conn.protocol === 'UDP');
    const remotePorts = new Set(tcpRows.map(conn => conn.remote.port).filter(port => port && port !== '0' && port !== '*'));
    const representative = tcpRows.find(conn => conn.state === 'ESTABLISHED') || tcpRows[0] || udpRows[0];

    return {
      connectionCount: usable.length,
      tcpCount: tcpRows.length,
      udpCount: udpRows.length,
      synLikeCount: tcpRows.filter(conn => ['SYN_SENT', 'SYN_RECEIVED', 'CLOSE_WAIT'].includes(conn.state)).length,
      establishedCount: tcpRows.filter(conn => conn.state === 'ESTABLISHED').length,
      remoteAddress: representative?.remote.address || 'local-network',
      remotePort: representative?.remote.port || 'mixed',
      protocol: representative?.protocol || (tcpRows.length >= udpRows.length ? 'TCP' : 'UDP'),
      uniqueRemotePorts: remotePorts.size
    };
  };

  const getNetstatTelemetry = async (): Promise<HostTelemetry> => {
    const [byteOutput, connectionOutput] = await Promise.all([
      runCommand('netstat.exe', ['-e'], 9000),
      runCommand('netstat.exe', ['-n'], 9000)
    ]);
    const byteSample = parseNetstatBytes(byteOutput);
    const connections = parseNetstatConnections(connectionOutput);
    let rxSec = 0;
    let txSec = 0;

    if (previousNetstatBytes) {
      const elapsedSeconds = Math.max(1, (byteSample.sampledAt - previousNetstatBytes.sampledAt) / 1000);
      rxSec = Math.max(0, (byteSample.receivedBytes - previousNetstatBytes.receivedBytes) / elapsedSeconds);
      txSec = Math.max(0, (byteSample.sentBytes - previousNetstatBytes.sentBytes) / elapsedSeconds);
    }
    previousNetstatBytes = byteSample;

    return {
      iface: 'windows-netstat-live',
      localIp: getPrimaryLocalIp(),
      rxSec,
      txSec,
      ...connections
    };
  };

  const getWindowsAdapterSample = async (): Promise<AdapterSample | null> => {
    const script = `
      $items = Get-NetAdapter -ErrorAction SilentlyContinue |
        Where-Object { $_.Status -eq 'Up' } |
        ForEach-Object {
          $stats = Get-NetAdapterStatistics -Name $_.Name -ErrorAction SilentlyContinue
          [pscustomobject]@{
            name = $_.Name
            description = $_.InterfaceDescription
            receivedBytes = [double]($stats.ReceivedBytes)
            sentBytes = [double]($stats.SentBytes)
          }
        }
      @($items) | Sort-Object { $_.receivedBytes + $_.sentBytes } -Descending | Select-Object -First 1 | ConvertTo-Json -Compress
    `;
    const sample = await runPowerShellJson<any>(script, 2000);
    if (!sample?.name) return null;
    return {
      name: String(sample.name),
      description: String(sample.description || sample.name),
      receivedBytes: Number(sample.receivedBytes || 0),
      sentBytes: Number(sample.sentBytes || 0),
      sampledAt: Date.now()
    };
  };

  const getWindowsConnectionSummary = async () => {
    const script = `
      $tcp = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object {
        $_.RemoteAddress -and $_.RemoteAddress -notin @('0.0.0.0','::','127.0.0.1','::1')
      })
      $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object {
        $_.LocalAddress -and $_.LocalAddress -notin @('0.0.0.0','::','127.0.0.1','::1')
      })
      $rep = @($tcp | Where-Object { $_.RemoteAddress -and $_.RemoteAddress -notlike '169.254*' } | Select-Object -First 1)
      $ports = @($tcp | Where-Object { $_.RemotePort } | Select-Object -ExpandProperty RemotePort -Unique)
      [pscustomobject]@{
        connectionCount = $tcp.Count + $udp.Count
        tcpCount = $tcp.Count
        udpCount = $udp.Count
        synLikeCount = @($tcp | Where-Object { $_.State -in @('SynSent','SynReceived','CloseWait') }).Count
        establishedCount = @($tcp | Where-Object { $_.State -eq 'Established' }).Count
        remoteAddress = if ($rep.Count -gt 0) { [string]$rep[0].RemoteAddress } else { 'local-network' }
        remotePort = if ($rep.Count -gt 0) { [string]$rep[0].RemotePort } else { 'mixed' }
        protocol = if ($tcp.Count -ge $udp.Count) { 'TCP' } else { 'UDP' }
        uniqueRemotePorts = $ports.Count
      } | ConvertTo-Json -Compress
    `;
    return runPowerShellJson<any>(script, 2200);
  };

  const getHostTelemetry = async (): Promise<HostTelemetry> => {
    if (cachedHostTelemetry && Date.now() - Number((cachedHostTelemetry as any).sampledAt || 0) < 5000) {
      return cachedHostTelemetry;
    }
    if (telemetryRefreshPromise) {
      return cachedHostTelemetry || telemetryRefreshPromise;
    }

    telemetryRefreshPromise = getNetstatTelemetry()
      .then(telemetry => {
        cachedHostTelemetry = { ...telemetry, sampledAt: Date.now() } as any;
        return cachedHostTelemetry;
      })
      .catch(error => {
        console.warn('Netstat telemetry probe failed:', error.message);
        return cachedHostTelemetry || fallbackTelemetry('netstat-live-unavailable');
      })
      .finally(() => {
        telemetryRefreshPromise = null;
      });

    if (cachedHostTelemetry) return cachedHostTelemetry;
    return telemetryRefreshPromise;

    /*
    try {
      const [adapterSample, connectionSummary] = await Promise.all([
        getWindowsAdapterSample().catch(error => {
          console.warn('Adapter telemetry probe failed:', error.message);
          return null;
        }),
        getWindowsConnectionSummary().catch(error => {
          console.warn('Connection telemetry probe failed:', error.message);
          return null;
        })
      ]);

      if (!adapterSample && !connectionSummary) return fallbackTelemetry('windows-live-unavailable');

      let rxSec = 0;
      let txSec = 0;
      if (adapterSample && previousAdapterSample?.name === adapterSample.name) {
        const elapsedSeconds = Math.max(1, (adapterSample.sampledAt - previousAdapterSample.sampledAt) / 1000);
        rxSec = Math.max(0, (adapterSample.receivedBytes - previousAdapterSample.receivedBytes) / elapsedSeconds);
        txSec = Math.max(0, (adapterSample.sentBytes - previousAdapterSample.sentBytes) / elapsedSeconds);
      }
      if (adapterSample) previousAdapterSample = adapterSample;

      const summary = connectionSummary || {};

      return {
        iface: adapterSample?.name || 'windows-live',
        localIp: getPrimaryLocalIp(adapterSample?.name),
        rxSec,
        txSec,
        connectionCount: Number(summary.connectionCount || 0),
        tcpCount: Number(summary.tcpCount || 0),
        udpCount: Number(summary.udpCount || 0),
        synLikeCount: Number(summary.synLikeCount || 0),
        remoteAddress: String(summary.remoteAddress || 'local-network'),
        remotePort: String(summary.remotePort || 'mixed'),
        protocol: String(summary.protocol || 'TCP').toUpperCase(),
        uniqueRemotePorts: Number(summary.uniqueRemotePorts || 0),
        establishedCount: Number(summary.establishedCount || 0)
      };
    } catch (error) {
      console.error('Host network telemetry unavailable:', error);
      return fallbackTelemetry();
    }
    */
  };

  const detectThreat = (features: number[], telemetry: HostTelemetry) => {
    if (currentSimulation === 'dos') return 'DOS';
    if (currentSimulation === 'probe') return 'PROBE';
    if (currentSimulation === 'r2l') return 'R2L';
    if (currentSimulation === 'u2r') return 'U2R';

    const byteRate = telemetry.rxSec + telemetry.txSec;
    const synRatio = telemetry.connectionCount ? telemetry.synLikeCount / telemetry.connectionCount : 0;
    const remotePortRatio = telemetry.connectionCount ? telemetry.uniqueRemotePorts / telemetry.connectionCount : 0;

    if (telemetry.connectionCount > 180 && byteRate > 5_000_000) return 'DOS';
    if (telemetry.connectionCount > 80 && synRatio > 0.25) return 'DOS';
    if (telemetry.connectionCount > 40 && remotePortRatio > 0.6) return 'PROBE';
    if (telemetry.establishedCount > 60 && telemetry.uniqueRemotePorts > 25) return 'PROBE';
    return 'NORMAL';
  };

  const getAnomalyScore = (prediction: string, telemetry: HostTelemetry) => {
    if (prediction !== 'NORMAL') {
      return currentSimulation ? 0.82 : Math.min(0.95, 0.65 + telemetry.connectionCount / 500);
    }

    const byteRate = telemetry.rxSec + telemetry.txSec;
    const connectionPressure = Math.min(0.35, telemetry.connectionCount / 450);
    const throughputPressure = Math.min(0.35, byteRate / 20_000_000);
    const synPressure = telemetry.connectionCount ? Math.min(0.2, telemetry.synLikeCount / telemetry.connectionCount) : 0;
    return Math.min(0.65, connectionPressure + throughputPressure + synPressure);
  };

  const applySafeSimulationOverlay = (features: number[], telemetry: HostTelemetry) => {
    if (currentSimulation === 'dos') {
      features[0] += 120;
      features[3] = 0.1;
      features[4] = 0.92;
      features[9] = 0.75;
      telemetry.rxSec += 3_000_000;
      telemetry.protocol = 'TCP';
      telemetry.remoteAddress = 'safe-simulated-dos';
    }
    if (currentSimulation === 'probe') {
      features[8] = 0.88;
      features[6] += 80;
      telemetry.uniqueRemotePorts += 45;
      telemetry.remoteAddress = 'safe-simulated-probe';
    }
    if (currentSimulation === 'r2l') {
      features[10] = 1;
      telemetry.remoteAddress = 'safe-simulated-login';
    }
    if (currentSimulation === 'u2r') {
      features[10] = 1;
      features[4] = 0.35;
      telemetry.remoteAddress = 'safe-simulated-privilege';
    }
  };

  // Host monitor engine. Simulations only overlay synthetic dashboard events.
  const startHostMonitor = () => setInterval(async () => {
    if (telemetryBusy) return;
    telemetryBusy = true;
    try {
    const telemetry = await getHostTelemetry();
    const totalByteRate = telemetry.rxSec + telemetry.txSec;

    const features = [
      telemetry.connectionCount,
      1, // connection_status
      telemetry.synLikeCount > 0 ? 0 : 1,
      telemetry.connectionCount ? telemetry.establishedCount / telemetry.connectionCount : 1,
      telemetry.connectionCount ? telemetry.synLikeCount / telemetry.connectionCount : 0,
      telemetry.remotePort === '80' || telemetry.remotePort === '443' ? 1 : 0,
      telemetry.uniqueRemotePorts,
      telemetry.connectionCount ? telemetry.establishedCount / telemetry.connectionCount : 1,
      telemetry.connectionCount ? telemetry.uniqueRemotePorts / telemetry.connectionCount : 0,
      telemetry.tcpCount ? telemetry.udpCount / telemetry.tcpCount : 0,
      0
    ];

    applySafeSimulationOverlay(features, telemetry);

    const prediction = detectThreat(features, telemetry);
    const anomalyScore = getAnomalyScore(prediction, telemetry);

    const dataPoint = {
      id: Date.now(),
      timestamp: new Date().toLocaleTimeString(),
      recent_connections: features[0],
      connection_status: features[1],
      last_flag: features[2] === 1 ? 'SF' : 'S0',
      same_service_rate: features[3],
      syn_error_rate: features[4],
      http_service_used: features[5],
      dst_host_srv_count: features[6],
      dst_host_same_srv_rate: features[7],
      dst_host_diff_srv_rate: features[8],
      dst_same_src_port_rate: features[9],
      login_status: features[10],
      prediction,
      anomalyScore,
      packetRate: Math.round((telemetry.rxSec + telemetry.txSec) / 1024),
      sourceIp: 'this-computer',
      localIp: telemetry.localIp,
      destIp: telemetry.remoteAddress,
      protocol: telemetry.protocol,
      service: telemetry.remotePort,
      interfaceName: telemetry.iface,
      rxSec: telemetry.rxSec,
      txSec: telemetry.txSec,
      isSimulation: currentSimulation !== null,
      monitorMode: currentSimulation ? 'safe-simulation-overlay' : 'host-network-telemetry',
      rawByteRate: totalByteRate
    };

    // DPI & Session logic same as before...
    dataPoint['dpi_findings'] = inspectPacket(dataPoint);
    const sessionKey = `${dataPoint.sourceIp}->${dataPoint.destIp}`;
    if (!sessions.has(sessionKey)) sessions.set(sessionKey, { startTime: dataPoint.timestamp, count: 0, anomalies: 0 });
    const session = sessions.get(sessionKey);
    session.count++;
    if (prediction !== 'NORMAL') session.anomalies++;
    dataPoint['session_stats'] = session;

    statsHistory.push(dataPoint);
    if (statsHistory.length > MAX_HISTORY) statsHistory.shift();

    if (prediction !== 'NORMAL') {
      const severityMap: any = { 'PROBE': 'Medium', 'R2L': 'High', 'DOS': 'Critical', 'U2R': 'Critical' };
      try {
        db.prepare('INSERT INTO alerts (source_ip, destination_ip, attack_type, severity, confidence) VALUES (?, ?, ?, ?, ?)')
          .run(dataPoint.sourceIp, dataPoint.destIp, prediction, severityMap[prediction] || 'Low', dataPoint.anomalyScore);
      } catch (e) {}
    }

    // ── SHAP Explanation ───────────────────────────────────────────────────
    const shapExplanation = computeLocalSHAP(
      features,
      FEATURE_NAMES,
      prediction,
      anomalyScore
    );
    shapStorage.save(shapExplanation, 'local', 'Central Server');
    dataPoint['shap'] = shapExplanation;

    // ── Graph update ───────────────────────────────────────────────────────
    graphEngine.addTrafficEvent({
      sourceId: dataPoint.localIp || 'central',
      sourceName: `Central (${dataPoint.localIp})`,
      sourceType: 'agent',
      destId: dataPoint.destIp || 'unknown',
      destName: dataPoint.destIp || 'unknown',
      destType: 'host',
      threatScore: anomalyScore,
      volume: totalByteRate,
      protocol: telemetry.protocol,
      prediction,
      shapSummary: shapExplanation.summary
    });

    const now = Date.now();
    if (now - lastSnapshotAt >= 10_000) {
      lastSnapshotAt = now;
      const snapshotWindow = statsHistory.slice(-10);
      const alertCount = snapshotWindow.filter(point => point.prediction !== 'NORMAL').length;
      const snapshot = buildStructuredSnapshot(snapshotWindow, alertCount);
      if (snapshot) {
        rag.snapshots.ingest(snapshot).catch(error => {
          console.error('RAG snapshot ingestion failed:', error);
        });
      }
    }

    io.emit('live_data', dataPoint);
    } catch (error) {
      console.error('Host monitor tick failed:', error);
    } finally {
    telemetryBusy = false;
    }
  }, 1000);

  // ── Remote agent telemetry over Socket.IO ────────────────────────────────
  io.on('connection', (socket) => {
    socket.on('agent:telemetry', (telemetry: any) => {
      const { agentName = 'Remote Agent', agentId: aId, connectionCount = 0,
        tcpCount = 0, udpCount = 0, synLikeCount = 0, establishedCount = 0,
        uniqueRemotePorts = 0, rxSec = 0, txSec = 0, localIp = 'remote' } = telemetry;

      const byteRate = rxSec + txSec;
      const feats = [
        connectionCount, 1,
        synLikeCount > 0 ? 0 : 1,
        connectionCount ? establishedCount / connectionCount : 1,
        connectionCount ? synLikeCount / connectionCount : 0,
        0, uniqueRemotePorts,
        connectionCount ? establishedCount / connectionCount : 1,
        connectionCount ? uniqueRemotePorts / connectionCount : 0,
        tcpCount ? udpCount / tcpCount : 0,
        0
      ];
      const synRatio = connectionCount ? synLikeCount / connectionCount : 0;
      const remotePortRatio = connectionCount ? uniqueRemotePorts / connectionCount : 0;
      let pred = 'NORMAL';
      if (connectionCount > 180 && byteRate > 5_000_000) pred = 'DOS';
      else if (connectionCount > 80 && synRatio > 0.25) pred = 'DOS';
      else if (connectionCount > 40 && remotePortRatio > 0.6) pred = 'PROBE';
      else if (establishedCount > 60 && uniqueRemotePorts > 25) pred = 'PROBE';

      const anomScore = pred !== 'NORMAL'
        ? Math.min(0.95, 0.65 + connectionCount / 500)
        : Math.min(0.65, connectionCount / 450 + byteRate / 20_000_000);
      const agentRecord = agentManager.upsertFromTelemetry({
        ...telemetry,
        agentId: aId,
        agentName,
        localIp,
        trafficVolume: byteRate,
        anomalyScore: anomScore
      });
      const nodeId = agentRecord.id;
      const nodeName = agentRecord.name;

      const shap = computeLocalSHAP(feats, FEATURE_NAMES, pred, anomScore);
      shapStorage.save(shap, nodeId, nodeName);

      graphEngine.addTrafficEvent({
        sourceId: nodeId, sourceName: nodeName, sourceType: 'agent',
        destId: localIp, destName: localIp, destType: 'ip',
        threatScore: anomScore, volume: byteRate,
        protocol: 'TCP', prediction: pred, shapSummary: shap.summary
      });

      io.emit('agent_live_data', {
        ...telemetry, prediction: pred, anomalyScore: anomScore,
        shap, nodeId, nodeName
      });
    });
  });

  // API Routes
  app.use(express.json());
  
  app.use((req, res, next) => {
    console.log(`${new Date().toISOString()} - ${req.method} ${req.url}`);
    next();
  });

  app.get('/api/health', (req, res) => res.json({ status: 'ok' }));

  app.get('/api/stats', (req, res) => res.json(statsHistory));

  app.get('/api/telemetry/live', async (req, res) => {
    try {
      res.json(await getHostTelemetry());
    } catch (error) {
      res.status(500).json({ error: 'Live telemetry probe failed' });
    }
  });
  
  app.get('/api/alerts', (req, res) => {
    try {
      const alerts = db.prepare('SELECT * FROM alerts ORDER BY timestamp DESC LIMIT 50').all();
      res.json(alerts);
    } catch (e) {
      console.error('Failed to fetch alerts:', e);
      res.json([]);
    }
  });

  const parseLimit = (value: unknown, fallback = 10) => {
    const limit = Number(value);
    return Number.isFinite(limit) ? Math.min(Math.max(limit, 1), 100) : fallback;
  };

  const parseSearchFilters = (query: any) => ({
    attackType: query.attackType || query.attack_type,
    minAnomalyScore: query.minAnomalyScore !== undefined ? Number(query.minAnomalyScore) : query.min_anomaly_score !== undefined ? Number(query.min_anomaly_score) : undefined,
    sourceIp: query.sourceIp || query.source_ip,
    destinationIp: query.destinationIp || query.destination_ip,
    from: query.from,
    to: query.to,
    limit: parseLimit(query.limit)
  });

  app.get('/api/rag/stats', (req, res) => {
    res.json({
      collections: rag.chroma.stats(),
      rollingMemory: rag.snapshots.state(),
      collectionNames: rag.chroma.collections(),
      embeddingModel: process.env.JINA_API_KEY ? (process.env.JINA_EMBEDDING_MODEL || 'jina-embeddings-v4') : 'local-deterministic-fallback'
    });
  });

  app.get('/search/global', async (req, res) => {
    try {
      const query = String(req.query.q || req.query.query || 'security traffic anomaly attack');
      const results = await rag.search.global(query, parseSearchFilters(req.query));
      res.json({ query, results });
    } catch (error) {
      console.error('Global search failed:', error);
      res.status(500).json({ error: 'Global search failed' });
    }
  });

  app.get('/search/anomalies', async (req, res) => {
    try {
      const query = String(req.query.q || req.query.query || 'high anomaly spikes critical alerts');
      const results = await rag.search.anomalies(query, parseSearchFilters(req.query));
      res.json({ query, results });
    } catch (error) {
      console.error('Anomaly search failed:', error);
      res.status(500).json({ error: 'Anomaly search failed' });
    }
  });

  app.get('/search/attacks', async (req, res) => {
    try {
      const query = String(req.query.q || req.query.query || 'attack incidents transitions');
      const results = await rag.search.attacks(query, parseSearchFilters(req.query));
      res.json({ query, results });
    } catch (error) {
      console.error('Attack search failed:', error);
      res.status(500).json({ error: 'Attack search failed' });
    }
  });

  app.get('/search/similar', async (req, res) => {
    try {
      const query = String(req.query.q || req.query.query || 'similar session attack pattern');
      const results = await rag.search.similar(query, parseSearchFilters(req.query));
      res.json({ query, results });
    } catch (error) {
      console.error('Similar search failed:', error);
      res.status(500).json({ error: 'Similar search failed' });
    }
  });

  app.get('/search/history', (req, res) => {
    try {
      res.json(rag.retrieval.history(parseLimit(req.query.limit, 50)));
    } catch (error) {
      console.error('History search failed:', error);
      res.status(500).json({ error: 'History search failed' });
    }
  });

  app.post('/rag/chat', async (req, res) => {
    try {
      const message = String(req.body?.message || req.body?.query || '');
      const response = await rag.chatbot.answer(message);
      res.json(response);
    } catch (error) {
      console.error('RAG chat failed:', error);
      res.status(500).json({ error: 'RAG chat failed' });
    }
  });

  app.post('/rag/upload-csv', express.raw({ type: '*/*', limit: '25mb' }), async (req, res) => {
    try {
      let csv = '';
      let fileName = String(req.query.fileName || req.query.filename || 'uploaded.csv');
      if (Buffer.isBuffer(req.body)) {
        const raw = req.body.toString('utf8');
        const multipartMatch = raw.match(/\r?\n\r?\n([\s\S]*?)\r?\n--/);
        csv = multipartMatch ? multipartMatch[1] : raw;
        const fileNameMatch = raw.match(/filename="([^"]+)"/);
        if (fileNameMatch) fileName = fileNameMatch[1];
      } else if (typeof req.body === 'string') {
        csv = req.body;
      } else if (req.body?.csv) {
        csv = String(req.body.csv);
        fileName = req.body.fileName || fileName;
      }

      if (!csv.trim()) {
        res.status(400).json({ error: 'CSV body is required' });
        return;
      }

      const result = await rag.csv.ingest(csv, fileName);
      res.json(result);
    } catch (error) {
      console.error('CSV ingestion failed:', error);
      res.status(500).json({ error: 'CSV ingestion failed' });
    }
  });

  // ── New distributed API routes ─────────────────────────────────────────
  app.use('/api/agents',    agentManager.router);
  app.use('/api/ns3',       ns3Manager.router);
  app.use('/api/trafficgen', trafficGen.router);

  // SHAP endpoints
  app.get('/api/shap/latest',     (_req, res) => res.json(shapStorage.getLatest(20)));
  app.get('/api/shap/timeline',   (_req, res) => res.json(shapStorage.getTimeline(60)));
  app.get('/api/shap/global',     (_req, res) => res.json(shapStorage.getGlobalImportance()));
  app.get('/api/shap/stats',      (_req, res) => res.json(shapStorage.getStats()));
  app.get('/api/shap/node/:id',   (req, res) => res.json(shapStorage.getByNode(req.params.id)));
  app.get('/api/shap/attack/:type', (req, res) => res.json(shapStorage.getByPrediction(req.params.type.toUpperCase())));

  // Graph endpoints
  app.get('/api/graph/snapshot',  (_req, res) => res.json(graphEngine.getSnapshot()));
  app.get('/api/graph/node/:id',  (req, res) => {
    const n = graphEngine.getNodeInfo(decodeURIComponent(req.params.id));
    if (!n) { res.status(404).json({ error: 'Node not found' }); return; }
    res.json(n);
  });
  app.get('/api/graph/history',   (_req, res) => res.json(graphEngine.getHistoricalSnapshots(10)));
  app.post('/api/graph/clear',    (_req, res) => { graphEngine.clear(); res.json({ status: 'cleared' }); });

  app.post('/api/simulate', (req, res) => {
    try {
      const { type } = req.body;
      currentSimulation = type === 'stop' ? null : type;
      res.json({ status: 'ok', simulation: currentSimulation });
    } catch (e) {
      res.status(500).json({ error: 'Simulation failed' });
    }
  });

  app.get('/api/export/alerts', (req, res) => {
    try {
      const alerts = db.prepare('SELECT * FROM alerts').all();
      const csv = [
        ['ID', 'Timestamp', 'Source IP', 'Dest IP', 'Type', 'Severity', 'Confidence'].join(','),
        ...alerts.map((a: any) => [a.id, a.timestamp, a.source_ip, a.destination_ip, a.attack_type, a.severity, a.confidence].join(','))
      ].join('\n');
      res.setHeader('Content-Type', 'text/csv');
      res.attachment('alerts_export.csv');
      res.send(csv);
    } catch (e) {
      res.status(500).send('Export failed');
    }
  });

  // Vite Integration
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { 
        middlewareMode: true,
        hmr: false 
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => res.sendFile(path.join(distPath, 'index.html')));
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`Server running on http://0.0.0.0:${PORT}`);
    startHostMonitor();
  });
}

startServer().catch(err => {
  console.error('SERVER FATAL ERROR:', err);
  process.exit(1);
});
