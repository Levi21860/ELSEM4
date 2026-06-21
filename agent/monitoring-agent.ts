/**
 * CyberGuardian Monitoring Agent
 * Deploy on remote machines to feed telemetry to the Central IDS Server.
 *
 * Usage:
 *   npx tsx agent/monitoring-agent.ts --server http://CENTRAL_IP:3000 --name AgentAlpha
 *
 * Options:
 *   --server   Central server URL (required)
 *   --name     Agent display name (default: hostname)
 *   --interval Telemetry interval in ms (default: 2000)
 */

import { io as ioClient } from 'socket.io-client';
import * as os from 'os';
import { execFile } from 'child_process';
import * as http from 'http';
import * as https from 'https';
import * as dns from 'dns';

// ── CLI args ────────────────────────────────────────────────────────────────
const args = process.argv.slice(2);
const getArg = (flag: string, def: string) => {
  const idx = args.indexOf(flag);
  return idx >= 0 && args[idx + 1] ? args[idx + 1] : def;
};

const SERVER_URL = getArg('--server', 'http://localhost:3000');
const AGENT_NAME = getArg('--name', os.hostname());
const INTERVAL_MS = parseInt(getArg('--interval', '2000'), 10);
const VERSION = '1.0.0';

console.log(`\n╔══════════════════════════════════════════════════╗`);
console.log(`║      CyberGuardian Monitoring Agent v${VERSION}       ║`);
console.log(`╚══════════════════════════════════════════════════╝`);
console.log(`  Server  : ${SERVER_URL}`);
console.log(`  Name    : ${AGENT_NAME}`);
console.log(`  Interval: ${INTERVAL_MS}ms\n`);

// ── State ────────────────────────────────────────────────────────────────────
let agentId: string | null = null;
let startTime = Date.now();
let totalRx = 0;
let totalTx = 0;
let previousNetBytes: { rx: number; tx: number; ts: number } | null = null;

// ── Helpers ──────────────────────────────────────────────────────────────────
function getLocalIp(): string {
  const ifaces = os.networkInterfaces();
  for (const name of Object.keys(ifaces)) {
    for (const iface of ifaces[name] || []) {
      if (iface.family === 'IPv4' && !iface.internal) return iface.address;
    }
  }
  return '127.0.0.1';
}

function runCommand(file: string, args: string[], timeoutMs = 8000): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = execFile(file, args, { windowsHide: true, maxBuffer: 1024 * 1024 }, (err, stdout) => {
      clearTimeout(timer);
      if (err) reject(err); else resolve(stdout);
    });
    const timer = setTimeout(() => { child.kill(); reject(new Error('timeout')); }, timeoutMs);
  });
}

function parseNetstatBytes(output: string): { rx: number; tx: number } {
  const line = output.split(/\r?\n/).find(l => /^\s*Bytes\s+/i.test(l));
  const nums = line?.match(/\d+/g)?.map(Number) || [];
  return { rx: nums[0] || 0, tx: nums[1] || 0 };
}

function parseNetstatConnections(output: string): {
  total: number; tcp: number; udp: number; syn: number; established: number; ports: number
} {
  const rows = output.split(/\r?\n/).filter(l => /^(TCP|UDP)\s+/i.test(l.trim()));
  const tcp = rows.filter(l => /^TCP/i.test(l.trim()));
  const udp = rows.filter(l => /^UDP/i.test(l.trim()));
  const remotePorts = new Set(
    tcp.map(l => {
      const parts = l.trim().split(/\s+/);
      const ep = parts[2] || '';
      return ep.split(':').pop() || '';
    }).filter(p => p && p !== '0' && p !== '*')
  );
  return {
    total: rows.length,
    tcp: tcp.length,
    udp: udp.length,
    syn: tcp.filter(l => /(SYN_SENT|SYN_RECEIVED|CLOSE_WAIT)/i.test(l)).length,
    established: tcp.filter(l => /ESTABLISHED/i.test(l)).length,
    ports: remotePorts.size
  };
}

async function collectTelemetry() {
  try {
    const [byteOut, connOut] = await Promise.all([
      runCommand('netstat.exe', ['-e']),
      runCommand('netstat.exe', ['-n'])
    ]);
    const bytes = parseNetstatBytes(byteOut);
    const conns = parseNetstatConnections(connOut);

    let rxSec = 0, txSec = 0;
    if (previousNetBytes) {
      const elapsed = Math.max(1, (Date.now() - previousNetBytes.ts) / 1000);
      rxSec = Math.max(0, (bytes.rx - previousNetBytes.rx) / elapsed);
      txSec = Math.max(0, (bytes.tx - previousNetBytes.tx) / elapsed);
    }
    previousNetBytes = { rx: bytes.rx, tx: bytes.tx, ts: Date.now() };
    totalRx += rxSec;
    totalTx += txSec;

    return {
      agentId,
      agentName: AGENT_NAME,
      localIp: getLocalIp(),
      uptime: Math.floor((Date.now() - startTime) / 1000),
      rxSec,
      txSec,
      trafficVolume: rxSec + txSec,
      connectionCount: conns.total,
      tcpCount: conns.tcp,
      udpCount: conns.udp,
      synLikeCount: conns.syn,
      establishedCount: conns.established,
      uniqueRemotePorts: conns.ports,
      platform: process.platform,
      osRelease: os.release(),
      cpuLoad: os.loadavg()[0],
      memFree: os.freemem(),
      memTotal: os.totalmem(),
      timestamp: new Date().toISOString()
    };
  } catch (err: any) {
    // Fallback telemetry
    return {
      agentId,
      agentName: AGENT_NAME,
      localIp: getLocalIp(),
      uptime: Math.floor((Date.now() - startTime) / 1000),
      rxSec: 0, txSec: 0, trafficVolume: 0,
      connectionCount: 0, tcpCount: 0, udpCount: 0,
      synLikeCount: 0, establishedCount: 0, uniqueRemotePorts: 0,
      platform: process.platform, osRelease: os.release(),
      cpuLoad: os.loadavg()[0], memFree: os.freemem(), memTotal: os.totalmem(),
      error: err.message,
      timestamp: new Date().toISOString()
    };
  }
}

// ── Traffic Generation ────────────────────────────────────────────────────────
let trafficGenActive = false;
let trafficGenTimer: ReturnType<typeof setInterval> | null = null;
const DNS_TARGETS = ['google.com', 'cloudflare.com', 'github.com', 'microsoft.com'];
const HTTP_TARGETS = ['http://example.com', 'http://httpbin.org/get'];

function startLocalTrafficGen(profileId: string, intensity: number) {
  if (trafficGenActive) return;
  trafficGenActive = true;
  console.log(`[TrafficGen] Starting profile: ${profileId}, intensity: ${intensity}`);
  const intervalMs = Math.max(200, Math.floor(1000 / (intensity / 2)));
  let count = 0;
  trafficGenTimer = setInterval(() => {
    count++;
    // HTTP request
    if (count % 2 === 0) {
      const url = HTTP_TARGETS[count % HTTP_TARGETS.length];
      const client = url.startsWith('https') ? https : http;
      const req = client.get(url, { timeout: 3000 }, (res) => {
        res.resume();
      });
      req.on('error', () => {});
      req.end();
    }
    // DNS lookup
    if (count % 3 === 0) {
      const host = DNS_TARGETS[count % DNS_TARGETS.length];
      dns.resolve4(host, () => {});
    }
  }, intervalMs);
}

function stopLocalTrafficGen() {
  if (trafficGenTimer) { clearInterval(trafficGenTimer); trafficGenTimer = null; }
  trafficGenActive = false;
  console.log('[TrafficGen] Stopped');
}

// ── Socket.IO Client ──────────────────────────────────────────────────────────
async function register(socket: ReturnType<typeof ioClient>) {
  return new Promise<string>((resolve) => {
    socket.emit('agent:register', {
      name: AGENT_NAME,
      ip: getLocalIp(),
      version: VERSION,
      os_info: `${process.platform} ${os.release()}`
    });
    // Also hit HTTP endpoint
    const regUrl = new URL('/api/agents/register', SERVER_URL);
    const postData = JSON.stringify({
      name: AGENT_NAME,
      ip: getLocalIp(),
      version: VERSION,
      os_info: `${process.platform} ${os.release()}`
    });
    const client = regUrl.protocol === 'https:' ? https : http;
    const req = client.request(regUrl.toString(), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(postData) }
    }, (res) => {
      let body = '';
      res.on('data', d => body += d);
      res.on('end', () => {
        try {
          const json = JSON.parse(body);
          if (json.id) {
            agentId = json.id;
            console.log(`[Agent] Registered. ID: ${agentId}`);
            resolve(json.id);
          }
        } catch { resolve(''); }
      });
    });
    req.on('error', () => resolve(''));
    req.write(postData);
    req.end();
  });
}

async function main() {
  const socket = ioClient(SERVER_URL, {
    transports: ['polling', 'websocket'],
    reconnection: true,
    reconnectionDelay: 3000,
    reconnectionAttempts: Infinity
  });

  socket.on('connect', async () => {
    console.log(`[Agent] Connected to server: ${socket.id}`);
    await register(socket);
  });

  socket.on('disconnect', (reason) => {
    console.log(`[Agent] Disconnected: ${reason}. Reconnecting...`);
  });

  socket.on('reconnect', () => {
    console.log('[Agent] Reconnected — re-registering...');
    register(socket);
  });

  // Listen for commands from server
  socket.on('traffic_gen_command', (cmd: { action: string; profileId?: string; intensity?: number }) => {
    if (cmd.action === 'start') startLocalTrafficGen(cmd.profileId || 'web-browsing', cmd.intensity || 5);
    else if (cmd.action === 'stop') stopLocalTrafficGen();
  });

  // ── Telemetry loop ─────────────────────────────────────────────────────────
  setInterval(async () => {
    if (!socket.connected || !agentId) return;
    const telemetry = await collectTelemetry();

    // Heartbeat via HTTP
    const hbUrl = new URL('/api/agents/heartbeat', SERVER_URL);
    const hbData = JSON.stringify({
      id: agentId,
      uptime: telemetry.uptime,
      traffic_volume: telemetry.trafficVolume,
      threat_score: 0  // computed server-side from telemetry
    });
    const hbClient = hbUrl.protocol === 'https:' ? https : http;
    const hbReq = hbClient.request(hbUrl.toString(), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(hbData) }
    }, (res) => { res.resume(); });
    hbReq.on('error', () => {});
    hbReq.write(hbData);
    hbReq.end();

    // Telemetry via Socket.IO
    socket.emit('agent:telemetry', telemetry);

    process.stdout.write(`\r[${new Date().toLocaleTimeString()}] Connections: ${telemetry.connectionCount} | RX: ${Math.round(telemetry.rxSec / 1024)}KB/s | TX: ${Math.round(telemetry.txSec / 1024)}KB/s`);
  }, INTERVAL_MS);
}

main().catch(err => {
  console.error('FATAL:', err);
  process.exit(1);
});
