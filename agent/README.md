# CyberGuardian Monitoring Agent

The monitoring agent runs on **remote machines (Machine 2, 3, 4, ... N)** and streams live network telemetry to the Central IDS Server.

## Prerequisites

- Node.js 18+ installed on the remote machine
- Network access to the Central IDS Server (port 3000)

## Quick Start

### Option A — From the project directory (if cloned)
```bash
npx tsx agent/monitoring-agent.ts --server http://CENTRAL_IP:3000 --name AgentBeta
```

### Option B — Standalone (single-file deployment)
Copy `agent/monitoring-agent.ts` and `package.json` to the remote machine, then:
```bash
npm install
npx tsx monitoring-agent.ts --server http://192.168.1.100:3000 --name AgentGamma
```

## CLI Options

| Flag | Default | Description |
|------|---------|-------------|
| `--server` | `http://localhost:3000` | Central IDS server URL (required for remote) |
| `--name` | hostname | Display name shown in the Node Manager dashboard |
| `--interval` | `2000` | Telemetry polling interval in milliseconds |

## What the Agent Does

1. **Registers** itself with the central server via HTTP POST `/api/agents/register`
2. **Sends heartbeats** every `--interval` ms via POST `/api/agents/heartbeat`
3. **Streams telemetry** via Socket.IO `agent:telemetry` events
4. **Collects** real OS-level network statistics using `netstat.exe`
5. **Auto-reconnects** if the server connection drops (exponential backoff)
6. **Accepts commands** from the server (`traffic_gen_command`) to start/stop local traffic generation

## Telemetry Data Collected

The agent collects the following **real OS metrics** (no synthetic injection):

| Metric | Source | Description |
|--------|--------|-------------|
| `rxSec` / `txSec` | `netstat -e` | Network interface bytes/sec |
| `connectionCount` | `netstat -n` | Total active connections |
| `tcpCount` / `udpCount` | `netstat -n` | Protocol breakdown |
| `synLikeCount` | `netstat -n` | SYN_SENT + SYN_RECEIVED + CLOSE_WAIT states |
| `establishedCount` | `netstat -n` | Established TCP connections |
| `uniqueRemotePorts` | `netstat -n` | Number of distinct remote ports |
| `cpuLoad` | `os.loadavg()` | 1-minute CPU load average |
| `memFree` / `memTotal` | `os.freemem()` | Memory statistics |

## Dashboard Integration

Once an agent registers, it appears immediately in:
- **Node Manager** (`/nodes`) — live status, uptime, traffic, threat score
- **Cyber Graph** (`/graph`) — as a node with edges to destinations
- **Traffic Validation** (`/validation`) — contributes to pipeline proof
- **SHAP Explanations** (`/xai`) — per-node SHAP records

## Network Requirements

| Port | Protocol | Direction | Purpose |
|------|----------|-----------|---------|
| 3000 | TCP | Agent → Server | REST API + Socket.IO |
| 3000 | TCP | Server → Agent | Socket.IO commands |

No inbound ports need to be opened on the agent machine.

## Security Notes

- The agent does **not** need admin/root privileges
- All network data is read-only from the OS
- No packet capture drivers are installed
- Traffic generation (if enabled by the server) makes outbound HTTP/DNS requests only

## Troubleshooting

**Agent not appearing in dashboard?**
- Verify the server URL is reachable: `curl http://CENTRAL_IP:3000/api/agents/list`
- Check firewall rules on port 3000
- Ensure Node.js is installed: `node --version`

**High CPU usage?**
- Increase `--interval` to 5000ms or higher

**No traffic data showing?**
- On Windows, `netstat.exe` must be accessible in PATH
- Run agent with admin privileges if `netstat -e` fails
