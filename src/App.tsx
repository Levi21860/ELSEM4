/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useState, useEffect, useRef, useCallback } from 'react';
import { io } from 'socket.io-client';
import { motion, AnimatePresence } from 'motion/react';
import { 
  Activity, Shield, AlertTriangle, Terminal, 
  Settings, Database, Download, Play, StopCircle,
  Menu, X, TrendingUp, BarChart, Users, Zap,
  Search, MessageSquare, Upload, History, Radar,
  Network, Brain, GitBranch, Cpu, CheckCircle2,
  WifiOff, Wifi, Server, Monitor, Eye, FlaskConical,
  ChevronRight, Globe, Radio, Layers
} from 'lucide-react';
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, 
  Tooltip, ResponsiveContainer, AreaChart, Area,
  PieChart, Pie, Cell, BarChart as ReBarChart, Bar
} from 'recharts';
import {
  NodeManagementView,
  ExplainableAIView,
  CyberGraphView,
  TrafficValidationView,
  TrafficGenerationView,
  setSocket as setNewViewsSocket
} from './NewViews';
import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

const socket = io({
  transports: ['polling', 'websocket']
});

// --- Types ---
interface TrafficData {
  timestamp: string;
  recent_connections: number;
  syn_error_rate: number;
  dst_host_srv_count: number;
  prediction: string;
  anomalyScore: number;
  packetRate: number;
  sourceIp: string;
  localIp: string;
  destIp: string;
  protocol: string;
  service: string;
  interfaceName: string;
  monitorMode: string;
  isSimulation: boolean;
  rawByteRate: number;
  rxSec: number;
  txSec: number;
  last_flag: string;
  same_service_rate: number;
  http_service_used: number;
  dst_host_same_srv_rate: number;
  dst_host_diff_srv_rate: number;
  dst_same_src_port_rate: number;
}

type ViewKey = 'dashboard' | 'network' | 'logs' | 'model' | 'intelligence'
  | 'nodes' | 'xai' | 'graph' | 'ns3' | 'validation' | 'trafficgen';

export default function App() {
  const [data, setData] = useState<TrafficData[]>([]);
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [activeView, setActiveView] = useState<ViewKey>('dashboard');
  const [activeSimulation, setActiveSimulation] = useState<string | null>(null);
  const [alerts, setAlerts] = useState<any[]>([]);
  const [globalQuery, setGlobalQuery] = useState('');

  useEffect(() => {
    socket.on('live_data', (point: TrafficData) => {
      setData(prev => {
        const newData = [...prev, point];
        return newData.slice(-50);
      });
      if (point.prediction !== 'NORMAL') {
        fetchAlerts();
      }
    });

    const init = async () => {
      // Small delay to ensure server is ready
      await new Promise(r => setTimeout(r, 1000));
      fetchAlerts();
    };

    init();

    // Share socket with new view components
    setNewViewsSocket(socket);

    return () => {
      socket.off('live_data');
    };
  }, []);

  const fetchAlerts = async () => {
    try {
      const res = await fetch('/api/alerts');
      const json = await res.json();
      setAlerts(json);
    } catch (e) {
      console.error(e);
    }
  };

  const handleSimulate = async (type: string) => {
    try {
      await fetch('/api/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type })
      });
      setActiveSimulation(type === 'stop' ? null : type);
    } catch (e) {
      console.error(e);
    }
  };

  const runGlobalSearch = () => {
    setActiveView('intelligence');
    window.dispatchEvent(new CustomEvent('rag-global-search', { detail: globalQuery || 'recent security anomalies' }));
  };

  const lastPoint: TrafficData = data[data.length - 1] || {
    prediction: 'NORMAL',
    anomalyScore: 0,
    packetRate: 0,
    recent_connections: 0,
    syn_error_rate: 0,
    interfaceName: 'loading',
    monitorMode: 'host-network-telemetry',
    isSimulation: false,
    rawByteRate: 0,
    rxSec: 0,
    txSec: 0,
    service: 'mixed',
    protocol: 'TCP',
    last_flag: 'SF',
    same_service_rate: 1,
    http_service_used: 0,
    dst_host_srv_count: 0,
    dst_host_diff_srv_rate: 0,
    dst_host_same_srv_rate: 1,
    dst_same_src_port_rate: 0,
    sourceIp: 'this-computer',
    localIp: 'loading',
    destIp: 'local-network'
  };

  return (
    <div className="flex h-screen overflow-hidden bg-cyber-bg text-slate-300 font-sans relative">
      <div className="scanline pointer-events-none" />
      
      {/* Sidebar */}
      <motion.aside 
        initial={false}
        animate={{ width: sidebarOpen ? 220 : 80 }}
        className="bg-cyber-sidebar flex flex-col z-20 border-r border-cyan-900/10"
      >
        <div className="h-16 px-6 flex items-center gap-3">
          <div className="w-8 h-8 bg-cyan-500 rounded flex items-center justify-center shadow-[0_0_15px_rgba(6,182,212,0.4)] shrink-0">
            <Shield className="w-5 h-5 text-black" />
          </div>
          {sidebarOpen && (
            <div className="overflow-hidden">
              <h1 className="text-sm font-bold tracking-tight text-white uppercase whitespace-nowrap">AEGIS <span className="text-cyan-400">SENTINEL</span></h1>
              <p className="text-[8px] text-cyan-700 font-mono tracking-widest uppercase -mt-0.5 whitespace-nowrap">Node_IDS_Alpha_v4</p>
            </div>
          )}
        </div>

        <nav className="flex-1 px-4 py-3 space-y-1 overflow-y-auto">
          {sidebarOpen && <p className="text-[9px] uppercase text-slate-600 font-bold tracking-widest px-2 pt-2 pb-1">Core</p>}
          <NavItem icon={Activity} label="Dashboard" active={activeView === 'dashboard'} collapsed={!sidebarOpen} onClick={() => setActiveView('dashboard')} />
          <NavItem icon={TrendingUp} label="Network Map" active={activeView === 'network'} collapsed={!sidebarOpen} onClick={() => setActiveView('network')} />
          <NavItem icon={AlertTriangle} label="Historical Logs" active={activeView === 'logs'} collapsed={!sidebarOpen} onClick={() => setActiveView('logs')} />
          <NavItem icon={Terminal} label="Model Explorer" active={activeView === 'model'} collapsed={!sidebarOpen} onClick={() => setActiveView('model')} />
          <NavItem icon={Database} label="RAG Intelligence" active={activeView === 'intelligence'} collapsed={!sidebarOpen} onClick={() => setActiveView('intelligence')} />

          {sidebarOpen && <p className="text-[9px] uppercase text-slate-600 font-bold tracking-widest px-2 pt-4 pb-1">Distributed</p>}
          {!sidebarOpen && <div className="h-px bg-slate-800/60 mx-2 my-2" />}
          <NavItem icon={Server} label="Node Manager" active={activeView === 'nodes'} collapsed={!sidebarOpen} onClick={() => setActiveView('nodes')} accent="purple" />
          <NavItem icon={Radio} label="Traffic Gen" active={activeView === 'trafficgen'} collapsed={!sidebarOpen} onClick={() => setActiveView('trafficgen')} accent="purple" />

          {sidebarOpen && <p className="text-[9px] uppercase text-slate-600 font-bold tracking-widest px-2 pt-4 pb-1">Intelligence</p>}
          {!sidebarOpen && <div className="h-px bg-slate-800/60 mx-2 my-2" />}
          <NavItem icon={Brain} label="Explainable AI" active={activeView === 'xai'} collapsed={!sidebarOpen} onClick={() => setActiveView('xai')} accent="violet" />
          <NavItem icon={GitBranch} label="Cyber Graph" active={activeView === 'graph'} collapsed={!sidebarOpen} onClick={() => setActiveView('graph')} accent="violet" />
          <NavItem icon={CheckCircle2} label="Validation" active={activeView === 'validation'} collapsed={!sidebarOpen} onClick={() => setActiveView('validation')} accent="emerald" />

          {sidebarOpen && (
            <div className="mt-4 pt-4">
              <div className="p-3 bg-slate-900/50 border border-slate-800 rounded-lg">
                <p className="text-[10px] uppercase text-slate-500 mb-1 font-bold">Active Model</p>
                <p className="text-[11px] text-cyan-200 font-mono">v2.4.1-NSL-KDD</p>
                <p className="text-[10px] text-green-500 mt-1 uppercase font-bold tracking-tighter">+ SHAP + Graph</p>
              </div>
            </div>
          )}
        </nav>

        <div className="p-4 border-t border-cyan-900/10">
          <button 
            onClick={() => setSidebarOpen(!sidebarOpen)}
            className="w-full h-10 flex items-center justify-center text-slate-500 hover:text-cyan-400 hover:bg-cyan-900/10 rounded transition-all"
          >
            {sidebarOpen ? <X size={18} /> : <Menu size={18} />}
          </button>
        </div>
      </motion.aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 bg-cyber-header flex items-center justify-between px-8 border-b border-cyan-900/20 shrink-0 z-10 shadow-[0_0_20px_rgba(0,0,0,0.5)]">
          <div className="flex items-center gap-4">
            <div className="flex flex-col">
              <h2 className="text-sm font-bold text-white uppercase tracking-widest">Aegis <span className="text-cyan-400">Network Sentinel</span></h2>
              <p className="text-[10px] text-slate-500 uppercase font-bold tracking-tighter">Local host network telemetry monitor</p>
            </div>
          </div>

          <div className="flex items-center gap-8">
            <div className="hidden lg:flex items-center w-[360px] h-9 border border-slate-800 bg-slate-950/60 rounded overflow-hidden">
              <Search size={14} className="ml-3 text-slate-500" />
              <input
                value={globalQuery}
                onChange={event => setGlobalQuery(event.target.value)}
                onKeyDown={event => {
                  if (event.key === 'Enter') runGlobalSearch();
                }}
                className="flex-1 bg-transparent border-0 outline-none px-3 text-xs font-mono text-slate-200 placeholder:text-slate-600"
                placeholder="Search attacks, anomalies, IPs, imported CSV..."
              />
              <button onClick={runGlobalSearch} className="h-full px-3 text-[10px] font-bold uppercase text-cyan-400 hover:bg-cyan-900/20">
                Search
              </button>
            </div>
            <div className="hidden md:flex flex-col items-end">
              <span className="text-[10px] uppercase text-slate-500 font-bold">System Load</span>
              <div className="w-32 h-1 bg-slate-800 rounded-full mt-1 overflow-hidden">
                <motion.div 
                  initial={{ width: 0 }}
                  animate={{ width: '42%' }}
                  className="bg-cyan-500 h-full shadow-[0_0_8px_cyan]"
                />
              </div>
            </div>
            <a 
              href="/api/export/alerts" 
              className="px-4 py-2 bg-cyan-900/20 border border-cyan-500/30 text-cyan-400 text-[10px] font-bold rounded uppercase hover:bg-cyan-900/40 transition-all"
            >
              Export Data (CSV)
            </a>
          </div>
        </header>

        <main className="flex-1 overflow-y-auto p-6 flex flex-col gap-6">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            <StatCard 
              title="NET KB / SEC" 
              value={`${Math.floor(lastPoint.packetRate).toLocaleString()}`} 
              icon={Activity}
              change={`${Math.round(lastPoint.rxSec / 1024)} down`}
            />
            <StatCard 
              title="CURRENT STATUS" 
              value={lastPoint.prediction} 
              icon={Shield}
              alert={lastPoint.prediction !== 'NORMAL'}
              isStatus={true}
            />
            <StatCard 
              title={lastPoint.isSimulation ? "SAFE SIMULATION" : "HOST RISK SCORE"} 
              value={`${(lastPoint.anomalyScore * 100).toFixed(1)}%`} 
              icon={Zap}
              colorClass="text-cyan-400"
            />
            <StatCard 
              title="ACTIVE CONNECTIONS" 
              value={lastPoint.recent_connections.toString()} 
              icon={Users}
            />
          </div>

          {/* SOC Threat Alert Banner */}
          {lastPoint.prediction !== 'NORMAL' && (
            <motion.div
              initial={{ opacity: 0, y: -8 }}
              animate={{ opacity: 1, y: 0 }}
              className="flex items-center gap-4 px-5 py-3 bg-red-950/30 border border-red-500/40 rounded-lg shadow-[0_0_20px_rgba(239,68,68,0.15)]"
            >
              <div className="w-2.5 h-2.5 rounded-full bg-red-500 animate-ping shrink-0" />
              <div className="flex-1 min-w-0">
                <span className="text-red-400 font-bold text-[11px] uppercase tracking-widest">⚠ THREAT DETECTED</span>
                <span className="ml-3 text-[11px] font-mono text-red-300">{lastPoint.prediction}</span>
                <span className="ml-3 text-[11px] font-mono text-slate-400">Confidence: {(lastPoint.anomalyScore * 100).toFixed(1)}%</span>
                <span className="ml-3 text-[11px] font-mono text-slate-500">Source: {lastPoint.sourceIp} → {lastPoint.destIp}</span>
              </div>
              <button
                onClick={() => setActiveView('xai')}
                className="text-[10px] font-bold uppercase px-3 py-1.5 border border-red-500/50 text-red-400 rounded hover:bg-red-900/30 transition-all shrink-0"
              >
                Explain →
              </button>
            </motion.div>
          )}

          {activeView === 'dashboard' && (
          <div className="flex-1 grid grid-cols-1 lg:grid-cols-3 gap-6 min-h-0">
            <div className="lg:col-span-2 flex flex-col gap-6">
              <div className="flex-1 bg-slate-900/20 border border-slate-800 rounded-lg p-5 flex flex-col relative min-h-[300px]">
                <div className="flex justify-between items-center mb-6">
                  <h3 className="text-[10px] font-bold uppercase tracking-widest text-cyan-300">Anomaly Core Heartbeat</h3>
                  <div className="flex gap-6">
                    <span className="text-[10px] text-cyan-500 flex items-center gap-1.5"><div className="w-2 h-2 bg-cyan-500" /> Traffic Flow</span>
                    <span className="text-[10px] text-red-500 flex items-center gap-1.5"><div className="w-2 h-2 bg-red-500" /> Threat Score</span>
                  </div>
                </div>
                <div className="flex-1">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={data}>
                      <defs>
                        <linearGradient id="colorTraffic" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.2}/>
                          <stop offset="95%" stopColor="#06b6d4" stopOpacity={0}/>
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke="#ffffff05" vertical={false} />
                      <XAxis hide dataKey="timestamp" />
                      <YAxis stroke="#ffffff20" fontSize={10} axisLine={false} tickLine={false} />
                      <Tooltip 
                        contentStyle={{ backgroundColor: '#080c14', border: '1px solid #1e293b', fontSize: '11px' }}
                        itemStyle={{ color: '#06b6d4' }}
                      />
                      <Area type="monotone" dataKey="packetRate" stroke="#06b6d4" fillOpacity={1} fill="url(#colorTraffic)" strokeWidth={2} />
                      <Line type="monotone" dataKey="anomalyScore" stroke="#ef4444" strokeWidth={2} dot={false} />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="h-48 bg-slate-950/80 border border-slate-800 rounded-lg flex flex-col shadow-inner">
                <div className="p-2 border-b border-slate-800 flex justify-between bg-slate-900/20">
                  <span className="text-[10px] uppercase font-bold text-slate-500">Live Deep Packet Stream</span>
                  <span className="text-[10px] font-mono text-cyan-400">Monitoring {lastPoint.interfaceName}</span>
                </div>
                <div className="flex-1 overflow-hidden font-mono text-[10px] p-4 space-y-1.5">
                  <AnimatePresence initial={false}>
                    {data.slice(-5).map((point, i) => (
                      <motion.div 
                        key={`${point.timestamp}-${i}`}
                        initial={{ opacity: 0, y: 5 }}
                        animate={{ opacity: 1, y: 0 }}
                        className={cn(
                          "truncate",
                          point.prediction !== 'NORMAL' ? "text-red-500 font-bold" : (i % 2 === 0 ? "text-cyan-500/80" : "text-green-500/80")
                        )}
                      >
                        [{point.timestamp}] {point.localIp} -&gt; {point.destIp} | PROTO: {point.protocol} | PORT: {point.service} | {point.isSimulation ? 'SAFE_SIM' : 'HOST'} | {point.prediction !== 'NORMAL' ? `ERR: ${point.prediction} DETECTED` : `${Math.round(point.rawByteRate / 1024)} KB/s`}
                      </motion.div>
                    ))}
                  </AnimatePresence>
                </div>
              </div>
            </div>

            <div className="flex flex-col gap-6">
              <div className="bg-slate-900/40 border border-slate-800 rounded-lg p-5">
                <h3 className="text-[10px] uppercase font-bold text-slate-500 mb-4 tracking-widest">Safe Simulator Console</h3>
                <div className="grid grid-cols-2 gap-3">
                  <SimulationButton 
                    active={activeSimulation === 'dos'} 
                    onClick={() => handleSimulate(activeSimulation === 'dos' ? 'stop' : 'dos')}
                    label="DoS"
                    icon={Zap}
                    danger
                  />
                  <SimulationButton 
                    active={activeSimulation === 'probe'} 
                    onClick={() => handleSimulate(activeSimulation === 'probe' ? 'stop' : 'probe')}
                    label="Probe"
                    icon={Terminal}
                  />
                  <SimulationButton 
                    active={activeSimulation === 'r2l'} 
                    onClick={() => handleSimulate(activeSimulation === 'r2l' ? 'stop' : 'r2l')}
                    label="Login"
                    icon={Shield}
                  />
                  <button 
                    onClick={() => handleSimulate('stop')}
                    className="py-2.5 bg-green-950/20 border border-green-500/40 text-green-500 text-[10px] font-bold uppercase rounded hover:bg-green-900/30 transition-all shadow-[0_0_10px_rgba(34,197,94,0.1)]"
                  >
                    Clear All
                  </button>
                </div>
              </div>

              <div className="flex-1 bg-slate-900/40 border border-slate-800 rounded-lg p-5 flex flex-col min-h-0">
                <h3 className="text-[10px] uppercase font-bold text-slate-500 mb-4 tracking-widest">ML Feature Matrix</h3>
                <div className="space-y-1 flex-1 overflow-y-auto scrollbar-hide">
                  <FeatureRow label="syn_error_rate" value={lastPoint.syn_error_rate} alert={lastPoint.syn_error_rate > 0.5} />
                  <FeatureRow label="recent_connections" value={lastPoint.recent_connections} />
                  <FeatureRow label="same_srv_rate" value={lastPoint.same_service_rate} />
                  <FeatureRow label="dst_host_srv_count" value={lastPoint.dst_host_srv_count} color="text-cyan-400" />
                  <FeatureRow label="dst_diff_srv_rate" value={lastPoint.dst_host_diff_srv_rate} />
                  <FeatureRow label="login_status" value={lastPoint.last_flag === 'REJ' ? 1 : 0} color="text-green-500" />
                  <FeatureRow label="http_used" value={lastPoint.http_service_used} />
                  <div className="flex justify-between items-center text-[11px] font-mono py-2 mt-2 border-t border-slate-800">
                    <span className="text-slate-400 italic">attack_base_type</span>
                    <span className={cn("font-bold tracking-tighter", lastPoint.prediction !== 'NORMAL' ? "text-red-500" : "text-green-500")}>{lastPoint.prediction}</span>
                  </div>
                </div>
              </div>

              <div className="h-32 bg-slate-950/40 border border-slate-800 rounded-lg p-4 flex flex-col">
                 <h3 className="text-[10px] uppercase font-bold text-slate-500 mb-2">Traffic Heatmap</h3>
                 <div className="flex-1 grid grid-cols-12 gap-1 px-1">
                    {Array.from({length: 48}).map((_, i) => (
                      <div 
                        key={i} 
                        className={cn(
                          "rounded-[1px] transition-all duration-1000",
                          activeSimulation && Math.random() > 0.4 ? "bg-red-500 shadow-[0_0_5px_rgba(239,68,68,0.5)]" : "bg-cyan-900/30"
                        )} 
                        style={{ opacity: Math.random() * 0.7 + 0.3 }}
                      />
                    ))}
                 </div>
              </div>
            </div>
          </div>
          )}

          {activeView === 'network' && <NetworkMapView data={data} lastPoint={lastPoint} />}
          {activeView === 'logs' && <HistoricalLogsView alerts={alerts} data={data} />}
          {activeView === 'model' && <ModelExplorerView lastPoint={lastPoint} />}
          {activeView === 'intelligence' && <RagIntelligenceView initialQuery={globalQuery} />}
          {activeView === 'nodes' && <NodeManagementView />}
          {activeView === 'xai' && <ExplainableAIView lastPoint={lastPoint} />}
          {activeView === 'graph' && <CyberGraphView />}
          {activeView === 'validation' && <TrafficValidationView data={data} lastPoint={lastPoint} />}
          {activeView === 'trafficgen' && <TrafficGenerationView />}
        </main>

        <footer className="h-8 bg-[#030508] border-t border-cyan-900/10 flex items-center justify-between px-8 shrink-0">
          <div className="flex items-center gap-6">
            <span className="text-[9px] text-slate-600 font-mono flex items-center gap-1.5">WS_CONN: <span className="text-green-500 font-bold uppercase">Connected</span></span>
            <span className="text-[9px] text-slate-600 font-mono flex items-center gap-1.5">IFACE: <span className="text-cyan-400">{lastPoint.interfaceName}</span></span>
            <span className="text-[9px] text-slate-600 font-mono flex items-center gap-1.5">LOCAL_IP: <span className="text-cyan-400">{lastPoint.localIp}</span></span>
            <span className="text-[9px] text-slate-600 font-mono flex items-center gap-1.5">MODE: <span className="text-cyan-400 font-bold">{lastPoint.monitorMode}</span></span>
          </div>
          <FooterStats />
        </footer>
      </div>
    </div>
  );
}

// --- Subcomponents ---

function FooterStats() {
  const [stats, setStats] = useState({ shap: 0, nodes: 0, agents: 0, genActive: false });
  useEffect(() => {
    const load = async () => {
      try {
        const [sh, gr, ag, tg] = await Promise.all([
          fetch('/api/shap/stats').then(r => r.json()),
          fetch('/api/graph/snapshot').then(r => r.json()),
          fetch('/api/agents/list').then(r => r.json()),
          fetch('/api/trafficgen/status').then(r => r.json()),
        ]);
        setStats({
          shap: sh.total || 0,
          nodes: (gr.nodes || []).length,
          agents: (ag || []).filter((a: any) => a.status === 'online').length,
          genActive: tg.active || false,
        });
      } catch { /* */ }
    };
    load(); const t = setInterval(load, 10000); return () => clearInterval(t);
  }, []);
  return (
    <div className="flex items-center gap-5 text-[9px] font-mono">
      <span className="text-slate-600">SHAP: <span className="text-violet-400 font-bold">{stats.shap}</span></span>
      <span className="text-slate-600">GRAPH: <span className="text-cyan-400 font-bold">{stats.nodes} nodes</span></span>
      <span className="text-slate-600">AGENTS: <span className="text-purple-400 font-bold">{stats.agents} online</span></span>
      {stats.genActive && <span className="text-purple-400 font-bold animate-pulse">● GEN ACTIVE</span>}
      {!stats.genActive && <span className="text-slate-700 uppercase tracking-widest">Aegis Sentinel Active</span>}
    </div>
  );
}

function NavItem({ icon: Icon, label, active = false, collapsed = false, onClick, accent = 'cyan' }: { icon: any, label: string, active?: boolean, collapsed?: boolean, onClick?: () => void, accent?: string }) {

  const accentClass = {
    cyan: active ? 'bg-cyan-500/10 border-l-2 border-cyan-500 text-cyan-400' : 'text-slate-500 hover:text-cyan-400 hover:bg-cyan-900/10',
    purple: active ? 'bg-purple-500/10 border-l-2 border-purple-500 text-purple-400' : 'text-slate-500 hover:text-purple-400 hover:bg-purple-900/10',
    violet: active ? 'bg-violet-500/10 border-l-2 border-violet-500 text-violet-400' : 'text-slate-500 hover:text-violet-400 hover:bg-violet-900/10',
    emerald: active ? 'bg-emerald-500/10 border-l-2 border-emerald-500 text-emerald-400' : 'text-slate-500 hover:text-emerald-400 hover:bg-emerald-900/10',
  }[accent] || '';
  return (
    <button
      onClick={onClick}
      className={cn(
      "w-full flex items-center gap-3 px-3 py-2 text-xs font-bold uppercase tracking-wider transition-all rounded",
      accentClass
    )}>
      <Icon size={16} />
      {!collapsed && <span className="whitespace-nowrap">{label}</span>}
    </button>
  );
}

function NetworkMapView({ data, lastPoint }: { data: TrafficData[], lastPoint: TrafficData }) {
  const endpoints = Array.from(
    data.reduce((map, point) => {
      const key = `${point.destIp}:${point.service}`;
      const current = map.get(key) || { ip: point.destIp, port: point.service, protocol: point.protocol, count: 0, risk: 0, lastSeen: point.timestamp };
      current.count += 1;
      current.risk = Math.max(current.risk, point.anomalyScore);
      current.lastSeen = point.timestamp;
      map.set(key, current);
      return map;
    }, new Map<string, { ip: string, port: string, protocol: string, count: number, risk: number, lastSeen: string }>())
  ).map(([, value]) => value).slice(-12).reverse();

  return (
    <div className="grid grid-cols-1 xl:grid-cols-[1.2fr_0.8fr] gap-6 min-h-0">
      <section className="bg-slate-900/30 border border-slate-800 rounded-lg p-5 min-h-[420px]">
        <div className="flex items-center justify-between mb-6">
          <h3 className="text-[10px] uppercase font-bold tracking-widest text-cyan-300">Network Map</h3>
          <span className="text-[10px] font-mono text-slate-500">{lastPoint.localIp} on {lastPoint.interfaceName}</span>
        </div>
        <div className="relative h-[340px] overflow-hidden">
          <div className="absolute left-6 top-1/2 -translate-y-1/2 w-32 h-32 rounded-full border border-cyan-500/50 bg-cyan-500/10 flex items-center justify-center text-center">
            <div>
              <Shield className="w-7 h-7 text-cyan-300 mx-auto mb-2" />
              <p className="text-[10px] font-mono text-white">{lastPoint.localIp}</p>
              <p className="text-[9px] uppercase text-slate-500">This Computer</p>
            </div>
          </div>
          <div className="absolute left-44 right-4 top-4 bottom-4 grid grid-cols-1 sm:grid-cols-2 gap-3">
            {endpoints.length === 0 && (
              <div className="border border-slate-800 rounded-lg flex items-center justify-center text-xs text-slate-500">Waiting for live connections</div>
            )}
            {endpoints.map(endpoint => (
              <div key={`${endpoint.ip}-${endpoint.port}`} className="border border-slate-800 bg-slate-950/50 rounded-lg p-3 flex items-center justify-between">
                <div className="min-w-0">
                  <p className="font-mono text-xs text-white truncate">{endpoint.ip}</p>
                  <p className="font-mono text-[10px] text-slate-500">{endpoint.protocol} / {endpoint.port} / {endpoint.count} hits</p>
                </div>
                <span className={cn("text-[10px] font-bold uppercase", endpoint.risk > 0.65 ? "text-red-400" : "text-cyan-400")}>
                  {(endpoint.risk * 100).toFixed(0)}%
                </span>
              </div>
            ))}
          </div>
        </div>
      </section>

      <section className="bg-slate-900/30 border border-slate-800 rounded-lg p-5">
        <h3 className="text-[10px] uppercase font-bold tracking-widest text-slate-500 mb-4">Connection Mix</h3>
        <div className="h-64">
          <ResponsiveContainer width="100%" height="100%">
            <ReBarChart data={endpoints.slice(0, 8)}>
              <CartesianGrid strokeDasharray="3 3" stroke="#ffffff08" vertical={false} />
              <XAxis dataKey="port" stroke="#64748b" fontSize={10} />
              <YAxis stroke="#64748b" fontSize={10} />
              <Tooltip contentStyle={{ backgroundColor: '#080c14', border: '1px solid #1e293b', fontSize: '11px' }} />
              <Bar dataKey="count" fill="#06b6d4" />
            </ReBarChart>
          </ResponsiveContainer>
        </div>
        <FeatureRow label="local_ip" value={lastPoint.localIp} color="text-cyan-400" />
        <FeatureRow label="remote_ip" value={lastPoint.destIp} />
        <FeatureRow label="interface" value={lastPoint.interfaceName} />
        <FeatureRow label="mode" value={lastPoint.monitorMode} />
      </section>
    </div>
  );
}

function HistoricalLogsView({ alerts, data }: { alerts: any[], data: TrafficData[] }) {
  const recentEvents = alerts.length > 0
    ? alerts.map(alert => ({
        id: alert.id,
        time: alert.timestamp,
        source: alert.source_ip,
        destination: alert.destination_ip,
        type: alert.attack_type,
        severity: alert.severity,
        confidence: Number(alert.confidence || 0)
      }))
    : data.slice(-12).reverse().map((point, index) => ({
        id: index,
        time: point.timestamp,
        source: point.localIp,
        destination: point.destIp,
        type: point.prediction,
        severity: point.prediction === 'NORMAL' ? 'Info' : 'High',
        confidence: point.anomalyScore
      }));

  return (
    <section className="bg-slate-900/30 border border-slate-800 rounded-lg p-5 min-h-[420px]">
      <div className="flex items-center justify-between mb-5">
        <h3 className="text-[10px] uppercase font-bold tracking-widest text-cyan-300">Historical Logs</h3>
        <a href="/api/export/alerts" className="text-[10px] uppercase font-bold text-cyan-400 hover:text-cyan-200">Export CSV</a>
      </div>
      <div className="overflow-auto">
        <table className="w-full text-left text-xs">
          <thead className="text-[10px] uppercase text-slate-500 border-b border-slate-800">
            <tr>
              <th className="py-3 pr-4">Time</th>
              <th className="py-3 pr-4">Source</th>
              <th className="py-3 pr-4">Destination</th>
              <th className="py-3 pr-4">Type</th>
              <th className="py-3 pr-4">Severity</th>
              <th className="py-3">Confidence</th>
            </tr>
          </thead>
          <tbody>
            {recentEvents.map(event => (
              <tr key={`${event.id}-${event.time}`} className="border-b border-slate-800/70 font-mono">
                <td className="py-3 pr-4 text-slate-400">{event.time}</td>
                <td className="py-3 pr-4 text-cyan-300">{event.source}</td>
                <td className="py-3 pr-4 text-slate-300">{event.destination}</td>
                <td className={cn("py-3 pr-4 font-bold", event.type === 'NORMAL' ? "text-green-500" : "text-red-400")}>{event.type}</td>
                <td className="py-3 pr-4 text-slate-300">{event.severity}</td>
                <td className="py-3 text-slate-300">{(event.confidence * 100).toFixed(1)}%</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function ModelExplorerView({ lastPoint }: { lastPoint: TrafficData }) {
  const featureData = [
    { name: 'connections', value: lastPoint.recent_connections },
    { name: 'syn_rate', value: Number((lastPoint.syn_error_rate * 100).toFixed(1)) },
    { name: 'diff_ports', value: Number((lastPoint.dst_host_diff_srv_rate * 100).toFixed(1)) },
    { name: 'same_srv', value: Number((lastPoint.same_service_rate * 100).toFixed(1)) },
    { name: 'risk', value: Number((lastPoint.anomalyScore * 100).toFixed(1)) }
  ];

  return (
    <div className="grid grid-cols-1 xl:grid-cols-[0.9fr_1.1fr] gap-6">
      <section className="bg-slate-900/30 border border-slate-800 rounded-lg p-5">
        <h3 className="text-[10px] uppercase font-bold tracking-widest text-cyan-300 mb-5">Model Explorer</h3>
        <FeatureRow label="prediction" value={lastPoint.prediction} color={lastPoint.prediction === 'NORMAL' ? 'text-green-500' : 'text-red-400'} />
        <FeatureRow label="risk_score" value={`${(lastPoint.anomalyScore * 100).toFixed(1)}%`} color="text-cyan-400" />
        <FeatureRow label="input_mode" value={lastPoint.monitorMode} />
        <FeatureRow label="safe_simulation" value={lastPoint.isSimulation ? 'yes' : 'no'} color={lastPoint.isSimulation ? 'text-red-400' : 'text-green-500'} />
        <FeatureRow label="local_ip" value={lastPoint.localIp} />
        <FeatureRow label="remote_ip" value={lastPoint.destIp} />
      </section>

      <section className="bg-slate-900/30 border border-slate-800 rounded-lg p-5 min-h-[360px]">
        <h3 className="text-[10px] uppercase font-bold tracking-widest text-slate-500 mb-5">Feature Weights Snapshot</h3>
        <div className="h-72">
          <ResponsiveContainer width="100%" height="100%">
            <ReBarChart data={featureData}>
              <CartesianGrid strokeDasharray="3 3" stroke="#ffffff08" vertical={false} />
              <XAxis dataKey="name" stroke="#64748b" fontSize={10} />
              <YAxis stroke="#64748b" fontSize={10} />
              <Tooltip contentStyle={{ backgroundColor: '#080c14', border: '1px solid #1e293b', fontSize: '11px' }} />
              <Bar dataKey="value" fill={lastPoint.prediction === 'NORMAL' ? '#06b6d4' : '#ef4444'} />
            </ReBarChart>
          </ResponsiveContainer>
        </div>
      </section>
    </div>
  );
}

function RagIntelligenceView({ initialQuery }: { initialQuery: string }) {
  const [query, setQuery] = useState(initialQuery || 'recent DOS spikes high anomaly events');
  const [results, setResults] = useState<any[]>([]);
  const [history, setHistory] = useState<any>({ attacks: [], transitions: [], imported: [] });
  const [chatMessages, setChatMessages] = useState<Array<{ role: 'user' | 'assistant', text: string }>>([
    { role: 'assistant', text: 'RAG security memory is online. Ask about attacks, anomalies, imported CSV data, or similar sessions.' }
  ]);
  const [chatInput, setChatInput] = useState('show recent DOS spikes');
  const [uploadStatus, setUploadStatus] = useState('No CSV imported in this session');
  const [ragStats, setRagStats] = useState<any>({});
  const [loading, setLoading] = useState(false);

  const refreshHistory = async () => {
    const [historyRes, statsRes] = await Promise.all([
      fetch('/search/history?limit=30'),
      fetch('/api/rag/stats')
    ]);
    setHistory(await historyRes.json());
    setRagStats(await statsRes.json());
  };

  const runSearch = async (value = query, endpoint = '/search/global') => {
    setLoading(true);
    try {
      const res = await fetch(`${endpoint}?q=${encodeURIComponent(value)}&limit=12`);
      const json = await res.json();
      setQuery(value);
      setResults(json.results || []);
      refreshHistory().catch(console.error);
    } catch (error) {
      console.error(error);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    refreshHistory().catch(console.error);
    runSearch(query).catch(console.error);
    const listener = (event: any) => runSearch(event.detail || 'recent security anomalies');
    window.addEventListener('rag-global-search', listener);
    return () => window.removeEventListener('rag-global-search', listener);
  }, []);

  const sendChat = async () => {
    const message = chatInput.trim();
    if (!message) return;
    setChatMessages(prev => [...prev, { role: 'user', text: message }]);
    setChatInput('');
    const res = await fetch('/rag/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message })
    });
    const json = await res.json();
    setChatMessages(prev => [...prev, { role: 'assistant', text: json.answer || 'No answer returned.' }]);
    setResults(json.results || []);
    refreshHistory().catch(console.error);
  };

  const uploadCsv = async (file?: File) => {
    if (!file) return;
    setUploadStatus(`Indexing ${file.name}...`);
    const body = await file.text();
    const res = await fetch(`/rag/upload-csv?fileName=${encodeURIComponent(file.name)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'text/csv' },
      body
    });
    const json = await res.json();
    setUploadStatus(`Imported ${json.rows || 0} rows into ${json.documents || 0} searchable documents`);
    refreshHistory().catch(console.error);
  };

  const timeline = [...(history.transitions || []), ...(history.attacks || [])]
    .sort((a: any, b: any) => String(b.metadata?.timestamp || b.createdAt).localeCompare(String(a.metadata?.timestamp || a.createdAt)))
    .slice(0, 8);

  return (
    <div className="grid grid-cols-1 xl:grid-cols-[1fr_380px] gap-6 min-h-0">
      <div className="flex flex-col gap-6 min-w-0">
        <section className="bg-slate-900/30 border border-slate-800 rounded-lg p-5">
          <div className="flex flex-col md:flex-row md:items-center gap-3">
            <div className="flex-1 h-11 border border-slate-800 bg-slate-950/60 rounded flex items-center">
              <Search size={16} className="ml-3 text-slate-500" />
              <input
                value={query}
                onChange={event => setQuery(event.target.value)}
                onKeyDown={event => event.key === 'Enter' && runSearch(query)}
                className="flex-1 bg-transparent outline-none px-3 text-xs font-mono text-slate-200 placeholder:text-slate-600"
                placeholder="Semantic, attack, anomaly, feature, IP, or history search"
              />
            </div>
            <div className="flex gap-2">
              <button onClick={() => runSearch(query, '/search/global')} className="IconTextButton"><Search size={14} /> Global</button>
              <button onClick={() => runSearch(query, '/search/anomalies')} className="IconTextButton"><Radar size={14} /> Anomaly</button>
              <button onClick={() => runSearch(query, '/search/attacks')} className="IconTextButton"><AlertTriangle size={14} /> Attack</button>
            </div>
          </div>
          <div className="mt-4 grid grid-cols-2 md:grid-cols-4 gap-3">
            <MemoryStat label="rolling seats" value={`${ragStats.rollingMemory?.memorySize || 0}/${ragStats.rollingMemory?.memoryCapacity || 360}`} />
            <MemoryStat label="attacks" value={String(ragStats.collections?.anomaly_events || 0)} />
            <MemoryStat label="imported csv" value={String(ragStats.collections?.imported_attack_history || 0)} />
            <MemoryStat label="embeddings" value={ragStats.embeddingModel || 'loading'} />
          </div>
        </section>

        <section className="bg-slate-900/30 border border-slate-800 rounded-lg p-5 min-h-[320px]">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-[10px] uppercase font-bold tracking-widest text-cyan-300">Security Search Results</h3>
            <span className="text-[10px] font-mono text-slate-500">{loading ? 'searching...' : `${results.length} matches`}</span>
          </div>
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            {results.map(result => (
              <div key={result.id}>
                <SearchResultCard result={result} />
              </div>
            ))}
            {!results.length && (
              <div className="border border-slate-800 rounded-lg p-6 text-xs text-slate-500">
                Waiting for indexed snapshots or imported intelligence.
              </div>
            )}
          </div>
        </section>

        <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="bg-slate-900/30 border border-slate-800 rounded-lg p-5">
            <h3 className="text-[10px] uppercase font-bold tracking-widest text-cyan-300 mb-4">Historical Attack Explorer</h3>
            <div className="space-y-2 max-h-64 overflow-auto">
              {(history.attacks || []).slice(0, 8).map((item: any) => (
                <div key={item.id}>
                  <CompactMemoryRow item={item} />
                </div>
              ))}
              {!(history.attacks || []).length && <p className="text-xs text-slate-500">Permanent attack memory will appear after simulated or real alerts.</p>}
            </div>
          </div>
          <div className="bg-slate-900/30 border border-slate-800 rounded-lg p-5">
            <h3 className="text-[10px] uppercase font-bold tracking-widest text-cyan-300 mb-4">Attack Timeline Explorer</h3>
            <div className="space-y-2 max-h-64 overflow-auto">
              {timeline.map((item: any) => (
                <div key={item.id}>
                  <CompactMemoryRow item={item} />
                </div>
              ))}
              {!timeline.length && <p className="text-xs text-slate-500">Transitions are retained permanently when attack states change.</p>}
            </div>
          </div>
        </section>
      </div>

      <aside className="flex flex-col gap-6 min-h-0">
        <section className="bg-slate-900/30 border border-slate-800 rounded-lg p-5">
          <h3 className="text-[10px] uppercase font-bold tracking-widest text-cyan-300 mb-4 flex items-center gap-2"><Upload size={14} /> CSV Upload Panel</h3>
          <label className="h-28 border border-dashed border-slate-700 rounded-lg flex flex-col items-center justify-center cursor-pointer hover:border-cyan-500/60 hover:bg-cyan-900/10 transition-all">
            <Upload size={20} className="text-cyan-400 mb-2" />
            <span className="text-[10px] uppercase font-bold text-slate-400">Upload historical CSV</span>
            <input className="hidden" type="file" accept=".csv,text/csv" onChange={event => uploadCsv(event.target.files?.[0])} />
          </label>
          <p className="mt-3 text-[11px] font-mono text-slate-500">{uploadStatus}</p>
        </section>

        <section className="bg-slate-900/30 border border-slate-800 rounded-lg p-5 flex flex-col min-h-[420px]">
          <h3 className="text-[10px] uppercase font-bold tracking-widest text-cyan-300 mb-4 flex items-center gap-2"><MessageSquare size={14} /> RAG Chatbot</h3>
          <div className="flex-1 overflow-auto space-y-3 pr-1">
            {chatMessages.map((message, index) => (
              <div key={index} className={cn("text-xs rounded-lg p-3 border", message.role === 'user' ? "border-cyan-900/60 bg-cyan-950/20 text-cyan-100" : "border-slate-800 bg-slate-950/40 text-slate-300")}>
                {message.text}
              </div>
            ))}
          </div>
          <div className="mt-4 flex gap-2">
            <input
              value={chatInput}
              onChange={event => setChatInput(event.target.value)}
              onKeyDown={event => event.key === 'Enter' && sendChat()}
              className="flex-1 bg-slate-950/60 border border-slate-800 rounded px-3 text-xs text-slate-200 outline-none focus:border-cyan-600"
            />
            <button onClick={sendChat} className="h-10 w-10 flex items-center justify-center border border-cyan-500/40 text-cyan-400 rounded hover:bg-cyan-900/20" title="Send">
              <MessageSquare size={16} />
            </button>
          </div>
        </section>
      </aside>
    </div>
  );
}

function MemoryStat({ label, value }: { label: string, value: string }) {
  return (
    <div className="border border-slate-800 bg-slate-950/40 rounded p-3 min-w-0">
      <p className="text-[9px] uppercase font-bold text-slate-500">{label}</p>
      <p className="text-xs font-mono text-cyan-300 truncate mt-1">{value}</p>
    </div>
  );
}

function SearchResultCard({ result }: { result: any }) {
  const metadata = result.metadata || {};
  return (
    <div className="border border-slate-800 bg-slate-950/40 rounded-lg p-4 min-w-0">
      <div className="flex items-center justify-between gap-3 mb-2">
        <span className={cn("text-[10px] font-bold uppercase", metadata.attackType === 'NORMAL' ? 'text-green-500' : 'text-red-400')}>{metadata.attackType || result.documentType}</span>
        <span className="text-[10px] font-mono text-slate-500">{Number(result.score || 0).toFixed(3)}</span>
      </div>
      <p className="text-[11px] text-slate-400 font-mono truncate">{metadata.timestamp || result.createdAt}</p>
      <p className="text-[11px] text-slate-300 mt-2 line-clamp-2">{result.text}</p>
      <div className="mt-3 grid grid-cols-3 gap-2 text-[10px] font-mono">
        <span className="text-slate-500 truncate">anom {Number(metadata.anomalyScore || 0).toFixed(2)}</span>
        <span className="text-slate-500 truncate">{metadata.destinationIp || 'no-ip'}</span>
        <span className="text-slate-500 truncate">{result.collection}</span>
      </div>
    </div>
  );
}

function CompactMemoryRow({ item }: { item: any }) {
  const metadata = item.metadata || {};
  return (
    <div className="border border-slate-800 bg-slate-950/40 rounded p-3 flex items-center justify-between gap-3">
      <div className="min-w-0">
        <p className="text-xs font-bold text-slate-200 truncate">{metadata.attackType || item.documentType}</p>
        <p className="text-[10px] font-mono text-slate-500 truncate">{metadata.timestamp || item.createdAt}</p>
      </div>
      <span className="text-[10px] font-mono text-cyan-300">{Number(metadata.anomalyScore || 0).toFixed(2)}</span>
    </div>
  );
}

function SimulationButton({ active, onClick, label, icon: Icon, danger = false }: { active: boolean, onClick: () => void, label: string, icon: any, danger?: boolean }) {
  return (
    <button 
      onClick={onClick}
      className={cn(
        "py-2 px-3 border text-[10px] font-bold uppercase rounded transition-all flex items-center justify-center gap-2",
        active 
          ? (danger ? "bg-red-900/40 border-red-500 text-red-500 glow-red" : "bg-cyan-900/40 border-cyan-500 text-cyan-400 shadow-[0_0_15px_rgba(6,182,212,0.2)]") 
          : "bg-slate-900/40 border-slate-800 text-slate-400 hover:border-cyan-500/50 hover:text-cyan-400"
      )}
    >
      {active ? <StopCircle size={12} /> : <Icon size={12} />}
      {active ? `STOP ${label}` : label}
    </button>
  );
}

function StatCard({ title, value, icon: Icon, change, alert = false, colorClass = "text-white", isStatus = false }: { title: string, value: string, icon: any, change?: string, alert?: boolean, colorClass?: string, isStatus?: boolean }) {
  return (
    <div className={cn(
      "bg-slate-900/40 border border-slate-800 p-4 rounded-lg backdrop-blur-md relative overflow-hidden transition-all duration-500",
      alert && "border-red-500/50 glow-red"
    )}>
      <div className="flex justify-between items-start mb-2">
        <span className="text-[10px] uppercase text-slate-500 font-bold tracking-tight">{title}</span>
        <Icon size={14} className={cn("text-slate-600", alert && "text-red-500 animate-pulse")} />
      </div>
      <div className="flex items-baseline gap-2">
        <span className={cn(
          "text-2xl font-mono leading-none tracking-tighter",
          isStatus && alert ? "text-red-500 font-bold uppercase" : colorClass,
          !isStatus && !alert && "text-white"
        )}>
          {value}
        </span>
        {change && <span className="text-[10px] text-cyan-400 font-mono">{change}</span>}
        {isStatus && alert && <div className="w-2 h-2 rounded-full bg-red-500 animate-pulse shadow-[0_0_10px_red] ml-2" />}
      </div>
    </div>
  );
}

function FeatureRow({ label, value, alert = false, color = "text-white" }: { label: string, value: string | number, alert?: boolean, color?: string }) {
  return (
    <div className="flex justify-between items-center text-[11px] font-mono border-b border-slate-800/50 py-1.5">
      <span className="text-slate-500">{label}</span>
      <span className={cn("font-bold", alert ? "text-red-400" : color)}>
        {typeof value === 'number' ? value.toFixed(value < 1 ? 2 : 0) : value}
      </span>
    </div>
  );
}
