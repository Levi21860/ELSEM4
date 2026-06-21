/**
 * Traffic Generation — produces real network traffic patterns that pass through
 * the actual IDS pipeline (packet capture → DPI → feature extraction → ML).
 * Never injects feature values directly.
 */

import { Router } from 'express';
import type { Server as SocketServer } from 'socket.io';
import { execFile } from 'child_process';
import * as http from 'http';
import * as https from 'https';
import * as dns from 'dns';

export interface TrafficProfile {
  id: string;
  name: string;
  description: string;
  targetUrls?: string[];
  dnsTargets?: string[];
  connectionRate: number;  // connections per second
  protocols: string[];
  minDuration: number;
  maxDuration: number;
}

export interface TrafficSession {
  profileId: string;
  active: boolean;
  startedAt: string;
  requestCount: number;
  errorCount: number;
  intensity: number;  // 1-10
  duration: number;   // seconds, 0 = until stopped
}

const PROFILES: TrafficProfile[] = [
  {
    id: 'web-browsing',
    name: 'Web Browsing',
    description: 'Simulates typical HTTP/HTTPS web browsing sessions with multiple endpoints',
    targetUrls: ['http://example.com', 'http://httpbin.org/get', 'https://httpbin.org/get'],
    connectionRate: 2,
    protocols: ['HTTP', 'HTTPS'],
    minDuration: 10,
    maxDuration: 300
  },
  {
    id: 'https-sessions',
    name: 'HTTPS Sessions',
    description: 'Encrypted HTTPS connections simulating secure web application usage',
    targetUrls: ['https://httpbin.org/headers', 'https://httpbin.org/status/200'],
    connectionRate: 3,
    protocols: ['HTTPS', 'TLS'],
    minDuration: 30,
    maxDuration: 600
  },
  {
    id: 'dns-activity',
    name: 'DNS Activity',
    description: 'Generates DNS lookups for multiple domains — observable in network capture',
    dnsTargets: ['google.com', 'cloudflare.com', 'github.com', 'microsoft.com', 'amazon.com', 'example.com', 'stackoverflow.com'],
    connectionRate: 5,
    protocols: ['UDP/53', 'DNS'],
    minDuration: 10,
    maxDuration: 120
  },
  {
    id: 'file-transfer',
    name: 'File Transfers',
    description: 'Large HTTP downloads simulating file transfer activity',
    targetUrls: ['https://httpbin.org/bytes/10240', 'https://httpbin.org/stream-bytes/8192'],
    connectionRate: 1,
    protocols: ['HTTP', 'TCP'],
    minDuration: 30,
    maxDuration: 300
  },
  {
    id: 'streaming',
    name: 'Streaming Traffic',
    description: 'Sustained high-throughput connections simulating media streaming',
    targetUrls: ['https://httpbin.org/drip?duration=10&numbytes=102400'],
    connectionRate: 2,
    protocols: ['HTTPS', 'TCP'],
    minDuration: 60,
    maxDuration: 600
  },
  {
    id: 'mixed-activity',
    name: 'Mixed User Activity',
    description: 'Combination of web, DNS, and file transfers for realistic user simulation',
    targetUrls: ['http://example.com', 'https://httpbin.org/get'],
    dnsTargets: ['google.com', 'cloudflare.com', 'github.com'],
    connectionRate: 4,
    protocols: ['HTTP', 'HTTPS', 'DNS'],
    minDuration: 30,
    maxDuration: 600
  },
  {
    id: 'custom',
    name: 'Custom Profile',
    description: 'User-configurable traffic pattern',
    targetUrls: ['http://example.com'],
    connectionRate: 2,
    protocols: ['HTTP'],
    minDuration: 10,
    maxDuration: 3600
  }
];

export function createTrafficGenerator(io: SocketServer) {
  let session: TrafficSession | null = null;
  let genTimer: ReturnType<typeof setInterval> | null = null;
  let stopTimer: ReturnType<typeof setTimeout> | null = null;

  function makeHttpRequest(url: string): Promise<{ status: number; bytes: number }> {
    return new Promise((resolve) => {
      const isHttps = url.startsWith('https://');
      const client = isHttps ? https : http;
      const timeout = setTimeout(() => resolve({ status: 0, bytes: 0 }), 5000);
      try {
        const req = client.get(url, { timeout: 4000 }, (res) => {
          clearTimeout(timeout);
          let bytes = 0;
          res.on('data', (chunk) => { bytes += chunk.length; });
          res.on('end', () => resolve({ status: res.statusCode || 0, bytes }));
          res.on('error', () => resolve({ status: 0, bytes: 0 }));
        });
        req.on('error', () => { clearTimeout(timeout); resolve({ status: 0, bytes: 0 }); });
        req.end();
      } catch {
        clearTimeout(timeout);
        resolve({ status: 0, bytes: 0 });
      }
    });
  }

  function makeDnsLookup(hostname: string): Promise<number> {
    return new Promise((resolve) => {
      const start = Date.now();
      dns.resolve4(hostname, (err) => {
        resolve(err ? 0 : Date.now() - start);
      });
    });
  }

  function startGeneration(profile: TrafficProfile, intensity: number, duration: number) {
    const intervalMs = Math.max(100, Math.floor(1000 / (profile.connectionRate * Math.max(1, intensity / 5))));

    genTimer = setInterval(async () => {
      if (!session || !session.active) return;
      session.requestCount++;
      const snap = session; // capture reference — session may be nulled by stop() mid-await

      try {
        // Rotate through URLs
        if (profile.targetUrls && profile.targetUrls.length > 0) {
          const url = profile.targetUrls[snap.requestCount % profile.targetUrls.length];
          const result = await makeHttpRequest(url);
          if (!session || !session.active) return; // stop fired while awaiting
          if (result.status === 0) session.errorCount++;
          io.emit('traffic_gen_event', {
            type: 'http',
            url,
            status: result.status,
            bytes: result.bytes,
            requestCount: session.requestCount,
            profileId: profile.id
          });
        }

        // DNS activity (for profiles that have it)
        if (profile.dnsTargets && profile.dnsTargets.length > 0 && snap.requestCount % 3 === 0) {
          const host = profile.dnsTargets[snap.requestCount % profile.dnsTargets.length];
          const latency = await makeDnsLookup(host);
          if (!session || !session.active) return; // stop fired while awaiting
          io.emit('traffic_gen_event', {
            type: 'dns',
            host,
            latencyMs: latency,
            requestCount: session.requestCount,
            profileId: profile.id
          });
        }
      } catch {
        if (session) session.errorCount++; // guard: session may be null if stop() fired
      }
    }, intervalMs);

    // Auto-stop if duration set
    if (duration > 0) {
      stopTimer = setTimeout(() => stopGeneration('duration-complete'), duration * 1000);
    }
  }

  function stopGeneration(reason = 'user-stopped') {
    if (genTimer) { clearInterval(genTimer); genTimer = null; }
    if (stopTimer) { clearTimeout(stopTimer); stopTimer = null; }
    if (session) {
      session.active = false;
      io.emit('traffic_gen_stopped', {
        reason,
        profileId: session.profileId,
        totalRequests: session.requestCount,
        errorCount: session.errorCount,
        duration: Math.round((Date.now() - new Date(session.startedAt).getTime()) / 1000)
      });
      session = null;
    }
  }

  // ── Router ───────────────────────────────────────────────────────────────
  const router = Router();

  router.get('/profiles', (_req, res) => res.json(PROFILES));

  router.get('/status', (_req, res) => res.json({ session, active: session?.active || false }));

  router.post('/start', (req, res) => {
    if (session?.active) {
      res.status(400).json({ error: 'Traffic generation already active. Stop it first.' });
      return;
    }
    const { profileId = 'web-browsing', intensity = 5, duration = 0 } = req.body || {};
    const profile = PROFILES.find(p => p.id === profileId);
    if (!profile) {
      res.status(400).json({ error: `Unknown profile: ${profileId}` });
      return;
    }

    session = {
      profileId: profile.id,
      active: true,
      startedAt: new Date().toISOString(),
      requestCount: 0,
      errorCount: 0,
      intensity: Math.max(1, Math.min(10, Number(intensity))),
      duration: Number(duration)
    };

    startGeneration(profile, session.intensity, session.duration);
    io.emit('traffic_gen_started', { profile, intensity: session.intensity, duration: session.duration });
    res.json({ status: 'started', profileId: profile.id, intensity: session.intensity });
  });

  router.post('/stop', (_req, res) => {
    if (!session?.active) {
      res.status(400).json({ error: 'No traffic generation active' });
      return;
    }
    stopGeneration('user-stopped');
    res.json({ status: 'stopped' });
  });

  router.post('/custom', (req, res) => {
    const { urls, dnsTargets, connectionRate = 2, intensity = 5, duration = 30 } = req.body || {};
    const customProfile: TrafficProfile = {
      id: 'custom',
      name: 'Custom Profile',
      description: 'User-defined traffic pattern',
      targetUrls: Array.isArray(urls) ? urls : ['http://example.com'],
      dnsTargets: Array.isArray(dnsTargets) ? dnsTargets : [],
      connectionRate: Number(connectionRate),
      protocols: ['HTTP', 'DNS'],
      minDuration: 5,
      maxDuration: 3600
    };
    const customIdx = PROFILES.findIndex(p => p.id === 'custom');
    if (customIdx >= 0) PROFILES[customIdx] = customProfile;

    session = {
      profileId: 'custom',
      active: true,
      startedAt: new Date().toISOString(),
      requestCount: 0,
      errorCount: 0,
      intensity: Math.max(1, Math.min(10, Number(intensity))),
      duration: Number(duration)
    };

    startGeneration(customProfile, session.intensity, session.duration);
    io.emit('traffic_gen_started', { profile: customProfile, intensity: session.intensity, duration: session.duration });
    res.json({ status: 'started', profile: customProfile });
  });

  return { router };
}
