import { SecuritySnapshot } from './types.ts';

export function buildStructuredSnapshot(points: any[], alertCount = 0): SecuritySnapshot | null {
  if (!points.length) return null;

  const latest = points[points.length - 1];
  const distribution = points.reduce((acc: Record<string, number>, point) => {
    const prediction = String(point.prediction || 'UNKNOWN').toUpperCase();
    acc[prediction] = (acc[prediction] || 0) + 1;
    return acc;
  }, {});

  const attackEntries = (Object.entries(distribution) as Array<[string, number]>)
    .filter(([type]) => type !== 'NORMAL')
    .sort((a, b) => b[1] - a[1]);
  const dominantAttack = attackEntries[0]?.[0] || 'NORMAL';
  const maxAnomaly = Math.max(...points.map(point => Number(point.anomalyScore || 0)));
  const avgPacketRate = points.reduce((sum, point) => sum + Number(point.packetRate || 0), 0) / points.length;
  const heatmapIntensity = Math.min(1, maxAnomaly * 0.75 + Math.min(0.25, avgPacketRate / 10000));

  return {
    timestamp: new Date().toISOString(),
    packet_rate: Math.round(avgPacketRate),
    active_sessions: Number(latest.session_stats?.count || latest.recent_connections || 0),
    top_protocol: String(latest.protocol || 'TCP'),
    recent_connections: Number(latest.recent_connections || 0),
    syn_error_rate: Number(latest.syn_error_rate || 0),
    same_service_rate: Number(latest.same_service_rate || 0),
    dst_host_srv_count: Number(latest.dst_host_srv_count || 0),
    dst_host_same_srv_rate: Number(latest.dst_host_same_srv_rate || 0),
    dst_host_diff_srv_rate: Number(latest.dst_host_diff_srv_rate || 0),
    dst_same_src_port_rate: Number(latest.dst_same_src_port_rate || 0),
    prediction_distribution: distribution,
    dominant_attack: dominantAttack,
    anomaly_score: Number(maxAnomaly.toFixed(4)),
    top_suspicious_ip: String(latest.destIp || latest.destination_ip || 'unknown'),
    alert_count: alertCount,
    heatmap_intensity: Number(heatmapIntensity.toFixed(4)),
    source_ip: String(latest.sourceIp || 'this-computer'),
    destination_ip: String(latest.destIp || ''),
    protocol: String(latest.protocol || ''),
    service: String(latest.service || ''),
    is_simulation: Boolean(latest.isSimulation)
  };
}
