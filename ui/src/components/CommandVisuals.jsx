import React, { useState, useEffect } from 'react';
import { 
  Activity, 
  ShieldCheck, 
  Cpu, 
  Database, 
  Radio, 
  Zap, 
  AlertTriangle, 
  CheckCircle2, 
  Layers, 
  TrendingUp,
  Lock,
  GitCommit
} from 'lucide-react';
import { DEMO_MODE } from '../demoMode';

function UnavailableVisual({ title }) {
  return (<div className="bg-[#0c121d] border border-[#1e293b] p-4" data-source="unavailable"><div className="text-xs font-mono font-bold uppercase tracking-wider text-white">{title}</div><p className="text-[11px] font-mono text-[#94a3b8] mt-2">Unavailable: no live source is connected for this metric. Enable VITE_SHIELD_DEMO_MODE=1 for the labeled demo fixture.</p></div>);
}


export function AISScoreTrajectory({ liveScore = 0.984 }) {
  // Demo-only fixture curve (rendered only in DEMO_MODE, labeled in footer) for the Autonomous Integrity Score (AIS)
  // AIS operates on [0, 1] bounded Control Barrier Function state with target >= 0.85
  const [points, setPoints] = useState([
    { time: '12:00', score: 0.982, status: 'nominal', merkle: '0x8f2a...1e4c' },
    { time: '12:05', score: 0.985, status: 'nominal', merkle: '0x91b2...7a01' },
    { time: '12:10', score: 0.978, status: 'nominal', merkle: '0x3c4e...889b' },
    { time: '12:15', score: 0.988, status: 'nominal', merkle: '0xaa42...992c' },
    { time: '12:20', score: 0.991, status: 'nominal', merkle: '0x17f3...6b5d' },
    { time: '12:25', score: 0.942, status: 'dip', reason: 'Unverified Intent Delta', merkle: '0x88cc...102a' },
    { time: '12:30', score: 0.975, status: 'recovery', reason: 'CBF Barrier Corrective', merkle: '0x44dd...ee99' },
    { time: '12:35', score: 0.986, status: 'nominal', merkle: '0x021b...77aa' },
    { time: '12:40', score: 0.984, status: 'nominal', merkle: '0xfe19...bca0' },
    { time: '12:45', score: 0.989, status: 'nominal', merkle: '0x2910...fa23' },
    { time: '12:50', score: 0.987, status: 'nominal', merkle: '0x55aa...33bb' },
    { time: '12:55', score: liveScore, status: 'nominal', merkle: '0xd7a1...8e44' },
  ]);

  const [hoveredPoint, setHoveredPoint] = useState(null);
  if (!DEMO_MODE) return <UnavailableVisual title="AIS score trajectory" />;

  // SVG viewBox geometry
  const width = 640;
  const height = 180;
  const padLeft = 45;
  const padRight = 20;
  const padTop = 25;
  const padBottom = 30;

  const chartW = width - padLeft - padRight;
  const chartH = height - padTop - padBottom;

  // Min and max for scale: AIS scale from 0.80 to 1.00
  const minVal = 0.80;
  const maxVal = 1.00;

  const getX = (idx) => padLeft + (idx / (points.length - 1)) * chartW;
  const getY = (val) => padTop + chartH - ((val - minVal) / (maxVal - minVal)) * chartH;

  const thresholdY = getY(0.85);

  const polylineCoords = points
    .map((p, idx) => `${getX(idx).toFixed(1)},${getY(p.score).toFixed(1)}`)
    .join(' ');

  const areaCoords = `${getX(0).toFixed(1)},${getY(minVal).toFixed(1)} ${polylineCoords} ${getX(points.length - 1).toFixed(1)},${getY(minVal).toFixed(1)}`;

  return (
    <div className="bg-[#0c121d] border border-[#1e293b] p-4 flex flex-col justify-between relative overflow-hidden">
      {/* Header bar */}
      <div className="flex items-center justify-between border-b border-[#1e293b] pb-3 mb-3">
        <div className="flex items-center gap-2.5">
          <div className="p-1.5 bg-[#162238] border border-[#38bdf8]/40 text-[#38bdf8]">
            <Activity className="w-4 h-4 animate-pulse" />
          </div>
          <div>
            <div className="text-xs font-mono font-bold uppercase tracking-wider text-white flex items-center gap-2">
              Autonomous Integrity Score (AIS) Telemetry
              <span className="text-[10px] bg-[#0284c7]/20 text-[#38bdf8] border border-[#0284c7]/40 px-1.5 py-0.2 font-mono">
                NOMINAL
              </span>
            </div>
            <div className="text-[11px] font-mono text-[#94a3b8]">
              Continuous Merkle-Anchored Control Barrier Invariant <code className="text-[#38bdf8] font-bold">h(x) ≥ 0</code>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-4">
          <div className="text-right">
            <div className="text-[10px] font-mono uppercase text-[#94a3b8]">Current AIS</div>
            <div className="text-xl font-mono font-bold text-[#38bdf8] tracking-tight">
              {(liveScore * 100).toFixed(1)}%
            </div>
          </div>
          <div className="text-right hidden sm:block border-l border-[#1e293b] pl-4">
            <div className="text-[10px] font-mono uppercase text-[#94a3b8]">Barrier Slack</div>
            <div className="text-sm font-mono font-bold text-[#38bdf8]">
              +0.134
            </div>
          </div>
        </div>
      </div>

      {/* SVG Canvas */}
      <div className="relative w-full">
        <svg 
          viewBox={`0 0 ${width} ${height}`} 
          className="w-full h-auto overflow-visible select-none"
          style={{ maxHeight: '200px' }}
        >
          <defs>
            <linearGradient id="aisGradient" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.35" />
              <stop offset="85%" stopColor="#38bdf8" stopOpacity="0.02" />
              <stop offset="100%" stopColor="#38bdf8" stopOpacity="0" />
            </linearGradient>
            <linearGradient id="thresholdGrad" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#ef4444" stopOpacity="0.2" />
              <stop offset="50%" stopColor="#ef4444" stopOpacity="0.8" />
              <stop offset="100%" stopColor="#ef4444" stopOpacity="0.2" />
            </linearGradient>
          </defs>

          {/* Grid lines */}
          {[1.00, 0.95, 0.90, 0.85, 0.80].map((level) => {
            const y = getY(level);
            return (
              <g key={level}>
                <line 
                  x1={padLeft} 
                  y1={y} 
                  x2={width - padRight} 
                  y2={y} 
                  stroke={level === 0.85 ? '#ef4444' : '#1e293b'} 
                  strokeDasharray={level === 0.85 ? '4 3' : '2 2'}
                  strokeWidth={level === 0.85 ? 1.5 : 1}
                />
                <text 
                  x={padLeft - 6} 
                  y={y + 3} 
                  textAnchor="end" 
                  className={`text-[9px] font-mono font-semibold ${level === 0.85 ? 'fill-red-400 font-bold' : 'fill-slate-500'}`}
                >
                  {(level * 100).toFixed(0)}%
                </text>
              </g>
            );
          })}

          {/* Critical Threshold Indicator label */}
          <text 
            x={width - padRight - 4} 
            y={thresholdY - 5} 
            textAnchor="end" 
            className="text-[9px] font-mono fill-red-400 font-bold"
          >
            CRITICAL SAFETY BARRIER (85.0%)
          </text>

          {/* Shaded Area */}
          <polygon points={areaCoords} fill="url(#aisGradient)" />

          {/* Trajectory Stroke */}
          <polyline 
            points={polylineCoords} 
            fill="none" 
            stroke="#38bdf8" 
            strokeWidth="2.5" 
            strokeLinecap="round" 
            strokeLinejoin="round" 
          />

          {/* Data Points */}
          {points.map((p, idx) => {
            const cx = getX(idx);
            const cy = getY(p.score);
            const isHovered = hoveredPoint === idx;
            const isDip = p.status === 'dip';

            return (
              <g 
                key={idx} 
                className="cursor-pointer"
                onMouseEnter={() => setHoveredPoint(idx)}
                onMouseLeave={() => setHoveredPoint(null)}
              >
                {/* Outer halo */}
                <circle 
                  cx={cx} 
                  cy={cy} 
                  r={isHovered ? 6 : (isDip ? 5 : 3.5)} 
                  fill={isDip ? '#f43f5e' : '#0c121d'} 
                  stroke={isDip ? '#fda4af' : '#38bdf8'} 
                  strokeWidth={isHovered ? 2.5 : 1.5}
                />
                {/* Core */}
                <circle 
                  cx={cx} 
                  cy={cy} 
                  r={isHovered ? 3 : 1.5} 
                  fill={isDip ? '#ffffff' : '#38bdf8'} 
                />

                {/* X Axis Time Labels */}
                {idx % 2 === 0 && (
                  <text 
                    x={cx} 
                    y={height - 8} 
                    textAnchor="middle" 
                    className="text-[9px] font-mono fill-slate-500"
                  >
                    {p.time}
                  </text>
                )}
              </g>
            );
          })}
        </svg>

        {/* Hover Tooltip Overlay */}
        {hoveredPoint !== null && (
          <div 
            className="absolute z-20 bg-[#090d16] border border-[#38bdf8] p-2 text-xs font-mono shadow-xl pointer-events-none transform -translate-x-1/2 -translate-y-full"
            style={{
              left: `${(getX(hoveredPoint) / width) * 100}%`,
              top: `${(getY(points[hoveredPoint].score) / height) * 100 - 4}%`,
            }}
          >
            <div className="flex items-center gap-1.5 text-white font-bold pb-1 border-b border-[#1e293b]">
              <GitCommit className="w-3 h-3 text-[#38bdf8]" />
              <span>{points[hoveredPoint].time} UTC</span>
              <span className={`px-1 text-[10px] ${points[hoveredPoint].status === 'dip' ? 'bg-red-500/20 text-red-400' : 'bg-sky-500/20 text-sky-400'}`}>
                {points[hoveredPoint].status.toUpperCase()}
              </span>
            </div>
            <div className="pt-1.5 space-y-0.5 text-[11px]">
              <div className="flex justify-between gap-3 text-slate-300">
                <span className="text-slate-500">AIS Index:</span>
                <span className="font-bold text-[#38bdf8]">{(points[hoveredPoint].score * 100).toFixed(2)}%</span>
              </div>
              <div className="flex justify-between gap-3 text-slate-300">
                <span className="text-slate-500">Merkle Anchor:</span>
                <span className="text-slate-400 font-mono">{points[hoveredPoint].merkle}</span>
              </div>
              {points[hoveredPoint].reason && (
                <div className="text-red-400 text-[10px] pt-1">
                  Alert: {points[hoveredPoint].reason}
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Footer telemetry status line */}
      <div className="flex items-center justify-between pt-3 mt-1 border-t border-[#1e293b] text-[11px] font-mono text-[#94a3b8]">
        <div className="flex items-center gap-3">
          <span className="flex items-center gap-1">
            <span className="w-2 h-2 bg-[#38bdf8]"></span>
            Active Consensus Node: <code className="text-white">did:integrity:b1a7298</code>
          </span>
          <span className="hidden md:inline text-slate-600">|</span>
          <span className="hidden md:inline">
            Verification Protocol: <span className="text-sky-400">RFC-8785 Canonical</span>
          </span>
        </div>
        <div className="text-right">
          <span className="text-slate-500">DEMO fixture · Oracle Sync: </span>
          <span className="text-white font-semibold">1,248 Blocks Verified</span>
        </div>
      </div>
    </div>
  );
}

export function ClosedLoopControlHUD() {
  if (!DEMO_MODE) return <UnavailableVisual title="Closed-loop control" />;
  // Vector plant state y = Cx + v and real-time barrier safety metrics
  const states = [
    { label: 'BARRIER STATE h(x)', value: '+0.134', status: 'SAFE', desc: 'Boundary margin > 0.00' },
    { label: 'KALMAN GAIN K', value: '0.0482', status: 'OPTIMAL', desc: 'Min-variance error cov' },
    { label: 'RESIDUAL v = y - ŷ', value: '0.0019', status: 'NOMINAL', desc: 'Innovation whitened' },
    { label: 'SIGSTOP ENFORCEMENT', value: '4.2 ms', status: 'FAST', desc: 'Containment latency' },
  ];

  return (
    <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
      {states.map((s, idx) => (
        <div key={idx} className="bg-[#0c121d] border border-[#1e293b] p-3 flex flex-col justify-between">
          <div className="flex items-center justify-between text-[10px] font-mono uppercase tracking-wider text-[#94a3b8] mb-1">
            <span>{s.label}</span>
            <span className="text-[#38bdf8] font-bold">{s.status}</span>
          </div>
          <div className="text-lg font-mono font-bold text-white tracking-tight">
            {s.value}
          </div>
          <div className="text-[10px] font-mono text-[#94a3b8] mt-1 border-t border-[#1e293b]/60 pt-1">
            {s.desc}
          </div>
        </div>
      ))}
    </div>
  );
}

export function ThreatSpectrumDistribution() {
  if (!DEMO_MODE) return <UnavailableVisual title="Containment spectrum" />;
  // Breakdown of automated containment actions & policy execution distribution
  const spectrum = [
    { name: 'SIGSTOP Freeze', count: 18, color: '#f43f5e', percent: 45 },
    { name: 'nftables Flow Block', count: 12, color: '#d7aa6c', percent: 30 },
    { name: 'OPA Policy Deny', count: 7, color: '#38bdf8', percent: 17.5 },
    { name: 'Sentry Secret Scrub', count: 3, color: '#72c0e5', percent: 7.5 },
  ];

  return (
    <div className="bg-[#0c121d] border border-[#1e293b] p-4 flex flex-col justify-between">
      <div className="flex items-center justify-between border-b border-[#1e293b] pb-2.5 mb-3">
        <div className="flex items-center gap-2">
          <div className="p-1 bg-[#162238] border border-[#38bdf8]/40 text-[#38bdf8]">
            <Layers className="w-3.5 h-3.5" />
          </div>
          <div>
            <div className="text-xs font-mono font-bold uppercase tracking-wider text-white">
              Containment Spectrum by Vector
            </div>
            <div className="text-[10px] font-mono text-[#94a3b8]">
              DEMO fixture · Automated Micro-Interventions (simulated)
            </div>
          </div>
        </div>
        <div className="text-xs font-mono font-bold text-white bg-[#111827] px-2 py-0.5 border border-[#1e293b]">
          40 Events Total
        </div>
      </div>

      {/* Stacked bar */}
      <div className="w-full h-3 bg-[#111827] border border-[#1e293b] flex overflow-hidden mb-3">
        {spectrum.map((item, idx) => (
          <div 
            key={idx} 
            style={{ width: `${item.percent}%`, backgroundColor: item.color }} 
            title={`${item.name}: ${item.count} (${item.percent}%)`}
            className="h-full transition-all hover:opacity-80 cursor-pointer"
          />
        ))}
      </div>

      {/* Legend Grid */}
      <div className="grid grid-cols-2 gap-2 text-[11px] font-mono">
        {spectrum.map((item, idx) => (
          <div key={idx} className="flex items-center justify-between p-1.5 bg-[#111827]/60 border border-[#1e293b]/60">
            <div className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5" style={{ backgroundColor: item.color }} />
              <span className="text-[#cbd5e1]">{item.name}</span>
            </div>
            <span className="font-bold text-white">{item.count}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function SystemKernelLatencyRadar() {
  if (!DEMO_MODE) return <UnavailableVisual title="Kernel latency pipeline" />;
  // Decision latency breakdown from eBPF probe -> OPA Engine -> nftables/cgroup commit
  const latencies = [
    { step: 'eBPF Hook Intercept', time: '0.42 μs', p99: '0.85 μs', bar: 20 },
    { step: 'OPA Rego Policy Eval', time: '1.84 μs', p99: '3.12 μs', bar: 55 },
    { step: 'RFC-8785 Ed25519 Sign', time: '1.25 μs', p99: '2.40 μs', bar: 40 },
    { step: 'nftables Kernel Rule Drop', time: '0.69 μs', p99: '1.10 μs', bar: 30 },
  ];

  return (
    <div className="bg-[#0c121d] border border-[#1e293b] p-4 flex flex-col justify-between">
      <div className="flex items-center justify-between border-b border-[#1e293b] pb-2.5 mb-3">
        <div className="flex items-center gap-2">
          <div className="p-1 bg-[#162238] border border-[#38bdf8]/40 text-[#38bdf8]">
            <Zap className="w-3.5 h-3.5" />
          </div>
          <div>
            <div className="text-xs font-mono font-bold uppercase tracking-wider text-white">
              Kernel Containment Latency Pipeline
            </div>
            <div className="text-[10px] font-mono text-[#94a3b8]">
              DEMO fixture · simulated latencies (Mean: 4.2 μs)
            </div>
          </div>
        </div>
        <div className="text-xs font-mono font-bold text-[#38bdf8] bg-[#0284c7]/10 px-2 py-0.5 border border-[#0284c7]/30">
          SUB-MS GUARANTEE
        </div>
      </div>

      <div className="space-y-2">
        {latencies.map((l, idx) => (
          <div key={idx} className="space-y-1">
            <div className="flex items-center justify-between text-[11px] font-mono">
              <span className="text-[#94a3b8]">{l.step}</span>
              <div className="flex items-center gap-3">
                <span className="text-[#38bdf8] font-bold">{l.time}</span>
                <span className="text-[10px] text-slate-500 font-mono">P99: {l.p99}</span>
              </div>
            </div>
            <div className="w-full h-1.5 bg-[#111827] border border-[#1e293b] overflow-hidden">
              <div 
                className="h-full bg-gradient-to-r from-[#0284c7] to-[#38bdf8]" 
                style={{ width: `${l.bar}%` }} 
              />
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
