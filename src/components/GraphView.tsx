import React, { useRef, useEffect, useState, useCallback, useMemo } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import {
  type AnalysisState, type DisasmLine, type ImportEntry,
  type SyscallEvent, type NetworkEvent, type Finding,
} from '../hooks/useAnalysis';
import {
  GitBranch, Network, Clock, Sparkles, ZoomIn, ZoomOut,
  RotateCcw, ChevronRight, AlertTriangle, Wifi,
  Cpu, Brain, Loader2, Copy, CheckCheck,
} from 'lucide-react';

/* ════════════════════════════════════════════════
   TYPES
   ════════════════════════════════════════════════ */

interface BasicBlock {
  id: string;
  startOffset: number;
  endOffset: number;
  lines: DisasmLine[];
  flagged: boolean;
  kind: 'entry' | 'exit' | 'normal';
}

interface CfgEdge {
  from: string;
  to: string;
  kind: 'unconditional' | 'conditional_true' | 'conditional_false' | 'call' | 'ret';
}

interface GraphNode {
  id: string;
  label: string;
  x: number;
  y: number;
  radius: number;
  color: string;
  kind: 'dll' | 'func';
  riskScore: number;
  calls: number;
}

interface GraphEdge {
  from: string;
  to: string;
}

export interface LlmSettings {
  provider: 'gemini' | 'ollama' | 'custom';
  apiKey: string;
  endpoint: string;
  model: string;
}

/* ════════════════════════════════════════════════
   HELPERS
   ════════════════════════════════════════════════ */

const JUMP_MNEMONICS = new Set(['jmp', 'jne', 'je', 'jz', 'jnz', 'jl', 'jg', 'jle', 'jge', 'ja', 'jb', 'jae', 'jbe', 'call', 'ret', 'retn', 'retf']);
const COND_MNEMONICS = new Set(['jne', 'je', 'jz', 'jnz', 'jl', 'jg', 'jle', 'jge', 'ja', 'jb', 'jae', 'jbe']);

function synthesizeCfg(disasm: DisasmLine[]): { blocks: BasicBlock[]; edges: CfgEdge[] } {
  if (!disasm.length) return { blocks: [], edges: [] };

  // Split into basic blocks at every branch
  const blocks: BasicBlock[] = [];
  let current: DisasmLine[] = [];

  const finishBlock = (lines: DisasmLine[], kind: BasicBlock['kind'] = 'normal') => {
    if (!lines.length) return;
    blocks.push({
      id: `bb_${lines[0].offset.toString(16)}`,
      startOffset: lines[0].offset,
      endOffset: lines[lines.length - 1].offset,
      lines,
      flagged: lines.some(l => l.flagged),
      kind,
    });
  };

  for (let i = 0; i < disasm.length; i++) {
    const line = disasm[i];
    current.push(line);
    const m = line.mnemonic.toLowerCase().trim();
    if (JUMP_MNEMONICS.has(m)) {
      finishBlock(current, m.startsWith('ret') ? 'exit' : 'normal');
      current = [];
    }
  }
  if (current.length) finishBlock(current);
  if (blocks.length) blocks[0].kind = 'entry';

  // Build edges
  const edges: CfgEdge[] = [];
  for (let i = 0; i < blocks.length; i++) {
    const blk = blocks[i];
    const last = blk.lines[blk.lines.length - 1];
    const m = last.mnemonic.toLowerCase().trim();
    if (m.startsWith('ret')) continue;
    if (m === 'jmp') {
      if (i + 1 < blocks.length)
        edges.push({ from: blk.id, to: blocks[i + 1].id, kind: 'unconditional' });
    } else if (m === 'call') {
      if (i + 1 < blocks.length)
        edges.push({ from: blk.id, to: blocks[i + 1].id, kind: 'call' });
    } else if (COND_MNEMONICS.has(m)) {
      if (i + 1 < blocks.length)
        edges.push({ from: blk.id, to: blocks[i + 1].id, kind: 'conditional_true' });
      if (i + 2 < blocks.length)
        edges.push({ from: blk.id, to: blocks[i + 2].id, kind: 'conditional_false' });
    } else {
      if (i + 1 < blocks.length)
        edges.push({ from: blk.id, to: blocks[i + 1].id, kind: 'unconditional' });
    }
  }
  return { blocks, edges };
}

function layoutBlocks(blocks: BasicBlock[]): Map<string, { x: number; y: number; w: number; h: number }> {
  const BLOCK_W = 220;
  const LINE_H = 18;
  const PAD = 12;
  const H_GAP = 40;
  const V_GAP = 56;
  const COLS = Math.max(1, Math.ceil(Math.sqrt(blocks.length)));

  const layout = new Map<string, { x: number; y: number; w: number; h: number }>();
  blocks.forEach((blk, i) => {
    const col = i % COLS;
    const row = Math.floor(i / COLS);
    const h = blk.lines.length * LINE_H + PAD * 2 + 24; // 24 for header
    layout.set(blk.id, {
      x: col * (BLOCK_W + H_GAP),
      y: row * (140 + V_GAP),
      w: BLOCK_W,
      h,
    });
  });
  return layout;
}

function edgeColor(kind: CfgEdge['kind']): string {
  switch (kind) {
    case 'conditional_true': return '#2da5d4';
    case 'conditional_false': return '#d4954a';
    case 'call': return '#2ec482';
    case 'ret': return '#d4475c';
    default: return '#8090b0';
  }
}

const riskColor = (score: number) => {
  if (score >= 9) return '#d4475c';
  if (score >= 7) return '#e8913a';
  if (score >= 4) return '#d4954a';
  if (score >= 2) return '#2da5d4';
  return '#4e6080';
};

/* ════════════════════════════════════════════════
   1. CONTROL FLOW GRAPH
   ════════════════════════════════════════════════ */

function CfgGraph({ disasm }: { disasm: DisasmLine[] }) {
  const { blocks, edges } = useMemo(() => synthesizeCfg(disasm), [disasm]);
  const layout = useMemo(() => layoutBlocks(blocks), [blocks]);
  const svgRef = useRef<SVGSVGElement>(null);
  const [transform, setTransform] = useState({ x: 40, y: 40, scale: 1 });
  const [tooltip, setTooltip] = useState<{ block: BasicBlock; x: number; y: number } | null>(null);
  const dragging = useRef(false);
  const last = useRef({ x: 0, y: 0 });
  const [selected, setSelected] = useState<string | null>(null);

  const onWheel = useCallback((e: React.WheelEvent) => {
    e.preventDefault();
    const delta = e.deltaY > 0 ? 0.9 : 1.1;
    setTransform(t => ({ ...t, scale: Math.max(0.2, Math.min(3, t.scale * delta)) }));
  }, []);

  const onPointerDown = useCallback((e: React.PointerEvent) => {
    dragging.current = true;
    last.current = { x: e.clientX, y: e.clientY };
    (e.target as Element).setPointerCapture(e.pointerId);
  }, []);

  const onPointerMove = useCallback((e: React.PointerEvent) => {
    if (!dragging.current) return;
    const dx = e.clientX - last.current.x;
    const dy = e.clientY - last.current.y;
    last.current = { x: e.clientX, y: e.clientY };
    setTransform(t => ({ ...t, x: t.x + dx, y: t.y + dy }));
  }, []);

  const onPointerUp = useCallback(() => { dragging.current = false; }, []);

  const resetView = () => setTransform({ x: 40, y: 40, scale: 1 });
  const zoomIn = () => setTransform(t => ({ ...t, scale: Math.min(3, t.scale * 1.2) }));
  const zoomOut = () => setTransform(t => ({ ...t, scale: Math.max(0.2, t.scale / 1.2) }));

  if (!blocks.length) {
    return (
      <div className="flex flex-col items-center justify-center h-full gap-4" style={{ color: 'var(--text-3)' }}>
        <GitBranch className="w-12 h-12 opacity-30" strokeWidth={1} />
        <p className="text-sm font-semibold" style={{ color: 'var(--text-2)' }}>No disassembly data</p>
        <p className="text-xs text-center max-w-xs">Run a Static or Full analysis to populate the Control Flow Graph. The CFG is synthesized from the .text section entry point.</p>
      </div>
    );
  }

  return (
    <div className="relative h-full w-full overflow-hidden" style={{ background: 'rgba(6,10,18,0.95)', borderRadius: '12px' }}>
      {/* Controls */}
      <div className="absolute top-3 right-3 z-20 flex gap-1.5">
        {[
          { icon: <ZoomIn className="w-3.5 h-3.5" />, fn: zoomIn, title: 'Zoom in' },
          { icon: <ZoomOut className="w-3.5 h-3.5" />, fn: zoomOut, title: 'Zoom out' },
          { icon: <RotateCcw className="w-3.5 h-3.5" />, fn: resetView, title: 'Reset view' },
        ].map(({ icon, fn, title }) => (
          <button key={title} title={title} onClick={fn}
            className="w-7 h-7 rounded-lg flex items-center justify-center transition-colors"
            style={{ backgroundColor: 'rgba(255,255,255,0.06)', border: '1px solid rgba(255,255,255,0.1)', color: 'var(--text-2)' }}
            onMouseEnter={e => (e.currentTarget.style.backgroundColor = 'rgba(255,255,255,0.1)')}
            onMouseLeave={e => (e.currentTarget.style.backgroundColor = 'rgba(255,255,255,0.06)')}
          >
            {icon}
          </button>
        ))}
      </div>

      {/* Legend */}
      <div className="absolute bottom-3 left-3 z-20 flex gap-3 flex-wrap">
        {[
          { color: '#8090b0', label: 'Unconditional' },
          { color: '#2da5d4', label: 'Cond. True' },
          { color: '#d4954a', label: 'Cond. False' },
          { color: '#2ec482', label: 'Call' },
          { color: '#d4475c', label: 'Ret' },
        ].map(({ color, label }) => (
          <div key={label} className="flex items-center gap-1">
            <div className="w-5 h-px" style={{ backgroundColor: color, height: '2px' }} />
            <span className="text-[9px] font-mono uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>{label}</span>
          </div>
        ))}
      </div>

      {/* Stats badge */}
      <div className="absolute top-3 left-3 z-20 flex gap-2">
        <span className="text-[10px] font-mono px-2 py-1 rounded" style={{ backgroundColor: 'rgba(45,165,212,0.1)', color: 'var(--accent)', border: '1px solid rgba(45,165,212,0.2)' }}>
          {blocks.length} blocks · {edges.length} edges
        </span>
        {blocks.some(b => b.flagged) && (
          <span className="text-[10px] font-mono px-2 py-1 rounded" style={{ backgroundColor: 'rgba(212,71,92,0.1)', color: 'var(--danger)', border: '1px solid rgba(212,71,92,0.2)' }}>
            ⚠ {blocks.filter(b => b.flagged).length} flagged blocks
          </span>
        )}
      </div>

      <svg
        ref={svgRef}
        className="w-full h-full cursor-grab active:cursor-grabbing select-none"
        onWheel={onWheel}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
      >
        <defs>
          <marker id="arrow-unconditional" markerWidth="6" markerHeight="6" refX="3" refY="3" orient="auto">
            <path d="M0,0 L0,6 L6,3 z" fill="#8090b0" />
          </marker>
          <marker id="arrow-conditional_true" markerWidth="6" markerHeight="6" refX="3" refY="3" orient="auto">
            <path d="M0,0 L0,6 L6,3 z" fill="#2da5d4" />
          </marker>
          <marker id="arrow-conditional_false" markerWidth="6" markerHeight="6" refX="3" refY="3" orient="auto">
            <path d="M0,0 L0,6 L6,3 z" fill="#d4954a" />
          </marker>
          <marker id="arrow-call" markerWidth="6" markerHeight="6" refX="3" refY="3" orient="auto">
            <path d="M0,0 L0,6 L6,3 z" fill="#2ec482" />
          </marker>
          <marker id="arrow-ret" markerWidth="6" markerHeight="6" refX="3" refY="3" orient="auto">
            <path d="M0,0 L0,6 L6,3 z" fill="#d4475c" />
          </marker>
          <filter id="glow-red">
            <feGaussianBlur stdDeviation="4" result="coloredBlur" />
            <feMerge><feMergeNode in="coloredBlur" /><feMergeNode in="SourceGraphic" /></feMerge>
          </filter>
          <filter id="glow-blue">
            <feGaussianBlur stdDeviation="3" result="coloredBlur" />
            <feMerge><feMergeNode in="coloredBlur" /><feMergeNode in="SourceGraphic" /></feMerge>
          </filter>
        </defs>

        <g transform={`translate(${transform.x},${transform.y}) scale(${transform.scale})`}>
          {/* Edges */}
          {edges.map((edge, i) => {
            const from = layout.get(edge.from);
            const to = layout.get(edge.to);
            if (!from || !to) return null;
            const x1 = from.x + from.w / 2;
            const y1 = from.y + from.h;
            const x2 = to.x + to.w / 2;
            const y2 = to.y;
            const cy = (y1 + y2) / 2;
            const color = edgeColor(edge.kind);
            const isDashed = edge.kind === 'conditional_false';
            return (
              <path
                key={i}
                d={`M${x1},${y1} C${x1},${cy} ${x2},${cy} ${x2},${y2}`}
                fill="none"
                stroke={color}
                strokeWidth={1.5}
                strokeDasharray={isDashed ? '5 3' : undefined}
                markerEnd={`url(#arrow-${edge.kind})`}
                opacity={0.75}
              />
            );
          })}

          {/* Blocks */}
          {blocks.map((blk) => {
            const pos = layout.get(blk.id);
            if (!pos) return null;
            const isSelected = selected === blk.id;
            const headerColor = blk.kind === 'entry' ? '#2ec482'
              : blk.kind === 'exit' ? '#d4475c'
              : blk.flagged ? '#d4475c'
              : '#2da5d4';

            return (
              <g
                key={blk.id}
                transform={`translate(${pos.x},${pos.y})`}
                style={{ cursor: 'pointer' }}
                onClick={() => setSelected(isSelected ? null : blk.id)}
                onMouseEnter={() => setTooltip({ block: blk, x: pos.x + pos.w + 10, y: pos.y })}
                onMouseLeave={() => setTooltip(null)}
                filter={blk.flagged ? 'url(#glow-red)' : isSelected ? 'url(#glow-blue)' : undefined}
              >
                {/* Shadow */}
                <rect x={3} y={3} width={pos.w} height={pos.h} rx={8}
                  fill="rgba(0,0,0,0.5)" />
                {/* Background */}
                <rect width={pos.w} height={pos.h} rx={8}
                  fill={isSelected ? 'rgba(45,165,212,0.15)' : blk.flagged ? 'rgba(212,71,92,0.12)' : 'rgba(15,22,40,0.95)'}
                  stroke={isSelected ? '#2da5d4' : blk.flagged ? '#d4475c' : 'rgba(80,100,140,0.35)'}
                  strokeWidth={isSelected ? 2 : 1}
                />
                {/* Header bar */}
                <rect width={pos.w} height={24} rx={8} fill={headerColor} opacity={0.15} />
                <rect y={8} width={pos.w} height={16} fill={headerColor} opacity={0.15} />
                <text x={10} y={16} fontSize={10} fontFamily="monospace" fontWeight="700" fill={headerColor}>
                  {blk.kind === 'entry' ? '▶ ' : blk.kind === 'exit' ? '◀ ' : ''}
                  0x{blk.startOffset.toString(16).toUpperCase().padStart(8, '0')}
                </text>
                {blk.flagged && (
                  <text x={pos.w - 18} y={16} fontSize={10} fontFamily="monospace" fill="#d4475c">⚠</text>
                )}
                {/* Instruction rows */}
                {blk.lines.slice(0, 8).map((line, li) => (
                  <g key={li} transform={`translate(0,${28 + li * 18})`}>
                    {line.flagged && (
                      <rect x={0} width={pos.w} height={18} fill="rgba(212,71,92,0.1)" />
                    )}
                    <text x={10} y={13} fontSize={10} fontFamily="monospace"
                      fill={line.flagged ? '#d4475c' : '#4e6080'}>
                      {line.mnemonic.toLowerCase().padEnd(8)}
                    </text>
                    <text x={80} y={13} fontSize={10} fontFamily="monospace"
                      fill={line.flagged ? '#e08080' : '#7890b0'}>
                      {line.operands.slice(0, 22)}
                    </text>
                  </g>
                ))}
                {blk.lines.length > 8 && (
                  <text x={10} y={28 + 8 * 18 + 10} fontSize={9} fontFamily="monospace" fill="#4e6080">
                    +{blk.lines.length - 8} more…
                  </text>
                )}
              </g>
            );
          })}
        </g>
      </svg>

      {/* Tooltip */}
      <AnimatePresence>
        {tooltip && (
          <motion.div
            initial={{ opacity: 0, scale: 0.95 }}
            animate={{ opacity: 1, scale: 1 }}
            exit={{ opacity: 0 }}
            className="absolute z-30 p-3 rounded-xl text-[11px] font-mono pointer-events-none"
            style={{
              left: Math.min(tooltip.x * transform.scale + transform.x + 10, window.innerWidth - 240),
              top: tooltip.y * transform.scale + transform.y,
              backgroundColor: 'rgba(6,10,26,0.97)',
              border: '1px solid rgba(80,100,140,0.4)',
              boxShadow: '0 8px 24px rgba(0,0,0,0.5)',
              maxWidth: 240,
            }}
          >
            <div className="text-[10px] uppercase tracking-widest mb-1.5" style={{ color: 'var(--text-3)' }}>
              Basic Block · {tooltip.block.lines.length} instructions
            </div>
            <div style={{ color: 'var(--accent)' }}>
              0x{tooltip.block.startOffset.toString(16).toUpperCase()} — 0x{tooltip.block.endOffset.toString(16).toUpperCase()}
            </div>
            {tooltip.block.flagged && (
              <div className="mt-1.5" style={{ color: 'var(--danger)' }}>⚠ Contains suspicious instructions</div>
            )}
            <div className="mt-1.5 uppercase tracking-wider" style={{ color: 'var(--text-3)', fontSize: '9px' }}>
              Kind: {tooltip.block.kind}
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

/* ════════════════════════════════════════════════
   2. CALL GRAPH (API Proximity Browser)
   ════════════════════════════════════════════════ */

function CallGraph({ imports, syscalls }: { imports: ImportEntry[]; syscalls: SyscallEvent[] }) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const animRef = useRef<number>(0);
  const [hovered, setHovered] = useState<GraphNode | null>(null);
  const [transform, setTransform] = useState({ x: 0, y: 0, scale: 1 });
  const dragging = useRef(false);
  const last = useRef({ x: 0, y: 0 });

  // Build nodes and edges
  const { nodes, edges } = useMemo(() => {
    const dllMap = new Map<string, ImportEntry[]>();
    imports.forEach(imp => {
      const arr = dllMap.get(imp.dll) || [];
      arr.push(imp);
      dllMap.set(imp.dll, arr);
    });

    const nodes: GraphNode[] = [];
    const edges: GraphEdge[] = [];
    let i = 0;
    const angle_step = (Math.PI * 2) / Math.max(dllMap.size, 1);
    const RING_R = 180;
    const cx = 350;
    const cy = 280;

    dllMap.forEach((funcs, dll) => {
      const dllAngle = i * angle_step;
      const dllX = cx + Math.cos(dllAngle) * RING_R;
      const dllY = cy + Math.sin(dllAngle) * RING_R;
      const dllId = `dll_${dll}`;
      const maxRisk = Math.max(...funcs.map(f => f.risk_score));
      nodes.push({ id: dllId, label: dll, x: dllX, y: dllY, radius: 22, color: riskColor(maxRisk), kind: 'dll', riskScore: maxRisk, calls: funcs.length });

      const func_angle_step = (Math.PI * 2) / Math.max(funcs.length, 1);
      funcs.slice(0, 12).forEach((func, j) => {
        const fAngle = dllAngle + (j - funcs.length / 2) * func_angle_step * 0.18;
        const dist = 70 + j * 8;
        const fX = dllX + Math.cos(fAngle) * dist;
        const fY = dllY + Math.sin(fAngle) * dist;
        const fId = `func_${dll}_${func.function}`;
        const syscallMatch = syscalls.find(s => s.name.toLowerCase().includes(func.function.toLowerCase().slice(0, 6)));
        nodes.push({
          id: fId, label: func.function, x: fX, y: fY, radius: func.risk_score >= 7 ? 11 : 8,
          color: riskColor(func.risk_score), kind: 'func', riskScore: func.risk_score, calls: syscallMatch ? 1 : 0,
        });
        edges.push({ from: dllId, to: fId });
      });
      i++;
    });
    return { nodes, edges };
  }, [imports, syscalls]);

  // Draw
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const draw = () => {
      ctx.clearRect(0, 0, canvas.width, canvas.height);

      // Background grid
      ctx.strokeStyle = 'rgba(80,100,140,0.06)';
      ctx.lineWidth = 1;
      for (let gx = 0; gx < canvas.width; gx += 30) {
        ctx.beginPath(); ctx.moveTo(gx, 0); ctx.lineTo(gx, canvas.height); ctx.stroke();
      }
      for (let gy = 0; gy < canvas.height; gy += 30) {
        ctx.beginPath(); ctx.moveTo(0, gy); ctx.lineTo(canvas.width, gy); ctx.stroke();
      }

      ctx.save();
      ctx.translate(transform.x + canvas.width / 2 - 350, transform.y + canvas.height / 2 - 280);
      ctx.scale(transform.scale, transform.scale);

      // Draw edges
      edges.forEach(edge => {
        const from = nodes.find(n => n.id === edge.from);
        const to = nodes.find(n => n.id === edge.to);
        if (!from || !to) return;
        ctx.beginPath();
        ctx.moveTo(from.x, from.y);
        ctx.lineTo(to.x, to.y);
        ctx.strokeStyle = `${riskColor(to.riskScore)}44`;
        ctx.lineWidth = to.riskScore >= 7 ? 1.5 : 1;
        ctx.stroke();
      });

      // Draw nodes
      nodes.forEach(node => {
        const isHov = hovered?.id === node.id;

        // Glow for high risk
        if (node.riskScore >= 7 || isHov) {
          ctx.beginPath();
          ctx.arc(node.x, node.y, node.radius + 8, 0, Math.PI * 2);
          const grad = ctx.createRadialGradient(node.x, node.y, node.radius, node.x, node.y, node.radius + 12);
          grad.addColorStop(0, `${node.color}44`);
          grad.addColorStop(1, 'transparent');
          ctx.fillStyle = grad;
          ctx.fill();
        }

        if (node.kind === 'dll') {
          // Hexagon
          ctx.beginPath();
          for (let k = 0; k < 6; k++) {
            const angle = (k * Math.PI) / 3 - Math.PI / 6;
            const hx = node.x + node.radius * Math.cos(angle);
            const hy = node.y + node.radius * Math.sin(angle);
            k === 0 ? ctx.moveTo(hx, hy) : ctx.lineTo(hx, hy);
          }
          ctx.closePath();
          ctx.fillStyle = `${node.color}22`;
          ctx.fill();
          ctx.strokeStyle = node.color;
          ctx.lineWidth = isHov ? 2.5 : 1.5;
          ctx.stroke();

          // DLL label
          ctx.fillStyle = node.color;
          ctx.font = `bold 9px monospace`;
          ctx.textAlign = 'center';
          ctx.textBaseline = 'middle';
          const shortLabel = node.label.replace('.dll', '').replace('.DLL', '').slice(0, 8);
          ctx.fillText(shortLabel, node.x, node.y);
        } else {
          // Circle
          ctx.beginPath();
          ctx.arc(node.x, node.y, node.radius, 0, Math.PI * 2);
          ctx.fillStyle = `${node.color}1a`;
          ctx.fill();
          ctx.strokeStyle = node.color;
          ctx.lineWidth = isHov ? 2 : 1;
          ctx.stroke();

          if (isHov) {
            ctx.fillStyle = node.color;
            ctx.font = '9px monospace';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'bottom';
            ctx.fillText(node.label.slice(0, 16), node.x, node.y - node.radius - 3);
          }
        }

        // Calls badge
        if (node.calls > 0 && node.kind === 'func') {
          ctx.beginPath();
          ctx.arc(node.x + node.radius - 3, node.y - node.radius + 3, 5, 0, Math.PI * 2);
          ctx.fillStyle = '#2da5d4';
          ctx.fill();
        }
      });
      ctx.restore();
      animRef.current = requestAnimationFrame(draw);
    };

    animRef.current = requestAnimationFrame(draw);
    return () => cancelAnimationFrame(animRef.current);
  }, [nodes, edges, hovered, transform]);

  const onMouseMove = useCallback((e: React.MouseEvent<HTMLCanvasElement>) => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const mx = (e.clientX - rect.left - transform.x - canvas.width / 2 + 350) / transform.scale;
    const my = (e.clientY - rect.top - transform.y - canvas.height / 2 + 280) / transform.scale;
    const hit = nodes.find(n => {
      const dx = n.x - mx; const dy = n.y - my;
      return Math.sqrt(dx * dx + dy * dy) < n.radius + 6;
    });
    setHovered(hit || null);
  }, [nodes, transform]);

  const onWheel = (e: React.WheelEvent) => {
    const delta = e.deltaY > 0 ? 0.88 : 1.12;
    setTransform(t => ({ ...t, scale: Math.max(0.2, Math.min(4, t.scale * delta)) }));
  };

  const onPointerDown = (e: React.PointerEvent) => {
    dragging.current = true;
    last.current = { x: e.clientX, y: e.clientY };
    (e.target as Element).setPointerCapture(e.pointerId);
  };

  const onPointerMove = (e: React.PointerEvent) => {
    if (!dragging.current) return;
    const dx = e.clientX - last.current.x;
    const dy = e.clientY - last.current.y;
    last.current = { x: e.clientX, y: e.clientY };
    setTransform(t => ({ ...t, x: t.x + dx, y: t.y + dy }));
  };

  if (!imports.length) {
    return (
      <div className="flex flex-col items-center justify-center h-full gap-4" style={{ color: 'var(--text-3)' }}>
        <Network className="w-12 h-12 opacity-30" strokeWidth={1} />
        <p className="text-sm font-semibold" style={{ color: 'var(--text-2)' }}>No import data</p>
        <p className="text-xs text-center max-w-xs">Import table will populate after static analysis. The Call Graph maps DLL dependencies and API risk.</p>
      </div>
    );
  }

  return (
    <div className="relative h-full w-full overflow-hidden rounded-xl" style={{ background: 'rgba(6,10,18,0.95)' }}>
      {/* Legend */}
      <div className="absolute top-3 left-3 z-10 flex flex-col gap-1.5">
        <span className="text-[9px] font-mono uppercase tracking-widest" style={{ color: 'var(--text-3)' }}>Risk</span>
        {[
          { label: 'Critical', color: '#d4475c' },
          { label: 'High', color: '#e8913a' },
          { label: 'Medium', color: '#d4954a' },
          { label: 'Low', color: '#2da5d4' },
        ].map(({ label, color }) => (
          <div key={label} className="flex items-center gap-1.5">
            <div className="w-2 h-2 rounded-full" style={{ backgroundColor: color }} />
            <span className="text-[9px] font-mono" style={{ color: 'var(--text-3)' }}>{label}</span>
          </div>
        ))}
      </div>
      <div className="absolute top-3 right-3 z-10 flex gap-1.5">
        {[
          { icon: <ZoomIn className="w-3.5 h-3.5" />, fn: () => setTransform(t => ({ ...t, scale: Math.min(4, t.scale * 1.2) })), title: 'Zoom in' },
          { icon: <ZoomOut className="w-3.5 h-3.5" />, fn: () => setTransform(t => ({ ...t, scale: Math.max(0.2, t.scale / 1.2) })), title: 'Zoom out' },
          { icon: <RotateCcw className="w-3.5 h-3.5" />, fn: () => setTransform({ x: 0, y: 0, scale: 1 }), title: 'Reset' },
        ].map(({ icon, fn, title }) => (
          <button key={title} title={title} onClick={fn}
            className="w-7 h-7 rounded-lg flex items-center justify-center transition-colors"
            style={{ backgroundColor: 'rgba(255,255,255,0.06)', border: '1px solid rgba(255,255,255,0.1)', color: 'var(--text-2)' }}
            onMouseEnter={e => (e.currentTarget.style.backgroundColor = 'rgba(255,255,255,0.1)')}
            onMouseLeave={e => (e.currentTarget.style.backgroundColor = 'rgba(255,255,255,0.06)')}
          >
            {icon}
          </button>
        ))}
      </div>
      <canvas
        ref={canvasRef}
        width={800}
        height={600}
        className="w-full h-full cursor-grab active:cursor-grabbing"
        onMouseMove={onMouseMove}
        onMouseLeave={() => setHovered(null)}
        onWheel={onWheel}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={() => { dragging.current = false; }}
      />
      {/* Hover tooltip */}
      <AnimatePresence>
        {hovered && (
          <motion.div
            initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }}
            className="absolute bottom-4 right-4 z-20 p-3 rounded-xl text-[11px] font-mono"
            style={{ backgroundColor: 'rgba(6,10,26,0.97)', border: '1px solid rgba(80,100,140,0.4)', minWidth: 200, boxShadow: '0 8px 24px rgba(0,0,0,0.5)' }}
          >
            <div className="text-[9px] uppercase tracking-widest mb-1" style={{ color: 'var(--text-3)' }}>
              {hovered.kind === 'dll' ? '📦 Library' : '⚙ Function'}
            </div>
            <div className="font-bold mb-1" style={{ color: hovered.color }}>{hovered.label}</div>
            <div className="flex items-center gap-2">
              <span style={{ color: 'var(--text-3)' }}>Risk Score</span>
              <span className="font-bold" style={{ color: hovered.color }}>{hovered.riskScore}/10</span>
            </div>
            {hovered.calls > 0 && (
              <div className="mt-1" style={{ color: '#2da5d4' }}>● Live syscall observed</div>
            )}
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

/* ════════════════════════════════════════════════
   3. BEHAVIOR TIMELINE
   ════════════════════════════════════════════════ */

type TimelineEvent =
  | { kind: 'syscall'; ts: number; label: string; flagged: boolean; detail: string }
  | { kind: 'network'; ts: number; label: string; blocked: boolean; detail: string }
  | { kind: 'finding'; ts: number; label: string; sev: string; detail: string };

function BehaviorTimeline({ syscalls, networkEvents, findings }: {
  syscalls: SyscallEvent[];
  networkEvents: NetworkEvent[];
  findings: Finding[];
}) {
  const [tooltip, setTooltip] = useState<{ ev: TimelineEvent; x: number; y: number } | null>(null);
  const [hoveredKind, setHoveredKind] = useState<string | null>(null);

  const events: TimelineEvent[] = useMemo(() => {
    const evs: TimelineEvent[] = [
      ...syscalls.map(s => ({ kind: 'syscall' as const, ts: s.ts, label: s.name, flagged: s.flagged, detail: s.args })),
      ...networkEvents.map(n => ({ kind: 'network' as const, ts: n.ts, label: `${n.proto}:${n.dst}`, blocked: n.blocked, detail: `${n.direction} → ${n.dst}` })),
      ...findings.map(f => ({ kind: 'finding' as const, ts: f.offset ?? 0, label: f.title, sev: f.sev, detail: f.detail })),
    ];
    return evs.sort((a, b) => a.ts - b.ts);
  }, [syscalls, networkEvents, findings]);

  const minTs = events.length ? Math.min(...events.map(e => e.ts)) : 0;
  const maxTs = events.length ? Math.max(...events.map(e => e.ts)) : 1;
  const range = Math.max(maxTs - minTs, 1);

  const LANES = [
    { key: 'syscall', label: 'API Calls', icon: <Cpu className="w-3 h-3" />, color: 'var(--accent)' },
    { key: 'network', label: 'Network', icon: <Wifi className="w-3 h-3" />, color: 'var(--warn)' },
    { key: 'finding', label: 'Findings', icon: <AlertTriangle className="w-3 h-3" />, color: 'var(--danger)' },
  ];

  const LANE_H = 72;
  const LEFT_W = 100;
  const SVG_H = LANES.length * LANE_H + 48;


  const evColor = (ev: TimelineEvent): string => {
    if (ev.kind === 'syscall') return ev.flagged ? 'var(--danger)' : 'var(--accent)';
    if (ev.kind === 'network') return ev.blocked ? 'var(--danger)' : 'var(--warn)';
    return ev.sev === 'critical' ? '#d4475c' : ev.sev === 'high' ? '#e8913a' : 'var(--warn)';
  };

  if (!events.length) {
    return (
      <div className="flex flex-col items-center justify-center h-full gap-4" style={{ color: 'var(--text-3)' }}>
        <Clock className="w-12 h-12 opacity-30" strokeWidth={1} />
        <p className="text-sm font-semibold" style={{ color: 'var(--text-2)' }}>No behavioral events yet</p>
        <p className="text-xs text-center max-w-xs">The timeline will populate with syscalls, network events, and findings during Dynamic or Full analysis.</p>
      </div>
    );
  }

  return (
    <div className="relative h-full w-full overflow-auto p-4" style={{ background: 'rgba(6,10,18,0.95)', borderRadius: '12px' }}>
      {/* Summary counts */}
      <div className="flex gap-4 mb-4 shrink-0">
        {LANES.map(lane => {
          const count = events.filter(e => e.kind === lane.key).length;
          const flagged = events.filter(e => e.kind === lane.key && (
            (e.kind === 'syscall' && e.flagged) ||
            (e.kind === 'network' && e.blocked) ||
            e.kind === 'finding'
          )).length;
          return (
            <div key={lane.key}
              className="flex items-center gap-2 px-3 py-1.5 rounded-lg cursor-pointer transition-all"
              style={{
                border: `1px solid ${hoveredKind === lane.key ? lane.color : 'var(--border)'}`,
                backgroundColor: hoveredKind === lane.key ? `${lane.color}11` : 'rgba(11,18,34,0.45)',
              }}
              onMouseEnter={() => setHoveredKind(lane.key)}
              onMouseLeave={() => setHoveredKind(null)}
            >
              <span style={{ color: lane.color }}>{lane.icon}</span>
              <span className="text-[11px] font-semibold" style={{ color: 'var(--text-2)' }}>{lane.label}</span>
              <span className="text-[11px] font-mono font-bold" style={{ color: lane.color }}>{count}</span>
              {flagged > 0 && (
                <span className="text-[9px] font-mono px-1.5 py-0.5 rounded"
                  style={{ backgroundColor: 'rgba(212,71,92,0.15)', color: 'var(--danger)', border: '1px solid rgba(212,71,92,0.2)' }}>
                  {flagged} ⚠
                </span>
              )}
            </div>
          );
        })}
      </div>

      {/* SVG Timeline */}
      <div className="relative" style={{ minWidth: '600px' }}>
        <svg width="100%" height={SVG_H} style={{ overflow: 'visible' }}>
          <defs>
            <linearGradient id="timeline-grad" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="rgba(45,165,212,0)" />
              <stop offset="10%" stopColor="rgba(45,165,212,0.3)" />
              <stop offset="90%" stopColor="rgba(45,165,212,0.3)" />
              <stop offset="100%" stopColor="rgba(45,165,212,0)" />
            </linearGradient>
          </defs>

          {/* Time axis */}
          <line x1={LEFT_W} y1={SVG_H - 24} x2="100%" y2={SVG_H - 24}
            stroke="rgba(80,100,140,0.4)" strokeWidth={1} />
          <rect x={LEFT_W} y={SVG_H - 26} width="85%" height={2} fill="url(#timeline-grad)" />

          {/* Tick marks */}
          {[0, 0.25, 0.5, 0.75, 1].map(pct => {
            const ts = minTs + pct * range;
            return (
              <g key={pct}>
                <line x1={`${LEFT_W + pct * 85}%`} y1={SVG_H - 28} x2={`${LEFT_W + pct * 85}%`} y2={SVG_H - 20}
                  stroke="rgba(80,100,140,0.5)" strokeWidth={1} />
                <text x={`${LEFT_W + pct * 85}%`} y={SVG_H - 8} textAnchor="middle"
                  fontSize={9} fontFamily="monospace" fill="rgba(80,100,140,0.7)">
                  {ts > 1e9 ? new Date(ts * 1000).toTimeString().slice(0, 8) : `+${ts.toFixed(0)}s`}
                </text>
              </g>
            );
          })}

          {/* Lanes */}
          {LANES.map((lane, li) => {
            const y = li * LANE_H + 20;
            const laneEvents = events.filter(e => e.kind === lane.key);
            const isHovered = hoveredKind === lane.key;
            return (
              <g key={lane.key}>
                {/* Lane bg */}
                <rect x={0} y={y} width="100%" height={LANE_H - 8} rx={6}
                  fill={isHovered ? `${lane.color}08` : 'rgba(11,18,34,0.3)'}
                  stroke={isHovered ? `${lane.color}33` : 'rgba(80,100,140,0.1)'} strokeWidth={1} />
                {/* Lane label */}
                <text x={8} y={y + 18} fontSize={10} fontFamily="monospace" fontWeight="700" fill={lane.color}>
                  {lane.label}
                </text>
                <text x={8} y={y + 30} fontSize={8} fontFamily="monospace" fill="rgba(80,100,140,0.6)">
                  {laneEvents.length} events
                </text>

                {/* Events */}
                {laneEvents.map((ev, ei) => {
                  const xPct = ((ev.ts - minTs) / range) * 0.85;
                  const evC = evColor(ev);
                  const isFlag = (ev.kind === 'syscall' && ev.flagged) || (ev.kind === 'network' && ev.blocked) || ev.kind === 'finding';
                  return (
                    <g key={ei}
                      style={{ cursor: 'pointer' }}
                      onMouseEnter={e => {
                        const rect = (e.target as SVGElement).getBoundingClientRect();
                        setTooltip({ ev, x: rect.left, y: rect.top });
                      }}
                      onMouseLeave={() => setTooltip(null)}
                    >
                      <circle
                        cx={`${LEFT_W + xPct * 100}%`}
                        cy={y + LANE_H / 2 - 4}
                        r={isFlag ? 6 : 4}
                        fill={`${evC}33`}
                        stroke={evC}
                        strokeWidth={isFlag ? 2 : 1}
                      />
                      {isFlag && (
                        <text x={`${LEFT_W + xPct * 100}%`} y={y + LANE_H / 2 - 1} textAnchor="middle"
                          fontSize={7} fontFamily="monospace" fill={evC} fontWeight="900">!</text>
                      )}
                    </g>
                  );
                })}
              </g>
            );
          })}
        </svg>
      </div>

      {/* Tooltip */}
      <AnimatePresence>
        {tooltip && (
          <motion.div
            initial={{ opacity: 0, y: 4 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0 }}
            className="fixed z-50 p-3 rounded-xl text-[11px] font-mono pointer-events-none"
            style={{
              left: tooltip.x + 12, top: tooltip.y - 60,
              backgroundColor: 'rgba(6,10,26,0.97)',
              border: '1px solid rgba(80,100,140,0.4)',
              boxShadow: '0 8px 24px rgba(0,0,0,0.5)',
              maxWidth: 280,
            }}
          >
            <div className="text-[9px] uppercase tracking-widest mb-1" style={{ color: 'var(--text-3)' }}>
              {tooltip.ev.kind}
            </div>
            <div className="font-bold" style={{ color: evColor(tooltip.ev) }}>{tooltip.ev.label}</div>
            <div className="mt-1 break-all" style={{ color: 'var(--text-2)', fontSize: '10px' }}>{tooltip.ev.detail}</div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}



/* ════════════════════════════════════════════════
   4. LLM INSIGHT PANEL
   ════════════════════════════════════════════════ */



function buildPrompt(state: AnalysisState): string {
  const findings = state.findings.map(f => `[${f.sev.toUpperCase()}] ${f.title}: ${f.detail}`).join('\n');
  const imports = state.imports.slice(0, 30).map(i => `${i.dll}!${i.function} (risk=${i.risk_score}/10)`).join(', ');
  const syscalls = state.syscalls.slice(0, 20).map(s => `${s.name}(${s.args}) → ${s.ret}${s.flagged ? ' [FLAGGED]' : ''}`).join('\n');
  const network = state.networkEvents.slice(0, 10).map(n => `${n.direction} ${n.proto} → ${n.dst}${n.blocked ? ' [BLOCKED]' : ''}`).join('\n');
  const threat = state.threatIntel.map(t => `${t.source}: ${t.verdict} (${t.detection_ratio})${t.malware_family ? ` — ${t.malware_family}` : ''}`).join('\n');

  return `You are a malware analyst. Analyze this binary's behavior and provide a structured security assessment.

THREAT INTELLIGENCE:
${threat || 'No threat intel available'}

HEURISTIC FINDINGS:
${findings || 'None'}

IMPORTS (top 30):
${imports || 'None'}

SYSCALL TRACE (first 20):
${syscalls || 'None'}

NETWORK EVENTS:
${network || 'None'}

Please provide:
1. **Executive Summary** (2-3 sentences, overall threat assessment)
2. **Threat Classification** (malware family type if identifiable)
3. **MITRE ATT&CK Techniques** (list relevant technique IDs and names)
4. **Key Indicators of Compromise (IOCs)**
5. **Recommended Actions** (3-5 specific remediation steps)

Be concise and technical. Format in markdown.`;
}

async function callLlm(prompt: string, settings: LlmSettings, onChunk: (chunk: string) => void): Promise<void> {
  if (settings.provider === 'gemini') {
    const apiKey = settings.apiKey;
    if (!apiKey) throw new Error('Gemini API key not configured. Set it in the System tab → LLM Settings.');
    const model = settings.model || 'gemini-2.0-flash';
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${model}:streamGenerateContent?key=${apiKey}&alt=sse`;
    const resp = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ contents: [{ role: 'user', parts: [{ text: prompt }] }] }),
    });
    if (!resp.ok) throw new Error(`Gemini API error: ${resp.status} ${await resp.text()}`);
    const reader = resp.body?.getReader();
    if (!reader) throw new Error('No response body');
    const decoder = new TextDecoder();
    let buffer = '';
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop() || '';
      for (const line of lines) {
        if (line.startsWith('data: ')) {
          const data = line.slice(6).trim();
          if (data === '[DONE]') return;
          try {
            const json = JSON.parse(data);
            const text = json?.candidates?.[0]?.content?.parts?.[0]?.text;
            if (text) onChunk(text);
          } catch { /* ignore parse errors */ }
        }
      }
    }
  } else if (settings.provider === 'ollama') {
    const endpoint = settings.endpoint || 'http://localhost:11434';
    const model = settings.model || 'llama3.2';
    const resp = await fetch(`${endpoint}/api/generate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ model, prompt, stream: true }),
    });
    if (!resp.ok) throw new Error(`Ollama error: ${resp.status}. Make sure Ollama is running on ${endpoint}`);
    const reader = resp.body?.getReader();
    if (!reader) throw new Error('No response body');
    const decoder = new TextDecoder();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const lines = decoder.decode(value).split('\n').filter(Boolean);
      for (const line of lines) {
        try {
          const json = JSON.parse(line);
          if (json.response) onChunk(json.response);
        } catch { /* ignore */ }
      }
    }
  } else {
    // Custom endpoint
    const resp = await fetch(settings.endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...(settings.apiKey ? { 'Authorization': `Bearer ${settings.apiKey}` } : {}) },
      body: JSON.stringify({ model: settings.model, messages: [{ role: 'user', content: prompt }], stream: true }),
    });
    if (!resp.ok) throw new Error(`API error: ${resp.status}`);
    const reader = resp.body?.getReader();
    if (!reader) throw new Error('No response body');
    const decoder = new TextDecoder();
    let buffer = '';
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop() || '';
      for (const line of lines) {
        if (line.startsWith('data: ')) {
          const data = line.slice(6).trim();
          if (data === '[DONE]') return;
          try {
            const json = JSON.parse(data);
            const text = json?.choices?.[0]?.delta?.content;
            if (text) onChunk(text);
          } catch { /* ignore */ }
        }
      }
    }
  }
}

// Simple markdown renderer
function MarkdownContent({ text }: { text: string }) {
  const lines = text.split('\n');
  return (
    <div className="space-y-1.5 text-[12px] leading-relaxed" style={{ color: 'var(--text-2)' }}>
      {lines.map((line, i) => {
        if (line.startsWith('## ')) {
          return <h3 key={i} className="text-sm font-bold mt-3 mb-1" style={{ color: 'var(--text-1)' }}>{line.slice(3)}</h3>;
        }
        if (line.startsWith('**') && line.endsWith('**')) {
          return <p key={i} className="font-bold" style={{ color: 'var(--text-1)' }}>{line.slice(2, -2)}</p>;
        }
        if (line.startsWith('- ') || line.startsWith('* ')) {
          return (
            <div key={i} className="flex gap-2 pl-2">
              <ChevronRight className="w-3 h-3 shrink-0 mt-0.5" style={{ color: 'var(--accent)' }} />
              <span dangerouslySetInnerHTML={{
                __html: line.slice(2).replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
              }} />
            </div>
          );
        }
        if (line.startsWith('1. ') || /^\d+\. /.test(line)) {
          return <div key={i} className="pl-2" dangerouslySetInnerHTML={{ __html: line.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>') }} />;
        }
        if (line.startsWith('`') && line.endsWith('`')) {
          return <code key={i} className="block px-2 py-1 rounded text-[11px]"
            style={{ backgroundColor: 'rgba(45,165,212,0.08)', color: 'var(--accent)', border: '1px solid rgba(45,165,212,0.15)', fontFamily: 'monospace' }}>
            {line.slice(1, -1)}
          </code>;
        }
        if (!line.trim()) return <div key={i} className="h-1" />;
        return <p key={i} dangerouslySetInnerHTML={{ __html: line.replace(/\*\*(.*?)\*\*/g, '<strong style="color:var(--text-1)">$1</strong>').replace(/`(.*?)`/g, '<code style="color:var(--accent);background:rgba(45,165,212,0.08);padding:1px 4px;border-radius:3px;font-family:monospace">$1</code>') }} />;
      })}
    </div>
  );
}

function LlmInsightPanel({ state }: { state: AnalysisState }) {
  const [response, setResponse] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [settings, setSettings] = useState<LlmSettings>(() => {
    try {
      return JSON.parse(localStorage.getItem('alastor_llm_settings') || '{}');
    } catch { return { provider: 'gemini', apiKey: '', endpoint: '', model: '' }; }
  });
  const [showConfig, setShowConfig] = useState(false);

  const hasData = state.findings.length > 0 || state.imports.length > 0 || state.syscalls.length > 0;

  const analyze = async () => {
    setLoading(true);
    setError(null);
    setResponse('');
    try {
      const prompt = buildPrompt(state);
      await callLlm(prompt, settings, chunk => setResponse(prev => prev + chunk));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  };

  const saveSettings = (s: LlmSettings) => {
    setSettings(s);
    localStorage.setItem('alastor_llm_settings', JSON.stringify(s));
    setShowConfig(false);
  };

  const copyResponse = async () => {
    await navigator.clipboard.writeText(response);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="flex flex-col h-full overflow-hidden" style={{ background: 'rgba(6,10,18,0.95)', borderRadius: '12px' }}>
      {/* Header */}
      <div className="flex items-center justify-between px-5 py-4 shrink-0" style={{ borderBottom: '1px solid var(--border)' }}>
        <div className="flex items-center gap-3">
          <div className="w-8 h-8 rounded-lg flex items-center justify-center"
            style={{ backgroundColor: 'rgba(168,85,247,0.12)', border: '1px solid rgba(168,85,247,0.25)' }}>
            <Brain className="w-4 h-4" style={{ color: '#a855f7' }} strokeWidth={1.5} />
          </div>
          <div>
            <p className="text-[11px] font-bold uppercase tracking-widest" style={{ color: 'var(--text-2)' }}>LLM Analysis</p>
            <p className="text-[10px] font-mono" style={{ color: 'var(--text-3)' }}>
              {settings.provider === 'gemini' ? 'Gemini API' : settings.provider === 'ollama' ? 'Ollama (Local)' : 'Custom Endpoint'}
              {' · '}{settings.model || (settings.provider === 'gemini' ? 'gemini-2.0-flash' : settings.provider === 'ollama' ? 'llama3.2' : 'default')}
            </p>
          </div>
        </div>
        <div className="flex gap-2">
          {response && (
            <button onClick={copyResponse}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-[11px] font-semibold transition-all"
              style={{ border: '1px solid var(--border)', color: copied ? 'var(--ok)' : 'var(--text-3)', backgroundColor: 'rgba(11,18,34,0.5)' }}>
              {copied ? <CheckCheck className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? 'Copied' : 'Copy'}
            </button>
          )}
          <button onClick={() => setShowConfig(!showConfig)}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-[11px] font-semibold transition-all"
            style={{ border: '1px solid var(--border)', color: 'var(--text-3)', backgroundColor: showConfig ? 'rgba(45,165,212,0.08)' : 'rgba(11,18,34,0.5)' }}>
            ⚙ Config
          </button>
        </div>
      </div>

      {/* Config panel */}
      <AnimatePresence>
        {showConfig && (
          <motion.div initial={{ height: 0, opacity: 0 }} animate={{ height: 'auto', opacity: 1 }} exit={{ height: 0, opacity: 0 }}
            className="overflow-hidden shrink-0">
            <LlmConfigForm settings={settings} onSave={saveSettings} />
          </motion.div>
        )}
      </AnimatePresence>

      {/* Body */}
      <div className="flex-1 overflow-y-auto p-5">
        {!hasData && !response && (
          <div className="flex flex-col items-center justify-center h-full gap-4 text-center">
            <Sparkles className="w-12 h-12 opacity-30" style={{ color: '#a855f7' }} strokeWidth={1} />
            <p className="text-sm font-semibold" style={{ color: 'var(--text-2)' }}>Run an analysis first</p>
            <p className="text-xs max-w-xs" style={{ color: 'var(--text-3)' }}>
              LLM Insight synthesizes findings, imports, syscalls, and threat intel into a structured threat assessment.
            </p>
          </div>
        )}

        {hasData && !response && !loading && !error && (
          <div className="flex flex-col items-center justify-center h-full gap-6">
            <div className="w-16 h-16 rounded-2xl flex items-center justify-center"
              style={{ backgroundColor: 'rgba(168,85,247,0.1)', border: '1px solid rgba(168,85,247,0.2)' }}>
              <Brain className="w-8 h-8" style={{ color: '#a855f7' }} strokeWidth={1} />
            </div>
            <div className="text-center">
              <p className="text-base font-bold mb-1" style={{ color: 'var(--text-1)' }}>Ready to analyze</p>
              <p className="text-xs max-w-xs" style={{ color: 'var(--text-3)' }}>
                {state.findings.length} findings · {state.imports.length} imports · {state.syscalls.length} API calls · {state.threatIntel.length} threat intel results
              </p>
            </div>
            <motion.button
              onClick={analyze}
              whileHover={{ scale: 1.03 }} whileTap={{ scale: 0.97 }}
              className="flex items-center gap-2.5 px-6 py-3 rounded-xl font-bold text-sm tracking-wider transition-all"
              style={{
                background: 'linear-gradient(135deg, rgba(168,85,247,0.3), rgba(45,165,212,0.2))',
                border: '1px solid rgba(168,85,247,0.35)',
                color: '#c084fc',
                boxShadow: '0 0 24px rgba(168,85,247,0.15)',
              }}>
              <Sparkles className="w-4 h-4" />
              Analyze with AI
            </motion.button>
          </div>
        )}

        {loading && (
          <div className="space-y-1.5">
            {response && <MarkdownContent text={response} />}
            <div className="flex items-center gap-2 mt-3" style={{ color: '#a855f7' }}>
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
              <span className="text-[11px] font-mono">Generating analysis…</span>
            </div>
          </div>
        )}

        {!loading && response && <MarkdownContent text={response} />}

        {error && (
          <div className="p-4 rounded-xl" style={{ backgroundColor: 'rgba(212,71,92,0.08)', border: '1px solid rgba(212,71,92,0.2)' }}>
            <p className="text-sm font-bold mb-1" style={{ color: 'var(--danger)' }}>Analysis failed</p>
            <p className="text-[11px] font-mono" style={{ color: 'var(--text-3)' }}>{error}</p>
            <button onClick={analyze} className="mt-3 text-[11px] font-semibold" style={{ color: 'var(--accent)' }}>
              ↺ Retry
            </button>
          </div>
        )}
      </div>

      {/* Footer */}
      {(hasData && !loading) && (
        <div className="shrink-0 px-5 py-3" style={{ borderTop: '1px solid var(--border)' }}>
          <button onClick={analyze}
            className="flex items-center gap-2 text-[11px] font-semibold transition-colors"
            style={{ color: response ? 'var(--text-3)' : '#a855f7' }}
            onMouseEnter={e => (e.currentTarget.style.color = '#a855f7')}
            onMouseLeave={e => (e.currentTarget.style.color = response ? 'var(--text-3)' : '#a855f7')}>
            <Sparkles className="w-3.5 h-3.5" />
            {response ? 'Re-analyze' : 'Analyze with AI'}
          </button>
        </div>
      )}
    </div>
  );
}

function LlmConfigForm({ settings, onSave }: { settings: LlmSettings; onSave: (s: LlmSettings) => void }) {
  const [local, setLocal] = useState(settings);

  const PROVIDERS = [
    { value: 'gemini', label: 'Gemini API (Cloud)', placeholder_endpoint: '', placeholder_model: 'gemini-2.0-flash' },
    { value: 'ollama', label: 'Ollama (Local)', placeholder_endpoint: 'http://localhost:11434', placeholder_model: 'llama3.2' },
    { value: 'custom', label: 'Custom Endpoint', placeholder_endpoint: 'https://api.openai.com/v1', placeholder_model: 'gpt-4o-mini' },
  ] as const;

  const cur = PROVIDERS.find(p => p.value === local.provider) ?? PROVIDERS[0];

  return (
    <div className="px-5 py-4 space-y-3" style={{ borderBottom: '1px solid var(--border)', backgroundColor: 'rgba(11,18,34,0.6)' }}>
      <p className="text-[10px] uppercase tracking-widest font-semibold" style={{ color: 'var(--text-3)' }}>LLM Configuration</p>
      <div className="grid grid-cols-2 gap-3">
        <ConfigField label="Provider">
          <select
            value={local.provider}
            onChange={e => setLocal(s => ({ ...s, provider: e.target.value as LlmSettings['provider'] }))}
            className="w-full bg-transparent font-mono text-[12px] focus:outline-none"
            style={{ color: 'var(--text-1)' }}>
            {PROVIDERS.map(p => <option key={p.value} value={p.value}>{p.label}</option>)}
          </select>
        </ConfigField>
        <ConfigField label={local.provider === 'gemini' ? 'API Key' : 'API Key (optional)'}>
          <input
            type="password" value={local.apiKey}
            onChange={e => setLocal(s => ({ ...s, apiKey: e.target.value }))}
            placeholder={local.provider === 'gemini' ? 'AIza...' : 'sk-...'}
            className="w-full bg-transparent font-mono text-[12px] focus:outline-none"
            style={{ color: 'var(--text-1)' }} />
        </ConfigField>
        {local.provider !== 'gemini' && (
          <ConfigField label="Endpoint URL">
            <input
              type="text" value={local.endpoint}
              onChange={e => setLocal(s => ({ ...s, endpoint: e.target.value }))}
              placeholder={cur.placeholder_endpoint}
              className="w-full bg-transparent font-mono text-[12px] focus:outline-none"
              style={{ color: 'var(--text-1)' }} />
          </ConfigField>
        )}
        <ConfigField label="Model">
          <input
            type="text" value={local.model}
            onChange={e => setLocal(s => ({ ...s, model: e.target.value }))}
            placeholder={cur.placeholder_model}
            className="w-full bg-transparent font-mono text-[12px] focus:outline-none"
            style={{ color: 'var(--text-1)' }} />
        </ConfigField>
      </div>
      <div className="flex gap-2 pt-1">
        <button onClick={() => onSave(local)}
          className="px-4 py-1.5 rounded-lg text-[11px] font-bold transition-colors"
          style={{ backgroundColor: 'rgba(45,165,212,0.15)', color: 'var(--accent)', border: '1px solid rgba(45,165,212,0.3)' }}>
          Save
        </button>
        <button onClick={() => onSave(settings)}
          className="px-4 py-1.5 rounded-lg text-[11px] font-semibold transition-colors"
          style={{ backgroundColor: 'transparent', color: 'var(--text-3)', border: '1px solid var(--border)' }}>
          Cancel
        </button>
      </div>
    </div>
  );
}

function ConfigField({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label>
      <span className="block text-[10px] font-mono uppercase tracking-widest mb-1.5" style={{ color: 'var(--text-3)' }}>{label}</span>
      <span className="block rounded-lg px-3 py-2" style={{ backgroundColor: 'rgba(6,10,18,0.66)', border: '1px solid var(--border)' }}>
        {children}
      </span>
    </label>
  );
}

/* ════════════════════════════════════════════════
   GRAPH VIEW — main exported component
   ════════════════════════════════════════════════ */

type GraphSubTab = 'CFG' | 'Call Graph' | 'Timeline' | 'AI Insight';

const GRAPH_TABS: { id: GraphSubTab; icon: React.ReactNode; label: string }[] = [
  { id: 'CFG', icon: <GitBranch className="w-3.5 h-3.5" />, label: 'Control Flow' },
  { id: 'Call Graph', icon: <Network className="w-3.5 h-3.5" />, label: 'Call Graph' },
  { id: 'Timeline', icon: <Clock className="w-3.5 h-3.5" />, label: 'Behavior' },
  { id: 'AI Insight', icon: <Sparkles className="w-3.5 h-3.5" />, label: 'AI Insight' },
];

export default function GraphView({ state }: { state: AnalysisState }) {
  const [subTab, setSubTab] = useState<GraphSubTab>('CFG');

  return (
    <div className="h-full flex flex-col gap-3 overflow-hidden">
      {/* Sub-tab bar */}
      <div className="flex items-center gap-1 shrink-0 p-1 rounded-xl self-start"
        style={{ backgroundColor: 'rgba(11,18,34,0.6)', border: '1px solid rgba(80,100,140,0.2)' }}>
        {GRAPH_TABS.map(tab => (
          <button key={tab.id} onClick={() => setSubTab(tab.id)}
            className="relative flex items-center gap-2 px-3 py-1.5 rounded-lg text-[11px] font-semibold tracking-wider transition-colors">
            {subTab === tab.id && (
              <motion.div layoutId="graphSubPill"
                className="absolute inset-0 rounded-lg"
                style={{ backgroundColor: tab.id === 'AI Insight' ? 'rgba(168,85,247,0.2)' : 'var(--accent-dim)', border: `1px solid ${tab.id === 'AI Insight' ? 'rgba(168,85,247,0.35)' : 'rgba(45,165,212,0.22)'}` }}
                transition={{ type: 'spring', stiffness: 400, damping: 32 }}
              />
            )}
            <span className="relative z-10" style={{ color: subTab === tab.id ? (tab.id === 'AI Insight' ? '#c084fc' : 'var(--accent)') : 'var(--text-3)' }}>{tab.icon}</span>
            <span className="relative z-10" style={{ color: subTab === tab.id ? 'var(--text-1)' : 'var(--text-3)' }}>{tab.label}</span>
          </button>
        ))}
      </div>

      {/* Panel */}
      <div className="flex-1 overflow-hidden">
        <AnimatePresence mode="wait">
          {subTab === 'CFG' && (
            <motion.div key="cfg" className="h-full" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.15 }}>
              <CfgGraph disasm={state.disasm} />
            </motion.div>
          )}
          {subTab === 'Call Graph' && (
            <motion.div key="callgraph" className="h-full" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.15 }}>
              <CallGraph imports={state.imports} syscalls={state.syscalls} />
            </motion.div>
          )}
          {subTab === 'Timeline' && (
            <motion.div key="timeline" className="h-full" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.15 }}>
              <BehaviorTimeline syscalls={state.syscalls} networkEvents={state.networkEvents} findings={state.findings} />
            </motion.div>
          )}
          {subTab === 'AI Insight' && (
            <motion.div key="llm" className="h-full" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.15 }}>
              <LlmInsightPanel state={state} />
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    </div>
  );
}
