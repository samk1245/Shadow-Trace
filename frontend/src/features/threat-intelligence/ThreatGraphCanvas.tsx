import { Network, Search } from "lucide-react";
import { Suspense, lazy, useCallback, useMemo, useState } from "react";
import { Badge } from "../../components/ui/Badge";
import { SkeletonCard } from "../../components/ui/MotionPrimitives";
import { cn } from "../../lib/cn";
import type { ThreatGraphNode, ThreatGraphResponse } from "../../types/intelligence";

const ThreatGraph3D = lazy(() => import("./ThreatGraph3D"));

interface ThreatGraphCanvasProps {
  graph: ThreatGraphResponse | null;
  onInspectNode?: (query: string) => void;
}

const NODE_HEX: Record<string, string> = {
  workspace: "#22d3ee",
  module: "#10b981",
  incident: "#f43f5e",
  ioc: "#f59e0b",
};

export function ThreatGraphCanvas({ graph, onInspectNode }: ThreatGraphCanvasProps) {
  const [webglUnavailable, setWebglUnavailable] = useState(false);
  const [viewMode, setViewMode] = useState<"3d" | "2d">("3d");
  const [nodeFilter, setNodeFilter] = useState<"all" | "incident" | "ioc">("all");
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const handleWebglError = useCallback(() => {
    setWebglUnavailable(true);
  }, []);

  const filteredGraph = useMemo<ThreatGraphResponse | null>(() => {
    if (!graph) {
      return null;
    }
    if (nodeFilter === "all") {
      return graph;
    }
    const allowedIds = new Set(
      graph.nodes
        .filter((n) => n.node_type === "workspace" || n.node_type === nodeFilter)
        .map((n) => n.id),
    );
    return {
      nodes: graph.nodes.filter((n) => allowedIds.has(n.id)),
      edges: graph.edges.filter((e) => allowedIds.has(e.source) && allowedIds.has(e.target)),
    };
  }, [graph, nodeFilter]);

  const effectiveMode = webglUnavailable ? "2d" : viewMode;

  const layout2d = useMemo(() => {
    if (!filteredGraph || filteredGraph.nodes.length === 0) {
      return {
        coords: new Map<string, { x: number; y: number }>(),
        nodeById: new Map<string, ThreatGraphNode>(),
      };
    }
    const coords = new Map<string, { x: number; y: number }>();
    const nodeById = new Map<string, ThreatGraphNode>();
    const center = { x: 320, y: 145 };

    const nonWs = filteredGraph.nodes.filter((n) => n.node_type !== "workspace");
    filteredGraph.nodes.forEach((node) => {
      nodeById.set(node.id, node);
      if (node.node_type === "workspace") {
        coords.set(node.id, center);
      }
    });

    nonWs.forEach((node, idx) => {
      const angle = (idx / Math.max(1, nonWs.length)) * Math.PI * 2 - Math.PI / 2;
      const rx = node.node_type === "module" ? 105 : node.node_type === "incident" ? 185 : 255;
      const ry = node.node_type === "module" ? 55 : node.node_type === "incident" ? 90 : 118;
      coords.set(node.id, {
        x: center.x + Math.cos(angle) * rx,
        y: center.y + Math.sin(angle) * ry,
      });
    });

    return { coords, nodeById };
  }, [filteredGraph]);

  const selectedNode = useMemo(() => {
    if (!filteredGraph || filteredGraph.nodes.length === 0) {
      return null;
    }
    return filteredGraph.nodes.find((n) => n.id === selectedNodeId) ?? filteredGraph.nodes[0];
  }, [filteredGraph, selectedNodeId]);

  const connectedNeighbors = useMemo(() => {
    if (!filteredGraph || !selectedNode) {
      return [];
    }
    const items: Array<{ node: ThreatGraphNode; relation: string }> = [];
    for (const edge of filteredGraph.edges) {
      if (edge.source === selectedNode.id) {
        const target = layout2d.nodeById.get(edge.target);
        if (target) {
          items.push({ node: target, relation: edge.relation });
        }
      } else if (edge.target === selectedNode.id) {
        const src = layout2d.nodeById.get(edge.source);
        if (src) {
          items.push({ node: src, relation: edge.relation });
        }
      }
    }
    return items;
  }, [filteredGraph, layout2d.nodeById, selectedNode]);

  if (!filteredGraph || filteredGraph.nodes.length === 0) {
    return (
      <div className="flex h-60 items-center justify-center rounded-xl border border-slate-800/80 bg-[#05070b] text-xs text-slate-400">
        No correlated threat topology nodes recorded yet.
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-2 text-slate-300">
          <Network className="h-4 w-4 text-cyan-300" />
          <span>
            {filteredGraph.nodes.length} entity node(s) · {filteredGraph.edges.length} correlation
            edge(s)
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <div className="inline-flex rounded-lg border border-slate-800 bg-[#05070b] p-0.5 text-[11px]">
            {(["all", "incident", "ioc"] as const).map((f) => (
              <button
                key={f}
                type="button"
                onClick={() => setNodeFilter(f)}
                className={cn(
                  "rounded-md px-2 py-0.5 capitalize transition",
                  nodeFilter === f ? "bg-slate-800 text-slate-100" : "text-slate-400",
                )}
              >
                {f}
              </button>
            ))}
          </div>

          <Badge tone="blue">Workspace</Badge>
          <Badge tone="emerald">Module</Badge>
          <Badge tone="red">Incident</Badge>
          <Badge tone="amber">IOC</Badge>

          {!webglUnavailable ? (
            <div className="ml-1 inline-flex rounded-lg border border-slate-800 bg-[#05070b] p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => setViewMode("3d")}
                className={cn(
                  "rounded-md px-2 py-0.5 font-medium",
                  viewMode === "3d" ? "bg-emerald-500 text-slate-950" : "text-slate-400",
                )}
              >
                3D Orbit
              </button>
              <button
                type="button"
                onClick={() => setViewMode("2d")}
                className={cn(
                  "rounded-md px-2 py-0.5 font-medium",
                  viewMode === "2d" ? "bg-emerald-500 text-slate-950" : "text-slate-400",
                )}
              >
                2D Interactive
              </button>
            </div>
          ) : null}
        </div>
      </div>

      {effectiveMode === "2d" ? (
        <div className="grid gap-3 lg:grid-cols-3">
          <div className="rounded-xl border border-slate-800/80 bg-[#05070b] p-3 lg:col-span-2">
            <svg
              viewBox="0 0 640 290"
              role="img"
              aria-label="Interactive 2D Threat Relationship Topology"
              className="h-[260px] w-full"
            >
              {filteredGraph.edges.map((edge, idx) => {
                const p1 = layout2d.coords.get(edge.source);
                const p2 = layout2d.coords.get(edge.target);
                if (!p1 || !p2) {
                  return null;
                }
                const highlighted =
                  selectedNode &&
                  (edge.source === selectedNode.id || edge.target === selectedNode.id);
                const cx = (p1.x + p2.x) / 2;
                const cy = (p1.y + p2.y) / 2 - 14;
                return (
                  <path
                    key={`${edge.source}-${edge.target}-${idx}`}
                    d={`M ${p1.x} ${p1.y} Q ${cx} ${cy} ${p2.x} ${p2.y}`}
                    fill="none"
                    stroke={highlighted ? "#22d3ee" : "#334155"}
                    strokeWidth={highlighted ? 2 : 1}
                    strokeOpacity={highlighted ? 0.95 : 0.65}
                  />
                );
              })}

              {filteredGraph.nodes.map((node) => {
                const pt = layout2d.coords.get(node.id);
                if (!pt) {
                  return null;
                }
                const isSelected = selectedNode?.id === node.id;
                const radius =
                  node.node_type === "workspace" ? 16 : node.node_type === "incident" ? 12 : 9;
                const fill = NODE_HEX[node.node_type] ?? "#94a3b8";
                return (
                  <g
                    key={node.id}
                    onClick={() => setSelectedNodeId(node.id)}
                    className="cursor-pointer"
                  >
                    {isSelected ? (
                      <circle cx={pt.x} cy={pt.y} r={radius + 6} fill={fill} fillOpacity={0.18} />
                    ) : null}
                    <circle
                      cx={pt.x}
                      cy={pt.y}
                      r={isSelected ? radius + 3 : radius}
                      fill={fill}
                      stroke={isSelected ? "#ffffff" : "#05070b"}
                      strokeWidth={isSelected ? 2 : 1.5}
                    />
                    <text
                      x={pt.x}
                      y={pt.y + radius + 13}
                      textAnchor="middle"
                      fill="#cbd5e1"
                      fontSize="9"
                      fontFamily="monospace"
                    >
                      {node.label.slice(0, 20)}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          <div className="rounded-xl border border-slate-800/80 bg-[#05070b] p-3 text-xs">
            <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
              Selected Node Inspector
            </p>
            {selectedNode ? (
              <div className="mt-2 space-y-2.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge tone="blue">{selectedNode.node_type}</Badge>
                  <Badge tone="neutral">{selectedNode.subtype}</Badge>
                  {selectedNode.risk_score !== null ? (
                    <Badge tone={selectedNode.risk_score >= 65 ? "red" : "amber"}>
                      Risk {selectedNode.risk_score}
                    </Badge>
                  ) : null}
                </div>
                <p className="break-all font-mono text-xs font-semibold text-slate-100">
                  {selectedNode.label}
                </p>

                {onInspectNode && selectedNode.node_type !== "workspace" ? (
                  <button
                    type="button"
                    onClick={() => onInspectNode(selectedNode.label)}
                    className="inline-flex items-center gap-1 rounded-lg border border-sky-500/40 bg-sky-500/10 px-2.5 py-1 text-[11px] font-medium text-sky-300 hover:bg-sky-500/20"
                  >
                    <Search className="h-3 w-3" />
                    <span>Pivot Lookup</span>
                  </button>
                ) : null}

                <div className="border-t border-slate-800/80 pt-2">
                  <p className="text-[10px] uppercase tracking-wider text-slate-500">
                    Connected Entities ({connectedNeighbors.length})
                  </p>
                  <ul className="mt-1.5 max-h-28 space-y-1 overflow-y-auto">
                    {connectedNeighbors.slice(0, 8).map((item, idx) => (
                      <li
                        key={`${item.node.id}-${idx}`}
                        className="flex items-center justify-between gap-2 text-[11px] text-slate-300"
                      >
                        <button
                          type="button"
                          onClick={() => setSelectedNodeId(item.node.id)}
                          className="truncate font-mono text-sky-300 hover:underline"
                        >
                          {item.node.label}
                        </button>
                        <span className="shrink-0 text-[10px] text-slate-500">{item.relation}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            ) : null}
          </div>
        </div>
      ) : (
        <Suspense fallback={<SkeletonCard rows={4} />}>
          <ThreatGraph3D graph={filteredGraph} onWebglError={handleWebglError} />
        </Suspense>
      )}
    </div>
  );
}
