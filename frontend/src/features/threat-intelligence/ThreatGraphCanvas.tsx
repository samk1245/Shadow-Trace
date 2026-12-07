import { Network, Search } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import * as THREE from "three";
import { Badge } from "../../components/ui/Badge";
import { cn } from "../../lib/cn";
import type { ThreatGraphNode, ThreatGraphResponse } from "../../types/intelligence";

interface ThreatGraphCanvasProps {
  graph: ThreatGraphResponse | null;
  onInspectNode?: (query: string) => void;
}

const NODE_COLORS: Record<string, number> = {
  workspace: 0x38bdf8,
  module: 0x10b981,
  incident: 0xf43f5e,
  ioc: 0xf59e0b,
};

const NODE_HEX: Record<string, string> = {
  workspace: "#38bdf8",
  module: "#10b981",
  incident: "#f43f5e",
  ioc: "#f59e0b",
};

export function ThreatGraphCanvas({ graph, onInspectNode }: ThreatGraphCanvasProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [webglUnavailable, setWebglUnavailable] = useState(false);
  const [viewMode, setViewMode] = useState<"3d" | "2d">("3d");
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const effectiveMode = webglUnavailable ? "2d" : viewMode;

  useEffect(() => {
    const container = containerRef.current;
    if (effectiveMode !== "3d" || !container || !graph || graph.nodes.length === 0) {
      return;
    }

    let renderer: THREE.WebGLRenderer | null = null;
    let animationId = 0;

    try {
      const width = Math.max(container.clientWidth, 320);
      const height = 280;
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
      renderer.setSize(width, height);
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      container.innerHTML = "";
      container.appendChild(renderer.domElement);

      const scene = new THREE.Scene();
      const camera = new THREE.PerspectiveCamera(48, width / height, 0.1, 100);
      camera.position.set(0, 1.8, 12);

      const ambient = new THREE.AmbientLight(0xffffff, 0.85);
      const point = new THREE.PointLight(0x38bdf8, 1.5, 40);
      point.position.set(5, 8, 8);
      scene.add(ambient, point);

      const group = new THREE.Group();
      scene.add(group);

      const positions = new Map<string, THREE.Vector3>();
      const total = graph.nodes.length;
      graph.nodes.forEach((node, idx) => {
        let pos: THREE.Vector3;
        if (node.node_type === "workspace") {
          pos = new THREE.Vector3(0, 0, 0);
        } else {
          const angle = (idx / Math.max(1, total - 1)) * Math.PI * 2;
          const radius =
            node.node_type === "module" ? 2.8 : node.node_type === "incident" ? 4.4 : 6.0;
          const yOffset =
            node.node_type === "incident" ? 1.1 : node.node_type === "ioc" ? -0.9 : 0.2;
          pos = new THREE.Vector3(
            Math.cos(angle) * radius,
            yOffset + Math.sin(angle * 2) * 0.6,
            Math.sin(angle) * radius,
          );
        }
        positions.set(node.id, pos);

        const size =
          node.node_type === "workspace" ? 0.55 : node.node_type === "incident" ? 0.42 : 0.28;
        const geo = new THREE.SphereGeometry(size, 18, 18);
        const mat = new THREE.MeshStandardMaterial({
          color: NODE_COLORS[node.node_type] ?? 0x94a3b8,
          emissive: NODE_COLORS[node.node_type] ?? 0x0f172a,
          emissiveIntensity: 0.25,
          roughness: 0.35,
        });
        const mesh = new THREE.Mesh(geo, mat);
        mesh.position.copy(pos);
        group.add(mesh);
      });

      const lineMat = new THREE.LineBasicMaterial({
        color: 0x334155,
        transparent: true,
        opacity: 0.75,
      });
      for (const edge of graph.edges) {
        const p1 = positions.get(edge.source);
        const p2 = positions.get(edge.target);
        if (p1 && p2) {
          const lineGeo = new THREE.BufferGeometry().setFromPoints([p1, p2]);
          group.add(new THREE.Line(lineGeo, lineMat));
        }
      }

      const animate = () => {
        animationId = window.requestAnimationFrame(animate);
        group.rotation.y += 0.0035;
        renderer?.render(scene, camera);
      };
      animate();
      setWebglUnavailable(false);

      const handleResize = () => {
        if (!container || !renderer) {
          return;
        }
        const nextW = Math.max(container.clientWidth, 320);
        camera.aspect = nextW / height;
        camera.updateProjectionMatrix();
        renderer.setSize(nextW, height);
      };
      window.addEventListener("resize", handleResize);

      return () => {
        window.removeEventListener("resize", handleResize);
        window.cancelAnimationFrame(animationId);
        renderer?.dispose();
        container.innerHTML = "";
      };
    } catch {
      setWebglUnavailable(true);
      return () => {
        if (animationId) {
          window.cancelAnimationFrame(animationId);
        }
        renderer?.dispose();
      };
    }
  }, [effectiveMode, graph]);

  const layout2d = useMemo(() => {
    if (!graph || graph.nodes.length === 0) {
      return { coords: new Map<string, { x: number; y: number }>(), nodeById: new Map<string, ThreatGraphNode>() };
    }
    const coords = new Map<string, { x: number; y: number }>();
    const nodeById = new Map<string, ThreatGraphNode>();
    const center = { x: 320, y: 145 };

    const nonWs = graph.nodes.filter((n) => n.node_type !== "workspace");
    graph.nodes.forEach((node) => {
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
  }, [graph]);

  const selectedNode = useMemo(() => {
    if (!graph || graph.nodes.length === 0) {
      return null;
    }
    return graph.nodes.find((n) => n.id === selectedNodeId) ?? graph.nodes[0];
  }, [graph, selectedNodeId]);

  const connectedNeighbors = useMemo(() => {
    if (!graph || !selectedNode) {
      return [];
    }
    const items: Array<{ node: ThreatGraphNode; relation: string }> = [];
    for (const edge of graph.edges) {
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
  }, [graph, layout2d.nodeById, selectedNode]);

  if (!graph || graph.nodes.length === 0) {
    return (
      <div className="flex h-60 items-center justify-center rounded-xl border border-slate-800/80 bg-[#06070a] text-xs text-slate-400">
        No correlated threat topology nodes recorded yet.
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-2 text-slate-300">
          <Network className="h-4 w-4 text-sky-400" />
          <span>
            {graph.nodes.length} entity node(s) · {graph.edges.length} correlation edge(s)
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge tone="blue">Workspace</Badge>
          <Badge tone="emerald">Module</Badge>
          <Badge tone="red">Incident</Badge>
          <Badge tone="amber">IOC</Badge>

          {!webglUnavailable ? (
            <div className="ml-2 inline-flex rounded-lg border border-slate-800 bg-[#06070a] p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => setViewMode("3d")}
                className={cn(
                  "rounded-md px-2 py-0.5 font-medium",
                  viewMode === "3d" ? "bg-emerald-500 text-slate-950" : "text-slate-400",
                )}
              >
                3D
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
          <div className="rounded-xl border border-slate-800/80 bg-[#06070a] p-3 lg:col-span-2">
            <svg
              viewBox="0 0 640 290"
              role="img"
              aria-label="Interactive 2D Threat Relationship Topology"
              className="h-[260px] w-full"
            >
              {graph.edges.map((edge, idx) => {
                const p1 = layout2d.coords.get(edge.source);
                const p2 = layout2d.coords.get(edge.target);
                if (!p1 || !p2) {
                  return null;
                }
                const highlighted =
                  selectedNode && (edge.source === selectedNode.id || edge.target === selectedNode.id);
                return (
                  <line
                    key={`${edge.source}-${edge.target}-${idx}`}
                    x1={p1.x}
                    y1={p1.y}
                    x2={p2.x}
                    y2={p2.y}
                    stroke={highlighted ? "#38bdf8" : "#334155"}
                    strokeWidth={highlighted ? 2 : 1}
                    strokeOpacity={highlighted ? 0.95 : 0.65}
                  />
                );
              })}

              {graph.nodes.map((node) => {
                const pt = layout2d.coords.get(node.id);
                if (!pt) {
                  return null;
                }
                const isSelected = selectedNode?.id === node.id;
                const radius =
                  node.node_type === "workspace" ? 16 : node.node_type === "incident" ? 12 : 9;
                return (
                  <g
                    key={node.id}
                    onClick={() => setSelectedNodeId(node.id)}
                    className="cursor-pointer"
                  >
                    <circle
                      cx={pt.x}
                      cy={pt.y}
                      r={isSelected ? radius + 3 : radius}
                      fill={NODE_HEX[node.node_type] ?? "#94a3b8"}
                      stroke={isSelected ? "#ffffff" : "#0a0c10"}
                      strokeWidth={isSelected ? 2 : 1.5}
                    />
                    <text
                      x={pt.x}
                      y={pt.y + radius + 12}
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

          <div className="rounded-xl border border-slate-800/80 bg-[#06070a] p-3 text-xs">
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
        <div
          ref={containerRef}
          aria-label="3D Threat Relationship Topology"
          className="h-[280px] w-full overflow-hidden rounded-xl border border-slate-800/80 bg-[#06070a]"
        />
      )}
    </div>
  );
}
