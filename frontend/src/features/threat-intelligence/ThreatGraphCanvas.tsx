import { Network } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import * as THREE from "three";
import { Badge } from "../../components/ui/Badge";
import type { ThreatGraphResponse } from "../../types/intelligence";

interface ThreatGraphCanvasProps {
  graph: ThreatGraphResponse | null;
}

const NODE_COLORS: Record<string, number> = {
  workspace: 0x38bdf8,
  module: 0x10b981,
  incident: 0xf43f5e,
  ioc: 0xf59e0b,
};

export function ThreatGraphCanvas({ graph }: ThreatGraphCanvasProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [webglUnavailable, setWebglUnavailable] = useState(false);

  useEffect(() => {
    const container = containerRef.current;
    if (!container || !graph || graph.nodes.length === 0) {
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
  }, [graph]);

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
        <div className="flex flex-wrap gap-1.5">
          <Badge tone="blue">Workspace</Badge>
          <Badge tone="emerald">Module</Badge>
          <Badge tone="red">Incident</Badge>
          <Badge tone="amber">IOC</Badge>
        </div>
      </div>

      {webglUnavailable ? (
        <div className="rounded-xl border border-slate-800/80 bg-[#06070a] p-4">
          <p className="mb-3 text-xs text-slate-400">
            Interactive 2D topology summary (WebGL disabled in current environment):
          </p>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {graph.nodes.slice(0, 12).map((n) => (
              <div
                key={n.id}
                className="rounded-lg border border-slate-800 bg-[#0d1017] px-3 py-2 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[10px] uppercase text-slate-400">
                    {n.node_type}
                  </span>
                  <Badge tone={n.node_type === "incident" ? "red" : "blue"}>{n.subtype}</Badge>
                </div>
                <p className="mt-1 truncate font-medium text-slate-200">{n.label}</p>
              </div>
            ))}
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
