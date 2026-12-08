import { useEffect, useRef } from "react";
import * as THREE from "three";
import type { ThreatGraphResponse } from "../../types/intelligence";

interface ThreatGraph3DProps {
  graph: ThreatGraphResponse;
  onWebglError: () => void;
}

const NODE_COLORS: Record<string, number> = {
  workspace: 0x22d3ee,
  module: 0x10b981,
  incident: 0xf43f5e,
  ioc: 0xf59e0b,
};

export function ThreatGraph3D({ graph, onWebglError }: ThreatGraph3DProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const dragRef = useRef<{ active: boolean; lastX: number; lastY: number; rotY: number; rotX: number }>({
    active: false,
    lastX: 0,
    lastY: 0,
    rotY: 0,
    rotX: 0.12,
  });

  useEffect(() => {
    const container = containerRef.current;
    if (!container || graph.nodes.length === 0) {
      return;
    }

    let renderer: THREE.WebGLRenderer | null = null;
    let animationId = 0;

    try {
      const width = Math.max(container.clientWidth, 320);
      const height = 290;
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
      renderer.setSize(width, height);
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      container.innerHTML = "";
      container.appendChild(renderer.domElement);

      const scene = new THREE.Scene();
      const camera = new THREE.PerspectiveCamera(46, width / height, 0.1, 100);
      camera.position.set(0, 1.6, 12.2);

      const ambient = new THREE.AmbientLight(0xffffff, 0.9);
      const point = new THREE.PointLight(0x22d3ee, 1.8, 45);
      point.position.set(5, 8, 9);
      const rim = new THREE.PointLight(0x10b981, 1.4, 40);
      rim.position.set(-6, -4, 6);
      scene.add(ambient, point, rim);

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
            node.node_type === "incident" ? 1.15 : node.node_type === "ioc" ? -0.9 : 0.2;
          pos = new THREE.Vector3(
            Math.cos(angle) * radius,
            yOffset + Math.sin(angle * 2) * 0.65,
            Math.sin(angle) * radius,
          );
        }
        positions.set(node.id, pos);

        const size =
          node.node_type === "workspace" ? 0.56 : node.node_type === "incident" ? 0.42 : 0.28;
        const geo = new THREE.SphereGeometry(size, 20, 20);
        const color = NODE_COLORS[node.node_type] ?? 0x94a3b8;
        const mat = new THREE.MeshStandardMaterial({
          color,
          emissive: color,
          emissiveIntensity: 0.32,
          roughness: 0.28,
          metalness: 0.18,
        });
        const mesh = new THREE.Mesh(geo, mat);
        mesh.position.copy(pos);
        group.add(mesh);
      });

      const lineMat = new THREE.LineBasicMaterial({
        color: 0x334155,
        transparent: true,
        opacity: 0.78,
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
        if (!dragRef.current.active) {
          dragRef.current.rotY += 0.0032;
        }
        group.rotation.y = dragRef.current.rotY;
        group.rotation.x = dragRef.current.rotX;
        renderer?.render(scene, camera);
      };
      animate();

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
      onWebglError();
      return () => {
        if (animationId) {
          window.cancelAnimationFrame(animationId);
        }
        renderer?.dispose();
      };
    }
  }, [graph, onWebglError]);

  return (
    <div
      ref={containerRef}
      aria-label="3D Threat Relationship Topology"
      onPointerDown={(e) => {
        dragRef.current.active = true;
        dragRef.current.lastX = e.clientX;
        dragRef.current.lastY = e.clientY;
      }}
      onPointerMove={(e) => {
        if (!dragRef.current.active) {
          return;
        }
        const dx = e.clientX - dragRef.current.lastX;
        const dy = e.clientY - dragRef.current.lastY;
        dragRef.current.lastX = e.clientX;
        dragRef.current.lastY = e.clientY;
        dragRef.current.rotY += dx * 0.008;
        dragRef.current.rotX = Math.max(-0.6, Math.min(0.6, dragRef.current.rotX + dy * 0.006));
      }}
      onPointerUp={() => {
        dragRef.current.active = false;
      }}
      onPointerLeave={() => {
        dragRef.current.active = false;
      }}
      title="Drag to orbit 3D threat topology"
      className="h-[290px] w-full cursor-grab overflow-hidden rounded-xl border border-slate-800/80 bg-[#05070b] active:cursor-grabbing"
    />
  );
}
export default ThreatGraph3D;
