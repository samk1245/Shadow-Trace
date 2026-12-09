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
  incident: 0xfb923c,
  ioc: 0xa3e635,
};

export function ThreatGraph3D({ graph, onWebglError }: ThreatGraph3DProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const dragRef = useRef<{
    active: boolean;
    lastX: number;
    lastY: number;
    rotY: number;
    rotX: number;
    velY: number;
  }>({
    active: false,
    lastX: 0,
    lastY: 0,
    rotY: 0,
    rotX: 0.16,
    velY: 0.0026,
  });

  useEffect(() => {
    const container = containerRef.current;
    if (!container || graph.nodes.length === 0) {
      return;
    }

    let renderer: THREE.WebGLRenderer | null = null;
    let animationId = 0;

    try {
      // Probe WebGL support first to fail quietly without noisy WebGLRenderer console errors
      const probeCanvas = document.createElement("canvas");
      const gl = probeCanvas.getContext("webgl2") || probeCanvas.getContext("webgl");
      if (!gl) {
        onWebglError();
        return;
      }

      const width = Math.max(container.clientWidth, 320);
      const height = 300;
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
      renderer.setSize(width, height);
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      container.innerHTML = "";
      container.appendChild(renderer.domElement);

      const scene = new THREE.Scene();
      const camera = new THREE.PerspectiveCamera(44, width / height, 0.1, 100);
      camera.position.set(0, 1.8, 12.6);

      const ambient = new THREE.AmbientLight(0xffffff, 0.95);
      const point = new THREE.PointLight(0x22d3ee, 2.0, 45);
      point.position.set(6, 8, 9);
      const rim = new THREE.PointLight(0x10b981, 1.6, 42);
      rim.position.set(-7, -5, 6);
      const warm = new THREE.PointLight(0xfb923c, 1.1, 35);
      warm.position.set(0, -6, -8);
      scene.add(ambient, point, rim, warm);

      const group = new THREE.Group();
      scene.add(group);

      // Subtle orbital telemetry rings around workspace hub
      const innerOrbitGeo = new THREE.RingGeometry(2.9, 2.93, 72);
      const innerOrbitMat = new THREE.MeshBasicMaterial({
        color: 0x22d3ee,
        side: THREE.DoubleSide,
        transparent: true,
        opacity: 0.16,
      });
      const innerOrbit = new THREE.Mesh(innerOrbitGeo, innerOrbitMat);
      innerOrbit.rotation.x = Math.PI / 2;
      group.add(innerOrbit);

      const outerOrbitGeo = new THREE.RingGeometry(5.9, 5.93, 96);
      const outerOrbitMat = new THREE.MeshBasicMaterial({
        color: 0x10b981,
        side: THREE.DoubleSide,
        transparent: true,
        opacity: 0.12,
      });
      const outerOrbit = new THREE.Mesh(outerOrbitGeo, outerOrbitMat);
      outerOrbit.rotation.x = Math.PI / 2;
      group.add(outerOrbit);

      const positions = new Map<string, THREE.Vector3>();
      const animatedNodes: Array<{ mesh: THREE.Mesh; baseY: number; phase: number }> = [];
      const total = graph.nodes.length;

      graph.nodes.forEach((node, idx) => {
        let pos: THREE.Vector3;
        if (node.node_type === "workspace") {
          pos = new THREE.Vector3(0, 0, 0);
        } else {
          const angle = (idx / Math.max(1, total - 1)) * Math.PI * 2;
          const radius =
            node.node_type === "module" ? 2.9 : node.node_type === "incident" ? 4.45 : 5.95;
          const yOffset =
            node.node_type === "incident" ? 1.15 : node.node_type === "ioc" ? -0.85 : 0.2;
          pos = new THREE.Vector3(
            Math.cos(angle) * radius,
            yOffset + Math.sin(angle * 2) * 0.65,
            Math.sin(angle) * radius,
          );
        }
        positions.set(node.id, pos);

        const size =
          node.node_type === "workspace" ? 0.56 : node.node_type === "incident" ? 0.42 : 0.28;
        const geo = new THREE.SphereGeometry(size, 22, 22);
        const color = NODE_COLORS[node.node_type] ?? 0x94a3b8;
        const mat = new THREE.MeshStandardMaterial({
          color,
          emissive: color,
          emissiveIntensity: node.node_type === "incident" ? 0.45 : 0.3,
          roughness: 0.25,
          metalness: 0.22,
        });
        const mesh = new THREE.Mesh(geo, mat);
        mesh.position.copy(pos);
        group.add(mesh);
        if (node.node_type !== "workspace") {
          animatedNodes.push({ mesh, baseY: pos.y, phase: idx * 0.7 });
        }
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

      let elapsed = 0;
      const animate = () => {
        animationId = window.requestAnimationFrame(animate);
        if (document.hidden) {
          return;
        }
        elapsed += 0.016;
        if (!dragRef.current.active) {
          dragRef.current.rotY += dragRef.current.velY;
          dragRef.current.velY += (0.0026 - dragRef.current.velY) * 0.04;
        }
        group.rotation.y = dragRef.current.rotY;
        group.rotation.x = dragRef.current.rotX;

        for (const item of animatedNodes) {
          item.mesh.position.y = item.baseY + Math.sin(elapsed + item.phase) * 0.08;
        }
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
        dragRef.current.velY = dx * 0.003;
        dragRef.current.rotX = Math.max(-0.6, Math.min(0.6, dragRef.current.rotX + dy * 0.006));
      }}
      onPointerUp={() => {
        dragRef.current.active = false;
      }}
      onPointerLeave={() => {
        dragRef.current.active = false;
      }}
      title="Drag to orbit 3D threat topology"
      className="h-[300px] w-full cursor-grab overflow-hidden rounded-lg border border-slate-800/80 bg-[#05070b] active:cursor-grabbing"
    />
  );
}
export default ThreatGraph3D;
