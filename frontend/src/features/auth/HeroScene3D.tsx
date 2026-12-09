import { useReducedMotion } from "framer-motion";
import { useEffect, useRef } from "react";
import * as THREE from "three";

export function HeroScene3D() {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const pointerRef = useRef({ x: 0, y: 0 });
  const prefersReduced = useReducedMotion();

  useEffect(() => {
    const container = hostRef.current;
    if (!container || prefersReduced) {
      return;
    }

    let renderer: THREE.WebGLRenderer | null = null;
    let animId = 0;

    try {
      const probe = document.createElement("canvas");
      const gl = probe.getContext("webgl2") || probe.getContext("webgl");
      if (!gl) {
        return;
      }

      const width = Math.max(container.clientWidth, 420);
      const height = Math.max(container.clientHeight, 420);

      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: "low-power" });
      renderer.setSize(width, height);
      renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.75));
      container.innerHTML = "";
      container.appendChild(renderer.domElement);

      const scene = new THREE.Scene();
      const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 100);
      camera.position.set(0, 0, 9.5);

      const root = new THREE.Group();
      root.position.set(1.3, 0.15, 0);
      scene.add(root);

      // Outer wireframe geodesic sphere
      const icoGeo = new THREE.IcosahedronGeometry(2.65, 2);
      const wireGeo = new THREE.WireframeGeometry(icoGeo);
      const wireMat = new THREE.LineBasicMaterial({
        color: 0x10b981,
        transparent: true,
        opacity: 0.16,
      });
      const wireMesh = new THREE.LineSegments(wireGeo, wireMat);
      root.add(wireMesh);

      // Inner crisp cyan orbital ring
      const ringGeo = new THREE.RingGeometry(3.15, 3.175, 96);
      const ringMat = new THREE.MeshBasicMaterial({
        color: 0x22d3ee,
        side: THREE.DoubleSide,
        transparent: true,
        opacity: 0.24,
      });
      const ring = new THREE.Mesh(ringGeo, ringMat);
      ring.rotation.x = Math.PI * 0.37;
      ring.rotation.y = Math.PI * 0.12;
      root.add(ring);

      // Secondary tilted orange signal orbit
      const ring2Geo = new THREE.RingGeometry(3.55, 3.57, 96);
      const ring2Mat = new THREE.MeshBasicMaterial({
        color: 0xfb923c,
        side: THREE.DoubleSide,
        transparent: true,
        opacity: 0.18,
      });
      const ring2 = new THREE.Mesh(ring2Geo, ring2Mat);
      ring2.rotation.x = -Math.PI * 0.29;
      ring2.rotation.y = Math.PI * 0.25;
      root.add(ring2);

      // Floating telemetry constellation nodes on sphere vertices
      const posAttr = icoGeo.getAttribute("position");
      const nodeCount = Math.min(posAttr.count, 90);
      const pts = new Float32Array(nodeCount * 3);
      for (let i = 0; i < nodeCount; i++) {
        pts[i * 3] = posAttr.getX(i) * 1.04;
        pts[i * 3 + 1] = posAttr.getY(i) * 1.04;
        pts[i * 3 + 2] = posAttr.getZ(i) * 1.04;
      }
      const ptGeo = new THREE.BufferGeometry();
      ptGeo.setAttribute("position", new THREE.BufferAttribute(pts, 3));
      const ptMat = new THREE.PointsMaterial({
        color: 0xa3e635,
        size: 0.07,
        transparent: true,
        opacity: 0.72,
      });
      const points = new THREE.Points(ptGeo, ptMat);
      root.add(points);

      const onPointerMove = (e: PointerEvent) => {
        pointerRef.current.x = (e.clientX / window.innerWidth - 0.5) * 0.45;
        pointerRef.current.y = (e.clientY / window.innerHeight - 0.5) * 0.35;
      };
      window.addEventListener("pointermove", onPointerMove, { passive: true });

      const onResize = () => {
        if (!container || !renderer) {
          return;
        }
        const nextW = Math.max(container.clientWidth, 320);
        const nextH = Math.max(container.clientHeight, 320);
        camera.aspect = nextW / nextH;
        camera.updateProjectionMatrix();
        renderer.setSize(nextW, nextH);
      };
      window.addEventListener("resize", onResize);

      let t = 0;
      const animate = () => {
        animId = window.requestAnimationFrame(animate);
        if (document.hidden) {
          return;
        }
        t += 0.0022;
        root.rotation.y += (t * 0.35 + pointerRef.current.x - root.rotation.y) * 0.035;
        root.rotation.x += (pointerRef.current.y - root.rotation.x) * 0.035;
        wireMesh.rotation.y = t;
        points.rotation.y = t;
        ring.rotation.z = t * 0.75;
        ring2.rotation.z = -t * 0.5;
        renderer?.render(scene, camera);
      };
      animate();

      return () => {
        window.removeEventListener("pointermove", onPointerMove);
        window.removeEventListener("resize", onResize);
        window.cancelAnimationFrame(animId);
        icoGeo.dispose();
        wireGeo.dispose();
        wireMat.dispose();
        ringGeo.dispose();
        ringMat.dispose();
        ring2Geo.dispose();
        ring2Mat.dispose();
        ptGeo.dispose();
        ptMat.dispose();
        renderer?.dispose();
        container.innerHTML = "";
      };
    } catch {
      return () => {
        if (animId) {
          window.cancelAnimationFrame(animId);
        }
        renderer?.dispose();
      };
    }
  }, [prefersReduced]);

  return (
    <div
      ref={hostRef}
      aria-hidden="true"
      className="pointer-events-none absolute inset-0 overflow-hidden opacity-70"
    />
  );
}

export default HeroScene3D;
