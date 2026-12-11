import { useEffect, useRef, useState } from 'react';
import { CyberSceneEngine, type HoverReadout } from '../scene/CyberSceneEngine';
import type {
  Selected3DEntity,
  TargetReconReport,
  ThreatBeacon,
  ViewportMode,
} from '../types/security';

interface CyberViewport3DProps {
  beacons: ThreatBeacon[];
  reconReport: TargetReconReport | null;
  viewportMode: ViewportMode;
  autoRotate: boolean;
  resetCounter: number;
  focusCoord: { lat: number; lon: number; seq: number } | null;
  onSelectEntity: (entity: Selected3DEntity | null) => void;
}

export function CyberViewport3D({
  beacons,
  reconReport,
  viewportMode,
  autoRotate,
  resetCounter,
  focusCoord,
  onSelectEntity,
}: CyberViewport3DProps) {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const engineRef = useRef<CyberSceneEngine | null>(null);
  const onSelectRef = useRef(onSelectEntity);
  onSelectRef.current = onSelectEntity;

  const [hover, setHover] = useState<HoverReadout | null>(null);
  const [webglError, setWebglError] = useState(false);

  // Initialize Three.js WebGL engine exactly once in an isolated ref container
  useEffect(() => {
    const el = mountRef.current;
    if (!el) return;

    try {
      const engine = new CyberSceneEngine(el, {
        onSelectEntity: (entity) => onSelectRef.current(entity),
        onHoverEntity: (h) => setHover(h),
        onContextStatus: (lost) => setWebglError(lost),
      });
      engineRef.current = engine;

      return () => {
        engine.dispose();
        engineRef.current = null;
      };
    } catch {
      setWebglError(true);
      return undefined;
    }
  }, []);

  // Sync live data updates without tearing down WebGL
  useEffect(() => {
    const engine = engineRef.current;
    if (!engine) return;
    if (viewportMode === 'globe') {
      engine.updateGlobeData(beacons, reconReport);
    } else {
      engine.updateTopologyData(reconReport);
    }
  }, [beacons, reconReport, viewportMode]);

  useEffect(() => {
    const engine = engineRef.current;
    if (!engine) return;
    engine.setMode(viewportMode, reconReport, beacons);
  }, [viewportMode]);

  useEffect(() => {
    engineRef.current?.setAutoRotate(autoRotate);
  }, [autoRotate]);

  useEffect(() => {
    if (resetCounter > 0) {
      engineRef.current?.resetCamera();
    }
  }, [resetCounter]);

  useEffect(() => {
    if (focusCoord) {
      engineRef.current?.focusLatLon(focusCoord.lat, focusCoord.lon);
    }
  }, [focusCoord]);

  return (
    <div className="relative w-full h-full overflow-hidden bg-[#05070B]">
      {/* Dedicated empty mount node for WebGL canvas */}
      <div ref={mountRef} className="w-full h-full" />

      {/* Graceful fallback if WebGL is unavailable */}
      {webglError && (
        <div className="absolute inset-0 flex items-center justify-center bg-[#05070B] p-8 text-center">
          <div className="max-w-md border border-[#1C2638] bg-[#0B1018] p-6">
            <h2 className="text-lg font-semibold text-[#E6EDF7]">3D WebGL Context Unavailable</h2>
            <p className="mt-2 text-sm text-[#94A3B8]">
              Hardware or software WebGL rendering is paused in this browser. Live reconnaissance,
              Zero-Day streams, and AI playbooks remain fully operational via the top navigation.
            </p>
          </div>
        </div>
      )}

      {/* Semantic DOM hover reticle (no backdrop-filter over WebGL) */}
      {hover && (
        <div
          className="pointer-events-none fixed z-30 border border-[#24324A] bg-[#080C14]/95 px-3 py-2 text-left shadow-lg"
          style={{
            left: Math.min(hover.x + 16, window.innerWidth - 260),
            top: Math.max(hover.y - 54, 72),
          }}
        >
          <div className="flex items-center gap-2">
            <span
              className={`text-xs font-semibold ${
                hover.severity === 'critical'
                  ? 'text-[#F43F5E]'
                  : hover.severity === 'warn'
                    ? 'text-[#F59E0B]'
                    : hover.severity === 'nominal'
                      ? 'text-[#10B981]'
                      : 'text-[#22D3EE]'
              }`}
            >
              {hover.severity === 'critical'
                ? 'ALERT'
                : hover.severity === 'warn'
                  ? 'WARN'
                  : hover.severity === 'nominal'
                    ? 'PASS'
                    : 'NODE'}
            </span>
            <span className="font-mono text-xs font-medium text-[#E6EDF7]">{hover.title}</span>
          </div>
          <p className="mt-0.5 text-[11px] text-[#94A3B8]">{hover.subtitle}</p>
        </div>
      )}
    </div>
  );
}
