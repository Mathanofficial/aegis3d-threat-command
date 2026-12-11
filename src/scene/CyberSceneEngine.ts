import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import type {
  Selected3DEntity,
  TargetReconReport,
  ThreatBeacon,
  ViewportMode,
} from '../types/security';
import { createProceduralEarthTextures } from './earthTexture';

export interface HoverReadout {
  x: number;
  y: number;
  title: string;
  subtitle: string;
  severity: 'critical' | 'warn' | 'nominal' | 'info';
}

interface CyberSceneCallbacks {
  onSelectEntity: (entity: Selected3DEntity | null) => void;
  onHoverEntity: (hover: HoverReadout | null) => void;
  onContextStatus: (lost: boolean) => void;
}

interface AnimatedPacket {
  mesh: THREE.Mesh;
  curve: THREE.QuadraticBezierCurve3;
  progress: number;
  speed: number;
}

const GLOBE_RADIUS = 2.85;

// Reusable module-scope math objects (zero GC churn in animation loop)
const _vecA = new THREE.Vector3();
const _vecB = new THREE.Vector3();
const _mid = new THREE.Vector3();
const _up = new THREE.Vector3(0, 1, 0);
const _quat = new THREE.Quaternion();
const _mat4 = new THREE.Matrix4();
const _mouse = new THREE.Vector2();

function latLonToVector3(lat: number, lon: number, radius: number, out = new THREE.Vector3()): THREE.Vector3 {
  const phi = THREE.MathUtils.degToRad(90 - lat);
  const theta = THREE.MathUtils.degToRad(lon + 180);
  out.set(
    -radius * Math.sin(phi) * Math.cos(theta),
    radius * Math.cos(phi),
    radius * Math.sin(phi) * Math.sin(theta),
  );
  return out;
}

function detectSoftwareWebGL(): boolean {
  const probe = document.createElement('canvas');
  const gl = probe.getContext('webgl2');
  if (!gl) return true;
  const ext = gl.getExtension('WEBGL_debug_renderer_info');
  const param = ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER;
  const gpu = String(gl.getParameter(param));
  gl.getExtension('WEBGL_lose_context')?.loseContext();
  return /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu);
}

export class CyberSceneEngine {
  private container: HTMLElement;
  private callbacks: CyberSceneCallbacks;
  private isSoftwareGl: boolean;
  private renderer: THREE.WebGLRenderer;
  private scene: THREE.Scene;
  private camera: THREE.PerspectiveCamera;
  private controls: OrbitControls;
  private clock = new THREE.Clock();
  private raycaster = new THREE.Raycaster();

  private globeGroup = new THREE.Group();
  private globeDynamicGroup = new THREE.Group();
  private topologyGroup = new THREE.Group();
  private topologyDynamicGroup = new THREE.Group();
  private orbitalRingOuter!: THREE.Mesh;
  private orbitalRingInner!: THREE.Mesh;
  private topoCoreGimbalA!: THREE.Mesh;
  private topoCoreGimbalB!: THREE.Mesh;

  private clickables: THREE.Object3D[] = [];
  private animatedPackets: AnimatedPacket[] = [];
  private targetLockRings: Array<{ mesh: THREE.Mesh; phase: number }> = [];
  private topoSpinNodes: Array<{
    group: THREE.Group;
    linkPositions?: Float32Array;
    linkGeo?: THREE.BufferGeometry;
    speed: number;
    radius: number;
    angle: number;
    y: number;
  }> = [];

  private mode: ViewportMode = 'globe';
  private autoRotate = true;
  private frameId = 0;
  private disposed = false;
  private lastHoverRaycast = 0;

  // Smooth camera flight target (cancelled immediately on manual orbit)
  private cameraGoalPos: THREE.Vector3 | null = null;
  private cameraGoalTarget: THREE.Vector3 | null = null;

  // Shared geometries & materials for composite beacons
  private baseGeo = new THREE.CylinderGeometry(0.055, 0.075, 0.03, 6);
  private spireGeo = new THREE.CylinderGeometry(0.012, 0.018, 0.24, 8);
  private headGeo = new THREE.OctahedronGeometry(0.068, 0);
  private proxyGeo = new THREE.SphereGeometry(0.18, 8, 8);
  private packetGeo = new THREE.SphereGeometry(0.032, 8, 8);

  private metalBaseMat = new THREE.MeshStandardMaterial({
    color: 0x334155,
    metalness: 0.88,
    roughness: 0.24,
  });
  private crimsonMat = new THREE.MeshStandardMaterial({
    color: 0xf43f5e,
    emissive: 0xef4444,
    emissiveIntensity: 0.9,
    metalness: 0.25,
    roughness: 0.3,
  });
  private cyanMat = new THREE.MeshStandardMaterial({
    color: 0x22d3ee,
    emissive: 0x06b6d4,
    emissiveIntensity: 0.85,
    metalness: 0.25,
    roughness: 0.28,
  });
  private emeraldMat = new THREE.MeshStandardMaterial({
    color: 0x34d399,
    emissive: 0x10b981,
    emissiveIntensity: 0.8,
    metalness: 0.25,
    roughness: 0.3,
  });
  private amberMat = new THREE.MeshStandardMaterial({
    color: 0xfbbf24,
    emissive: 0xf59e0b,
    emissiveIntensity: 0.8,
    metalness: 0.25,
    roughness: 0.3,
  });
  private proxyMat = new THREE.MeshBasicMaterial({ visible: false });

  private resizeObserver: ResizeObserver;
  private boundPointerMove: (e: PointerEvent) => void;
  private boundPointerClick: (e: MouseEvent) => void;
  private boundContextLost: (e: Event) => void;
  private boundContextRestored: () => void;

  constructor(container: HTMLElement, callbacks: CyberSceneCallbacks) {
    this.container = container;
    this.callbacks = callbacks;
    this.isSoftwareGl = detectSoftwareWebGL();

    const width = Math.max(container.clientWidth, 320);
    const height = Math.max(container.clientHeight, 320);

    this.scene = new THREE.Scene();
    this.scene.background = new THREE.Color(0x05070b);
    this.scene.fog = new THREE.FogExp2(0x05070b, 0.022);

    this.camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 120);
    this.camera.position.set(0.4, 2.4, 8.2);

    this.renderer = new THREE.WebGLRenderer({
      antialias: !this.isSoftwareGl,
      powerPreference: 'high-performance',
    });
    this.renderer.setSize(width, height);
    this.renderer.setPixelRatio(this.isSoftwareGl ? 1 : Math.min(window.devicePixelRatio, 2));
    this.renderer.outputColorSpace = THREE.SRGBColorSpace;
    this.renderer.toneMapping = THREE.ACESFilmicToneMapping;
    this.renderer.toneMappingExposure = 1.15;
    this.renderer.shadowMap.enabled = !this.isSoftwareGl;
    this.renderer.shadowMap.type = THREE.PCFSoftShadowMap;

    this.container.appendChild(this.renderer.domElement);

    // Studio environment reflection for brushed metals and tactical surfaces
    const pmrem = new THREE.PMREMGenerator(this.renderer);
    this.scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
    pmrem.dispose();

    // 3-point warm/cool lighting rig
    const keyLight = new THREE.DirectionalLight(0xfff1dc, 1.55);
    keyLight.position.set(8, 7, 9);
    this.scene.add(keyLight);

    const hemiLight = new THREE.HemisphereLight(0x7dd3fc, 0x090d16, 0.85);
    this.scene.add(hemiLight);

    const rimLight = new THREE.DirectionalLight(0x06b6d4, 1.25);
    rimLight.position.set(-9, 3, -7);
    this.scene.add(rimLight);

    // Orbit controls
    this.controls = new OrbitControls(this.camera, this.renderer.domElement);
    this.controls.enableDamping = !this.isSoftwareGl;
    this.controls.dampingFactor = 0.06;
    this.controls.enablePan = false;
    this.controls.minDistance = 4.2;
    this.controls.maxDistance = 15.5;
    this.controls.rotateSpeed = 0.65;
    this.controls.zoomSpeed = 0.8;
    this.controls.addEventListener('start', () => {
      // Cancel scripted flight immediately so user always owns the camera
      this.cameraGoalPos = null;
      this.cameraGoalTarget = null;
    });

    this.buildStarfield();
    this.buildGlobeBase();
    this.buildTopologyBase();

    this.scene.add(this.globeGroup);
    this.scene.add(this.topologyGroup);
    this.topologyGroup.visible = false;

    if (!this.isSoftwareGl) {
      this.renderer.compile(this.scene, this.camera);
    }

    // Event wiring
    this.boundPointerMove = this.onPointerMove.bind(this);
    this.boundPointerClick = this.onPointerClick.bind(this);
    this.boundContextLost = (e: Event) => {
      e.preventDefault();
      this.callbacks.onContextStatus(true);
    };
    this.boundContextRestored = () => {
      this.callbacks.onContextStatus(false);
    };

    const canvas = this.renderer.domElement;
    canvas.addEventListener('pointermove', this.boundPointerMove);
    canvas.addEventListener('click', this.boundPointerClick);
    canvas.addEventListener('webglcontextlost', this.boundContextLost);
    canvas.addEventListener('webglcontextrestored', this.boundContextRestored);

    this.resizeObserver = new ResizeObserver(() => this.handleResize());
    this.resizeObserver.observe(this.container);

    this.startLoop();
  }

  private buildStarfield(): void {
    const count = 320;
    const starGeo = new THREE.OctahedronGeometry(0.032, 0);
    const starMat = new THREE.MeshBasicMaterial({
      color: 0x64748b,
      transparent: true,
      opacity: 0.55,
    });
    const instanced = new THREE.InstancedMesh(starGeo, starMat, count);
    const color = new THREE.Color();

    for (let i = 0; i < count; i++) {
      const r = 18 + Math.random() * 24;
      const theta = Math.random() * Math.PI * 2;
      const phi = Math.acos(2 * Math.random() - 1);
      _vecA.set(
        r * Math.sin(phi) * Math.cos(theta),
        r * Math.cos(phi),
        r * Math.sin(phi) * Math.sin(theta),
      );
      const s = 0.6 + Math.random() * 1.1;
      _mat4.makeTranslation(_vecA.x, _vecA.y, _vecA.z);
      _mat4.scale(_vecB.set(s, s, s));
      instanced.setMatrixAt(i, _mat4);
      color.setHex(i % 7 === 0 ? 0x22d3ee : i % 13 === 0 ? 0xf43f5e : 0x475569);
      instanced.setColorAt(i, color);
    }
    instanced.instanceMatrix.needsUpdate = true;
    if (instanced.instanceColor) instanced.instanceColor.needsUpdate = true;
    instanced.computeBoundingSphere();
    this.scene.add(instanced);
  }

  private buildGlobeBase(): void {
    const { map, roughnessMap } = createProceduralEarthTextures(
      this.renderer.capabilities.getMaxAnisotropy(),
    );

    const earthGeo = new THREE.SphereGeometry(GLOBE_RADIUS, 64, 48);
    const earthMat = new THREE.MeshStandardMaterial({
      map,
      roughnessMap,
      roughness: 0.78,
      metalness: 0.22,
    });
    const earthMesh = new THREE.Mesh(earthGeo, earthMat);
    this.globeGroup.add(earthMesh);

    // Subtle precision wireframe cage slightly offset above Earth surface
    const wireGeo = new THREE.SphereGeometry(GLOBE_RADIUS + 0.025, 36, 24);
    const wireMat = new THREE.MeshBasicMaterial({
      color: 0x06b6d4,
      wireframe: true,
      transparent: true,
      opacity: 0.045,
      depthWrite: false,
    });
    const wireMesh = new THREE.Mesh(wireGeo, wireMat);
    this.globeGroup.add(wireMesh);

    // Fresnel atmospheric rim glow (custom ShaderMaterial)
    const atmosGeo = new THREE.SphereGeometry(GLOBE_RADIUS * 1.11, 48, 36);
    const atmosMat = new THREE.ShaderMaterial({
      vertexShader: `
        varying vec3 vNormal;
        varying vec3 vViewPosition;
        void main() {
          vNormal = normalize(normalMatrix * normal);
          vec4 mvPosition = modelViewMatrix * vec4(position, 1.0);
          vViewPosition = -mvPosition.xyz;
          gl_Position = projectionMatrix * mvPosition;
        }
      `,
      fragmentShader: `
        varying vec3 vNormal;
        varying vec3 vViewPosition;
        void main() {
          vec3 viewDir = normalize(vViewPosition);
          float rim = pow(1.0 - max(dot(vNormal, viewDir), 0.0), 3.4);
          vec3 glow = vec3(0.04, 0.72, 0.85) * rim * 0.85;
          gl_FragColor = vec4(glow, rim * 0.55);
        }
      `,
      side: THREE.BackSide,
      transparent: true,
      blending: THREE.AdditiveBlending,
      depthWrite: false,
    });
    const atmosMesh = new THREE.Mesh(atmosGeo, atmosMat);
    this.globeGroup.add(atmosMesh);

    // Dual inclined tactical orbital rings
    const ringGeoOuter = new THREE.TorusGeometry(GLOBE_RADIUS + 0.68, 0.012, 8, 128);
    const ringMatOuter = new THREE.MeshStandardMaterial({
      color: 0x06b6d4,
      emissive: 0x0891b2,
      emissiveIntensity: 0.45,
      metalness: 0.85,
      roughness: 0.25,
      transparent: true,
      opacity: 0.55,
    });
    this.orbitalRingOuter = new THREE.Mesh(ringGeoOuter, ringMatOuter);
    this.orbitalRingOuter.rotation.set(Math.PI * 0.42, 0.28, 0);
    this.globeGroup.add(this.orbitalRingOuter);

    const ringGeoInner = new THREE.TorusGeometry(GLOBE_RADIUS + 0.42, 0.008, 8, 128);
    const ringMatInner = new THREE.MeshStandardMaterial({
      color: 0x64748b,
      metalness: 0.9,
      roughness: 0.2,
      transparent: true,
      opacity: 0.42,
    });
    this.orbitalRingInner = new THREE.Mesh(ringGeoInner, ringMatInner);
    this.orbitalRingInner.rotation.set(-Math.PI * 0.36, -0.45, 0.2);
    this.globeGroup.add(this.orbitalRingInner);

    this.globeGroup.add(this.globeDynamicGroup);
  }

  private buildTopologyBase(): void {
    // Composite multi-part central Target Domain Core (hull + armored ribs + emissive crystal + 2 gimbals)
    const coreGroup = new THREE.Group();

    const innerCrystal = new THREE.Mesh(
      new THREE.IcosahedronGeometry(0.62, 1),
      new THREE.MeshStandardMaterial({
        color: 0x22d3ee,
        emissive: 0x06b6d4,
        emissiveIntensity: 0.65,
        metalness: 0.2,
        roughness: 0.25,
        wireframe: false,
      }),
    );
    coreGroup.add(innerCrystal);

    const armorCage = new THREE.Mesh(
      new THREE.IcosahedronGeometry(0.76, 0),
      new THREE.MeshStandardMaterial({
        color: 0x94a3b8,
        metalness: 0.92,
        roughness: 0.18,
        wireframe: true,
      }),
    );
    coreGroup.add(armorCage);

    this.topoCoreGimbalA = new THREE.Mesh(
      new THREE.TorusGeometry(0.98, 0.025, 12, 80),
      new THREE.MeshStandardMaterial({
        color: 0x475569,
        metalness: 0.9,
        roughness: 0.22,
      }),
    );
    coreGroup.add(this.topoCoreGimbalA);

    this.topoCoreGimbalB = new THREE.Mesh(
      new THREE.TorusGeometry(1.14, 0.016, 10, 80),
      new THREE.MeshStandardMaterial({
        color: 0x22d3ee,
        emissive: 0x06b6d4,
        emissiveIntensity: 0.5,
        metalness: 0.8,
        roughness: 0.25,
      }),
    );
    this.topoCoreGimbalB.rotation.x = Math.PI / 2;
    coreGroup.add(this.topoCoreGimbalB);

    this.topologyGroup.add(coreGroup);

    // Three orbital reference tracks (Ring 1: Security Checks, Ring 2: DNS/Infra, Ring 3: CT Subdomains)
    const trackConfigs = [
      { radius: 2.35, color: 0x22d3ee, opacity: 0.35 },
      { radius: 3.9, color: 0x64748b, opacity: 0.28 },
      { radius: 5.5, color: 0x334155, opacity: 0.25 },
    ];
    for (const cfg of trackConfigs) {
      const track = new THREE.Mesh(
        new THREE.TorusGeometry(cfg.radius, 0.012, 8, 128),
        new THREE.MeshBasicMaterial({
          color: cfg.color,
          transparent: true,
          opacity: cfg.opacity,
        }),
      );
      track.rotation.x = Math.PI / 2;
      this.topologyGroup.add(track);
    }

    // Subtle polar grid floor below topology (offset Y = -1.6 so nothing floats awkwardly)
    const polarGrid = new THREE.PolarGridHelper(6.6, 12, 4, 64, 0x162235, 0x0e1726);
    polarGrid.position.y = -1.65;
    this.topologyGroup.add(polarGrid);

    this.topologyGroup.add(this.topologyDynamicGroup);
  }

  private clearGroup(group: THREE.Group): void {
    while (group.children.length > 0) {
      const child = group.children[0];
      group.remove(child);
      child.traverse((obj) => {
        if (obj instanceof THREE.Mesh || obj instanceof THREE.Line) {
          // Only dispose non-shared geometries/materials
          if (
            obj.geometry !== this.baseGeo &&
            obj.geometry !== this.spireGeo &&
            obj.geometry !== this.headGeo &&
            obj.geometry !== this.proxyGeo &&
            obj.geometry !== this.packetGeo
          ) {
            obj.geometry.dispose();
          }
          const mat = obj.material;
          if (
            mat !== this.metalBaseMat &&
            mat !== this.crimsonMat &&
            mat !== this.cyanMat &&
            mat !== this.emeraldMat &&
            mat !== this.amberMat &&
            mat !== this.proxyMat
          ) {
            if (Array.isArray(mat)) mat.forEach((m) => m.dispose());
            else mat.dispose();
          }
        }
      });
    }
  }

  private createCompositeBeacon(
    headMat: THREE.Material,
    scale: number,
    entity: Selected3DEntity,
  ): THREE.Group {
    const beacon = new THREE.Group();

    const base = new THREE.Mesh(this.baseGeo, this.metalBaseMat);
    base.position.y = 0.015;
    beacon.add(base);

    const spire = new THREE.Mesh(this.spireGeo, this.metalBaseMat);
    spire.position.y = 0.14;
    beacon.add(spire);

    const head = new THREE.Mesh(this.headGeo, headMat);
    head.position.y = 0.29;
    beacon.add(head);

    const proxy = new THREE.Mesh(this.proxyGeo, this.proxyMat);
    proxy.position.y = 0.22;
    proxy.userData.entity = entity;
    proxy.userData.beaconRoot = beacon;
    beacon.add(proxy);

    beacon.scale.setScalar(scale);
    return beacon;
  }

  public updateGlobeData(beacons: ThreatBeacon[], recon: TargetReconReport | null): void {
    this.clearGroup(this.globeDynamicGroup);
    this.animatedPackets = [];
    this.targetLockRings = [];

    const globeClickables: THREE.Object3D[] = [];
    const threatPositions: THREE.Vector3[] = [];
    const targetPositions: THREE.Vector3[] = [];

    // 1. Live Threat Actor C2 Beacons (Crimson)
    for (const threat of beacons.slice(0, 36)) {
      const pos = latLonToVector3(threat.lat, threat.lon, GLOBE_RADIUS);
      threatPositions.push(pos.clone());

      const entity: Selected3DEntity = {
        kind: 'threat',
        id: threat.id,
        title: threat.ip,
        subtitle: `${threat.malware} · ${threat.city}, ${threat.country}`,
        severity: 'critical',
        metrics: [
          { label: 'Malware Family', value: threat.malware },
          { label: 'Location', value: `${threat.city}, ${threat.country} (${threat.countryCode})` },
          { label: 'Network / ASN', value: threat.asn || threat.isp },
          { label: 'Port / Status', value: `${threat.port ?? 'N/A'} · ${threat.status}` },
          { label: 'First Seen', value: threat.firstSeen },
          { label: 'Feed Source', value: threat.source },
        ],
        rawThreat: threat,
      };

      const node = this.createCompositeBeacon(this.crimsonMat, 0.92, entity);
      node.position.copy(pos);
      _vecA.copy(pos).normalize();
      _quat.setFromUnitVectors(_up, _vecA);
      node.quaternion.copy(_quat);

      this.globeDynamicGroup.add(node);
      const proxy = node.children[3];
      if (proxy) globeClickables.push(proxy);
    }

    // 2. Scanned Target Live Infrastructure Beacons (Electric Cyan)
    if (recon && recon.geoLocations.length > 0) {
      for (const geo of recon.geoLocations) {
        const pos = latLonToVector3(geo.lat, geo.lon, GLOBE_RADIUS);
        targetPositions.push(pos.clone());

        const entity: Selected3DEntity = {
          kind: 'target-geo',
          id: `target-${geo.ip}`,
          title: recon.domain,
          subtitle: `Live Edge Server · ${geo.city}, ${geo.country}`,
          severity: recon.score >= 80 ? 'nominal' : recon.score >= 56 ? 'warn' : 'critical',
          metrics: [
            { label: 'Resolved IPv4', value: geo.ip },
            { label: 'Security Grade', value: `${recon.grade} (${recon.score}/100)` },
            { label: 'Location', value: `${geo.city}, ${geo.country}` },
            { label: 'ASN / Provider', value: `${geo.asn} · ${geo.isp}` },
            { label: 'TLS Protocol', value: recon.tls.protocol ?? 'Unavailable' },
            { label: 'Subdomains Found', value: String(recon.subdomains.totalDiscovered) },
          ],
        };

        const node = this.createCompositeBeacon(this.cyanMat, 1.32, entity);
        node.position.copy(pos);
        _vecA.copy(pos).normalize();
        _quat.setFromUnitVectors(_up, _vecA);
        node.quaternion.copy(_quat);

        this.globeDynamicGroup.add(node);
        const proxy = node.children[3];
        if (proxy) globeClickables.push(proxy);

        // Expanding radar lock ring tangent to globe surface at target GeoIP
        const lockRingGeo = new THREE.RingGeometry(0.11, 0.145, 32);
        const lockRingMat = new THREE.MeshBasicMaterial({
          color: 0x22d3ee,
          side: THREE.DoubleSide,
          transparent: true,
          opacity: 0.75,
          depthWrite: false,
        });
        const lockRing = new THREE.Mesh(lockRingGeo, lockRingMat);
        lockRing.position.copy(_vecA).multiplyScalar(GLOBE_RADIUS + 0.025);
        lockRing.lookAt(_vecB.copy(_vecA).multiplyScalar(GLOBE_RADIUS + 2));
        this.globeDynamicGroup.add(lockRing);
        this.targetLockRings.push({ mesh: lockRing, phase: Math.random() });
      }
    }

    // 3. Curved 3D Telemetry Arcs + Traveling Packets
    const arcTargets =
      targetPositions.length > 0
        ? targetPositions
        : threatPositions.slice(0, Math.min(4, threatPositions.length));

    const maxArcs = Math.min(14, threatPositions.length);
    for (let i = 0; i < maxArcs; i++) {
      const start = threatPositions[i];
      const end = arcTargets[i % Math.max(1, arcTargets.length)];
      if (!start || !end || start.distanceTo(end) < 0.45) continue;

      const distance = start.distanceTo(end);
      const lift = GLOBE_RADIUS + Math.min(1.65, 0.45 + distance * 0.28);
      const mid = start.clone().add(end).multiplyScalar(0.5).normalize().multiplyScalar(lift);
      const curve = new THREE.QuadraticBezierCurve3(start, mid, end);

      const points = curve.getPoints(36);
      const lineGeo = new THREE.BufferGeometry().setFromPoints(points);
      const isTargetBound = targetPositions.length > 0;
      const lineMat = new THREE.LineBasicMaterial({
        color: isTargetBound ? 0x22d3ee : 0xf43f5e,
        transparent: true,
        opacity: isTargetBound ? 0.52 : 0.34,
      });
      const arcLine = new THREE.Line(lineGeo, lineMat);
      this.globeDynamicGroup.add(arcLine);

      const packet = new THREE.Mesh(
        this.packetGeo,
        isTargetBound ? this.cyanMat : this.crimsonMat,
      );
      this.globeDynamicGroup.add(packet);
      this.animatedPackets.push({
        mesh: packet,
        curve,
        progress: Math.random(),
        speed: 0.16 + Math.random() * 0.16,
      });
    }

    if (this.mode === 'globe') {
      this.clickables = globeClickables;
    }

    // If a new target was scanned while on globe, smoothly focus toward its first live edge server
    if (recon && targetPositions.length > 0 && this.mode === 'globe') {
      this.focusWorldPoint(targetPositions[0], 7.4);
    }
  }

  public updateTopologyData(recon: TargetReconReport | null): void {
    this.clearGroup(this.topologyDynamicGroup);
    this.topoSpinNodes = [];

    const topoClickables: THREE.Object3D[] = [];
    if (!recon) {
      if (this.mode === 'topology') this.clickables = [];
      return;
    }

    // Ring 1 (r = 2.35): Live Security Audit Checks
    const checks = recon.checks;
    checks.forEach((chk, idx) => {
      const angle = (idx / checks.length) * Math.PI * 2;
      const r = 2.35;
      const y = Math.sin(angle * 2) * 0.28;
      const mat =
        chk.status === 'pass'
          ? this.emeraldMat
          : chk.status === 'warn'
            ? this.amberMat
            : this.crimsonMat;

      const entity: Selected3DEntity = {
        kind: 'topology-node',
        id: `check-${chk.id}`,
        title: chk.label,
        subtitle: `${chk.category} Audit · ${chk.status.toUpperCase()}`,
        severity: chk.status === 'pass' ? 'nominal' : chk.status === 'warn' ? 'warn' : 'critical',
        metrics: [
          { label: 'Category', value: chk.category },
          { label: 'Observed Value', value: chk.value },
          { label: 'Weight Earned', value: `${chk.earned} / ${chk.weight} pts` },
          { label: 'Evidence', value: chk.detail },
        ],
      };

      const node = this.createCompositeBeacon(mat, 1.15, entity);
      const nx = Math.cos(angle) * r;
      const nz = Math.sin(angle) * r;
      node.position.set(nx, y, nz);
      this.topologyDynamicGroup.add(node);

      // Live radial laser tether connecting core (0,0,0) to audit control node
      const linkPositions = new Float32Array([0, 0, 0, nx, y + 0.14, nz]);
      const linkGeo = new THREE.BufferGeometry();
      linkGeo.setAttribute('position', new THREE.BufferAttribute(linkPositions, 3));
      const linkColor =
        chk.status === 'pass' ? 0x10b981 : chk.status === 'warn' ? 0xf59e0b : 0xf43f5e;
      const linkLine = new THREE.Line(
        linkGeo,
        new THREE.LineBasicMaterial({
          color: linkColor,
          transparent: true,
          opacity: 0.42,
        }),
      );
      this.topologyDynamicGroup.add(linkLine);

      this.topoSpinNodes.push({
        group: node,
        linkPositions,
        linkGeo,
        speed: 0.14,
        radius: r,
        angle,
        y,
      });

      const proxy = node.children[3];
      if (proxy) topoClickables.push(proxy);
    });

    // Ring 2 (r = 3.9): Live DNS Infrastructure (A, MX, NS)
    const dnsItems: Array<{ label: string; type: string; value: string }> = [
      ...recon.dns.a.slice(0, 4).map((ip) => ({ label: ip, type: 'IPv4 A Record', value: ip })),
      ...recon.dns.mx
        .slice(0, 3)
        .map((m) => ({ label: m.exchange, type: `MX Priority ${m.priority}`, value: m.exchange })),
      ...recon.dns.ns.slice(0, 3).map((ns) => ({ label: ns, type: 'Authoritative NS', value: ns })),
    ];

    dnsItems.forEach((item, idx) => {
      const angle = (idx / Math.max(1, dnsItems.length)) * Math.PI * 2 + 0.4;
      const r = 3.9;
      const y = (idx % 2 === 0 ? 1 : -1) * 0.42;

      const entity: Selected3DEntity = {
        kind: 'topology-node',
        id: `dns-${idx}-${item.label}`,
        title: item.label,
        subtitle: `${item.type} · ${recon.domain}`,
        severity: 'info',
        metrics: [
          { label: 'Record Type', value: item.type },
          { label: 'Value', value: item.value },
          { label: 'Target Domain', value: recon.domain },
          { label: 'SPF Status', value: recon.dns.spf ? 'Present' : 'Missing' },
          { label: 'DMARC Status', value: recon.dns.dmarc ? 'Present' : 'Missing' },
        ],
      };

      const node = this.createCompositeBeacon(this.cyanMat, 1.0, entity);
      node.position.set(Math.cos(angle) * r, y, Math.sin(angle) * r);
      this.topologyDynamicGroup.add(node);
      this.topoSpinNodes.push({ group: node, speed: -0.09, radius: r, angle, y });

      const proxy = node.children[3];
      if (proxy) topoClickables.push(proxy);
    });

    // Ring 3 (r = 5.5): Live Certificate Transparency Subdomains
    const subs = recon.subdomains.items.slice(0, 22);
    subs.forEach((sub, idx) => {
      const angle = (idx / Math.max(1, subs.length)) * Math.PI * 2;
      const r = 5.5;
      const y = Math.cos(angle * 3) * 0.65;

      const entity: Selected3DEntity = {
        kind: 'topology-node',
        id: `sub-${sub}`,
        title: sub,
        subtitle: `Certificate Transparency Subdomain`,
        severity: 'info',
        metrics: [
          { label: 'Hostname', value: sub },
          { label: 'Parent Domain', value: recon.domain },
          { label: 'Discovery Source', value: recon.subdomains.source },
          { label: 'Total Subdomains', value: String(recon.subdomains.totalDiscovered) },
        ],
      };

      const node = this.createCompositeBeacon(this.cyanMat, 0.78, entity);
      node.position.set(Math.cos(angle) * r, y, Math.sin(angle) * r);
      this.topologyDynamicGroup.add(node);
      this.topoSpinNodes.push({ group: node, speed: 0.055, radius: r, angle, y });

      const proxy = node.children[3];
      if (proxy) topoClickables.push(proxy);
    });

    if (this.mode === 'topology') {
      this.clickables = topoClickables;
    }
  }

  public setMode(mode: ViewportMode, recon: TargetReconReport | null, beacons: ThreatBeacon[]): void {
    this.mode = mode;
    this.globeGroup.visible = mode === 'globe';
    this.topologyGroup.visible = mode === 'topology';

    if (mode === 'globe') {
      this.updateGlobeData(beacons, recon);
      this.cameraGoalTarget = new THREE.Vector3(0, 0, 0);
      this.cameraGoalPos = new THREE.Vector3(0.4, 2.4, 8.2);
    } else {
      this.updateTopologyData(recon);
      this.cameraGoalTarget = new THREE.Vector3(0, 0, 0);
      this.cameraGoalPos = new THREE.Vector3(0, 5.4, 9.6);
    }
  }

  public setAutoRotate(enabled: boolean): void {
    this.autoRotate = enabled;
  }

  public resetCamera(): void {
    this.cameraGoalTarget = new THREE.Vector3(0, 0, 0);
    this.cameraGoalPos =
      this.mode === 'globe' ? new THREE.Vector3(0.4, 2.4, 8.2) : new THREE.Vector3(0, 5.4, 9.6);
  }

  public focusLatLon(lat: number, lon: number): void {
    if (this.mode !== 'globe') return;
    const worldPoint = latLonToVector3(lat, lon, GLOBE_RADIUS);
    worldPoint.applyEuler(this.globeGroup.rotation);
    this.focusWorldPoint(worldPoint, 6.4);
  }

  private focusWorldPoint(worldPoint: THREE.Vector3, distance: number): void {
    const dir = worldPoint.clone().normalize();
    this.cameraGoalTarget = new THREE.Vector3(0, 0, 0);
    this.cameraGoalPos = dir.multiplyScalar(distance);
  }

  private updateNormalizedPointer(event: MouseEvent | PointerEvent): void {
    const rect = this.renderer.domElement.getBoundingClientRect();
    _mouse.x = ((event.clientX - rect.left) / rect.width) * 2 - 1;
    _mouse.y = -((event.clientY - rect.top) / rect.height) * 2 + 1;
  }

  private onPointerMove(event: PointerEvent): void {
    const now = performance.now();
    if (now - this.lastHoverRaycast < 45) return;
    this.lastHoverRaycast = now;

    if (this.clickables.length === 0) {
      this.callbacks.onHoverEntity(null);
      return;
    }

    this.updateNormalizedPointer(event);
    this.raycaster.setFromCamera(_mouse, this.camera);
    const hits = this.raycaster.intersectObjects(this.clickables, false);

    if (hits.length > 0) {
      const entity = hits[0].object.userData.entity as Selected3DEntity | undefined;
      if (entity) {
        this.renderer.domElement.style.cursor = 'pointer';
        this.callbacks.onHoverEntity({
          x: event.clientX,
          y: event.clientY,
          title: entity.title,
          subtitle: entity.subtitle,
          severity: entity.severity,
        });
        return;
      }
    }

    this.renderer.domElement.style.cursor = 'grab';
    this.callbacks.onHoverEntity(null);
  }

  private onPointerClick(event: MouseEvent): void {
    if (this.clickables.length === 0) return;

    this.updateNormalizedPointer(event);
    this.raycaster.setFromCamera(_mouse, this.camera);
    const hits = this.raycaster.intersectObjects(this.clickables, false);

    if (hits.length > 0) {
      const hitObj = hits[0].object;
      const entity = hitObj.userData.entity as Selected3DEntity | undefined;
      if (entity) {
        this.callbacks.onSelectEntity(entity);
        hitObj.getWorldPosition(_vecA);
        if (this.mode === 'globe') {
          this.focusWorldPoint(_vecA, 6.2);
        } else {
          this.cameraGoalTarget = _vecA.clone().multiplyScalar(0.35);
          this.cameraGoalPos = _vecA
            .clone()
            .normalize()
            .multiplyScalar(6.5)
            .add(new THREE.Vector3(0, 2.4, 0));
        }
      }
    }
  }

  private handleResize(): void {
    if (this.disposed) return;
    const width = Math.max(this.container.clientWidth, 320);
    const height = Math.max(this.container.clientHeight, 320);
    this.camera.aspect = width / height;
    this.camera.updateProjectionMatrix();
    this.renderer.setSize(width, height);
  }

  private afterDraw(cb: () => void): void {
    const gl = this.renderer.getContext() as WebGL2RenderingContext;
    const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
    gl.flush();
    const poll = () => {
      if (this.disposed) {
        if (sync) gl.deleteSync(sync);
        return;
      }
      const state = sync && gl.getSyncParameter(sync, gl.SYNC_STATUS);
      if (state === gl.UNSIGNALED) {
        this.frameId = window.setTimeout(poll, 5);
      } else {
        if (sync) gl.deleteSync(sync);
        this.frameId = window.setTimeout(cb, 80);
      }
    };
    this.frameId = window.setTimeout(poll, 5);
  }

  private startLoop(): void {
    const tick = () => {
      if (this.disposed) return;
      const dt = Math.min(this.clock.getDelta(), 0.1);

      // Animate active 3D scene elements
      if (this.mode === 'globe') {
        if (this.autoRotate && !this.cameraGoalPos) {
          this.globeGroup.rotation.y += dt * 0.11;
        }
        this.orbitalRingOuter.rotation.z += dt * 0.12;
        this.orbitalRingInner.rotation.z -= dt * 0.16;

        for (const p of this.animatedPackets) {
          p.progress = (p.progress + dt * p.speed) % 1;
          p.curve.getPoint(p.progress, _mid);
          p.mesh.position.copy(_mid);
        }

        for (const ring of this.targetLockRings) {
          ring.phase = (ring.phase + dt * 0.55) % 1;
          const s = 1 + ring.phase * 2.8;
          ring.mesh.scale.setScalar(s);
          const mat = ring.mesh.material as THREE.MeshBasicMaterial;
          mat.opacity = (1 - ring.phase) * 0.72;
        }
      } else {
        this.topoCoreGimbalA.rotation.y += dt * 0.45;
        this.topoCoreGimbalA.rotation.x += dt * 0.22;
        this.topoCoreGimbalB.rotation.z -= dt * 0.35;

        if (this.autoRotate) {
          for (const item of this.topoSpinNodes) {
            item.angle += dt * item.speed;
            const nx = Math.cos(item.angle) * item.radius;
            const nz = Math.sin(item.angle) * item.radius;
            item.group.position.set(nx, item.y, nz);
            if (item.linkPositions && item.linkGeo) {
              item.linkPositions[3] = nx;
              item.linkPositions[4] = item.y + 0.14;
              item.linkPositions[5] = nz;
              (item.linkGeo.attributes.position as THREE.BufferAttribute).needsUpdate = true;
            }
          }
        }
      }

      // Smooth exponential camera flight damping
      if (this.cameraGoalPos && this.cameraGoalTarget) {
        const lambda = 4.2;
        this.camera.position.x = THREE.MathUtils.damp(
          this.camera.position.x,
          this.cameraGoalPos.x,
          lambda,
          dt,
        );
        this.camera.position.y = THREE.MathUtils.damp(
          this.camera.position.y,
          this.cameraGoalPos.y,
          lambda,
          dt,
        );
        this.camera.position.z = THREE.MathUtils.damp(
          this.camera.position.z,
          this.cameraGoalPos.z,
          lambda,
          dt,
        );
        this.controls.target.x = THREE.MathUtils.damp(
          this.controls.target.x,
          this.cameraGoalTarget.x,
          lambda,
          dt,
        );
        this.controls.target.y = THREE.MathUtils.damp(
          this.controls.target.y,
          this.cameraGoalTarget.y,
          lambda,
          dt,
        );
        this.controls.target.z = THREE.MathUtils.damp(
          this.controls.target.z,
          this.cameraGoalTarget.z,
          lambda,
          dt,
        );

        if (this.camera.position.distanceTo(this.cameraGoalPos) < 0.04) {
          this.cameraGoalPos = null;
          this.cameraGoalTarget = null;
        }
      }

      this.controls.update();
      this.renderer.render(this.scene, this.camera);

      if (this.isSoftwareGl) {
        this.afterDraw(tick);
      } else {
        this.frameId = requestAnimationFrame(tick);
      }
    };

    tick();
  }

  public dispose(): void {
    this.disposed = true;
    cancelAnimationFrame(this.frameId);
    clearTimeout(this.frameId);
    this.resizeObserver.disconnect();

    const canvas = this.renderer.domElement;
    canvas.removeEventListener('pointermove', this.boundPointerMove);
    canvas.removeEventListener('click', this.boundPointerClick);
    canvas.removeEventListener('webglcontextlost', this.boundContextLost);
    canvas.removeEventListener('webglcontextrestored', this.boundContextRestored);

    this.clearGroup(this.globeDynamicGroup);
    this.clearGroup(this.topologyDynamicGroup);
    this.controls.dispose();
    this.renderer.dispose();

    if (canvas.parentElement === this.container) {
      this.container.removeChild(canvas);
    }
  }
}
