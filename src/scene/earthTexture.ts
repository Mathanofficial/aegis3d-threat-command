import * as THREE from 'three';

// Simplified accurate [lon, lat] continent outlines for 100% procedural high-contrast tactical globe rendering
const LANDMASS_POLYGONS: Array<Array<[number, number]>> = [
  // North America
  [
    [-166, 65], [-152, 70], [-134, 69], [-122, 70], [-105, 68], [-94, 62],
    [-82, 62], [-78, 53], [-64, 58], [-55, 52], [-66, 44], [-71, 41],
    [-76, 35], [-81, 31], [-80, 25], [-83, 29], [-89, 30], [-97, 26],
    [-97, 20], [-88, 21], [-84, 15], [-79, 9], [-83, 8], [-88, 13],
    [-94, 16], [-105, 20], [-110, 25], [-115, 31], [-121, 35], [-124, 42],
    [-125, 49], [-136, 58], [-150, 60], [-162, 56], [-166, 60],
  ],
  // Greenland
  [
    [-52, 60], [-42, 60], [-32, 68], [-20, 74], [-22, 81], [-44, 83],
    [-62, 80], [-68, 76], [-56, 70], [-52, 64],
  ],
  // South America
  [
    [-79, 9], [-74, 11], [-62, 10], [-50, 1], [-35, -6], [-39, -15],
    [-42, -23], [-52, -33], [-62, -40], [-66, -48], [-69, -55], [-74, -52],
    [-73, -40], [-71, -30], [-71, -18], [-81, -5], [-80, 2],
  ],
  // Europe
  [
    [-9, 37], [-9, 43], [-2, 43], [-5, 48], [2, 51], [8, 54], [10, 58],
    [5, 61], [14, 68], [28, 71], [32, 69], [30, 60], [22, 59], [20, 55],
    [14, 54], [28, 46], [28, 41], [23, 38], [16, 40], [12, 44], [6, 43],
    [0, 39], [-5, 36],
  ],
  // UK & Ireland
  [
    [-6, 50], [1, 51], [0, 54], [-2, 58], [-6, 57], [-5, 53],
  ],
  // Africa
  [
    [-17, 15], [-13, 28], [-6, 36], [10, 37], [12, 33], [25, 32], [33, 31],
    [40, 20], [43, 12], [51, 11], [46, 2], [40, -6], [40, -15], [35, -24],
    [28, -33], [19, -35], [15, -26], [12, -16], [9, -4], [10, 4], [2, 6],
    [-8, 5], [-16, 11],
  ],
  // Madagascar
  [
    [44, -25], [47, -25], [50, -15], [49, -12], [44, -18],
  ],
  // Asia
  [
    [27, 41], [36, 42], [42, 41], [50, 40], [54, 46], [62, 55], [68, 68],
    [88, 72], [108, 74], [135, 72], [160, 68], [176, 65], [164, 59],
    [156, 51], [141, 54], [136, 44], [129, 38], [122, 39], [121, 31],
    [118, 24], [109, 20], [109, 12], [103, 10], [100, 14], [103, 2],
    [98, 8], [94, 17], [88, 22], [80, 14], [77, 8], [72, 20], [67, 25],
    [57, 26], [50, 29], [56, 22], [53, 16], [44, 13], [36, 28], [35, 36],
  ],
  // Japan
  [
    [130, 32], [136, 34], [141, 38], [144, 44], [140, 42], [136, 37], [131, 34],
  ],
  // Indonesia / Borneo / Sumatra
  [
    [96, 5], [104, -1], [106, -6], [115, -8], [112, -6], [103, -4], [99, 1],
  ],
  [
    [109, 1], [118, 5], [118, -3], [111, -3],
  ],
  // Australia
  [
    [114, -22], [122, -17], [131, -12], [137, -14], [143, -11], [147, -19],
    [153, -27], [151, -35], [146, -39], [138, -35], [130, -32], [115, -34],
    [113, -27],
  ],
  // New Zealand
  [
    [167, -46], [173, -41], [178, -37], [175, -35], [172, -40], [168, -44],
  ],
];

function lonLatToCanvas(lon: number, lat: number, width: number, height: number): [number, number] {
  const x = ((lon + 180) / 360) * width;
  const y = ((90 - lat) / 180) * height;
  return [x, y];
}

export function createProceduralEarthTextures(maxAnisotropy: number): {
  map: THREE.CanvasTexture;
  roughnessMap: THREE.CanvasTexture;
} {
  const width = 2048;
  const height = 1024;

  // 1. Albedo / Tactical Map Canvas
  const colorCanvas = document.createElement('canvas');
  colorCanvas.width = width;
  colorCanvas.height = height;
  const ctx = colorCanvas.getContext('2d')!;

  // Deep obsidian ocean base
  const bgGrad = ctx.createLinearGradient(0, 0, 0, height);
  bgGrad.addColorStop(0, '#070C14');
  bgGrad.addColorStop(0.5, '#05080F');
  bgGrad.addColorStop(1, '#070C14');
  ctx.fillStyle = bgGrad;
  ctx.fillRect(0, 0, width, height);

  // Subtle tactical ocean lat/lon grid
  ctx.strokeStyle = 'rgba(34, 211, 238, 0.07)';
  ctx.lineWidth = 1;
  for (let lon = -180; lon <= 180; lon += 15) {
    const [x] = lonLatToCanvas(lon, 0, width, height);
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, height);
    ctx.stroke();
  }
  for (let lat = -75; lat <= 75; lat += 15) {
    const [, y] = lonLatToCanvas(0, lat, width, height);
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(width, y);
    ctx.stroke();
  }

  // Equator & Tropics subtle emphasis
  ctx.strokeStyle = 'rgba(34, 211, 238, 0.16)';
  ctx.lineWidth = 1.4;
  const [, eqY] = lonLatToCanvas(0, 0, width, height);
  ctx.beginPath();
  ctx.moveTo(0, eqY);
  ctx.lineTo(width, eqY);
  ctx.stroke();

  // Draw landmasses + dot-matrix interior
  const dotPatternCanvas = document.createElement('canvas');
  dotPatternCanvas.width = 10;
  dotPatternCanvas.height = 10;
  const dCtx = dotPatternCanvas.getContext('2d')!;
  dCtx.fillStyle = '#0F1827';
  dCtx.fillRect(0, 0, 10, 10);
  dCtx.fillStyle = 'rgba(34, 211, 238, 0.24)';
  dCtx.fillRect(4, 4, 2, 2);
  const landPattern = ctx.createPattern(dotPatternCanvas, 'repeat');

  for (const poly of LANDMASS_POLYGONS) {
    ctx.beginPath();
    poly.forEach(([lon, lat], idx) => {
      const [x, y] = lonLatToCanvas(lon, lat, width, height);
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.closePath();

    ctx.fillStyle = landPattern || '#111B2D';
    ctx.fill();

    // Crisp coastal electric cyan outline
    ctx.strokeStyle = 'rgba(34, 211, 238, 0.58)';
    ctx.lineWidth = 2.2;
    ctx.lineJoin = 'round';
    ctx.stroke();
  }

  const map = new THREE.CanvasTexture(colorCanvas);
  map.colorSpace = THREE.SRGBColorSpace;
  map.wrapS = THREE.RepeatWrapping;
  map.wrapT = THREE.ClampToEdgeWrapping;
  map.anisotropy = Math.min(maxAnisotropy, 8);
  map.needsUpdate = true;

  // 2. Roughness Data Map (oceans smoother, continents matte graphite)
  const roughCanvas = document.createElement('canvas');
  roughCanvas.width = 1024;
  roughCanvas.height = 512;
  const rCtx = roughCanvas.getContext('2d')!;
  rCtx.fillStyle = '#6A6A6A'; // ~0.42 roughness for sleek obsidian ocean
  rCtx.fillRect(0, 0, 1024, 512);

  rCtx.fillStyle = '#D8D8D8'; // ~0.85 roughness for matte tactical landmasses
  for (const poly of LANDMASS_POLYGONS) {
    rCtx.beginPath();
    poly.forEach(([lon, lat], idx) => {
      const [x, y] = lonLatToCanvas(lon, lat, 1024, 512);
      if (idx === 0) rCtx.moveTo(x, y);
      else rCtx.lineTo(x, y);
    });
    rCtx.closePath();
    rCtx.fill();
  }

  const roughnessMap = new THREE.CanvasTexture(roughCanvas);
  roughnessMap.wrapS = THREE.RepeatWrapping;
  roughnessMap.wrapT = THREE.ClampToEdgeWrapping;
  roughnessMap.anisotropy = Math.min(maxAnisotropy, 4);
  roughnessMap.needsUpdate = true;

  return { map, roughnessMap };
}
