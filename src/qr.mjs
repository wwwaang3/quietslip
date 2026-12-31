/**
 * Pure-JS ISO/IEC 18004 Byte-mode QR Code SVG renderer (Versions 1-14, EC Level L).
 * Zero external dependencies; works identically in Node tests and Chromium.
 */

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree) {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsComputeEc(data, ecLen) {
  const gen = rsGeneratorPoly(ecLen);
  const res = new Uint8Array(ecLen);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ res[0];
    res.copyWithin(0, 1);
    res[ecLen - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecLen; j++) {
        res[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return res;
}

// Level-L specs for Versions 1..14: [version, dataCapBytes, ecPerBlock, [[groupCount, dataPerBlock], ...], alignmentCenters]
const QR_SPECS_L = [
  null,
  [1, 17, 7, [[1, 19]], []],
  [2, 32, 10, [[1, 34]], [6, 18]],
  [3, 53, 15, [[1, 55]], [6, 22]],
  [4, 78, 20, [[1, 80]], [6, 26]],
  [5, 106, 26, [[1, 108]], [6, 30]],
  [6, 134, 18, [[2, 68]], [6, 34]],
  [7, 154, 20, [[2, 78]], [6, 22, 38]],
  [8, 192, 24, [[2, 97]], [6, 24, 42]],
  [9, 230, 30, [[2, 116]], [6, 26, 46]],
  [10, 271, 18, [[2, 68], [2, 69]], [6, 28, 50]],
  [11, 321, 20, [[4, 81]], [6, 30, 54]],
  [12, 367, 24, [[2, 92], [2, 93]], [6, 32, 58]],
  [13, 425, 26, [[4, 107]], [6, 34, 62]],
  [14, 458, 30, [[3, 115], [1, 116]], [6, 26, 46, 66]],
  [15, 520, 22, [[5, 87], [1, 88]], [6, 26, 48, 70]],
  [16, 586, 24, [[5, 98], [1, 99]], [6, 26, 50, 74]],
  [17, 644, 28, [[1, 107], [5, 108]], [6, 30, 54, 78]],
  [18, 718, 30, [[5, 120], [1, 121]], [6, 30, 56, 82]],
  [19, 792, 28, [[3, 113], [4, 114]], [6, 30, 58, 86]],
  [20, 858, 28, [[3, 107], [5, 108]], [6, 34, 62, 90]],
];

function computeBch(val, poly, shift, mask) {
  let d = val << shift;
  const polyBits = poly.toString(2).length;
  while (d.toString(2).length >= polyBits) {
    d ^= poly << (d.toString(2).length - polyBits);
  }
  return ((val << shift) | d) ^ mask;
}

function encodeDataCodewords(bytes, version, totalDataCodewords) {
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };

  pushBits(0b0100, 4); // Byte mode
  pushBits(bytes.length, version >= 10 ? 16 : 8);
  for (const b of bytes) pushBits(b, 8);

  const maxBits = totalDataCodewords * 8;
  const terminatorLen = Math.min(4, maxBits - bits.length);
  pushBits(0, terminatorLen);
  while (bits.length % 8 !== 0) bits.push(0);

  const codewords = [];
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let j = 0; j < 8; j++) byte = (byte << 1) | bits[i + j];
    codewords.push(byte);
  }
  const padBytes = [0xec, 0x11];
  let padIdx = 0;
  while (codewords.length < totalDataCodewords) {
    codewords.push(padBytes[padIdx % 2]);
    padIdx++;
  }
  return new Uint8Array(codewords);
}

function buildMatrix(text) {
  const bytes = new TextEncoder().encode(text);
  const spec = QR_SPECS_L.find((entry) => entry && bytes.length <= entry[1]);
  if (!spec) {
    throw new Error(`Payload too long for QR SVG (${bytes.length} bytes > 858 max)`);
  }

  const [version, , ecPerBlock, groups, alignCenters] = spec;
  const size = version * 4 + 17;
  const totalDataCodewords = groups.reduce((acc, [cnt, len]) => acc + cnt * len, 0);
  const data = encodeDataCodewords(bytes, version, totalDataCodewords);

  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;
  for (const [count, blockLen] of groups) {
    for (let i = 0; i < count; i++) {
      const slice = data.slice(offset, offset + blockLen);
      offset += blockLen;
      dataBlocks.push(slice);
      ecBlocks.push(rsComputeEc(slice, ecPerBlock));
    }
  }

  const interleaved = [];
  const maxDataLen = Math.max(...dataBlocks.map((b) => b.length));
  for (let i = 0; i < maxDataLen; i++) {
    for (const blk of dataBlocks) if (i < blk.length) interleaved.push(blk[i]);
  }
  for (let i = 0; i < ecPerBlock; i++) {
    for (const blk of ecBlocks) interleaved.push(blk[i]);
  }

  const modules = Array.from({ length: size }, () => new Int8Array(size).fill(-1));
  const isFunc = Array.from({ length: size }, () => new Uint8Array(size));

  const setModule = (r, c, dark, fn = false) => {
    if (r < 0 || c < 0 || r >= size || c >= size) return;
    modules[r][c] = dark ? 1 : 0;
    if (fn) isFunc[r][c] = 1;
  };

  const drawFinder = (top, left) => {
    for (let r = -1; r <= 7; r++) {
      for (let c = -1; c <= 7; c++) {
        const rr = top + r;
        const cc = left + c;
        if (rr < 0 || cc < 0 || rr >= size || cc >= size) continue;
        const onOuter = r === 0 || r === 6 || c === 0 || c === 6;
        const inCore = r >= 2 && r <= 4 && c >= 2 && c <= 4;
        const dark = r >= 0 && r <= 6 && c >= 0 && c <= 6 && (onOuter || inCore);
        setModule(rr, cc, dark, true);
      }
    }
  };

  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  for (let i = 8; i < size - 8; i++) {
    setModule(6, i, i % 2 === 0, true);
    setModule(i, 6, i % 2 === 0, true);
  }
  setModule(size - 8, 8, true, true);

  for (const r of alignCenters) {
    for (const c of alignCenters) {
      if (isFunc[r][c]) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
          setModule(r + dr, c + dc, dark, true);
        }
      }
    }
  }

  for (let i = 0; i < 9; i++) {
    if (i !== 6) {
      isFunc[8][i] = 1;
      isFunc[i][8] = 1;
    }
  }
  for (let i = 0; i < 8; i++) {
    isFunc[8][size - 1 - i] = 1;
    isFunc[size - 1 - i][8] = 1;
  }

  if (version >= 7) {
    const verInfo = computeBch(version, 0x1f25, 12, 0);
    for (let i = 0; i < 18; i++) {
      const bit = ((verInfo >>> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setModule(a, b, bit, true);
      setModule(b, a, bit, true);
    }
  }

  const bitStream = [];
  for (const byte of interleaved) {
    for (let b = 7; b >= 0; b--) bitStream.push((byte >>> b) & 1);
  }

  let bitIdx = 0;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx++) {
        const c = right - dx;
        if (!isFunc[r][c]) {
          const rawBit = bitIdx < bitStream.length ? bitStream[bitIdx++] : 0;
          const maskBit = (r + c) % 2 === 0 ? 1 : 0; // Mask 0
          setModule(r, c, (rawBit ^ maskBit) === 1, false);
        }
      }
    }
    upward = !upward;
  }

  // Format info: EC Level L (0b01) + Mask 0 (0b000) => 0b01000
  const fmt = computeBch(0b01000, 0x537, 10, 0x5412);
  for (let i = 0; i < 15; i++) {
    const bit = ((fmt >>> i) & 1) === 1;
    if (i < 6) setModule(8, i, bit, true);
    else if (i < 8) setModule(8, i + 1, bit, true);
    else setModule(8, size - 15 + i, bit, true);

    if (i < 8) setModule(size - 1 - i, 8, bit, true);
    else if (i < 9) setModule(15 - i, 8, bit, true);
    else setModule(14 - i, 8, bit, true);
  }

  return { size, modules };
}

const SAFE_HEX_COLOR_RE = /^#[0-9a-fA-F]{3,8}$/;

/**
 * Renders a crisp quiet-zone SVG QR code for a PayAddress or `#pay=` invoice URL.
 */
export function renderQrSvg(text, { darkColor = '#111827', lightColor = '#FFFFFF', sizePx = 192 } = {}) {
  if (typeof text !== 'string' || text.length === 0) {
    throw new Error('QR payload must be a non-empty string');
  }
  if (!SAFE_HEX_COLOR_RE.test(darkColor) || !SAFE_HEX_COLOR_RE.test(lightColor)) {
    throw new Error('QR colors must be valid hex color literals (e.g. #111827)');
  }
  if (!Number.isInteger(sizePx) || sizePx < 32 || sizePx > 2048) {
    throw new Error('QR sizePx must be an integer between 32 and 2048');
  }
  const { size, modules } = buildMatrix(text);
  const quiet = 3;
  const viewSize = size + quiet * 2;
  const rects = [];

  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (modules[r][c] === 1) {
        rects.push(`<rect x="${c + quiet}" y="${r + quiet}" width="1" height="1" />`);
      }
    }
  }

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${viewSize} ${viewSize}" width="${sizePx}" height="${sizePx}" shape-rendering="crispEdges" role="img" aria-label="AnomaPay QR Code"><rect width="${viewSize}" height="${viewSize}" fill="${lightColor}" rx="2" /><g fill="${darkColor}">${rects.join('')}</g></svg>`;
}
