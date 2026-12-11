/**
 * Raw H.264 (Annex B) read and wrapped in an MP4, with no re-encoding and no network.
 * The picture data is copied byte for byte; only a container is put around it.
 */

export interface NalUnit {
  type: number;
  /** Payload without the start code. */
  start: number;
  end: number;
}

export interface StreamInfo {
  width: number;
  height: number;
  profile: string;
  level: string;
  /** Frames per second from the stream's own timing, or null when it carries none. */
  fps: number | null;
  frames: number;
  keyFrames: number;
  /** Bytes of picture data, i.e. what a container would hold. */
  payloadBytes: number;
  /** True when the stream carries B-frames, so decode order is not display order. */
  reordered: boolean;
  /** True when a reordered stream could not be put back in display order. */
  orderUnknown: boolean;
}

export interface Parsed extends StreamInfo {
  sps: Uint8Array;
  pps: Uint8Array;
  samples: Sample[];
}

export interface Sample {
  /** Byte ranges of the NAL units in this access unit, in order. */
  nals: NalUnit[];
  key: boolean;
  /**
   * Position in display order, which a stream with B-frames does not record in decode order.
   * Null when the picture order could not be read, and the sample then plays in decode order.
   */
  display: number | null;
}

const PROFILES: Record<number, string> = {
  66: "Baseline",
  77: "Main",
  88: "Extended",
  100: "High",
  110: "High 10",
  122: "High 4:2:2",
  244: "High 4:4:4",
};

/** Strips the 0x000003 sequences the encoder inserted so the payload cannot look like a start code. */
function unescape(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(bytes.length);
  let n = 0;
  let zeros = 0;
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i];
    if (zeros === 2 && b === 3) {
      zeros = 0;
      continue;
    }
    zeros = b === 0 ? zeros + 1 : 0;
    out[n] = b;
    n += 1;
  }
  return out.subarray(0, n);
}

class Bits {
  private at = 0;
  private readonly data: Uint8Array;

  constructor(data: Uint8Array) {
    this.data = data;
  }

  bit(): number {
    const byte = this.data[this.at >> 3] ?? 0;
    const value = (byte >> (7 - (this.at & 7))) & 1;
    this.at += 1;
    return value;
  }

  bits(count: number): number {
    let value = 0;
    for (let i = 0; i < count; i += 1) value = (value << 1) | this.bit();
    return value;
  }

  /** Unsigned Exp-Golomb. */
  ue(): number {
    let zeros = 0;
    while (this.bit() === 0 && zeros < 32) zeros += 1;
    if (zeros === 0) return 0;
    return (1 << zeros) - 1 + this.bits(zeros);
  }

  se(): number {
    const k = this.ue();
    return k & 1 ? (k + 1) >> 1 : -(k >> 1);
  }
}

function parseSps(nal: Uint8Array) {
  const raw = unescape(nal);
  const profileIdc = raw[1];
  const constraints = raw[2];
  const levelIdc = raw[3];
  const bits = new Bits(raw.subarray(4));
  bits.ue(); // seq_parameter_set_id

  let chromaFormatIdc = 1;
  if (profileIdc === 100 || profileIdc === 110 || profileIdc === 122 || profileIdc === 244 || profileIdc === 44 || profileIdc === 83 || profileIdc === 86 || profileIdc === 118 || profileIdc === 128) {
    chromaFormatIdc = bits.ue();
    if (chromaFormatIdc === 3) bits.bit();
    bits.ue(); // bit_depth_luma_minus8
    bits.ue(); // bit_depth_chroma_minus8
    bits.bit(); // qpprime_y_zero_transform_bypass_flag
    if (bits.bit() === 1) {
      // Scaling lists are skipped, not used: only the geometry and timing matter here.
      for (let i = 0; i < (chromaFormatIdc !== 3 ? 8 : 12); i += 1) {
        if (bits.bit() === 1) {
          let last = 8;
          let next = 8;
          const size = i < 6 ? 16 : 64;
          for (let j = 0; j < size; j += 1) {
            if (next !== 0) next = (last + bits.se() + 256) % 256;
            if (next !== 0) last = next;
          }
        }
      }
    }
  }

  const log2MaxFrameNum = bits.ue() + 4;
  const pocType = bits.ue();
  let log2MaxPocLsb = 0;
  if (pocType === 0) log2MaxPocLsb = bits.ue() + 4;
  else if (pocType === 1) {
    bits.bit();
    bits.se();
    bits.se();
    const cycle = bits.ue();
    for (let i = 0; i < cycle; i += 1) bits.se();
  }
  bits.ue(); // max_num_ref_frames
  bits.bit(); // gaps_in_frame_num_value_allowed_flag
  const widthMbs = bits.ue() + 1;
  const heightMapUnits = bits.ue() + 1;
  const frameMbsOnly = bits.bit();
  if (frameMbsOnly === 0) bits.bit(); // mb_adaptive_frame_field_flag
  bits.bit(); // direct_8x8_inference_flag

  let cropLeft = 0;
  let cropRight = 0;
  let cropTop = 0;
  let cropBottom = 0;
  if (bits.bit() === 1) {
    cropLeft = bits.ue();
    cropRight = bits.ue();
    cropTop = bits.ue();
    cropBottom = bits.ue();
  }

  let fps: number | null = null;
  if (bits.bit() === 1) {
    // VUI: only the timing is read; everything before it has to be stepped over in order.
    if (bits.bit() === 1) {
      const aspect = bits.bits(8);
      if (aspect === 255) {
        bits.bits(16);
        bits.bits(16);
      }
    }
    if (bits.bit() === 1) bits.bit(); // overscan
    if (bits.bit() === 1) {
      bits.bits(3);
      bits.bit();
      if (bits.bit() === 1) bits.bits(24);
    }
    if (bits.bit() === 1) {
      bits.ue();
      bits.ue();
    }
    if (bits.bit() === 1) {
      const unitsInTick = bits.bits(32) >>> 0;
      const timeScale = bits.bits(32) >>> 0;
      if (unitsInTick > 0 && timeScale > 0) fps = timeScale / (2 * unitsInTick);
    }
  }

  const subWidth = chromaFormatIdc === 3 ? 1 : 2;
  const subHeight = chromaFormatIdc === 1 ? 2 : 1;
  const cropUnitX = chromaFormatIdc === 0 ? 1 : subWidth;
  const cropUnitY = (chromaFormatIdc === 0 ? 1 : subHeight) * (2 - frameMbsOnly);

  return {
    width: widthMbs * 16 - cropUnitX * (cropLeft + cropRight),
    height: (2 - frameMbsOnly) * heightMapUnits * 16 - cropUnitY * (cropTop + cropBottom),
    log2MaxFrameNum,
    log2MaxPocLsb,
    pocType,
    frameMbsOnly,
    // constraint_set1 on Baseline is what makes it "Constrained Baseline"; on other profiles the flag means something else.
    profile: profileIdc === 66 && constraints & 0x40 ? "Constrained Baseline" : (PROFILES[profileIdc] ?? `profile ${profileIdc}`),
    level: (levelIdc / 10).toFixed(1),
    fps,
  };
}

export function splitAnnexB(bytes: Uint8Array): NalUnit[] {
  const nals: NalUnit[] = [];
  let i = 0;
  let open: { type: number; start: number } | null = null;
  while (i + 3 < bytes.length) {
    const three = bytes[i] === 0 && bytes[i + 1] === 0 && bytes[i + 2] === 1;
    const four = bytes[i] === 0 && bytes[i + 1] === 0 && bytes[i + 2] === 0 && bytes[i + 3] === 1;
    if (!three && !four) {
      i += 1;
      continue;
    }
    const payload = i + (three ? 3 : 4);
    if (open) nals.push({ type: open.type, start: open.start, end: i });
    open = { type: bytes[payload] & 0x1f, start: payload };
    i = payload + 1;
  }
  if (open) nals.push({ type: open.type, start: open.start, end: bytes.length });
  return nals;
}

interface PpsFields {
  /** Decides whether the slice header carries a delta for the bottom field. */
  bottomFieldPicOrder: boolean;
}

function parsePps(nal: Uint8Array): PpsFields {
  const bits = new Bits(unescape(nal).subarray(1));
  bits.ue(); // pic_parameter_set_id
  bits.ue(); // seq_parameter_set_id
  bits.bit(); // entropy_coding_mode_flag
  return { bottomFieldPicOrder: bits.bit() === 1 };
}

interface SliceHeader {
  bSlice: boolean;
  /** pic_order_cnt_lsb, or null when the stream does not use picture order count type 0. */
  pocLsb: number | null;
}

/**
 * Picture order counts as the standard defines them for type 0: the slice header carries only
 * the low bits, which wrap every MaxPocLsb, so the high bits are carried across pictures and
 * only a reference picture moves them on.
 */
class PocCounter {
  private msb = 0;
  private lsb = 0;
  private readonly max: number;

  constructor(log2MaxPocLsb: number) {
    this.max = 1 << log2MaxPocLsb;
  }

  reset() {
    this.msb = 0;
    this.lsb = 0;
  }

  next(pocLsb: number, isReference: boolean): number {
    let msb = this.msb;
    if (pocLsb < this.lsb && this.lsb - pocLsb >= this.max / 2) msb = this.msb + this.max;
    else if (pocLsb > this.lsb && pocLsb - this.lsb > this.max / 2) msb = this.msb - this.max;
    if (isReference) {
      this.msb = msb;
      this.lsb = pocLsb;
    }
    return msb + pocLsb;
  }
}

/**
 * Enough of the slice header to tell a B slice from the rest and to read the picture order
 * count, which is the only record of display order a stream with B-frames keeps.
 */
function parseSliceHeader(body: Uint8Array, sps: SpsFields, pps: PpsFields, idr: boolean): SliceHeader {
  const bits = new Bits(unescape(body).subarray(1));
  bits.ue(); // first_mb_in_slice
  const sliceType = bits.ue();
  const bSlice = sliceType === 1 || sliceType === 6;
  if (sps.pocType !== 0) return { bSlice, pocLsb: null };

  bits.ue(); // pic_parameter_set_id
  bits.bits(sps.log2MaxFrameNum); // frame_num
  if (sps.frameMbsOnly === 0) {
    // A field-coded picture counts in half-frames, which this wrapper does not describe.
    if (bits.bit() === 1) return { bSlice, pocLsb: null };
  }
  if (idr) bits.ue(); // idr_pic_id
  const pocLsb = bits.bits(sps.log2MaxPocLsb);
  if (pps.bottomFieldPicOrder && sps.frameMbsOnly === 1) bits.se(); // delta_pic_order_cnt_bottom
  return { bSlice, pocLsb };
}

type SpsFields = ReturnType<typeof parseSps>;

/**
 * Display order from the picture order counts, numbered within each group of pictures: a
 * count only has meaning between two IDR frames, which reset it.
 */
function orderByPoc(samples: Sample[], pocs: (number | null)[]): boolean {
  let groupStart = 0;
  const close = (end: number) => {
    const indices = [];
    for (let i = groupStart; i < end; i += 1) {
      if (pocs[i] === null) return false;
      indices.push(i);
    }
    indices.sort((a, b) => (pocs[a] as number) - (pocs[b] as number));
    indices.forEach((sampleIndex, position) => {
      samples[sampleIndex].display = groupStart + position;
    });
    return true;
  };
  for (let i = 1; i < samples.length; i += 1) {
    if (samples[i].key) {
      if (!close(i)) return false;
      groupStart = i;
    }
  }
  return close(samples.length);
}

export function parse(bytes: Uint8Array): Parsed {
  const nals = splitAnnexB(bytes);
  let sps: Uint8Array | null = null;
  let pps: Uint8Array | null = null;
  const samples: Sample[] = [];
  let current: Sample | null = null;
  let payloadBytes = 0;
  let reordered = false;

  // The parameter sets have to be read before the slice headers that depend on them, so the
  // stream is walked once for them and once for the pictures.
  for (const nal of nals) {
    if (nal.type === 7 && !sps) sps = bytes.subarray(nal.start, nal.end);
    if (nal.type === 8 && !pps) pps = bytes.subarray(nal.start, nal.end);
    if (sps && pps) break;
  }
  if (!sps || !pps) throw new Error("No sequence or picture parameter set in this file, so the stream cannot be described to a player.");
  const info = parseSps(sps);
  const ppsFields = parsePps(pps);
  const pocs: (number | null)[] = [];
  const counter = new PocCounter(info.log2MaxPocLsb);

  for (const nal of nals) {
    const body = bytes.subarray(nal.start, nal.end);
    if (nal.type === 7 || nal.type === 8) continue;
    if (nal.type === 9 || nal.type === 12) continue; // delimiter and filler carry no picture
    const isSlice = nal.type === 1 || nal.type === 5;
    // first_mb_in_slice is the leading Exp-Golomb value: a set top bit means zero, i.e. a new picture.
    const firstMbZero = isSlice && (body[1] & 0x80) !== 0;
    if (isSlice && (!current || firstMbZero)) {
      current = { nals: [], key: nal.type === 5, display: null };
      samples.push(current);
      const header = parseSliceHeader(body, info, ppsFields, nal.type === 5);
      if (header.bSlice) reordered = true;
      if (nal.type === 5) counter.reset();
      // nal_ref_idc says whether later pictures are decoded against this one.
      const isReference = ((body[0] >> 5) & 3) !== 0;
      pocs.push(header.pocLsb === null ? null : counter.next(header.pocLsb, isReference));
    }
    if (!current) continue;
    if (nal.type === 5) current.key = true;
    current.nals.push(nal);
    payloadBytes += nal.end - nal.start;
  }

  const ordered = reordered ? orderByPoc(samples, pocs) : true;
  if (!ordered) for (const sample of samples) sample.display = null;

  return {
    ...info,
    frames: samples.length,
    keyFrames: samples.filter((s) => s.key).length,
    payloadBytes,
    reordered,
    orderUnknown: reordered && !ordered,
    sps,
    pps,
    samples,
  };
}

/* ---------- MP4 writing ---------- */

const TIMESCALE = 90000;

function box(type: string, ...parts: Uint8Array[]): Uint8Array {
  const body = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(8 + body);
  const view = new DataView(out.buffer);
  view.setUint32(0, out.length);
  for (let i = 0; i < 4; i += 1) out[4 + i] = type.charCodeAt(i);
  let at = 8;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

const u8 = (...values: number[]) => new Uint8Array(values);

function u16(value: number): Uint8Array {
  const out = new Uint8Array(2);
  new DataView(out.buffer).setUint16(0, value);
  return out;
}

function u32(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value >>> 0);
  return out;
}

function i32(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setInt32(0, value);
  return out;
}

function table(entries: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(entries.reduce((n, e) => n + e.length, 0));
  let at = 0;
  for (const e of entries) {
    out.set(e, at);
    at += e.length;
  }
  return out;
}

export interface WriteResult {
  mp4: Uint8Array;
  fps: number;
  /** True when composition offsets were written, i.e. display order was recovered. */
  ordered: boolean;
  /** True when the frame rate was assumed because the stream carries no timing. */
  fpsAssumed: boolean;
}

export function toMp4(bytes: Uint8Array, parsed: Parsed, fpsOverride?: number): WriteResult {
  const fpsAssumed = !parsed.fps && !fpsOverride;
  const fps = fpsOverride ?? parsed.fps ?? 25;
  const delta = Math.round(TIMESCALE / fps);
  const duration = delta * parsed.samples.length;

  const sizes = parsed.samples.map((s) => s.nals.reduce((n, nal) => n + 4 + (nal.end - nal.start), 0));
  const mdatBody = sizes.reduce((n, s) => n + s, 0);

  const avcC = box(
    "avcC",
    u8(1, parsed.sps[1], parsed.sps[2], parsed.sps[3], 0xff, 0xe1),
    u16(parsed.sps.length),
    parsed.sps,
    u8(1),
    u16(parsed.pps.length),
    parsed.pps,
  );

  const avc1 = box(
    "avc1",
    u8(0, 0, 0, 0, 0, 0),
    u16(1), // data_reference_index
    new Uint8Array(16),
    u16(parsed.width),
    u16(parsed.height),
    u32(0x00480000),
    u32(0x00480000),
    u32(0),
    u16(1), // frame_count
    new Uint8Array(32), // compressorname
    u16(0x0018), // depth
    u8(0xff, 0xff),
    avcC,
  );

  const stts = box("stts", u32(0), u32(1), u32(parsed.samples.length), u32(delta));
  const stsz = box("stsz", u32(0), u32(0), u32(sizes.length), table(sizes.map(u32)));
  const keys = parsed.samples.flatMap((s, i) => (s.key ? [u32(i + 1)] : []));
  const stss = box("stss", u32(0), u32(keys.length), table(keys));
  // One chunk per sample keeps the offset table trivial and costs 12 bytes a frame.
  const stsc = box("stsc", u32(0), u32(1), u32(1), u32(1), u32(1));

  /**
   * Composition offsets, which is what puts a B-frame stream back in display order. Version 1
   * of the box is used because the offsets are signed: a picture decoded late is shown early.
   */
  const offsets = parsed.samples.map((sample, index) =>
    sample.display === null ? 0 : (sample.display - index) * delta,
  );
  const ctts = offsets.some((value) => value !== 0)
    ? box(
        "ctts",
        u8(1, 0, 0, 0),
        u32(offsets.length),
        table(offsets.flatMap((value) => [u32(1), i32(value)])),
      )
    : null;

  const build = (base: number) => {
    const offsets: Uint8Array[] = [];
    let at = base;
    for (const size of sizes) {
      offsets.push(u32(at));
      at += size;
    }
    const stco = box("stco", u32(0), u32(offsets.length), table(offsets));
    const stbl = ctts
      ? box("stbl", box("stsd", u32(0), u32(1), avc1), stts, ctts, stss, stsc, stsz, stco)
      : box("stbl", box("stsd", u32(0), u32(1), avc1), stts, stss, stsc, stsz, stco);
    const minf = box("minf", box("vmhd", u32(1), u32(0), u32(0), u32(0)), box("dinf", box("dref", u32(0), u32(1), box("url ", u32(1)))), stbl);
    const mdia = box(
      "mdia",
      box("mdhd", u32(0), u32(0), u32(0), u32(TIMESCALE), u32(duration), u8(0x55, 0xc4, 0, 0)),
      box("hdlr", u32(0), u32(0), new Uint8Array([0x76, 0x69, 0x64, 0x65]), new Uint8Array(12), new Uint8Array([0x56, 0x69, 0x64, 0x65, 0x6f, 0])),
      minf,
    );
    const tkhd = box(
      "tkhd",
      u8(0, 0, 0, 3),
      u32(0),
      u32(0),
      u32(1),
      u32(0),
      u32(duration),
      new Uint8Array(8),
      u16(0),
      u16(0),
      u16(0),
      u16(0),
      new Uint8Array([0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0, 0, 0]),
      u32(parsed.width << 16),
      u32(parsed.height << 16),
    );
    const mvhd = box(
      "mvhd",
      u32(0),
      u32(0),
      u32(0),
      u32(TIMESCALE),
      u32(duration),
      u32(0x00010000),
      u16(0x0100),
      u16(0),
      new Uint8Array([0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0, 0, 0]),
      new Uint8Array(24),
      u32(2),
    );
    return box("moov", mvhd, box("trak", tkhd, mdia));
  };

  const ftyp = box("ftyp", new Uint8Array([0x69, 0x73, 0x6f, 0x6d]), u32(512), new Uint8Array([0x69, 0x73, 0x6f, 0x6d, 0x61, 0x76, 0x63, 0x31, 0x6d, 0x70, 0x34, 0x31]));
  // The table holds absolute offsets, so moov is built once to measure it and once with real values.
  const moovSize = build(0).length;
  const moov = build(ftyp.length + moovSize + 8);

  const mp4 = new Uint8Array(ftyp.length + moov.length + 8 + mdatBody);
  mp4.set(ftyp, 0);
  mp4.set(moov, ftyp.length);
  let at = ftyp.length + moov.length;
  new DataView(mp4.buffer).setUint32(at, 8 + mdatBody);
  mp4.set(new Uint8Array([0x6d, 0x64, 0x61, 0x74]), at + 4);
  at += 8;
  for (const sample of parsed.samples) {
    for (const nal of sample.nals) {
      const length = nal.end - nal.start;
      new DataView(mp4.buffer).setUint32(at, length);
      mp4.set(bytes.subarray(nal.start, nal.end), at + 4);
      at += 4 + length;
    }
  }
  return { mp4, fps, fpsAssumed, ordered: ctts !== null };
}
