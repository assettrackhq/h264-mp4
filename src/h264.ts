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
  /** Frames per second from the stream's own timing, or null when it carries none or an unusable one. */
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
  /** Every distinct sequence parameter set, in the order the stream first sends them. */
  sps: Uint8Array[];
  /** Every distinct picture parameter set, in the order the stream first sends them. */
  pps: Uint8Array[];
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

/** Profiles whose SPS carries chroma_format_idc and the bit depths ahead of the frame-number fields. */
const CHROMA_PROFILES = new Set([100, 110, 122, 244, 44, 83, 86, 118, 128]);

/** The container clock: one tick is 1/90000 s. */
const TIMESCALE = 90000;
const MAX_UINT32 = 0xffffffff;
/** The longest a frame may last, in ticks, and still leave room for a signed 32-bit composition offset. */
const MAX_FRAME_TICKS = 2 ** 31;
const MIN_DIMENSION = 16;
const MAX_DIMENSION = 8192;
/** avcC stores each parameter set behind a 16-bit length, the SPS count in 5 bits and the PPS count in 8. */
const MAX_PARAMETER_SET_BYTES = 0xffff;
const MAX_SPS = 31;
const MAX_PPS = 255;
/** Far more than a slice header up to the picture order count can take, so the rest of a slice is never unescaped. */
const SLICE_HEADER_BYTES = 64;

/** Ticks of the container clock one frame lasts at `fps`, or null when no MP4 can hold that duration. */
function frameTicks(fps: number): number | null {
  if (!Number.isFinite(fps) || fps <= 0) return null;
  const ticks = Math.round(TIMESCALE / fps);
  return ticks >= 1 && ticks <= MAX_FRAME_TICKS ? ticks : null;
}

/** Strips the 0x000003 sequences the encoder inserted so the payload cannot look like a start code. */
function unescape(bytes: Uint8Array, limit = bytes.length): Uint8Array {
  const out = new Uint8Array(Math.min(bytes.length, limit));
  let n = 0;
  let zeros = 0;
  for (let i = 0; i < bytes.length && n < out.length; i += 1) {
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
    const byte = this.data[this.at >> 3];
    if (byte === undefined) throw new Error("A parameter set or slice header ends before its fields do.");
    const value = (byte >> (7 - (this.at & 7))) & 1;
    this.at += 1;
    return value;
  }

  bits(count: number): number {
    let value = 0;
    for (let i = 0; i < count; i += 1) value = value * 2 + this.bit();
    return value;
  }

  /** Unsigned Exp-Golomb; a code of 32 leading zeros or more does not fit 32 bits. */
  ue(): number {
    let zeros = 0;
    while (this.bit() === 0) {
      zeros += 1;
      if (zeros > 31) throw new Error("A parameter set or slice header holds an Exp-Golomb code too long to be real.");
    }
    return 2 ** zeros - 1 + this.bits(zeros);
  }

  se(): number {
    const k = this.ue();
    return k % 2 === 1 ? (k + 1) / 2 : -(k / 2);
  }
}

function atMost(value: number, max: number, what: string): number {
  if (value > max) throw new Error(`The sequence parameter set sets ${what} to ${value}; this reader accepts at most ${max}.`);
  return value;
}

function parseSps(nal: Uint8Array) {
  const raw = unescape(nal);
  if (raw.length < 4) throw new Error("A sequence parameter set is shorter than its own profile and level bytes.");
  const profileIdc = raw[1];
  const levelIdc = raw[3];
  const constraints = raw[2];
  const bits = new Bits(raw.subarray(4));
  const id = bits.ue(); // seq_parameter_set_id

  let chromaFormatIdc = 1;
  let bitDepthLumaMinus8 = 0;
  let bitDepthChromaMinus8 = 0;
  const hasChroma = CHROMA_PROFILES.has(profileIdc);
  if (hasChroma) {
    chromaFormatIdc = atMost(bits.ue(), 3, "chroma_format_idc");
    if (chromaFormatIdc === 3) bits.bit();
    bitDepthLumaMinus8 = atMost(bits.ue(), 6, "bit_depth_luma_minus8");
    bitDepthChromaMinus8 = atMost(bits.ue(), 6, "bit_depth_chroma_minus8");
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

  const log2MaxFrameNum = atMost(bits.ue() + 4, 16, "log2_max_frame_num");
  const pocType = bits.ue();
  let log2MaxPocLsb = 0;
  if (pocType === 0) log2MaxPocLsb = atMost(bits.ue() + 4, 16, "log2_max_pic_order_cnt_lsb");
  else if (pocType === 1) {
    bits.bit();
    bits.se();
    bits.se();
    const cycle = atMost(bits.ue(), 255, "num_ref_frames_in_pic_order_cnt_cycle");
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
      const unitsInTick = bits.bits(32);
      const timeScale = bits.bits(32);
      // A timing no MP4 can hold is treated as no timing, so the caller sees fpsAssumed.
      if (unitsInTick > 0 && timeScale > 0 && frameTicks(timeScale / (2 * unitsInTick)) !== null) fps = timeScale / (2 * unitsInTick);
    }
  }

  const subWidth = chromaFormatIdc === 3 ? 1 : 2;
  const subHeight = chromaFormatIdc === 1 ? 2 : 1;
  const cropUnitX = chromaFormatIdc === 0 ? 1 : subWidth;
  const cropUnitY = (chromaFormatIdc === 0 ? 1 : subHeight) * (2 - frameMbsOnly);
  const codedWidth = widthMbs * 16;
  const codedHeight = (2 - frameMbsOnly) * heightMapUnits * 16;
  const cropWidth = cropUnitX * (cropLeft + cropRight);
  const cropHeight = cropUnitY * (cropTop + cropBottom);
  if (cropWidth >= codedWidth || cropHeight >= codedHeight) {
    throw new Error(`The sequence parameter set crops ${cropWidth}x${cropHeight} pixels out of a ${codedWidth}x${codedHeight} picture.`);
  }
  const width = codedWidth - cropWidth;
  const height = codedHeight - cropHeight;
  if (width < MIN_DIMENSION || height < MIN_DIMENSION || width > MAX_DIMENSION || height > MAX_DIMENSION) {
    throw new Error(`The picture is ${width}x${height}; this reader accepts ${MIN_DIMENSION} to ${MAX_DIMENSION} pixels on each side.`);
  }

  return {
    id,
    width,
    height,
    hasChroma,
    chromaFormatIdc,
    bitDepthLumaMinus8,
    bitDepthChromaMinus8,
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
  let open = -1;
  // Zero bytes before the next start code belong to it (trailing_zero_8bits), never to the unit.
  const close = (end: number) => {
    let last = end;
    while (last > open && bytes[last - 1] === 0) last -= 1;
    const header = bytes[open];
    if (last > open && (header & 0x80) === 0) nals.push({ type: header & 0x1f, start: open, end: last });
  };
  let i = 0;
  while (i + 2 < bytes.length) {
    const three = bytes[i + 2] === 1 && bytes[i] === 0 && bytes[i + 1] === 0;
    const four = bytes[i + 3] === 1 && bytes[i] === 0 && bytes[i + 1] === 0 && bytes[i + 2] === 0;
    if (!three && !four) {
      i += 1;
      continue;
    }
    if (open >= 0) close(i);
    open = i + (three ? 3 : 4);
    i = open;
  }
  if (open >= 0 && open < bytes.length) close(bytes.length);
  return nals;
}

interface PpsFields {
  id: number;
  /** Decides whether the slice header carries a delta for the bottom field. */
  bottomFieldPicOrder: boolean;
}

function parsePps(nal: Uint8Array): PpsFields {
  const bits = new Bits(unescape(nal).subarray(1));
  const id = bits.ue(); // pic_parameter_set_id
  bits.ue(); // seq_parameter_set_id
  bits.bit(); // entropy_coding_mode_flag
  return { id, bottomFieldPicOrder: bits.bit() === 1 };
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
function parseSliceHeader(body: Uint8Array, sps: SpsFields, ppsById: Map<number, PpsFields>, idr: boolean): SliceHeader {
  const bits = new Bits(unescape(body, SLICE_HEADER_BYTES).subarray(1));
  bits.ue(); // first_mb_in_slice
  const sliceType = bits.ue();
  const bSlice = sliceType === 1 || sliceType === 6;
  if (sps.pocType !== 0) return { bSlice, pocLsb: null };

  const ppsId = bits.ue(); // pic_parameter_set_id
  const pps = ppsById.get(ppsId);
  if (!pps) throw new Error(`A slice refers to picture parameter set ${ppsId}, which the stream never sends.`);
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

const sameBytes = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((value, i) => value === b[i]);

/**
 * Every distinct parameter set in the stream. avcC can list several, so a set with a new id is
 * kept; one that redefines an id, or changes the picture size or the fields the slice headers
 * are read with, would play differently from one point on and one MP4 cannot say so: it throws.
 */
function readParameterSets(bytes: Uint8Array, nals: NalUnit[]) {
  const sps: Uint8Array[] = [];
  const spsFields: SpsFields[] = [];
  const pps: Uint8Array[] = [];
  const ppsById = new Map<number, PpsFields>();
  for (const nal of nals) {
    if (nal.type !== 7 && nal.type !== 8) continue;
    const body = bytes.subarray(nal.start, nal.end);
    if (body.length > MAX_PARAMETER_SET_BYTES) throw new Error(`A parameter set is ${body.length} bytes; an MP4 holds at most ${MAX_PARAMETER_SET_BYTES}.`);
    if ((nal.type === 7 ? sps : pps).some((known) => sameBytes(known, body))) continue;

    if (nal.type === 7) {
      const fields = parseSps(body);
      const first = spsFields[0];
      if (first && (fields.width !== first.width || fields.height !== first.height)) {
        throw new Error(`The stream changes size from ${first.width}x${first.height} to ${fields.width}x${fields.height} partway through, which one MP4 cannot describe. Split the file at the change.`);
      }
      const settings = (f: SpsFields) => [f.chromaFormatIdc, f.bitDepthLumaMinus8, f.bitDepthChromaMinus8, f.log2MaxFrameNum, f.log2MaxPocLsb, f.pocType, f.frameMbsOnly].join();
      if (spsFields.some((known) => known.id === fields.id) || (first && settings(fields) !== settings(first))) {
        throw new Error(`The stream changes sequence parameter set ${fields.id} partway through, which one MP4 cannot describe. Split the file at the change.`);
      }
      if (sps.length === MAX_SPS) throw new Error(`The stream sends more than ${MAX_SPS} sequence parameter sets, which an MP4 cannot list.`);
      sps.push(body);
      spsFields.push(fields);
    } else {
      const fields = parsePps(body);
      if (ppsById.has(fields.id)) {
        throw new Error(`The stream changes picture parameter set ${fields.id} partway through, which one MP4 cannot describe. Split the file at the change.`);
      }
      if (pps.length === MAX_PPS) throw new Error(`The stream sends more than ${MAX_PPS} picture parameter sets, which an MP4 cannot list.`);
      pps.push(body);
      ppsById.set(fields.id, fields);
    }
  }
  if (!spsFields[0] || pps.length === 0) throw new Error("No sequence or picture parameter set in this file, so the stream cannot be described to a player.");
  return { sps, pps, info: spsFields[0], ppsById };
}

export function parse(bytes: Uint8Array): Parsed {
  const nals = splitAnnexB(bytes);
  const samples: Sample[] = [];
  let current: Sample | null = null;
  let payloadBytes = 0;
  let reordered = false;
  let seenIdr = false;

  // The parameter sets have to be read before the slice headers that depend on them, so the
  // stream is walked once for them and once for the pictures.
  const { sps, pps, info, ppsById } = readParameterSets(bytes, nals);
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
      // Pictures ahead of the first IDR are predicted from frames the file does not have.
      if (nal.type !== 5 && !seenIdr) continue;
      seenIdr = true;
      current = { nals: [], key: nal.type === 5, display: null };
      samples.push(current);
      const header = parseSliceHeader(body, info, ppsById, nal.type === 5);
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
  if (!seenIdr) throw new Error("No IDR picture in this file, so no frame can be decoded from its start.");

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

/** A box of 32-bit words: `head` first, then `rows` rows of `rowWords`, which the caller fills at `rowsAt`. */
function wordBox(type: string, head: number[], rows: number, rowWords: number) {
  const out = new Uint8Array(8 + 4 * (head.length + rows * rowWords));
  const view = new DataView(out.buffer);
  view.setUint32(0, out.length);
  for (let i = 0; i < 4; i += 1) out[4 + i] = type.charCodeAt(i);
  head.forEach((word, i) => view.setUint32(8 + 4 * i, word));
  return { out, view, rowsAt: 8 + 4 * head.length };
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
  const fpsAssumed = fpsOverride === undefined && !parsed.fps;
  const fps = fpsOverride ?? parsed.fps ?? 25;
  const delta = frameTicks(fps);
  if (delta === null) {
    throw new Error(`A frame rate of ${fps} cannot be written: a frame has to last between 1 and ${MAX_FRAME_TICKS} ticks of the ${TIMESCALE} Hz clock.`);
  }
  const count = parsed.samples.length;
  const duration = delta * count;
  if (duration > MAX_UINT32) throw new Error("The clip is too long for the 32-bit durations of an MP4 header at this frame rate.");

  const sizes = new Uint32Array(count);
  let mdatBody = 0;
  let keyCount = 0;
  let shifted = false;
  parsed.samples.forEach((sample, index) => {
    let size = 0;
    for (const nal of sample.nals) size += 4 + (nal.end - nal.start);
    sizes[index] = size;
    mdatBody += size;
    if (sample.key) keyCount += 1;
    if (sample.display !== null && sample.display !== index) shifted = true;
  });
  // The file is one buffer addressed by 32-bit offsets, and there is no co64 or large mdat to fall back on.
  const tooBig = () => new Error("The MP4 would be larger than 4 GiB, which its 32-bit offsets cannot address. Split the stream first.");
  if (8 + mdatBody > MAX_UINT32) throw tooBig();

  const sps = parseSps(parsed.sps[0]);
  const avcC = box(
    "avcC",
    u8(1, parsed.sps[0][1], parsed.sps[0][2], parsed.sps[0][3], 0xff, 0xe0 | parsed.sps.length),
    ...parsed.sps.flatMap((set) => [u16(set.length), set]),
    u8(parsed.pps.length),
    ...parsed.pps.flatMap((set) => [u16(set.length), set]),
    // The chroma and bit-depth fields avcC adds for the profiles whose SPS carries them.
    ...(sps.hasChroma ? [u8(0xfc | sps.chromaFormatIdc, 0xf8 | sps.bitDepthLumaMinus8, 0xf8 | sps.bitDepthChromaMinus8, 0)] : []),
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

  const stts = box("stts", u32(0), u32(1), u32(count), u32(delta));
  const stsz = wordBox("stsz", [0, 0, count], count, 1);
  sizes.forEach((size, i) => stsz.view.setUint32(stsz.rowsAt + 4 * i, size));
  const stss = wordBox("stss", [0, keyCount], keyCount, 1);
  let keyAt = stss.rowsAt;
  parsed.samples.forEach((sample, i) => {
    if (!sample.key) return;
    stss.view.setUint32(keyAt, i + 1);
    keyAt += 4;
  });
  // One chunk per sample keeps the offset table trivial and costs 12 bytes a frame.
  const stsc = box("stsc", u32(0), u32(1), u32(1), u32(1), u32(1));

  /**
   * Composition offsets, which is what puts a B-frame stream back in display order. Version 1
   * of the box is used because the offsets are signed: a picture decoded late is shown early.
   */
  let ctts: Uint8Array | null = null;
  if (shifted) {
    const table = wordBox("ctts", [0x01000000, count], count, 2);
    parsed.samples.forEach((sample, i) => {
      const offset = sample.display === null ? 0 : (sample.display - i) * delta;
      if (Math.abs(offset) > 0x7fffffff) throw new Error("A picture is displayed too far from where it is decoded for a 32-bit composition offset at this frame rate.");
      table.view.setUint32(table.rowsAt + 8 * i, 1);
      table.view.setInt32(table.rowsAt + 8 * i + 4, offset);
    });
    ctts = table.out;
  }

  // The offsets are absolute, so they are filled in once the size of moov, which holds them, is known.
  const stco = wordBox("stco", [0, count], count, 1);
  const stbl = box("stbl", box("stsd", u32(0), u32(1), avc1), stts, ...(ctts ? [ctts] : []), stss.out, stsc, stsz.out, stco.out);
  const minf = box("minf", box("vmhd", u32(1), u16(0), u16(0), u16(0), u16(0)), box("dinf", box("dref", u32(0), u32(1), box("url ", u32(1)))), stbl);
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
    new Uint8Array(10), // reserved
    new Uint8Array([0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0, 0, 0]),
    new Uint8Array(24),
    u32(2),
  );
  const moov = box("moov", mvhd, box("trak", tkhd, mdia));

  const ftyp = box("ftyp", new Uint8Array([0x69, 0x73, 0x6f, 0x6d]), u32(512), new Uint8Array([0x69, 0x73, 0x6f, 0x6d, 0x61, 0x76, 0x63, 0x31, 0x6d, 0x70, 0x34, 0x31]));
  const total = ftyp.length + moov.length + 8 + mdatBody;
  if (total > MAX_UINT32) throw tooBig();

  // stco is the last box in moov, so its rows are the last bytes of it.
  const moovView = new DataView(moov.buffer);
  let offset = ftyp.length + moov.length + 8;
  for (let i = 0; i < count; i += 1) {
    moovView.setUint32(moov.length - 4 * (count - i), offset);
    offset += sizes[i];
  }

  const mp4 = new Uint8Array(total);
  const view = new DataView(mp4.buffer);
  mp4.set(ftyp, 0);
  mp4.set(moov, ftyp.length);
  let at = ftyp.length + moov.length;
  view.setUint32(at, 8 + mdatBody);
  mp4.set(new Uint8Array([0x6d, 0x64, 0x61, 0x74]), at + 4);
  at += 8;
  for (const sample of parsed.samples) {
    for (const nal of sample.nals) {
      const length = nal.end - nal.start;
      view.setUint32(at, length);
      mp4.set(bytes.subarray(nal.start, nal.end), at + 4);
      at += 4 + length;
    }
  }
  return { mp4, fps, fpsAssumed, ordered: ctts !== null };
}
