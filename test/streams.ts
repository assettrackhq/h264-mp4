/** Hand-built H.264 parameter sets and slices, for the inputs a real encoder never writes. */

export class BitWriter {
  private readonly out: number[] = [];

  bit(value: number): this {
    this.out.push(value & 1);
    return this;
  }

  bits(value: number, count: number): this {
    for (let i = count - 1; i >= 0; i -= 1) this.bit(Math.floor(value / 2 ** i));
    return this;
  }

  ue(value: number): this {
    const code = value + 1;
    const zeros = Math.floor(Math.log2(code));
    return this.bits(0, zeros).bits(code, zeros + 1);
  }

  se(value: number): this {
    return this.ue(value > 0 ? 2 * value - 1 : -2 * value);
  }

  /** The bits so far, a stop bit, zero padding, and the emulation prevention bytes. */
  rbsp(): number[] {
    const bits = [...this.out, 1];
    while (bits.length % 8) bits.push(0);
    const bytes: number[] = [];
    for (let i = 0; i < bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8).join(""), 2));
    return escape(bytes);
  }
}

export function escape(bytes: number[]): number[] {
  const out: number[] = [];
  let zeros = 0;
  for (const b of bytes) {
    if (zeros >= 2 && b <= 3) {
      out.push(3);
      zeros = 0;
    }
    out.push(b);
    zeros = b === 0 ? zeros + 1 : 0;
  }
  return out;
}

export function unescape(bytes: ArrayLike<number>): number[] {
  const out: number[] = [];
  let zeros = 0;
  for (let i = 0; i < bytes.length; i += 1) {
    if (zeros === 2 && bytes[i] === 3) {
      zeros = 0;
      continue;
    }
    zeros = bytes[i] === 0 ? zeros + 1 : 0;
    out.push(bytes[i]);
  }
  return out;
}

export interface SpsConfig {
  profile?: number;
  id?: number;
  /** log2_max_frame_num_minus4 as coded, i.e. before the 4 is added. */
  log2FrameNum?: number;
  pocType?: number;
  /** log2_max_pic_order_cnt_lsb_minus4 as coded. */
  log2PocLsb?: number;
  cycle?: number;
  /** pic_width_in_mbs_minus1 and pic_height_in_map_units_minus1 as coded. */
  widthMbs?: number;
  heightMbs?: number;
  crop?: [number, number, number, number];
  /** num_units_in_tick and time_scale. */
  timing?: [number, number];
}

export function sps(c: SpsConfig = {}): number[] {
  const profile = c.profile ?? 66;
  const w = new BitWriter().bits(profile, 8).bits(0, 8).bits(30, 8).ue(c.id ?? 0);
  if (profile === 100) w.ue(1).ue(0).ue(0).bit(0).bit(0);
  w.ue(c.log2FrameNum ?? 0);
  const pocType = c.pocType ?? 0;
  w.ue(pocType);
  if (pocType === 0) w.ue(c.log2PocLsb ?? 0);
  else if (pocType === 1) {
    w.bit(0).se(0).se(0).ue(c.cycle ?? 0);
    for (let i = 0; i < (c.cycle ?? 0); i += 1) w.se(0);
  }
  w.ue(1).bit(0); // max_num_ref_frames, gaps_in_frame_num_value_allowed_flag
  w.ue(c.widthMbs ?? 39).ue(c.heightMbs ?? 22);
  w.bit(1).bit(1); // frame_mbs_only_flag, direct_8x8_inference_flag
  if (c.crop) {
    w.bit(1);
    for (const value of c.crop) w.ue(value);
  } else w.bit(0);
  if (c.timing) w.bit(1).bit(0).bit(0).bit(0).bit(0).bit(1).bits(c.timing[0], 32).bits(c.timing[1], 32).bit(1);
  else w.bit(0);
  return [0x67, ...w.rbsp()];
}

export function pps(id = 0, spsId = 0): number[] {
  const w = new BitWriter().ue(id).ue(spsId).bit(0).bit(0).ue(0).ue(0).ue(0).bit(0).bits(0, 2);
  w.se(0).se(0).se(0).bit(1).bit(0).bit(0);
  return [0x68, ...w.rbsp()];
}

/** A slice NAL whose header is real and whose data is filler; enough for parse and toMp4, not for a decoder. */
export function slice(idr: boolean, c: SpsConfig = {}, filler = 24): number[] {
  const w = new BitWriter().ue(0).ue(idr ? 7 : 5).ue(0).bits(0, (c.log2FrameNum ?? 0) + 4);
  if (idr) w.ue(0);
  w.bits(0, (c.log2PocLsb ?? 0) + 4);
  return [idr ? 0x65 : 0x41, ...w.rbsp(), ...new Array(filler).fill(0xaa)];
}

export function annexB(...nals: number[][]): Uint8Array {
  return new Uint8Array(nals.flatMap((nal) => [0, 0, 0, 1, ...nal]));
}

/** The same parameter set with its leading ids replaced; `prefix` is the bytes before the first id. */
export function reid(nal: Uint8Array, prefix: number, ids: number[]): Uint8Array {
  const raw = unescape(nal);
  const bits: number[] = [];
  for (const byte of raw.slice(prefix)) for (let i = 7; i >= 0; i -= 1) bits.push((byte >> i) & 1);
  let end = bits.length;
  while (bits[end - 1] === 0) end -= 1;
  end -= 1;
  let at = 0;
  const w = new BitWriter();
  for (const id of ids) {
    let zeros = 0;
    while (bits[at] === 0) {
      zeros += 1;
      at += 1;
    }
    at += 1 + zeros;
    w.ue(id);
  }
  for (; at < end; at += 1) w.bit(bits[at]);
  return new Uint8Array([...raw.slice(0, prefix), ...w.rbsp()]);
}
