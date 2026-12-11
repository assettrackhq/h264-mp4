/**
 * Inputs a recorder or a damaged file can produce, and what each has to do: convert to a file
 * every decoder reads, or refuse with a message. Streams come from FFmpeg when they have to
 * decode, and from streams.ts when they have to be wrong in one exact way.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse, splitAnnexB, toMp4 } from "../src/h264.ts";
import { sniff } from "../src/sniff.ts";
import { annexB, BitWriter, pps, reid, slice, sps, type SpsConfig } from "./streams.ts";

const dir = mkdtempSync(join(tmpdir(), "h264-mp4-hardening-"));
let failed = 0;

function check(name: string, run: () => void) {
  try {
    run();
    console.log(`ok   ${name}`);
  } catch (error) {
    failed += 1;
    console.log(`FAIL ${name}: ${(error as Error).message}`);
  }
}

function throws(run: () => unknown, message: RegExp) {
  try {
    run();
  } catch (error) {
    if (!message.test((error as Error).message)) throw new Error(`threw "${(error as Error).message}", expected ${message}`);
    return;
  }
  throw new Error(`did not throw, expected ${message}`);
}

function equal(actual: unknown, expected: unknown, what = "value") {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) throw new Error(`${what} is ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)}`);
}

const ab = (bytes: Uint8Array) => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.length) as ArrayBuffer;
const concat = (...parts: Uint8Array[]) => new Uint8Array(parts.flatMap((part) => [...part]));

let counter = 0;
function encode(size: string, seconds: number, extra: string[] = []): Uint8Array {
  const path = join(dir, `clip-${counter++}.264`);
  execFileSync("ffmpeg", ["-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i", `testsrc=size=${size}:rate=25:duration=${seconds}`, "-pix_fmt", "yuv420p", "-c:v", "libx264", ...extra, "-y", path]);
  return new Uint8Array(readFileSync(path));
}

function frameHashes(path: string): string[] {
  return execFileSync("ffmpeg", ["-hide_banner", "-loglevel", "error", "-i", path, "-pix_fmt", "yuv420p", "-f", "framemd5", "-"])
    .toString()
    .split("\n")
    .filter((line) => line && !line.startsWith("#"))
    .map((line) => line.split(",").pop()!.trim());
}

/** Writes the stream, converts it, and returns the MP4's path after FFmpeg decoded it with nothing to say. */
function convert(stream: Uint8Array, name: string): { path: string; mp4: Uint8Array } {
  const { mp4 } = toMp4(stream, parse(stream));
  const path = join(dir, `${name}.mp4`);
  writeFileSync(path, mp4);
  for (const [tool, args] of [
    ["ffprobe", ["-v", "error", path]],
    ["ffmpeg", ["-v", "error", "-i", path, "-f", "null", "-"]],
  ] as const) {
    const run = spawnSync(tool, args, { encoding: "utf8" });
    if (run.status !== 0 || run.stderr.trim() !== "") throw new Error(`${tool} said: ${run.stderr.trim() || `exit ${run.status}`}`);
  }
  return { path, mp4 };
}

/** Every box of the single-track file by its four-letter type, found by walking the containers. */
function boxes(mp4: Uint8Array, from = 0, to = mp4.length): Record<string, { at: number; size: number }> {
  const view = new DataView(mp4.buffer, mp4.byteOffset, mp4.length);
  const found: Record<string, { at: number; size: number }> = {};
  for (let at = from; at + 8 <= to; ) {
    const size = view.getUint32(at);
    const type = String.fromCharCode(...mp4.subarray(at + 4, at + 8));
    found[type] = { at, size };
    if (["moov", "trak", "mdia", "minf", "stbl"].includes(type)) Object.assign(found, boxes(mp4, at + 8, at + size));
    at += size;
  }
  return found;
}

/** The parameter-set counts of the avcC box and the bytes it carries after the lists. */
function readAvcC(mp4: Uint8Array) {
  const view = new DataView(mp4.buffer, mp4.byteOffset, mp4.length);
  const at = mp4.findIndex((_, i) => mp4[i] === 0x61 && mp4[i + 1] === 0x76 && mp4[i + 2] === 0x63 && mp4[i + 3] === 0x43) - 4;
  if (at < 0) throw new Error("no avcC");
  const size = view.getUint32(at);
  let p = at + 8 + 5;
  const spsCount = mp4[p] & 0x1f;
  p += 1;
  for (let i = 0; i < spsCount; i += 1) p += 2 + view.getUint16(p);
  const ppsCount = mp4[p];
  p += 1;
  for (let i = 0; i < ppsCount; i += 1) p += 2 + view.getUint16(p);
  return { sps: spsCount, pps: ppsCount, extension: [...mp4.subarray(p, at + size)] };
}

const base: SpsConfig = {};
const header = (config: SpsConfig, ...extra: number[][]) => annexB(sps(config), pps(), slice(true, config), ...extra);

// 1. Parameter-set values that would loop for ever or read garbage.
check("1 log2_max_frame_num above 16 is refused", () => {
  throws(() => parse(header({ log2FrameNum: 13 })), /log2_max_frame_num/);
  parse(header({ log2FrameNum: 12 }));
});
check("1 log2_max_pic_order_cnt_lsb above 16 is refused", () => {
  throws(() => parse(header({ log2PocLsb: 2 ** 22 })), /log2_max_pic_order_cnt_lsb/);
  parse(header({ log2PocLsb: 12 }));
});
check("1 more than 255 entries in the picture order cycle are refused", () => {
  throws(() => parse(header({ pocType: 1, cycle: 256 })), /num_ref_frames_in_pic_order_cnt_cycle/);
  parse(header({ pocType: 1, cycle: 255 }));
});
check("1 an Exp-Golomb code of 40 zeros is refused", () => {
  const forty = [0x67, 66, 0, 30, ...new BitWriter().bits(0, 40).bit(1).rbsp()];
  throws(() => parse(annexB(forty, pps(), slice(true))), /Exp-Golomb/);
});
check("1 a parameter set that ends early is refused", () => {
  const whole = sps({ timing: [1, 50] });
  throws(() => parse(annexB(whole.slice(0, -5), pps(), slice(true))), /ends before/);
  throws(() => parse(annexB([0x67, 66, 0], pps(), slice(true))), /shorter/);
});

// 2. More than one parameter set.
const gop = encode("640x360", 2, ["-profile:v", "high", "-g", "25"]);
writeFileSync(join(dir, "gop.264"), gop);
const gopNals = splitAnnexB(gop);
const units = gopNals.map((nal) => gop.subarray(nal.start, nal.end));
const stream = (nals: Uint8Array[]) => concat(...nals.map((nal) => concat(new Uint8Array([0, 0, 0, 1]), nal)));
const firstSps = gopNals.findIndex((nal) => nal.type === 7);
const firstPps = gopNals.findIndex((nal) => nal.type === 8);

check("2 a new resolution partway through is refused", () => {
  const other = encode("320x240", 1, ["-profile:v", "high"]);
  throws(() => parse(concat(gop, other)), /changes size from 640x360 to 320x240/);
});
check("2 a parameter set redefined with other content is refused", () => {
  throws(() => parse(concat(annexB(pps()), gop)), /changes picture parameter set 0/);
  throws(() => parse(concat(annexB(sps({ profile: 100, crop: [0, 0, 0, 4] })), gop)), /changes sequence parameter set 0/);
});
check("2 parameter sets with new ids go into avcC and the file decodes", () => {
  const extra = [reid(units[firstSps], 4, [1]), reid(units[firstPps], 1, [1, 1])];
  const nals = [...units.slice(0, firstPps + 1), ...extra, ...units.slice(firstPps + 1)];
  const parsed = parse(stream(nals));
  equal([parsed.sps.length, parsed.pps.length], [2, 2], "parameter sets kept");
  const { path, mp4 } = convert(stream(nals), "two-ids");
  const avcC = readAvcC(mp4);
  equal([avcC.sps, avcC.pps], [2, 2], "counts in avcC");
  equal(frameHashes(path), frameHashes(join(dir, "gop.264")), "decoded frames");
});

// 3. A clip that starts mid-GOP.
check("3 pictures before the first IDR are dropped", () => {
  const firstSlice = gopNals.findIndex((nal) => nal.type === 1);
  const secondSps = gopNals.findIndex((nal, i) => nal.type === 7 && i > firstSps);
  if (secondSps < 0) throw new Error("the fixture repeats no parameter sets");
  const cut = stream(units.slice(firstSlice));
  const tail = stream(units.slice(secondSps));
  const parsed = parse(cut);
  equal([parsed.samples[0].key, parsed.frames, parsed.keyFrames], [true, parse(tail).frames, 1], "first sample, frames, key frames");
  writeFileSync(join(dir, "tail.264"), tail);
  const { path } = convert(cut, "mid-gop");
  equal(frameHashes(path), frameHashes(join(dir, "tail.264")), "decoded frames");
});
check("3 a stream with no IDR at all is refused", () => {
  throws(() => parse(annexB(sps(), pps(), slice(false), slice(false))), /No IDR/);
});

// 5. Sizes an MP4 header cannot hold.
check("5 an output past 4 GiB is refused", () => {
  const parsed = parse(header(base));
  parsed.samples[0].nals = [{ type: 1, start: 0, end: 0xffff_ffff }];
  throws(() => toMp4(new Uint8Array(16), parsed), /4 GiB/);
});
check("5 a duration past 32 bits is refused", () => {
  const stream = encode("352x288", 1, ["-profile:v", "baseline"]);
  throws(() => toMp4(stream, parse(stream), 0.0005), /too long/);
});

// 6. Geometry.
check("6 a crop as large as the picture is refused", () => {
  throws(() => parse(header({ crop: [200, 200, 0, 0] })), /crops/);
  throws(() => parse(header({ crop: [0, 0, 1000, 1000] })), /crops/);
});
check("6 a size outside 16 to 8192 is refused", () => {
  throws(() => parse(header({ widthMbs: 5_000_000 })), /accepts 16 to 8192/);
  throws(() => parse(header({ widthMbs: 512 })), /accepts 16 to 8192/);
  throws(() => parse(header({ heightMbs: 0, crop: [0, 0, 0, 4] })), /accepts 16 to 8192/);
  equal([parse(header({ widthMbs: 511 })).width, parse(header({ heightMbs: 511 })).height], [8192, 8192], "limits");
});

// 7. Frame rates.
check("7 an unusable frame rate override is refused", () => {
  const stream = header(base);
  const parsed = parse(stream);
  for (const fps of [0, -5, Number.NaN, Number.POSITIVE_INFINITY, 1e-9, 1e9]) throws(() => toMp4(stream, parsed, fps), /cannot be written/);
  equal(toMp4(stream, parsed, 30).fps, 30, "fps");
});
check("7 timing that no MP4 can hold falls back to the assumed rate", () => {
  for (const timing of [[1, 0xffffffff], [0xffffffff, 1]] as [number, number][]) {
    const stream = header({ timing });
    const parsed = parse(stream);
    equal(parsed.fps, null, "fps");
    const written = toMp4(stream, parsed);
    equal([written.fps, written.fpsAssumed], [25, true], "fps and assumed");
  }
  equal(parse(header({ timing: [1, 50] })).fps, 25, "usable timing");
});

// 8. Box sizes and the avcC extension.
check("8 mvhd, vmhd and tkhd have the sizes the format gives them", () => {
  const { path, mp4 } = convert(encode("640x360", 1, ["-profile:v", "high"]), "boxes");
  const all = boxes(mp4);
  equal([all.mvhd.size, all.vmhd.size, all.tkhd.size, all.mdhd.size], [108, 20, 92, 32], "mvhd, vmhd, tkhd, mdhd");
  const trace = spawnSync("ffmpeg", ["-v", "trace", "-i", path, "-f", "null", "-"], { encoding: "utf8" }).stderr;
  if (/overread end of atom/.test(trace)) throw new Error("ffmpeg overreads an atom");
});
check("8 avcC carries the chroma and bit-depth fields for High and none for Baseline", () => {
  const extension = (clip: Uint8Array) => readAvcC(toMp4(clip, parse(clip)).mp4).extension;
  equal(extension(encode("640x360", 1, ["-profile:v", "high"])), [0xfd, 0xf8, 0xf8, 0], "High");
  equal(extension(encode("352x288", 1, ["-profile:v", "baseline"])), [], "Baseline");
});

// 9. Start codes at the edges.
check("9 a start code at the end of the file yields no unit", () => {
  for (const tail of [[0, 0, 0, 1], [0, 0, 1], [0, 0, 0, 0, 0, 1]]) {
    const nals = splitAnnexB(concat(header(base), new Uint8Array(tail)));
    for (const nal of nals) if (nal.end <= nal.start) throw new Error("zero-length unit");
    const last = nals.at(-1)!;
    equal(last.type, 5, "last unit");
  }
});
check("9 zero bytes before a start code and units with the forbidden bit are dropped", () => {
  const stream = concat(annexB(sps(), pps()), new Uint8Array([0, 0, 0, 0, 0, 0, 0, 1, 0x80, 1, 2, 3, 0, 0, 0, 1]), annexB(slice(true)));
  const nals = splitAnnexB(stream);
  equal(nals.map((nal) => nal.type), [7, 8, 5], "types");
  for (const nal of nals) if (stream[nal.end - 1] === 0) throw new Error("a unit ends in a zero byte");
});

// 10. What counts as H.264.
check("10 a lone start code and a slice byte is not H.264", () => {
  equal(sniff(ab(new Uint8Array([1, 2, 3, 4, 0, 0, 1, 0x41, 9, 9, 9, 9, 9]))).kind, "unknown", "kind");
  equal(sniff(ab(new Uint8Array([0, 0, 0, 1, 0x65, 9, 9, 9, 9]))).convertible, false, "convertible");
});
check("10 H.264 needs an SPS with a known profile and a PPS", () => {
  equal(sniff(ab(annexB(sps(), pps(), slice(true)))).kind, "h264-annexb", "complete");
  equal(sniff(ab(annexB(sps()))).kind, "unknown", "SPS only");
  equal(sniff(ab(annexB(pps(), slice(true)))).kind, "unknown", "PPS only");
  equal(sniff(ab(annexB(sps({ profile: 1 }), pps()))).kind, "unknown", "profile 1");
});
check("10 H.265 needs a VPS and an SPS, and a stream of both ties to unknown", () => {
  const h265 = [[0x40, 0x01, 0x0c, 0x01], [0x42, 0x01, 0x01, 0x01], [0x44, 0x01, 0xc1, 0x72]];
  equal(sniff(ab(annexB(...h265))).kind, "h265-annexb", "H.265");
  equal(sniff(ab(annexB(h265[1], h265[2]))).kind, "unknown", "no VPS");
  equal(sniff(ab(annexB(...h265, sps(), pps()))).kind, "unknown", "tie");
});

process.exit(failed === 0 ? 0 : 1);
