/**
 * Peak memory of a conversion, read from the process's own high-water mark, so this runs in a
 * process of its own. A stream of many tiny pictures is the worst case: what a picture costs
 * outside its bytes is paid once per picture.
 */
import { parse, toMp4 } from "../src/h264.ts";
import { annexB, pps, slice, sps } from "./streams.ts";

const PICTURES = 300_000;
// Node itself, the input, the output and one parse entry per picture; the bound has room for
// the allocator and none for a per-picture object in every table.
const LIMIT_MB = 450;

const head = annexB(sps(), pps(), slice(true));
const picture = annexB(slice(false, {}, 20));
const input = new Uint8Array(head.length + picture.length * PICTURES);
input.set(head, 0);
for (let i = 0; i < PICTURES; i += 1) input.set(picture, head.length + i * picture.length);

const parsed = parse(input);
const { mp4 } = toMp4(input, parsed);
const peakMb = Math.round((process.resourceUsage().maxRSS * 1024) / 1e6);
const ok = parsed.frames === PICTURES + 1 && peakMb <= LIMIT_MB;
console.log(`${ok ? "ok  " : "FAIL"} memory: ${PICTURES + 1} pictures, ${Math.round(input.length / 1e6)} MB in, ${Math.round(mp4.length / 1e6)} MB out, peak ${peakMb} MB (limit ${LIMIT_MB})`);
process.exit(ok ? 0 : 1);
