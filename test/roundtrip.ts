/**
 * Every decoded frame of the written MP4 has to match FFmpeg's own decode of the raw stream,
 * in the same order: that is what proves nothing was re-encoded and nothing was reordered.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parse, toMp4 } from "../src/h264.ts";
import { sniff, findStartCode } from "../src/sniff.ts";

const dir = mkdtempSync(join(tmpdir(), "h264-mp4-"));
const ff = (...args: string[]) => execFileSync("ffmpeg", ["-hide_banner", "-loglevel", "error", ...args]);

const cases = [
  { name: "high-720p25", size: "1280x720", rate: "25", profile: "high", duration: "2", extra: [] as string[] },
  { name: "baseline-480p15", size: "640x480", rate: "15", profile: "baseline", duration: "2", extra: [] },
  { name: "main-576p12", size: "704x576", rate: "12", profile: "main", duration: "2", extra: [] },
  // Long enough for the picture order count to wrap several times inside one group.
  { name: "long-gop-12s", size: "640x360", rate: "25", profile: "high", duration: "12", extra: ["-g", "300"] },
  // B-pyramid reorders more deeply than the default, and every group is short.
  { name: "b-pyramid", size: "640x360", rate: "25", profile: "high", duration: "4", extra: ["-g", "25", "-bf", "3", "-x264-params", "b-pyramid=normal"] },
  { name: "no-b-frames", size: "352x288", rate: "10", profile: "baseline", duration: "3", extra: ["-bf", "0"] },
];

const frames = (path: string) =>
  execFileSync("ffmpeg", ["-hide_banner", "-loglevel", "error", "-i", path, "-pix_fmt", "yuv420p", "-f", "framemd5", "-"])
    .toString()
    .split("\n")
    .filter((line) => line && !line.startsWith("#"))
    .map((line) => line.split(",").pop()!.trim());

/** What FFmpeg and ffprobe print, at error level, while reading the file all the way through. */
const complaints = (path: string) =>
  [
    spawnSync("ffprobe", ["-v", "error", path], { encoding: "utf8" }),
    spawnSync("ffmpeg", ["-v", "error", "-i", path, "-f", "null", "-"], { encoding: "utf8" }),
  ]
    .map((run) => run.stderr.trim())
    .filter(Boolean)
    .join(" ");

let failed = 0;
for (const spec of cases) {
  const raw = join(dir, `${spec.name}.264`);
  ff("-f", "lavfi", "-i", `testsrc=size=${spec.size}:rate=${spec.rate}:duration=${spec.duration}`, "-pix_fmt", "yuv420p", "-c:v", "libx264", "-profile:v", spec.profile, ...spec.extra, "-y", raw);

  const bytes = new Uint8Array(readFileSync(raw));
  const found = sniff(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.length));
  const stream = bytes.subarray(Math.max(0, findStartCode(bytes, 0, 65536)));
  const parsed = parse(stream);
  const { mp4 } = toMp4(stream, parsed);
  const out = join(dir, `${spec.name}.mp4`);
  writeFileSync(out, mp4);

  const same = JSON.stringify(frames(raw)) === JSON.stringify(frames(out));
  const clean = complaints(out);
  const ok = found.kind === "h264-annexb" && same && clean === "";
  if (!ok) failed += 1;
  if (clean) console.log(clean);
  console.log(`${ok ? "ok  " : "FAIL"} ${spec.name} ${parsed.width}x${parsed.height} ${parsed.fps ?? "?"}fps ${parsed.frames} frames${parsed.reordered ? ", reordered" : ""}`);
}
process.exit(failed === 0 ? 0 : 1);
