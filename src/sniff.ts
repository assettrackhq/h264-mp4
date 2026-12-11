/**
 * What is this file? Signature sniffing for the video a vehicle recorder hands over.
 * No dependencies and no network: everything here runs on an ArrayBuffer in the page.
 */

export type Kind =
  | "h264-annexb"
  | "h265-annexb"
  | "mp4"
  | "avi"
  | "matroska"
  | "asf"
  | "dhav"
  | "ifv"
  | "zip"
  | "pdf"
  | "unknown";

export interface Sniffed {
  kind: Kind;
  /** What to tell the person, in one sentence. */
  label: string;
  /** True when this tool can turn it into something a player opens. */
  convertible: boolean;
}

const ascii = (bytes: Uint8Array, at: number, text: string) => {
  for (let i = 0; i < text.length; i += 1) if (bytes[at + i] !== text.charCodeAt(i)) return false;
  return true;
};

/** The first Annex B start code (3 or 4 bytes) within the first `limit` bytes, or -1. */
export function findStartCode(bytes: Uint8Array, from = 0, limit = bytes.length): number {
  const end = Math.min(limit, bytes.length) - 3;
  for (let i = from; i < end; i += 1) {
    if (bytes[i] === 0 && bytes[i + 1] === 0) {
      if (bytes[i + 2] === 1) return i;
      if (bytes[i + 2] === 0 && bytes[i + 3] === 1) return i;
    }
  }
  return -1;
}

/**
 * Annex B carries no header, so the codec is read off the NAL types that follow the start
 * codes: H.264 numbers the sequence parameter set 7, H.265 puts it at 33 in a two-byte header.
 */
function annexbCodec(bytes: Uint8Array, start: number): Kind | null {
  let seen264 = 0;
  let seen265 = 0;
  let at = start;
  for (let n = 0; n < 24 && at >= 0; n += 1) {
    const payload = at + (bytes[at + 2] === 1 ? 3 : 4);
    const first = bytes[payload];
    if (first === undefined) break;
    if ((first & 0x80) === 0) {
      const t264 = first & 0x1f;
      const t265 = (first >> 1) & 0x3f;
      if (t264 === 7 || t264 === 8 || t264 === 5 || t264 === 1) seen264 += 1;
      if (t265 === 32 || t265 === 33 || t265 === 34 || t265 === 19 || t265 === 1) seen265 += 1;
    }
    at = findStartCode(bytes, payload + 1);
  }
  if (seen264 === 0 && seen265 === 0) return null;
  // An H.264 SPS or PPS is unambiguous; H.265 wins only when nothing read as H.264.
  return seen264 >= seen265 ? "h264-annexb" : "h265-annexb";
}

export function sniff(buffer: ArrayBuffer): Sniffed {
  const bytes = new Uint8Array(buffer);
  const say = (kind: Kind, label: string, convertible = false): Sniffed => ({ kind, label, convertible });

  if (ascii(bytes, 0, "DHAV")) {
    return say("dhav", "A Dahua DHAV recording. The stream inside is compressed in the vendor's own container, so a player needs Dahua's own tool or FFmpeg.");
  }
  if (ascii(bytes, 0, "%PDF")) {
    return say("pdf", "A PDF. Some fleet platforms export a printed report rather than the footage — download the clip again and pick the video, not the report.");
  }
  if (bytes[0] === 0x50 && bytes[1] === 0x4b) {
    return say("zip", "A ZIP archive. Unzip it first: the download usually holds the clip, a player and sometimes a signature file.");
  }
  if (ascii(bytes, 4, "ftyp")) {
    return say("mp4", "An MP4 or MOV. This already has a container, so it opens in any player — if it will not play, the download is truncated.");
  }
  if (ascii(bytes, 0, "RIFF") && ascii(bytes, 8, "AVI ")) {
    return say("avi", "An AVI. VLC opens it as it is; a browser usually will not.");
  }
  if (bytes[0] === 0x1a && bytes[1] === 0x45 && bytes[2] === 0xdf && bytes[3] === 0xa3) {
    return say("matroska", "A Matroska or WebM file. It has a container already and opens in VLC.");
  }
  if (bytes[0] === 0x30 && bytes[1] === 0x26 && bytes[2] === 0xb2 && bytes[3] === 0x75) {
    return say("asf", "An ASF or WMV file, which some older recorders write. VLC opens it; a browser usually will not.");
  }
  // The IFV demuxer in FFmpeg keys off this string; the header is not a stream a player reads.
  if (findIfv(bytes)) {
    return say("ifv", "An IFV recording. The stream sits inside a proprietary header, so FFmpeg's ifv demuxer or the vendor's player is the way in.");
  }

  const start = findStartCode(bytes, 0, 4096);
  if (start >= 0) {
    const codec = annexbCodec(bytes, start);
    if (codec === "h264-annexb") {
      return say(
        "h264-annexb",
        start === 0
          ? "A raw H.264 stream with no container — the usual shape of a file pulled off a recorder's card."
          : `A raw H.264 stream behind a ${start}-byte header, which is how several recorders write their exports.`,
        true,
      );
    }
    if (codec === "h265-annexb") {
      return say("h265-annexb", "A raw H.265 stream with no container. This tool wraps H.264 only; FFmpeg handles H.265 in one command.");
    }
  }
  return say("unknown", "Not a stream this tool recognises. If the recorder's own player opens it, it is a vendor container rather than raw video.");
}

function findIfv(bytes: Uint8Array): boolean {
  const limit = Math.min(bytes.length - 3, 512);
  for (let i = 0; i < limit; i += 1) if (ascii(bytes, i, "FVIH") || ascii(bytes, i, "IFVH")) return true;
  return false;
}
