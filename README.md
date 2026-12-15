# h264-mp4

A raw H.264 (Annex B) stream read and wrapped in an MP4. No dependencies, no network, no
re-encoding: the picture data is copied byte for byte and only a container is written around it.

Vehicle recorders — dash cams, MDVRs, the servers behind JT/T 1078 — hand over files that hold a
stream and nothing else. A media player has no duration, no frame rate and no track to read, so it
refuses the file, and the usual way out is to upload the clip to a conversion site. For footage that
will be argued over in a claim, that is the wrong trade.

```ts
import { sniff, findStartCode, parse, toMp4 } from "@assettrackhq/h264-mp4";

const bytes = new Uint8Array(await file.arrayBuffer());
const found = sniff(bytes.buffer);          // names the format from its first bytes
if (found.convertible) {
  const stream = bytes.subarray(Math.max(0, findStartCode(bytes, 0, 65536)));
  const parsed = parse(stream);             // resolution, profile, level, fps, frames
  const { mp4 } = toMp4(stream, parsed);    // an MP4 holding the same frames
}
```

## What it does

- **Identifies the file** by signature, not by extension: raw H.264, raw H.265, MP4, AVI, ASF,
  Matroska, Dahua DHAV, IFV, ZIP, PDF.
- **Skips a vendor header.** Several recorders write their own bytes before the first start code.
- **Reads the sequence parameter set:** resolution with cropping applied, profile, level, and the
  frame rate when the stream carries timing of its own.
- **Puts B-frames back in display order.** The picture order count is read out of each slice header
  and written as composition offsets, so motion is not played out of step.
- **Starts at the first IDR picture.** Pictures before it cannot be decoded and are dropped; a
  stream with no IDR picture is refused.
- **Writes a plain MP4:** `ftyp`, `moov` with an `avcC` built from the parameter sets, and `mdat`
  holding the same NAL units with length prefixes.

## What it does not do

- H.265 is identified but not wrapped.
- Vendor containers (`.dav`, `.ifv`) are identified, not decoded. FFmpeg reads IFV.
- Audio is dropped: these files rarely carry it, and a claim is argued on the picture.
- A stream that changes size or redefines a parameter set partway through is refused, with a
  message to split the file at the change. Parameter sets with new ids are kept in the `avcC`.
- An output over 4 GiB is refused: the sample tables use 32-bit offsets.
- A frame rate that is not finite and positive, or that the 90 kHz clock cannot hold, is refused as
  an override. Timing in the stream that fails the same test is ignored and 25 fps is assumed,
  which `fpsAssumed` reports.
- Field-coded (interlaced) pictures are wrapped in decode order, which the result reports.

## Tests

`npm test` builds fixtures with FFmpeg, converts them, and compares every decoded frame against
FFmpeg's own decode of the raw stream. It needs `ffmpeg` and `ffprobe` on the path.

## In the browser

The same conversion with nothing to install at <https://fleetsight.app/tools/h264-file-player/>,
built on this package: the clip is read and played in the page and never leaves the device.

## Licence

Apache-2.0, alongside the protocol libraries at [github.com/assettrackhq](https://github.com/assettrackhq):
[jt808](https://github.com/assettrackhq/jt808), [n9m](https://github.com/assettrackhq/n9m) and
[howen](https://github.com/assettrackhq/howen). Reading a camera's protocol and reading its files
are the same problem from two ends.
