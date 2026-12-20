#!/usr/bin/env python3
"""Turn a local VOD into captioned 9:16 clips with FFmpeg.

Two input modes:
  * --manifest clips.json : a list of {start, end, caption} objects
                            (also accepts one object, or {"clips": [...]})
  * --auto-detect         : find loud regions with FFmpeg's EBU R128 scanner

No speech recognition, Whisper, model, or network service is used. Auto-cut
captions are generic labels, not transcripts. Every output is a 1080x1920
H.264/AAC MP4 with the caption burned in using FFmpeg's drawtext filter.

Example manifest:
    [
      {"start": "00:01:15", "end": 104.5, "caption": "Proof, not adjectives."},
      {"start": 162, "end": "00:03:05", "caption": "Show the ledger."}
    ]
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

WIDTH = 1080
HEIGHT = 1920
DEFAULT_AUTO_CAPTION = "QAT · AUTO CUT · LOUDNESS HIGHLIGHT"
_EBUR_RE = re.compile(r"t:\s*([0-9]+(?:\.[0-9]+)?).*?M:\s*(-?[0-9]+(?:\.[0-9]+)?)")


class ClipError(Exception):
    """A user-facing clipping error."""


@dataclass(frozen=True)
class ClipSpec:
    start: float
    end: float
    caption: str
    origin: str  # "manifest" or "auto"

    @property
    def duration(self) -> float:
        return self.end - self.start


def parse_time(value: Any, label: str) -> float:
    """Accept seconds (number or numeric string), MM:SS, or HH:MM:SS."""
    if isinstance(value, bool) or value is None:
        raise ClipError(f"{label} must be seconds or a time like 00:01:15 (got {value!r})")
    seconds: float
    if isinstance(value, (int, float)):
        seconds = float(value)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ClipError(f"{label} must not be empty")
        if ":" in text:
            parts = text.split(":")
            if len(parts) not in (2, 3):
                raise ClipError(f"{label} must be seconds, MM:SS, or HH:MM:SS (got {value!r})")
            try:
                numbers = [float(part) for part in parts]
            except ValueError as exc:
                raise ClipError(f"{label} is not a valid time: {value!r}") from exc
            if any(not math.isfinite(number) or number < 0 for number in numbers):
                raise ClipError(f"{label} must contain non-negative numbers (got {value!r})")
            if len(numbers) == 2:
                minutes, secs = numbers
                if secs >= 60:
                    raise ClipError(f"{label} seconds must be under 60 (got {value!r})")
                seconds = minutes * 60 + secs
            else:
                hours, minutes, secs = numbers
                if minutes >= 60 or secs >= 60:
                    raise ClipError(f"{label} minutes and seconds must be under 60 (got {value!r})")
                seconds = hours * 3600 + minutes * 60 + secs
        else:
            try:
                seconds = float(text)
            except ValueError as exc:
                raise ClipError(f"{label} is not a valid time: {value!r}") from exc
    else:
        raise ClipError(f"{label} must be seconds or a time like 00:01:15 (got {type(value).__name__})")

    if not math.isfinite(seconds) or seconds < 0:
        raise ClipError(f"{label} must be a non-negative, finite time (got {value!r})")
    return seconds


def load_manifest(path: Path) -> list[ClipSpec]:
    if not path.is_file():
        raise ClipError(f"manifest not found: {path}")
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ClipError(f"could not read manifest {path}: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ClipError(
            f"manifest is not valid JSON ({path}, line {exc.lineno}, column {exc.colno}): {exc.msg}"
        ) from exc

    if isinstance(data, list):
        entries: Any = data
    elif isinstance(data, dict) and "clips" in data:
        entries = data["clips"]
    elif isinstance(data, dict) and "start" in data and "end" in data:
        entries = [data]
    else:
        raise ClipError(
            "manifest must be a list of {start, end, caption} objects, "
            "one such object, or {\"clips\": [...]}"
        )

    if not isinstance(entries, list) or not entries:
        raise ClipError("manifest contains no clips")

    specs: list[ClipSpec] = []
    for index, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            raise ClipError(f"clip {index}: expected an object with start, end, and caption")
        if "start" not in entry or "end" not in entry:
            raise ClipError(f"clip {index}: 'start' and 'end' are required")
        start = parse_time(entry["start"], f"clip {index} start")
        end = parse_time(entry["end"], f"clip {index} end")
        if end <= start:
            raise ClipError(f"clip {index}: end ({end:g}s) must be greater than start ({start:g}s)")
        caption = entry.get("caption")
        if not isinstance(caption, str) or not caption.strip():
            raise ClipError(f"clip {index}: 'caption' must be a non-empty string")
        if len(caption) > 400:
            raise ClipError(f"clip {index}: caption is too long (maximum 400 characters)")
        specs.append(ClipSpec(start=start, end=end, caption=caption, origin="manifest"))
    return specs


def resolve_ffmpeg(value: str) -> Path:
    candidate = Path(value).expanduser()
    if candidate.is_file():
        return candidate.resolve()
    found = shutil.which(value)
    if found:
        return Path(found).resolve()
    raise ClipError(
        f"FFmpeg was not found ({value!r}). Install FFmpeg, add it to PATH, "
        "or pass --ffmpeg /path/to/ffmpeg."
    )


def check_ffmpeg_capabilities(ffmpeg: Path) -> None:
    """Fail early with a useful message if drawtext or libx264 is missing."""
    try:
        filters = subprocess.run(
            [str(ffmpeg), "-hide_banner", "-filters"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        encoders = subprocess.run(
            [str(ffmpeg), "-hide_banner", "-encoders"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ClipError(f"could not run FFmpeg at {ffmpeg}: {exc}") from exc

    filters_text = filters.stdout if filters.returncode == 0 else ""
    if not re.search(r"\bdrawtext\b", filters_text):
        raise ClipError(
            "This FFmpeg build does not include the drawtext filter (libfreetype). "
            "Install a full FFmpeg build, or point --ffmpeg at one that has drawtext."
        )
    if encoders.returncode != 0 or not re.search(r"\blibx264\b", encoders.stdout):
        raise ClipError("This FFmpeg build does not include the libx264 encoder (needed for H.264).")


def find_font(explicit: str | None) -> Path:
    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_file():
            raise ClipError(f"caption font not found: {path}")
        return path.resolve()

    candidates: list[Path] = []
    if os.name == "nt":
        fonts = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
        candidates.extend(
            [
                fonts / "segoeuib.ttf",
                fonts / "bahnschrift.ttf",
                fonts / "arialbd.ttf",
                fonts / "tahomabd.ttf",
            ]
        )
    elif sys.platform == "darwin":
        candidates.extend(
            [
                Path("/System/Library/Fonts/Supplemental/Arial Bold.ttf"),
                Path("/System/Library/Fonts/Supplemental/Arial.ttf"),
                Path("/System/Library/Fonts/Helvetica.ttc"),
            ]
        )
    else:
        candidates.extend(
            [
                Path("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
                Path("/usr/share/fonts/truetype/liberation2/LiberationSans-Bold.ttf"),
                Path("/usr/share/fonts/TTF/DejaVuSans-Bold.ttf"),
                Path("/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf"),
            ]
        )

    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    raise ClipError(
        "No default caption font was found. Pass --font /path/to/font.ttf "
        "(a bold font with the glyphs your captions need)."
    )


def layout_caption(caption: str) -> tuple[str, int]:
    """Wrap a caption for a 1080px-wide 9:16 frame. Keep at most four lines."""
    clean = re.sub(r"\s+", " ", caption).strip()
    for font_size, width in ((64, 24), (56, 27)):
        lines = textwrap.wrap(
            clean,
            width=width,
            break_long_words=True,
            break_on_hyphens=True,
            replace_whitespace=True,
            drop_whitespace=True,
        )
        if len(lines) <= 4:
            return "\n".join(lines), font_size

    lines = textwrap.wrap(clean, width=27, break_long_words=True, break_on_hyphens=True)[:4]
    if lines:
        last = lines[-1]
        lines[-1] = (last[:-1] if len(last) >= 27 else last).rstrip() + "…"
    return "\n".join(lines), 56


def scan_loudness(ffmpeg: Path, vod: Path, threshold: float) -> list[tuple[float, float]]:
    """Return (time, momentary LUFS) samples using FFmpeg's EBU R128 filter."""
    command = [
        str(ffmpeg),
        "-hide_banner",
        "-nostdin",
        "-nostats",
        "-loglevel",
        "verbose",
        "-i",
        str(vod),
        "-vn",
        "-sn",
        "-dn",
        "-af",
        "ebur128=framelog=verbose",
        "-f",
        "null",
        "-",
    ]
    print("Scanning loudness with FFmpeg EBU R128...")
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError as exc:
        raise ClipError(f"could not start FFmpeg loudness scan: {exc}") from exc

    samples: list[tuple[float, float]] = []
    tail: deque[str] = deque(maxlen=8)
    try:
        assert process.stderr is not None
        for line in process.stderr:
            tail.append(line.rstrip())
            if "Parsed_ebur128" not in line:
                continue
            match = _EBUR_RE.search(line)
            if not match:
                continue
            timestamp = float(match.group(1))
            loudness = float(match.group(2))
            if math.isfinite(timestamp) and math.isfinite(loudness):
                samples.append((timestamp, loudness))
        returncode = process.wait()
    except BaseException:
        process.kill()
        process.wait()
        raise

    if returncode != 0:
        detail = " | ".join(tail[-3:])
        raise ClipError(f"FFmpeg loudness scan failed (exit {returncode}). {detail}".strip())
    if not samples:
        raise ClipError(
            "No loudness samples were found. --auto-detect needs an audio track in the VOD "
            "(and an FFmpeg build with the ebur128 filter)."
        )
    return samples


def auto_detect_clips(
    samples: list[tuple[float, float]],
    *,
    threshold: float,
    min_gap: float,
    min_clip: float,
    max_clip: float,
    pad_before: float,
    pad_after: float,
    max_clips: int,
    caption: str,
) -> list[ClipSpec]:
    """Turn loudness samples into a handful of padded, merged highlight spans."""
    end_of_audio = max(0.0, samples[-1][0] + 0.1)
    raw_regions: list[tuple[float, float]] = []
    region_start: float | None = None
    region_end = 0.0

    for timestamp, loudness in samples:
        if loudness >= threshold:
            if region_start is None:
                region_start = max(0.0, timestamp - 0.1)
            region_end = min(end_of_audio, timestamp + 0.1)
        elif region_start is not None:
            raw_regions.append((region_start, region_end))
            region_start = None
    if region_start is not None:
        raw_regions.append((region_start, region_end))

    if not raw_regions:
        raise ClipError(
            f"No audio reached the loudness threshold ({threshold:.1f} LUFS). "
            "Try a lower --threshold (for example -30) or use a manifest."
        )

    merged: list[tuple[float, float]] = []
    for start, end in raw_regions:
        if merged and start - merged[-1][1] <= min_gap:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))

    padded: list[tuple[float, float]] = []
    for start, end in merged:
        start = max(0.0, start - pad_before)
        end = min(end_of_audio, end + pad_after)
        if end - start >= min_clip:
            padded.append((start, end))

    if not padded:
        raise ClipError(
            f"Loud regions were found, but none lasted the minimum {min_clip:g}s. "
            "Lower --min-clip or adjust --threshold."
        )

    spans: list[tuple[float, float]] = []
    for start, end in padded:
        duration = end - start
        if duration <= max_clip:
            spans.append((start, end))
            continue
        parts = math.ceil(duration / max_clip)
        chunk = duration / parts
        for index in range(parts):
            part_start = start + index * chunk
            part_end = end if index == parts - 1 else start + (index + 1) * chunk
            if part_end - part_start >= min_clip - 1e-6:
                spans.append((part_start, part_end))

    if not spans:
        raise ClipError("No auto-detected span survived the minimum/maximum clip length settings.")

    def mean_loudness(start: float, end: float) -> float:
        values = [loudness for timestamp, loudness in samples if start <= timestamp <= end]
        return sum(values) / len(values) if values else -120.0

    ranked = sorted(
        ((start, end, mean_loudness(start, end)) for start, end in spans),
        key=lambda item: (-item[2], item[0]),
    )
    selected = sorted(ranked[:max_clips], key=lambda item: item[0])
    return [
        ClipSpec(start=start, end=end, caption=caption, origin="auto")
        for start, end, _score in selected
    ]


def filename_time(seconds: float) -> str:
    whole = max(0, int(round(seconds)))
    hours, remainder = divmod(whole, 3600)
    minutes, secs = divmod(remainder, 60)
    if hours:
        return f"{hours:02d}h{minutes:02d}m{secs:02d}s"
    return f"{minutes:02d}m{secs:02d}s"


def output_name(index: int, spec: ClipSpec) -> str:
    prefix = "auto" if spec.origin == "auto" else "clip"
    return f"{prefix}_{index:02d}_{filename_time(spec.start)}-{filename_time(spec.end)}.mp4"


def build_filtergraph(label_file: str, caption_file: str, caption_size: int) -> str:
    return (
        "[0:v:0]split=2[bg][fg];"
        f"[bg]scale={WIDTH}:{HEIGHT}:force_original_aspect_ratio=increase,"
        f"crop={WIDTH}:{HEIGHT},gblur=sigma=34:steps=2,"
        "eq=brightness=-0.20:saturation=0.78[bg2];"
        f"[fg]scale={WIDTH}:{HEIGHT}:force_original_aspect_ratio=decrease:"
        "force_divisible_by=2[fg2];"
        "[bg2][fg2]overlay=(W-w)/2:(H-h)/2:shortest=1,setsar=1,"
        f"drawtext=fontfile=font.ttf:textfile={label_file}:expansion=none:"
        "fontsize=25:fontcolor=0x00E5FF:borderw=2:bordercolor=0x040507@0.95:"
        "box=1:boxcolor=0x040507@0.60:boxborderw=14:x=58:y=58,"
        f"drawtext=fontfile=font.ttf:textfile={caption_file}:expansion=none:"
        f"fontsize={caption_size}:fontcolor=0xF2F5F7:line_spacing=12:"
        "borderw=3:bordercolor=0x040507@0.95:"
        "box=1:boxcolor=0x040507@0.76:boxborderw=28:"
        "x=(w-text_w)/2:y=h*0.765-text_h/2[v]"
    )


def build_ffmpeg_command(
    ffmpeg: Path,
    vod: Path,
    output: Path,
    spec: ClipSpec,
    label_file: str,
    caption_file: str,
    caption_size: int,
    overwrite: bool,
) -> list[str]:
    return [
        str(ffmpeg),
        "-hide_banner",
        "-nostdin",
        "-loglevel",
        "error",
        "-stats",
        "-y" if overwrite else "-n",
        "-ss",
        f"{spec.start:.3f}",
        "-i",
        str(vod),
        "-t",
        f"{spec.duration:.3f}",
        "-filter_complex",
        build_filtergraph(label_file, caption_file, caption_size),
        "-map",
        "[v]",
        "-map",
        "0:a:0?",
        "-map_metadata",
        "-1",
        "-c:v",
        "libx264",
        "-preset",
        "medium",
        "-crf",
        "19",
        "-pix_fmt",
        "yuv420p",
        "-c:a",
        "aac",
        "-b:a",
        "192k",
        "-ar",
        "48000",
        "-movflags",
        "+faststart",
        str(output),
    ]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="slice_clip.py",
        description=(
            "Create captioned 1080x1920 H.264/AAC clips from a local VOD using FFmpeg. "
            "No Whisper, speech recognition, or network access is used."
        ),
    )
    parser.add_argument("vod", type=Path, help="path to the local source video")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--manifest",
        type=Path,
        metavar="JSON",
        help="JSON list of {start, end, caption} objects (or {\"clips\": [...]})",
    )
    source.add_argument(
        "--auto-detect",
        action="store_true",
        help="find loud regions with EBU R128 momentary loudness (no transcription)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("clips"),
        metavar="DIR",
        help="output directory (default: ./clips)",
    )
    parser.add_argument(
        "--ffmpeg",
        default="ffmpeg",
        metavar="PATH",
        help="FFmpeg executable (default: ffmpeg on PATH)",
    )
    parser.add_argument("--font", metavar="PATH", help="bold font file for drawtext captions")
    parser.add_argument(
        "--threshold",
        type=float,
        default=-24.0,
        metavar="LUFS",
        help="auto-detect: momentary loudness threshold (default: -24.0 LUFS)",
    )
    parser.add_argument(
        "--min-gap",
        type=float,
        default=6.0,
        metavar="SEC",
        help="auto-detect: merge loud regions separated by up to this gap (default: 6s)",
    )
    parser.add_argument(
        "--min-clip",
        type=float,
        default=8.0,
        metavar="SEC",
        help="auto-detect: drop regions shorter than this (default: 8s)",
    )
    parser.add_argument(
        "--max-clip",
        type=float,
        default=45.0,
        metavar="SEC",
        help="auto-detect: split regions longer than this (default: 45s)",
    )
    parser.add_argument(
        "--pad-before",
        type=float,
        default=2.0,
        metavar="SEC",
        help="auto-detect: lead-in padding (default: 2s)",
    )
    parser.add_argument(
        "--pad-after",
        type=float,
        default=2.5,
        metavar="SEC",
        help="auto-detect: tail padding (default: 2.5s)",
    )
    parser.add_argument(
        "--max-clips",
        type=int,
        default=5,
        metavar="N",
        help="auto-detect: keep at most N highest-loudness spans (default: 5)",
    )
    parser.add_argument(
        "--auto-caption",
        default=DEFAULT_AUTO_CAPTION,
        metavar="TEXT",
        help=(
            "auto-detect: generic on-screen caption for every auto cut "
            f"(default: {DEFAULT_AUTO_CAPTION!r}); not a transcript"
        ),
    )
    parser.add_argument("--overwrite", action="store_true", help="replace existing output clips")
    parser.add_argument("--dry-run", action="store_true", help="print the plan; render nothing")
    return parser


def validate_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.auto_detect:
        if not -70.0 <= args.threshold <= 0.0:
            parser.error("--threshold must be between -70 and 0 LUFS")
        if args.min_clip <= 0:
            parser.error("--min-clip must be greater than 0")
        if args.max_clip < args.min_clip:
            parser.error("--max-clip must be greater than or equal to --min-clip")
        if args.min_gap < 0 or args.pad_before < 0 or args.pad_after < 0:
            parser.error("--min-gap, --pad-before, and --pad-after must be non-negative")
        if args.max_clips < 1:
            parser.error("--max-clips must be at least 1")
        if not args.auto_caption or not args.auto_caption.strip():
            parser.error("--auto-caption must not be empty (auto cuts are not transcribed)")


def use_utf8_stdio() -> None:
    """Keep captions readable in Windows terminals that default to cp1252."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def main(argv: list[str] | None = None) -> int:
    use_utf8_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    validate_args(parser, args)

    vod = args.vod.expanduser()
    if not vod.is_file():
        print(f"error: VOD not found: {vod}", file=sys.stderr)
        return 2
    vod = vod.resolve()

    try:
        ffmpeg = resolve_ffmpeg(args.ffmpeg)
        check_ffmpeg_capabilities(ffmpeg)
        font = find_font(args.font)

        if args.manifest is not None:
            clips = load_manifest(args.manifest.expanduser())
            source_description = f"manifest: {args.manifest}"
        else:
            samples = scan_loudness(ffmpeg, vod, args.threshold)
            clips = auto_detect_clips(
                samples,
                threshold=args.threshold,
                min_gap=args.min_gap,
                min_clip=args.min_clip,
                max_clip=args.max_clip,
                pad_before=args.pad_before,
                pad_after=args.pad_after,
                max_clips=args.max_clips,
                caption=args.auto_caption,
            )
            source_description = (
                f"auto loudness: >= {args.threshold:.1f} LUFS, "
                f"min-gap {args.min_gap:g}s, {args.min_clip:g}-{args.max_clip:g}s, "
                f"top {args.max_clips}"
            )

        out_dir = args.out_dir.expanduser().resolve()
        outputs: list[Path] = []
        for index, spec in enumerate(clips, 1):
            output = out_dir / output_name(index, spec)
            outputs.append(output)
            if output.exists() and not args.overwrite:
                raise ClipError(
                    f"output already exists: {output}. Pass --overwrite to replace it, "
                    "or choose a different --out-dir."
                )
        if out_dir.exists() and not out_dir.is_dir():
            raise ClipError(f"--out-dir is not a directory: {out_dir}")
        if not args.dry_run:
            out_dir.mkdir(parents=True, exist_ok=True)

        print(f"VOD     : {vod}")
        print(f"Source  : {source_description}")
        print(f"Output  : {out_dir} ({len(clips)} clip{'s' if len(clips) != 1 else ''}, {WIDTH}x{HEIGHT}, H.264/AAC)")
        print(f"Font    : {font}")
        for index, (spec, output) in enumerate(zip(clips, outputs), 1):
            print(
                f"  [{index}/{len(clips)}] {spec.start:8.3f}s -> {spec.end:8.3f}s "
                f"({spec.duration:6.2f}s)  {output.name}"
            )
            one_line_caption = re.sub(r"\s+", " ", spec.caption).strip()
            print(f"           caption: {one_line_caption}")

        if args.dry_run:
            print("Dry run: no clips rendered.")
            return 0

        with tempfile.TemporaryDirectory(prefix="qat-stream-clip-") as temp_name:
            temp_dir = Path(temp_name)
            # drawtext paths stay colon-free by using relative names inside cwd.
            shutil.copyfile(font, temp_dir / "font.ttf")
            for index, (spec, output) in enumerate(zip(clips, outputs), 1):
                wrapped, caption_size = layout_caption(spec.caption)
                caption_name = f"caption_{index:02d}.txt"
                label_name = f"label_{index:02d}.txt"
                # Write LF-only bytes: FFmpeg 9.1's drawtext mishandles CRLF
                # textfiles on Windows (it draws only the first two lines).
                (temp_dir / caption_name).write_bytes((wrapped + "\n").encode("utf-8"))
                label_text = (
                    f"QAT // AUTO CUT {index:02d}"
                    if spec.origin == "auto"
                    else "QAT // STREAM CUT"
                )
                (temp_dir / label_name).write_bytes(label_text.encode("utf-8"))

                command = build_ffmpeg_command(
                    ffmpeg,
                    vod,
                    output,
                    spec,
                    label_name,
                    caption_name,
                    caption_size,
                    args.overwrite,
                )
                print(f"Rendering {index}/{len(clips)}: {output.name}...", flush=True)
                try:
                    completed = subprocess.run(
                        command,
                        cwd=temp_dir,
                        stdin=subprocess.DEVNULL,
                        check=False,
                    )
                except OSError as exc:
                    raise ClipError(f"could not start FFmpeg: {exc}") from exc
                if completed.returncode != 0:
                    try:
                        if output.exists():
                            output.unlink()
                    except OSError:
                        pass
                    raise ClipError(
                        f"FFmpeg failed on clip {index} (exit {completed.returncode}). "
                        "See the FFmpeg error above; no further clips were attempted."
                    )
                if not output.is_file() or output.stat().st_size == 0:
                    raise ClipError(f"FFmpeg finished but no output was written: {output}")

        print(f"Done. {len(clips)} clip{'s' if len(clips) != 1 else ''} written to {out_dir}")
        return 0
    except ClipError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
