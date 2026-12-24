#!/usr/bin/env python3
"""Builds the narrated walkthrough video from video/scenes.py.

    python3 video/build.py            # render everything into video/out/
    python3 video/build.py --only 3   # one scene, for checking a change

Pipeline: every scene is an HTML page with progressively revealed steps. Each
step is screenshotted with headless Chromium and paired with one narration
line; ffmpeg turns each pair into a clip as long as its audio and joins them.
Narration audio is cached by content hash, so editing one line re-voices one
line.

Voice: ElevenLabs when ELEVENLABS_API_KEY is set (ELEVENLABS_VOICE_ID and
ELEVENLABS_MODEL optional), otherwise the macOS `say` voice in SAY_VOICE.
The key is read from the environment only and is never written anywhere.

Needs: ffmpeg, Python `playwright` with Chromium installed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "out"
CACHE = OUT / "cache"
W, H, FPS = 1920, 1080, 30
PAD = 0.45          # silence after each line, seconds
SCENE_PAD = 0.5     # extra silence at the end of a scene

sys.path.insert(0, str(HERE))
import scenes as content  # noqa: E402


def run(*cmd: str) -> None:
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"{' '.join(cmd[:6])} ... failed:\n{r.stderr[-1500:]}")


def duration(path: Path) -> float:
    r = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(path)],
                       capture_output=True, text=True, check=True)
    return float(r.stdout.strip())


# --- narration ---------------------------------------------------------------
def voice_id() -> str:
    if os.environ.get("ELEVENLABS_API_KEY"):
        return "11:" + os.environ.get("ELEVENLABS_VOICE_ID", "JBFqnCBsd6RMkjVDRZzb") + ":" + os.environ.get(
            "ELEVENLABS_MODEL", "eleven_multilingual_v2")
    return "say:" + os.environ.get("SAY_VOICE", "Daniel") + ":" + os.environ.get("SAY_RATE", "178")


def speak(text: str) -> Path:
    vid = voice_id()
    key = hashlib.sha256((vid + "\n" + text).encode()).hexdigest()[:20]
    wav = CACHE / f"{key}.wav"
    if wav.exists():
        return wav
    if vid.startswith("11:"):
        _, voice, model = vid.split(":")
        req = urllib.request.Request(
            f"https://api.elevenlabs.io/v1/text-to-speech/{voice}?output_format=mp3_44100_128",
            data=json.dumps({"text": text, "model_id": model,
                             "voice_settings": {"stability": 0.5, "similarity_boost": 0.75}}).encode(),
            headers={"xi-api-key": os.environ["ELEVENLABS_API_KEY"], "Content-Type": "application/json",
                     "Accept": "audio/mpeg"})
        raw = CACHE / f"{key}.mp3"
        with urllib.request.urlopen(req, timeout=120) as r:
            raw.write_bytes(r.read())
    else:
        _, voice, rate = vid.split(":")
        raw = CACHE / f"{key}.aiff"
        run("say", "-v", voice, "-r", rate, "-o", str(raw), text)
    run("ffmpeg", "-v", "error", "-y", "-i", str(raw), "-ar", "48000", "-ac", "2", str(wav))
    raw.unlink()
    return wav


# --- pictures ----------------------------------------------------------------
def page(scene: dict, step: int, index: int, total: int) -> str:
    css = (HERE / "style.css").read_text()
    chapter = scene["chapter"]
    dots = "".join(f'<i class="{"on" if c == chapter else ""}"></i>' for c in content.CHAPTERS)
    return f"""<!doctype html><html><head><meta charset="utf-8"><style>{css}</style></head>
<body class="{scene.get('cls', '')}">
<header><span class="brand">LLM Security Gateway</span><span class="chapter">{chapter}</span></header>
<main>{scene['html']}</main>
<footer><div class="dots">{dots}</div><span class="count">{index + 1} / {total}</span></footer>
<script>
const step = {step};
document.querySelectorAll('[data-s]').forEach(e => {{
  const n = +e.dataset.s, until = e.dataset.until ? +e.dataset.until : 1e9;
  if (n <= step && step <= until) e.classList.add('shown');
  if (n === step) e.classList.add('now');
}});
</script></body></html>"""


def render(scenes: list[dict], wanted: set[int]) -> None:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch()
        pg = browser.new_page(viewport={"width": W, "height": H}, device_scale_factor=1)
        for i, sc in enumerate(scenes):
            if i not in wanted:
                continue
            for k in range(len(sc["lines"])):
                html = OUT / "pages" / f"{i:02d}_{k:02d}.html"
                html.write_text(page(sc, k + 1, i, len(scenes)))
                pg.goto(html.as_uri())
                pg.wait_for_timeout(60)
                pg.screenshot(path=str(OUT / "frames" / f"{i:02d}_{k:02d}.png"))
        browser.close()


# --- assembly ----------------------------------------------------------------
def clip(png: Path, wav: Path, tail: float, fade: bool, out: Path) -> float:
    d = duration(wav) + tail
    vf = f"fps={FPS},format=yuv420p" + (",fade=t=in:st=0:d=0.35" if fade else "")
    run("ffmpeg", "-v", "error", "-y", "-loop", "1", "-framerate", str(FPS), "-t", f"{d:.3f}", "-i", str(png),
        "-i", str(wav), "-vf", vf, "-af", "apad", "-t", f"{d:.3f}",
        "-c:v", "libx264", "-preset", "medium", "-crf", "18", "-tune", "stillimage", "-g", str(FPS * 2),
        "-c:a", "aac", "-b:a", "160k", "-ar", "48000", "-ac", "2", "-video_track_timescale", "15360", str(out))
    return duration(out)


def stamp(t: float, srt: bool = False) -> str:
    h, m, s = int(t // 3600), int(t % 3600 // 60), t % 60
    return f"{h:02d}:{m:02d}:{s:06.3f}".replace(".", ",") if srt else (f"{h}:{m:02d}:{int(s):02d}" if h else f"{m}:{int(s):02d}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", type=int, action="append", help="render only this scene index (repeatable)")
    ap.add_argument("--frames", action="store_true", help="screenshots only, no audio or video")
    args = ap.parse_args()

    for d in (CACHE, OUT / "pages", OUT / "frames", OUT / "clips"):
        d.mkdir(parents=True, exist_ok=True)
    scenes = content.SCENES
    wanted = set(args.only) if args.only else set(range(len(scenes)))
    render(scenes, wanted)
    if args.frames:
        return

    t, parts, subs, chapters, seen = 0.0, [], [], [], set()
    for i, sc in enumerate(scenes):
        if sc["chapter"] not in seen:
            seen.add(sc["chapter"])
            chapters.append(f"{stamp(t)} {sc['chapter']}")
        for k, line in enumerate(sc["lines"]):
            out = OUT / "clips" / f"{i:02d}_{k:02d}.mp4"
            wav = speak(line)
            last = k == len(sc["lines"]) - 1
            d = clip(OUT / "frames" / f"{i:02d}_{k:02d}.png", wav, PAD + (SCENE_PAD if last else 0), k == 0, out)
            subs.append(f"{len(subs) + 1}\n{stamp(t, True)} --> {stamp(t + duration(wav), True)}\n{line}\n")
            parts.append(out)
            t += d
        print(f"scene {i:02d} {sc['chapter']:<28} {len(sc['lines'])} steps, running total {stamp(t)}", flush=True)

    if args.only:
        return
    (OUT / "concat.txt").write_text("".join(f"file '{p}'\n" for p in parts))
    (OUT / "llm-security-gateway.srt").write_text("\n".join(subs))
    (OUT / "chapters.txt").write_text("\n".join(chapters) + "\n")
    final = OUT / "llm-security-gateway.mp4"
    run("ffmpeg", "-v", "error", "-y", "-f", "concat", "-safe", "0", "-i", str(OUT / "concat.txt"),
        "-i", str(OUT / "llm-security-gateway.srt"), "-map", "0:v", "-map", "0:a", "-map", "1:0",
        "-c:v", "copy", "-c:a", "copy", "-c:s", "mov_text", "-metadata:s:s:0", "language=eng",
        "-movflags", "+faststart", str(final))
    print(f"\n{final}  {stamp(duration(final))}  {final.stat().st_size / 2**20:.1f} MiB  voice={voice_id().split(':')[0]}")


if __name__ == "__main__":
    main()
