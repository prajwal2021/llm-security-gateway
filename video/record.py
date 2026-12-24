#!/usr/bin/env python3
"""Records the narrated walkthrough as a real screen recording.

    make up                       # the stack must be running (real models)
    python3 video/record.py       # all scenes -> video/out/llm-security-gateway.mp4
    python3 video/record.py --only 3 --only 4

A scene is a list of steps. Each step has one narration line and, optionally,
an action: a coroutine that drives the browser (move the pointer, type, click,
scroll) or the stack (stop a container). The action starts with its line and
the step ends when both the action and the audio have finished, so what is on
screen keeps pace with what is being said.

The browser is headless Chromium. Frames come from the DevTools screencast,
which delivers a frame whenever the page changes, with a timestamp; ffmpeg
turns those into constant-frame-rate video. Narration lines are voiced first
(their lengths set the pacing) and laid onto the timeline at the moment each
step began.

Voice: ElevenLabs when ELEVENLABS_API_KEY is set (ELEVENLABS_VOICE_ID and
ELEVENLABS_MODEL optional), otherwise the macOS voice in SAY_VOICE. The key is
read from the environment only.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.request
import wave
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "out"
CACHE = OUT / "cache"
CSS_W, CSS_H, SCALE = 1536, 864, 1.25      # laid out at 1536x864, captured at 1920x1080
W, H, FPS = 1920, 1080, 30
PAD = 0.35                                  # pause after each line
RATE = 48000

sys.path.insert(0, str(HERE))


def run(*cmd: str) -> None:
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"{' '.join(cmd[:6])} ... failed:\n{r.stderr[-1500:]}")


# --- narration -----------------------------------------------------------------
def voice_id() -> str:
    if os.environ.get("ELEVENLABS_API_KEY"):
        return "11:" + os.environ.get("ELEVENLABS_VOICE_ID", "JBFqnCBsd6RMkjVDRZzb") + ":" + os.environ.get(
            "ELEVENLABS_MODEL", "eleven_multilingual_v2")
    return "say:" + os.environ.get("SAY_VOICE", "Samantha") + ":" + os.environ.get("SAY_RATE", "175")


def speak(text: str) -> Path:
    vid = voice_id()
    wav = CACHE / (hashlib.sha256((vid + "\n" + text).encode()).hexdigest()[:20] + ".wav")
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
        raw = wav.with_suffix(".mp3")
        with urllib.request.urlopen(req, timeout=120) as r:
            raw.write_bytes(r.read())
    else:
        _, voice, rate = vid.split(":")
        raw = wav.with_suffix(".aiff")
        run("say", "-v", voice, "-r", rate, "-o", str(raw), text)
    run("ffmpeg", "-v", "error", "-y", "-i", str(raw), "-ar", str(RATE), "-ac", "2", "-c:a", "pcm_s16le", str(wav))
    raw.unlink()
    return wav


def wav_seconds(path: Path) -> float:
    with wave.open(str(path)) as w:
        return w.getnframes() / w.getframerate()


def lay_audio(lines: list[tuple[float, Path]], total: float, out: Path) -> None:
    """One WAV for a scene: each line starts at the offset its step began."""
    with wave.open(str(out), "wb") as o:
        o.setnchannels(2)
        o.setsampwidth(2)
        o.setframerate(RATE)
        pos = 0
        for start, path in lines:
            gap = int(start * RATE) - pos
            if gap > 0:
                o.writeframes(b"\x00" * (gap * 4))
                pos += gap
            with wave.open(str(path)) as w:
                data = w.readframes(w.getnframes())
            o.writeframes(data)
            pos += len(data) // 4
        tail = int(total * RATE) - pos
        if tail > 0:
            o.writeframes(b"\x00" * (tail * 4))


# --- the pointer ----------------------------------------------------------------
# Headless Chromium draws no cursor, so the page draws one that follows the
# real mouse events, with a ripple on click.
CURSOR_JS = """
(() => {
  if (window.__cursor) return; window.__cursor = true;
  const add = () => {
    const c = document.createElement('div');
    c.style.cssText = 'position:fixed;z-index:2147483647;pointer-events:none;left:0;top:0;width:22px;height:22px;margin:-2px 0 0 -2px;transition:transform .05s linear;will-change:transform';
    c.innerHTML = '<svg viewBox="0 0 24 24" width="22" height="22"><path d="M4 2l15 9.500-6.800 1.500-3.500 6.500z" fill="#fff" stroke="#0a0f1e" stroke-width="1.6" stroke-linejoin="round"/></svg>';
    document.documentElement.appendChild(c);
    const st = document.createElement('style');
    st.textContent = '@keyframes __rip{from{transform:translate(-50%,-50%) scale(.2);opacity:.75}to{transform:translate(-50%,-50%) scale(1);opacity:0}}';
    document.documentElement.appendChild(st);
    addEventListener('mousemove', e => { c.style.transform = `translate(${e.clientX}px,${e.clientY}px)`; }, true);
    addEventListener('mousedown', e => { const r = document.createElement('div');
      r.style.cssText = `position:fixed;z-index:2147483646;pointer-events:none;left:${e.clientX}px;top:${e.clientY}px;width:46px;height:46px;border-radius:50%;border:3px solid #5eead4;animation:__rip .45s ease-out forwards`;
      document.documentElement.appendChild(r); setTimeout(() => r.remove(), 500); }, true);
  };
  document.documentElement ? add() : addEventListener('DOMContentLoaded', add);
})();
"""


class Stage:
    """What an action can do. Thin wrappers that move like a person would."""

    def __init__(self, page, session):
        self.page, self.cdp = page, session
        self.x, self.y = CSS_W / 2, CSS_H / 2

    async def wait(self, seconds: float) -> None:
        await asyncio.sleep(seconds)

    async def goto(self, url: str, settle: float = 1.0) -> None:
        await self.page.goto(url, wait_until="domcontentloaded", timeout=60000)
        await asyncio.sleep(settle)
        await self.page.mouse.move(self.x, self.y)

    async def move(self, selector: str, dx: float = 0, dy: float = 0) -> None:
        box = await self.page.locator(selector).first.bounding_box()
        if not box:
            raise RuntimeError(f"not on screen: {selector}")
        tx, ty = box["x"] + box["width"] / 2 + dx, box["y"] + box["height"] / 2 + dy
        steps = max(12, int((abs(tx - self.x) + abs(ty - self.y)) / 28))
        for i in range(1, steps + 1):  # ease in and out
            k = i / steps
            k = k * k * (3 - 2 * k)
            await self.page.mouse.move(self.x + (tx - self.x) * k, self.y + (ty - self.y) * k)
            await asyncio.sleep(0.012)
        self.x, self.y = tx, ty

    async def click(self, selector: str, pause: float = 0.25) -> None:
        await self.page.locator(selector).first.scroll_into_view_if_needed()
        await self.move(selector)
        await asyncio.sleep(0.12)
        await self.page.mouse.down()
        await asyncio.sleep(0.06)
        await self.page.mouse.up()
        await asyncio.sleep(pause)

    async def type(self, selector: str, text: str, cps: float = 34) -> None:
        await self.click(selector, 0.1)
        await self.page.locator(selector).first.fill("")
        await self.page.keyboard.type(text, delay=1000 / cps)

    async def select(self, selector: str, value: str) -> None:
        await self.move(selector)
        await asyncio.sleep(0.15)
        await self.page.locator(selector).first.select_option(value)
        await asyncio.sleep(0.3)

    async def scroll(self, pixels: float, seconds: float = 1.6, selector: str | None = None) -> None:
        if selector:
            await self.move(selector)
        n = max(1, int(seconds * 40))
        for i in range(n):
            await self.page.mouse.wheel(0, pixels / n)
            await asyncio.sleep(seconds / n)

    async def until(self, selector: str, timeout: float = 20) -> None:
        await self.page.locator(selector).first.wait_for(state="visible", timeout=timeout * 1000)

    async def js(self, expr: str):
        return await self.page.evaluate(expr)

    async def sh(self, *cmd: str) -> None:
        p = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        await p.wait()


# --- recording -----------------------------------------------------------------
async def record_scene(browser, index: int, sc: dict, work: Path) -> tuple[Path, float]:
    frames = work / "frames"
    frames.mkdir(parents=True, exist_ok=True)
    for f in frames.glob("*.jpg"):
        f.unlink()
    wavs = [speak(line) for line, _ in sc["steps"]]

    ctx = await browser.new_context(viewport={"width": CSS_W, "height": CSS_H}, device_scale_factor=SCALE,
                                    color_scheme="dark", ignore_https_errors=True)
    await ctx.add_init_script(CURSOR_JS)
    page = await ctx.new_page()
    cdp = await ctx.new_cdp_session(page)
    stage = Stage(page, cdp)
    if sc.get("setup"):
        await sc["setup"](stage)   # off camera: get to the starting screen

    stamps: list[float] = []

    def on_frame(ev: dict) -> None:
        stamps.append(ev["metadata"]["timestamp"])
        (frames / f"{len(stamps):06d}.jpg").write_bytes(base64.b64decode(ev["data"]))
        asyncio.ensure_future(cdp.send("Page.screencastFrameAck", {"sessionId": ev["sessionId"]}))

    cdp.on("Page.screencastFrame", on_frame)
    await cdp.send("Page.startScreencast", {"format": "jpeg", "quality": 92, "maxWidth": W, "maxHeight": H, "everyNthFrame": 1})
    await page.mouse.move(stage.x + 1, stage.y)  # force a first frame
    await asyncio.sleep(0.5)
    t0 = time.time()
    lines: list[tuple[float, Path]] = []
    for (line, action), wav in zip(sc["steps"], wavs):
        began = time.time()
        lines.append((began - t0, wav))
        if action:
            try:
                await action(stage)
            except Exception as e:  # keep recording: a missed click must not lose the scene
                print(f"    ! scene {index} action failed: {type(e).__name__}: {str(e)[:140]}", flush=True)
        left = wav_seconds(wav) + PAD - (time.time() - began)
        if left > 0:
            await asyncio.sleep(left)
    await asyncio.sleep(0.4)
    total = time.time() - t0
    await cdp.send("Page.stopScreencast")
    await asyncio.sleep(0.2)
    if sc.get("teardown"):
        await sc["teardown"](stage)
    await ctx.close()

    # Frames arrive only when the picture changes. Give each the time until the next.
    keep = [(i, ts) for i, ts in enumerate(stamps, 1) if ts >= t0 - 0.05]
    first = max((i for i, ts in enumerate(stamps, 1) if ts < t0), default=keep[0][0] if keep else 1)
    seq = [(first, t0)] + [(i, ts) for i, ts in keep if ts > t0]
    listing = []
    for n, (i, ts) in enumerate(seq):
        end = seq[n + 1][1] if n + 1 < len(seq) else t0 + total
        listing.append(f"file '{frames / f'{i:06d}.jpg'}'\nduration {max(end - ts, 0.001):.4f}\n")
    listing.append(f"file '{frames / f'{seq[-1][0]:06d}.jpg'}'\n")
    (work / "frames.txt").write_text("".join(listing))
    lay_audio(lines, total, work / "audio.wav")

    out = work / "scene.mp4"
    fade = ",fade=t=in:st=0:d=0.3" if sc.get("fade", True) else ""
    run("ffmpeg", "-v", "error", "-y", "-f", "concat", "-safe", "0", "-i", str(work / "frames.txt"), "-i", str(work / "audio.wav"),
        "-vf", f"fps={FPS},scale={W}:{H}:flags=lanczos,format=yuv420p{fade}", "-t", f"{total:.3f}",
        "-c:v", "libx264", "-preset", "medium", "-crf", "19", "-g", str(FPS * 2),
        "-c:a", "aac", "-b:a", "160k", "-ar", str(RATE), "-ac", "2", "-video_track_timescale", "15360", str(out))
    (work / "lines.json").write_text(json.dumps([[s, wav_seconds(p), l] for (s, p), (l, _) in zip(lines, sc["steps"])]))
    return out, total


def stamp(t: float, srt: bool = False) -> str:
    h, m, s = int(t // 3600), int(t % 3600 // 60), t % 60
    return f"{h:02d}:{m:02d}:{s:06.3f}".replace(".", ",") if srt else (f"{h}:{m:02d}:{int(s):02d}" if h else f"{m}:{int(s):02d}")


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", type=int, action="append", help="record only this scene index (repeatable)")
    ap.add_argument("--join", action="store_true", help="do not record; join the scenes already recorded")
    args = ap.parse_args()
    CACHE.mkdir(parents=True, exist_ok=True)

    import tour  # noqa: PLC0415  (builds the scene list; needs video/ on the path)
    from playwright.async_api import async_playwright  # noqa: PLC0415

    scenes = tour.SCENES
    wanted = set(args.only) if args.only else set(range(len(scenes)))
    if not args.join:
        async with async_playwright() as p:
            browser = await p.chromium.launch(args=["--force-color-profile=srgb", "--hide-scrollbars"])
            background = await tour.start_background() if hasattr(tour, "start_background") else None
            for i, sc in enumerate(scenes):
                if i not in wanted:
                    continue
                _, total = await record_scene(browser, i, sc, OUT / "scenes" / f"{i:02d}")
                print(f"scene {i:02d} {sc['chapter']:<22} {sc['name']:<34} {len(sc['steps'])} steps  {stamp(total)}", flush=True)
            if background:
                background.cancel()
            await browser.close()
        if args.only:
            return

    t, parts, subs, chapters, seen = 0.0, [], [], [], set()
    for i, sc in enumerate(scenes):
        work = OUT / "scenes" / f"{i:02d}"
        if sc["chapter"] not in seen:
            seen.add(sc["chapter"])
            chapters.append(f"{stamp(t)} {sc['chapter']}")
        for start, dur, line in json.loads((work / "lines.json").read_text()):
            subs.append(f"{len(subs) + 1}\n{stamp(t + start, True)} --> {stamp(t + start + dur, True)}\n{line}\n")
        parts.append(work / "scene.mp4")
        r = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(parts[-1])],
                           capture_output=True, text=True, check=True)
        t += float(r.stdout.strip())
    (OUT / "concat.txt").write_text("".join(f"file '{p}'\n" for p in parts))
    (OUT / "llm-security-gateway.srt").write_text("\n".join(subs))
    (OUT / "chapters.txt").write_text("\n".join(chapters) + "\n")
    final = OUT / "llm-security-gateway.mp4"
    run("ffmpeg", "-v", "error", "-y", "-f", "concat", "-safe", "0", "-i", str(OUT / "concat.txt"),
        "-i", str(OUT / "llm-security-gateway.srt"), "-map", "0:v", "-map", "0:a", "-map", "1:0",
        "-c:v", "copy", "-c:a", "copy", "-c:s", "mov_text", "-metadata:s:s:0", "language=eng",
        "-movflags", "+faststart", str(final))
    print(f"\n{final}  {stamp(t)}  {final.stat().st_size / 2**20:.1f} MiB  voice={voice_id().split(':')[0]}")


if __name__ == "__main__":
    asyncio.run(main())
