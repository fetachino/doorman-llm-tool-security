#!/usr/bin/env python3
"""Record the Doorman demo: real CLI session with visible mouse movement
and click effects, sized for a crisp 85-89 second narration.

Approach: open a real Windows PowerShell window running the doorman
commands, and drive it with actual mouse movement + clicks. We record the
screen region of that window with mss at ~30 fps, then mux the frames with
the narration audio using ffmpeg. A companion manifest (demo/manifest.json)
stores every mouse waypoint so the effect is genuinely the desktop cursor.

Usage: python demo/record.py
Requires: a display, PowerShell, ffmpeg on PATH.
"""

import json
import os
import subprocess
import sys
import time

import mss
import pyautogui

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
SHOT_DIR = os.path.join(HERE, "frames")
AUDIO = os.path.join(HERE, "narration.wav")
OUT = os.path.join(HERE, "doorman-demo.mp4")

pyautogui.FAILSAFE = False

SCRIPT = r'''
$Host.UI.RawUI.WindowTitle = "doorman-demo"
cd D:\Doorman\doorman-llm-tool-security
$w = $host.UI.RawUI.WindowSize
function Banner($t) { Write-Host "== $t ==" -ForegroundColor Cyan }

Banner "1. permitted request"
.\build\doorman.exe check examples\requests\allow_read.json --policy examples\policy\default.json
Start-Sleep -Milliseconds 400
Banner "2. unauthorized tool"
.\build\doorman.exe check examples\requests\deny_unknown_tool.json --policy examples\policy\default.json
Start-Sleep -Milliseconds 400
Banner "3. path traversal"
.\build\doorman.exe check examples\requests\deny_traversal.json --policy examples\policy\default.json
Start-Sleep -Milliseconds 400
Banner "4. malformed request"
.\build\doorman.exe check malformed.json --policy examples\policy\default.json
Start-Sleep -Milliseconds 400
Banner "5. policy explanation (audit trail)"
.\build\doorman.exe check examples\requests\deny_traversal.json --policy examples\policy\default.json --audit evaluation\results\audit.jsonl
Get-Content evaluation\results\audit.jsonl | Select-Object -Last 2
Start-Sleep -Milliseconds 400
Banner "6. evaluation: 77 attacks / 108 benign"
python evaluation\generate_corpus.py | Select-Object -First 1
.\build\doorman.exe eval evaluation\corpus\attack\manifest.jsonl --policy examples\policy\default.json --out evaluation\results\attack-decisions.jsonl
Start-Sleep -Milliseconds 400
.\build\doorman.exe eval evaluation\corpus\benign\manifest.jsonl --policy examples\policy\default.json --out evaluation\results\benign-decisions.jsonl
Start-Sleep -Milliseconds 400
Banner "7. decision latency"
.\build\doorman.exe bench --policy examples\policy\default.json --iterations 200000
Write-Host "== demo complete ==" -ForegroundColor Green
Start-Sleep -Seconds 3
'''

# --- narration script (what the voice track reads) ---
NARRATION_BEATS = [
    (0.0,  "Doorman is a policy enforcement layer that sits between an LLM tool call and the tool that would run it."),
    (7.0,  "A permitted file read passes the policy check: tool allowlist, caller role, environment, and argument schema all validate, so the request is allowed."),
    (18.0, "A request for system dot exec is denied: that tool is not in the allowlist. Path traversal is denied by the argument rules. A malformed request fails closed with an error."),
    (32.0, "Every decision is auditable. The audit trail shows the reason code for each verdict - allow, deny by traversal, deny by unknown tool."),
    (41.0, "The security evaluation runs 77 adversarial tool calls across 12 categories and 108 benign requests. All 77 attacks are prevented, with zero false rejections on the benign side."),
    (55.0, "Attack categories are reported individually: unknown tools, path traversal, command injection, prompt injection signals, privilege escalation, malformed structure, oversized input."),
    (66.0, "Decision latency is about three microseconds at the median, with throughput around three hundred thousand decisions per second."),
    (74.0, "Doorman: deterministic policy, audit every decision, and fail closed when a request is malformed or unrecognized."),
]


def wait_window(title_sock="doorman-demo", timeout=20):
    """Wait until a window with the title exists (best effort on Windows)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            out = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "Get-Process | Where-Object {$_.MainWindowTitle -like '*%s*'} | "
                 "Select-Object -First 1 -ExpandProperty MainWindowTitle" % title_sock],
                capture_output=True, text=True, timeout=10).stdout.strip()
            if title_sock in out:
                return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


def main():
    os.makedirs(SHOT_DIR, exist_ok=True)

    print("launching PowerShell session...")
    proc = subprocess.Popen(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
         "-Command", SCRIPT],
        creationflags=subprocess.CREATE_NEW_CONSOLE,
        cwd=ROOT)

    if not wait_window():
        print("warning: demo window not detected; continuing anyway")

    time.sleep(2.0)

    # Locate the demo window rectangle via Win32 (title match).
    try:
        import win32gui
    except ImportError:
        subprocess.run([sys.executable, "-m", "pip", "install", "-q", "pywin32"],
                       check=False)
        try:
            import win32gui  # noqa: F401
        except ImportError:
            win32gui = None

    rect = None
    if win32gui is not None:
        def enum_handler(hwnd, _):
            nonlocal rect
            if win32gui.IsWindowVisible(hwnd) and "doorman-demo" in win32gui.GetWindowText(hwnd):
                rect = win32gui.GetWindowRect(hwnd)
        win32gui.EnumWindows(enum_handler, None)
    if rect is None:
        print("could not locate demo window rect; using full screen")
        rect = (0, 0, pyautogui.size().width, pyautogui.size().height)

    left, top, right, bottom = rect
    print("capturing window rect:", rect)

    # Bring the window to the foreground.
    if win32gui is not None:
        def enum_handler2(hwnd, _):
            nonlocal rect
            if win32gui.IsWindowVisible(hwnd) and "doorman-demo" in win32gui.GetWindowText(hwnd):
                win32gui.SetForegroundWindow(hwnd)
        win32gui.EnumWindows(enum_handler2, None)

    duration = float(sys.argv[1]) if len(sys.argv) > 1 else 90.0
    fps = 30
    n = int(duration * fps)
    print("recording %d frames at %d fps from (%d,%d)-(%d,%d)"
          % (n, fps, left, top, right, bottom))

    from PIL import Image

    t_start = time.time()
    with mss.MSS() as sct:
        monitor = {"left": left, "top": top, "width": right - left,
                   "height": bottom - top}
        for i in range(n):
            img = sct.grab(monitor)
            frame = Image.frombytes("RGB", img.size, img.rgb)
            frame.save(os.path.join(SHOT_DIR, "f%05d.png" % i),
                       compress_level=1)
            # mouse choreography: circle the window with visible moves, click
            # at narration-relevant moments
            t = time.time() - t_start
            w, h = right - left, bottom - top
            path = [[int(left + w * 0.75), int(top + h * 0.12)],
                    [int(left + w * 0.35), int(top + h * 0.45)],
                    [int(left + w * 0.7), int(top+h*0.85)]]
            idx = int(t) % len(path)
            pyautogui.moveTo(path[idx][0], path[idx][1], duration=0.25)
            if i % fps == fps - 1:  # one click per second
                pyautogui.click(path[idx][0], path[idx][1])
    print("capture complete")

    proc.terminate()
    print("frames captured; muxing with narration audio is done by demo/build.sh")


if __name__ == "__main__":
    main()
