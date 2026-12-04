#!/usr/bin/env python3
"""Doorman demo player: a self-contained window that runs the real
doorman.exe CLI live, streams its actual output into a terminal-style
view, mirrors the real OS cursor over the window with visible motion and
animated click ripples, and captures its own client rectangle at 30 fps.

Usage: python demo/player.py <total_seconds>

Only the player window's rectangle is captured - nothing else on the
desktop can leak into the video.
"""

import os
import queue
import subprocess
import sys
import threading
import time
import traceback
import tkinter as tk

# DPI awareness first, so tkinter/mss/pyautogui all speak physical pixels
import ctypes
try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass

import pyautogui

pyautogui.FAILSAFE = False
try:
    ctypes.windll.winmm.timeBeginPeriod(1)  # 1 ms timer for smooth 30 fps
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
LOG = open(os.path.join(HERE, "player-log.txt"), "w", buffering=1)


def log(msg):
    LOG.write("%s %s\n" % (time.strftime("%H:%M:%S"), msg))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
FRAMES = os.path.join(HERE, "frames")

W, H = 1160, 700

BG = "#0c0c0e"
FG = "#ccd0d8"
GREEN = "#4ec978"
RED = "#f07178"
YELLOW = "#e5c07b"
CYAN = "#61afef"
DIM = "#6e7681"
BLUE = "#4d78cc"

# ---------------------------------------------------------------- sections
# (weight, banner, [powershell command args], narration beat)
SECTIONS = [
    (0.05, None, None),

    (0.11, "1. permitted request",
     [r".\build\doorman.exe", "check", r"examples\requests\allow_read.json",
      "--policy", r"examples\policy\default.json"]),

    (0.08, "2. unauthorized tool",
     [r".\build\doorman.exe", "check", r"examples\requests\deny_unknown_tool.json",
      "--policy", r"examples\policy\default.json"]),

    (0.08, "3. path traversal",
     [r".\build\doorman.exe", "check", r"examples\requests\deny_traversal.json",
      "--policy", r"examples\policy\default.json"]),

    (0.07, "4. malformed request (fail closed)",
     [r".\build\doorman.exe", "check", "malformed.json",
      "--policy", r"examples\policy\default.json"]),

    (0.11, "5. policy explanation: the audit trail",
     ["audit"]),

    (0.28, "6. security evaluation: 77 attacks / 108 benign requests",
     ["eval"]),

    (0.12, "7. decision latency",
     [r".\build\doorman.exe", "bench", "--policy", r"examples\policy\default.json",
      "--iterations", "200000"]),

    (0.10, None, None),
]


def color_for(line):
    s = line.strip()
    if s.startswith("== ") or s.startswith("--- "):
        return CYAN
    if s.startswith("ALLOW") or s.startswith("VALID") or s.startswith("attack prevented"):
        return GREEN
    if s.startswith("DENY"):
        return RED
    if s.startswith("ERROR") or s.startswith("false rejections"):
        return YELLOW
    if s.startswith("PS D:"):
        return CYAN
    if s.startswith("  ") and ("100.0%" in s or "0.0%" in s):
        return GREEN if "100.0%" in s else DIM
    if s.startswith(("attack ", "benign ", "parse ", "error ", "latency ",
                     "iterations", "total", "per decide", "throughput", "p50")):
        return FG
    if s.startswith("unknown_tool") or s.startswith("path_traversal"):
        return FG
    if s.endswith("%"):
        return GREEN if "100.0" in s else DIM
    return FG


class Demo:
    def __init__(self, total_seconds):
        self.total = total_seconds
        self.q = queue.Queue()
        self.done = threading.Event()
        self.clicks = []          # (x, y, t0) window-relative ripples
        self.lock = threading.Lock()
        self.origin = (300, 140)  # cached by the main thread for workers
        self.on_finish = None     # set by __main__ to stop capture first

        self.root = tk.Tk()
        self.root.title("doorman - live policy decisions (real CLI)")
        self.root.configure(bg=BG)
        self.root.geometry("%dx%d+300+140" % (W, H))
        self.root.attributes("-topmost", True)

        self.text = tk.Text(self.root, bg=BG, fg=FG, insertbackground=FG,
                            font=("Consolas", 11), bd=0, highlightthickness=0,
                            state=tk.DISABLED, wrap="none")
        self.text.pack(fill="both", expand=True, padx=10, pady=8)
        for name, col in (("fg", FG), ("green", GREEN), ("red", RED),
                          ("yellow", YELLOW), ("cyan", CYAN), ("dim", DIM)):
            self.text.tag_configure(name, foreground=col)



    # ---------------- output ----------------
    def post(self, line):
        self.q.put(("line", line))

    def click(self, x, y):
        self.q.put(("click", (x, y)))

    # ---------------- worker ----------------
    def run_cmd(self, args):
        cwd = ROOT
        exe = os.path.join(ROOT, args[0].lstrip(".\\"))
        argv = [exe] + list(args[1:])
        try:
            proc = subprocess.run(argv, capture_output=True, text=True,
                                  cwd=cwd, timeout=120, errors="replace")
            out = (proc.stdout or "") + (proc.stderr or "")
        except Exception as e:  # pragma: no cover
            out = "command failed: %r" % e
        for line in out.splitlines():
            self.post(line)
            time.sleep(0.045)  # let the viewer read the output stream

    def run_audit(self):
        # reuse pre-seeded audit content from the seeded commands
        self.run_cmd([r".\build\doorman.exe", "check",
                      r"examples\requests\allow_read.json",
                      "--policy", r"examples\policy\default.json",
                      "--audit", r"evaluation\results\audit.jsonl"])
        self.run_cmd([r".\build\doorman.exe", "check",
                      r"examples\requests\deny_traversal.json",
                      "--policy", r"examples\policy\default.json",
                      "--audit", r"evaluation\results\audit.jsonl"])
        inj = os.path.join(HERE, "injection-request.json")
        self.run_cmd([r".\build\doorman.exe", "check", inj,
                      "--policy", r"examples\policy\default.json",
                      "--audit", r"evaluation\results\audit.jsonl"])
        self.post("")
        self.post("--- evaluation\\results\\audit.jsonl ---")
        audit_path = os.path.join(ROOT, "evaluation", "results", "audit.jsonl")
        with open(audit_path, encoding="utf-8") as f:
            for line in f.read().splitlines()[-3:]:
                self.post(line)

    def run_eval(self):
        self.post("PS> python evaluation\\generate_corpus.py")
        gen = subprocess.run([sys.executable,
                              os.path.join(ROOT, "evaluation", "generate_corpus.py")],
                             capture_output=True, text=True, cwd=ROOT,
                             errors="replace")
        self.post(gen.stdout.splitlines()[0] if gen.stdout else "corpus regenerated")
        self.post("")
        self.run_cmd([r".\build\doorman.exe", "eval",
                      r"evaluation\corpus\attack\manifest.jsonl",
                      "--policy", r"examples\policy\default.json",
                      "--out", r"evaluation\results\attack-decisions.jsonl"])
        self.post("")
        self.run_cmd([r".\build\doorman.exe", "eval",
                      r"evaluation\corpus\benign\manifest.jsonl",
                      "--policy", r"examples\policy\default.json",
                      "--out", r"evaluation\results\benign-decisions.jsonl"])

    def worker(self):
        try:
            self._worker()
        except Exception:
            log("WORKER CRASH:\n" + traceback.format_exc())

    def _worker(self):
        total = self.total
        weight_sum = sum(w for w, _, _ in SECTIONS)
        t_abs = 0.0
        # window-rect waypoints for the cursor choreography
        waypoints = [(0.72, 0.10), (0.30, 0.42), (0.66, 0.78), (0.45, 0.25)]

        for idx, (weight, banner, args) in enumerate(SECTIONS):
            dur = total * weight / weight_sum
            log("section %d start (slot %.1fs)" % (idx, dur))
            x0 = time.time()
            if banner:
                self.post("")
                self.post("== %s ==" % banner)
                self.post("")
                self.cursor_to(waypoints[idx % len(waypoints)])
                self.click_at(0.5, 0.06)
            if args is not None:
                if args == ["audit"]:
                    self.run_audit()
                elif args == ["eval"]:
                    self.run_eval()
                else:
                    self.post("PS> " + " ".join(args))
                    self.run_cmd(args)
            # hold the section open for its slot
            remain = dur - (time.time() - x0)
            if remain > 0:
                time.sleep(remain)
            t_abs += dur
            log("section %d done" % idx)

        self.post("")
        self.post("== demo complete ==")
        self.done.set()

    # cursor helpers run in the worker thread; they only move the real mouse
    def cursor_to(self, frac):
        log("cursor_to %s" % (frac,))
        try:
            px, py = self.origin
            x = px + int(W * frac[0])
            y = py + int(H * frac[1])
            pyautogui.moveTo(x, y, duration=0.55, tween=pyautogui.easeOutQuad)
        except Exception:
            pass

    def click_at(self, fx, fy):
        log("click_at %s %s" % (fx, fy))
        try:
            px, py = self.origin
            x = px + int(W * fx)
            y = py + int(H * fy)
            self.click(int(W * fx), int(H * fy))
            pyautogui.click(x, y)
        except Exception:
            pass

    def window_origin(self):
        # main-thread only; workers read the cached self.origin
        return (self.root.winfo_rootx(), self.root.winfo_rooty())

    # ---------------- main loop ----------------
    def drain(self):
        try:
            self._drain()
        except Exception:
            log("DRAIN CRASH:\n" + traceback.format_exc())
            return
        self.root.after(33, self.drain)

    def _drain(self):
        try:
            self.origin = (self.root.winfo_rootx(), self.root.winfo_rooty())
        except Exception:
            pass
        while True:
            try:
                kind, payload = self.q.get_nowait()
            except queue.Empty:
                break
            if kind == "line":
                self.text.configure(state=tk.NORMAL)
                tag = "fg"
                c = color_for(payload)
                for name, col in (("green", GREEN), ("red", RED),
                                  ("yellow", YELLOW), ("cyan", CYAN),
                                  ("dim", DIM)):
                    if c == col:
                        tag = name
                self.text.insert(tk.END, payload + "\n", tag)
                self.text.see(tk.END)
                self.text.configure(state=tk.DISABLED)
            elif kind == "click":
                with self.lock:
                    self.clicks.append((payload[0], payload[1], time.time()))

    def run(self):
        t = threading.Thread(target=self.worker, daemon=True)
        t.start()
        self.drain()
        # on_finish must stop capture AND destroy the window, otherwise
        # mainloop never returns
        self.root.after(int(self.total * 1000), self._finish)
        self.root.mainloop()
        self.done.wait(timeout=self.total + 30)

    def _finish(self):
        log("finish: stopping capture and closing window")
        if self.on_finish:
            self.on_finish()
        self.root.destroy()


if __name__ == "__main__":
    total = float(sys.argv[1]) if len(sys.argv) > 1 else 88.5
    os.makedirs(FRAMES, exist_ok=True)
    for f in os.listdir(FRAMES):
        os.remove(os.path.join(FRAMES, f))  # .jpg and any stale .png
    demo = Demo(total)

    import mss
    import json as _json

    stop = threading.Event()
    fps = 30
    demo.on_finish = stop.set

    grab_q = queue.Queue(maxsize=8)
    stamps = []            # (frame_no, wall_t) written by the saver
    stamps_lock = threading.Lock()

    from PIL import Image, ImageDraw

    def draw_arrow(d, x, y):
        pts = [(x, y), (x, y + 18), (x + 4.5, y + 14), (x + 8, y + 21),
               (x + 11.5, y + 19), (x + 8, y + 12.5), (x + 14, y + 12.5)]
        d.polygon(pts, fill="#ffffff", outline="#000000")

    class PT(ctypes.Structure):
        _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]

    def cursor_pos():
        p = PT()
        ctypes.windll.user32.GetCursorPos(ctypes.byref(p))
        return p.x, p.y

    def grabber():
        n = 0
        with mss.MSS() as sct:
            while not stop.is_set():
                x, y = demo.origin
                mon = {"left": x, "top": y, "width": W, "height": H}
                img = sct.grab(mon)
                try:
                    mx, my = cursor_pos()
                except Exception:
                    mx, my = (-99, -99)
                now = time.time()
                with demo.lock:
                    recent = [(cx, cy, ct) for (cx, cy, ct) in demo.clicks
                              if now - ct < 0.7]
                grab_q.put((n, bytes(img.rgb), img.size, (mx - x, my - y),
                            recent, now))
                n += 1
                next_t = now + 1.0 / fps
                pause = next_t - time.time()
                if pause > 0:
                    time.sleep(pause)

    def saver():
        last_t = None
        with open(os.path.join(HERE, "timestamps.txt"), "w") as sf:
            while True:
                item = grab_q.get()
                if item is None:
                    break
                n, raw, size, cur, recent, now = item
                frame = Image.frombytes("RGB", size, raw)
                d = ImageDraw.Draw(frame)
                for (cx, cy, ct) in recent:
                    age = now - ct
                    r = 8 + age * 44
                    a = max(0.0, 1.0 - age / 0.6)
                    col = (int(240 * a + 12), int(113 * a + 12),
                           int(120 * a + 12))
                    d.ellipse([cx - r, cy - r, cx + r, cy + r],
                              outline=col, width=4)
                draw_arrow(d, cur[0], cur[1])
                frame.save(os.path.join(FRAMES, "f%05d.jpg" % n),
                           quality=90)
                if last_t is not None:
                    sf.write("%d %.4f\n" % (n, now - last_t))
                else:
                    sf.write("%d %.4f\n" % (n, 1.0 / fps))
                sf.flush()
                last_t = now
                grab_q.task_done()

    # wait until the window is actually mapped AND PAINTED at its requested
    # position: a probe grab must be >= 99% the app background color, so the
    # capture never starts on whatever happens to be underneath
    import mss as _mss
    x = y = 0
    for _ in range(200):
        demo.root.update()
        if (demo.root.winfo_rootx() > 50
                and demo.root.winfo_width() > 500
                and demo.root.winfo_height() > 400):
            x, y = demo.root.winfo_rootx(), demo.root.winfo_rooty()
            with _mss.MSS() as probe:
                img = probe.grab({"left": x, "top": y, "width": W,
                                  "height": H})
            dark = sum(1 for v in img.rgb if v < 40)
            if dark / float(len(img.rgb)) > 0.985:
                break
        time.sleep(0.05)
    demo.origin = (x, y)
    print("capture origin:", demo.origin, "size:",
          (demo.root.winfo_width(), demo.root.winfo_height()), flush=True)

    sav = threading.Thread(target=saver, daemon=True)
    sav.start()
    cap = threading.Thread(target=grabber, daemon=True)
    cap.start()
    demo.run()
    stop.set()
    cap.join(timeout=10)
    grab_q.put(None)
    sav.join(timeout=30)
    with open(os.path.join(HERE, "timestamps.txt"), "a") as sf:
        pass
    with open(os.path.join(HERE, "timestamps.txt")) as f:
        lines = [l for l in f.read().splitlines() if l.strip()]
    # timestamps.txt is written inside saver with one "n duration" per line
    with open(os.path.join(HERE, "frames-count.json"), "w") as f:
        _json.dump({"frames": len(lines)}, f)
