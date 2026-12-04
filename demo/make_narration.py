#!/usr/bin/env python3
"""Generate the demo narration WAV via Windows SAPI TTS.

Chooses a speaking rate that lands the track inside the 85-89 second
window (falls back to the closest rate if the text cannot stretch that
far), and writes narration.wav plus narration-duration.json.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import wave

HERE = os.path.dirname(os.path.abspath(__file__))

TEXT = (
    "Doorman is a policy enforcement layer that sits between an LLM tool call "
    "and the tool that would run it. "
    "First, a permitted file read. The tool allowlist, the caller role, the "
    "environment, and the argument schema all validate, so the request is "
    "allowed, and the audit trail records it. "
    "Next, a request for system exec. That tool is not in the allowlist, so "
    "it is denied. A path traversal attempt is denied by the argument rules. "
    "And a malformed request fails closed with an error. Nothing executes "
    "unless the policy allows it. "
    "Every decision is auditable. The audit trail shows the exact reason code "
    "for each verdict: allow, deny by traversal, and deny by an injection "
    "pattern. "
    "Now the security evaluation. Seventy seven adversarial tool calls across "
    "twelve categories, and one hundred eight benign requests. Every attack "
    "is prevented, with zero false rejections. Categories are reported "
    "individually, from unknown tools and path traversal to prompt injection "
    "signals and oversized inputs. "
    "Finally, latency. The median decision takes about three microseconds, "
    "at three hundred thousand decisions per second. "
    "Doorman. Deterministic policy. Auditable decisions. Fail closed."
)


def synth(text, rate, out_path):
    ps = (
        "Add-Type -AssemblyName System.Speech\n"
        "$s = New-Object System.Speech.Synthesis.SpeechSynthesizer\n"
        "$s.Rate = %d\n" % rate +
        "$s.SetOutputToWaveFile('%s')\n" % out_path.replace("\\", "\\\\") +
        "$s.Speak(@'\n%s\n'@)\n" % text +
        "$s.Dispose()\n"
    )
    subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                   check=True, capture_output=True, timeout=300)


def wav_duration(path):
    with wave.open(path, "rb") as w:
        return w.getnframes() / float(w.getframerate())


def main():
    target = (85.0, 89.0)
    best = None
    for rate in (-1, -2, 0, 1):
        tmp = os.path.join(tempfile.gettempdir(), "dm-narr-%d.wav" % abs(rate))
        try:
            synth(TEXT, rate, tmp)
        except subprocess.TimeoutExpired:
            continue
        dur = wav_duration(tmp)
        print("rate %d -> %.1fs" % (rate, dur))
        score = abs(dur - 87.0)
        if best is None or score < best[0]:
            best = (score, rate, dur, tmp)
        if target[0] <= dur <= target[1]:
            best = (score, rate, dur, tmp)
            break
    if best is None:
        sys.exit("narration synthesis failed")

    _, rate, dur, tmp = best
    out = os.path.join(HERE, "narration.wav")
    shutil.copyfile(tmp, out)
    os.remove(tmp)
    with open(os.path.join(HERE, "narration-duration.json"), "w") as f:
        json.dump({"duration": dur, "rate": rate}, f)
    print("narration.wav: %.1fs at rate %d" % (dur, rate))


if __name__ == "__main__":
    main()
