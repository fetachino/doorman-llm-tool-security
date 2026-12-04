# Demo

`player.py` opens a self-contained window that runs the real `doorman.exe`
CLI live, streams its actual output into a terminal-style view, mirrors the
real OS cursor over the window with visible motion and animated click
ripples, and captures only its own client rectangle at ~20-30 fps.

The recording is deliberately self-contained: nothing outside the player
window can leak into the video, so it is safe to record on a desktop that
is being used for other things.

Pipeline:

    python demo/make_narration.py   # Windows SAPI narration -> narration.wav
    python demo/player.py 88.5      # run the demo, capture frames
    bash demo/build.sh              # mux frames + narration -> doorman-demo.mp4

The final video is 1280x720 H.264 + AAC, 88.5 seconds: a permitted request,
an unauthorized tool, a path traversal, a malformed request failing closed,
the audit trail with reason codes, the 77-attack / 108-benign evaluation,
and the latency benchmark.
