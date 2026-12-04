# Demo

`record.py` opens a real PowerShell console that runs the actual
`doorman.exe` CLI end to end (permitted request, denied unauthorized tool,
path traversal, malformed request, policy explanation via the audit trail,
the adversarial/benign evaluation, and the latency benchmark), moves the
real OS cursor with visible motion, and clicks inside the window once per
second so the interactions are easy to follow.

Recording captures the demo window rectangle only (Win32 title match +
`mss`), and frames are then muxed with the narration track in `build.sh`
(ffmpeg, 30 fps, 1280x720, H.264 + AAC, target 85-89 seconds).

Run:

    python demo/record.py 90     # capture window-rect frames
    bash demo/build.sh           # render narration audio + mux -> doorman-demo.mp4

Note: desktop capture records whatever is visible in the demo window's
rectangle. Close or move unrelated windows (or run on a clean desktop)
before recording.
