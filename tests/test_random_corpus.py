#!/usr/bin/env python3
"""Generate a seeded randomized corpus and replay it through the engine.

Usage: test_random_corpus.py <test_corpus-exe> <policy> <generator> \
           <workdir> <seed>
"""

import os
import shutil
import subprocess
import sys


def main():
    if len(sys.argv) != 6:
        sys.stderr.write(__doc__)
        return 2
    test_corpus, policy, generator, workdir, seed = sys.argv[1:]
    corpus = os.path.join(workdir, "corpus-seed-" + seed)
    shutil.rmtree(corpus, ignore_errors=True)
    rc = subprocess.call([sys.executable, generator, "--out", corpus,
                          "--seed", seed, "--attack", "120",
                          "--benign", "120"])
    if rc != 0:
        return rc
    return subprocess.call([test_corpus, corpus, policy])


if __name__ == "__main__":
    sys.exit(main())
