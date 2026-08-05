import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import win_divert
from win_divert import WinDivert, WINDIVERT_LAYER_NETWORK

with WinDivert("true", layer=WINDIVERT_LAYER_NETWORK) as wd:
    sent = 0
    for i in range(200):
        n = wd.recv(timeout_ms=1000)
        if n is None:
            continue
        try:
            wd.send(wd.buffer, n, wd.addr)
            sent += 1
        except Exception as exc:
            print(f"packet {i}: n={n!r} type={type(n).__name__} err={exc}")
            break
    print(f"sent ok={sent}")
