"""Worm_Service: the spread loop with three slots the case fills in.

    from software.Worm_Service import Worm

    worm = Worm(exploit=bof.exploit(),          # how to get in: from the vulnerability
                payload=ransom.payload(),       # what to carry: a folder plus a label
                control=switch.reader())        # when to stop: run, pause or stop
    worm.scan(lab.victim_networks)             # where to look for victims
    emu.addLayer(worm)
    worm.launchFrom("patient-zero")

A case may leave `payload` and `control` out: the worm then carries nothing,
and only the time limit can stop it. Who to attack is not typed: the worm
invents addresses inside the networks the case names, pings them and attacks
whatever answers (RandomScanner). A case that wants a fixed list gives
`scanner=ShuffleScanner(...)` instead.
"""

from .service import RandomScanner, ShuffleScanner, Worm
from .yom_worm.spec import PAUSE, RUN, STOP, Pace

__all__ = ["PAUSE", "Pace", "RUN", "RandomScanner", "STOP", "ShuffleScanner", "Worm"]
