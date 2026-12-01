# The pieces

Reusable software that historic incidents are built from. Each piece is one
folder and a seedemu service. A case is a short recipe that connects them;
[`cases/Y51_wannacry`](../cases/Y51_wannacry/README.md) is the complete
example, and this page shows how such a recipe is written.

| Piece | What it does | Its page |
| --- | --- | --- |
| `Core/` | what two or more pieces share: putting files and commands on machines, marks, the label of a payload | below |
| `Vulnerable_Server/` | puts a vulnerability on machines (`MorrisBof`: a buffer overflow on port 9090) | [README](Vulnerable_Server/README.md) |
| `Worm_Service/` | the spread loop: looks for victims, breaks in, carries a payload | [README](Worm_Service/README.md) |
| `Ransomware_Service/` | locks documents, leaves a menu, runs the payment chain | [README](Ransomware_Service/README.md) |
| `Switch_Service/` | one DNS record that every worm obeys: the kill switch | [README](Switch_Service/README.md) |

`Botnet_Service/` and `BGP_Hijacking_Service/` are reserved for later
cases and are empty today.

## Four rules every piece follows

1. **Two halves.** `service.py` runs at build time, on the machine that
   builds the lab: it sees the whole emulation and puts code, files and
   settings on machines. `yom_<piece>/` is the code that runs inside the
   lab. It never imports seedemu and never contains an address.
2. **Pieces never import each other.** A case connects them by handing one
   piece a small object from another:

   ```python
   worm = Worm(exploit=bof.exploit(),         # from Vulnerable_Server
               payload=ransom.payload(),      # from Ransomware_Service
               control=switch.reader())       # from Switch_Service
   ```

3. **No address is typed.** A machine is found by name, a network by the
   object the case made it with. Pieces read addresses off the emulation.
4. **Marks are for build time.** The vulnerable server marks each machine
   with its vulnerability, and another piece can find machines by that
   mark (`marked_hosts` in Core) while the lab is built. At run time no
   piece reads a mark.

## Writing a case

A case is one file, `emulator.py`, with a `build()` of a few lines. In
order:

**1. The network.** Made with seedemu, as usual. Each host gets a second
name that is unique in the whole lab, because twelve networks can each have
a `host_0`:

```python
def network(lab, router, emu, name, hosts):
    lab.createNetwork(name)
    router.joinNetwork(name)
    for host in hosts:
        lab.createHost(host).joinNetwork(name)
        emu.addBinding(Binding("{}-{}".format(name, host), filter=Filter(asn=lab.getAsn(), nodeName=host)))
```

The router is what connects a network to the others: a network that no
router joins is an island, and nothing can reach its machines. With
several routers (one per autonomous system), also say which network buys
its connection from which, on the `Ebgp` layer (`addRsPeers`,
`addPrivatePeerings`), as the Morris worm example and the WannaCry case
do. Routers that hang on the same exchange do not talk to each other by
themselves.

**2. The story's files.** What a victim has before anything happens:

```python
place_files(victims, HERE / "documents", "/home/seed/Documents")
```

**3. The pieces.** Pick a vulnerability, install it on machines, connect the
rest as in rule 2, and say where each piece goes:

```python
bof = MorrisBof()
vulns = VulnerableServer(bof)
for victim in ("victims-victim1", "victims-victim2"):
    vulns.install(victim)
...
worm.scan([lab.getNetwork("victims")])     # where the worm looks for victims
worm.launchFrom("attacker-patient-zero")
```

**4. Render and compile.** Add every piece with `emu.addLayer(...)`, then
`emu.render()` and a compiler. The WannaCry case also adds the Internet
Map; see `add_internet_map` in its `emulator.py`. A lab of about a hundred
images needs one more line, `calm_the_image_builder` in the same file:
Docker's image builder loses its work when it builds that many at once.

## A whole case in one file

The smallest lab that runs the whole story: one router, three networks,
three victims. Save it as `cases/<name>/emulator.py`, with a `documents/`
folder next to it.

```python
#!/usr/bin/env python3
"""The smallest lab that runs the whole story: one router, three networks."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))       # the repository root, for `software`

from seedemu.compiler import Docker, Platform
from seedemu.core import Binding, Emulator, Filter
from seedemu.layers import Base, Routing

from software.Core.files import place_files
from software.Ransomware_Service import Ransomware
from software.Switch_Service import DnsSwitch
from software.Vulnerable_Server import MorrisBof, VulnerableServer
from software.Worm_Service import Worm

DOCUMENTS = "/home/seed/Documents"


def network(lab, router, emu, name, hosts):
    """One network, joined to `router`, with its hosts. Each host is bound under a name that is unique in the lab."""
    lab.createNetwork(name)
    router.joinNetwork(name)
    for host in hosts:
        lab.createHost(host).joinNetwork(name)
        emu.addBinding(Binding("{}-{}".format(name, host), filter=Filter(asn=lab.getAsn(), nodeName=host)))


def build():
    emu, base = Emulator(), Base()
    lab = base.createAutonomousSystem(150)
    router = lab.createRouter("router0")                 # one router joins all three networks
    network(lab, router, emu, "victims", ["victim1", "victim2", "victim3"])
    network(lab, router, emu, "attacker", ["patient-zero"])
    network(lab, router, emu, "helpers", ["switch"])
    emu.addLayer(base)
    emu.addLayer(Routing())

    place_files([lab.getHost(n) for n in ("victim1", "victim2", "victim3")], HERE / "documents", DOCUMENTS)

    bof = MorrisBof()
    vulns = VulnerableServer(bof)
    for victim in ("victim1", "victim2", "victim3"):
        vulns.install("victims-" + victim)

    switch = DnsSwitch(domain="www.wannacry.com", mode="killswitch")
    switch.install("helpers-switch")

    ransom = Ransomware(documents=DOCUMENTS)
    ransom.paymentIn(lab, "helpers", emu=emu)
    ransom.operatorTools("patient-zero", network=lab)

    worm = Worm(exploit=bof.exploit(), payload=ransom.payload(), control=switch.reader())
    worm.scan([lab.getNetwork("victims")])
    worm.launchFrom("attacker-patient-zero")

    for piece in (vulns, switch, ransom, worm):
        emu.addLayer(piece)
    return emu


if __name__ == "__main__":
    emu = build()
    emu.render()
    emu.compile(Docker(platform=Platform.AMD64), str(HERE / "output"), override=True)
```

It is run like the WannaCry case, with other machine names. Docker compose
calls a machine `hnode_<AS>_<host>`:

```sh
sudo sysctl -w kernel.randomize_va_space=0
../../.venv/bin/python emulator.py
cd output && docker compose up -d --build
docker compose logs hnode_150_ransom-utility        # wait for "Contract deployed"
docker compose exec -d hnode_150_patient-zero sh -c 'worm launch > /tmp/worm.out 2>&1'
docker compose exec -it hnode_150_victim1 ransom    # the victim's menu
docker compose exec hnode_150_patient-zero ransom watch   # the operator answers
docker compose exec hnode_150_switch switch register      # every worm stops
```

### Leaving a piece out

- **No payment, no switch:** `Worm(exploit=bof.exploit())`, with
  `worm.scan(...)`, spreads and carries nothing; only the time limit stops
  it. That is the Morris worm's shape, with the same pieces.
- **No worm:** `VulnerableServer` alone gives a lab with a vulnerable
  program on it, for manual or detection exercises.

## Naming a machine

A piece takes a machine in one of two ways:

| Way | Example | Used for |
| --- | --- | --- |
| the name of its virtual node, unique in the lab | `vulns.install("victims-victim1")`, `worm.launchFrom("attacker-patient-zero")` | a machine that already exists |
| its host name, with its autonomous system | `ransom.operatorTools("patient-zero", network=lab)`, `ransom.paymentIn(lab, "helpers", emu=emu)` | pieces that add their own machines |

The second way is for the ransomware, which makes five machines of its own
in that network. The first way is for everything else.

## Core

| In `Core/` | What it is for |
| --- | --- |
| `place_files(machines, source, dest)` | copy a folder or a file onto machines, byte for byte |
| `add_command(node, name, package)` | give a machine a one-word command, such as `worm` or `ransom` |
| `add_build_command(node, command)` | add a build step to a machine, once however many pieces ask for it |
| `mark(node, name)`, `marked_hosts(emu, name)` | one piece marks machines, another finds them by the mark |
| `label.py` | the label of a payload: its name, its start command, its settings, what the machine needs. The piece that makes a payload writes it; the worm reads it |

Core only holds what two or more pieces or cases share.

## Tests

From the repository root: `python -m pytest`. They need no Docker.
