#!/usr/bin/env python3
"""Y51 WannaCry (2017): a worm that carries ransomware.

The whole picture in one case. Sixty victims on twelve networks have
documents. The worm looks for them the way the real one did: it invents an
address, pings it, and moves on to whatever answers. It breaks in through a
buffer overflow, carries the ransomware with it, and locks the documents.
A victim pays on a private chain and gets them back. The instructor can stop
every worm with the kill switch of the real WannaCry.

Needs Docker, and ASLR switched off on the host while the lab runs (the
Morris worm lab needs the same). Restore it afterwards with =2:

    sudo sysctl -w kernel.randomize_va_space=0

Build and start, from this folder:

    ../../.venv/bin/python emulator.py                 build ./output
    cd output
    docker compose up -d --build                      the first build takes a while
    docker compose logs hnode_181_ransom-utility      wait for "Contract deployed"
    curl -X POST -H "Content-Type: application/json" -d '{"name": "submit_event"}' \
         http://10.181.0.250:7071/api/v1/install      once: infected machines can show
                                                      themselves on the map
                                                      (the map's page: http://localhost:8082)

From here on the README works on the map: click a machine, Launch console,
and type the same commands there. The lines below are the host's way:

Run:

    docker compose exec -d hnode_180_patient-zero sh -c 'worm launch > /tmp/worm.out 2>&1'
    docker compose logs -f hnode_150_host_0           watch it arrive and lock

On any victim, open the menu the worm left behind and follow it (wallet,
exchange, pay). While the victim waits, the operator answers:

    docker compose exec -it hnode_150_host_0 ransom
    docker compose exec hnode_180_patient-zero ransom watch

The victim is granted the key, leaves the menu with 0, and gets the
documents back:

    docker compose exec -it hnode_150_host_0 ransom decrypt

The instructor stops every worm:

    docker compose exec hnode_181_switch switch register

Stop the lab, and switch ASLR back on:

    docker compose down
    sudo sysctl -w kernel.randomize_va_space=2
"""

import argparse
from pathlib import Path
import shutil
import subprocess
import sys
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))             # the repository root, for `software`

from seedemu.compiler import Docker, Platform  # noqa: E402
from seedemu.containerBundle import InternetMap  # noqa: E402
from seedemu.core import Binding, Emulator, Filter  # noqa: E402
from seedemu.layers import Base, Ebgp, Ibgp, Ospf, PeerRelationship, Routing  # noqa: E402
from seedemu.utilities import Makers  # noqa: E402

from software.Core.files import place_files  # noqa: E402
from software.Ransomware_Service import Ransomware  # noqa: E402
from software.Switch_Service import DnsSwitch  # noqa: E402
from software.Vulnerable_Server import MorrisBof, VulnerableServer  # noqa: E402
from software.Worm_Service import Worm  # noqa: E402

#: The victim networks, placed as the Morris worm example places them: each
#: is (its autonomous system, the exchange it is attached to). Each holds one
#: network with the hosts below.
VICTIM_NETWORKS = [(150, 100), (151, 100), (152, 101), (153, 101), (154, 102),
                   (160, 103), (161, 103), (162, 103), (163, 104), (164, 104),
                   (170, 105), (171, 105)]
VICTIMS_PER_NETWORK = 5
HOSTS = ["host_{}".format(index) for index in range(VICTIMS_PER_NETWORK)]
#: The two networks that are not victims: where the worm is launched, and the
#: machines that only serve. Both hang on exchange 100.
ATTACKER_ASN, HELPERS_ASN, HOME_EXCHANGE = 180, 181, 100
DOCUMENTS = "/home/seed/Documents"

#: The name of the kill switch. The real WannaCry looked for a long nonsense
#: domain; this one is short, so it is easy to type.
KILL_DOMAIN = "www.wannacry.com"
NOTE = (HERE / "note.txt").read_text(encoding="utf-8")

MAP_PORTS = list(range(8081, 8089))          # the map's defaults; its page is on 8082
#: Where the map's server also stands inside the helpers' network. The map's
#: own containers live on a network of their own, which no machine can reach;
#: a machine tells the map about itself at this address.
MAP_ADDRESS = "10.{}.0.250".format(HELPERS_ASN)
BASE_IMAGE = "handsonsecurity/seedemu-base:2.0"


def vnode(asn: int, host: str) -> str:
    """The name a piece installs on: the host's name, made unique for the whole lab.

    Twelve networks each have a `host_0`, so the name of a host alone is not
    enough. seedemu's own helpers use the same `as<number>_` form.
    """
    return "as{}_{}".format(asn, host)


def victims() -> list:
    """(autonomous system, host) of every victim."""
    return [(asn, host) for asn, _ in VICTIM_NETWORKS for host in HOSTS]


def build() -> Emulator:
    """The machines, the story, and the lines that connect the pieces."""
    emu, lab = lab_network()

    # The story: the documents each victim has before anything happens.
    place_files(lab.victim_nodes, HERE / "documents", DOCUMENTS)

    # The vulnerability: one program with a weakness, on as many machines as we like.
    bof = MorrisBof()
    vulns = VulnerableServer(bof)
    for target in lab.victim_vnodes:
        vulns.install(target)

    # The switch: one machine plays the internet for the kill-switch domain.
    switch = DnsSwitch(domain=KILL_DOMAIN, mode="killswitch")
    switch.install(lab.switch)

    # The ransomware: its payment chain comes with it, and the operator's tools
    # go on the machine the worm is launched from.
    ransom = Ransomware(documents=DOCUMENTS, suffix=".WNCRY", note=NOTE)
    ransom.paymentIn(lab.helpers, "net0", emu=emu)
    ransom.operatorTools("patient-zero", network=lab.attacker)

    # The worm: its exploit comes from the vulnerability, and it carries the ransomware.
    # It finds its victims itself, inside the victims' networks.
    worm = Worm(exploit=bof.exploit(), payload=ransom.payload(),
                control=switch.reader())
    worm.scan(lab.victim_networks)
    worm.launchFrom(lab.zero)

    for piece in (vulns, switch, ransom, worm):
        emu.addLayer(piece)
    return emu


def lab_network():
    """The internet, with the shape of the Morris worm example: a core of six
    exchanges and five transit networks, and the networks of the lab around it.

    Returns the emulation and the lab: the attacker's network, the helpers'
    network, the victims' networks, and the victims as names to install on.
    """
    emu, base = Emulator(), Base()
    for number in range(100, 106):
        base.createInternetExchange(number)
    Makers.makeTransitAs(base, 2, [100, 101, 102, 105],
                         [(100, 101), (101, 102), (100, 105)])
    Makers.makeTransitAs(base, 3, [100, 103, 104, 105],
                         [(100, 103), (100, 105), (103, 105), (103, 104)])
    Makers.makeTransitAs(base, 4, [100, 102, 104], [(100, 104), (102, 104)])
    Makers.makeTransitAs(base, 11, [102, 105], [(102, 105)])
    Makers.makeTransitAs(base, 12, [101, 104], [(101, 104)])
    victim_networks = [network(base, emu, asn, exchange, HOSTS).getNetwork("net0")
                      for asn, exchange in VICTIM_NETWORKS]
    attacker = network(base, emu, ATTACKER_ASN, HOME_EXCHANGE, ["patient-zero"])
    helpers = network(base, emu, HELPERS_ASN, HOME_EXCHANGE, ["switch"])

    # Who talks to whom, as in the Morris worm example: the transit networks
    # meet at the exchanges, and every other network of the lab buys its
    # connection from one of them. Without this the networks are islands.
    ebgp = Ebgp()
    ebgp.addRsPeers(100, [2, 3, 4])
    ebgp.addRsPeers(102, [2, 4])
    ebgp.addRsPeers(104, [3, 4])
    ebgp.addRsPeers(105, [2, 3])
    ebgp.addPrivatePeerings(100, [2], [150, 151, ATTACKER_ASN, HELPERS_ASN], PeerRelationship.Provider)
    ebgp.addPrivatePeerings(100, [3], [150], PeerRelationship.Provider)
    ebgp.addPrivatePeerings(101, [2], [12], PeerRelationship.Provider)
    ebgp.addPrivatePeerings(101, [12], [152, 153], PeerRelationship.Provider)
    ebgp.addPrivatePeerings(102, [2, 4], [11, 154], PeerRelationship.Provider)
    ebgp.addPrivatePeerings(103, [3], [160, 161, 162], PeerRelationship.Provider)
    ebgp.addPrivatePeerings(104, [3, 4], [12], PeerRelationship.Provider)
    ebgp.addPrivatePeerings(104, [4], [163], PeerRelationship.Provider)
    ebgp.addPrivatePeerings(104, [12], [164], PeerRelationship.Provider)
    ebgp.addPrivatePeerings(105, [3], [11, 170], PeerRelationship.Provider)
    ebgp.addPrivatePeerings(105, [11], [171], PeerRelationship.Provider)

    emu.addLayer(base)
    for layer in (Routing(), ebgp, Ibgp(), Ospf()):
        emu.addLayer(layer)

    return emu, SimpleNamespace(
        attacker=attacker, helpers=helpers, victims=victims(),
        victim_networks=victim_networks,
        zero=vnode(ATTACKER_ASN, "patient-zero"), switch=vnode(HELPERS_ASN, "switch"),
        victim_vnodes=[vnode(asn, host) for asn, host in victims()],
        victim_nodes=[base.getAutonomousSystem(asn).getHost(host) for asn, host in victims()])


def network(base, emu, asn: int, exchange: int, hosts):
    """One network of the lab, the way the Morris worm example makes its own:
    an autonomous system with one network, a router that joins that network
    and an exchange, and its hosts.

    Each host is also bound under a name that is unique in the whole lab, so
    the pieces can install on it.
    """
    lab = base.createAutonomousSystem(asn)
    lab.createNetwork("net0")
    lab.createRouter("router0").joinNetwork("net0").joinNetwork("ix{}".format(exchange))
    for host in hosts:
        lab.createHost(host).joinNetwork("net0")
        emu.addBinding(Binding(vnode(asn, host), filter=Filter(asn=asn, nodeName=host)))
    return lab


def add_internet_map(emu, compiler):
    """The Internet Map, with the add-on that lets an infected machine flash on it.

    The add-on (map/submit_event, unchanged from SEED-Emulator) is put into
    the map's server when the lab is built. It still has to be switched on
    once the lab is up; see the command at the top.

    The map's server is also given an address in the helpers' own network
    (MAP_ADDRESS). Without it, a machine's message "I am infected, flash me"
    could not reach the map: the map's containers sit on a network of their
    own. The add-on is therefore switched on through that address: the map
    writes "the address your request came in on" into every machine's copy
    of it. Asked through localhost:8082, it would write an address that no
    machine can reach.
    """
    map_bundle = InternetMap(emu, ".map.seed")
    map_bundle.setPorts(MAP_PORTS)
    map_bundle.addInternalNetwork(asn=str(HELPERS_ASN), network_name="net0",
                                  ip_addresses=[MAP_ADDRESS])
    add_on = HERE / "map" / "submit_event"
    server = map_bundle.getContainer("emulator_api_server")
    for name in ("plugin.json", "submit_event.sh"):
        server.setFile("/usr/src/app/plugin/submit_event/" + name,
                       (add_on / name).read_text(encoding="utf-8"))
    compiler.addContainerBundle(map_bundle)


def reset_output(output: Path) -> None:
    """Remove a previous output folder, so that the lab can be built again.

    The Internet Map's traffic observer runs as root and leaves root-owned
    files in that folder after a run, so a plain removal fails with
    "Permission denied". Those are removed through a throwaway container.
    """
    output = Path(output)
    if not output.exists():
        return
    running = subprocess.run(["docker", "compose", "ps", "-q"], cwd=output,
                             capture_output=True, text=True)
    if running.returncode == 0 and running.stdout.strip():
        raise SystemExit(
            f"{output.name} is still running. Stop it first with `docker compose down` in that folder."
        )
    try:
        shutil.rmtree(output)
    except PermissionError:
        subprocess.run(
            ["docker", "run", "--rm", "-v", "{}:/w".format(output.resolve()), BASE_IMAGE,
             "sh", "-c", "rm -rf /w/* /w/.[!.]*"],
            check=True, stdout=subprocess.DEVNULL,
        )
        shutil.rmtree(output)


def calm_the_image_builder(output: Path) -> None:
    """Keep Docker's image builder to a few images at a time.

    This lab has 106 images. Docker's built-in builder loses its work when
    it builds about a hundred at once ("failed to receive status: rpc error:
    code = NotFound desc = no such job"; a known bug, docker/buildx#3486),
    and Compose would start all of them together. Compose reads the .env
    file that stands next to docker-compose.yml.
    """
    (output / ".env").write_text(
        "# Written by emulator.py: Compose builds this many images at a time.\n"
        "COMPOSE_PARALLEL_LIMIT=4\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--platform", choices=["amd", "arm"], default="amd")
    parser.add_argument("--output", type=Path, default=HERE / "output")
    args = parser.parse_args()

    emu = build()
    emu.render()
    compiler = Docker(
        platform=Platform.AMD64 if args.platform == "amd" else Platform.ARM64)
    add_internet_map(emu, compiler)
    output = args.output.expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)     # the lab may be asked for in a folder that is not there yet
    reset_output(output)
    emu.compile(compiler, str(output), override=True)
    calm_the_image_builder(output)
    print(f"Docker configuration written to {output}")


if __name__ == "__main__":
    main()
