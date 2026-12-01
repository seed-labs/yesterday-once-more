"""The WannaCry case builds from the pieces in software/ and compiles. No Docker daemon.

seedemu and chainseed are real here. The lab is even compiled into a
temporary folder, with the Internet Map, and the files the compiler writes
are read back.
"""

import importlib.util
import io
import ipaddress
import json
import re
import tarfile
from pathlib import Path

from seedemu.compiler import Docker, Platform

from software.Core.marks import marked_hosts

HERE = Path(__file__).resolve().parent
SERVICES = ["hnode_150_host_0", "hnode_150_host_1", "hnode_180_patient-zero",
            "hnode_181_switch", "hnode_181_ransom-utility"]


def load(name):
    spec = importlib.util.spec_from_file_location("y51_" + name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def texts(node):
    """{path on the machine: what stands there}: the text of a written file, the source of an imported one."""
    return {**{item.get()[0]: item.get()[1] for item in node.getFiles()},
            **dict(node.getImportedFiles())}


def address(node):
    return str(node.getInterfaces()[0].getAddress())


# ---- the recipe ----

def test_the_case_builds_from_the_pieces():
    case = load("emulator")
    emu = case.build()
    emu.render()

    victims = sorted((node.getAsn(), node.getName()) for node in marked_hosts(emu, "morris-bof"))
    assert victims == sorted(case.victims()) and len(victims) == 12 * 5
    worm, switch = emu.getLayer("Worm"), emu.getLayer("DnsSwitch")

    # The worm searches exactly the victims' networks. No list of machines
    # exists: it finds them by inventing an address and pinging it.
    assert type(worm.scanner).__name__ == "RandomScanner"
    assert worm.scanner.networks == ["10.{}.0.0/24".format(asn) for asn, _ in case.VICTIM_NETWORKS]
    assert not hasattr(worm.scanner, "targets")
    # ...and it obeys exactly this switch.
    assert worm.control.domain == case.KILL_DOMAIN
    assert worm.control.mode == "killswitch"
    assert worm.control.server == switch.address

    # Every victim has the story's documents, and what the bundle needs.
    for node in marked_hosts(emu, "morris-bof"):
        for name in ("notes.txt", "budget.csv", "report.md", "contacts.csv", "minutes.txt"):
            # Copied as real files, so a victim's document is byte for byte the case's.
            assert Path(node.getImportedFiles()["{}/{}".format(case.DOCUMENTS, name)]).read_bytes() == (
                HERE / "documents" / name).read_bytes()
        for software in ("python3", "python3-cryptography"):
            assert software in node.getSoftware()

    # Patient zero has the worm and the operator's tools.
    zero = emu.getBindingFor(case.vnode(case.ATTACKER_ASN, "patient-zero"))
    on_zero = texts(zero)
    assert {"/usr/local/bin/worm", "/usr/local/bin/ransom"} <= set(on_zero)
    assert json.loads(on_zero["/opt/yom/yom_ransomware/label.json"])["settings"]["note"] == case.NOTE
    assert "/opt/yom/yom_ransomware/keys.py" in on_zero
    assert not any("ransom" in path for path in texts(emu.getBindingFor(case.vnode(*case.victims()[0]))))


def test_the_recipe_is_short():
    """The case is a recipe: its build() is a few lines that connect the pieces."""
    source = (HERE / "emulator.py").read_text(encoding="utf-8")
    build = source[source.index("def build()"):source.index("def lab_network")]
    code = [line for line in build.splitlines()
            if line.strip() and not line.strip().startswith(("#", '"""'))]
    assert len(code) <= 26, "\n".join(code)
    for piece in ("MorrisBof()", "VulnerableServer(bof)", "DnsSwitch(", "Ransomware(",
                  "Worm(", "worm.scan(", "worm.launchFrom(", "ransom.paymentIn(",
                  "ransom.operatorTools("):
        assert piece in build, piece


def test_every_victim_network_hangs_on_its_exchange():
    """As in the Morris worm example: each network has one router, on the
    network and on the exchange the case says."""
    case = load("emulator")
    emu = case.build()
    emu.render()
    base = emu.getLayer("Base")
    placed = case.VICTIM_NETWORKS + [(case.ATTACKER_ASN, case.HOME_EXCHANGE),
                                     (case.HELPERS_ASN, case.HOME_EXCHANGE)]
    for asn, exchange in placed:
        router = base.getAutonomousSystem(asn).getRouter("router0")
        assert sorted(str(iface.getNet().getName()) for iface in router.getInterfaces()) == [
            "ix{}".format(exchange), "net0"], asn


def bgp_sessions(out: Path) -> list:
    """(its own AS, the other AS) for every BGP session in the compiled lab's routers and route servers."""
    sessions = []
    for dockerfile in sorted(out.glob("*/Dockerfile")):
        name = dockerfile.parent.name
        if not name.startswith(("brdnode_", "rnode_", "rs_")):
            continue
        mine = int(name.rsplit("ix", 1)[1] if name.startswith("rs_") else name.split("_")[1])
        line = next(l for l in dockerfile.read_text(encoding="utf-8").splitlines()
                    if l.endswith(" /etc/bird/bird.conf"))
        config = (out / name / line.split()[1]).read_text(encoding="utf-8")
        sessions += [(mine, int(other)) for other in re.findall(r"neighbor \S+ as (\d+);", config)
                     if int(other) != mine]
    return sessions


def test_every_network_of_the_lab_can_reach_every_other(tmp_path):
    """A live run showed it: the routers hung on their exchanges, but nobody had
    said which network buys its connection from which, so no route existed
    between the networks, and the worm could not have left its own."""
    case, out = compiled(tmp_path)
    sessions = bgp_sessions(out)
    reached, frontier = {case.ATTACKER_ASN}, [case.ATTACKER_ASN]
    while frontier:
        here = frontier.pop()
        for mine, other in sessions:
            there = other if mine == here else mine if other == here else None
            if there is not None and there not in reached:
                reached.add(there)
                frontier.append(there)
    wanted = {asn for asn, _ in case.VICTIM_NETWORKS} | {case.HELPERS_ASN}
    assert wanted <= reached, sorted(wanted - reached)
    assert len(sessions) > 12 * 2                # ...through real sessions, not through one shared router


def test_the_map_stands_inside_the_helpers_network():
    case = load("emulator")
    emu = case.build()
    emu.render()
    helpers = emu.getLayer("Base").getAutonomousSystem(case.HELPERS_ASN)
    assert ipaddress.ip_address(case.MAP_ADDRESS) in ipaddress.ip_network(
        helpers.getNetwork("net0").getPrefix())


# ---- the lab, compiled ----

def test_the_lab_can_be_built_into_a_folder_that_is_not_there_yet(tmp_path, monkeypatch):
    """`emulator.py --output somewhere/new` used to fail on the missing parent folder."""
    import sys
    from seedemu.core import Emulator
    from seedemu.layers import Base, Routing

    case = load("emulator")

    def tiny():                     # one network with one machine is enough to see where the files go
        emu, base = Emulator(), Base()
        asn = base.createAutonomousSystem(1)
        asn.createNetwork("net0")
        asn.createRouter("router0").joinNetwork("net0")
        asn.createHost("host").joinNetwork("net0")
        emu.addLayer(base), emu.addLayer(Routing())
        return emu

    monkeypatch.setattr(case, "build", tiny)
    monkeypatch.setattr(case, "add_internet_map", lambda emu, compiler: None)
    wanted = tmp_path / "not" / "yet" / "lab"
    monkeypatch.setattr(sys, "argv", ["emulator.py", "--output", str(wanted)])
    case.main()
    assert (wanted / "docker-compose.yml").is_file()
    assert (wanted / ".env").is_file()            # and the note that keeps the image builder calm


def compiled(tmp_path):
    case = load("emulator")
    emu = case.build()
    emu.render()
    compiler = Docker(platform=Platform.AMD64)
    case.add_internet_map(emu, compiler)
    out = tmp_path / "lab"
    emu.compile(compiler, str(out), override=True)
    case.calm_the_image_builder(out)              # what main() does right after compiling
    return case, out


def test_the_lab_compiles_with_the_internet_map(tmp_path):
    case, out = compiled(tmp_path)
    compose = (out / "docker-compose.yml").read_text(encoding="utf-8")
    for service in SERVICES + ["hnode_181_ransom-chain-2", "hnode_181_ransom-faucet",
                               "emulator_api_server.map.seed"]:
        assert "    {}:".format(service) in compose, service            # one service per machine
    for asn, host in case.victims():                                  # every victim is a machine
        assert "    hnode_{}_{}:".format(asn, host) in compose
    assert "8082:80" in compose                                          # the map's page
    # Docker's image builder loses its work on about a hundred images at once,
    # so Compose is told, in the folder it reads, to build a few at a time.
    limit = re.search(r"^COMPOSE_PARALLEL_LIMIT=(\d+)$", (out / ".env").read_text(encoding="utf-8"), re.M)
    assert limit and 1 <= int(limit.group(1)) <= 8
    # The add-on that lets an infected machine flash is already in the map's server.
    dockerfile = (out / "emulator_api_server.map.seed" / "Dockerfile").read_text(encoding="utf-8")
    assert "/usr/src/app/plugin/submit_event/submit_event.sh" in dockerfile
    # The map's server also stands in the lab's own network, or a machine could
    # not tell the map about itself (a live run showed "Couldn't connect").
    server = compose[compose.index("    emulator_api_server.map.seed:"):]
    end = re.search(r"\n    net_\w+:", server)                # the lab's networks come after the machines
    server = server[:end.start()] if end else server
    assert "ipv4_address: {}".format(case.MAP_ADDRESS) in server


def test_a_victim_is_staged_the_way_the_story_needs(tmp_path):
    """Read back what a victim and patient zero are built from."""
    case, out = compiled(tmp_path)

    def copied(node, path):
        dockerfile = (out / node / "Dockerfile").read_text(encoding="utf-8")
        line = next(l for l in dockerfile.splitlines() if l.startswith("COPY ") and l.endswith(" " + path))
        return (out / node / line.split()[1]).read_text(encoding="utf-8")

    victim = "hnode_150_host_0"
    assert copied(victim, "/home/seed/Documents/notes.txt") == (HERE / "documents" / "notes.txt").read_text()
    dockerfile = (out / victim / "Dockerfile").read_text(encoding="utf-8")
    assert "eth-account" in dockerfile                       # what the payload needs, as machine software
    assert "worm" not in dockerfile.lower() and "ransom" not in dockerfile.lower()   # nothing of either

    zero = "hnode_180_patient-zero"
    settings = json.loads(copied(zero, "/opt/yom/worm.json"))
    assert settings["payload"] == {"folder": "yom_ransomware"}
    assert settings["control"]["settings"]["mode"] == "killswitch"
    assert settings["scanner"] == {"type": "RandomScanner", "settings": {
        "networks": ["10.{}.0.0/24".format(asn) for asn, _ in case.VICTIM_NETWORKS], "tries": 8}}
    zero_dockerfile = (out / zero / "Dockerfile").read_text(encoding="utf-8")
    pip = [line for line in zero_dockerfile.splitlines() if "eth-account" in line]
    assert len(pip) == 1          # the operator's tools and the worm's payload need it: built once
    start = copied(zero, "/start.sh")
    assert start.index("chmod +x /usr/local/bin/ransom") < start.index("ransom init")
    assert "worm launch" not in start                          # a person launches it


# ---- check_state.py, on listings instead of machines ----

def listing(folder: dict) -> bytes:
    """What `tar -C <folder> -cf - .` prints, for the files of a dict."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, data in folder.items():
            info = tarfile.TarInfo("./" + name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


ORIGINALS = {"notes.txt": b"Team handover notes\n", "budget.csv": b"department,allocated,spent\n"}


def test_check_state_reads_a_listing_the_way_tar_prints_it():
    check = load("check_state")
    assert check.unpack(listing({"notes.txt": b"hello", "sub/b.txt": b"x", "a.WNCRY": b"\x00\x01"})) == {
        "notes.txt": b"hello", "sub/b.txt": b"x", "a.WNCRY": b"\x00\x01"}


def test_check_state_tells_how_far_the_story_is():
    check = load("check_state")
    untouched = dict(ORIGINALS)
    locked = {name + ".WNCRY": b"cipher" for name in ORIGINALS}
    locked[check.NOTE] = b"Pay up."
    restored = {**ORIGINALS, check.NOTE: b"Pay up."}
    partly = {**dict(ORIGINALS), "budget.csv": b"tampered", check.NOTE: b"Pay up."}
    del partly["notes.txt"]
    partly["notes.txt.WNCRY"] = b"cipher"

    assert check.compare(untouched, ORIGINALS)["state"] == "NOT ATTACKED"
    done = check.compare(restored, ORIGINALS)
    assert (done["state"], done["restored"], done["note"]) == ("RESTORED", ["budget.csv", "notes.txt"], True)
    caught = check.compare(locked, ORIGINALS)
    assert (caught["state"], caught["locked"]) == ("LOCKED", ["budget.csv", "notes.txt"])
    half = check.compare(partly, ORIGINALS)
    assert (half["state"], half["restored"], half["locked"], half["changed"]) == (
        "PARTLY", [], ["notes.txt"], ["budget.csv"])
    assert check.report("victim1", caught, 2) == (
        "victim1: 0 of 2 documents identical to the originals. "
        "2 still locked (.WNCRY), their originals gone; the ransom note is there  [LOCKED]")
    assert check.report("victim2", done, 2) == (
        "victim2: 2 of 2 documents identical to the originals. the ransom note is there  [RESTORED]")


def test_check_state_finds_the_victims_in_the_compose_file(tmp_path):
    check = load("check_state")
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("".join(
        "    {}:\n        build: ./{}\n".format(service, service) for service in [
            "hnode_171_host_4", "hnode_180_patient-zero", "hnode_150_host_1",
            "hnode_181_switch", "hnode_150_host_0", "hnode_163_host_2"]))
    assert check.victims_in(compose) == [
        "hnode_150_host_0", "hnode_150_host_1", "hnode_163_host_2", "hnode_171_host_4"]


def test_check_state_says_when_there_is_no_lab(tmp_path, capsys):
    check = load("check_state")
    assert check.main(["--output", str(tmp_path / "nowhere")]) == 2
    assert "no lab in" in capsys.readouterr().out
