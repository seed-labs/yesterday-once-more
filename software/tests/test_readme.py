"""The guide's whole case, taken from software/README.md, has to build."""

import sys
from pathlib import Path

GUIDE = Path(__file__).resolve().parents[1] / "README.md"


def whole_case() -> str:
    """The code block under the guide's heading for the whole case."""
    section = GUIDE.read_text(encoding="utf-8").split("## A whole case in one file")[1]
    return section.split("```python\n")[1].split("```")[0]


def test_the_whole_case_in_the_guide_builds(tmp_path):
    """The guide says: save this as cases/<name>/emulator.py, with a documents/ folder. Do exactly that."""
    case = tmp_path / "cases" / "example"
    (case / "documents").mkdir(parents=True)
    (case / "documents" / "notes.txt").write_text("hello\n")
    scope = {"__file__": str(case / "emulator.py"), "__name__": "readme_example"}
    path_before = list(sys.path)
    try:
        exec(compile(whole_case(), str(GUIDE), "exec"), scope)
        emu = scope["build"]()
        emu.render()
    finally:
        sys.path[:] = path_before

    # One of each piece, connected: the worm searches the victims' network and obeys the switch.
    for layer in ("VulnerableServer", "DnsSwitch", "Ransomware", "Worm"):
        assert emu.getLayer(layer) is not None, layer
    worm = emu.getLayer("Worm")
    assert worm.scanner.networks == ["10.150.0.0/24"]
    assert worm.control.server == emu.getLayer("DnsSwitch").address
    assert worm.payload.label["name"] == "ransomware"
