# Worm Service

The spread loop, with slots that a case fills in.

```python
worm = Worm(exploit=bof.exploit(),                  # how to get in: from the vulnerability
            payload=ransom.payload(),               # what to carry: a folder plus a label
            control=switch.reader())                # when to stop: run, pause or stop
worm.scan(lab.victim_networks)                      # where to look for victims
emu.addLayer(worm)
worm.launchFrom("patient-zero")
```

## The slots

| Slot | The question it answers | If a case leaves it out |
| --- | --- | --- |
| `scanner` | Who is next? | The worm finds its victims by itself; it only needs networks to look in |
| `exploit` | How does the worm get in? | Must be given. Take it from the vulnerability: `bof.exploit()` |
| `payload` | What does it carry? | Nothing: the worm only spreads, like Morris |
| `control` | Keep going, pause or stop? | Only the time limit can stop it |

The same worm serves several cases by swapping slots. Morris is the same
exploit with nothing carried.

## How it finds victims

The way real worms did: nobody hands the worm a list. Each copy of the worm,
over and over:

1. invents eight addresses inside the networks the case named;
2. pings them all at once;
3. attacks whatever answered, one machine after the other, and only then
   invents new addresses.

A machine can answer a ping and still turn the attack away: a router, for
example, has nothing to break into. That attempt fails in a moment and the
worm goes on (`refused` in its log).

A copy never invents the same address twice. It searches every network once.
When it has tried every address, it finds nobody new: it stays where it is
and keeps obeying the control until the time limit. And it never pings for
more than twenty seconds without going back to ask its control first, so a
worm that is looking where nobody is can be stopped too.

Two things follow from this, and both are what makes it real:

- **It takes a little while.** A network of 254 addresses with five
  machines answers one ping in fifty. In the WannaCry case (sixty machines
  on twelve networks) the worm reached the first machine in 4 seconds and
  every one of them in under 2 minutes.
- **Every machine in those networks is attacked**, not only the vulnerable
  ones. On the others the exploit is refused: routers, and the gateway
  address of a network.

### The case names networks, never addresses

```python
worm.scan([as150.getNetwork("net0"), as151.getNetwork("net0")])
```

When the emulation is built, the installer reads each network's address
range off the emulation (`10.150.0.0/24`) and writes the ranges into the
worm's settings file. The settings travel inside the bundle, so every copy
searches the same networks.

### The other scanner: a fixed list

```python
from software.Worm_Service import ShuffleScanner

worm = Worm(exploit=bof.exploit(), scanner=ShuffleScanner(), ...)
```

`ShuffleScanner` attacks a list of machines, in a new order on every pass.
That is a lab tool, not how a real worm behaves. Left empty, the list is
filled at build time with every machine marked with the exploit's
vulnerability (through Core's `marked_hosts`).

Marks are read at build time only. No worm ever reads a mark on a machine.

## How it spreads

1. A person runs `worm launch` on patient zero (or it starts at boot).
2. The worm checks that its parts can work here. If one cannot, it says why
   and stops before touching anyone.
3. It waits until the machine that controls it has answered once. If that
   machine never answers, the worm stops: a missing answer is never a "go".
4. It packs its bundle: its own code, the code of the parts, the payload's
   folder with its label, and the settings file.
5. Round after round, in this order: ask the control, ask the scanner who is
   next, break in there and hand over the bundle, wait for the answer.
6. On the target, the bundle unpacks itself to `/tmp/yomw`. The copy there
   answers "arrived", **runs the payload until it has finished its own work**,
   and only then starts spreading too. The payload never waits for a person:
   a victim pays long after the worm has moved on.

Nothing of the worm is put on a victim when the emulation is built. It gets
there by breaking in, which is what makes it a worm.

## What the installer does for a case

- **Where to look.** The networks named with `worm.scan(...)` become address
  ranges in the settings file.
- **What a reached machine needs.** The bundle is Python, so `python3` is put
  on every machine in those networks, because any of them may be the next
  one the worm breaks into. A payload says in its label what else it needs,
  and that is put there too, as ordinary machine software. The payload
  itself is not. Routers are left out: nothing ever runs there.
- **One check at build time.** The worm must be able to get in somewhere. If
  no machine in its networks has the exploit's vulnerability, the build stops
  with a sentence that says so.
- **No address is typed.** The control part finds its own machine: the piece
  that made it fills the address in.

The worm never imports another piece. It is handed three small objects and
writes each into its settings file by looking at it: the class's name and
what its constructor took.

## The Internet Map

The map is seedemu's own dashboard. With its `submit_event` add-on installed
(one command, see the WannaCry case), a machine **blinks on the map the
moment the worm arrives on it** (for about a second and a half) and stays
highlighted. When the worm stops there, the highlight goes away. On a lab without the map, or without the
add-on, the worm says nothing to any map. Every call to the map has its
own time (30 seconds): under a real outbreak the map took up to eleven
seconds for one call, and one slow call must not cost a machine its highlight.

## Running it

```sh
docker compose exec <patient zero container> worm launch
docker compose logs <the containers>
```

Every machine prints one JSON line per thing it does. The same lines are
kept in `events.jsonl` in the worm's folder: `/opt/yom/` on patient zero and
`/tmp/yomw/` on a machine it reached.

```text
{"event": "launch", ...}
{"event": "found", "target": "10.160.0.73", "after": 23}      answered the ping, after 23 addresses
{"event": "attempt", "target": "10.160.0.73", "result": "arrived"}
{"event": "attempt", "target": "10.160.0.254", "result": "refused"}
{"event": "halted", "reason": "stop signal"}
```

What `result` says:

| | |
| --- | --- |
| `arrived` | the machine did not have the worm; it has it now |
| `already` | the machine had the worm before |
| `refused` | alive, but nothing to break into |
| `null` | the machine never answered |

`Worm(..., autostart=True)` starts the worm when patient zero boots, for
demos where nobody runs the command by hand.

## What the worm will not do

- Attack a machine outside its networks.
- Start when one of its parts cannot work on this machine.
- Start, or go on, when the machine that controls it does not answer.
- Run longer than `max_seconds` (30 minutes by default).
- Run twice on one machine, or overwrite a machine that already has it.

## Writing a part

Any class can fill a slot if it follows three rules:

1. a class attribute `SLOT` naming its slot (`scanner`, `exploit`, `control`);
2. a constructor whose arguments are plain data, each kept in an attribute
   of the same name;
3. the method of its slot.

| Slot | Method | Called |
| --- | --- | --- |
| `scanner` | `next_target(exclude)` → address or `None` | each round |
| `exploit` | `break_in(target, bundle)` → `"arrived"`, `"already"`, `"refused"` or `None` | each round |
| `control` | `answer()` → `"run"`, `"pause"` or `"stop"` | each round, before anything else |

Whatever `break_in` returns except `None` means "this copy is finished with
that machine": the address is never handed out again.

A part may also have a few more things, all optional:

| | What it is for |
| --- | --- |
| `prepare(worm)` | called once on every machine; the `worm` does the networking for the part, and keeps its log (`worm.log(event, **fields)`) |
| `check_host()` | on patient zero, before anything is attacked: problems that stop the launch. It may also measure something there, which then travels in the settings file |
| `stage(node)` | on patient zero at build time: what the part needs there |

A part lives in its own small package next to the piece that provides it
(for example `yom_morris_bof/`, `yom_switch/`), or, if more than one case
wants it, in the worm itself (`yom_worm/builtin.py`, where the two scanners
are). The installer ships the package inside the bundle. Keep it to the
standard library, and do not import the worm package from it: the part has to
run on any machine. What an exploit in particular has to provide is written
in [Vulnerable_Server](../Vulnerable_Server/README.md).

## Carrying a payload

A payload is a folder plus a label (see Core's `label.py`). Its start
command does the payload's own work on a machine the worm just arrived on,
and returns when that work is done. The worm reads the label on arrival and
runs that command. The payload's settings are its own: only the payload
reads them.

## Options

`Worm(..., pace=Pace(...))` sets the loop itself:

| | Default | |
| --- | --- | --- |
| `attempt_delay` | 2.0 | seconds between two attempts |
| `announce_wait` | 8.0 | how long to wait for a machine to answer |
| `body_wait` | 8.0 | how long to wait for a machine to take the bundle |
| `max_seconds` | 1800 | the worm always stops after this |
| `startup_wait` | 60 | how long to wait for the control machine at start |
| `pause_seconds` | 5 | how long a pause lasts before asking again |
| `announce_port` | 9998 | UDP port that machines answer on |

`Worm(..., scanner=RandomScanner(tries=32))` sets how many addresses the
worm pings at once (8 by default). Each ping is a program of its own: on a
small host leave the number as it is; on a bigger one raise it, and the
outbreak goes faster. The networks always come from `worm.scan(...)`.

## Tests

From the repository root: `python -m pytest`. They need no Docker. Where a
test can, it runs the real thing: real pings, the real exploit against a
real socket, and a bundle pushed through it.
