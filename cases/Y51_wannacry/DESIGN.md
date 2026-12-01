# Y51 WannaCry: how this case is built and what a run shows

The [README](README.md) is for running the case. This page is for readers
of the code: how the case is put together, why it is built this way, what
a run showed in the lab, and where its limits are.

## The picture

```
            attacker (AS 180)                 helpers (AS 181)
            patient-zero                      switch, payment chain, the map
                 \                              /
                  \                            /
        ------------------------------------------------------
        |  core: six exchanges, five transit networks (AS 2, 3, 4, 11, 12)
        ------------------------------------------------------
          /      |      |      |      |      |      |      ...
     12 victim networks, 5 machines each (AS 150-154, 160-164, 170, 171)
```

106 containers. The worm is launched on `patient-zero`, crosses the core,
and locks the sixty victims one by one. The instructor stops it with one
command on `switch`.

## The recipe, part by part

Everything is in [`emulator.py`](emulator.py); `build()` is about thirty
lines.

**1. The network (`lab_network()`).** The shape is that of the Morris worm
example of SEED-Emulator: a small internet with a core, and the networks
of the lab around it. Two things in it are easy to get wrong:

- *Every host gets a second name that is unique in the whole lab*
  (`vnode(asn, host)`, for example `as150_host_0`). The pieces install by
  name, and seedemu wants a name that exists only once: twelve networks
  each have a `host_0`.
- *The case says which network buys its connection from which.* seedemu
  does not connect anything by itself. Routers that hang on the same
  exchange do not talk to each other until the case says so, on the `Ebgp`
  layer (`addRsPeers`, `addPrivatePeerings`). Without those lines every
  network is an island.

**2. The documents.** `place_files(...)` copies the five files of
`documents/` onto every victim, byte for byte, so `check_state.py` can
compare them with the originals later.

**3. The vulnerability.** `MorrisBof()` is the buffer overflow of the
Morris worm example, on port 9090. `VulnerableServer(bof)` installs it on
every victim and marks each machine with the vulnerability's name. The
marks are read at build time only: the worm never uses them to find
victims.

**4. The switch.** `DnsSwitch(domain="www.wannacry.com", mode="killswitch")`
puts one DNS record on one machine. While the domain does not exist, the
worm runs. The instructor makes the domain exist, and every copy stops.
This is the kill switch of the real WannaCry.

**5. The ransomware.** `Ransomware(...)` brings three things: its payment
chain (`paymentIn`: three chain nodes, a faucet, a utility server that
deploys the contract with the case's price), the operator's tools on
`patient-zero` (`operatorTools`), and its machine-side code, which it
hands to the worm with `payload()`. Nothing of it is put on a victim at
build time.

**6. The worm.** The case hands the worm three small objects from three
other pieces and never writes an address:

```python
worm = Worm(exploit=bof.exploit(), payload=ransom.payload(),
            control=switch.reader())
worm.scan(lab.victim_networks)      # where it looks for victims
worm.launchFrom(lab.zero)           # where the outbreak starts
```

The pieces never import each other. That is the whole point of the
architecture: the same worm serves other cases with other slots.

**7. The map, and the build.** `add_internet_map(...)` adds the Internet
Map with the add-on that lets an infected machine flash. After compiling,
`calm_the_image_builder(output)` writes `output/.env`: Compose then builds
four images at a time. Docker's built-in image builder loses its work when
it builds about a hundred at once, a known bug
([docker/buildx#3486](https://github.com/docker/buildx/issues/3486)), and
this lab has 106.

## How the worm finds victims

As the real one did: nobody hands it a list. Each copy of the worm:

1. invents eight addresses inside the networks the case named;
2. pings them all at once;
3. attacks whatever answered, one machine after the other, then invents
   new addresses.

A copy never invents the same address twice, so every network is searched
once. A machine that answers a ping may still have nothing to break into:
a router, or the gateway address of its network. The attack is then
`refused` in the log and the worm goes on; a machine that answered in any
way is never attacked again by that copy. After twenty rounds in a row
without an answer, the copy goes back and asks its control before pinging
on, so a worm looking where nobody is can still be stopped.

## Design decisions

| The question | What was chosen | Why |
| --- | --- | --- |
| How does the worm find victims? | By inventing addresses and pinging | That is what real worms did; a list of victims is a lab tool |
| Who sets the range? | The case, by naming networks | No address is ever typed; the build reads the ranges off the emulation |
| Are marks used to find victims? | No; at build time only | A real worm knows nothing about which machines are weak |
| How many pings at once? | Eight | Each ping is a program of its own; with sixty copies, eight keeps a small host calm (load 1.2 to 3 on four cores while they all search) |
| Where does the ransom price live? | In the contract, set when the case is built (`price_eth`) | The contract takes its price when it is put on the chain |
| How is the worm stopped? | By a DNS record | The kill switch of the real WannaCry |
| When is the switch asked? | Before every round | A running outbreak can be stopped; the real worm checked once, at start |
| What is put on a victim at build time? | Only what any reached machine needs: Python, the payload's libraries, the vulnerable program | The ransomware arrives with the worm, as in 2017 |

## What a run showed

Measured in the lab on a host with four cores (two full outbreaks, night
of 2026-11-30):

| | |
| --- | --- |
| first victim locked | 4 seconds after the launch |
| 10th, 30th, 50th, 60th victim | 36, 54, 78, 108 seconds (122 seconds when launched right after the lab started) |
| attacks in the first five minutes | 60 `arrived`, 1235 `already`, 504 `refused`, 2 without an answer |
| the payload | ended with exit 0 on all sixty victims |
| load | lab idle 0.4; 1.2 to 3 while the copies search; about 36 for one minute while 106 containers start |
| the map | 60 flash, 60 highlight, 60 restore, all answered; one call took up to 11 seconds |
| a victim pays and decrypts | "5 documents recovered and verified"; `check_state.py`: 59 LOCKED, 1 RESTORED |
| kill switch during an outbreak | every copy stopped within 10 seconds |
| worm launched while the domain is registered | stops in the same second |
| worm launched while the switch machine is down | waits ("waiting for the switch machine..."), runs when it is back |
| second demo (`down`, then `up -d` without a rebuild) | started in 52 seconds, 60 locked in 122 seconds |
| the build | 10 to 15 minutes cold; under two minutes warm |

## Limits and known quirks

- **ASLR must be off on the host while the lab runs.** The exploit needs
  the place where the vulnerable program keeps its frame; Linux moves it on
  every run when ASLR is on. The worm measures it on patient zero at launch
  and refuses to start otherwise.
- **The worm attacks machines that are not vulnerable.** That is what
  pinging random addresses means. Routers and the gateway address of each
  network answer and are refused.
- **Copies stay alive after their search.** They obey the switch and answer
  "already" to later attacks, until the kill switch or the time limit of
  30 minutes.
- **A second run needs fresh machines.** A victim is locked once. A worm
  launched again on the same lab only continues with victims it did not
  reach before.
- **The map's add-on is switched on by hand after every start** (one
  `curl`, step 3 of the README).
- **The image build is kept to four at a time** because of the bug in
  Docker's builder named above. If a build still stops with `no such job`,
  wait half a minute and run the command again.
- **The numbers above are from one host.** On a slower one the outbreak
  takes longer; on a faster one `RandomScanner(tries=...)` can be raised.

## How it is verified

- **Tests without Docker** (`test_emulator.py`, and each piece's own
  tests): the recipe, the network, the BGP sessions of the compiled lab
  (every network must be able to reach every other), the compiled files,
  and `check_state.py` on listings. The whole suite: 227 tests.
- **Tests cannot see everything.** Three bugs were invisible to them and
  only showed in the lab: the networks were islands, the map highlight
  was lost under load, and the guide's example did not run. So every
  change to a network, a router, the map calls or a documented example is
  run in Docker before it is called done.
- **In the lab:** two full outbreaks, a payment, the kill switch while
  running and while idle, a relaunch, a launch while the domain was
  registered, a launch with the switch machine stopped, a second demo, and
  the small case printed in `software/README.md` end to end.

## Changing it

What can be changed, and where, is in the
[README](README.md#changing-the-case). To build a different case from the
same pieces, start with [`software/README.md`](../../software/README.md).
