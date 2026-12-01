# Y51 — WannaCry (2017)

A worm that carried ransomware, recreated on SEED-Emulator from reusable
pieces. Sixty machines on twelve networks, one worm, one kill switch.

## What happens

1. Sixty victims on twelve networks have documents. The attacker starts the
   worm.
2. The worm looks for victims the way the real one did: it invents an
   address, pings it, and moves on to whatever answers. It breaks in through
   a buffer overflow, carrying the ransomware with it, and locks the
   documents of every machine it reaches. Each machine then spreads it
   further.
3. A victim opens the `ransom` menu the worm left behind, creates a wallet,
   buys lab money and pays on a private chain.
4. The operator answers, the victim receives the key and restores every
   document.
5. The instructor can stop every worm at any moment with WannaCry's kill
   switch: registering one domain.

The ransomware is never put on a victim when the lab is built. It arrives
with the worm, as it did in 2017.

## What you need

- **Linux with Docker** and its compose plugin (`docker compose version`
  works). The lab is 106 containers; its images take a few gigabytes.
- **Python 3.10** and this repository's virtual environment:

  ```sh
  python3 -m venv .venv
  .venv/bin/pip install "git+https://github.com/seed-labs/seed-emulator.git@release" pytest
  git clone https://github.com/seed-labs/chain-seed.git ../chain-seed
  .venv/bin/pip install ../chain-seed            # chainseed 1.0.0
  .venv/bin/pip install cryptography             # the tests need it
  ```

  seedemu has to come from its release branch: the package on PyPI lacks
  interfaces that chainseed needs, and chainseed is not on PyPI at all.

- **ASLR switched off on the host** while the lab runs. The exploit needs
  fixed memory addresses, and Linux randomizes them by default. The Morris
  worm lab needs the same.

- **Ports 8082 and 8083 free** on the host, for the Internet Map.

## The three roles

| Role | Where | What they do |
| --- | --- | --- |
| instructor | the host, and the `switch` machine | start the lab, watch the map, stop every worm |
| operator (the attacker) | `patient-zero` | launch the worm; answer paid requests |
| victim | any of the sixty victims | pay through the `ransom` menu and get the documents back |

## Run it, step by step

Steps 1 to 3 are typed on the host. From step 4 on, everything happens on
the map.

### 1. Switch ASLR off (host)

```sh
sudo sysctl -w kernel.randomize_va_space=0
cat /proc/sys/kernel/randomize_va_space       # prints 0
```

### 2. Build and start the lab (host)

```sh
cd cases/Y51_wannacry
../../.venv/bin/python emulator.py            # writes the lab into ./output
cd output
docker compose up -d --build                  # the first build takes 10 to 15 minutes
docker compose logs hnode_181_ransom-utility  # wait until it says "Contract deployed"
```

`emulator.py` also writes a small `.env` file into `output`. It tells
Compose to build four images at a time: Docker's built-in image builder
loses its work when it builds about a hundred at once (a known bug,
[docker/buildx#3486](https://github.com/docker/buildx/issues/3486)), and
this lab has 106. Starting the 106 containers then keeps the machine busy
for a minute.

### 3. Switch on the map's add-on (host, once every time the lab starts)

```sh
curl -X POST -H "Content-Type: application/json" -d '{"name": "submit_event"}' \
     http://10.181.0.250:7071/api/v1/install
```

It answers `{"ok":true,"result":"install success"}`. From then on, a
machine shows on the map the moment the worm arrives on it. Use this line,
not the map's own Plugin page: the page would give every machine an address
it cannot reach, and nothing would show.

### 4. Open the map

In a browser, go to `http://localhost:8082`, then **Map** at the top right.

The lab appears as a picture: a star for each exchange, a diamond for each
router, a circle for each machine. Every network has its own color, so the
twelve victim networks, the attacker's network and the helpers' network
can be told apart at a glance.

| Who | Machine on the map | Its address |
| --- | --- | --- |
| the operator | `180/patient-zero` | 10.180.0.71 |
| the victims | `150/host_0` to `171/host_4`, five per network | `.71` to `.75` of each victim network |
| the instructor's switch | `181/switch` | 10.181.0.71 |

- **Find a machine.** Click **Search** above the picture, type `patient-zero`,
  `switch`, `as150` (a whole network) or an address, and press **Confirm**.
  The matching machines get a black outline.
- **Work on a machine.** Click it: the **Details** panel on the right shows
  its name and address, and **Launch console** opens a terminal on it.
  Everything from here on is typed in such a console.

### 5. Launch the worm (the operator)

In the console of `180/patient-zero`:

```sh
worm launch > /tmp/worm.out 2>&1 &
tail -f /tmp/worm.out
```

The first line starts the worm and writes down everything it does; the
second line shows that writing as it grows. One line appears for each
machine the worm finds and attacks.

The first machine is locked within seconds, and all sixty in about two
minutes. Press Ctrl-C when you have seen enough: that stops only the
showing, not the worm.

### 6. Watch it arrive

On the map, a machine blinks briefly the moment the worm reaches it, and
keeps a thick border from then on.

To see it on one machine, open the console of `150/host_0`:

```sh
ls /home/seed/Documents
tail -f /tmp/yomw/events.jsonl
```

Once it is locked, all five documents end in `.WNCRY` and a `READ_ME.txt`
has appeared.

### 7. Pay (a victim)

In the console of `150/host_0`, open the menu and follow it:

```sh
ransom
```

1. `6`: create a wallet (choose a password, twice). `b` to go back.
2. `3`: buy lab ETH. `b`.
3. `5`: document recovery. Enter the wallet's password. The victim pays and
   waits for the operator.

### 8. Answer (the operator)

In the console of `180/patient-zero` (the same one as in step 5, with the
showing stopped):

```sh
ransom watch
```

The operator opens the paid request and posts the key back on the chain.

### 9. Get the documents back (the victim)

The victim sees the KEY GRANTED screen. Copy the key and press `0` to
leave the menu. Then, in the same console:

```sh
ransom decrypt
```

Paste the key when it asks. Every document comes back, and is checked
against its original.

### 10. Stop every worm (the instructor)

In the console of `181/switch`:

```sh
switch register
```

It answers `www.wannacry.com: registered at 10.181.0.71; the worm stops`.
This is WannaCry's kill switch: the domain now exists, so every copy of
the worm stops at its next round (within half a minute). On the map, the
thick borders disappear. `switch unregister` makes a newly launched worm
run again. Machines that were locked stay locked.

### 11. See how far the story is (host)

```sh
cd ..                                      # back in cases/Y51_wannacry
python3 check_state.py
```

It prints one line per victim (`NOT ATTACKED`, `LOCKED`, `PARTLY` or
`RESTORED`) and a count of each. It changes nothing on a victim.

### 12. Stop the lab (host)

```sh
cd output
docker compose down
sudo sysctl -w kernel.randomize_va_space=2  # ASLR back on
```

## The map in more detail

The top right has three pages:

| Page | What it is for |
| --- | --- |
| **Map** | the picture, with **Search**, **Filter**, the **Details** panel, **Replay** and the **Log** |
| **Dashboard** | every machine in a list, with its address; **Attach** opens its console. **Kill** stops a machine: do not press it |
| **Plugin** | installing tools on the machines; this lab needs the one line of step 3 instead |

**Consoles.** A console stays alive when the browser tab is closed, and
**Launch console** brings you back into it. There is one console per
machine, which is why step 5 starts the worm in the background.

**Watch the worm's traffic.** Click **Filter** above the picture, type an
expression and press **Confirm**. Machines flash when they send or receive
what the expression matches, and the **Log** at the bottom lists the
packets:

| Expression | Shows |
| --- | --- |
| `icmp and host 10.180.0.71` | the pings of the worm on patient zero |
| `port 9090` | every attack of every copy |
| `icmp` | all the pings of all the copies; this is a lot, and makes the page busy |

**Replay.** The round button starts a recording; the triangle plays it
back. Record before the launch, and the outbreak can be shown again later.

**When the map is slow.** It handles one request at a time, and each takes
about half a second in this lab. During the two minutes of the outbreak,
and for a moment after the kill switch, every machine asks it for
something, so opening a console can then take a few seconds.

## The same steps from the host

Each console command has a line for the host, for scripts or for when no
browser is at hand:

| Step | On the host, in `output/` |
| --- | --- |
| 5 launch | `docker compose exec -d hnode_180_patient-zero sh -c 'worm launch > /tmp/worm.out 2>&1'` |
| 6 watch | `docker compose logs -f hnode_150_host_0` |
| 7 pay | `docker compose exec -it hnode_150_host_0 ransom` |
| 8 answer | `docker compose exec hnode_180_patient-zero ransom watch` |
| 9 decrypt | `docker compose exec -it hnode_150_host_0 ransom decrypt` |
| 10 stop | `docker compose exec hnode_181_switch switch register` |

## What you see

Each machine prints one line in JSON for everything the worm does on it
(`docker compose logs <machine>`). On a victim:

```text
{"event": "arrived", ...}
{"event": "payload", ...}                    the ransomware locks the documents
{"event": "payload finished", ...}
{"event": "found", "target": "10.160.0.73", "after": 23}    a ping was answered
{"event": "attempt", "target": "10.160.0.73", "result": "arrived"}
{"event": "attempt", "target": "10.160.0.254", "result": "refused"}
```

| `result` | Meaning |
| --- | --- |
| `arrived` | the machine did not have the worm; it has it now |
| `already` | the machine had the worm before |
| `refused` | it answered the ping, but has nothing to break into: a router, or the gateway address of a network |
| `null` | it never answered |

When the instructor stops the worm, every machine ends with
`{"event": "halted", "reason": "stop signal"}`.

The same lines are kept in a file: `/opt/yom/events.jsonl` on patient zero
(also in `/tmp/worm.out` there), `/tmp/yomw/events.jsonl` on a victim.

## If something goes wrong

| You see | Why, and what to do |
| --- | --- |
| `ASLR is on ...` when the worm is launched | Step 1 was skipped. Switch it off and launch again. |
| `waiting for the switch machine...` | The `switch` machine is not up yet. `docker compose ps`; the worm waits for a minute, then stops. |
| The worm starts and stops at once: `stop signal` | The kill switch is registered. `docker compose exec hnode_181_switch switch unregister`, then launch again. |
| Nobody gets locked after the launch | Give it two minutes: the worm is still searching. Then look at patient zero: `docker compose exec hnode_180_patient-zero cat /tmp/worm.out`. |
| The build stops with `no such job` | A known bug in Docker's image builder with about a hundred images at once. The `.env` file in `output` guards against it (step 2); was it removed, run `../../.venv/bin/python emulator.py` again. If it happens all the same, wait half a minute (an attempt that failed is still shutting down) and run the same command again. |
| The menu cannot reach the chain | Wait for `Contract deployed` (step 2). |
| Nothing flashes on the map | The add-on was not switched on after this start (step 3). The `curl` must go to `10.181.0.250`, not to `localhost`. |
| A machine keeps flashing on the map | A known quirk of the map. Refresh the page. |
| `check_state.py` says `UNREACHABLE` | The lab is not up. |
| Port 8082 is in use | Another Internet Map is running. Stop it first. |

## The lab

The lab has the shape of the Morris worm example: a core of six exchanges
and five transit networks, and the networks of the lab around it.

| Group | Networks | Machines |
| --- | --- | --- |
| victims | 12 networks (AS 150 to 154, 160 to 164, 170, 171), 5 hosts each | 60 hosts, each with the vulnerable program and five documents |
| attacker | AS 180 | `patient-zero`: the worm is launched here; the operator's tools are here |
| helpers | AS 181 | `switch`, the five machines of the payment chain, the map's own address in the lab |

The worm starts in the attacker's network and reaches the victims through
the core. Each network of the lab buys its connection from one of the
transit networks, as in the Morris worm example; `emulator.py` says which
(on the `Ebgp` layer). In `docker compose`, a machine is
`hnode_<AS>_<name>`, for example `hnode_150_host_0`.

## A second demo

The worm stops by itself 30 minutes after it is launched, and a victim is
locked only once. For a second demo:

```sh
docker compose down
docker compose up -d                               # no rebuild
```

Then switch on the map add-on again (step 3) and launch the worm again.

## The pieces

The case is a short recipe that connects four pieces. Each piece lives in
`software/` and has its own README.

| Piece | Role in this case |
| --- | --- |
| [`Vulnerable_Server`](../../software/Vulnerable_Server/README.md) | the buffer overflow the worm breaks in through |
| [`Worm_Service`](../../software/Worm_Service/README.md) | looks for victims, breaks in, carries the ransomware |
| [`Ransomware_Service`](../../software/Ransomware_Service/README.md) | locks the documents; the menu; the payment chain |
| [`Switch_Service`](../../software/Switch_Service/README.md) | the kill-switch domain |

The whole case is the few lines in [`emulator.py`](emulator.py): the
network, the documents, and the four pieces connected. How it is put
together, why, and what a run showed is in [`DESIGN.md`](DESIGN.md). How to
build a case of your own from the same pieces is written in
[`software/README.md`](../../software/README.md).

## Changing the case

Everything is in [`emulator.py`](emulator.py):

| To change | Edit |
| --- | --- |
| how many victims, and on how many networks | `VICTIM_NETWORKS`, `VICTIMS_PER_NETWORK` |
| the kill-switch domain | `KILL_DOMAIN` |
| the ransom | `price_eth=3` in `Ransomware(...)` |
| how fast the worm searches | `scanner=RandomScanner(tries=16)` in `Worm(...)` (8 by default) |
| the ransom note | `note.txt` |
| the victims' documents | the `documents/` folder |

The tests in [`test_emulator.py`](test_emulator.py) check the shape of this
lab (twelve networks of five); change them with it:
`../../.venv/bin/python -m pytest test_emulator.py`.

## Differences from the real incident

- **The worm searches the lab, not the internet.** The real one invented
  addresses all over IPv4 with many threads at once. This one invents them
  in the twelve victim networks, eight at a time, so the outbreak stays
  inside the lab and takes minutes.
- **Bitcoin and Tor became a private chain.** The chain enforces the payment
  and keeps the whole exchange visible to students.
- **The vulnerability is the Morris buffer overflow**, from the Morris worm
  example of SEED-Emulator, standing in for the SMB bug.
- **The kill switch is checked before every round,** so a running outbreak
  can be stopped. The real worm checked once, at start.
- **The kill-switch domain is shortened.** The real worm looked for a long
  nonsense domain; this lab uses `www.wannacry.com`, which is easy to type.
