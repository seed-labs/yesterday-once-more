"""The scanners that ship with the worm itself."""

import ipaddress
import random
import shutil
import subprocess

#: What one ping may take, in seconds: the same as the Morris worm example uses.
PING_SECONDS = 1
#: After this many rounds in a row without an answer, the scanner hands the
#: round back: the worm then asks its control before pinging on. So a worm
#: that is looking where nobody is can still be stopped within seconds.
EMPTY_ROUNDS = 20


def address_range(text):
    """A range as it is written in the settings, such as "10.150.0.0/24"."""
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise ValueError("'{}' is not an address range such as 10.150.0.0/24".format(text)) from None


class RandomScanner:
    """Who to attack: an address invented inside the given networks.

    This is how real worms found their victims. Nothing hands them a list:
    a copy invents a few addresses at once, pings them, and moves on to
    whatever answers. A machine that answers may still turn the attack away
    (a router has nothing to break into); that attempt then simply fails.

    Every ping is a program of its own, so `tries` is also the cost: with
    sixty copies in a lab, eight at a time keeps a small host calm. Raise it
    on a bigger one, and the outbreak goes faster.

    A copy never invents the same address twice, so it searches every network
    once. When the whole range has been tried, it finds nobody new: it stays
    where it is and keeps obeying the control.

    The networks are address ranges such as "10.150.0.0/24". A case does not
    type them: it names its networks with `worm.scan(...)`, and the worm's
    installer reads their addresses off the emulation.
    """

    SLOT = "scanner"

    def __init__(self, networks=None, tries=8):
        if isinstance(networks, str):
            raise TypeError('networks is a list of address ranges, like ["10.150.0.0/24"]')
        if tries < 1:
            raise ValueError("tries is how many addresses are pinged at once: 1 or more")
        # Overlapping ranges are one range: an address that could be invented
        # twice would make the count of "what is left to try" wrong.
        ranges = sorted(ipaddress.collapse_addresses(
            address_range(network) for network in (networks or [])))
        #: The address ranges searched. These two arguments are the settings:
        #: they travel inside the bundle. Everything else is made again on
        #: every machine.
        self.networks = [str(network) for network in ranges]
        self.tries = tries              # how many addresses are pinged at once
        #: Each range with the first and last address worth a ping: a network's
        #: own address and its broadcast address are left out.
        self._pools = []
        for network in ranges:
            size = network.num_addresses
            self._pools.append((network, (1, size - 2) if size > 2 else (0, size - 1)))
        self._weights = [last - first + 1 for _, (first, last) in self._pools]
        self.size = sum(self._weights)  # how many addresses there are to try
        #: Every address invented so far, and those that answered and wait.
        self._tried, self._queue = set(), []

    def next_target(self, exclude=()):
        """The next machine to attack: one that answered a ping.

        None when nobody answered, or when every address has been tried.
        Addresses in `exclude` (the machines this copy is finished with) are
        left alone.
        """
        empty = 0
        while True:
            while self._queue:
                target = self._queue.pop()
                if target not in exclude:
                    return target
            addresses = self._invent(exclude)
            if not addresses:
                return None                      # the whole range has been tried
            answered = self._ping(addresses)
            for target in answered:
                self.log("found", target=target, after=len(self._tried))
                self._queue.append(target)
            empty = 0 if answered else empty + 1
            if empty >= EMPTY_ROUNDS:
                return None

    def check_host(self):
        """Why this scanner cannot work on this machine. Empty when it can."""
        if shutil.which("ping") is None:
            return ["this machine has no `ping` program, so the worm cannot look for victims"]
        if not self.networks:
            return ["the worm has no network to search"]
        return []

    def prepare(self, worm):
        """Remember the worm, which keeps the log."""
        self._worm = worm

    def log(self, event, **fields):
        """One line in the worm's log, once this part has been prepared."""
        worm = getattr(self, "_worm", None)
        if worm is not None:
            worm.log(event, **fields)

    # ---- how an address is chosen and asked ----

    def _invent(self, exclude):
        """Up to `tries` addresses nobody tried yet, none of them in `exclude`.

        Fewer near the end of the range, and nothing at all once every
        address has been invented.
        """
        fresh = []
        while len(fresh) < self.tries and len(self._tried) < self.size:
            address = self._pick()
            if address in self._tried:
                continue
            self._tried.add(address)
            if address not in exclude:
                fresh.append(address)
        return fresh

    def _pick(self):
        """One address, any address: every address of every range is equally likely."""
        network, (first, last) = random.choices(self._pools, weights=self._weights, k=1)[0]
        return str(network[random.randint(first, last)])

    def _ping(self, addresses):
        """Ping all the addresses at once; those that answered."""
        pingers = {}
        for address in addresses:
            pingers[address] = subprocess.Popen(
                ["ping", "-q", "-c1", "-W{}".format(PING_SECONDS), address],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        answered = []
        for address, pinger in pingers.items():
            try:
                pinger.wait(timeout=PING_SECONDS + 2)
            except subprocess.TimeoutExpired:
                pinger.kill()              # a ping that hangs must never hold the worm up
                pinger.wait()
            if pinger.returncode == 0:
                answered.append(address)
        return answered


class ShuffleScanner:
    """Who to attack: a list of machines, in a new order on every pass.

    This attacks a fixed list, which is a lab tool: a real worm does not know
    its victims beforehand (RandomScanner is how it finds them). A case may
    leave `targets` empty: the worm's installer then fills it with every
    machine that is marked with the exploit's vulnerability.
    """

    SLOT = "scanner"

    def __init__(self, targets=None, seed=None):
        self.targets = list(targets or [])
        self.seed = seed          # a number makes the order the same on every run

    def next_target(self, exclude=()):
        """The next machine to try, or None when they are all in `exclude`."""
        if not self.targets or all(target in exclude for target in self.targets):
            return None
        while True:
            if not getattr(self, "_queue", None):
                self._passes = getattr(self, "_passes", 0) + 1
                self._queue = list(self.targets)
                seed = None if self.seed is None else self.seed + self._passes
                random.Random(seed).shuffle(self._queue)
            target = self._queue.pop()
            if target not in exclude:
                return target
