"""Per-ecosystem version parsing and ordering. parse() returns a Ver or None."""
import functools
import re

ECOS = ("plain", "wren", "heron", "crane")
NUM = r"(?:0|[1-9][0-9]{0,8})"

PLAIN = re.compile(r"(%s)\.(%s)\.(%s)" % (NUM, NUM, NUM))
WREN = re.compile(r"(%s)\.(%s)\.(%s)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?" % (NUM, NUM, NUM))
HERON = re.compile(r"(?:(%s)!)?(%s(?:\.%s){0,4})(?:(a|b|rc)(%s)|\.(post|dev)(%s))?"
                   % (NUM, NUM, NUM, NUM, NUM))
CRANE = re.compile(r"(?:(%s):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?" % NUM)
IDENT = re.compile(r"[0-9A-Za-z-]+")
NUMONLY = re.compile(NUM)
PAD = ((0,), 0)


@functools.total_ordering
class Ver:
    __slots__ = ("t", "cr")

    def __init__(self, t, cr=False):
        self.t, self.cr = t, cr

    def __eq__(self, o):
        return self.t == o.t

    def __hash__(self):
        return hash(self.t)

    def __lt__(self, o):
        if not self.cr:
            return self.t < o.t
        if self.t[0] != o.t[0]:
            return self.t[0] < o.t[0]
        for a, b in ((self.t[1], o.t[1]), (self.t[2], o.t[2])):
            for i in range(max(len(a), len(b))):
                x = a[i] if i < len(a) else PAD
                y = b[i] if i < len(b) else PAD
                if x != y:
                    return x < y
        return False


def _plain(s):
    m = PLAIN.fullmatch(s)
    return Ver(tuple(int(x) for x in m.groups())) if m else None


def _wren(s):
    m = WREN.fullmatch(s)
    if not m:
        return None
    core = tuple(int(x) for x in m.groups()[:3])
    pre, build = m.group(4), m.group(5)
    if build is not None and not all(IDENT.fullmatch(i) for i in build.split(".")):
        return None
    if pre is None:
        return Ver(core + (1, ()))
    ids = []
    for i in pre.split("."):
        if not IDENT.fullmatch(i):
            return None
        if i.isdigit():
            if not NUMONLY.fullmatch(i):
                return None
            ids.append((1, int(i), ""))
        else:
            ids.append((0, 0, i))
    return Ver(core + (0, tuple(ids)))


RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}


def _heron(s):
    m = HERON.fullmatch(s)
    if not m:
        return None
    epoch = int(m.group(1) or 0)
    rel = [int(x) for x in m.group(2).split(".")]
    while rel and rel[-1] == 0:
        rel.pop()
    kind = m.group(3) or m.group(5)
    n = int(m.group(4) or m.group(6) or 0)
    return Ver((epoch, tuple(rel), RANK[kind], n if kind else 0))


def _runs(s):
    """Split into alternating non-digit / digit runs, as comparable pairs."""
    out, i, n = [], 0, len(s)
    while i < n:
        j = i
        while j < n and not s[j].isdigit():
            j += 1
        k = j
        while k < n and s[k].isdigit():
            k += 1
        nd = []
        for c in s[i:j]:
            nd.append(-1 if c == "~" else 300 if c == "." else 400 if c == "+"
                      else 100 + ord(c))
        nd.append(0)
        out.append((tuple(nd), int(s[j:k]) if k > j else 0))
        i = k
    while out and out[-1] == PAD:
        out.pop()
    return tuple(out)


def _crane(s):
    m = CRANE.fullmatch(s)
    if not m:
        return None
    up, rev = m.group(2), m.group(3)
    if re.search(r"[0-9]{10}", up) or (rev and re.search(r"[0-9]{10}", rev)):
        return None
    return Ver((int(m.group(1) or 0), _runs(up), _runs(rev or "0")), True)


PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


def parse(eco, s):
    if not isinstance(s, str) or len(s) > 64:
        return None
    return PARSERS[eco](s)
