#!/usr/bin/env python3
"""ptlog: summarise a ubi-gs-pt server log (the -full.log written with --verbose).

For every game connection through the relay it shows who joined whom, how the
relay port was chosen (warm spare, NAT link, cold), what the relay did if the
host did not answer (fresh-port retries, holding for the host's ping) and how
it ended. Room, match and leave events are interleaved, and a summary at the
end counts outcomes and checks the host's ping rhythm.

Usage:  python tools/ptlog.py LOG [LOG ...]
        python tools/ptlog.py --summary LOG      (summary only)
"""
import re
import sys
from datetime import datetime

JOIN_GIVE_UP = 15.0  # PT abandons an unanswered connection after about 15 s

TS = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+) (?:WARN )?(.*)$")
ADDR = r"(\d+\.\d+\.\d+\.\d+:\d+)"

R_LOGIN = re.compile(r"nat: <- (\d+\.\d+\.\d+\.\d+):\d+ SRP MSG .*\['1', \['1', '([^']+)'")
R_PING = re.compile(r"nat: <- " + ADDR + r" PING( \(at a relay port\))?")
R_PORTID = re.compile(r"nat: -> (\d+\.\d+\.\d+\.\d+):\d+ PORT_ID: ping (?:relay )?port (\d+)")
R_START = re.compile(r"relay: connection " + ADDR + " -> " + ADDR +
                     r" starts \(([^)]*)\): relay port (\d+), (.*)$")
R_ANSWER = re.compile(r"relay: connection " + ADDR + " -> " + ADDR + r" answered after ([\d.]+)(ms|s|µs)")
R_NOANS = re.compile(r"relay: connection " + ADDR + " -> " + ADDR + r" has had no answer for (\S+)")
R_PORT = re.compile(r"relay: relay port (\d+) for " + ADDR + r"(?: \(was (\d+)\))?(.*)$")
R_GOAHEAD = re.compile(r"relay: relay port (\d+): " + ADDR + r" pinged it (\S+) ago, so the waiting connection "
                       + ADDR)
R_CONN = re.compile(r"relay: CONN: \S+ " + ADDR + r" -> \S+ " + ADDR + r" \(([^)]*)\): port (\d+) (.*?) => (.*)$")
R_DIAG = re.compile(r"(?:relay|lobby): ((?:JOIN COLLISION|JOIN|STEER|SILENCE|NATMAP|START)[: ].*)$")
R_JOIN = re.compile(r"JOIN: (\S+) left room (\d+) (\S+) after joining it; the host (\S+) (answered|never answered)")
R_LEFT = re.compile(r"lobby: (\S+) left room (\d+) ([\d.]+)s after its match started")
R_ROOM = re.compile(r"lobby: (\S+) joined room (\d+)$")
R_BACK = re.compile(r"lobby: (\S+) joined lobby \d+$")
FAILED_JOIN = 20     # seconds: back in the lobby this soon after joining a room, the join failed
R_LOBBY = re.compile(r"lobby: (.* (?:created|joined|started the game of) room \d+|room \d+ closed|"
                     r"rated match \d+ (?:started|finished)[^:]*)")


def parse_ts(s):
    return datetime.strptime(s, "%Y-%m-%d %H:%M:%S.%f")


def secs(v, unit):
    v = float(v)
    return v / 1000 if unit == "ms" else v / 1e6 if unit == "µs" else v


def how_from(rest):
    # used only for logs from before the server wrote CONN lines
    """Classify how a 'relay port N for J' line chose the port."""
    if "relay kept open" in rest:
        return "pool spare"
    m = re.search(r"the spare \S+ pinged (\S+) ago", rest)
    if m:
        return "warm spare (pinged %s ago)" % m.group(1)
    if "which it has not pinged" in rest:
        return "cold spare (steered)"
    if "did not answer" in rest:
        return None  # a rescue step, handled separately
    return "cold new port"


class Conn:
    def __init__(self, t, joiner, host, why, port, way, how):
        self.t, self.joiner, self.host, self.why = t, joiner, host, why
        self.ports, self.way = [port], way
        self.how = how
        self.steps = []
        self.answered = None  # seconds
        self.warned = False
        self.end = None
        self.outcome = None  # the server's own CONN verdict, when the log has one

    def result(self):
        if self.outcome and not self.outcome.startswith("answered"):
            return self.outcome
        if self.answered is not None:
            if self.answered > JOIN_GIVE_UP:
                return "answered too late (%.1fs)" % self.answered
            return "answered %.2fs" % self.answered
        return "NO ANSWER (joiner gives up at 15s)"


def main(argv):
    summary_only = "--summary" in argv
    files = [a for a in argv if not a.startswith("--")]
    if not files:
        print(__doc__)
        return 2

    names = {}           # ip -> player name
    port_how = {}        # joiner addr -> (time, how) of its latest port line
    open_conns = {}      # (joiner, host) -> Conn
    conns, events = [], []
    pings = {}           # host ip -> [times]
    steers = {}          # host ip -> [(time, port)]
    pinged_ports = {}    # host ip -> [(time, port)] for pings at relay ports
    left = []
    diag_counts = {}
    in_room = {}         # player -> (time, room) of its latest "joined room"
    failed = []          # (time, player, room, seconds): joins that fell back to the lobby (old logs)
    joins = []           # (time, player, room, after, answered): the server's JOIN lines

    lines = []
    for f in files:
        with open(f, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                m = TS.match(line.rstrip("\n"))
                if m:
                    lines.append((parse_ts(m.group(1)), m.group(2), "WARN " in line[:30]))
    lines.sort(key=lambda x: x[0])

    def name(addr):
        ip = addr.rsplit(":", 1)[0]
        return names.get(ip, ip)

    last_ping_port = {}  # host ip -> relay port its next ping was steered to
    for t, msg, warn in lines:
        m = R_LOGIN.search(msg)
        if m:
            names[m.group(1)] = m.group(2)
            continue
        m = R_PORTID.search(msg)
        if m:
            steers.setdefault(m.group(1), []).append((t, int(m.group(2))))
            continue
        m = R_PING.search(msg)
        if m:
            pings.setdefault(m.group(1).rsplit(":", 1)[0], []).append(t)
            continue
        m = R_GOAHEAD.search(msg)
        if m:
            port, host, ago, joiner = m.groups()
            c = open_conns.get((joiner, host))
            if c:
                c.steps.append("%s +%.1fs host pinged %s, goes ahead" % (t.strftime("%H:%M:%S"),
                                                                        (t - c.t).total_seconds(), port))
            continue
        m = R_PORT.search(msg)
        if m:
            port, joiner, was, rest = m.groups()
            if "did not answer" in rest:
                host = re.search(r"\): " + ADDR + " did not answer", rest) or re.search(ADDR + " did not answer", rest)
                key = (joiner, host.group(1)) if host else None
                c = open_conns.get(key) if key else None
                if c:
                    act = "waits for ping" if "waits for the host's ping" in rest else \
                          "fresh port" if "fresh port" in rest else "moves"
                    c.ports.append(int(port))
                    c.steps.append("%s +%.1fs no answer on %s -> %s %s" % (
                        t.strftime("%H:%M:%S"), (t - c.t).total_seconds(), was, act, port))
            else:
                port_how[joiner] = (t, how_from(rest), int(port))
            continue
        m = R_START.search(msg)
        if m:
            joiner, host, why, port, way = m.groups()
            prev = port_how.get(joiner)
            if "NAT port" in way:
                how = "NAT link (host pings it)"
            elif prev and prev[2] == int(port) and (t - prev[0]).total_seconds() < 2:
                how = prev[1] or "cold new port"
            else:
                how = "same relay port as before"
            old = open_conns.get((joiner, host))
            if old:
                old.end = t
            c = Conn(t, joiner, host, why, int(port), way, how)
            open_conns[(joiner, host)] = c
            conns.append(c)
            events.append((t, "conn", c))
            continue
        m = R_ANSWER.search(msg)
        if m:
            joiner, host, v, unit = m.groups()
            c = open_conns.get((joiner, host))
            if c and c.answered is None:
                c.answered = (t - c.t).total_seconds()
            continue
        m = R_NOANS.search(msg)
        if m:
            c = open_conns.get((m.group(1), m.group(2)))
            if c:
                c.warned = True
            continue
        m = R_CONN.search(msg)
        if m:
            joiner, host, kind, port, middle, outcome = m.groups()
            for nm, ad in re.findall(r"(\S+) (\d+\.\d+\.\d+\.\d+):\d+", msg.split(": port ")[0].split("CONN: ", 1)[1]):
                names.setdefault(ad, nm)
            # the CONN line of a connection its socket replaced arrives after the new one started: match
            # it by its first port
            c = next((x for x in reversed(conns) if x.joiner == joiner and x.host == host and x.outcome is None
                      and x.ports[0] == int(port)), None) or open_conns.get((joiner, host))
            if c:
                parts = middle.split("; ")
                c.how, c.outcome = parts[0], outcome
                c.steps = ["+" + p for p in parts[1:]]
                a = re.match(r"answered after ([\d.]+)(ms|s|µs)", outcome)
                c.answered = secs(*a.groups()) if a else None
            continue
        m = R_DIAG.search(msg)
        if m:
            text = m.group(1)
            kind = text.split(":")[0].split(" summary")[0]
            diag_counts[kind] = diag_counts.get(kind, 0) + 1
            j = R_JOIN.search(text)
            if j:
                joins.append((t, j.group(1), j.group(2), j.group(3), j.group(5) == "answered"))
            bad = (kind in ("JOIN COLLISION", "STEER") and "summary" not in text) or (j and j.group(5) != "answered")
            events.append((t, "evt", ("!! " if bad else "") + text))
            continue
        m = R_LEFT.search(msg)
        if m:
            left.append((t, m.group(1), m.group(3)))
            events.append((t, "evt", "!! %s left room %s %ss after the match started (dropped or backed out)"
                           % (m.group(1), m.group(2), m.group(3))))
            continue
        m = R_BACK.search(msg)
        if m:
            # the game gives up on a host that does not answer after 15 s and returns to the lobby
            j = in_room.pop(m.group(1), None)
            if j and (t - j[0]).total_seconds() <= FAILED_JOIN:
                after = (t - j[0]).total_seconds()
                failed.append((j[0], m.group(1), j[1], after))
                events.append((t, "evt", "%s is back in the lobby %.0fs after joining room %s"
                               % (m.group(1), after, j[1])))
            continue
        m = R_ROOM.search(msg)
        if m:
            in_room[m.group(1)] = (t, m.group(2))
        m = R_LOBBY.search(msg)
        if m:
            events.append((t, "evt", m.group(1)))

    if not summary_only:
        print("Players:", ", ".join("%s=%s" % (n, ip) for ip, n in names.items()) or "(none seen)")
        print()
        for t, kind, x in events:
            ts = t.strftime("%H:%M:%S")
            if kind == "evt":
                print("%s  -- %s" % (ts, x))
                continue
            c = x
            spare = (c.outcome or "").startswith("spare")
            mark = "ok " if c.answered is not None and c.answered <= JOIN_GIVE_UP else ("-- " if spare else "XX ")
            print("%s  %s%s -> %s  port %d  [%s]  %s" % (ts, mark, name(c.joiner), name(c.host),
                                                         c.ports[0], c.how, c.result()))
            for s in c.steps:
                print("            %s" % s)
        print()

    # summary
    print("=== Summary ===")
    kinds = {}
    for c in conns:
        k = c.how.split(" (")[0]
        ok = c.answered is not None and c.answered <= JOIN_GIVE_UP
        rescued = bool(c.steps)
        d = kinds.setdefault(k, [0, 0, 0])
        d[0] += 1
        d[1] += ok
        d[2] += ok and rescued
    # spare sockets: unanswered while the host answers another socket of the same player (not failures)
    spares = [c for c in conns if (c.outcome or "").startswith("spare")]
    conns = [c for c in conns if c not in spares]
    total = len(conns)
    good = sum(1 for c in conns if c.answered is not None and c.answered <= JOIN_GIVE_UP)
    print("connections: %d, answered in time: %d, lost: %d (spare sockets, not counted: %d)"
          % (total, good, total - good, len(spares)))
    for k, (n, ok, resc) in sorted(kinds.items(), key=lambda x: -x[1][0]):
        print("  %-28s %3d  answered %3d%s" % (k, n, ok, ("  (%d after a rescue)" % resc) if resc else ""))
    lat = sorted(c.answered for c in conns if c.answered is not None and c.answered <= JOIN_GIVE_UP)
    if lat:
        print("answer time: median %.2fs, slowest %.2fs" % (lat[len(lat) // 2], lat[-1]))
    lost = [c for c in conns if not (c.answered is not None and c.answered <= JOIN_GIVE_UP)]
    for c in lost:
        print("  lost: %s %s -> %s port %d [%s]%s" % (c.t.strftime("%H:%M:%S"), name(c.joiner), name(c.host),
                                                     c.ports[0], c.how,
                                                     ("; " + "; ".join(s if s.startswith("+") else s.split(" ", 2)[2]
                                                                       for s in c.steps))
                                                     if c.steps else ""))
    # two joiners starting toward the same host within 2 s: the case one warm port cannot cover
    close = 0
    by_host = {}
    for c in conns:
        by_host.setdefault(c.host, []).append(c)
    for hs in by_host.values():
        for a, b in zip(hs, hs[1:]):
            # different players: one player's sockets (joiner ip:port) starting together don't count
            if a.joiner.split(":")[0] != b.joiner.split(":")[0] and (b.t - a.t).total_seconds() <= 2:
                close += 1
    if diag_counts:
        print("server diagnostics lines: " + ", ".join("%s %d" % kv for kv in sorted(diag_counts.items())))
    print("simultaneous starts (two joiners within 2s toward one host): %d" % close)
    if joins:
        bad = [x for x in joins if not x[4]]
        print("quick leaves (left a room within 60s of joining): %d, of which the host never answered: %d"
              % (len(joins), len(bad)))
        for t, who, room, after, ok in bad:
            print("  failed join: %s %s -> room %s, left after %s" % (t.strftime("%H:%M:%S"), who, room, after))
    elif failed:
        # logs from servers without JOIN lines: only the timing, which a tester leaving at once also gives
        print("quick leaves (back in the lobby within %ds of joining; this log can't tell failed joins "
              "from players who left on purpose): %d" % (FAILED_JOIN, len(failed)))
    for t, who, after in left:
        print("dropped after match start: %s %s (%ss in)" % (t.strftime("%H:%M:%S"), who, after))
    for ip, ts in pings.items():
        if not steers.get(ip):
            continue  # never asked to ping a relay port: not a host
        gaps = [(b - a).total_seconds() for a, b in zip(ts, ts[1:])]
        long_gaps = [g for g in gaps if g > 30]
        print("host %s: %d pings, %d PORT_IDs sent, gaps over 30s: %d%s" % (
            names.get(ip, ip), len(ts), len(steers.get(ip, [])), len(long_gaps),
            (" (longest %.0fs)" % max(long_gaps)) if long_gaps else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
