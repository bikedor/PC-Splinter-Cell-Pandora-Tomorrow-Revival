"""Monte Carlo of the PT relay's port choice at map loads (see relay.go): ping cadence 25 s, ping-only
hole ~28 s, cold sends that a router lets in only some of the time and in streaks, 15 s join give-up,
hold-for-ping / fresh-port retry, and an optional pool of spares kept open by keepalives."""
import random, sys

PING, FRESH, GIVEUP, COLDWAIT, ANSWER = 25.0, 28.0, 15.0, 3.5, 1.5
LATE = 6.0  # answered later than this after the load started: the match likely began without the player

def run(joiners, pool_n, trials, seed, p_good=0.7, good=0.95, bad=0.1, pool_dead=0.05):
    rnd = random.Random(seed)
    drops = late = conns = 0
    for _ in range(trials):
        t = 0.0
        phase = rnd.uniform(0, PING)
        pings = [phase + k * PING for k in range(200)]
        spare_ping = None                # last ping time on the unused spare (None: never pinged)
        pool = []                        # times pooled spares became two-way (assured)
        waiting = []                     # hold queue: deadlines of connections waiting for a ping
        # build a session: 8 transitions, each joiner one connection, sometimes a second wave 20 s later
        events = []
        for _m in range(8):
            t += rnd.uniform(60, 180)
            for j in range(joiners):
                events.append(t + rnd.uniform(0, 1.5))
            if rnd.random() < 0.3:
                for j in range(joiners):
                    events.append(t + 20 + rnd.uniform(0, 1.5))
        events.sort()
        pi = 0
        def advance(until):
            nonlocal pi, spare_ping
            while pings[pi] <= until:
                pt = pings[pi]; pi += 1
                if waiting:
                    waiting.pop(0)       # the ping opens the oldest waiting port (its result was decided at hold time)
                    continue
                if pool_n and len(pool) < pool_n:
                    pool.append(pt + 2.5)  # spare moves into the pool, two-way 2.5 s later
                    spare_ping = None
                else:
                    spare_ping = pt
        for start in events:
            advance(start)
            conns += 1
            router_good = rnd.random() < p_good   # streaky router: one state per connection burst
            # 1. a kept spare
            ready = [p for p in pool if p <= start]
            if ready:
                pool.remove(ready[0])
                if rnd.random() > pool_dead:
                    continue             # answered at once
            # 2. the pinged spare
            elif spare_ping is not None and start - spare_ping <= FRESH:
                spare_ping = None
                continue
            # 3. cold, then retry or hold
            now, deadline, done = start, start + GIVEUP, None
            while now < deadline:
                ok = rnd.random() < (good if router_good else bad)
                if ok:
                    done = now + ANSWER; break
                now += COLDWAIT
                if now >= deadline: break
                advance(now)
                nxt = next(p for p in pings[pi:] if p > now)
                # waits already queued take the earlier pings
                nxt_mine = pings[pi + len(waiting)] if pi + len(waiting) < len(pings) else 1e18
                in_time = nxt_mine + 1 < deadline
                soon = nxt_mine <= now + COLDWAIT + 1
                if in_time and (soon or now + COLDWAIT >= deadline):
                    waiting.append(deadline)
                    done = nxt_mine + 0.3; break
            if done is None or done > deadline:
                drops += 1
            elif done - start > LATE:
                late += 1
    return drops / conns, late / conns, conns

if __name__ == "__main__":
    trials = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
    print(f"{'players':>7} {'pool':>4} {'dropped':>9} {'late':>8}   (per connection at a map load; {trials} sessions x 8 maps)")
    for players in (3, 4):
        for pool_n in (0, 2, 3):
            d, l, n = run(players - 1, pool_n, trials, seed=players * 10 + pool_n)
            print(f"{players:>7} {pool_n:>4} {d:>8.1%} {l:>8.1%}")
    print()
    print("per match (chance at least one player drops at a map load):")
    for players in (3, 4):
        for pool_n in (0, 2, 3):
            d, l, n = run(players - 1, pool_n, trials, seed=players * 10 + pool_n)
            per_load = 1 - (1 - d) ** (players - 1)
            print(f"  {players} players, pool {pool_n}: {per_load:.1%} of map loads lose someone, "
                  f"{1 - (1 - d - l) ** (players - 1):.1%} lose or delay someone")
