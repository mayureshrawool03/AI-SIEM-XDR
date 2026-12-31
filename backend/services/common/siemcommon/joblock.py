"""A lease lock that keeps one job running across several service instances, on top of ClickHouse (no extra infrastructure).

ClickHouse has no compare-and-swap, so this is a claim LEDGER: every instance appends a claim row (server timestamp, so clock skew between hosts does not matter),
waits `settle_s`, then reads every live claim. The holder is the live claim with the EARLIEST (claimed_at, owner); every instance computes the same answer from
the same rows, so at most one believes it holds the lease. A claim is live until `expires_at` (renewed by `renew()` while the job runs) or until it is released.
A crashed holder therefore blocks others for at most `ttl_s`.

Limits (stated plainly): this is a lease, not a consensus protocol. If a holder stalls longer than the TTL, another instance may start while the first is still
running. The importers are idempotent (ReplacingMergeTree keys, deletes only after a complete import), so an overlap wastes work but cannot corrupt data.
On a replicated ClickHouse cluster, read your own writes (insert_quorum / select_sequential_consistency) or keep a single worker.
"""
import uuid

from .logutil import get_logger

log = get_logger("joblock")
TABLE = "siem.job_locks"

# Same definition as migration 012; created idempotently by `migrate` before it takes its own lock (a lock is needed to apply the migration that creates the lock table).
DDL = ("CREATE TABLE IF NOT EXISTS siem.job_locks (name String, owner String, claimed_at DateTime64(3, 'UTC'), updated DateTime64(3, 'UTC'), expires_at DateTime('UTC'), released UInt8) "
       "ENGINE = MergeTree ORDER BY (name, owner, updated) TTL toDateTime(updated) + INTERVAL 7 DAY")


class ClickHouseLockStore(object):
    """Ledger storage. `now()` is the DATABASE's clock."""
    def __init__(self, ch):
        self.ch = ch

    def now(self):
        return float(self.ch.query("SELECT toUnixTimestamp64Milli(now64(3)) / 1000.0 AS t")[0]["t"])

    def add(self, name, owner, claimed_at, ttl_s, released):
        """Append a row. claimed_at=None means "now" (a first claim); a renewal passes the original claim time so the queue position is kept."""
        p = {"n": name, "o": owner, "ttl": int(ttl_s), "r": 1 if released else 0}
        if claimed_at is None:
            sql = ("INSERT INTO siem.job_locks (name, owner, claimed_at, updated, expires_at, released) "
                   "SELECT {n:String}, {o:String}, now64(3, 'UTC'), now64(3, 'UTC'), now() + toIntervalSecond({ttl:UInt32}), {r:UInt8}")
        else:
            p["c"] = claimed_at
            sql = ("INSERT INTO siem.job_locks (name, owner, claimed_at, updated, expires_at, released) "
                   "SELECT {n:String}, {o:String}, fromUnixTimestamp64Milli(toInt64({c:Float64} * 1000), 'UTC'), now64(3, 'UTC'), now() + toIntervalSecond({ttl:UInt32}), {r:UInt8}")
        self.ch.command(sql, p)

    def live(self, name):
        """[(owner, claimed_at_seconds)] of the claims that are neither released nor expired, per owner (the owner's newest row decides)."""
        rows = self.ch.query(
            "SELECT owner, toUnixTimestamp64Milli(min(claimed_at)) / 1000.0 AS claimed, argMax(released, updated) AS rel, toUnixTimestamp(argMax(expires_at, updated)) AS exp, "
            "toUnixTimestamp(now()) AS now FROM siem.job_locks WHERE name = {n:String} AND updated > now() - INTERVAL 1 DAY GROUP BY owner", {"n": name})
        return [(r["owner"], float(r["claimed"])) for r in rows if int(r["rel"]) == 0 and int(r["exp"]) > int(r["now"])]


class Lease(object):
    def __init__(self, store, name, ttl_s=900, settle_s=2.0, owner=None, sleep=None):
        import time
        self.store, self.name, self.ttl_s, self.settle_s = store, name, int(ttl_s), settle_s
        self.owner = owner or uuid.uuid4().hex[:12]
        self.sleep = sleep or time.sleep
        self.claimed_at = None
        self.held = False

    def holder(self):
        live = self.store.live(self.name)
        return min(live, key=lambda x: (x[1], x[0])) if live else None

    def acquire(self):
        """True when this instance now holds the lease. A loser withdraws its claim so it does not queue behind the winner."""
        if self.held:
            return self.renew()
        self.store.add(self.name, self.owner, None, self.ttl_s, False)
        self.sleep(self.settle_s)                      # let concurrent claims become visible before judging
        h = self.holder()
        mine = [c for o, c in self.store.live(self.name) if o == self.owner]
        if h and h[0] == self.owner and mine:
            self.claimed_at, self.held = mine[0], True
            return True
        self.store.add(self.name, self.owner, None, self.ttl_s, True)
        self.held = False
        return False

    def renew(self):
        """Extend the lease. False (and no longer held) when it had already expired and somebody else took over."""
        if not self.held:
            return False
        h = self.holder()
        if not h or h[0] != self.owner:
            self.held = False
            return False
        self.store.add(self.name, self.owner, self.claimed_at, self.ttl_s, False)
        return True

    def release(self):
        if self.held:
            try:
                self.store.add(self.name, self.owner, self.claimed_at, self.ttl_s, True)
            except Exception as e:      # the lease then simply expires
                log.warning("could not release lock %s (it expires on its own): %s", self.name, str(e)[:120])
        self.held = False

    def __enter__(self):
        if not self.acquire():
            raise LockBusy(self.name)
        return self

    def __exit__(self, *a):
        self.release()


class LockBusy(Exception):
    pass
