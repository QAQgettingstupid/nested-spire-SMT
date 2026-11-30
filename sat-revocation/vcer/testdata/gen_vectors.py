"""Generate cross-check vectors from the original V'CER Python code.

Usage: python3 gen_vectors.py <path-to-VCER-dir> <out.json>
       gzip -9 -n -f <out.json>     (the repo keeps testdata/vectors.json.gz)

For every batch of tree changes the script records, using VCER itself:
  - the new SMT root
  - the update package (changed leaf, its post-batch PoI, revoked flag)
  - for sampled holders: their PoI before the batch, the PoI after VCER's own
    node.process_update logic (update_poi_with_poi), and the true PoI
The Go port must reproduce the roots, true PoIs and the patched PoIs exactly.
"""
import json
import random
import sys

sys.path.insert(0, sys.argv[1])
import hashf  # noqa: E402
from smt import SMT  # noqa: E402
from smt_util import SMTutil  # noqa: E402

HF, DEPTH = hashf.minhash, 256


def poi_json(path, bm):
    return {"siblings": list(path), "bitmap": format(bm, "x")}


def process_update(util, my_leaf, my_path, my_bm, changes):
    """Copy of node.Node.process_update for a single SMT part ("final" mode)."""
    for leaf, path, bm, revoked in changes:
        if leaf == my_leaf:
            return list(path), bm
        my_bm = util.update_poi_with_poi(my_leaf, my_path, my_bm, leaf, path, bm, revoked)
    return my_path, my_bm


def singles(batches):
    """Split every batch into one-change updates (the system's current mode)."""
    def gen(rng, live):
        for ops in batches(rng, live):
            for op in ops:
                yield [op]
    return gen


def run_case(name, rng, batches, holder_sample, mode="batch"):
    """mode "batch": VCER-style multi-change updates; "single": one change per update."""
    tree, util = SMT(HF, DEPTH), SMTutil(HF, DEPTH)
    if mode == "single":
        batches = singles(batches)
    live = set()
    steps = []
    for ops in batches(rng, live):
        before = {h: tree.path(h) for h in live}
        for leaf, revoke in ops:
            tree.add_node(leaf, revoke)
            (live.discard if revoke else live.add)(leaf)
        changes = [(leaf, *tree.path(leaf), revoke) for leaf, revoke in ops]
        process = process_update
        holders = []
        # only holders that are still live afterwards: a revoked holder's PoI is meaningless
        sample = sorted(h for h in before if h in live)
        if len(sample) > holder_sample:
            sample = rng.sample(sample, holder_sample)
        for h in sample:
            path, bm = before[h]
            entry = {"leaf": h, "before": poi_json(path, bm), "truth": poi_json(*tree.path(h))}
            try:
                new_path, new_bm = process(util, h, list(path), bm, changes)
                entry["py_after"] = poi_json(new_path, new_bm)
            except Exception as e:  # VCER raised (e.g. IndexError)
                entry["py_error"] = repr(e)
            holders.append(entry)
        steps.append({
            "ops": [{"leaf": l, "revoke": r} for l, r in ops],
            "root": tree.roothash,
            "changes": [{"leaf": l, "proof": poi_json(p, b), "revoked": r} for l, p, b, r in changes],
            "holders": holders,
        })
    return {"name": name, "mode": mode, "steps": steps}


def cert(i):
    return HF("cert-%d" % i)


def edge_batches(rng, live):
    a, b, c = cert(1), cert(2), cert(3)
    seq = [[(a, False)], [(b, False)], [(a, True)], [(b, True)], [(a, False)],
           [(b, False), (c, False)], [(a, True), (b, True)], [(a, False), (c, True)]]
    yield from seq


def satellite_batches(rng, live):
    """8 agents + 7 workloads, then rotations, revocations and expiry sweeps."""
    nxt = [0]
    current = {}  # identity -> current leaf
    older = []

    def new_cert():
        nxt[0] += 1
        return HF("svid-%d-%d" % (nxt[0], rng.randrange(1 << 30)))

    for ident in range(15):
        current[ident] = new_cert()
        yield [(current[ident], False)]
    revoked_ids = set()
    for step in range(45):
        r = rng.random()
        ids = [i for i in current if i not in revoked_ids]
        if r < 0.6 and ids:          # rotation: register the new SVID
            ident = rng.choice(ids)
            older.append(current[ident])
            current[ident] = new_cert()
            yield [(current[ident], False)]
        elif r < 0.75 and ids:       # revocation of one certificate/identity
            ident = rng.choice(ids)
            revoked_ids.add(ident)
            yield [(current[ident], True)]
        elif older:                  # expiry sweep: drop several expired leaves at once
            k = min(len(older), rng.randint(1, 4))
            gone, older[:] = older[:k], older[k:]
            yield [(leaf, True) for leaf in gone]


def random_batches(rng, live):
    """Random genuine changes: add a non-live leaf or revoke a live one.
    No-op changes (re-adding a live leaf) are never produced, like a real CA."""
    pool = [cert(1000 + i) for i in range(120)]
    for _ in range(80):
        ops, touched = [], set()
        for _ in range(rng.choice([1, 1, 1, 2, 3, 5])):
            leaf = rng.choice(pool)
            if leaf in touched:
                continue
            touched.add(leaf)
            ops.append((leaf, leaf in live))  # live -> revoke, not live -> add
        yield ops


def main():
    rng = lambda: random.Random(20261110)
    cases = [
        run_case("edge_single", rng(), edge_batches, 10, "single"),
        run_case("satellite_single", rng(), satellite_batches, 30, "single"),
        run_case("random_single", rng(), random_batches, 25, "single"),
        # VCER-style multi-change batches, kept to document the batch limitation
        run_case("satellite_batch", rng(), satellite_batches, 30, "batch"),
        run_case("random_batch", rng(), random_batches, 25, "batch"),
    ]
    with open(sys.argv[2], "w") as f:
        json.dump({"cases": cases}, f)
    for c in cases:
        errs = sum(1 for s in c["steps"] for h in s["holders"] if "py_error" in h)
        wrong = sum(1 for s in c["steps"] for h in s["holders"]
                    if "py_after" in h and h["py_after"] != h["truth"])
        total = sum(len(s["holders"]) for s in c["steps"])
        print("%-16s steps=%3d holders=%5d vcer_errors=%d vcer_wrong=%d"
              % (c["name"], len(c["steps"]), total, errs, wrong))


if __name__ == "__main__":
    main()
