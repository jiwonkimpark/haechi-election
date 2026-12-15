"""Regenerate the paper's classical core-SVP estimates under Sage.

Run with --check to compare a fresh run against the committed JSON without
writing it. See readme.md for the pinned estimator and environment.
"""
import argparse
import json
import math
from pathlib import Path
import platform
import subprocess
from tempfile import TemporaryDirectory

from sage.all import log
from sage.version import version as sage_version
import estimator
from estimator import LWE, ND, SIS

from pq_params import (BETA, ESTIMATOR_COMMIT, N, TABLE, derive,
                       validate_estimator_cache, with_agg)

CACHE = Path(__file__).resolve().with_name("estimator-results-sc.json")
LWE_EXCLUSIONS = ("arora-gb", "bkw")


def provenance():
    root = Path(estimator.__file__).resolve().parent.parent

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=root, text=True).strip()

    commit = git("rev-parse", "HEAD")
    if commit != ESTIMATOR_COMMIT or git("status", "--porcelain", "--", "estimator"):
        raise RuntimeError(f"Use a clean lattice-estimator checkout at {ESTIMATOR_COMMIT}")
    return {
        "estimator_commit": commit,
        "sage_version": sage_version,
        "python_version": platform.python_version(),
        "rough_cost_model": "ADPS16",
        "default_cost_model": "MATZOV",
        "default_lwe_exclusions": list(LWE_EXCLUSIONS),
        "N": N,
        "beta": BETA,
    }


def estimate(problem, params):
    """Record log2(rop) for every returned attack, including non-winners."""
    result = {}
    options = {"deny_list": LWE_EXCLUSIONS} if problem is LWE else {}
    for mode, run, kwargs, key in (
        ("rough", problem.estimate.rough, {}, "rough_all"),
        ("full", problem.estimate, options, "all"),
    ):
        attacks = run(params, quiet=True, catch_exceptions=False, **kwargs)
        costs = {name: float(log(cost["rop"], 2)) for name, cost in attacks.items()}
        if not costs or not all(math.isfinite(v) and v >= 0 for v in costs.values()):
            raise ValueError(f"Invalid costs for {params.tag} ({mode}): {costs}")
        winner = min(costs, key=costs.get)
        result[mode] = costs[winner]
        result[mode + "_via"] = winner
        result[key] = costs
        label = "core-SVP" if mode == "rough" else "selected default-cost attacks"
        print(f"  {params.tag}, {label}: {costs[winner]:.4f} bits via {winner}", flush=True)
    return result


def column(n, config):
    d = with_agg(derive(n, config["nu"], config["k"], config["kap"], config["qbits"]),
                 config["D"])
    print(f"n={n}, q={d['q']}, k={d['k']}, D={d['D']}", flush=True)
    record = {key: d[key] for key in ("n", "q", "k", "nu", "kap", "D", "sigma", "sigma_D")}
    record["log2q"] = math.log2(d["q"])
    for tag, bound in (("MSIS-binding", d["B_bind"]), ("MSIS-aggregated", d["B_agg"])):
        params = SIS.Parameters(n=d["nu"] * N, m=d["k"] * N, q=d["q"],
                                length_bound=bound, norm=2, tag=tag)
        record[tag] = estimate(SIS, params)

    params = LWE.Parameters(n=d["k_lwe"] * N, m=(d["nu"] + d["ell"]) * N, q=d["q"],
                            Xs=ND.Uniform(-BETA, BETA), Xe=ND.Uniform(-BETA, BETA),
                            tag="MLWE-hiding")
    record["MLWE-hiding"] = estimate(LWE, params)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare without replacing the cache")
    args = parser.parse_args()
    results = {"metadata": provenance()}
    for n, config in TABLE.items():
        results[str(n)] = column(n, config)
    validate_estimator_cache(results)
    data = (json.dumps(results, indent=2, allow_nan=False) + "\n").encode("utf-8")
    if args.check:
        if CACHE.read_bytes() != data:
            raise SystemExit(f"Fresh run differs from {CACHE.name} (including version metadata)")
        print(f"Fresh run matches {CACHE.name} byte for byte")
    else:
        # Publish only after every attack and every consistency check succeeds.
        with TemporaryDirectory(dir=CACHE.parent) as tmp:
            path = Path(tmp) / CACHE.name
            path.write_bytes(data)
            path.replace(CACHE)
        print(f"Wrote {CACHE.name}")


if __name__ == "__main__":
    main()
