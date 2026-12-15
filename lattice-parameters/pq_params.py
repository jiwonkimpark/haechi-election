"""Re-derivation of the numerical claims in the parameters-and-sizes section of the
paper's post-quantum appendix (parameter table included), from the design
rules stated in the appendix itself.

Everything here is closed-form and stdlib-only.  The only external inputs are
the core-SVP security rows, which come from the lattice-estimator; they are
read from the cached estimator-results-sc.json (regenerate with
run_estimator_sc.py under Sage, see readme.md).

Design rules, as stated in the appendix
---------------------------------------
ring        R = Z[X]/(X^N+1), N = 256, Nc = 2 slots, beta = 1 (ternary r)
challenges  C = {c : ||c||_inf = 1, ||c||_1 = kappa},  |C| = binom(N,kappa) 2^kappa
modulus     largest prime q = 5 (mod 8) below 2^bits   (splitting at Nc = 2)
mask        sigma   = 11 kappa beta sqrt(kN)           (alpha = 11)
            sigma_D = sigma sqrt(D+1)                  (batched node proof)
binding     two relaxed openings at widths w, w' give an MSIS solution of
            l2 norm 8 kappa (w+w') sqrt(N) sqrt(k), hence
            B_bind = 16 kappa sigma   sqrt(N) sqrt(k) = 176 kappa^2 beta k N
            B_agg  = 16 kappa sigma_D sqrt(N) sqrt(k)
            B_leaf =  8 kappa (sigma+sigma_D) sqrt(N) sqrt(k)
knowledge   kerr = 2n/(|C|-n) + 3/|C|  <= 2^-190
encoding    bq = ceil(log2 q) bits per R_q coefficient,
            bz = ceil(log2(12 sigma+1)) bits per Gaussian coefficient
            (the l_inf check bounds a response coefficient in [-6 sigma, 6 sigma])
sizes       commitment      (nu + 2n+2) N bq bits
            ballot proof    z1, z2, u in R_q, t in R_q^nu, z in R^k at bz bits
            node proof      t_j in R_q^nu and z_j at bz_D bits per block
                            (a node with d children has d+1 blocks),
                            u in R_q^(2n+2) per node, plus the node commitment
tree        complete D-ary over N_v = 10^6 leaves: levels of ceil(*/D) down to 1
"""
import json
import math
import os
import re
import sys
from math import comb, log2, sqrt, ceil

N = 256
NC = 2
BETA = 1
NV = 10 ** 6
ALPHA = 11
KERR_TARGET = 190.0
ESTIMATOR_COMMIT = '67e4e7d7f658b572128c22698a0fb6226e1e8358'

HERE = os.path.dirname(os.path.abspath(__file__))

# The three parameter sets as printed in the paper's table.
TABLE = {
    10:  dict(nu=7, k=36,  kap=40, qbits=34, D=42),
    50:  dict(nu=8, k=117, kap=41, qbits=36, D=59),
    100: dict(nu=8, k=218, kap=41, qbits=37, D=68),
}

# Hypothetical encoding widths only: no feasibility or security is claimed
# for parameter sets obtained by replacing the published modulus.
MODULUS_ONLY_WIDTHS = {10: 32, 50: 34, 100: 34}

CHECKS = []


def check(label, claimed, computed, tol=0.0):
    """Record a claim-vs-recomputation comparison. tol is relative."""
    if isinstance(claimed, str) or isinstance(computed, str):
        ok = claimed == computed
    elif tol == 0.0:
        ok = claimed == computed
    else:
        ok = abs(computed - claimed) <= tol * max(1.0, abs(claimed))
    CHECKS.append((ok, label, claimed, computed))
    return ok


# ------------------------------------------------------------ number theory
def is_prime(x):
    if x < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for p in small:
        if x % p == 0:
            return x == p
    d, r = x - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in small:
        y = pow(a, d, x)
        if y in (1, x - 1):
            continue
        for _ in range(r - 1):
            y = y * y % x
            if y == x - 1:
                break
        else:
            return False
    return True


def pick_q(bits, nc=NC):
    """Largest prime q = 2*nc+1 (mod 4*nc) strictly below 2^bits."""
    mod, tgt = 4 * nc, 2 * nc + 1
    x = (1 << bits) - 1
    x -= (x - tgt) % mod
    while x > 3:
        if is_prime(x):
            return x
        x -= mod
    return None


# ------------------------------------------------------------- ring & proof
def log2C(kap, n_deg=N):
    return log2(comb(n_deg, kap)) + kap


def kerr(n, kap):
    C = comb(N, kap) * 2 ** kap
    return 2 * n / (C - n) + 3 / C


def min_kappa(n, target=KERR_TARGET):
    for kap in range(1, N + 1):
        if kerr(n, kap) <= 2.0 ** -target:
            return kap
    return None


def max_n_for_kappa(kap, target=KERR_TARGET):
    n = 1
    while kerr(n + 1, kap) <= 2.0 ** -target:
        n += 1
    return n


def derive(n, nu, k, kap, qbits):
    q = pick_q(qbits)
    ell = 2 * n + 2
    sigma = ALPHA * kap * BETA * sqrt(k * N)
    B_bind = 16 * kap * sigma * sqrt(N) * sqrt(k)   # = 176 kap^2 beta k N
    return dict(n=n, nu=nu, k=k, kap=kap, q=q, ell=ell, sigma=sigma,
                B_bind=B_bind, bq=ceil(log2(q)), bz=ceil(log2(12 * sigma + 1)),
                k_lwe=k - nu - ell)


def with_agg(P, D):
    Q = dict(P)
    Q['D'] = D
    Q['sigma_D'] = P['sigma'] * sqrt(D + 1)
    Q['B_agg'] = 16 * P['kap'] * Q['sigma_D'] * sqrt(N) * sqrt(P['k'])
    Q['B_leaf'] = 8 * P['kap'] * (P['sigma'] + Q['sigma_D']) * sqrt(N) * sqrt(P['k'])
    Q['bzD'] = ceil(log2(12 * Q['sigma_D'] + 1))
    return Q


def arity_ceiling(P):
    """Largest feasible positive D, or 0 when even D=1 is infeasible."""
    D = 0
    while True:
        Q = with_agg(P, D + 1)
        if Q['B_agg'] >= Q['q'] or 12 * Q['sigma_D'] >= Q['q']:
            return D
        D += 1


# ------------------------------------------------------------------- sizes
def tree_shape(nv, D):
    if type(nv) is not int or nv < 1 or type(D) is not int or D < 2:
        raise ValueError("tree_shape needs a positive ballot count and arity >= 2")
    levels, cur = [], nv
    while cur > 1:
        cur = ceil(cur / D)
        levels.append(cur)
    return levels


def sizes(Q, nv=NV):
    S = {}
    ell, nu, k, bq, bz = Q['ell'], Q['nu'], Q['k'], Q['bq'], Q['bz']
    S['com_B'] = (nu + ell) * N * bq / 8
    S['prf_B'] = ((2 + 1 + nu) * N * bq + k * N * bz) / 8   # z1, z2, u, t, z
    S['ballot_B'] = S['com_B'] + S['prf_B']
    levels = tree_shape(nv, Q['D'])
    I = sum(levels)
    blocks = nv + 2 * I - 1        # every node once as a child (except root)
    #                                and once as a proof's own block
    S['depth'] = len(levels)
    S['nodes'] = I
    S['blocks'] = blocks
    S['agg_resp_B'] = blocks * k * N * Q['bzD'] / 8
    S['agg_com_B'] = I * S['com_B']
    S['agg_first_B'] = (blocks * nu + I * ell) * N * bq / 8
    S['agg_B'] = S['agg_resp_B'] + S['agg_com_B'] + S['agg_first_B']
    S['agg_pb_B'] = S['agg_B'] / nv
    S['total_pb_B'] = S['ballot_B'] + S['agg_pb_B']
    S['overhead'] = S['agg_pb_B'] / S['ballot_B']
    S['record_GiB'] = S['total_pb_B'] * nv / 2 ** 30
    return S


def min_modulus_width(bound):
    """Least b admitting a prime q = 5 mod 8 with bound < q < 2**b."""
    bits = max(3, int(bound).bit_length())
    while pick_q(bits) <= bound:
        bits += 1
    return bits


def modulus_only_ballot_bytes(P, qbits):
    """Hypothetical byte count with all ranks and Gaussian widths fixed.

    This substitutes a coefficient encoding width, not a secure modulus.
    """
    if type(qbits) is not int or qbits < 1:
        raise ValueError("qbits must be a positive integer")
    return ((2 * P['nu'] + P['ell'] + 3) * N * qbits
            + P['k'] * N * P['bz']) // 8


def conditioning_bounds(Q):
    """Worst-case tails and lost mass relative to 1/M, before conditioning."""
    blocks = (Q['D'] + 1) * Q['k']  # Also covers a ballot and smaller nodes.
    cap = blocks * N * 2.0 ** -24.96
    norm = blocks * 2.0 ** (-1.16 * N)
    return cap, norm, cap + norm + 2.0 ** -100


def simulation_error_terms(Q, nv=NV):
    """Statistical terms in part (iii) of the aggregation theorem.

    Keep the norm tails separate since they are below the precision of
    the sampling term for the published parameters.
    """
    # Conditioning on success costs at most 4M when its mass exceeds 1/(2M).
    _, _, loss = conditioning_bounds(Q)
    if loss >= 0.5:
        raise ValueError("insufficient acceptance bound for the 2^-98 sampling term")
    nodes = sum(tree_shape(nv, Q['D']))
    sampling = (nv + nodes) * 2.0 ** -98
    tails = 2 * Q['k'] * (nv + nodes * (Q['D'] + 1)) * 2.0 ** (-1.16 * N)
    return sampling, tails


# --------------------------------------------------------- estimator cache
class CacheError(ValueError):
    """The required estimator evidence is absent or internally inconsistent."""


def _finite_number(value):
    return type(value) in (int, float) and math.isfinite(value)


def validate_estimator_cache(est):
    """Validate provenance, exact parameters, coverage and reported minima.

    This checks the recorded evidence; it does not rerun lattice-estimator.
    Additional attacks are allowed, but none of the configured attacks may
    disappear silently and every recorded cost must be finite.
    """
    if not isinstance(est, dict):
        raise CacheError("cache must be a JSON object")
    metadata = est.get('metadata')
    if not isinstance(metadata, dict):
        raise CacheError("missing estimator provenance metadata")
    commit = metadata.get('estimator_commit')
    if not isinstance(commit, str) or not re.fullmatch(r'[0-9a-fA-F]{40}', commit):
        raise CacheError("metadata.estimator_commit must be a full Git commit hash")
    if commit != ESTIMATOR_COMMIT:
        raise CacheError("metadata.estimator_commit does not match the pinned revision")
    for field in ('sage_version', 'python_version'):
        value = metadata.get(field)
        if not isinstance(value, str) or not value.strip():
            raise CacheError(f"missing metadata.{field}")
    for field, expected in (('N', N), ('beta', BETA)):
        if type(metadata.get(field)) is not int or metadata[field] != expected:
            raise CacheError(f"inconsistent metadata.{field}")
    for field, expected in (('rough_cost_model', 'ADPS16'),
                            ('default_cost_model', 'MATZOV'),
                            ('default_lwe_exclusions', ['arora-gb', 'bkw'])):
        if metadata.get(field) != expected:
            raise CacheError(f"inconsistent metadata.{field}")

    families = ('MSIS-binding', 'MSIS-aggregated', 'MLWE-hiding')
    for n, config in TABLE.items():
        rec = est.get(str(n))
        if not isinstance(rec, dict):
            raise CacheError(f"missing parameter record n={n}")
        P = derive(n, config['nu'], config['k'], config['kap'], config['qbits'])
        Q = with_agg(P, config['D'])
        for field in ('n', 'q', 'k', 'nu', 'kap', 'D'):
            if type(rec.get(field)) is not int or rec[field] != Q[field]:
                raise CacheError(f"n={n}: inconsistent integer parameter {field}")
        for field, expected in (('log2q', log2(Q['q'])),
                                ('sigma', Q['sigma']), ('sigma_D', Q['sigma_D'])):
            value = rec.get(field)
            if not _finite_number(value) or not math.isclose(
                    value, expected, rel_tol=1e-12, abs_tol=1e-12):
                raise CacheError(f"n={n}: inconsistent parameter {field}")
        for family in families:
            record = rec.get(family)
            if not isinstance(record, dict):
                raise CacheError(f"n={n}: missing {family}")
            for mode, attacks_field in (('rough', 'rough_all'), ('full', 'all')):
                if family.startswith('MSIS'):
                    required = {'lattice'}
                elif mode == 'rough':
                    required = {'usvp', 'dual_hybrid'}
                else:
                    required = {'usvp', 'bdd', 'bdd_hybrid', 'bdd_mitm_hybrid',
                                'dual', 'dual_hybrid'}
                attacks = record.get(attacks_field)
                prefix = f"n={n}: {family}.{mode}"
                if not isinstance(attacks, dict) or not required <= attacks.keys():
                    raise CacheError(f"{prefix}: incomplete attack coverage")
                if any(not isinstance(name, str) or not name or
                       not _finite_number(cost) or cost < 0
                       for name, cost in attacks.items()):
                    raise CacheError(f"{prefix}: invalid per-attack cost")
                summary = record.get(mode)
                winner = record.get(mode + '_via')
                if not _finite_number(summary) or not isinstance(winner, str) or winner not in attacks:
                    raise CacheError(f"{prefix}: invalid minimum or winning attack")
                minimum = min(attacks.values())
                if not math.isclose(summary, minimum, rel_tol=0, abs_tol=1e-9) or not math.isclose(
                        attacks[winner], minimum, rel_tol=0, abs_tol=1e-9):
                    raise CacheError(f"{prefix}: summary does not match per-attack minimum")
    return est


def load_estimator_cache(path):
    try:
        with open(path, encoding='utf-8') as handle:
            est = json.load(handle)
    except (OSError, ValueError) as exc:
        raise CacheError(f"cannot read estimator cache {path}: {exc}") from exc
    return validate_estimator_cache(est)


# ================================================================== driver
def kib(x):
    return x / 1024


def main(est_path=None):
    CHECKS.clear()
    if est_path is None:
        est_path = os.path.join(HERE, "estimator-results-sc.json")
    try:
        est = load_estimator_cache(est_path)
    except CacheError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print("=" * 76)
    print("PARAMETER TABLE")
    print("=" * 76)
    table_claim = {
        10:  dict(sigma=4.2e4, sigma_D=2.8e5, com=30.8, prf=32.0, ballot=62.8,
                  depth=4, nodes=24392, agg=35.1, total=97.9, ovh=56, rec=93.4),
        50:  dict(sigma=7.8e4, sigma_D=6.0e5, com=123.8, prf=85.5, ballot=209.2,
                  depth=4, nodes=17244, agg=100.4, total=309.7, ovh=48, rec=295.3),
        100: dict(sigma=1.1e5, sigma_D=8.9e5, com=242.8, prf=155.8, ballot=398.6,
                  depth=4, nodes=14928, agg=185.0, total=583.6, ovh=46, rec=556.6),
    }
    results = {}
    for n, P0 in TABLE.items():
        P = derive(n, P0['nu'], P0['k'], P0['kap'], P0['qbits'])
        Q = with_agg(P, P0['D'])
        S = sizes(Q)
        results[n] = (P, Q, S)
        c = table_claim[n]
        rnd1 = lambda x: round(x, 1)     # table prints one decimal (KiB)
        two_sig = lambda x: float(f"{x:.1e}")
        check(f"n={n} sigma (2 s.f.)", c['sigma'], two_sig(Q['sigma']))
        check(f"n={n} sigma_D (2 s.f.)", c['sigma_D'], two_sig(Q['sigma_D']))
        check(f"n={n} commitment KiB", c['com'], rnd1(kib(S['com_B'])))
        check(f"n={n} proof KiB", c['prf'], rnd1(kib(S['prf_B'])))
        check(f"n={n} ballot KiB", c['ballot'], rnd1(kib(S['ballot_B'])))
        check(f"n={n} depth", c['depth'], S['depth'])
        check(f"n={n} internal nodes", c['nodes'], S['nodes'])
        check(f"n={n} agg per ballot KiB", c['agg'], rnd1(kib(S['agg_pb_B'])))
        check(f"n={n} total per ballot KiB", c['total'], rnd1(kib(S['total_pb_B'])))
        check(f"n={n} overhead %", c['ovh'], round(100 * S['overhead']))
        check(f"n={n} cast + tree payload GiB", c['rec'], rnd1(S['record_GiB']))
        # caption: q is the largest prime = 5 mod 8 below 2^qbits
        check(f"n={n} q prime and = 5 mod 8", True,
              is_prime(P['q']) and P['q'] % 8 == 5 and P['q'] < 2 ** P0['qbits'])
        check(f"n={n} ceil(log2 q)", P0['qbits'], P['bq'])
        # constraints as listed in the section
        check(f"n={n} C: B_bind < q", True, Q['B_bind'] < Q['q'])
        check(f"n={n} C: B_agg  < q", True, Q['B_agg'] < Q['q'])
        check(f"n={n} C: 12 sigma_D < q", True, 12 * Q['sigma_D'] < Q['q'])
        check(f"n={n} C: kerr <= 2^-190", True,
              kerr(n, P0['kap']) <= 2.0 ** -KERR_TARGET)
        # the chosen D is exactly the closed-form arity ceiling
        check(f"n={n} D = arity ceiling", P0['D'], arity_ceiling(P))
        # assumptions asserted by the theorems and the setup
        check(f"n={n} n < q", True, n < P['q'])
        check(f"n={n} N_v < q", True, NV < P['q'])
        check(f"n={n} k > nu + 2n + 2", True, P['k'] > P['nu'] + P['ell'])
        check(f"n={n} B_bind < B_leaf < B_agg < q", True,
              Q['B_bind'] < Q['B_leaf'] < Q['B_agg'] < Q['q'])
        e = est[str(n)]
        check(f"n={n} estimator ran at this exact q", P['q'], e['q'])
        check(f"n={n} estimator ran at this k", e['k'], P['k'])
        check(f"n={n} estimator ran at this nu", e['nu'], P['nu'])
        check(f"n={n} estimator ran at this kappa", e['kap'], P['kap'])
        check(f"n={n} estimator ran at this D", e['D'], P0['D'])
        check(f"n={n} estimator ran at this sigma", round(e['sigma'], 3),
              round(Q['sigma'], 3))
        check(f"n={n} estimator ran at this sigma_D", round(e['sigma_D'], 3),
              round(Q['sigma_D'], 3))
        check(f"n={n} M-LWE best attack is dual_hybrid", 'dual_hybrid',
              e['MLWE-hiding']['rough_via'])
        for fam, row_name in (("MSIS-binding", "M-SIS, binding"),
                              ("MSIS-aggregated", "M-SIS, aggregated"),
                              ("MLWE-hiding", "M-LWE, hiding")):
            claimed = {("M-SIS, binding"): {10: 192.7, 50: 215.2, 100: 207.6},
                       ("M-SIS, aggregated"): {10: 153.3, 50: 170.2, 100: 163.8},
                       ("M-LWE, hiding"): {10: 141.6, 50: 132.0, 100: 151.9}}[row_name][n]
            check(f"n={n} {row_name}", claimed, round(e[fam]['rough'], 1))

    print(f"\n{'':22s}n=10            n=50            n=100")
    for lbl, f in [("q", lambda r: r[0]['q']),
                   ("sigma", lambda r: f"{r[1]['sigma']:.6g}"),
                   ("sigma_D", lambda r: f"{r[1]['sigma_D']:.6g}"),
                   ("B_bind = 2^", lambda r: f"{log2(r[1]['B_bind']):.3f}"),
                   ("B_agg  = 2^", lambda r: f"{log2(r[1]['B_agg']):.3f}"),
                   ("B_leaf = 2^", lambda r: f"{log2(r[1]['B_leaf']):.3f}"),
                   ("com bytes", lambda r: int(r[2]['com_B'])),
                   ("proof bytes", lambda r: int(r[2]['prf_B'])),
                   ("ballot bytes", lambda r: int(r[2]['ballot_B'])),
                   ("blocks", lambda r: r[2]['blocks']),
                   ("agg/ballot bytes", lambda r: round(r[2]['agg_pb_B'], 6)),
                   ("total bytes", lambda r: round(r[2]['total_pb_B'], 6))]:
        print(f"{lbl:22s}" + "".join(f"{str(f(results[n])):<16s}" for n in (10, 50, 100)))

    # ------------------------------------------------------------ prose claims
    print("\n" + "=" * 76)
    print("PROSE CLAIMS, parameters-and-sizes section")
    print("=" * 76)
    # invertibility at Nc = 2 reads q > 8:  2 < q^(1/2)/sqrt(2)  <=>  q > 8
    check("invertibility threshold q > 8", 8.0, (2 * sqrt(2)) ** 2, tol=1e-12)
    # kappa admissibility
    check("least kappa at n=10", 40, min_kappa(10))
    check("log2|C| at kappa=40", 196.20, round(log2C(40), 2))
    check("kappa=40 admissible through n =", 35, max_n_for_kappa(40))
    check("least kappa at n=50", 41, min_kappa(50))
    check("least kappa at n=100", 41, min_kappa(100))
    # sqrt(D+1) between six and nine, ~forty bits between the two MSIS rows
    for n in TABLE:
        Q = results[n][1]
        check(f"n={n} sqrt(D+1) in [6,9]", True, 6 <= sqrt(Q['D'] + 1) <= 9)
    gaps = [est[str(n)]["MSIS-binding"]["rough"] - est[str(n)]["MSIS-aggregated"]["rough"]
            for n in TABLE]
    check("MSIS gaps in thirty-nine..forty-five bits", True,
          all(39.0 <= g <= 45.05 for g in gaps))
    allv = [est[str(n)][f]["rough"] for n in TABLE
            for f in ("MSIS-binding", "MSIS-aggregated", "MLWE-hiding")]
    check("every security entry exceeds 128 (strict)", True, min(allv) > 128)
    argmin = min(((est[str(n)][f]["rough"], f, n) for n in TABLE
                  for f in ("MSIS-binding", "MSIS-aggregated", "MLWE-hiding")))
    check("argmin is M-LWE at n=50", ('MLWE-hiding', 50), (argmin[1], argmin[2]))
    check("smallest entry (M-LWE n=50)", 132.0, round(min(allv), 1))
    fulls = [est[str(n)][f]["full"] - est[str(n)][f]["rough"] for n in TABLE
             for f in ("MSIS-binding", "MSIS-aggregated", "MLWE-hiding")]
    check("selected default-cost estimates >= 23 bits higher", True, min(fulls) >= 23)
    # ballot cast range and overheads
    S10, S100 = results[10][2], results[100][2]
    check("cast range 63..399 KiB", (63, 399),
          (round(kib(S10['ballot_B'])), round(kib(S100['ballot_B']))))
    check("total range 98..584 KiB", (98, 584),
          (round(kib(S10['total_pb_B'])), round(kib(S100['total_pb_B']))))
    check("overhead range 46..56 %", (46, 56),
          (round(100 * S100['overhead']), round(100 * S10['overhead'])))
    for n in TABLE:
        check(f"n={n} ~one kN-block per ballot", True,
              1.0 <= results[n][2]['blocks'] / NV <= 1.1)
    # n=100 byte accounting quoted in the comparison paragraph
    check("n=100 ballot = 597,619 B total", 597619, round(S100['total_pb_B']))
    check("n=100 cast 408,160 B", 408160, int(S100['ballot_B']))
    check("n=100 agg share 189,459 B", 189459, round(S100['agg_pb_B']))
    check("n=100 commitment 243 KiB", 243, round(kib(S100['com_B'])))
    check("x EG-ff Pi1 record (7688 B) ~ 78", 78, round(S100['total_pb_B'] / 7688))
    check("x P-256 record (760 B) ~ 786", 786,
          round(S100['total_pb_B'] / 760))
    check("x ElectionGuard (115,264 B) ~ 5 (about)", 5,
          round(S100['total_pb_B'] / 115264))
    # Classical Fiat-Shamir knowledge-error contribution at Q = 2^64 only.
    # This excludes lattice-assumption losses and zero-knowledge errors, and
    # makes no claim of an end-to-end or QROM security level.
    for n in TABLE:
        Q = results[n][1]
        I = results[n][2]['nodes']
        queries = 2 ** 64
        loss = (queries + 1) * (NV * kerr(n, Q['kap']) + I / (comb(N, Q['kap']) * 2 ** Q['kap']))
        check(f"n={n} classical knowledge-error term < 2^-106", True,
              loss < 2.0 ** -106)
    # the maximum of log2|C| over kappa, and the QROM margin remark
    best = max(range(1, N + 1), key=lambda kk: log2C(kk))
    check("max log2|C| = 401.5 at kappa*", 401.5, round(log2C(best), 1))
    check("Q^6 at Q=2^64 leaves < 18 bits", True, log2C(best) - 6 * 64 < 18)
    check("kappa* / 40 ~ fourfold", 4, round(best / 40))
    # S 'Aggregation' obstacle (ii): widths and vacuous binding at n=10
    Q10 = results[10][1]
    check("sqrt(2 Nv / 3) ~ 816", 816, round(sqrt(2 * NV / 3)))
    check("sqrt(2Nv/3) B_bind ~ 2^40.9 (n=10)", 40.9,
          round(log2(sqrt(2 * NV / 3) * Q10['B_bind']), 1))
    check("...which exceeds the 34-bit q", True,
          sqrt(2 * NV / 3) * Q10['B_bind'] > Q10['q'])
    for n in TABLE:
        Qc = results[n][1]
        check(f"n={n} B_bind = 176 kap^2 beta k N exactly", True,
              abs(Qc['B_bind'] - 176 * Qc['kap'] ** 2 * BETA * Qc['k'] * N) < 1e-3)

    # ----------------------- hypothetical modulus-only encoding comparison
    print("\n" + "=" * 76)
    print("MODULUS-ONLY BYTE COMPARISON (fixed ranks and widths; no security inference)")
    print("=" * 76)
    counterfactual_bytes = {10: 61824, 50: 206528, 100: 386944}
    growth_percent = {10: 4.04, 50: 3.75, 100: 5.48}
    for n, (P, Q, S) in results.items():
        b0 = min_modulus_width(P['B_bind'])
        check(f"n={n} minimum width at B_bind", MODULUS_ONLY_WIDTHS[n], b0)
        check(f"n={n} minimum width at B_agg", P['bq'], min_modulus_width(Q['B_agg']))
        hypothetical = modulus_only_ballot_bytes(P, b0)
        delta = (2 * P['nu'] + 2 * n + 2 + 3) * N // 8 * (P['bq'] - b0)
        growth = 100 * delta / hypothetical
        print(f"  n={n}: {b0} -> {P['bq']} coefficient bits, "
              f"{hypothetical} -> {int(S['ballot_B'])} bytes, +{growth:.2f}%")
        check(f"n={n} hypothetical modulus-only bytes", counterfactual_bytes[n], hypothetical)
        check(f"n={n} exact modulus-only byte difference", delta, S['ballot_B'] - hypothetical)
        check(f"n={n} modulus-only increase (%)", growth_percent[n], round(growth, 2))

    # ----------------------------------------- aggregation theorem (iii)
    print("\n" + "=" * 76)
    print("STATISTICAL TERMS FOR ACCEPTED HONEST-VERIFIER TRANSCRIPTS")
    print("=" * 76)
    for n, (_, Q, _) in results.items():
        cap, norm, loss = conditioning_bounds(Q)
        check(f"n={n} coefficient tail < 0.118", True, cap < 0.118)
        check(f"n={n} block norm tail < 10^-85", True, norm < 1e-85)
        if not check(f"n={n} success probability > 1/(2M)", True, loss < 0.5):
            continue
        sampling, tails = simulation_error_terms(Q)
        print(f"  n={n}: log2 sampling = {log2(sampling):.3f}, "
              f"log2 norm tails = {log2(tails):.3f}")

    # ------------------------------------------------------------------ report
    print("\n" + "=" * 76)
    bad = [c for c in CHECKS if not c[0]]
    print(f"CHECKS: {len(CHECKS) - len(bad)} passed, {len(bad)} FAILED")
    for ok, label, claimed, computed in CHECKS:
        mark = "ok  " if ok else "FAIL"
        print(f"  [{mark}] {label:44s} claimed={claimed!r:>18s} computed={computed!r}")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
