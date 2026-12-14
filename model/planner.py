"""Standards-aware planner: choose the cheapest way to authenticate IoT records on Ethereum.

Cost models are fitted to the measured data of iot-auth-cost-study (release v1.5); calldata sizes follow the
contracts' ABI exactly. Constraints: EIP-7825 gas cap (2^24) and the 128 KB transaction size that Geth relays.
Usage: python3 planner.py <path to repo>/onchain
"""
import sys, json, csv, math
import numpy as np
from scipy.optimize import least_squares

GAS_CAP = 2**24
SIZE_CAP = 131072 - 120          # 128 KB minus the transaction envelope
R = sys.argv[1] if len(sys.argv) > 1 else 'onchain'

# ---------- calldata size (exact, from the ABI) ----------
SIZE = {
    'K1':  lambda m, n: 68 + 224*n,
    'R1':  lambda m, n: 132 + 96*m + 224*n,
    'BLS': lambda m, n: 260 + 288*m + 160*n,
    'IBS': lambda m, n: 164 + 160*m + 416*n,
    'T1':  lambda m, n: 68 + 32*n,
}
ROOT_SIZE = {
    'K1':  lambda m, k: 68 + 224*m + 32*m*k,
    'R1':  lambda m, k: 132 + 288*m + 32*m*k,
    'BLS': lambda m, k: 260 + 416*m + 32*m*k,
}

# ---------- gas models (fitted) ----------
def fit_per_record():
    B = json.load(open(f'{R}/results/baselines_results.json')); G = json.load(open(f'{R}/results/gas_results.json'))
    pts = {}
    for r in B['scaling']:
        if r['ok']: pts.setdefault(r['scheme'], []).append((r['n'], r['devices'], r['total_gas']))
    for r in csv.DictReader(open(f'{R}/results-device-sweep/baselines_device_sweep.csv')):
        if r['ok'] == 'true': pts.setdefault(r['scheme'], []).append((int(r['n']), int(r['devices']), int(r['total_gas'])))
    for r in G['scaling']:
        if r['method'].startswith('B3') and r['ok']: pts.setdefault('IBS', []).append((r['n'], r['devices'], r['total_gas']))
    for r in csv.DictReader(open(f'{R}/results/gas_device_sweep.csv')):
        if r['method'].startswith('B3'): pts.setdefault('IBS', []).append((int(r['n']), int(r['devices']), int(r['n'])*int(r['per_msg_gas'])))
    an = B['anchoring']; pts['T1'] = [(a['n'], 1, a['leaves_root_gas']) for a in an]
    M = {}
    for s, P in pts.items():
        P = [p for p in P if p[0] > 1] or P
        A = np.array([[1, m, n] for n, m, g in P], float); y = np.array([g for *_, g in P], float)
        c, *_ = np.linalg.lstsq(A, y, rcond=None)
        M[s] = (lambda c: (lambda m, n: c[0] + c[1]*m + c[2]*n))(c)
    return M

def fit_roots():
    rows = list(csv.DictReader(open(f'{R}/results-roots/ethereumjs/roots_scaling.csv')))
    M = {}
    for s in ('K1', 'R1', 'BLS'):
        P = np.array([(int(r['devices']), int(r['per_device']), int(r['total_gas'])) for r in rows if r['scheme'] == s and r['ok'] == 'true'], float)
        m, k, g = P[:, 0], P[:, 1], P[:, 2]
        f = lambda p, m, k: np.maximum(p[0] + p[1]*m + p[2]*m*k, 21000 + p[3]*m + 1280*m*k)
        p = least_squares(lambda p: (f(p, m, k) - g) / g, x0=[40000, 10000, 600, 3000]).x
        M[s] = (lambda p: (lambda m, k: float(f(p, m, k))))(p)
    return M

PER, ROOT = fit_per_record(), fit_roots()

# ---------- planning ----------
def plan_per_record(s, m, q):
    """q records per device per window; group whole devices into transactions."""
    N = m * q
    for T in range(1, 100000):
        n = math.ceil(N / T)
        mt = min(m, max(1, math.ceil(n / q)))
        g = PER[s](mt, n)
        if g <= GAS_CAP and SIZE[s](mt, n) <= SIZE_CAP:
            return dict(design=f'{s} per-record', txs=T, per_tx=f'n={n}, m={mt}', gas_per_record=T * g / N)
    return None

def plan_roots(s, m, q):
    """each device signs one root per window (or j roots if its records exceed one transaction)."""
    for j in range(1, 1000):
        k = math.ceil(q / j); roots = m * j
        if ROOT[s](1, k) > GAS_CAP or ROOT_SIZE[s](1, k) > SIZE_CAP: continue
        for T in range(1, 100000):
            mt = math.ceil(roots / T)
            g = ROOT[s](mt, k)
            if g <= GAS_CAP and ROOT_SIZE[s](mt, k) <= SIZE_CAP:
                return dict(design=f'{s} device-signed roots', txs=T, per_tx=f'{mt} roots x k={k}', gas_per_record=T * g / (m * q))
    return None

def plan(m, per_hour, latency_h, trust='T2', gwei=1.0, eth_usd=3000.0):
    q = max(1, round(per_hour * latency_h))          # records per device per window
    opts = [plan_per_record(s, m, q) for s in ('K1', 'R1', 'BLS')]   # MLAV-IBS is not modelled (non-linear MSM pricing) + [plan_roots(s, m, q) for s in ('K1', 'R1', 'BLS')]
    if trust == 'T1': opts.append(plan_per_record('T1', m, q))
    opts = [o for o in opts if o]
    for o in opts: o['usd_per_record'] = o['gas_per_record'] * gwei * 1e-9 * eth_usd
    return sorted(opts, key=lambda o: o['gas_per_record'])

if __name__ == '__main__':
    for m in (10, 100, 1000):
        for L, label in ((1/12, '5 min'), (1, '1 h'), (24, '24 h')):
            res = plan(m, 12, L)
            best = res[0]; k1 = next(o for o in res if o['design'] == 'K1 per-record')
            print(f"m={m:4}  latency {label:5} | best: {best['design']:24} {best['gas_per_record']:7.0f} gas/rec ({best['txs']} tx, {best['per_tx']}) | K1 per-record {k1['gas_per_record']:6.0f} | saving {100*(1-best['gas_per_record']/k1['gas_per_record']):4.1f}%")
