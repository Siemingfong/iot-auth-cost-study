"""Fit standards-aware cost models to the measured on-chain data of iot-auth-cost-study (release v1.5).

Per-record designs:      gas = F + D*m + r*n                         (n records from m devices)
Device-signed roots:     gas = max(F + D*m + r*m*k, 21000 + Df*m + 1280*m*k)
                         the second term is the EIP-7623 calldata floor (10 gas per token, a random 32-byte
                         record hash ~ 128 tokens); each batch is priced by whichever term is larger.
Usage: python3 fit_cost_models.py <path to repo>/onchain
"""
import sys, json, csv
import numpy as np
from scipy.optimize import least_squares

R = sys.argv[1] if len(sys.argv) > 1 else 'onchain'

def per_record():
    B = json.load(open(f'{R}/results/baselines_results.json'))
    pts = {}
    for r in B['scaling']:
        if r['ok'] and r['n'] > 1: pts.setdefault(r['scheme'], []).append((r['n'], r['devices'], r['total_gas']))
    for r in csv.DictReader(open(f'{R}/results-device-sweep/baselines_device_sweep.csv')):
        if r['ok'] == 'true': pts.setdefault(r['scheme'], []).append((int(r['n']), int(r['devices']), int(r['total_gas'])))
    out = {}
    for s, P in pts.items():
        A = np.array([[1, m, n] for n, m, g in P], float); y = np.array([g for *_, g in P], float)
        c, *_ = np.linalg.lstsq(A, y, rcond=None); e = np.abs(A @ c - y) / y * 100
        out[s] = dict(F=c[0], D=c[1], r=c[2], points=len(P), mean_err=e.mean(), max_err=e.max())
    return out

def roots():
    rows = list(csv.DictReader(open(f'{R}/results-roots/ethereumjs/roots_scaling.csv')))
    out = {}
    for s in ('K1', 'R1', 'BLS'):
        P = np.array([(int(r['devices']), int(r['per_device']), int(r['total_gas'])) for r in rows if r['scheme'] == s and r['ok'] == 'true'], float)
        m, k, g = P[:, 0], P[:, 1], P[:, 2]
        f = lambda p: np.maximum(p[0] + p[1]*m + p[2]*m*k, 21000 + p[3]*m + 1280*m*k)
        res = least_squares(lambda p: (f(p) - g) / g, x0=[40000, 10000, 600, 3000]); e = np.abs(f(res.x) - g) / g * 100
        out[s] = dict(F=res.x[0], D=res.x[1], r=res.x[2], Dfloor=res.x[3], points=len(P), mean_err=e.mean(), max_err=e.max())
    return out

if __name__ == '__main__':
    for name, d in (('per-record', per_record()), ('device-signed roots', roots())):
        print(name)
        for s, v in d.items(): print('  ', s, {k: round(x, 2) if isinstance(x, float) else x for k, x in v.items()})
