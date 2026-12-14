"""Step 3 of the standards-aware planner: scenario analysis and what-if analysis of standard parameters.

Extends planner.py with the EIP-7623 floor for every design, so that the calldata floor price, the EIP-7825 gas
cap and the relay size limit can all be varied. Token counts per transaction, device and record are fitted to measured calldata (see TOK_PER and TOK_ROOT).
Usage: python3 analysis.py <path to repo>/onchain
"""
import sys, math
sys.argv = sys.argv[:2] if len(sys.argv) > 1 else ['x', 'onchain']
exec(open(__file__.replace('analysis.py', 'planner.py')).read().split("if __name__ == '__main__':")[0])

# tokens of calldata: (per transaction, per device, per record), fitted to the calldata of the 18 validation
# transactions (validation/ethereumjs_validation_tokens.json); IBS is not measured and keeps an ABI-based estimate.
# BLS carries fewer tokens than its byte count suggests: EIP-2537 pads every 381-bit field element to 64 bytes.
TOK_PER = {'K1': (86, 0, 681), 'R1': (0, 288, 682), 'BLS': (0, 860, 428), 'IBS': (330, 600, 1472)}
TOK_ROOT = {'K1': (0, 443, 128), 'R1': (12, 699, 128), 'BLS': (439, 1018, 128)}

class Std:
    def __init__(self, floor=10, gas_cap=2**24, size_cap=131072):
        self.floor, self.gas_cap, self.size_cap = floor, gas_cap, size_cap - 120

def gas_per(s, m, n, std):
    t = TOK_PER[s]; floor = 21000 + std.floor * (t[0] + t[1]*m + t[2]*n)
    return max(PER[s](m, n), floor)

def gas_root(s, m, k, std):
    exec_part = ROOT[s](m, k)            # fitted max(exec, floor at 10 gas/token)
    t = TOK_ROOT[s]; floor = 21000 + std.floor * (t[0] + t[1]*m + t[2]*m*k)
    return max(exec_part, floor) if std.floor >= 10 else exec_part

def plan_std(m, per_hour, latency_h, std, schemes=('K1', 'R1', 'BLS')):
    q_exact = per_hour * latency_h
    if q_exact < 1:                      # fewer than one record per device per window
        m = max(1, round(m * q_exact)); q = 1
    else:
        q = round(q_exact)
    out = []
    for s in schemes:                    # per-record signatures, whole devices grouped per transaction
        N = m * q
        for T in range(1, 100000):
            n = math.ceil(N / T); mt = min(m, max(1, math.ceil(n / q)))
            g = gas_per(s, mt, n, std)
            if g <= std.gas_cap and SIZE[s](mt, n) <= std.size_cap:
                bind = 'size' if SIZE[s](mt, math.ceil(N / max(T - 1, 1))) > std.size_cap and T > 1 else ('gas' if T > 1 else '-')
                out.append(dict(design=f'{s} per-record', gas=T * g / N, txs=T, tx=f'n={n},m={mt}', bind=bind)); break
    for s in ('K1', 'R1', 'BLS'):        # device-signed roots
        for j in range(1, 1000):
            k = math.ceil(q / j); roots = m * j
            if gas_root(s, 1, k, std) > std.gas_cap or ROOT_SIZE[s](1, k) > std.size_cap: continue
            for T in range(1, 100000):
                mt = math.ceil(roots / T); g = gas_root(s, mt, k, std)
                if g <= std.gas_cap and ROOT_SIZE[s](mt, k) <= std.size_cap:
                    prev = math.ceil(roots / max(T - 1, 1))
                    bind = '-' if T == 1 else ('size' if ROOT_SIZE[s](prev, k) > std.size_cap else 'gas')
                    out.append(dict(design=f'{s} roots', gas=T * g / (m * q), txs=T, tx=f'{mt}x k={k}', bind=bind)); break
            break
    return sorted(out, key=lambda o: o['gas'])

usd = lambda gas: gas * 1e-9 * 3000          # 1 gwei, 3,000 USD per ETH

if __name__ == '__main__':
    cur = Std()
    print('== Scenario analysis (current standards; cameras; 1 gwei, 3,000 USD/ETH) ==')
    print(f"{'devices':>7} {'rec/h':>5} {'latency':>8} | {'best design':<16}{'gas/rec':>8}{'txs':>5} {'per tx':<14}{'bind':>5} | {'K1 per-rec':>10} {'saving':>7} | {'USD/device/yr':>13}")
    for m in (10, 100, 1000, 5000):
        for ph in (12, 1):
            for L, lab in ((1/12, '5 min'), (1, '1 h'), (24, '24 h')):
                r = plan_std(m, ph, L, cur); b = r[0]; k1 = next(o for o in r if o['design'] == 'K1 per-record')
                yr = usd(b['gas']) * ph * 24 * 365
                print(f"{m:>7} {ph:>5} {lab:>8} | {b['design']:<16}{b['gas']:>8.0f}{b['txs']:>5} {b['tx']:<14}{b['bind']:>5} | {k1['gas']:>10.0f} {100*(1-b['gas']/k1['gas']):>6.1f}% | {yr:>13.2f}")
    print('\n== What-if analysis of standard parameters (1,000 cameras, 12 records/h) ==')
    cases = [('current standards', Std()),
             ('calldata floor +50% (15 gas/token)', Std(floor=15)),
             ('gas cap halved (2^23)', Std(gas_cap=2**23)),
             ('relay size limit 1 MB', Std(size_cap=1048576)),
             ('relay size limit 64 KB', Std(size_cap=65536))]
    for L, lab in ((1/12, '5 min'), (1, '1 h'), (24, '24 h')):
        print(f'-- latency {lab}')
        for name, std in cases:
            r = plan_std(1000, 12, L, std); b = r[0]; k1 = next(o for o in r if o['design'] == 'K1 per-record')
            print(f"   {name:<36} best {b['design']:<16}{b['gas']:>8.0f} gas/rec  {b['txs']:>4} txs ({b['tx']}, bind {b['bind']}) | K1 per-record {k1['gas']:>6.0f} ({k1['txs']} txs, bind {k1['bind']})")
