# Standards-aware cost model and planner (release v1.6)

- `fit_cost_models.py`: fits the cost model to the measurements in `onchain/` (per-record designs: F + D*m + r*n;
  device-signed roots: max(F + D*m + r*m*k, 21000 + Df*m + 1280*m*k), the second term being the EIP-7623 calldata floor).
- `planner.py`: given the number of devices, their record rate and the tolerable latency, chooses the signature scheme,
  signing mode and batch structure under the EIP-7825 gas cap and the 128 KB size of relayed transactions.
- `analysis.py`: scenario analysis for fleets of cameras and what-if analysis of the calldata floor, the gas cap and the
  size limit; output in `analysis_output.txt`.

Run from the repository root: `python3 model/planner.py onchain` and `python3 model/analysis.py onchain` (needs numpy and scipy).

The model was validated at 18 settings not used for fitting (`onchain/results-validation/`): measured with
`node baselines_bench.mjs --quick --mreg 500 --validate ../onchain/results-validation/validation_points.json` on EthereumJS
and with `--live` on revm (anvil 1.5.1). Gas error of the model: mean 0.15%, max 0.73%; calldata exact for 18/18;
revm vs EthereumJS within 0.028%.
