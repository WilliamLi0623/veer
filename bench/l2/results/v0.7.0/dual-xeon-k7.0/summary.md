# Route C L2 TCX vs L3 `End.DT4` Same-Veth Benchmark (`dual-xeon-k7.0`)

- Kernel: `7.0.14-34-pve` (`x86_64`)
- Isolated topology: `srv6-lab-b64-{tx,dut,rx}` (`pktgen.ko` 60 B IPv4 frames, CPUs TX=8 / DUT=10 / RX=12, 3 trials x 4 s after 2 s warmup)
- Root netns byte-identical before/after: `True`
- Gate (`L2 TCX >= 90% of L3 End.DT4`): **PASS** (**98.44%**)

| Path | Runs (Mpps) | Mean (Mpps) | Median (Mpps) | Ratio vs L3 |
| :--- | :--- | ---: | ---: | ---: |
| **L3 SRv6 `encap.red` + `End.DT4`** | `[0.5519, 0.5539, 0.5528]` | 0.5529 | **0.5528** | 100.00% |
| **L2 TCX `te_l2_pw` (`c=1`) + `End.DX2`** | `[0.5372, 0.5442, 0.5488]` | 0.5434 | **0.5442** | **98.44%** |
