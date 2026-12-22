# Veer v0.7.0 Control-Plane Scale Benchmark Summary

| Cell | N | Mode | Loss | Meas inner kbps | Est inner kbps | Err % | LSA relay kbps | Orig Hz | VmHWM MiB | Tick p50 / max us | Series |
| :--- | ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `MX-N10-v07` | 10 | demand+v3 | 0.0% | 103.0 | n/a | n/a | 3.5 | 0.000 | 3.80 | 336 / 2662 | 1374 |
| `S-N10-blind-L0.5` | 10 | blind | 0.5% | 172.7 | 172.3 | 0.23% | 87.5 | 0.250 | 4.45 | 268 / 847 | 1374 |
| `S-N10-demand-L0.5` | 10 | demand | 0.5% | 107.1 | 106.6 | 0.41% | 21.9 | 0.250 | 4.72 | 273 / 809 | 1374 |
| `S-N10-wg-v3-pq` | 10 | demand+v3+pq | 0.0% | 100.1 | n/a | n/a | 2.6 | 0.000 | 5.36 | 887 / 10020 | 1374 |
| `S-N100-d10-demand-L0.5-v3-enforce-mc` | 100 | demand+v3 | 0.5% | 349.8 | n/a | n/a | 233.2 | 0.000 | 10.92 | 1909 / 8330 | 627 |
| `S-N32-demand-L0-adaptive` | 32 | demand+v3 | 0.0% | 222.8 | n/a | n/a | 31.7 | 0.000 | 10.25 | 2094 / 22647 | 1126 |
| `S-N50-demand-L0.5-v3-enforce` | 50 | demand+v3 | 0.5% | 1066.2 | n/a | n/a | 380.1 | 0.000 | 13.22 | 5035 / 18517 | 1630 |
| `W-N4` | 4 | demand | 0.0% | 29.3 | 29.1 | 0.89% | 3.0 | 0.255 | 3.17 | 162 / 385 | 410 |

All gates (G1-G11 + v0.6.0/v0.7.0 v3/H17/MX/PQ) PASSED.
