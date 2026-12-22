# Joint Stage 0 Results (`cloud-x86-k6.12`)

- Kernel: `6.12.117+deb13-cloud-amd64` (`x86_64`)
- Root netns byte-identical before/after: `True`
- Result: `9/9` PASS

| Case | Status | Measured Metrics |
| :--- | :--- | :--- |
| `S0-1` | **PASS** | `{"pe1_stats": {"dropped_max_frame": 0, "encap_err": 0, "gso_pkts": 0, "passed": 5}, "pe2_stats": {"dropped_max_frame": 0, "encap_err": 0, "gso_pkts": 0, "passed": 6}, "ping_ok": true}` |
| `S0-2` | **PASS** | `{"hdr_54b_ok": true, "hdr_78b_ok": true, "hdr_94b_ok": true, "stats_78b": {"dropped_max_frame": 0, "encap_err": 0, "gso_pkts": 0, "passed": 5}, "stats_94b": {"dropped_max_frame": 0, "encap_err": 0, "gso_pkts": 0, "passed": 3}}` |
| `S0-3` | **PASS** | `{"bytes_transferred": 262144, "pe1_stats": {"dropped_max_frame": 0, "encap_err": 0, "gso_pkts": 202, "passed": 411}, "sha256_match": true}` |
| `S0-4` | **PASS** | `{"max_frame": 1380, "oversize_1422b_dropped": true, "pe1_stats": {"dropped_max_frame": 3, "encap_err": 0, "gso_pkts": 0, "passed": 3}, "small_1342b_pass": true}` |
| `S0-5` | **PASS** | `{"gretap_measured_mtu": 1342, "l2tpv3_ip_measured_mtu": 1342, "srv6_s": 40, "underlay_u": 1420, "vxlan_measured_mtu": 1330}` |
| `S0-6` | **PASS** | `{"l2_2container_srh_sl0_dx2_ok": true, "l3_2container_encap_red_next_csid_ok": true}` |
| `S0-7` | **PASS** | `{"b6_added_overhead_b": 64, "inbound_srh_accepted": true, "l2_encap_plus_b6_overhead_b": 128, "plain_ipv6_rejected": true, "wire_ipv6_len": 168}` |
| `S0-8` | **PASS** | `{"flex_table_id": 1601, "nested_tilfa_dt6_to_dx2_ok": true, "outer_nested_ip6_hits": 2}` |
| `S0-9` | **PASS** | `{"headroom_n1": 64, "headroom_n2": 80, "headroom_n3": 96, "real_overhead_n1": 40, "real_overhead_n2": 64, "real_overhead_n3": 80}` |
