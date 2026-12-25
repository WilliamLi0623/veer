pub mod flex_algo;
pub mod graph;
pub mod hysteresis;
pub mod solver;
pub mod tilfa;
pub mod verifier;

pub use flex_algo::{
    compute_flex_algo_table, compute_flex_algo_table_for_node,
    compute_flex_algo_table_for_node_with_mode, compute_flex_algo_table_full,
    dijkstra_johnson_from, FlexAlgoTable, FlexGraphInput,
};
pub use graph::{DenseEdge, DenseGraph, GraphEdge, MtuTiers, SoftCapPenalty, TopologyGraph};
pub use hysteresis::{
    confirm_jitter_bit, AntiFlapConfig, AntiFlapState, Proposal, MAX_CONFIRM_SET,
};
pub use solver::{
    cspf_pair_rejected_counts, solve_color10_bellman_ford, solve_color10_cached,
    solve_color10_cached_mtu, solve_color10_cached_mtu_pen, solve_color10_with_fallback,
    solve_color20_cached_mtu, solve_color20_dense, solve_color20_dense_mtu,
    solve_color20_widest_path, solve_color30_cached, solve_color30_cached_mtu,
    solve_color30_cached_mtu_pen, solve_color30_disjoint_pair, DisjointPaths, SingleSourceCache,
    WidestResult,
};
pub use tilfa::{
    compute_tilfa_repair, compute_tilfa_repairs_for_plr, FailureTarget, RepairSegment,
    RepairStatus, TiLfaRepair,
};
pub use verifier::{
    build_random_asymmetric_flex_input, oracle_floyd_warshall, verify_flex_algo_k1,
    verify_flex_algo_k1_spt_dag, K1VerifyReport,
};
