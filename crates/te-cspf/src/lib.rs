pub mod graph;
pub mod hysteresis;
pub mod solver;

pub use graph::{GraphEdge, TopologyGraph};
pub use hysteresis::{AntiFlapConfig, AntiFlapState, Proposal};
pub use solver::{
    solve_color10_bellman_ford, solve_color10_with_fallback, solve_color20_widest_path,
    solve_color30_disjoint_pair, DisjointPaths, WidestResult,
};
