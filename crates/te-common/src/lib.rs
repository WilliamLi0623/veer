pub mod config;
pub mod flex_algo;
pub mod flood;
pub mod netns;
pub mod policy;
pub mod types;
pub mod wire;

pub use config::{AdjConfig, ProbeConfig};
pub use flex_algo::{compute_shadow_risk_score, EdgeFlexMeta, FlexAlgoAdvert, FlexAlgoDef, FlexMetricKind};
pub use flood::FloodDb;
pub use netns::run_in_netns;
pub use policy::{
    parse_ipv4_cidr, AbstractPath, AgentConfig, DataplaneKind, MplsNeighborCfg, ObjectiveKind,
    PolicyRule, TeEvent,
};
pub use types::{Color, EdgeKey, NodeId, MAX_NODE_ID, MIN_NODE_ID};
pub use wire::{
    decode_packet, decode_packet_with_cache, decrement_edge_attr_ttl_in_place,
    decrement_flex_algo_ttl_in_place, decrement_lsa_ttl_in_place, derive_node_key,
    encode_edge_attr, encode_edge_attr_with_key, encode_edge_lsa, encode_edge_lsa_fragments,
    encode_edge_lsa_fragments_with_caps, encode_edge_lsa_with_key, encode_flex_algo,
    encode_flex_algo_with_key, encode_mtu_probe, encode_probe, encode_probe_with_key,
    EdgeAttrEntry, EdgeAttrPacket, EdgeLsaEntry, EdgeLsaPacket, FlexAlgoPacket, MtuProbePacket,
    MsgType, NodeKeyCache, Packet, ProbePacket, WireError, AUTH_TAG_LEN, EDGE_ATTR_HEADER_LEN,
    FLEX_ALGO_PACKET_LEN, LSA_CAP_FLEX_ALGO, LSA_CAP_WG_NAT, LSA_FLAG_IFACE_DOWN,
    LSA_FLAG_LINK_DOWN, LSA_FLAG_MTU_VERIFIED, MAX_EDGE_ATTR_ENTRIES, MAX_LSA_ENTRIES,
    MAX_SRLG_PER_EDGE, PROBE_PACKET_LEN, PROTOCOL_VERSION,
};
