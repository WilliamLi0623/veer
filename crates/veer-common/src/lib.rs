pub mod config;
pub mod flex_algo;
pub mod flood;
pub mod limits;
pub mod netns;
pub mod origination;
pub mod policy;
pub mod scale;
pub mod sid_space;
pub mod types;
pub mod wire;
pub mod wire_size;

pub use config::{
    parse_wg_key_32, wg_pubkey_hash16, AdjConfig, NatRole, ProbeConfig, ResolvedTransport,
    TransportConfig, TransportMode, UnderlayFamily,
};
pub use flex_algo::{compute_shadow_risk_score, EdgeFlexMeta, FlexAlgoAdvert, FlexAlgoDef, FlexMetricKind};
pub use flood::{FloodAcceptOutcome, FloodDb};
pub use origination::{OriginationDecision, OriginationLimiter, OriginationTrigger};
#[cfg(target_os = "linux")]
pub use netns::apply_control_qos;
pub use netns::{
    check_netns_identity, is_default_allowlisted_netns, is_reserved_netns_name, run_in_netns,
    validate_netns_name, NetnsHandle, NetnsIdentity, NetnsMode, NSFS_MAGIC,
};
pub use policy::{
    parse_ipv4_cidr, AbstractPath, AgentConfig, DataplaneKind, ExecutionMode, MplsNeighborCfg,
    ObjectiveKind, PolicyRule, RelayMode, TeEvent,
};
pub use types::{
    Color, EdgeKey, NodeId, TransportId, MAX_NODE_ID, MAX_TRANSPORTS_PER_ADJ, MAX_TRANSPORT_ID,
    MIN_NODE_ID, PRIMARY_TRANSPORT_ID,
};
pub use wire::{
    decode_packet, decode_packet_with_cache, decrement_edge_attr_ttl_in_place,
    decrement_edge_transport_ttl_in_place, decrement_endpoint_observe_ttl_in_place,
    decrement_flex_algo_ttl_in_place, decrement_lsa_ttl_in_place,
    decrement_punch_coord_ttl_in_place, derive_node_key, encode_edge_attr,
    encode_edge_attr_with_key, encode_edge_lsa, encode_edge_lsa_fragments,
    encode_edge_lsa_fragments_with_caps, encode_edge_lsa_with_key, encode_edge_transport,
    encode_edge_transport_with_key, encode_endpoint_observe, encode_endpoint_observe_with_key,
    encode_flex_algo, encode_flex_algo_with_key, encode_mtu_probe, encode_probe,
    encode_probe_with_key, encode_punch_coord, encode_punch_coord_with_key, EdgeAttrEntry,
    EdgeAttrPacket, EdgeLsaEntry, EdgeLsaPacket, EdgeTransportEntry, EdgeTransportMetric,
    EdgeTransportPacket, EndpointObservePacket, FlexAlgoPacket, MtuProbePacket, MsgType,
    NodeKeyCache, Packet, ProbePacket, PunchCoordPacket, WireError, AUTH_TAG_LEN,
    EDGE_ATTR_HEADER_LEN, EDGE_TRANSPORT_HEADER_LEN, EDGE_TRANSPORT_METRIC_LEN,
    EDGE_TX_FLAG_DOWN, EDGE_TX_FLAG_IS_REF, EDGE_TX_FLAG_MTU_VERIFIED,
    ENDPOINT_OBSERVE_PACKET_LEN, FLEX_ALGO_PACKET_LEN, LSA_CAP_FLEX_ALGO,
    LSA_CAP_MULTI_TRANSPORT, LSA_CAP_WG_NAT, LSA_FLAG_IFACE_DOWN, LSA_FLAG_LINK_DOWN,
    LSA_FLAG_MTU_VERIFIED, MAX_EDGE_ATTR_ENTRIES, MAX_EDGE_TRANSPORT_ENTRIES, MAX_LSA_ENTRIES,
    MAX_SRLG_PER_EDGE, PROBE_PACKET_LEN, PROTOCOL_VERSION, PUNCH_COORD_PACKET_LEN,
};
