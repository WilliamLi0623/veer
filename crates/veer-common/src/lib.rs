pub mod config;
pub mod flex_algo;
pub mod flood;
pub mod identity;
pub mod limits;
pub mod netns;
pub mod origination;
pub mod policy;
pub mod pqk_wire;
pub mod regime_a;
pub mod scale;
pub mod sid_space;
pub mod switch_metrics;
pub mod types;
pub mod wire;
pub mod wire_size;
pub mod wire_v3;

pub use config::{
    parse_wg_key_32, wg_pubkey_hash16, AdjConfig, NatRole, ProbeConfig, ResolvedTransport,
    TransportConfig, TransportMode, UnderlayFamily,
};
pub use flex_algo::{
    compute_shadow_risk_score, EdgeFlexMeta, FlexAlgoAdvert, FlexAlgoDef, FlexMetricKind, UaAlloc,
};
pub use flood::{FloodAcceptOutcome, FloodDb};
pub use identity::{
    derive_pair_mac_pq_key, encode_hex, parse_hex_32, parse_hex_64,
    read_persisted_registry_generation, read_persisted_registry_state, verify_ed25519_sig,
    write_persisted_registry_generation_atomic, write_persisted_registry_state_atomic,
    write_state_file_atomic, x25519_diffie_hellman, x25519_public_from_secret, ActiveWireEpoch,
    IdentityConfig, IdentityMode, IdentityVerifyCounters, IngressVerifyDamper, MeshRegistry,
    NodeIdentity, OriginVerifyLimiter, PersistedRegistryState, RegistryLookup, RegistryNodeRecord,
    VerifiedNodeEntry, VerifiedRegistry, WireEpochController, WireEpochMode,
};
#[cfg(target_os = "linux")]
pub use netns::apply_control_qos;
pub use netns::{
    check_netns_identity, is_default_allowlisted_netns, is_reserved_netns_name, run_in_netns,
    validate_netns_name, NetnsHandle, NetnsIdentity, NetnsMode, NSFS_MAGIC,
};
pub use origination::{OriginationDecision, OriginationLimiter, OriginationTrigger};
pub use policy::{
    parse_ipv4_cidr, parse_ula_prefix_32, AbstractPath, AgentConfig, DataplaneKind, ExecutionMode,
    L2ServiceConfig, MplsNeighborCfg, ObjectiveKind, PolicyRule, RelayMode, TeEvent, TenantTunnels,
    DEFAULT_L2_PW_PIN_DIR, L2_MAX_SERVICES,
};
pub use pqk_wire::{
    ct_eq_32, encode_pqk_fragments, pqk_compute_m3_confirm, pqk_compute_m4_confirm,
    pqk_derive_confirm_key, pqk_derive_epoch_secret, pqk_derive_wg_psk, pqk_hash_m1,
    pqk_signing_input, pqk_transcript_hash, PqkAckBody, PqkCommitBody, PqkHeader, PqkInitBody,
    PqkMsgType, PqkReassembler, PqkRespBody, PqkWireError, MLKEM768_CT_LEN, MLKEM768_EK_LEN,
    PQK_ACK_INSTALLED, PQK_ACK_NACK, PQK_FLAG_DRAIN, PQK_HEADER_LEN, PQK_M1_BODY_LEN,
    PQK_M1_FULL_LEN, PQK_M2_BODY_LEN, PQK_M2_FULL_LEN, PQK_M3_BODY_LEN, PQK_M4_BODY_LEN, PQK_MAGIC,
    PQK_MAX_FRAGS, PQK_MAX_FRAG_PAYLOAD, PQK_MAX_UDP_PAYLOAD, PQK_REASSEMBLY_TIMEOUT_NS,
    PQK_SIG_LEN, PQK_VERSION,
};
pub use regime_a::{
    decode_csnp_payload, decode_dyn_flood_topo_payload, decode_metric_lsa_payload,
    decode_metric_refresh_hint_s, decode_structure_ack_payload, decode_structure_lsa_payload,
    decode_structure_refresh_hint_s, default_ua_sid, effective_metric_lsa_ttl_s,
    encode_csnp_payload, encode_dyn_flood_topo_payload, encode_metric_lsa_payload,
    encode_metric_refresh_hint, encode_structure_ack_payload, encode_structure_lsa_payload,
    encode_structure_refresh_hint, encode_v3_csnp, encode_v3_dyn_flood_topo, encode_v3_metric_lsa,
    encode_v3_structure_ack, encode_v3_structure_lsa, running_kernel_release,
    stage0_end_dx2_verified_for_kernel, stage0_multi_container_verified_for_kernel, CsnpEntry,
    CsnpPacket, DynFloodTopoPacket, MetricAdjEntry, MetricLsaPacket, StoredStructureLsa,
    StructureAckPacket, StructureAdjEntry, StructureDb, StructureLsaPacket,
    StructureTransportEntry, UaAllocator, UaTable, MAX_CSNP_ENTRIES, MAX_DYN_FLOOD_EDGES,
    MAX_METRIC_ADJS, MAX_STRUCTURE_ADJS, UA_WITHDRAW_HOLD_S,
};
pub use switch_metrics::{
    SwitchTimingHistogram, SwitchTimingHistograms, SWITCH_TIMING_BUCKETS_SECONDS,
    SWITCH_TIMING_BUCKET_LABELS,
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
    EdgeTransportPacket, EndpointObservePacket, FlexAlgoPacket, MsgType, MtuProbePacket,
    NodeKeyCache, Packet, ProbePacket, PunchCoordPacket, WireError, AUTH_TAG_LEN,
    EDGE_ATTR_HEADER_LEN, EDGE_TRANSPORT_HEADER_LEN, EDGE_TRANSPORT_METRIC_LEN, EDGE_TX_FLAG_DOWN,
    EDGE_TX_FLAG_IS_REF, EDGE_TX_FLAG_MTU_VERIFIED, ENDPOINT_OBSERVE_PACKET_LEN,
    FLEX_ALGO_PACKET_LEN, LSA_CAP_FLEX_ALGO, LSA_CAP_MULTI_TRANSPORT, LSA_CAP_V3_READY,
    LSA_CAP_WG_NAT, LSA_FLAG_IFACE_DOWN, LSA_FLAG_LINK_DOWN, LSA_FLAG_MTU_VERIFIED,
    MAX_EDGE_ATTR_ENTRIES, MAX_EDGE_TRANSPORT_ENTRIES, MAX_LSA_ENTRIES, MAX_SRLG_PER_EDGE,
    PROBE_FLAG_PIN_REQ, PROBE_PACKET_LEN, PROTOCOL_VERSION, PUNCH_COORD_PACKET_LEN,
};
pub use wire_v3::{
    decode_v3_legacy_payload, decrement_v3_ttl_in_place, encode_v3_flooded_frame,
    encode_v3_p2p_frame, is_v3_flooded_type, parse_v3_header, v3_trailer_len,
    verify_v3_flooded_frame, verify_v3_flooded_frame_from_peer, verify_v3_p2p_frame,
    verify_v3_p2p_frame_keys, wrap_v2_wire_as_v3_flooded, wrap_v2_wire_as_v3_p2p, PairMacCounters,
    PairMacKeyKind, V3FloodVerifyResult, V3Header, CAP16_ADAPTIVE_PROBE, CAP16_DYN_FLOOD,
    CAP16_END_DX2, CAP16_FAD_SEMANTICS_2, CAP16_FLEX_ALGO, CAP16_MULTI_CONTAINER,
    CAP16_MULTI_TRANSPORT, CAP16_UA_ADVERT, CAP16_V3, CAP16_WG_NAT, PROTOCOL_VERSION_V3,
    V3_HEADER_LEN, V3_MAC_LEN, V3_SIG_LEN,
};

/// Deterministic zero-clock SplitMix64 mixer shared across relay ranking, confirm jitter (H13),
/// and pre-flight origination simulation.
#[inline]
pub const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}
