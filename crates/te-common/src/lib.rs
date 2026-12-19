pub mod config;
pub mod types;
pub mod wire;

pub use config::{AdjConfig, ProbeConfig};
pub use types::{Color, EdgeKey, NodeId, MAX_NODE_ID, MIN_NODE_ID};
pub use wire::{
    decode_packet, encode_edge_lsa, encode_mtu_probe, encode_probe, encode_train, EdgeLsaEntry,
    EdgeLsaPacket, MtuProbePacket, MsgType, Packet, ProbePacket, TrainPacket, WireError,
    AUTH_TAG_LEN, MAX_LSA_ENTRIES, PROBE_PACKET_LEN, PROTOCOL_VERSION,
};
