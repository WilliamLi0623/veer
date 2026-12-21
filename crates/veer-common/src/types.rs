use serde::{Deserialize, Serialize};
use std::fmt;

/// Reserved uSID /16 node range (sourced from `crate::sid_space`).
/// 0x0001..=0xCFFF are valid NodeIDs; 0xD000..=0xFFFF are reserved for local functions.
pub const MIN_NODE_ID: u16 = crate::sid_space::NODE_ID_MIN;
pub const MAX_NODE_ID: u16 = crate::sid_space::NODE_ID_MAX;

/// Valid per-adjacency transport ID range (`1` = legacy primary/reference, `2..=4` = extra transports).
pub const PRIMARY_TRANSPORT_ID: u8 = 1;
pub const MAX_TRANSPORT_ID: u8 = 4;
pub const MAX_TRANSPORTS_PER_ADJ: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct TransportId(u8);

impl TransportId {
    pub const PRIMARY: Self = Self(PRIMARY_TRANSPORT_ID);

    pub fn new(id: u8) -> Result<Self, String> {
        if (PRIMARY_TRANSPORT_ID..=MAX_TRANSPORT_ID).contains(&id) {
            Ok(Self(id))
        } else {
            Err(format!(
                "invalid TransportId {id}: must be in {PRIMARY_TRANSPORT_ID}..={MAX_TRANSPORT_ID}"
            ))
        }
    }

    pub const fn get(self) -> u8 {
        self.0
    }

    pub const fn is_primary(self) -> bool {
        self.0 == PRIMARY_TRANSPORT_ID
    }
}

impl Default for TransportId {
    fn default() -> Self {
        Self::PRIMARY
    }
}

impl TryFrom<u8> for TransportId {
    type Error = String;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<TransportId> for u8 {
    fn from(id: TransportId) -> Self {
        id.0
    }
}

impl fmt::Display for TransportId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct NodeId(u16);

impl NodeId {
    pub fn new(id: u16) -> Result<Self, String> {
        if (MIN_NODE_ID..=MAX_NODE_ID).contains(&id) {
            Ok(Self(id))
        } else {
            Err(format!(
                "invalid NodeId 0x{id:04x}: must be in 0x{MIN_NODE_ID:04x}..=0x{MAX_NODE_ID:04x}"
            ))
        }
    }

    pub const fn get(self) -> u16 {
        self.0
    }
}

impl TryFrom<u16> for NodeId {
    type Error = String;
    fn try_from(value: u16) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<NodeId> for u16 {
    fn from(id: NodeId) -> Self {
        id.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Color(pub u8);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EdgeKey {
    pub src: NodeId,
    pub dst: NodeId,
}

impl EdgeKey {
    pub const fn new(src: NodeId, dst: NodeId) -> Self {
        Self { src, dst }
    }
}

impl fmt::Display for EdgeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}->{}", self.src, self.dst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_id_range_enforced() {
        assert!(NodeId::new(0).is_err());
        assert!(NodeId::new(0x0001).is_ok());
        assert!(NodeId::new(0xCFFF).is_ok());
        assert!(NodeId::new(0xD000).is_err());
        assert!(NodeId::new(0xD010).is_err());
        assert!(NodeId::new(0xFFFF).is_err());
    }
}
