//! Transitional re-export shim (D-71 срез 1, п.1(б)): the canonical
//! UDP datagram machine now lives in `aeris_rips::udp_transport`
//! (migrated 1:1 from this module — no semantic change: full-cone
//! key, 1024/flow + NIC caps, drain-first closeAll, idle sweep on
//! injected clocks). Consumers keep the historical `crate::udp_flow`
//! paths; срез 2 rewires the dispatch seam (the `UdpTerminator`
//! owns the transport) and REMOVES this shim.

pub use aeris_rips::udp_transport::{
    DequeueOutcome, EnqueueOutcome, NIC_DATAGRAM_CAP, UDP_FLOW_IDLE_HORIZON_NS,
    UDP_FLOW_QUEUE_CAPACITY, UdpAddr, UdpDatagram, UdpFlowKey, UdpFlowRegistry, UdpFlowStats,
};
