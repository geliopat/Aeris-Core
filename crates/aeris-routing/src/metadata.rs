use std::net::IpAddr;

/// Transport protocol of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    Tcp,
    Udp,
}

/// Connection metadata consumed by rule matchers.
///
/// Field semantics mirror the reference metadata (`Host`, `SrcIP`, `DstIP`,
/// `DstPort`, `Process`, `ProcessPath`): absent fields simply disable the
/// matchers that need them. The domain is stored as given; the domain
/// matchers lowercase it at match time (reference parity:
/// `strings.ToLower(metadata.RuleHost())`). The reference additionally
/// prefers a sniffed host (`SniffHost`) over `Host`; Aeris models the
/// connection host only.
///
/// `dst_ip` may be written by the resolution hook during a match pass (see
/// [`Metadata::set_dst_ip`]); every other field is read-only for matching.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Metadata {
    network: Option<Network>,
    src_ip: Option<IpAddr>,
    dst_ip: Option<IpAddr>,
    dst_port: Option<u16>,
    domain: Option<String>,
    process_name: Option<String>,
    process_path: Option<String>,
}

impl Metadata {
    /// Empty metadata; no matcher that needs data can fire.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builder-style setter; consumes and returns self.
    pub fn with_network(mut self, network: Network) -> Self {
        self.network = Some(network);
        self
    }

    /// Builder-style setter; consumes and returns self.
    pub fn with_src_ip(mut self, ip: IpAddr) -> Self {
        self.src_ip = Some(ip);
        self
    }

    /// Builder-style setter; consumes and returns self.
    pub fn with_dst_ip(mut self, ip: IpAddr) -> Self {
        self.dst_ip = Some(ip);
        self
    }

    /// Builder-style setter; consumes and returns self.
    pub fn with_dst_port(mut self, port: u16) -> Self {
        self.dst_port = Some(port);
        self
    }

    /// Builder-style setter; consumes and returns self.
    pub fn with_domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = Some(domain.into());
        self
    }

    /// Builder-style setter; consumes and returns self.
    pub fn with_process_name(mut self, name: impl Into<String>) -> Self {
        self.process_name = Some(name.into());
        self
    }

    /// Builder-style setter; consumes and returns self.
    pub fn with_process_path(mut self, path: impl Into<String>) -> Self {
        self.process_path = Some(path.into());
        self
    }

    pub fn network(&self) -> Option<Network> {
        self.network
    }

    pub fn src_ip(&self) -> Option<IpAddr> {
        self.src_ip
    }

    pub fn dst_ip(&self) -> Option<IpAddr> {
        self.dst_ip
    }

    pub fn dst_port(&self) -> Option<u16> {
        self.dst_port
    }

    pub fn domain(&self) -> Option<&str> {
        self.domain.as_deref()
    }

    pub fn process_name(&self) -> Option<&str> {
        self.process_name.as_deref()
    }

    pub fn process_path(&self) -> Option<&str> {
        self.process_path.as_deref()
    }

    /// Writes a resolved destination address during a match pass.
    ///
    /// Parity: the reference resolution helper stores the resolved address
    /// back into the metadata so later rules observe it within the same
    /// connection.
    pub fn set_dst_ip(&mut self, ip: IpAddr) {
        self.dst_ip = Some(ip);
    }

    /// Reference parity (`Metadata.SwapSrcDst`): swaps source and
    /// destination addresses. Engine-internal: `RULE-SET` `src` matching
    /// swaps for the duration of the provider match and restores after.
    pub(crate) fn swap_src_dst(&mut self) {
        std::mem::swap(&mut self.src_ip, &mut self.dst_ip);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_and_accessors_round_trip() {
        let md = Metadata::new()
            .with_network(Network::Tcp)
            .with_src_ip("192.168.1.2".parse().unwrap())
            .with_dst_ip("93.184.216.34".parse().unwrap())
            .with_dst_port(443)
            .with_domain("example.org")
            .with_process_name("app.exe")
            .with_process_path(r"C:\Apps\app.exe");
        assert_eq!(md.network(), Some(Network::Tcp));
        assert_eq!(md.src_ip().unwrap().to_string(), "192.168.1.2");
        assert_eq!(md.dst_ip().unwrap().to_string(), "93.184.216.34");
        assert_eq!(md.dst_port(), Some(443));
        assert_eq!(md.domain(), Some("example.org"));
        assert_eq!(md.process_name(), Some("app.exe"));
        assert_eq!(md.process_path(), Some(r"C:\Apps\app.exe"));
    }

    #[test]
    fn empty_metadata_disables_everything() {
        let md = Metadata::new();
        assert!(md.network().is_none());
        assert!(md.src_ip().is_none());
        assert!(md.dst_ip().is_none());
        assert!(md.dst_port().is_none());
        assert!(md.domain().is_none());
        assert!(md.process_name().is_none());
        assert!(md.process_path().is_none());
    }

    #[test]
    fn set_dst_ip_overwrites() {
        let mut md = Metadata::new().with_dst_ip("127.0.0.1".parse().unwrap());
        md.set_dst_ip("::1".parse().unwrap());
        assert_eq!(md.dst_ip().unwrap().to_string(), "::1");
    }
}
