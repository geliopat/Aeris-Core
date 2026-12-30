use std::net::IpAddr;

/// Transport protocol of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    Tcp,
    Udp,
}

/// Connection metadata consumed by rule matchers.
///
/// Field semantics mirror the reference metadata (`Host`, `SrcIP`,
/// `SrcPort`, `DstIP`, `DstPort`, `Process`, `ProcessPath`): absent fields
/// simply disable the matchers that need them. `src_port` is data for the
/// integration layer's process lookup (срез 12-26, паритет-фикс D1 30.12:
/// the reference `FindProcessName(network, SrcIP, SrcPort)` keys on the
/// source port); the `SRC-PORT` MATCHER stays deferred (`DEFERRED_
/// REFERENCE_TYPES`) — the field never feeds a rule match by itself. The domain is stored as given; the domain
/// matchers lowercase it at match time (reference parity:
/// `strings.ToLower(metadata.RuleHost())`). The reference additionally
/// prefers a sniffed host (`SniffHost`) over `Host`; Aeris models the
/// connection host only.
///
/// `dst_ip` may be written by the resolution hook during a match pass (see
/// [`Metadata::set_dst_ip`]); every other field is read-only for matching.
///
/// Geo caches mirror the reference metadata (`SrcGeoIP`/`DstGeoIP` as
/// `[]string`, `SrcIPASN`/`DstIPASN` as `string`): the geoip caches are
/// `None` until a `GEOIP` rule queries them — the mmdb mode distinguishes
/// "never queried" from "queried, empty result" (reference nil-check
/// parity), the geodata mode accumulates matched countries across rules.
/// The ASN strings record the last lookup result (`"<asn> <org>"`, written
/// even on a lookup miss); they are diagnostics, not match inputs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Metadata {
    network: Option<Network>,
    src_ip: Option<IpAddr>,
    src_port: Option<u16>,
    dst_ip: Option<IpAddr>,
    dst_port: Option<u16>,
    domain: Option<String>,
    process_name: Option<String>,
    process_path: Option<String>,
    src_geoip: Option<Vec<String>>,
    dst_geoip: Option<Vec<String>>,
    src_ip_asn: String,
    dst_ip_asn: String,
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

    /// Builder-style setter; consumes and returns self. The source port
    /// (срез 12-26, D1): the process-lookup key material — no matcher
    /// reads it (the `SRC-PORT` type stays deferred).
    pub fn with_src_port(mut self, port: u16) -> Self {
        self.src_port = Some(port);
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

    /// The source port (срез 12-26, D1 — the process-lookup key
    /// material; no matcher reads it).
    pub fn src_port(&self) -> Option<u16> {
        self.src_port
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

    /// Source geoip cache (reference `SrcGeoIP`); `None` until a `GEOIP`
    /// rule queries it.
    pub fn src_geoip(&self) -> Option<&[String]> {
        self.src_geoip.as_deref()
    }

    /// Destination geoip cache (reference `DstGeoIP`); `None` until a
    /// `GEOIP` rule queries it.
    pub fn dst_geoip(&self) -> Option<&[String]> {
        self.dst_geoip.as_deref()
    }

    /// Source ASN record (reference `SrcIPASN`: `"<asn> <org>"`).
    pub fn src_ip_asn(&self) -> &str {
        &self.src_ip_asn
    }

    /// Destination ASN record (reference `DstIPASN`: `"<asn> <org>"`).
    pub fn dst_ip_asn(&self) -> &str {
        &self.dst_ip_asn
    }

    /// Writes a resolved destination address during a match pass.
    ///
    /// Parity: the reference resolution helper stores the resolved address
    /// back into the metadata so later rules observe it within the same
    /// connection.
    pub fn set_dst_ip(&mut self, ip: IpAddr) {
        self.dst_ip = Some(ip);
    }

    /// Clears the destination address (срез 12-34, D-65 п.5 — паритет
    /// `replaceDomain`: `metadata.DstIP = netip.Addr{}` при
    /// `override-destination`). The IP matchers go dark for the rest of
    /// the match pass — the sniffed domain rules the routing.
    pub fn clear_dst_ip(&mut self) {
        self.dst_ip = None;
    }

    /// Reference parity (`metadata.DstGeoIP = codes`): the mmdb-mode GEOIP
    /// matcher stores the lookup result — including an empty one (the
    /// reference nil-check then short-circuits later rules).
    pub(crate) fn set_src_geoip(&mut self, codes: Vec<String>) {
        self.src_geoip = Some(codes);
    }

    /// Reference parity (`metadata.DstGeoIP = codes`).
    pub(crate) fn set_dst_geoip(&mut self, codes: Vec<String>) {
        self.dst_geoip = Some(codes);
    }

    /// Reference parity (`metadata.SrcGeoIP = append(..., country)`): the
    /// geodata-mode GEOIP matcher accumulates matched countries.
    pub(crate) fn append_src_geoip(&mut self, country: String) {
        self.src_geoip.get_or_insert_with(Vec::new).push(country);
    }

    /// Reference parity (`metadata.DstGeoIP = append(..., country)`).
    pub(crate) fn append_dst_geoip(&mut self, country: String) {
        self.dst_geoip.get_or_insert_with(Vec::new).push(country);
    }

    /// Reference parity (`metadata.SrcIPASN = asn + " " + aso`).
    pub(crate) fn set_src_ip_asn(&mut self, value: String) {
        self.src_ip_asn = value;
    }

    /// Reference parity (`metadata.DstIPASN = asn + " " + aso`).
    pub(crate) fn set_dst_ip_asn(&mut self, value: String) {
        self.dst_ip_asn = value;
    }

    /// Reference parity (`Metadata.SwapSrcDst`): swaps source and
    /// destination addresses, geoip caches and ASN records (the reference
    /// also swaps ports, which Aeris does not model). Engine-internal:
    /// `RULE-SET` `src` matching swaps for the duration of the provider
    /// match and restores after.
    pub(crate) fn swap_src_dst(&mut self) {
        std::mem::swap(&mut self.src_ip, &mut self.dst_ip);
        std::mem::swap(&mut self.src_geoip, &mut self.dst_geoip);
        std::mem::swap(&mut self.src_ip_asn, &mut self.dst_ip_asn);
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
            .with_src_port(51234)
            .with_dst_ip("93.184.216.34".parse().unwrap())
            .with_dst_port(443)
            .with_domain("example.org")
            .with_process_name("app.exe")
            .with_process_path(r"C:\Apps\app.exe");
        assert_eq!(md.network(), Some(Network::Tcp));
        assert_eq!(md.src_ip().unwrap().to_string(), "192.168.1.2");
        assert_eq!(md.src_port(), Some(51234));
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
        assert!(md.src_port().is_none());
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

    #[test]
    fn clear_dst_ip_blacks_the_ip_matchers() {
        // Срез 12-34 (D-65 п.5): паритет replaceDomain — адрес гаснет.
        let mut md = Metadata::new()
            .with_dst_ip("93.184.216.34".parse().unwrap())
            .with_domain("example.org");
        md.clear_dst_ip();
        assert!(md.dst_ip().is_none());
        assert_eq!(md.domain(), Some("example.org"), "домен НЕ страдает");
    }

    #[test]
    fn geo_caches_default_to_never_queried() {
        let md = Metadata::new();
        // Reference parity: nil until queried (distinct from an empty
        // queried result).
        assert!(md.src_geoip().is_none());
        assert!(md.dst_geoip().is_none());
        assert_eq!(md.src_ip_asn(), "");
        assert_eq!(md.dst_ip_asn(), "");
    }

    #[test]
    fn geo_cache_write_and_append() {
        let mut md = Metadata::new();
        md.set_dst_geoip(vec!["us".to_owned()]);
        md.append_dst_geoip("ca".to_owned());
        assert_eq!(
            md.dst_geoip(),
            Some(&["us".to_owned(), "ca".to_owned()][..])
        );
        // Append on a never-queried cache initialises it.
        md.append_src_geoip("de".to_owned());
        assert_eq!(md.src_geoip(), Some(&["de".to_owned()][..]));
        // An empty queried result stays Some (mmdb-mode nil-check parity).
        let mut md = Metadata::new();
        md.set_src_geoip(Vec::new());
        assert_eq!(md.src_geoip(), Some(&[][..]));
    }

    #[test]
    fn swap_covers_geo_fields() {
        let mut md = Metadata::new()
            .with_src_ip("1.1.1.1".parse().unwrap())
            .with_dst_ip("8.8.8.8".parse().unwrap());
        md.set_src_geoip(vec!["au".to_owned()]);
        md.set_dst_geoip(vec!["us".to_owned()]);
        md.set_src_ip_asn("13335 Cloudflare, Inc.".to_owned());
        md.set_dst_ip_asn("15169 Google LLC".to_owned());
        md.swap_src_dst();
        assert_eq!(md.src_ip().unwrap().to_string(), "8.8.8.8");
        assert_eq!(md.dst_ip().unwrap().to_string(), "1.1.1.1");
        assert_eq!(md.src_geoip(), Some(&["us".to_owned()][..]));
        assert_eq!(md.dst_geoip(), Some(&["au".to_owned()][..]));
        assert_eq!(md.src_ip_asn(), "15169 Google LLC");
        assert_eq!(md.dst_ip_asn(), "13335 Cloudflare, Inc.");
        // Swap is an involution.
        md.swap_src_dst();
        assert_eq!(md.src_geoip(), Some(&["au".to_owned()][..]));
    }
}
