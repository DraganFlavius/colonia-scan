//! Which network addresses the scanner may connect to.
//!
//! # The gap this closes
//! "In scope" is decided by **name**: a [`crate::scope::ScopeToken`] lists
//! `*.example.com`, and `assert_in_scope` compares strings. It says nothing
//! about the address that name resolves to. Whoever controls DNS for an
//! in-scope name (or a hostile target that rebinds it) can make it resolve to
//! `127.0.0.1`, an RFC 1918 host, or a cloud metadata endpoint such as
//! `169.254.169.254`, and the scanner, which runs inside the operator's own
//! network or cloud account, would then probe it. This is server-side request
//! forgery with the scanner as the confused deputy, and a metadata hit would
//! put cloud credentials into evidence.
//!
//! # The policy
//! Every address is placed in one of three classes by [`classify`]:
//!
//! | Class      | Examples                                              | [`AddressPolicy::PublicOnly`] | [`AddressPolicy::AllowPrivate`] |
//! |------------|-------------------------------------------------------|------|------|
//! | `Public`   | globally routable unicast                             | allowed | allowed |
//! | `Internal` | loopback, RFC 1918, shared (RFC 6598), unique-local   | **refused** | allowed |
//! | `Blocked`  | link-local, cloud metadata, unspecified, multicast, broadcast, reserved, documentation, benchmarking, deprecated or transitional forms | **refused** | **refused** |
//!
//! `PublicOnly` is the default everywhere: a [`crate::scope::ScopeToken`]
//! nobody configured gets it, so forgetting to choose a policy fails closed.
//! `AllowPrivate` is an operator decision made at run time (the CLI flag
//! `--allow-private-targets`); it is deliberately **not** part of the signed
//! token, because the party that issues a token is not the party who decides
//! what the scanner's machine may reach, and a token file must never be able
//! to grant itself access to the operator's internal network.
//!
//! `Blocked` is not relaxable on purpose. Nobody legitimately scans a cloud
//! metadata service with this tool, and link-local space is where those
//! services live.
//!
//! # Embedded IPv4
//! IPv6 has several forms that carry an IPv4 address: IPv4-mapped
//! (`::ffff:a.b.c.d`), NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`). Each is
//! classified by the IPv4 address inside it, so `::ffff:169.254.169.254` is as
//! blocked as `169.254.169.254`. The deprecated IPv4-compatible form
//! (`::a.b.c.d`) and Teredo are blocked outright.
//!
//! # What this module does not do
//! It decides; it does not connect. The call sites that enforce it are listed
//! in `docs/THREAT_MODEL.md` (T-13) together with what remains outside its
//! reach (an external tool that resolves names itself, a proxy).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// What the scanner may connect to. See the module docs for the three classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AddressPolicy {
    /// Globally routable addresses only. The default.
    #[default]
    PublicOnly,
    /// Also loopback, private, shared and unique-local addresses. Blocked
    /// ranges (link-local, cloud metadata, ...) stay refused.
    AllowPrivate,
}

/// The class of an address under the policy. See the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressClass {
    /// Globally routable unicast.
    Public,
    /// Reachable only inside a network: allowed by
    /// [`AddressPolicy::AllowPrivate`] and nothing else.
    Internal(&'static str),
    /// Never a scan target.
    Blocked(&'static str),
}

/// An address the policy refuses, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressRefused {
    /// The refused address.
    pub ip: IpAddr,
    /// Human-readable range name, such as `"loopback"`.
    pub reason: &'static str,
    /// `true` when `--allow-private-targets` would permit it.
    pub relaxable: bool,
}

impl fmt::Display for AddressRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.relaxable {
            write!(
                f,
                "address policy: {} is a {} address; scanning internal ranges needs the \
                 explicit --allow-private-targets opt-in",
                self.ip, self.reason
            )
        } else {
            write!(
                f,
                "address policy: {} ({}) is never a permitted scan target, with or without \
                 --allow-private-targets",
                self.ip, self.reason
            )
        }
    }
}

impl std::error::Error for AddressRefused {}

impl AddressPolicy {
    /// `Ok` when the policy lets the scanner connect to `ip`.
    pub fn check(self, ip: IpAddr) -> Result<(), AddressRefused> {
        match (classify(ip), self) {
            (AddressClass::Public, _) => Ok(()),
            (AddressClass::Internal(_), Self::AllowPrivate) => Ok(()),
            (AddressClass::Internal(reason), Self::PublicOnly) => Err(AddressRefused {
                ip,
                reason,
                relaxable: true,
            }),
            (AddressClass::Blocked(reason), _) => Err(AddressRefused {
                ip,
                reason,
                relaxable: false,
            }),
        }
    }

    /// `true` when the policy lets the scanner connect to `ip`.
    pub fn permits(self, ip: IpAddr) -> bool {
        self.check(ip).is_ok()
    }

    /// Splits resolved addresses into those the policy permits and those it
    /// refuses, keeping the resolver's order.
    pub fn partition<I>(self, ips: I) -> (Vec<IpAddr>, Vec<AddressRefused>)
    where
        I: IntoIterator<Item = IpAddr>,
    {
        let mut permitted = Vec::new();
        let mut refused = Vec::new();
        for ip in ips {
            match self.check(ip) {
                Ok(()) => permitted.push(ip),
                Err(why) => refused.push(why),
            }
        }
        (permitted, refused)
    }

    /// The addresses of a resolved name that this policy lets the scanner
    /// dial, in resolver order.
    ///
    /// A name can resolve to several addresses of which only some are
    /// permitted (a public one next to a private one, for instance). The
    /// refused ones are dropped and the rest returned, so the connection can
    /// only ever go to a permitted address. If **every** address is refused
    /// the first refusal is returned as the error, so the caller can say why
    /// nothing was dialed instead of reporting a closed port. An empty input
    /// gives an empty output: "no addresses" is the lookup's failure to
    /// report, not a policy decision.
    pub fn filter_resolved<I>(self, ips: I) -> Result<Vec<IpAddr>, AddressRefused>
    where
        I: IntoIterator<Item = IpAddr>,
    {
        let (permitted, mut refused) = self.partition(ips);
        if permitted.is_empty() && !refused.is_empty() {
            return Err(refused.swap_remove(0));
        }
        Ok(permitted)
    }

    /// One line for logs and `--help`: what this policy lets through.
    pub fn describe(self) -> &'static str {
        match self {
            Self::PublicOnly => "public addresses only",
            Self::AllowPrivate => {
                "public, loopback, private, shared and unique-local addresses \
                 (link-local, cloud metadata, multicast and reserved ranges stay blocked)"
            }
        }
    }
}

/// Addresses that are internal-only but also host a cloud metadata service,
/// so they are blocked even though their range alone would be `Internal`.
const METADATA_V4: [Ipv4Addr; 4] = [
    Ipv4Addr::new(169, 254, 169, 254), // AWS, GCP, Azure, OpenStack, DigitalOcean, ...
    Ipv4Addr::new(168, 63, 129, 16),   // Azure WireServer (a public-looking address)
    Ipv4Addr::new(100, 100, 100, 200), // Alibaba Cloud (inside 100.64.0.0/10)
    Ipv4Addr::new(192, 0, 0, 192),     // Oracle Cloud (inside 192.0.0.0/24)
];
/// AWS IPv6 metadata endpoint, `fd00:ec2::254` (inside `fc00::/7`).
const METADATA_AWS_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// Classifies one address. Total: every address gets exactly one class, and
/// anything not positively known to be globally routable is not `Public`.
pub fn classify(ip: IpAddr) -> AddressClass {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(ip: Ipv4Addr) -> AddressClass {
    use AddressClass::{Blocked, Internal, Public};
    if METADATA_V4.contains(&ip) {
        return Blocked("cloud metadata endpoint");
    }
    let [a, b, c, _] = ip.octets();
    match (a, b, c) {
        (0, _, _) => Blocked("unspecified (this network)"),
        (10, _, _) => Internal("private (RFC 1918)"),
        (100, 64..=127, _) => Internal("shared address space (RFC 6598)"),
        (127, _, _) => Internal("loopback"),
        (169, 254, _) => Blocked("link-local"),
        (172, 16..=31, _) => Internal("private (RFC 1918)"),
        (192, 0, 0) => Blocked("IETF protocol assignment"),
        (192, 0, 2) => Blocked("documentation (TEST-NET-1)"),
        (192, 88, 99) => Blocked("6to4 relay anycast (deprecated)"),
        (192, 168, _) => Internal("private (RFC 1918)"),
        (198, 18..=19, _) => Blocked("benchmarking"),
        (198, 51, 100) => Blocked("documentation (TEST-NET-2)"),
        (203, 0, 113) => Blocked("documentation (TEST-NET-3)"),
        (224..=239, _, _) => Blocked("multicast"),
        (240..=255, _, _) => Blocked("reserved or broadcast"),
        _ => Public,
    }
}

fn classify_v6(ip: Ipv6Addr) -> AddressClass {
    use AddressClass::{Blocked, Internal, Public};

    if let Some(v4) = ip.to_ipv4_mapped() {
        return classify_v4(v4);
    }
    if ip == METADATA_AWS_V6 {
        return Blocked("cloud metadata endpoint");
    }
    let s = ip.segments();
    // The first 96 bits are all zero: `::` (unspecified), `::1` (loopback)
    // and the deprecated IPv4-compatible `::a.b.c.d`.
    if s[..6] == [0; 6] {
        return match (s[6], s[7]) {
            (0, 0) => Blocked("unspecified"),
            (0, 1) => Internal("loopback"),
            _ => Blocked("IPv4-compatible (deprecated)"),
        };
    }
    // NAT64 (RFC 6052): the IPv4 address is the last 32 bits.
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0; 4] {
        return classify_v4(embedded_v4(s[6], s[7]));
    }
    // 6to4 (RFC 3056): the IPv4 address is bits 16..48.
    if s[0] == 0x2002 {
        return classify_v4(embedded_v4(s[1], s[2]));
    }
    // Local-use NAT64 (RFC 8215).
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001 {
        return Blocked("local-use NAT64");
    }
    // Discard-only (RFC 6666).
    if s[0] == 0x0100 && s[1..4] == [0; 3] {
        return Blocked("discard-only");
    }
    // IETF protocol assignments `2001::/23`, which includes Teredo `2001::/32`.
    if s[0] == 0x2001 && s[1] < 0x0200 {
        return Blocked("IETF protocol assignment (includes Teredo)");
    }
    // Documentation: `2001:db8::/32` and `3fff::/20`.
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return Blocked("documentation");
    }
    if s[0] == 0x3fff && s[1] <= 0x0fff {
        return Blocked("documentation");
    }
    // Unique-local `fc00::/7`.
    if s[0] & 0xfe00 == 0xfc00 {
        return Internal("unique-local (RFC 4193)");
    }
    // Link-local `fe80::/10`, deprecated site-local `fec0::/10`.
    if s[0] & 0xffc0 == 0xfe80 {
        return Blocked("link-local");
    }
    if s[0] & 0xffc0 == 0xfec0 {
        return Blocked("site-local (deprecated)");
    }
    // Multicast `ff00::/8`.
    if s[0] & 0xff00 == 0xff00 {
        return Blocked("multicast");
    }
    // Only `2000::/3` is global unicast; everything else is not a target.
    if s[0] & 0xe000 == 0x2000 {
        Public
    } else {
        Blocked("not global unicast")
    }
}

fn embedded_v4(high: u16, low: u16) -> Ipv4Addr {
    let [a, b] = high.to_be_bytes();
    let [c, d] = low.to_be_bytes();
    Ipv4Addr::new(a, b, c, d)
}

/// How a scope-token host string reads when it is an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostForm {
    /// A DNS name. Its address is decided when it is resolved.
    Name,
    /// A canonical dotted-decimal IPv4 address.
    Ipv4(Ipv4Addr),
    /// Looks numeric but is not canonical dotted decimal (`2130706433`,
    /// `0x7f.1`, `010.0.0.1`). URL parsers read these as IPv4 addresses, so
    /// treating them as names would let an address skip every check that
    /// applies to addresses.
    AmbiguousNumeric,
}

/// Classifies a bare host (no port, no trailing dot) as a name or an address.
///
/// The test follows the WHATWG URL rule for "ends in a number": a host whose
/// last label is all decimal digits, or `0x` plus hex digits, is parsed as an
/// IPv4 address by URL libraries, whatever its other labels look like.
pub fn host_form(host: &str) -> HostForm {
    if let Ok(v4) = Ipv4Addr::from_str(host) {
        return HostForm::Ipv4(v4);
    }
    let last = host.rsplit('.').next().unwrap_or(host);
    let all_digits = !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit());
    let hex = last
        .strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_hexdigit()));
    if all_digits || hex {
        HostForm::AmbiguousNumeric
    } else {
        HostForm::Name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse().expect("valid IPv6"))
    }

    fn class_of(ip: IpAddr) -> &'static str {
        match classify(ip) {
            AddressClass::Public => "public",
            AddressClass::Internal(_) => "internal",
            AddressClass::Blocked(_) => "blocked",
        }
    }

    #[test]
    fn the_default_policy_is_public_only() {
        assert_eq!(AddressPolicy::default(), AddressPolicy::PublicOnly);
    }

    #[test]
    fn ipv4_ranges_sit_in_the_class_their_boundaries_say() {
        // (first address, last address, class). Both ends of every range are
        // tested, plus the address just outside it, so an off-by-one in a
        // prefix length fails here.
        type Octets = (u8, u8, u8, u8);
        let ranges: &[(Octets, Octets, &str)] = &[
            ((0, 0, 0, 0), (0, 255, 255, 255), "blocked"),
            ((10, 0, 0, 0), (10, 255, 255, 255), "internal"),
            ((100, 64, 0, 0), (100, 127, 255, 255), "internal"),
            ((127, 0, 0, 0), (127, 255, 255, 255), "internal"),
            ((169, 254, 0, 0), (169, 254, 255, 255), "blocked"),
            ((172, 16, 0, 0), (172, 31, 255, 255), "internal"),
            ((192, 0, 0, 0), (192, 0, 0, 255), "blocked"),
            ((192, 0, 2, 0), (192, 0, 2, 255), "blocked"),
            ((192, 88, 99, 0), (192, 88, 99, 255), "blocked"),
            ((192, 168, 0, 0), (192, 168, 255, 255), "internal"),
            ((198, 18, 0, 0), (198, 19, 255, 255), "blocked"),
            ((198, 51, 100, 0), (198, 51, 100, 255), "blocked"),
            ((203, 0, 113, 0), (203, 0, 113, 255), "blocked"),
            ((224, 0, 0, 0), (239, 255, 255, 255), "blocked"),
            ((240, 0, 0, 0), (255, 255, 255, 255), "blocked"),
        ];
        for &((a, b, c, d), (e, f, g, h), want) in ranges {
            assert_eq!(class_of(v4(a, b, c, d)), want, "{a}.{b}.{c}.{d}");
            assert_eq!(class_of(v4(e, f, g, h)), want, "{e}.{f}.{g}.{h}");
        }
        // The address just outside each range is public.
        let outside = [
            (1, 0, 0, 0),
            (9, 255, 255, 255),
            (11, 0, 0, 0),
            (100, 63, 255, 255),
            (100, 128, 0, 0),
            (126, 255, 255, 255),
            (128, 0, 0, 0),
            (169, 253, 255, 255),
            (169, 255, 0, 0),
            (172, 15, 255, 255),
            (172, 32, 0, 0),
            (192, 0, 1, 0),
            (192, 0, 3, 0),
            (192, 88, 98, 255),
            (192, 88, 100, 0),
            (192, 167, 255, 255),
            (192, 169, 0, 0),
            (198, 17, 255, 255),
            (198, 20, 0, 0),
            (198, 51, 99, 255),
            (198, 51, 101, 0),
            (203, 0, 112, 255),
            (203, 0, 114, 0),
            (223, 255, 255, 255),
            (8, 8, 8, 8),
            (93, 184, 216, 34),
        ];
        for (a, b, c, d) in outside {
            assert_eq!(class_of(v4(a, b, c, d)), "public", "{a}.{b}.{c}.{d}");
        }
    }

    #[test]
    fn cloud_metadata_endpoints_are_blocked_even_inside_a_relaxable_range() {
        // 100.100.100.200 is inside 100.64.0.0/10 (relaxable) and 192.0.0.192
        // inside 192.0.0.0/24; 168.63.129.16 looks public. All stay blocked.
        for ip in [
            v4(169, 254, 169, 254),
            v4(168, 63, 129, 16),
            v4(100, 100, 100, 200),
            v4(192, 0, 0, 192),
            v6("fd00:ec2::254"),
            v6("::ffff:169.254.169.254"),
        ] {
            assert_eq!(
                classify(ip),
                AddressClass::Blocked("cloud metadata endpoint"),
                "{ip}"
            );
            assert!(!AddressPolicy::AllowPrivate.permits(ip), "{ip}");
            assert!(!AddressPolicy::PublicOnly.permits(ip), "{ip}");
        }
        // Neighbours of the metadata addresses are not metadata endpoints.
        assert_eq!(class_of(v4(100, 100, 100, 201)), "internal");
        assert_eq!(class_of(v4(168, 63, 129, 17)), "public");
        assert_eq!(class_of(v6("fd00:ec2::255")), "internal");
    }

    #[test]
    fn ipv6_classes() {
        let cases = [
            ("::", "blocked"),
            ("::1", "internal"),
            ("::2", "blocked"),                // IPv4-compatible (deprecated)
            ("::7f00:1", "blocked"),           // ::127.0.0.1, IPv4-compatible
            ("::ffff:127.0.0.1", "internal"),  // mapped loopback
            ("::ffff:10.1.2.3", "internal"),   // mapped RFC 1918
            ("::ffff:8.8.8.8", "public"),      // mapped public
            ("64:ff9b::7f00:1", "internal"),   // NAT64 of 127.0.0.1
            ("64:ff9b::a9fe:a9fe", "blocked"), // NAT64 of 169.254.169.254
            ("64:ff9b::808:808", "public"),    // NAT64 of 8.8.8.8
            ("64:ff9b:1::1", "blocked"),       // local-use NAT64
            ("100::1", "blocked"),             // discard-only
            ("2001::1", "blocked"),            // Teredo / IETF assignments
            ("2001:1ff:ffff::1", "blocked"),   // last /32 of 2001::/23
            ("2001:200::1", "public"),         // first address past 2001::/23
            ("2001:db8::1", "blocked"),        // documentation
            ("3fff::1", "blocked"),            // documentation
            ("3fff:fff:ffff::1", "blocked"),   // last of 3fff::/20
            ("3fff:1000::1", "public"),        // first past 3fff::/20
            ("2002:7f00:1::1", "internal"),    // 6to4 of 127.0.0.1
            ("2002:a9fe:a9fe::1", "blocked"),  // 6to4 of 169.254.169.254
            ("2002:0808:0808::1", "public"),   // 6to4 of 8.8.8.8
            ("fc00::1", "internal"),           // unique-local
            ("fdff:ffff::1", "internal"),      // last of fc00::/7
            ("fe00::1", "blocked"),            // not global unicast
            ("fe80::1", "blocked"),            // link-local
            ("febf::1", "blocked"),            // last of fe80::/10
            ("fec0::1", "blocked"),            // site-local (deprecated)
            ("ff02::1", "blocked"),            // multicast
            ("4000::1", "blocked"),            // outside 2000::/3
            ("1fff::1", "blocked"),            // just below 2000::/3
            ("2000::1", "public"),
            ("2606:4700:4700::1111", "public"),
            ("3fff:ffff::1", "public"), // past the 3fff::/20 documentation block
        ];
        for (text, want) in cases {
            assert_eq!(class_of(v6(text)), want, "{text}");
        }
    }

    #[test]
    fn policy_matrix() {
        let public = v4(8, 8, 8, 8);
        let loopback = v4(127, 0, 0, 1);
        let private = v4(10, 0, 0, 5);
        let link_local = v4(169, 254, 1, 1);
        assert!(AddressPolicy::PublicOnly.permits(public));
        assert!(!AddressPolicy::PublicOnly.permits(loopback));
        assert!(!AddressPolicy::PublicOnly.permits(private));
        assert!(!AddressPolicy::PublicOnly.permits(link_local));
        assert!(AddressPolicy::AllowPrivate.permits(public));
        assert!(AddressPolicy::AllowPrivate.permits(loopback));
        assert!(AddressPolicy::AllowPrivate.permits(private));
        assert!(!AddressPolicy::AllowPrivate.permits(link_local));
    }

    #[test]
    fn refusals_say_whether_the_opt_in_would_help() {
        let internal = AddressPolicy::PublicOnly
            .check(v4(10, 0, 0, 5))
            .expect_err("private is refused by default");
        assert!(internal.relaxable);
        assert!(internal.to_string().contains("--allow-private-targets"));

        let blocked = AddressPolicy::AllowPrivate
            .check(v4(169, 254, 169, 254))
            .expect_err("metadata is never permitted");
        assert!(!blocked.relaxable);
        assert!(
            blocked
                .to_string()
                .contains("never a permitted scan target")
        );
    }

    #[test]
    fn partition_keeps_order_and_separates_refusals() {
        let ips = [v4(8, 8, 8, 8), v4(10, 0, 0, 1), v4(1, 1, 1, 1)];
        let (ok, refused) = AddressPolicy::PublicOnly.partition(ips);
        assert_eq!(ok, vec![v4(8, 8, 8, 8), v4(1, 1, 1, 1)]);
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].ip, v4(10, 0, 0, 1));
    }

    #[test]
    fn filter_resolved_drops_refused_addresses_but_fails_when_none_is_left() {
        let mixed = [v4(10, 0, 0, 1), v4(8, 8, 8, 8), v4(127, 0, 0, 1)];
        assert_eq!(
            AddressPolicy::PublicOnly.filter_resolved(mixed),
            Ok(vec![v4(8, 8, 8, 8)])
        );
        assert_eq!(
            AddressPolicy::AllowPrivate.filter_resolved(mixed),
            Ok(mixed.to_vec())
        );

        let only_internal = [v4(10, 0, 0, 1), v4(127, 0, 0, 1)];
        let refusal = AddressPolicy::PublicOnly
            .filter_resolved(only_internal)
            .expect_err("nothing permitted");
        assert_eq!(refusal.ip, v4(10, 0, 0, 1), "the first refusal is reported");

        let metadata = [v4(169, 254, 169, 254)];
        assert!(
            AddressPolicy::AllowPrivate
                .filter_resolved(metadata)
                .is_err()
        );

        assert_eq!(
            AddressPolicy::PublicOnly.filter_resolved([]),
            Ok(Vec::new())
        );
    }

    #[test]
    fn host_forms() {
        assert_eq!(host_form("example.com"), HostForm::Name);
        assert_eq!(host_form("a-b.example.com"), HostForm::Name);
        assert_eq!(host_form("localhost"), HostForm::Name);
        assert_eq!(host_form("127.0.0.1"), HostForm::Ipv4(Ipv4Addr::LOCALHOST));
        assert_eq!(
            host_form("169.254.169.254"),
            HostForm::Ipv4(Ipv4Addr::new(169, 254, 169, 254))
        );
        // Names that merely contain digits or look like an address as a prefix.
        assert_eq!(host_form("1.2.3.4.example.com"), HostForm::Name);
        assert_eq!(host_form("0x7f.example.com"), HostForm::Name);
        assert_eq!(host_form("127.0.0.1.nip.io"), HostForm::Name);
        // Forms a URL parser reads as an IPv4 address.
        for odd in [
            "2130706433",
            "0x7f000001",
            "0X7F.1",
            "017700000001",
            "010.0.0.1",
            "127.1",
            "1.2.3",
            "a.b.0x1",
            "example.123",
            "0x",
        ] {
            let form = host_form(odd);
            assert!(
                matches!(form, HostForm::AmbiguousNumeric),
                "{odd} gave {form:?}"
            );
        }
    }

    mod properties {
        use super::*;
        use proptest::prelude::*;

        fn reference_v4(ip: Ipv4Addr) -> &'static str {
            let n = u32::from(ip);
            let in_range = |first: u32, last: u32| (first..=last).contains(&n);
            let ip4 = |a: u8, b: u8, c: u8, d: u8| u32::from(Ipv4Addr::new(a, b, c, d));
            let metadata = [
                ip4(169, 254, 169, 254),
                ip4(168, 63, 129, 16),
                ip4(100, 100, 100, 200),
                ip4(192, 0, 0, 192),
            ];
            if metadata.contains(&n)
                || in_range(ip4(0, 0, 0, 0), ip4(0, 255, 255, 255))
                || in_range(ip4(169, 254, 0, 0), ip4(169, 254, 255, 255))
                || in_range(ip4(192, 0, 0, 0), ip4(192, 0, 0, 255))
                || in_range(ip4(192, 0, 2, 0), ip4(192, 0, 2, 255))
                || in_range(ip4(192, 88, 99, 0), ip4(192, 88, 99, 255))
                || in_range(ip4(198, 18, 0, 0), ip4(198, 19, 255, 255))
                || in_range(ip4(198, 51, 100, 0), ip4(198, 51, 100, 255))
                || in_range(ip4(203, 0, 113, 0), ip4(203, 0, 113, 255))
                || in_range(ip4(224, 0, 0, 0), ip4(255, 255, 255, 255))
            {
                "blocked"
            } else if in_range(ip4(10, 0, 0, 0), ip4(10, 255, 255, 255))
                || in_range(ip4(100, 64, 0, 0), ip4(100, 127, 255, 255))
                || in_range(ip4(127, 0, 0, 0), ip4(127, 255, 255, 255))
                || in_range(ip4(172, 16, 0, 0), ip4(172, 31, 255, 255))
                || in_range(ip4(192, 168, 0, 0), ip4(192, 168, 255, 255))
            {
                "internal"
            } else {
                "public"
            }
        }

        proptest! {
            /// The table in `classify_v4` agrees with an independent
            /// range-arithmetic reference for every IPv4 address.
            #[test]
            fn v4_matches_the_reference(n in any::<u32>()) {
                let ip = Ipv4Addr::from(n);
                prop_assert_eq!(class_of(IpAddr::V4(ip)), reference_v4(ip));
            }

            /// An IPv4 address wrapped as IPv4-mapped, NAT64 or 6to4 gets
            /// the class of the IPv4 address inside it, so no embedding can
            /// be used to dodge a range.
            #[test]
            fn embedded_v4_keeps_its_class(n in any::<u32>()) {
                let v4 = Ipv4Addr::from(n);
                let want = class_of(IpAddr::V4(v4));
                let [a, b, c, d] = v4.octets();
                let hi = u16::from_be_bytes([a, b]);
                let lo = u16::from_be_bytes([c, d]);
                let mapped = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, hi, lo);
                let nat64 = Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, hi, lo);
                let six_to_four = Ipv6Addr::new(0x2002, hi, lo, 0, 0, 0, 0, 1);
                prop_assert_eq!(class_of(IpAddr::V6(mapped)), want);
                prop_assert_eq!(class_of(IpAddr::V6(nat64)), want);
                prop_assert_eq!(class_of(IpAddr::V6(six_to_four)), want);
            }

            /// `Blocked` is never relaxable and `Public` is always allowed,
            /// for any address at all.
            #[test]
            fn only_internal_addresses_depend_on_the_policy(bits in any::<u128>()) {
                let ip = IpAddr::V6(Ipv6Addr::from(bits));
                let strict = AddressPolicy::PublicOnly.permits(ip);
                let relaxed = AddressPolicy::AllowPrivate.permits(ip);
                match classify(ip) {
                    AddressClass::Public => prop_assert!(strict && relaxed),
                    AddressClass::Internal(_) => prop_assert!(!strict && relaxed),
                    AddressClass::Blocked(_) => prop_assert!(!strict && !relaxed),
                }
            }

            /// A canonical dotted quad is always an address, never a name, and
            /// the address read back is the one written.
            #[test]
            fn dotted_quads_are_addresses(n in any::<u32>()) {
                let ip = Ipv4Addr::from(n);
                prop_assert_eq!(host_form(&ip.to_string()), HostForm::Ipv4(ip));
            }

            /// A host that ends in a letter label is a name, whatever else it
            /// contains.
            #[test]
            fn hosts_ending_in_a_letter_label_are_names(
                prefix in "([0-9a-z]{1,8}\\.){0,3}",
                tld in "[a-z]{2,6}",
            ) {
                let host = format!("{prefix}{tld}");
                prop_assert_eq!(host_form(&host), HostForm::Name);
            }
        }
    }
}
