//! Unit tests for raggre.

use super::*;

// These shadow the glob import above so the file still compiles if the parent
// module's imports are ever reshuffled.
use clap::Parser;
use rand::RngExt;
use rand::SeedableRng;
use rand::rngs::StdRng;
use std::collections::BTreeSet;
use std::str::FromStr;

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

/// Parse and canonicalise an IPv4 netblock; panics on malformed input so tests
/// fail loudly on a typo rather than silently testing the wrong thing.
fn n4(s: &str) -> NetblockV4 {
    let nb: NetblockV4 = s.parse().unwrap_or_else(|_| panic!("bad IPv4 netblock in test: {}", s));
    NetblockV4::new(nb.network, nb.prefix_len)
}

/// Parse and canonicalise an IPv6 netblock.
fn n6(s: &str) -> NetblockV6 {
    let nb: NetblockV6 = s.parse().unwrap_or_else(|_| panic!("bad IPv6 netblock in test: {}", s));
    NetblockV6::new(nb.network, nb.prefix_len)
}

/// Parse an IPv4 netblock without masking host bits (raw `FromStr`).
fn raw4(s: &str) -> NetblockV4 {
    s.parse().unwrap_or_else(|_| panic!("bad raw IPv4 netblock in test: {}", s))
}

/// Parse an IPv6 netblock without masking host bits (raw `FromStr`).
fn raw6(s: &str) -> NetblockV6 {
    s.parse().unwrap_or_else(|_| panic!("bad raw IPv6 netblock in test: {}", s))
}

/// Build a canonicalised IPv4 netblock list.
fn l4(items: &[&str]) -> Vec<NetblockV4> {
    items.iter().map(|s| n4(s)).collect()
}

/// Build a canonicalised IPv6 netblock list.
fn l6(items: &[&str]) -> Vec<NetblockV6> {
    items.iter().map(|s| n6(s)).collect()
}

/// Render netblocks as CIDR strings for readable assertions.
fn strs<T: Aggregateable>(blocks: &[T]) -> Vec<String> {
    blocks.iter().map(|b| b.to_string()).collect()
}

/// Number of IPv4 addresses covered by a single netblock.
fn addr_count_v4(nb: &NetblockV4) -> u128 {
    1u128 << (32 - nb.prefix_len)
}

/// Number of IPv6 addresses covered by a single netblock (`None` for `/0` = 2^128).
fn addr_count_v6(nb: &NetblockV6) -> Option<u128> {
    if nb.prefix_len == 0 { None } else { Some(1u128 << (128 - nb.prefix_len)) }
}

/// Collect minimal IPv4 prefixes covering `start..=end`.
fn range_to_prefixes_v4(start: u32, end: u32) -> Vec<NetblockV4> {
    PrefixesV4::new(start, end).collect()
}

/// Collect minimal IPv6 prefixes covering `start..=end`.
fn range_to_prefixes_v6(start: u128, end: u128) -> Vec<NetblockV6> {
    PrefixesV6::new(start, end).collect()
}

/// Subtract `excludes` from `blocks` through the production `RangeSetBlaze` pipeline.
fn subtract_set<T: Aggregateable>(blocks: Vec<T>, excludes: &[T]) -> Vec<T> {
    if blocks.is_empty() || excludes.is_empty() {
        return blocks;
    }
    let main_set = build_range_set(blocks);
    let excl_set = build_range_set(excludes.iter().copied());
    sorted_ranges_to_netblocks(subtract_range_sets(main_set, excl_set).into_ranges())
}

/// Intersect `a` and `b` through the production `RangeSetBlaze` pipeline.
fn intersect_sets<T: Aggregateable>(a: &[T], b: &[T]) -> Vec<T> {
    let set_a = build_range_set(a.iter().copied());
    let set_b = build_range_set(b.iter().copied());
    sorted_ranges_to_netblocks(intersect_range_sets(set_a, set_b).into_ranges())
}

/// Return true if two CIDR blocks overlap (one contains the other).
fn overlaps<T: Aggregateable>(a: &T, b: &T) -> bool {
    a.contains(b) || b.contains(a)
}

/// Return true if two IPv4 blocks are mergeable siblings.
fn are_siblings_v4(a: &NetblockV4, b: &NetblockV4) -> bool {
    if a.prefix_len != b.prefix_len || a.prefix_len == 0 {
        return false;
    }
    let shift = 32 - a.prefix_len;
    ((u32::from(a.network) >> shift) ^ (u32::from(b.network) >> shift)) == 1
}

/// Last address of an IPv4 netblock, computed independently of `display_end`
/// so the two implementations cross-check each other.
fn end_v4(nb: &NetblockV4) -> u32 {
    let count = addr_count_v4(nb);
    (u32::from(nb.network) as u64 + count as u64 - 1) as u32
}

/// Enumerate every address covered by `blocks`. Only usable for blocks inside
/// 10.0.0.0/24, which is what the property tests generate.
fn covered_v4(blocks: &[NetblockV4]) -> BTreeSet<u32> {
    let mut set = BTreeSet::new();
    for b in blocks {
        let count = addr_count_v4(b);
        assert!(count <= 256, "property-test blocks must fit inside a /24, got {}", b);
        let start = u32::from(b.network);
        for addr in start..start + count as u32 {
            set.insert(addr);
        }
    }
    set
}

/// A writer that always fails, used to check that write errors are propagated
/// instead of being swallowed.
struct FailingWriter;

impl Write for FailingWriter {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("simulated write failure"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A reader that fails after emitting `prefix`, used to verify that read I/O
/// errors are propagated rather than treated as malformed lines/rows.
struct FailingReader {
    prefix: Vec<u8>,
    pos: usize,
}

impl FailingReader {
    fn new(prefix: &[u8]) -> Self {
        Self { prefix: prefix.to_vec(), pos: 0 }
    }
}

impl Read for FailingReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.prefix.len() {
            let n = buf.len().min(self.prefix.len() - self.pos);
            buf[..n].copy_from_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        } else {
            Err(io::Error::other("simulated read failure"))
        }
    }
}

// --- randomness -------------------------------------------------------------
// All randomness funnels through these three helpers, so a `rand` API change
// only has to be fixed in one place.

fn rand_u32(rng: &mut StdRng) -> u32 {
    rng.random()
}

fn rand_u128(rng: &mut StdRng) -> u128 {
    rng.random()
}

fn rand_below(rng: &mut StdRng, n: u32) -> u32 {
    rng.random_range(0..n)
}

/// Random netblock confined to 10.0.0.0/24 so coverage can be enumerated.
fn rand_v4_small(rng: &mut StdRng) -> NetblockV4 {
    let prefix = 24 + rand_below(rng, 9) as u8; // /24 .. /32
    let host = rand_below(rng, 256);
    NetblockV4::new(Ipv4Addr::from(0x0A00_0000 | host), prefix)
}

/// Random list of small netblocks, already aggregated (sorted and disjoint),
/// which is the documented precondition of the set operations.
fn rand_set_v4(rng: &mut StdRng, max_len: u32) -> Vec<NetblockV4> {
    let n = rand_below(rng, max_len + 1);
    aggregate_netblocks((0..n).map(|_| rand_v4_small(rng)).collect())
}

// ---------------------------------------------------------------------------
// parse_prefix_strict
// ---------------------------------------------------------------------------

#[test]
fn prefix_strict_accepts_plain_decimals() {
    assert_eq!(parse_prefix_strict("0", 32), Some(0));
    assert_eq!(parse_prefix_strict("8", 32), Some(8));
    assert_eq!(parse_prefix_strict("32", 32), Some(32));
    assert_eq!(parse_prefix_strict("128", 128), Some(128));
}

#[test]
fn prefix_strict_rejects_out_of_range() {
    assert_eq!(parse_prefix_strict("33", 32), None);
    assert_eq!(parse_prefix_strict("129", 128), None);
    assert_eq!(parse_prefix_strict("255", 32), None);
    // 256 does not even fit in u8
    assert_eq!(parse_prefix_strict("256", 128), None);
}

#[test]
fn prefix_strict_rejects_leading_zeros_and_signs() {
    assert_eq!(parse_prefix_strict("024", 32), None);
    assert_eq!(parse_prefix_strict("00", 32), None);
    assert_eq!(parse_prefix_strict("+24", 32), None);
    assert_eq!(parse_prefix_strict("-1", 32), None);
    // "0" on its own is still fine
    assert_eq!(parse_prefix_strict("0", 32), Some(0));
}

#[test]
fn prefix_strict_rejects_junk() {
    assert_eq!(parse_prefix_strict("", 32), None);
    assert_eq!(parse_prefix_strict(" 24", 32), None);
    assert_eq!(parse_prefix_strict("24 ", 32), None);
    assert_eq!(parse_prefix_strict("2 4", 32), None);
    assert_eq!(parse_prefix_strict("0x18", 32), None);
    assert_eq!(parse_prefix_strict("１２", 32), None); // non-ASCII digits
}

// ---------------------------------------------------------------------------
// netmask_to_prefix
// ---------------------------------------------------------------------------

#[test]
fn netmask_v4_contiguous_masks() {
    let cases = [
        ("0.0.0.0", 0u8),
        ("128.0.0.0", 1),
        ("255.0.0.0", 8),
        ("255.255.0.0", 16),
        ("255.255.255.0", 24),
        ("255.255.255.252", 30),
        ("255.255.255.255", 32),
    ];
    for (mask, expect) in cases {
        let bits = u32::from(Ipv4Addr::from_str(mask).unwrap());
        assert_eq!(netmask_to_prefix_v4(bits), Some(expect), "mask {}", mask);
    }
}

#[test]
fn netmask_v4_rejects_non_contiguous() {
    for mask in ["255.0.255.0", "0.255.0.0", "255.255.255.1", "254.255.0.0", "0.0.0.1"] {
        let bits = u32::from(Ipv4Addr::from_str(mask).unwrap());
        assert_eq!(netmask_to_prefix_v4(bits), None, "mask {} should be rejected", mask);
    }
}

#[test]
fn netmask_v6_contiguous_masks() {
    let cases = [
        ("::", 0u8),
        ("8000::", 1),
        ("ffff::", 16),
        ("ffff:ffff::", 32),
        ("ffff:ffff:ffff:ffff::", 64),
        ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 128),
    ];
    for (mask, expect) in cases {
        let bits = u128::from(Ipv6Addr::from_str(mask).unwrap());
        assert_eq!(netmask_to_prefix_v6(bits), Some(expect), "mask {}", mask);
    }
}

#[test]
fn netmask_v6_rejects_non_contiguous() {
    for mask in ["ffff:0:ffff::", "::ffff", "ffff:fffe:ffff::"] {
        let bits = u128::from(Ipv6Addr::from_str(mask).unwrap());
        assert_eq!(netmask_to_prefix_v6(bits), None, "mask {} should be rejected", mask);
    }
}

// ---------------------------------------------------------------------------
// NetblockV4 — construction, containment, siblings
// ---------------------------------------------------------------------------

#[test]
fn v4_new_masks_host_bits() {
    assert_eq!(NetblockV4::new(Ipv4Addr::new(1, 2, 3, 4), 24).to_string(), "1.2.3.0/24");
    assert_eq!(NetblockV4::new(Ipv4Addr::new(1, 2, 3, 4), 16).to_string(), "1.2.0.0/16");
    assert_eq!(NetblockV4::new(Ipv4Addr::new(1, 2, 3, 4), 0).to_string(), "0.0.0.0/0");
    // /32 keeps every bit
    assert_eq!(NetblockV4::new(Ipv4Addr::new(1, 2, 3, 4), 32).to_string(), "1.2.3.4/32");
}

#[test]
fn v4_is_canonical() {
    assert!(NetblockV4 { network: Ipv4Addr::new(10, 0, 0, 0), prefix_len: 24 }.is_canonical());
    assert!(!NetblockV4 { network: Ipv4Addr::new(10, 0, 0, 1), prefix_len: 24 }.is_canonical());
    assert!(NetblockV4 { network: Ipv4Addr::new(10, 0, 0, 1), prefix_len: 32 }.is_canonical());
    // /0 is canonical only for 0.0.0.0
    assert!(NetblockV4 { network: Ipv4Addr::new(0, 0, 0, 0), prefix_len: 0 }.is_canonical());
    assert!(!NetblockV4 { network: Ipv4Addr::new(1, 0, 0, 0), prefix_len: 0 }.is_canonical());
}

#[test]
fn v4_contains() {
    let slash8 = n4("10.0.0.0/8");
    assert!(slash8.contains(&n4("10.1.2.0/24")));
    assert!(slash8.contains(&n4("10.255.255.255/32")));
    assert!(slash8.contains(&slash8), "a block contains itself");
    assert!(!slash8.contains(&n4("11.0.0.0/8")));
    // A longer prefix never contains a shorter one
    assert!(!n4("10.1.2.0/24").contains(&slash8));
    // /0 contains everything
    assert!(n4("0.0.0.0/0").contains(&n4("255.255.255.255/32")));
    assert!(n4("0.0.0.0/0").contains(&n4("0.0.0.0/0")));
}

#[test]
fn v4_to_range_endpoints() {
    assert_eq!(n4("10.0.0.1/32").to_range_endpoints(), (0x0a00_0001, 0x0a00_0001));
    assert_eq!(n4("10.0.0.0/24").to_range_endpoints(), (0x0a00_0000, 0x0a00_00ff));
    assert_eq!(raw4("10.0.0.99/24").to_range_endpoints(), (0x0a00_0000, 0x0a00_00ff));
    assert_eq!(n4("0.0.0.0/0").to_range_endpoints(), (0, u32::MAX));
    assert_eq!(n4("128.0.0.0/1").to_range_endpoints(), (0x8000_0000, u32::MAX));
}

// ---------------------------------------------------------------------------
// NetblockV4 — rendering
// ---------------------------------------------------------------------------

#[test]
fn v4_display_start_and_end() {
    assert_eq!(n4("10.0.0.0/24").display_start(), "10.0.0.0");
    assert_eq!(n4("10.0.0.0/24").display_end(), "10.0.0.255");
    assert_eq!(n4("10.0.0.7/32").display_end(), "10.0.0.7");
    assert_eq!(n4("0.0.0.0/0").display_end(), "255.255.255.255");
    assert_eq!(n4("128.0.0.0/1").display_end(), "255.255.255.255");
}

#[test]
fn v4_display_netmask() {
    assert_eq!(n4("10.0.0.0/24").display_netmask(), "10.0.0.0/255.255.255.0");
    assert_eq!(n4("10.0.0.0/8").display_netmask(), "10.0.0.0/255.0.0.0");
    assert_eq!(n4("10.0.0.1/32").display_netmask(), "10.0.0.1/255.255.255.255");
    assert_eq!(n4("0.0.0.0/0").display_netmask(), "0.0.0.0/0.0.0.0");
}

#[test]
fn v4_display_wildcard() {
    assert_eq!(n4("10.0.0.0/24").display_wildcard(), "10.0.0.0 0.0.0.255");
    assert_eq!(n4("10.0.0.0/8").display_wildcard(), "10.0.0.0 0.255.255.255");
    assert_eq!(n4("10.0.0.1/32").display_wildcard(), "10.0.0.1 0.0.0.0");
    assert_eq!(n4("0.0.0.0/0").display_wildcard(), "0.0.0.0 255.255.255.255");
}

#[test]
fn v4_is_contiguous_with() {
    assert!(n4("10.0.0.0/24").is_contiguous_with(&n4("10.0.1.0/24")));
    assert!(n4("10.0.0.0/25").is_contiguous_with(&n4("10.0.0.128/25")));
    assert!(!n4("10.0.0.0/24").is_contiguous_with(&n4("10.0.2.0/24")));
    // A block ending at the top of the space is never followed by anything
    assert!(!n4("255.255.255.255/32").is_contiguous_with(&n4("0.0.0.0/32")));
    assert!(!n4("0.0.0.0/0").is_contiguous_with(&n4("0.0.0.0/32")));
}

#[test]
fn v4_write_formatted_matches_format_block() {
    for nb in l4(&["0.0.0.0/0", "10.0.0.0/8", "192.168.1.0/24", "255.255.255.255/32"]) {
        for fmt in
            [OutputFormat::Cidr, OutputFormat::Netmask, OutputFormat::Wildcard, OutputFormat::Range]
        {
            let mut buf = Vec::new();
            nb.write_formatted(fmt, &mut buf).unwrap();
            assert_eq!(String::from_utf8(buf).unwrap(), format_block(&nb, fmt));
        }
    }
}

#[test]
fn v4_sort_order_is_network_then_prefix() {
    let mut blocks = l4(&["10.0.1.0/24", "10.0.0.0/25", "10.0.0.0/24"]);
    blocks.sort_unstable();
    assert_eq!(strs(&blocks), ["10.0.0.0/24", "10.0.0.0/25", "10.0.1.0/24"]);
}

// ---------------------------------------------------------------------------
// NetblockV4 — parsing
// ---------------------------------------------------------------------------

#[test]
fn v4_from_str_accepts_cidr_and_bare() {
    assert_eq!("10.0.0.0/24".parse::<NetblockV4>().unwrap().to_string(), "10.0.0.0/24");
    assert_eq!("1.2.3.4".parse::<NetblockV4>().unwrap().to_string(), "1.2.3.4/32");
    assert_eq!("0.0.0.0/0".parse::<NetblockV4>().unwrap().to_string(), "0.0.0.0/0");
}

#[test]
fn v4_from_str_keeps_host_bits_for_canonical_check() {
    // FromStr deliberately does not mask, so --ignore-invalid can inspect it
    let nb = "1.2.3.4/24".parse::<NetblockV4>().unwrap();
    assert_eq!(nb.network, Ipv4Addr::new(1, 2, 3, 4));
    assert_eq!(nb.prefix_len, 24);
    assert!(!nb.is_canonical());
}

#[test]
fn v4_from_str_rejects_bad_input() {
    for bad in [
        "1.2.3.4/33",
        "1.2.3.4/024",
        "1.2.3.4/+24",
        "1.2.3.4/",
        "1.2.3.4/24/8",
        "1.2.3.256",
        "1.2.3",
        "",
        "not an ip",
        "::1",
        "10.0.0.0/255.255.255.0",
    ] {
        assert!(bad.parse::<NetblockV4>().is_err(), "{:?} should not parse as IPv4", bad);
    }
}

#[test]
fn netblock_parse_error_display() {
    let err = "not-an-ip".parse::<NetblockV4>().unwrap_err();
    assert_eq!(err.to_string(), "invalid netblock format");
}

#[test]
fn v4_parse_netmask_form() {
    let nb = parse_netmask_v4("10.0.0.0/255.255.255.0").unwrap();
    assert_eq!(nb.prefix_len, 24);
    assert_eq!(nb.network, Ipv4Addr::new(10, 0, 0, 0));
    // Host bits are preserved so is_canonical() still means something
    assert!(!parse_netmask_v4("10.0.0.9/255.255.255.0").unwrap().is_canonical());
    // Whitespace around either side is tolerated
    assert_eq!(parse_netmask_v4(" 10.0.0.0 / 255.0.0.0 ").unwrap().prefix_len, 8);
}

#[test]
fn v4_parse_netmask_rejects_other_forms() {
    assert!(parse_netmask_v4("10.0.0.0/24").is_none(), "prefix length is not a netmask");
    assert!(parse_netmask_v4("10.0.0.0").is_none(), "bare address has no mask");
    assert!(parse_netmask_v4("10.0.0.0/255.0.255.0").is_none(), "non-contiguous mask");
    assert!(parse_netmask_v4("2001:db8::/ffff::").is_none(), "wrong family");
}

#[test]
fn v4_parse_bare() {
    assert_eq!(parse_bare_v4("10.0.0.1").unwrap().to_string(), "10.0.0.1/32");
    assert!(parse_bare_v4("10.0.0.0/24").is_none());
    assert!(parse_bare_v4("::1").is_none());
}

// ---------------------------------------------------------------------------
// NetblockV6
// ---------------------------------------------------------------------------

#[test]
fn v6_new_masks_host_bits() {
    let addr = Ipv6Addr::from_str("2001:db8::1").unwrap();
    assert_eq!(NetblockV6::new(addr, 32).to_string(), "2001:db8::/32");
    assert_eq!(NetblockV6::new(addr, 0).to_string(), "::/0");
    assert_eq!(NetblockV6::new(addr, 128).to_string(), "2001:db8::1/128");
}

#[test]
fn v6_is_canonical() {
    assert!(raw6("2001:db8::/32").is_canonical());
    assert!(!raw6("2001:db8::1/32").is_canonical());
    assert!(raw6("2001:db8::1/128").is_canonical());
    assert!(raw6("::/0").is_canonical());
    assert!(!raw6("::1/0").is_canonical());
}

#[test]
fn v6_contains_and_range_endpoints() {
    assert!(n6("2001:db8::/32").contains(&n6("2001:db8:1::/48")));
    assert!(!n6("2001:db8::/32").contains(&n6("2001:db9::/32")));
    assert!(n6("::/0").contains(&n6("ffff::/16")));
    assert_eq!(n6("::/0").to_range_endpoints(), (0, u128::MAX));
    assert_eq!(n6("::1/128").to_range_endpoints(), (1, 1));
    assert_eq!(n6("8000::/1").to_range_endpoints(), (1u128 << 127, u128::MAX));
}

#[test]
fn v6_rendering() {
    assert_eq!(n6("2001:db8::/32").display_start(), "2001:db8::");
    assert_eq!(n6("2001:db8::/32").display_end(), "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff");
    assert_eq!(n6("::/0").display_end(), "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
    assert_eq!(n6("2001:db8::/32").display_netmask(), "2001:db8::/ffff:ffff::");
    assert_eq!(n6("2001:db8::/64").display_netmask(), "2001:db8::/ffff:ffff:ffff:ffff::");
    assert_eq!(n6("::/0").display_netmask(), "::/::");
    assert_eq!(n6("::1/128").display_netmask(), "::1/ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
    // IPv6 has no wildcard convention, so it falls back to CIDR
    assert_eq!(n6("2001:db8::/32").display_wildcard(), "2001:db8::/32");
}

#[test]
fn v6_is_contiguous_with() {
    assert!(n6("2001:db8::/33").is_contiguous_with(&n6("2001:db8:8000::/33")));
    assert!(!n6("2001:db8::/33").is_contiguous_with(&n6("2001:dba::/33")));
    let top = n6("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128");
    assert!(!top.is_contiguous_with(&n6("::/128")));
}

#[test]
fn v6_write_formatted_matches_format_block() {
    for nb in l6(&[
        "::/0",
        "::1/128",
        "::ffff:192.0.2.0/120",
        "2001:db8::/32",
        "2001:db8:0:1::/64",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
    ]) {
        for fmt in
            [OutputFormat::Cidr, OutputFormat::Netmask, OutputFormat::Wildcard, OutputFormat::Range]
        {
            let mut buf = Vec::new();
            nb.write_formatted(fmt, &mut buf).unwrap();
            assert_eq!(String::from_utf8(buf).unwrap(), format_block(&nb, fmt));
        }
    }
}

#[test]
fn v6_from_str() {
    assert_eq!("::1".parse::<NetblockV6>().unwrap().to_string(), "::1/128");
    assert_eq!("2001:db8::/32".parse::<NetblockV6>().unwrap().to_string(), "2001:db8::/32");
    assert_eq!("::/0".parse::<NetblockV6>().unwrap().to_string(), "::/0");
    // IPv4-mapped addresses are valid IPv6 text
    assert!("::ffff:192.0.2.1".parse::<NetblockV6>().is_ok());
    for bad in ["2001:db8::/129", "2001:db8::/064", "2001:db8::/", "10.0.0.0/8", "", "zz::"] {
        assert!(bad.parse::<NetblockV6>().is_err(), "{:?} should not parse as IPv6", bad);
    }
}

#[test]
fn v6_parse_netmask_form() {
    assert_eq!(parse_netmask_v6("2001:db8::/ffff:ffff::").unwrap().prefix_len, 32);
    assert_eq!(parse_netmask_v6("::/::").unwrap().prefix_len, 0);
    assert!(parse_netmask_v6("2001:db8::/32").is_none(), "prefix length is not a netmask");
    assert!(parse_netmask_v6("2001:db8::/ffff:0:ffff::").is_none(), "non-contiguous mask");
    assert!(parse_netmask_v6("10.0.0.0/255.0.0.0").is_none(), "wrong family");
}

#[test]
fn v6_parse_bare() {
    assert_eq!(parse_bare_v6("::1").unwrap().to_string(), "::1/128");
    assert!(parse_bare_v6("2001:db8::/32").is_none());
}

// ---------------------------------------------------------------------------
// parse_netblock_* — InputFormat dispatch
// ---------------------------------------------------------------------------

#[test]
fn input_format_cidr_accepts_only_prefixes() {
    assert!(parse_netblock_v4("10.0.0.0/24", InputFormat::Cidr).is_some());
    assert!(parse_netblock_v4("10.0.0.1", InputFormat::Cidr).is_some());
    assert!(parse_netblock_v4("10.0.0.0/255.255.255.0", InputFormat::Cidr).is_none());
    assert!(parse_netblock_v6("2001:db8::/32", InputFormat::Cidr).is_some());
    assert!(parse_netblock_v6("2001:db8::/ffff:ffff::", InputFormat::Cidr).is_none());
}

#[test]
fn input_format_netmask_accepts_masks_and_bare_addresses() {
    assert_eq!(
        parse_netblock_v4("10.0.0.0/255.255.255.0", InputFormat::Netmask).unwrap().prefix_len,
        24
    );
    assert_eq!(parse_netblock_v4("10.0.0.1", InputFormat::Netmask).unwrap().prefix_len, 32);
    assert!(
        parse_netblock_v4("10.0.0.0/24", InputFormat::Netmask).is_none(),
        "CIDR is a different mode"
    );
    assert_eq!(
        parse_netblock_v6("2001:db8::/ffff:ffff::", InputFormat::Netmask).unwrap().prefix_len,
        32
    );
    assert!(parse_netblock_v6("2001:db8::/32", InputFormat::Netmask).is_none());
}

#[test]
fn input_format_range_defers_to_the_range_parser() {
    assert!(parse_netblock_v4("10.0.0.0/24", InputFormat::Range).is_none());
    assert!(parse_netblock_v4("10.0.0.1", InputFormat::Range).is_none());
    assert!(parse_netblock_v6("2001:db8::/32", InputFormat::Range).is_none());
}

#[test]
fn input_format_any_accepts_every_single_block_form() {
    assert_eq!(parse_netblock_v4("10.0.0.0/24", InputFormat::Any).unwrap().prefix_len, 24);
    assert_eq!(
        parse_netblock_v4("10.0.0.0/255.255.255.0", InputFormat::Any).unwrap().prefix_len,
        24
    );
    assert_eq!(parse_netblock_v4("10.0.0.1", InputFormat::Any).unwrap().prefix_len, 32);
    assert_eq!(parse_netblock_v6("2001:db8::/32", InputFormat::Any).unwrap().prefix_len, 32);
    assert_eq!(
        parse_netblock_v6("2001:db8::/ffff:ffff::", InputFormat::Any).unwrap().prefix_len,
        32
    );
    assert_eq!(parse_netblock_v6("::1", InputFormat::Any).unwrap().prefix_len, 128);
}

// ---------------------------------------------------------------------------
// Range parsing and range -> CIDR conversion
// ---------------------------------------------------------------------------

#[test]
fn parse_range_v4_basics() {
    assert_eq!(
        parse_range_v4("10.0.0.0-10.0.0.255"),
        Some((u32::from(Ipv4Addr::new(10, 0, 0, 0)), u32::from(Ipv4Addr::new(10, 0, 0, 255))))
    );
    // Surrounding whitespace is trimmed
    assert!(parse_range_v4("10.0.0.0 - 10.0.0.255").is_some());
    // Single-address range
    assert!(parse_range_v4("1.2.3.4-1.2.3.4").is_some());
    // Reversed, malformed and wrong-family inputs
    assert_eq!(parse_range_v4("10.0.0.255-10.0.0.0"), None);
    assert_eq!(parse_range_v4("10.0.0.0"), None);
    assert_eq!(parse_range_v4("10.0.0.0-"), None);
    assert_eq!(parse_range_v4("-10.0.0.0"), None);
    assert_eq!(parse_range_v4("::1-::2"), None);
}

#[test]
fn parse_range_v6_basics() {
    assert!(parse_range_v6("2001:db8::-2001:db8::ffff").is_some());
    assert!(parse_range_v6(" ::1 - ::2 ").is_some());
    assert_eq!(parse_range_v6("::2-::1"), None);
    assert_eq!(parse_range_v6("::1"), None);
    assert_eq!(parse_range_v6("10.0.0.0-10.0.0.1"), None);
}

#[test]
fn range_to_prefixes_v4_aligned_block() {
    let start = u32::from(Ipv4Addr::new(10, 0, 0, 0));
    let end = u32::from(Ipv4Addr::new(10, 0, 0, 255));
    assert_eq!(strs(&range_to_prefixes_v4(start, end)), ["10.0.0.0/24"]);
}

#[test]
fn range_to_prefixes_v4_unaligned_block() {
    let start = u32::from(Ipv4Addr::new(10, 0, 0, 1));
    let end = u32::from(Ipv4Addr::new(10, 0, 0, 6));
    assert_eq!(
        strs(&range_to_prefixes_v4(start, end)),
        ["10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/32"]
    );
}

#[test]
fn range_to_prefixes_v4_single_address() {
    let a = u32::from(Ipv4Addr::new(192, 168, 1, 5));
    assert_eq!(strs(&range_to_prefixes_v4(a, a)), ["192.168.1.5/32"]);
    assert_eq!(strs(&range_to_prefixes_v4(0, 0)), ["0.0.0.0/32"]);
}

#[test]
fn range_to_prefixes_v4_whole_space() {
    assert_eq!(strs(&range_to_prefixes_v4(0, u32::MAX)), ["0.0.0.0/0"]);
}

#[test]
fn range_to_prefixes_v4_up_to_the_top() {
    // Ends exactly at 255.255.255.255, which is the overflow-sensitive path
    let start = u32::MAX - 1;
    let blocks = range_to_prefixes_v4(start, u32::MAX);
    assert_eq!(strs(&blocks), ["255.255.255.254/31"]);
    assert_eq!(end_v4(blocks.last().unwrap()), u32::MAX);
}

#[test]
fn range_to_prefixes_v6_aligned_and_whole_space() {
    let start = u128::from(Ipv6Addr::from_str("2001:db8::").unwrap());
    let end = u128::from(Ipv6Addr::from_str("2001:db8::ffff").unwrap());
    assert_eq!(strs(&range_to_prefixes_v6(start, end)), ["2001:db8::/112"]);
    assert_eq!(strs(&range_to_prefixes_v6(0, u128::MAX)), ["::/0"]);
}

#[test]
fn range_to_prefixes_v6_up_to_the_top() {
    let blocks = range_to_prefixes_v6(u128::MAX - 1, u128::MAX);
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].prefix_len, 127);
}

// ---------------------------------------------------------------------------
// dedup_contained / normalize_netblocks
// ---------------------------------------------------------------------------

#[test]
fn dedup_contained_removes_subsets_and_duplicates() {
    let input = l4(&["10.1.2.0/24", "10.0.0.0/8", "10.0.0.0/8", "11.0.0.0/8"]);
    assert_eq!(strs(&dedup_contained(input)), ["10.0.0.0/8", "11.0.0.0/8"]);
}

#[test]
fn dedup_contained_keeps_container_across_several_children() {
    let input = l4(&["10.0.0.0/8", "10.1.0.0/16", "10.2.0.0/16", "12.0.0.0/8"]);
    assert_eq!(strs(&dedup_contained(input)), ["10.0.0.0/8", "12.0.0.0/8"]);
}

#[test]
fn dedup_contained_handles_trivial_inputs() {
    assert!(dedup_contained(Vec::<NetblockV4>::new()).is_empty());
    assert_eq!(strs(&dedup_contained(l4(&["10.0.0.0/24"]))), ["10.0.0.0/24"]);
}

#[test]
fn normalize_does_not_merge_siblings() {
    // This is the whole point of --diff versus --diff-aggregated
    let input = l4(&["10.0.0.128/25", "10.0.0.0/25"]);
    assert_eq!(strs(&normalize_netblocks(input)), ["10.0.0.0/25", "10.0.0.128/25"]);
}

#[test]
fn normalize_still_removes_contained_blocks() {
    let input = l4(&["10.0.0.5/32", "10.0.0.0/24"]);
    assert_eq!(strs(&normalize_netblocks(input)), ["10.0.0.0/24"]);
}

#[test]
fn non_canonical_v4_in_dedup_normalize_and_aggregate() {
    // Single-element unmasked input must still be canonicalized
    assert_eq!(strs(&dedup_contained(vec![raw4("10.0.0.5/24")])), ["10.0.0.0/24"]);
    assert_eq!(strs(&normalize_netblocks(vec![raw4("10.0.0.5/24")])), ["10.0.0.0/24"]);
    assert_eq!(strs(&aggregate_netblocks(vec![raw4("10.0.0.5/24")])), ["10.0.0.0/24"]);

    // When a container has host bits set (10.0.0.5/24), raw Ord would sort it
    // after 10.0.0.1/32, breaking containment deduplication unless canonicalized
    // before sorting.
    let unmasked_pair = vec![raw4("10.0.0.5/24"), raw4("10.0.0.1/32")];
    assert_eq!(strs(&dedup_contained(unmasked_pair.clone())), ["10.0.0.0/24"]);
    assert_eq!(strs(&normalize_netblocks(unmasked_pair.clone())), ["10.0.0.0/24"]);
    assert_eq!(strs(&aggregate_netblocks(unmasked_pair)), ["10.0.0.0/24"]);

    // Two unmasked siblings must canonicalize and merge into their parent prefix
    let unmasked_siblings = vec![raw4("10.0.0.199/25"), raw4("10.0.0.7/25")];
    assert_eq!(
        strs(&normalize_netblocks(unmasked_siblings.clone())),
        ["10.0.0.0/25", "10.0.0.128/25"]
    );
    assert_eq!(strs(&aggregate_netblocks(unmasked_siblings)), ["10.0.0.0/24"]);
}

#[test]
fn non_canonical_v6_in_dedup_normalize_and_aggregate() {
    // Single-element unmasked IPv6 input must be canonicalized
    assert_eq!(strs(&dedup_contained(vec![raw6("2001:db8::5/32")])), ["2001:db8::/32"]);
    assert_eq!(strs(&normalize_netblocks(vec![raw6("2001:db8::5/32")])), ["2001:db8::/32"]);
    assert_eq!(strs(&aggregate_netblocks(vec![raw6("2001:db8::5/32")])), ["2001:db8::/32"]);

    // Unmasked IPv6 container with higher host bits than its contained subnet
    let unmasked_pair = vec![raw6("2001:db8::ffff/32"), raw6("2001:db8::1/128")];
    assert_eq!(strs(&dedup_contained(unmasked_pair.clone())), ["2001:db8::/32"]);
    assert_eq!(strs(&normalize_netblocks(unmasked_pair.clone())), ["2001:db8::/32"]);
    assert_eq!(strs(&aggregate_netblocks(unmasked_pair)), ["2001:db8::/32"]);

    // Unmasked IPv6 siblings must canonicalize and merge
    let unmasked_siblings = vec![raw6("2001:db8:8000::abcd/33"), raw6("2001:db8::1234/33")];
    assert_eq!(
        strs(&normalize_netblocks(unmasked_siblings.clone())),
        ["2001:db8::/33", "2001:db8:8000::/33"]
    );
    assert_eq!(strs(&aggregate_netblocks(unmasked_siblings)), ["2001:db8::/32"]);
}

// ---------------------------------------------------------------------------
// aggregate_netblocks
// ---------------------------------------------------------------------------

#[test]
fn aggregate_merges_sibling_pair() {
    let input = l4(&["10.0.0.128/25", "10.0.0.0/25"]);
    assert_eq!(strs(&aggregate_netblocks(input)), ["10.0.0.0/24"]);
}

#[test]
fn aggregate_merges_across_several_passes() {
    // Four /26s collapse to a /24 only if the loop runs more than once
    let input = l4(&["10.0.0.0/26", "10.0.0.64/26", "10.0.0.128/26", "10.0.0.192/26"]);
    assert_eq!(strs(&aggregate_netblocks(input)), ["10.0.0.0/24"]);
}

#[test]
fn aggregate_collapses_a_full_slash16() {
    let input: Vec<NetblockV4> =
        (0..256).map(|i| NetblockV4::new(Ipv4Addr::new(10, 0, i as u8, 0), 24)).collect();
    assert_eq!(strs(&aggregate_netblocks(input)), ["10.0.0.0/16"]);
}

#[test]
fn aggregate_removes_duplicates_and_subsets() {
    let input = l4(&["10.0.0.0/24", "10.0.0.0/24", "10.0.0.64/26", "10.0.0.0/8"]);
    assert_eq!(strs(&aggregate_netblocks(input)), ["10.0.0.0/8"]);
}

#[test]
fn aggregate_leaves_non_siblings_alone() {
    // 10.0.1.0/24 pairs with 10.0.0.0/24, not with 10.0.2.0/24
    let input = l4(&["10.0.1.0/24", "10.0.2.0/24"]);
    assert_eq!(strs(&aggregate_netblocks(input)), ["10.0.1.0/24", "10.0.2.0/24"]);
}

#[test]
fn aggregate_handles_trivial_inputs() {
    assert!(aggregate_netblocks(Vec::<NetblockV4>::new()).is_empty());
    assert_eq!(strs(&aggregate_netblocks(l4(&["10.0.0.0/24"]))), ["10.0.0.0/24"]);
}

#[test]
fn aggregate_reaches_slash_zero() {
    let input = l4(&["0.0.0.0/1", "128.0.0.0/1"]);
    assert_eq!(strs(&aggregate_netblocks(input)), ["0.0.0.0/0"]);
}

#[test]
fn aggregate_v6() {
    let input = l6(&["2001:db8:8000::/33", "2001:db8::/33"]);
    assert_eq!(strs(&aggregate_netblocks(input)), ["2001:db8::/32"]);
    assert_eq!(strs(&aggregate_netblocks(l6(&["::/1", "8000::/1"]))), ["::/0"]);
}

#[test]
fn aggregate_output_is_sorted() {
    let input = l4(&["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"]);
    assert_eq!(
        strs(&aggregate_netblocks(input)),
        ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    );
}

// ---------------------------------------------------------------------------
// subtract_set (single-block cases)
// ---------------------------------------------------------------------------

#[test]
fn subtract_single_identical_block() {
    assert!(subtract_set(l4(&["10.0.0.0/24"]), &l4(&["10.0.0.0/24"])).is_empty());
}

#[test]
fn subtract_single_disjoint_block() {
    let out = subtract_set(l4(&["10.0.0.0/24"]), &l4(&["10.0.1.0/24"]));
    assert_eq!(strs(&out), ["10.0.0.0/24"]);
}

#[test]
fn subtract_single_block_inside_exclude() {
    assert!(subtract_set(l4(&["10.0.0.0/24"]), &l4(&["10.0.0.0/8"])).is_empty());
}

#[test]
fn subtract_single_half() {
    let out = subtract_set(l4(&["10.0.0.0/24"]), &l4(&["10.0.0.0/25"]));
    assert_eq!(strs(&out), ["10.0.0.128/25"]);
}

#[test]
fn subtract_single_host_from_slash24() {
    let out = subtract_set(l4(&["10.0.0.0/24"]), &l4(&["10.0.0.5/32"]));
    assert_eq!(
        strs(&out),
        [
            "10.0.0.0/30",
            "10.0.0.4/32",
            "10.0.0.6/31",
            "10.0.0.8/29",
            "10.0.0.16/28",
            "10.0.0.32/27",
            "10.0.0.64/26",
            "10.0.0.128/25",
        ]
    );
    let total: u128 = out.iter().map(addr_count_v4).sum();
    assert_eq!(total, 255, "one address removed from a /24");
}

#[test]
fn subtract_single_v6() {
    let out = subtract_set(l6(&["2001:db8::/32"]), &l6(&["2001:db8::/33"]));
    assert_eq!(strs(&out), ["2001:db8:8000::/33"]);
}

// ---------------------------------------------------------------------------
// subtract_set
// ---------------------------------------------------------------------------

#[test]
fn subtract_set_no_excludes_is_identity() {
    let blocks = l4(&["10.0.0.0/24", "10.0.5.0/24"]);
    assert_eq!(strs(&subtract_set(blocks, &[])), ["10.0.0.0/24", "10.0.5.0/24"]);
}

#[test]
fn subtract_set_empty_blocks() {
    let out = subtract_set(Vec::<NetblockV4>::new(), &l4(&["10.0.0.0/8"]));
    assert!(out.is_empty());
}

#[test]
fn subtract_set_removes_a_half() {
    let out = subtract_set(l4(&["10.0.0.0/24"]), &l4(&["10.0.0.128/25"]));
    assert_eq!(strs(&out), ["10.0.0.0/25"]);
}

#[test]
fn subtract_set_one_exclude_spanning_several_blocks() {
    // Exercises the cursor logic: a single exclude must stay visible while
    // several consecutive blocks are processed.
    let blocks = aggregate_netblocks(l4(&["10.0.0.0/28", "10.0.0.32/28", "10.0.0.64/28"]));
    assert_eq!(blocks.len(), 3, "these three must not merge with each other");
    let out = subtract_set(blocks, &l4(&["10.0.0.0/24"]));
    assert!(out.is_empty(), "the /24 covers all three blocks");
}

#[test]
fn subtract_set_partial_span_across_blocks() {
    let blocks = aggregate_netblocks(l4(&["10.0.0.0/28", "10.0.0.32/28", "10.0.0.64/28"]));
    // /26 covers 10.0.0.0 - 10.0.0.63, so only the third block survives
    let out = subtract_set(blocks, &l4(&["10.0.0.0/26"]));
    assert_eq!(strs(&out), ["10.0.0.64/28"]);
}

#[test]
fn subtract_set_several_excludes_inside_one_block() {
    let excludes = aggregate_netblocks(l4(&["10.0.0.0/28", "10.0.0.32/28", "10.0.0.64/28"]));
    let out = subtract_set(l4(&["10.0.0.0/24"]), &excludes);
    let total: u128 = out.iter().map(addr_count_v4).sum();
    assert_eq!(total, 256 - 48);
    for excluded in [10u8, 40, 70] {
        let addr = u32::from(Ipv4Addr::new(10, 0, 0, excluded));
        assert!(
            !out.iter().any(|b| u32::from(b.network) <= addr && addr <= end_v4(b)),
            "10.0.0.{} should have been removed",
            excluded
        );
    }
}

#[test]
fn subtract_set_ignores_excludes_outside_the_blocks() {
    let excludes = aggregate_netblocks(l4(&["9.0.0.0/8", "11.0.0.0/8"]));
    let out = subtract_set(l4(&["10.0.0.0/24"]), &excludes);
    assert_eq!(strs(&out), ["10.0.0.0/24"]);
}

#[test]
fn subtract_set_reaggregates_the_remainder() {
    // Removing a /25 from two /24s leaves fragments that must merge again
    let blocks = aggregate_netblocks(l4(&["10.0.0.0/24", "10.0.1.0/24"]));
    assert_eq!(strs(&blocks), ["10.0.0.0/23"]);
    let out = subtract_set(blocks, &l4(&["10.0.1.128/25"]));
    assert_eq!(strs(&out), ["10.0.0.0/24", "10.0.1.0/25"]);
}

#[test]
fn subtract_set_v6() {
    let out = subtract_set(l6(&["2001:db8::/32"]), &l6(&["2001:db8::/33"]));
    assert_eq!(strs(&out), ["2001:db8:8000::/33"]);
}

// ---------------------------------------------------------------------------
// intersect_sets
// ---------------------------------------------------------------------------

#[test]
fn intersect_keeps_the_smaller_block() {
    assert_eq!(
        strs(&intersect_sets(&l4(&["10.0.0.0/24"]), &l4(&["10.0.0.0/25"]))),
        ["10.0.0.0/25"]
    );
    assert_eq!(
        strs(&intersect_sets(&l4(&["10.0.0.0/25"]), &l4(&["10.0.0.0/24"]))),
        ["10.0.0.0/25"]
    );
}

#[test]
fn intersect_disjoint_sets_is_empty() {
    assert!(intersect_sets(&l4(&["10.0.0.0/24"]), &l4(&["10.0.1.0/24"])).is_empty());
}

#[test]
fn intersect_with_empty_side_is_empty() {
    assert!(intersect_sets(&l4(&["10.0.0.0/24"]), &[]).is_empty());
    assert!(intersect_sets(&[], &l4(&["10.0.0.0/24"])).is_empty());
}

#[test]
fn intersect_one_block_covering_many() {
    let b = aggregate_netblocks(l4(&["10.0.0.0/26", "10.0.0.64/26"]));
    // The two halves merge back into a /25 after intersection
    assert_eq!(strs(&intersect_sets(&l4(&["10.0.0.0/24"]), &b)), ["10.0.0.0/25"]);
}

#[test]
fn intersect_advances_past_disjoint_entries() {
    let a = aggregate_netblocks(l4(&["10.0.0.0/24", "10.0.4.0/24", "10.0.8.0/24"]));
    let b = aggregate_netblocks(l4(&["10.0.4.0/25", "10.0.9.0/24"]));
    assert_eq!(strs(&intersect_sets(&a, &b)), ["10.0.4.0/25"]);
}

#[test]
fn intersect_identical_sets_is_identity() {
    let a = aggregate_netblocks(l4(&["10.0.0.0/24", "192.168.0.0/16"]));
    assert_eq!(strs(&intersect_sets(&a, &a)), ["10.0.0.0/24", "192.168.0.0/16"]);
}

#[test]
fn intersect_v6() {
    let out = intersect_sets(&l6(&["2001:db8::/32"]), &l6(&["2001:db8:1::/48", "2001:dbf::/32"]));
    assert_eq!(strs(&out), ["2001:db8:1::/48"]);
}

// ---------------------------------------------------------------------------
// diff
// ---------------------------------------------------------------------------

#[test]
fn diff_collect_reports_both_sides() {
    let old = l4(&["10.0.0.0/24", "10.0.2.0/24"]);
    let new = l4(&["10.0.1.0/24", "10.0.2.0/24"]);
    let (removed, added) = diff_collect(&old, &new);
    assert_eq!(strs(&removed), ["10.0.0.0/24"]);
    assert_eq!(strs(&added), ["10.0.1.0/24"]);
}

#[test]
fn diff_collect_identical_lists() {
    let a = l4(&["10.0.0.0/24"]);
    let (removed, added) = diff_collect(&a, &a);
    assert!(removed.is_empty() && added.is_empty());
}

#[test]
fn diff_collect_handles_empty_sides() {
    let a = l4(&["10.0.0.0/24", "10.0.1.0/24"]);
    let (removed, added) = diff_collect(&a, &[]);
    assert_eq!(removed.len(), 2);
    assert!(added.is_empty());

    let (removed, added) = diff_collect(&[], &a);
    assert!(removed.is_empty());
    assert_eq!(added.len(), 2);
}

#[test]
fn diff_sorted_writes_prefixed_lines() {
    let old = l4(&["10.0.0.0/24", "10.0.2.0/24"]);
    let new = l4(&["10.0.1.0/24", "10.0.2.0/24"]);
    let mut out = Vec::new();
    let count = diff_sorted(&old, &new, OutputFormat::Cidr, &mut out).unwrap();
    assert_eq!(count, 2);
    assert_eq!(String::from_utf8(out).unwrap(), "- 10.0.0.0/24\n+ 10.0.1.0/24\n");
}

#[test]
fn diff_sorted_honours_the_output_format() {
    let old = l4(&["10.0.0.0/24"]);
    let mut out = Vec::new();
    diff_sorted(&old, &[], OutputFormat::Netmask, &mut out).unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), "- 10.0.0.0/255.255.255.0\n");
}

#[test]
fn diff_sorted_propagates_write_errors() {
    let old = l4(&["10.0.0.0/24"]);
    assert!(diff_sorted(&old, &[], OutputFormat::Cidr, &mut FailingWriter).is_err());
}

// ---------------------------------------------------------------------------
// Output formatting
// ---------------------------------------------------------------------------

#[test]
fn format_block_all_formats() {
    let b = n4("10.0.0.0/24");
    assert_eq!(format_block(&b, OutputFormat::Cidr), "10.0.0.0/24");
    assert_eq!(format_block(&b, OutputFormat::Netmask), "10.0.0.0/255.255.255.0");
    assert_eq!(format_block(&b, OutputFormat::Wildcard), "10.0.0.0 0.0.0.255");
    assert_eq!(format_block(&b, OutputFormat::Range), "10.0.0.0-10.0.0.255");
}

#[test]
fn format_blocks_non_range_is_one_line_each() {
    let blocks = l4(&["10.0.0.0/24", "10.0.5.0/24"]);
    assert_eq!(format_blocks(&blocks, OutputFormat::Cidr), ["10.0.0.0/24", "10.0.5.0/24"]);
}

#[test]
fn format_blocks_range_merges_contiguous_blocks() {
    // Contiguous but not sibling-mergeable, so aggregation leaves both
    let blocks = aggregate_netblocks(l4(&["10.0.0.0/24", "10.0.1.0/25"]));
    assert_eq!(blocks.len(), 2);
    assert_eq!(format_blocks(&blocks, OutputFormat::Range), ["10.0.0.0-10.0.1.127"]);
}

#[test]
fn format_blocks_range_keeps_gaps_apart() {
    let blocks = aggregate_netblocks(l4(&["10.0.0.0/24", "10.0.2.0/24"]));
    assert_eq!(
        format_blocks(&blocks, OutputFormat::Range),
        ["10.0.0.0-10.0.0.255", "10.0.2.0-10.0.2.255"]
    );
}

#[test]
fn format_blocks_empty_input() {
    let empty: Vec<NetblockV4> = Vec::new();
    assert!(format_blocks(&empty, OutputFormat::Range).is_empty());
    assert!(format_blocks(&empty, OutputFormat::Cidr).is_empty());
}

#[test]
fn write_range_set_emits_all_formats_and_counts() {
    let set = build_range_set(l4(&["10.0.1.0/24", "10.0.2.0/24", "192.168.0.0/24"]));

    let mut out_cidr = Vec::new();
    let count_cidr =
        write_range_set::<NetblockV4>(&set, OutputFormat::Cidr, &mut out_cidr).unwrap();
    assert_eq!(count_cidr, 3);
    assert_eq!(String::from_utf8(out_cidr).unwrap(), "10.0.1.0/24\n10.0.2.0/24\n192.168.0.0/24\n");

    // Range output merges 10.0.1.0/24 + 10.0.2.0/24 into a single contiguous range.
    let mut out_range = Vec::new();
    let count_range =
        write_range_set::<NetblockV4>(&set, OutputFormat::Range, &mut out_range).unwrap();
    assert_eq!(count_range, 2);
    assert_eq!(
        String::from_utf8(out_range).unwrap(),
        "10.0.1.0-10.0.2.255\n192.168.0.0-192.168.0.255\n"
    );
}

#[test]
fn write_range_set_propagates_write_errors() {
    // Regression guard: write failures must not be silently swallowed
    let set = build_range_set(l4(&["10.0.0.0/24"]));
    assert!(write_range_set::<NetblockV4>(&set, OutputFormat::Cidr, &mut FailingWriter).is_err());
    assert!(write_range_set::<NetblockV4>(&set, OutputFormat::Range, &mut FailingWriter).is_err());
}

#[test]
fn write_json_range_set_member_matches_json_array_member() {
    let set = build_range_set(l4(&["10.0.1.0/24", "10.0.2.0/24", "192.168.0.0/24"]));
    let blocks = sorted_ranges_to_netblocks::<NetblockV4>(set.ranges());

    for fmt in
        [OutputFormat::Cidr, OutputFormat::Range, OutputFormat::Netmask, OutputFormat::Wildcard]
    {
        let mut streamed = Vec::new();
        let count = write_json_range_set_member::<NetblockV4>("results4", &set, fmt, &mut streamed)
            .unwrap();
        let expected_items = format_blocks(&blocks, fmt);
        assert_eq!(count, expected_items.len());
        assert_eq!(
            String::from_utf8(streamed).unwrap(),
            json_array_member("results4", &expected_items, 1)
        );
    }

    let empty = RangeSetBlaze::<u32>::new();
    let mut streamed = Vec::new();
    let count = write_json_range_set_member::<NetblockV4>(
        "results4",
        &empty,
        OutputFormat::Cidr,
        &mut streamed,
    )
    .unwrap();
    assert_eq!(count, 0);
    assert_eq!(String::from_utf8(streamed).unwrap(), "  \"results4\": []");
}

// ---------------------------------------------------------------------------
// total_addresses_v4 / total_addresses_v6
// ---------------------------------------------------------------------------

const TWO_POW_128: &str = "340282366920938463463374607431768211456";

#[test]
fn total_addresses_v4_counts() {
    assert_eq!(total_addresses_v4(&build_range_set(Vec::<NetblockV4>::new())), "0");
    assert_eq!(total_addresses_v4(&build_range_set(l4(&["10.0.0.0/24"]))), "256");
    assert_eq!(total_addresses_v4(&build_range_set(l4(&["10.0.0.0/24", "10.0.5.1/32"]))), "257");
    assert_eq!(total_addresses_v4(&build_range_set(l4(&["0.0.0.0/0"]))), "4294967296");
}

#[test]
fn total_addresses_v6_whole_space() {
    assert_eq!(total_addresses_v6(&build_range_set(l6(&["::/0"]))), TWO_POW_128);
    // Two halves also sum to exactly 2^128, represented as UIntPlusOne::MaxPlusOne
    assert_eq!(total_addresses_v6(&build_range_set(l6(&["::/1", "8000::/1"]))), TWO_POW_128);
}

#[test]
fn total_addresses_v6_partial() {
    assert_eq!(total_addresses_v6(&build_range_set(l6(&["::1/128"]))), "1");
    assert_eq!(
        total_addresses_v6(&build_range_set(l6(&["2001:db8::/64"]))),
        "18446744073709551616"
    );
    assert_eq!(
        total_addresses_v6(&build_range_set(l6(&["::/1"]))),
        "170141183460469231731687303715884105728"
    );
}

// ---------------------------------------------------------------------------
// JSON rendering
// ---------------------------------------------------------------------------

#[test]
fn json_escape_specials() {
    assert_eq!(json_escape("plain"), "plain");
    assert_eq!(json_escape("a\"b"), "a\\\"b");
    assert_eq!(json_escape("a\\b"), "a\\\\b");
    assert_eq!(json_escape("a\nb\tc\rd"), "a\\nb\\tc\\rd");
    assert_eq!(json_escape("\u{1}"), "\\u0001");
    // Non-ASCII is emitted as-is; the document is UTF-8
    assert_eq!(json_escape("café"), "café");
}

#[test]
fn json_array_member_rendering() {
    assert_eq!(json_array_member("k", &[], 1), "  \"k\": []");
    assert_eq!(
        json_array_member("k", &["a".to_string(), "b".to_string()], 1),
        "  \"k\": [\n    \"a\",\n    \"b\"\n  ]"
    );
}

#[test]
fn json_scalar_members() {
    assert_eq!(json_num_member("n", 5, 2), "    \"n\": 5");
    assert_eq!(json_str_member("s", "v", 1), "  \"s\": \"v\"");
    assert_eq!(json_str_member("s", "a\"b", 1), "  \"s\": \"a\\\"b\"");
}

#[test]
fn json_object_member_rendering() {
    assert_eq!(json_object_member("o", &[], 1), "  \"o\": {}");
    assert_eq!(
        json_object_member("o", &["    \"a\": 1".to_string()], 1),
        "  \"o\": {\n    \"a\": 1\n  }"
    );
}

#[test]
fn json_document_rendering() {
    assert_eq!(json_document(&[]), "{}\n");
    assert_eq!(json_document(&["  \"a\": 1".to_string()]), "{\n  \"a\": 1\n}\n");
}

#[test]
fn json_family_stats_rendering() {
    assert_eq!(
        json_family_stats("ipv4", 3, 1, "256"),
        "    \"ipv4\": {\n      \"input\": 3,\n      \"aggregated\": 1,\n      \"addresses\": \"256\"\n    }"
    );
}

#[test]
fn json_document_is_balanced() {
    let members = vec![
        json_array_member("results4", &["10.0.0.0/24".to_string()], 1),
        json_array_member("results6", &[], 1),
        json_object_member("stats", &[json_num_member("lines", 1, 2)], 1),
    ];
    let doc = json_document(&members);
    assert_eq!(doc.matches('{').count(), doc.matches('}').count());
    assert_eq!(doc.matches('[').count(), doc.matches(']').count());
    assert!(doc.ends_with("}\n"));
    assert!(!doc.contains('\u{00a0}'), "JSON indentation must use ASCII spaces");
}

// ---------------------------------------------------------------------------
// Delimiter and field specs
// ---------------------------------------------------------------------------

#[test]
fn parse_delimiter_single_characters() {
    assert_eq!(parse_delimiter(":"), Ok(':'));
    assert_eq!(parse_delimiter(","), Ok(','));
    assert_eq!(parse_delimiter("\t"), Ok('\t'));
    assert_eq!(parse_delimiter(" "), Ok(' '));
    assert_eq!(parse_delimiter("→"), Ok('→'));
    // A bare "U" is a delimiter, not an escape prefix
    assert_eq!(parse_delimiter("U"), Ok('U'));
}

#[test]
fn parse_delimiter_hex_escapes() {
    assert_eq!(parse_delimiter("U+003A"), Ok(':'));
    assert_eq!(parse_delimiter("U003A"), Ok(':'));
}

#[test]
fn parse_delimiter_rejects_bad_escapes() {
    assert!(parse_delimiter("U+").is_err());
    assert!(parse_delimiter("U+41").is_err(), "shorter than 4 hex digits");
    assert!(parse_delimiter("U41").is_err(), "shorter than 4 hex digits");
    assert!(parse_delimiter("U+000041").is_err(), "longer than 4 hex digits");
    assert!(parse_delimiter("U000041").is_err(), "longer than 4 hex digits");
    assert!(parse_delimiter("U+D800").is_err(), "CESU-8 surrogate");
    assert!(parse_delimiter("U+DFFF").is_err(), "CESU-8 surrogate");
    assert!(parse_delimiter("U+110000").is_err(), "beyond the Unicode range");
    assert!(parse_delimiter("U++41").is_err(), "a sign is not a code point");
    assert!(parse_delimiter("U+003G").is_err(), "non-hex digit in 4-char escape");
    assert!(parse_delimiter("U+ZZ").is_err());
}

#[test]
fn parse_delimiter_rejects_newlines() {
    assert!(parse_delimiter("\n").is_err(), "literal newline cannot be a delimiter");
    assert!(parse_delimiter("U+000A").is_err(), "U+000A newline cannot be a delimiter");
    assert!(parse_delimiter("U000A").is_err(), "U000A newline cannot be a delimiter");
}

#[test]
fn parse_delimiter_rejects_multi_character_input() {
    assert!(parse_delimiter("").is_err());
    assert!(parse_delimiter("ab").is_err());
    assert!(parse_delimiter("::").is_err());
    // One grapheme cluster, two code points
    assert!(parse_delimiter("e\u{301}").is_err());
    assert!(parse_delimiter("\r\n").is_err());
}

#[test]
fn parse_field_spec_basics() {
    assert_eq!(parse_field_spec("1"), Ok(vec![1]));
    assert_eq!(parse_field_spec("1,2,3"), Ok(vec![1, 2, 3]));
    assert_eq!(parse_field_spec("-1"), Ok(vec![-1]));
    assert_eq!(parse_field_spec("-1,2"), Ok(vec![-1, 2]));
    assert_eq!(parse_field_spec(" 1 , 2 "), Ok(vec![1, 2]), "parts are trimmed");
    assert_eq!(parse_field_spec("1,,3"), Ok(vec![1, 3]), "empty parts are skipped");
}

#[test]
fn parse_field_spec_rejects_bad_input() {
    assert!(parse_field_spec("0").is_err(), "field numbers are 1-based");
    assert!(parse_field_spec("1,0").is_err());
    assert!(parse_field_spec("").is_err());
    assert!(parse_field_spec(",").is_err());
    assert!(parse_field_spec("abc").is_err());
    assert!(parse_field_spec("1.5").is_err());
}

#[test]
fn extract_field_positive_indices() {
    let parts = ["a", "b", "c"];
    assert_eq!(extract_field(&parts, 1), Some("a"));
    assert_eq!(extract_field(&parts, 3), Some("c"));
    assert_eq!(extract_field(&parts, 4), None);
}

#[test]
fn extract_field_negative_indices() {
    let parts = ["a", "b", "c"];
    assert_eq!(extract_field(&parts, -1), Some("c"));
    assert_eq!(extract_field(&parts, -2), Some("b"));
    assert_eq!(extract_field(&parts, -3), Some("a"));
    assert_eq!(extract_field(&parts, -4), None);
}

#[test]
fn extract_field_empty_input() {
    let parts: [&str; 0] = [];
    assert_eq!(extract_field(&parts, 1), None);
    assert_eq!(extract_field(&parts, -1), None);
}

// ---------------------------------------------------------------------------
// process_line
// ---------------------------------------------------------------------------

/// Run `process_line` and return the resulting netblocks as CIDR strings.
fn run_line(
    line: &str,
    fmt: InputFormat,
    ignore_invalid: bool,
    accept_v4: bool,
    accept_v6: bool,
) -> (bool, Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let ok = process_line(line, fmt, ignore_invalid, accept_v4, accept_v6, &mut v4, &mut v6);
    (ok, strs(&v4), strs(&v6))
}

#[test]
fn process_line_cidr_mode() {
    let (ok, v4, v6) = run_line("10.0.0.0/24", InputFormat::Cidr, false, true, true);
    assert!(ok);
    assert_eq!(v4, ["10.0.0.0/24"]);
    assert!(v6.is_empty());

    let (ok, _, v6) = run_line("2001:db8::/32", InputFormat::Cidr, false, true, true);
    assert!(ok);
    assert_eq!(v6, ["2001:db8::/32"]);
}

#[test]
fn process_line_cidr_mode_rejects_netmask_and_range() {
    assert!(!run_line("10.0.0.0/255.255.255.0", InputFormat::Cidr, false, true, true).0);
    assert!(!run_line("10.0.0.0-10.0.0.255", InputFormat::Cidr, false, true, true).0);
}

#[test]
fn process_line_range_mode() {
    let (ok, v4, _) = run_line("10.0.0.0-10.0.0.255", InputFormat::Range, false, true, true);
    assert!(ok);
    assert_eq!(v4, ["10.0.0.0/24"]);

    let (ok, _, v6) = run_line("2001:db8::-2001:db8::ffff", InputFormat::Range, false, true, true);
    assert!(ok);
    assert_eq!(v6, ["2001:db8::/112"]);

    // Non-range forms are rejected in range mode
    assert!(!run_line("10.0.0.0/24", InputFormat::Range, false, true, true).0);
    assert!(!run_line("10.0.0.1", InputFormat::Range, false, true, true).0);
}

#[test]
fn process_line_netmask_mode() {
    let (ok, v4, _) = run_line("10.0.0.0/255.255.255.0", InputFormat::Netmask, false, true, true);
    assert!(ok);
    assert_eq!(v4, ["10.0.0.0/24"]);

    let (ok, v4, _) = run_line("10.0.0.1", InputFormat::Netmask, false, true, true);
    assert!(ok, "bare addresses are still accepted");
    assert_eq!(v4, ["10.0.0.1/32"]);

    let (ok, _, v6) = run_line("2001:db8::/ffff:ffff::", InputFormat::Netmask, false, true, true);
    assert!(ok);
    assert_eq!(v6, ["2001:db8::/32"]);

    // CIDR and non-contiguous masks are rejected
    assert!(!run_line("10.0.0.0/24", InputFormat::Netmask, false, true, true).0);
    assert!(!run_line("10.0.0.0/255.0.255.0", InputFormat::Netmask, false, true, true).0);
}

#[test]
fn process_line_any_mode_accepts_every_format() {
    // This is what --exclude and --intersect use
    let cases: [(&str, &str); 4] = [
        ("10.0.0.0/24", "10.0.0.0/24"),
        ("10.0.0.0/255.255.255.0", "10.0.0.0/24"),
        ("10.0.0.0-10.0.0.255", "10.0.0.0/24"),
        ("10.0.0.1", "10.0.0.1/32"),
    ];
    for (line, expect) in cases {
        let (ok, v4, _) = run_line(line, InputFormat::Any, false, true, true);
        assert!(ok, "{:?} should parse in Any mode", line);
        assert_eq!(v4, [expect], "{:?}", line);
    }

    let v6_cases: [(&str, &str); 4] = [
        ("2001:db8::/32", "2001:db8::/32"),
        ("2001:db8::/ffff:ffff::", "2001:db8::/32"),
        ("2001:db8::-2001:db8::ffff", "2001:db8::/112"),
        ("::1", "::1/128"),
    ];
    for (line, expect) in v6_cases {
        let (ok, _, v6) = run_line(line, InputFormat::Any, false, true, true);
        assert!(ok, "{:?} should parse in Any mode", line);
        assert_eq!(v6, [expect], "{:?}", line);
    }
}

#[test]
fn process_line_masks_host_bits_by_default() {
    let (ok, v4, _) = run_line("1.2.3.4/24", InputFormat::Cidr, false, true, true);
    assert!(ok);
    assert_eq!(v4, ["1.2.3.0/24"]);
}

#[test]
fn process_line_ignore_invalid_skips_non_canonical() {
    let (ok, v4, v6) = run_line("1.2.3.4/24", InputFormat::Cidr, true, true, true);
    assert!(!ok, "a non-canonical prefix is skipped under --ignore-invalid");
    assert!(v4.is_empty() && v6.is_empty());

    // Canonical input is still accepted
    assert!(run_line("1.2.3.0/24", InputFormat::Cidr, true, true, true).0);
    // And it applies to the netmask form too
    assert!(!run_line("10.0.0.9/255.255.255.0", InputFormat::Any, true, true, true).0);
}

#[test]
fn process_line_respects_family_gating() {
    assert!(!run_line("10.0.0.0/24", InputFormat::Cidr, false, false, true).0);
    assert!(!run_line("2001:db8::/32", InputFormat::Cidr, false, true, false).0);
    assert!(!run_line("10.0.0.0-10.0.0.5", InputFormat::Range, false, false, true).0);
}

#[test]
fn process_line_rejects_garbage() {
    for line in ["", "hello", "1.2.3", "999.1.1.1", "10.0.0.0/33", "-", "10.0.0.5-10.0.0.1"] {
        assert!(
            !run_line(line, InputFormat::Any, false, true, true).0,
            "{:?} should not parse",
            line
        );
    }
}

// ---------------------------------------------------------------------------
// apply_max_length
// ---------------------------------------------------------------------------

#[test]
fn max_length_truncates_longer_prefixes() {
    let mut blocks = l4(&["10.0.0.5/32", "10.0.0.0/16"]);
    apply_max_length_v4(&mut blocks, 24);
    assert_eq!(strs(&blocks), ["10.0.0.0/24", "10.0.0.0/16"]);
}

#[test]
fn max_length_is_clamped_to_the_family_width() {
    let mut blocks = l4(&["10.0.0.5/32"]);
    apply_max_length_v4(&mut blocks, 40);
    assert_eq!(strs(&blocks), ["10.0.0.5/32"], "values above 32 are capped");
}

#[test]
fn max_length_zero_widens_to_slash_zero() {
    let mut blocks = l4(&["10.0.0.5/32"]);
    apply_max_length_v4(&mut blocks, 0);
    assert_eq!(strs(&blocks), ["0.0.0.0/0"]);
}

#[test]
fn max_length_v6() {
    let mut blocks = l6(&["2001:db8::1/128", "2001:db8::/32"]);
    apply_max_length_v6(&mut blocks, 48);
    assert_eq!(strs(&blocks), ["2001:db8::/48", "2001:db8::/32"]);

    let mut blocks = l6(&["2001:db8::1/128"]);
    apply_max_length_v6(&mut blocks, 200);
    assert_eq!(strs(&blocks), ["2001:db8::1/128"]);
}

// ---------------------------------------------------------------------------
// ParseResult
// ---------------------------------------------------------------------------

#[test]
fn parse_result_merge_sums_counters() {
    let mut a = ParseResult::new();
    a.v4.push(n4("10.0.0.0/24"));
    a.total_lines = 3;
    a.invalid_lines = 1;
    a.utf8_invalid_lines = 2;

    let mut b = ParseResult::new();
    b.v6.push(n6("2001:db8::/32"));
    b.total_lines = 4;
    b.invalid_lines = 5;
    b.utf8_invalid_lines = 6;

    a.merge(b);
    assert_eq!(a.v4.len(), 1);
    assert_eq!(a.v6.len(), 1);
    assert_eq!(a.total_lines, 7);
    assert_eq!(a.invalid_lines, 6);
    assert_eq!(a.utf8_invalid_lines, 8);
}

// ---------------------------------------------------------------------------
// read_netblocks
// ---------------------------------------------------------------------------

/// Read from an in-memory buffer in plain line mode.
fn read_lines(data: &[u8], fmt: InputFormat, field_opts: Option<&FieldOptions>) -> ParseResult {
    let mut cursor = io::Cursor::new(data.to_vec());
    read_netblocks(&mut cursor, fmt, false, true, true, field_opts).unwrap()
}

#[test]
fn read_netblocks_counts_lines() {
    let r = read_lines(b"10.0.0.0/24\n10.0.1.0/24\nnot-an-ip\n", InputFormat::Cidr, None);
    assert_eq!(r.total_lines, 3);
    assert_eq!(r.invalid_lines, 1);
    assert_eq!(r.utf8_invalid_lines, 0);
    assert_eq!(strs(&r.v4), ["10.0.0.0/24", "10.0.1.0/24"]);
}

#[test]
fn read_netblocks_skips_blank_lines() {
    let r = read_lines(b"\n\n   \n10.0.0.0/24\n", InputFormat::Cidr, None);
    assert_eq!(r.total_lines, 1);
    assert_eq!(r.invalid_lines, 0);
    assert_eq!(r.v4.len(), 1);
}

#[test]
fn read_netblocks_handles_crlf_and_surrounding_space() {
    let r = read_lines(b"  10.0.0.0/24  \r\n\t10.0.1.0/24\r\n", InputFormat::Cidr, None);
    assert_eq!(r.invalid_lines, 0);
    assert_eq!(strs(&r.v4), ["10.0.0.0/24", "10.0.1.0/24"]);
}

#[test]
fn read_netblocks_handles_missing_final_newline() {
    let r = read_lines(b"10.0.0.0/24", InputFormat::Cidr, None);
    assert_eq!(r.total_lines, 1);
    assert_eq!(r.v4.len(), 1);
}

#[test]
fn read_netblocks_strips_utf8_bom() {
    let r = read_lines(b"\xEF\xBB\xBF10.0.0.0/24\n10.0.1.0/24\n", InputFormat::Cidr, None);
    assert_eq!(r.total_lines, 2);
    assert_eq!(r.invalid_lines, 0);
    assert_eq!(strs(&r.v4), ["10.0.0.0/24", "10.0.1.0/24"]);

    // Also in delimiter/field mode
    let opts = FieldOptions { delimiter: ',', fields: vec![1] };
    let r = read_lines(b"\xEF\xBB\xBF10.0.0.0/24,host\n", InputFormat::Cidr, Some(&opts));
    assert_eq!(r.invalid_lines, 0);
    assert_eq!(strs(&r.v4), ["10.0.0.0/24"]);
}

#[test]
fn read_netblocks_counts_invalid_utf8_separately() {
    let r = read_lines(b"10.0.0.0/24\n\xff\xfe\n10.0.1.0/24\n", InputFormat::Cidr, None);
    assert_eq!(r.utf8_invalid_lines, 1);
    assert_eq!(r.total_lines, 2, "UTF-8 failures are not counted as processed lines");
    assert_eq!(r.invalid_lines, 0);
    assert_eq!(r.v4.len(), 2);
}

#[test]
fn read_netblocks_mixed_families() {
    let r = read_lines(b"10.0.0.0/24\n2001:db8::/32\n", InputFormat::Cidr, None);
    assert_eq!(r.v4.len(), 1);
    assert_eq!(r.v6.len(), 1);
    assert_eq!(r.invalid_lines, 0);
}

#[test]
fn read_netblocks_any_format_mixed_file() {
    // The shape --exclude/--intersect files are read with
    let data = b"10.0.0.0/24\n10.1.0.0/255.255.0.0\n10.2.0.0-10.2.0.255\n10.3.0.1\n";
    let r = read_lines(data, InputFormat::Any, None);
    assert_eq!(r.invalid_lines, 0);
    assert_eq!(strs(&r.v4), ["10.0.0.0/24", "10.1.0.0/16", "10.2.0.0/24", "10.3.0.1/32"]);
}

#[test]
fn read_netblocks_range_expands_to_several_prefixes() {
    let r = read_lines(b"10.0.0.1-10.0.0.6\n", InputFormat::Range, None);
    assert_eq!(r.total_lines, 1);
    assert_eq!(r.v4.len(), 4, "one line can yield several prefixes");
}

#[test]
fn read_netblocks_field_mode() {
    let opts = FieldOptions { delimiter: ',', fields: vec![2] };
    let r = read_lines(
        b"host,10.0.0.0/24,extra\nhost,10.0.1.0/24,extra\n",
        InputFormat::Cidr,
        Some(&opts),
    );
    assert_eq!(r.invalid_lines, 0);
    assert_eq!(strs(&r.v4), ["10.0.0.0/24", "10.0.1.0/24"]);
}

#[test]
fn read_netblocks_field_mode_negative_index() {
    let opts = FieldOptions { delimiter: ',', fields: vec![-1] };
    let r = read_lines(b"a,b,10.0.0.0/24\n", InputFormat::Cidr, Some(&opts));
    assert_eq!(strs(&r.v4), ["10.0.0.0/24"]);
}

#[test]
fn read_netblocks_field_mode_multiple_fields() {
    let opts = FieldOptions { delimiter: ',', fields: vec![1, 3] };
    let r = read_lines(b"10.0.0.0/24,junk,10.0.1.0/24\n", InputFormat::Cidr, Some(&opts));
    assert_eq!(r.invalid_lines, 0);
    assert_eq!(strs(&r.v4), ["10.0.0.0/24", "10.0.1.0/24"]);
}

#[test]
fn read_netblocks_field_mode_line_is_invalid_only_when_nothing_parses() {
    let opts = FieldOptions { delimiter: ',', fields: vec![1, 2] };
    // Field 2 parses, so the line counts as valid
    let r = read_lines(b"junk,10.0.0.0/24\n", InputFormat::Cidr, Some(&opts));
    assert_eq!(r.invalid_lines, 0);
    assert_eq!(r.total_lines, 1);

    let r = read_lines(b"junk,more junk\n", InputFormat::Cidr, Some(&opts));
    assert_eq!(r.invalid_lines, 1);
}

#[test]
fn read_netblocks_field_mode_counts_utf8_errors() {
    let opts = FieldOptions { delimiter: ',', fields: vec![1] };
    let r = read_lines(b"10.0.0.0/24\n\xff\n", InputFormat::Cidr, Some(&opts));
    assert_eq!(r.utf8_invalid_lines, 1);
    assert_eq!(r.total_lines, 1);
}

#[test]
fn read_netblocks_empty_input() {
    let r = read_lines(b"", InputFormat::Cidr, None);
    assert_eq!(r.total_lines, 0);
    assert!(r.v4.is_empty() && r.v6.is_empty());
}

// ---------------------------------------------------------------------------
// read_netblocks_csv
// ---------------------------------------------------------------------------

/// Read CSV text from memory.
fn read_csv(data: &str, opts: &CsvOptions, flexible: bool) -> Result<ParseResult, Box<dyn Error>> {
    read_netblocks_csv(
        Box::new(io::Cursor::new(data.as_bytes().to_vec())),
        opts,
        InputFormat::Cidr,
        false,
        true,
        true,
        flexible,
    )
}

#[test]
fn csv_by_number_extracts_the_column() {
    let r =
        read_csv("host,10.0.0.0/24\nhost2,10.0.1.0/24\n", &CsvOptions::ByNumber(1), false).unwrap();
    assert_eq!(r.total_lines, 2);
    assert_eq!(r.invalid_lines, 0);
    assert_eq!(strs(&r.v4), ["10.0.0.0/24", "10.0.1.0/24"]);
}

#[test]
fn csv_by_number_has_no_header_row() {
    // The first row is data, not a header
    let r = read_csv("name,cidr\nhost,10.0.0.0/24\n", &CsvOptions::ByNumber(1), false).unwrap();
    assert_eq!(r.total_lines, 2);
    assert_eq!(r.invalid_lines, 1, "the literal header row does not parse");
    assert_eq!(strs(&r.v4), ["10.0.0.0/24"]);
}

#[test]
fn csv_by_number_counts_missing_and_empty_fields() {
    let r = read_csv("host,\nhost2,10.0.0.0/24\n", &CsvOptions::ByNumber(1), false).unwrap();
    assert_eq!(r.invalid_lines, 1);
    assert_eq!(r.v4.len(), 1);
}

#[test]
fn csv_by_name_uses_the_header_row() {
    let r = read_csv("name,cidr\nhost,10.0.0.0/24\n", &CsvOptions::ByName("cidr".into()), false)
        .unwrap();
    assert_eq!(r.total_lines, 1, "the header row is not a data line");
    assert_eq!(strs(&r.v4), ["10.0.0.0/24"]);
}

#[test]
fn csv_by_name_trims_header_names() {
    let r = read_csv("name, cidr \nhost,10.0.0.0/24\n", &CsvOptions::ByName(" cidr".into()), false)
        .unwrap();
    assert_eq!(strs(&r.v4), ["10.0.0.0/24"]);
}

#[test]
fn csv_by_name_reports_a_missing_header() {
    let err = read_csv("name,net\nhost,10.0.0.0/24\n", &CsvOptions::ByName("cidr".into()), false)
        .unwrap_err()
        .to_string();
    assert!(err.contains("cidr"), "error should name the missing column: {}", err);
    assert!(err.contains("available"), "error should list what is available: {}", err);
}

#[test]
fn csv_quoted_fields_are_unquoted() {
    let r = read_csv("host,\"10.0.0.0/24\"\n", &CsvOptions::ByNumber(1), false).unwrap();
    assert_eq!(strs(&r.v4), ["10.0.0.0/24"]);
}

#[test]
fn csv_flexible_allows_ragged_rows() {
    let data = "a,10.0.0.0/24\nb,10.0.1.0/24,extra\n";
    let strict = read_csv(data, &CsvOptions::ByNumber(1), false).unwrap();
    assert_eq!(strict.v4.len(), 1, "the ragged row is rejected without --flexible-csv");

    let flexible = read_csv(data, &CsvOptions::ByNumber(1), true).unwrap();
    assert_eq!(flexible.v4.len(), 2);
}

#[test]
fn csv_counts_invalid_utf8() {
    let bytes = b"a,10.0.0.0/24\nb,\xff\xfe\n".to_vec();
    let r = read_netblocks_csv(
        Box::new(io::Cursor::new(bytes)),
        &CsvOptions::ByNumber(1),
        InputFormat::Cidr,
        false,
        true,
        true,
        false,
    )
    .unwrap();
    assert_eq!(r.utf8_invalid_lines, 1);
    assert_eq!(r.v4.len(), 1);
}

#[test]
fn csv_strips_utf8_bom() {
    // First column in ByNumber mode with leading BOM
    let r = read_csv("\u{FEFF}10.0.0.0/24,host\n", &CsvOptions::ByNumber(0), false).unwrap();
    assert_eq!(strs(&r.v4), ["10.0.0.0/24"]);

    // First column header in ByName mode with leading BOM
    let r = read_csv(
        "\u{FEFF}cidr,name\n10.0.0.0/24,host\n",
        &CsvOptions::ByName("cidr".into()),
        false,
    )
    .unwrap();
    assert_eq!(strs(&r.v4), ["10.0.0.0/24"]);
}

#[test]
fn csv_propagates_io_errors_instead_of_looping() {
    // Immediate I/O failure during BOM check
    let res = read_netblocks_csv(
        Box::new(FailingReader::new(b"")),
        &CsvOptions::ByNumber(0),
        InputFormat::Cidr,
        false,
        true,
        true,
        false,
    );
    assert!(res.is_err(), "immediate read error must be returned");

    // I/O failure after the first 3 bytes (inside csv::Reader::records)
    let res = read_netblocks_csv(
        Box::new(FailingReader::new(b"10.0.0.0/24\n")),
        &CsvOptions::ByNumber(0),
        InputFormat::Cidr,
        false,
        true,
        true,
        false,
    );
    assert!(res.is_err(), "mid-stream read error in ByNumber mode must be returned");

    // I/O failure after the header row in ByName mode
    let res = read_netblocks_csv(
        Box::new(FailingReader::new(b"cidr\n10.0.0.0/24\n")),
        &CsvOptions::ByName("cidr".into()),
        InputFormat::Cidr,
        false,
        true,
        true,
        false,
    );
    assert!(res.is_err(), "mid-stream read error in ByName mode must be returned");
}

// ---------------------------------------------------------------------------
// File-level readers
// ---------------------------------------------------------------------------

#[test]
fn read_from_missing_file_names_the_path() {
    let err = read_netblocks_from_file(
        "/nonexistent/raggre-test-file",
        InputFormat::Cidr,
        false,
        true,
        true,
        None,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("/nonexistent/raggre-test-file"), "message was: {}", err);
}

#[test]
fn read_csv_from_missing_file_names_the_path() {
    let err = read_netblocks_csv_from_file(
        "/nonexistent/raggre-test-file.csv",
        &CsvOptions::ByNumber(0),
        InputFormat::Cidr,
        false,
        true,
        true,
        false,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("/nonexistent/raggre-test-file.csv"), "message was: {}", err);
}

// ---------------------------------------------------------------------------
// CLI parsing
// ---------------------------------------------------------------------------

#[test]
fn cli_accepts_both_families_by_default() {
    let cli = Cli::parse_from(["raggre"]);
    assert!(cli.accept_v4() && cli.accept_v6());
}

#[test]
fn cli_family_flags() {
    let cli = Cli::parse_from(["raggre", "-4"]);
    assert!(cli.accept_v4() && !cli.accept_v6());

    let cli = Cli::parse_from(["raggre", "-6"]);
    assert!(!cli.accept_v4() && cli.accept_v6());
}

#[test]
fn cli_both_family_flags_means_both() {
    // Documented behaviour: -4 -6 is the same as giving neither
    let cli = Cli::parse_from(["raggre", "-4", "-6"]);
    assert!(cli.accept_v4() && cli.accept_v6());
}

#[test]
fn cli_input_format_flags() {
    assert!(Cli::parse_from(["raggre", "--input-range"]).input_range);
    assert!(Cli::parse_from(["raggre", "--input-netmask"]).input_netmask);
    let cli = Cli::parse_from(["raggre"]);
    assert!(!cli.input_range && !cli.input_netmask);
}

#[test]
fn cli_negative_field_spec_needs_the_equals_form() {
    let cli = Cli::try_parse_from(["raggre", "-d", ",", "--fields=-1,2"]).unwrap();
    assert_eq!(cli.fields.as_deref(), Some("-1,2"));
    assert_eq!(parse_field_spec(cli.fields.as_deref().unwrap()), Ok(vec![-1, 2]));
}

#[test]
fn cli_collects_input_files() {
    let cli = Cli::parse_from(["raggre", "a.txt", "b.txt"]);
    assert_eq!(cli.input, ["a.txt", "b.txt"]);
}

#[test]
fn cli_rejects_unknown_flags() {
    assert!(Cli::try_parse_from(["raggre", "--no-such-flag"]).is_err());
    assert!(Cli::try_parse_from(["raggre", "-m", "999"]).is_err(), "max length must fit in u8");
}

// ---------------------------------------------------------------------------
// Exit-status contract
// ---------------------------------------------------------------------------

#[test]
fn exit_status_constants() {
    assert_eq!(EXIT_ERROR, 1);
    assert_eq!(EXIT_DIFF_FOUND, 1);
    assert_eq!(EXIT_DIFF_ERROR, 2, "diff errors must be distinguishable from differences");
}

#[test]
fn exit_code_helpers() {
    assert_eq!(diff_exit_code(0), ExitCode::SUCCESS);
    assert_eq!(diff_exit_code(1), ExitCode::from(EXIT_DIFF_FOUND));
    assert_eq!(input_exit_code(0), ExitCode::SUCCESS);
    assert_eq!(input_exit_code(2), ExitCode::from(EXIT_ERROR));
}

// ---------------------------------------------------------------------------
// Property tests
// ---------------------------------------------------------------------------

#[test]
fn property_aggregate_preserves_coverage_and_is_minimal() {
    let mut rng = StdRng::seed_from_u64(0xA66_1E);
    for _ in 0..2000 {
        let count = rand_below(&mut rng, 9);
        let input: Vec<NetblockV4> = (0..count).map(|_| rand_v4_small(&mut rng)).collect();
        let before = covered_v4(&input);
        let after = aggregate_netblocks(input.clone());

        assert_eq!(covered_v4(&after), before, "coverage changed for {:?}", strs(&input));

        let mut sorted = after.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, after, "output must be sorted");

        for pair in after.windows(2) {
            assert!(!overlaps(&pair[0], &pair[1]), "output must be disjoint: {:?}", strs(&after));
            assert!(
                !are_siblings_v4(&pair[0], &pair[1]),
                "output must be fully merged: {:?}",
                strs(&after)
            );
        }
    }
}

#[test]
fn property_subtract_set_matches_set_difference() {
    let mut rng = StdRng::seed_from_u64(0x5_B7AC);
    for _ in 0..2000 {
        let a = rand_set_v4(&mut rng, 6);
        let b = rand_set_v4(&mut rng, 6);
        let expected: BTreeSet<u32> = covered_v4(&a).difference(&covered_v4(&b)).copied().collect();
        let out = subtract_set(a.clone(), &b);
        assert_eq!(covered_v4(&out), expected, "a={:?} b={:?}", strs(&a), strs(&b));

        let mut sorted = out.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, out, "output must be sorted");
    }
}

#[test]
fn property_intersect_sets_matches_set_intersection() {
    let mut rng = StdRng::seed_from_u64(0x1_47EC);
    for _ in 0..2000 {
        let a = rand_set_v4(&mut rng, 6);
        let b = rand_set_v4(&mut rng, 6);
        let expected: BTreeSet<u32> =
            covered_v4(&a).intersection(&covered_v4(&b)).copied().collect();
        let out = intersect_sets(&a, &b);
        assert_eq!(covered_v4(&out), expected, "a={:?} b={:?}", strs(&a), strs(&b));

        let mut sorted = out.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, out, "output must be sorted");
    }
}

#[test]
fn property_subtract_then_intersect_is_empty() {
    let mut rng = StdRng::seed_from_u64(0xDEAD_BEEF);
    for _ in 0..1000 {
        let a = rand_set_v4(&mut rng, 6);
        let b = rand_set_v4(&mut rng, 6);
        let remainder = subtract_set(a, &b);
        assert!(
            intersect_sets(&remainder, &b).is_empty(),
            "what is left after subtracting b must not meet b"
        );
    }
}

#[test]
fn property_range_to_prefixes_v4_covers_exactly() {
    let mut rng = StdRng::seed_from_u64(0x4_2A9E);
    for _ in 0..3000 {
        let a = rand_u32(&mut rng);
        let b = rand_u32(&mut rng);
        let (start, end) = if a <= b { (a, b) } else { (b, a) };

        let blocks = range_to_prefixes_v4(start, end);
        assert!(!blocks.is_empty());
        assert_eq!(u32::from(blocks[0].network), start, "first block must start at `start`");
        assert_eq!(end_v4(blocks.last().unwrap()), end, "last block must end at `end`");

        for pair in blocks.windows(2) {
            assert!(pair[0].is_contiguous_with(&pair[1]), "blocks must tile the range");
        }

        let total: u128 = blocks.iter().map(addr_count_v4).sum();
        assert_eq!(total, (end - start) as u128 + 1, "range {}..={}", start, end);
    }
}

#[test]
fn property_range_to_prefixes_v6_covers_exactly() {
    let mut rng = StdRng::seed_from_u64(0x6_2A9E);
    for _ in 0..2000 {
        let a = rand_u128(&mut rng);
        let b = rand_u128(&mut rng);
        let (start, end) = if a <= b { (a, b) } else { (b, a) };

        let blocks = range_to_prefixes_v6(start, end);
        assert!(!blocks.is_empty());
        assert_eq!(u128::from(blocks[0].network), start);

        for pair in blocks.windows(2) {
            assert!(pair[0].is_contiguous_with(&pair[1]));
        }

        // A /0 covers 2^128 addresses, which cannot be summed in u128
        if blocks.iter().any(|b| addr_count_v6(b).is_none()) {
            assert_eq!(blocks.len(), 1);
            assert_eq!((start, end), (0, u128::MAX));
        } else {
            let total: u128 = blocks.iter().map(|b| addr_count_v6(b).unwrap()).sum();
            assert_eq!(total, end - start + 1);
        }
    }
}

#[test]
fn property_input_range_round_trips_through_output_range() {
    let mut rng = StdRng::seed_from_u64(0x120_1D);
    for _ in 0..2000 {
        let a = rand_u32(&mut rng);
        let b = rand_u32(&mut rng);
        let (start, end) = if a <= b { (a, b) } else { (b, a) };

        let blocks = aggregate_netblocks(range_to_prefixes_v4(start, end));
        let rendered = format_blocks(&blocks, OutputFormat::Range);
        assert_eq!(
            rendered,
            [format!("{}-{}", Ipv4Addr::from(start), Ipv4Addr::from(end))],
            "a contiguous range must render as exactly one range"
        );
    }
}

#[test]
fn property_format_blocks_range_produces_maximal_ranges() {
    let mut rng = StdRng::seed_from_u64(0xFB_9A5);
    for _ in 0..2000 {
        let blocks = rand_set_v4(&mut rng, 8);
        if blocks.is_empty() {
            continue;
        }
        let ranges = format_blocks(&blocks, OutputFormat::Range);
        assert!(ranges.len() <= blocks.len());

        // Re-parse the ranges and check they cover the same addresses
        let mut reparsed = Vec::new();
        for r in &ranges {
            let (s, e) = parse_range_v4(r).expect("range mode must emit parseable ranges");
            reparsed.extend(range_to_prefixes_v4(s, e));
        }
        assert_eq!(covered_v4(&aggregate_netblocks(reparsed)), covered_v4(&blocks));

        // No two emitted ranges may touch, or they should have been merged
        for pair in ranges.windows(2) {
            let (_, first_end) = parse_range_v4(&pair[0]).unwrap();
            let (second_start, _) = parse_range_v4(&pair[1]).unwrap();
            assert!(first_end + 1 < second_start, "adjacent ranges were not merged: {:?}", ranges);
        }
    }
}

#[test]
fn property_dedup_contained_leaves_no_containment() {
    let mut rng = StdRng::seed_from_u64(0xDED0_9E);
    for _ in 0..2000 {
        let count = rand_below(&mut rng, 9);
        let input: Vec<NetblockV4> = (0..count).map(|_| rand_v4_small(&mut rng)).collect();
        let before = covered_v4(&input);
        let out = dedup_contained(input);
        assert_eq!(covered_v4(&out), before, "dedup must not change coverage");
        for i in 0..out.len() {
            for j in 0..out.len() {
                if i != j {
                    assert!(!out[i].contains(&out[j]), "{} contains {}", out[i], out[j]);
                }
            }
        }
    }
}

#[test]
fn property_parse_ipv4_fast_matches_std() {
    let mut rng = StdRng::seed_from_u64(0x194_FA57);
    for _ in 0..5000 {
        let ip = Ipv4Addr::from(rand_u32(&mut rng));
        let s = ip.to_string();
        assert_eq!(parse_ipv4_fast(&s), Some(ip));
    }
    for edge in [
        "",
        "0.0.0.0",
        "255.255.255.255",
        "00.0.0.0",
        "01.2.3.4",
        "1.02.3.4",
        "1.2.3.04",
        "1.2.3.00",
        "256.0.0.1",
        "1.2.3.4.",
        ".1.2.3.4",
        "+1.2.3.4",
        "1.2.3",
        "1.2.3.4.5",
        "1.2.3.4a",
        "999.999.999.999",
    ] {
        assert_eq!(parse_ipv4_fast(edge), Ipv4Addr::from_str(edge).ok(), "input {:?}", edge);
    }
}

#[test]
fn property_parse_and_write_ipv6_fast_match_std() {
    let mut rng = StdRng::seed_from_u64(0x196_FA57);
    for _ in 0..5000 {
        // Generate addresses with varied zero-runs so RFC 5952 compression ties and
        // edge cases are thoroughly exercised.
        let mut segs = [0u16; 8];
        for seg in &mut segs {
            if rand_below(&mut rng, 3) != 0 {
                *seg = (rand_u32(&mut rng) & 0xffff) as u16;
            }
        }
        let ip = Ipv6Addr::from(segs);
        let std_str = ip.to_string();
        assert_eq!(parse_ipv6_fast(&std_str), Some(ip), "parse {:?}", std_str);
        assert_eq!(
            parse_ipv6_fast(&std_str.to_uppercase()),
            Some(ip),
            "parse uppercase {:?}",
            std_str
        );

        let mut fast_buf = Vec::new();
        write_ipv6_fast(ip, &mut fast_buf).unwrap();
        assert_eq!(String::from_utf8(fast_buf).unwrap(), std_str, "format {:?}", ip);
    }

    for edge in [
        "::",
        "::1",
        "::0",
        "1::",
        "::ffff:192.0.2.1",
        "::192.0.2.1",
        "2001:db8::1",
        "2001:0db8:0000:0000:0000:0000:0000:0001",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ":",
        ":::",
        ":1",
        "1:",
        "1:::",
        "::1::2",
        "1:2:3:4:5:6:7::8",
        "1:2:3:4:5:6:7:8::",
        "1:2:3:4:5:6:7:8:9",
        "00001::1",
        "1:2:3:4:5:6:7",
        "2001:db8::g",
        "",
        "10.0.0.1",
    ] {
        let std_res = Ipv6Addr::from_str(edge).ok();
        assert_eq!(parse_ipv6_fast(edge), std_res, "input {:?}", edge);
        if let Some(ip) = std_res {
            let mut fast_buf = Vec::new();
            write_ipv6_fast(ip, &mut fast_buf).unwrap();
            assert_eq!(String::from_utf8(fast_buf).unwrap(), ip.to_string());
        }
    }
}

#[test]
fn read_netblocks_handles_buffer_boundaries_and_invalid_utf8_across_chunks() {
    // Use a tiny 7-byte BufReader so lines, BOM, and invalid UTF-8 sequences all
    // cross internal buffer boundaries.
    let mut input = Vec::new();
    input.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    input.extend_from_slice(b"10.0.0.0/24\n");
    input.extend_from_slice(b"\xff\xfeinvalid_utf8_spanning_chunks\n");
    input.extend_from_slice(" \u{00A0}10.0.1.0/24\x0B \n".as_bytes());
    input.extend_from_slice(b"2001:db8::/32"); // no trailing newline

    let mut reader = io::BufReader::with_capacity(7, &input[..]);
    let r = read_netblocks(&mut reader, InputFormat::Cidr, false, true, true, None).unwrap();
    assert_eq!(r.utf8_invalid_lines, 1);
    assert_eq!(r.total_lines, 3);
    assert_eq!(r.invalid_lines, 0);
    assert_eq!(strs(&aggregate_netblocks(r.v4)), ["10.0.0.0/23"]);
    assert_eq!(strs(&aggregate_netblocks(r.v6)), ["2001:db8::/32"]);
}

#[test]
fn subtract_many_excludes_from_slash8_is_exact() {
    let mut rng = StdRng::seed_from_u64(0xE_C10D);
    let mut excludes = Vec::with_capacity(2000);
    let mut unique_hosts = BTreeSet::new();
    for _ in 0..2000 {
        let host = 0x0a00_0000u32 | (rand_u32(&mut rng) & 0x00ff_ffff);
        unique_hosts.insert(host);
        excludes.push(NetblockV4::new(Ipv4Addr::from(host), 32));
    }
    let main_set = build_range_set(l4(&["10.0.0.0/8"]));
    let excl_set = build_range_set(excludes);
    let rem = subtract_range_sets(main_set, excl_set);
    assert_eq!(rem.len(), (1u64 << 24) - unique_hosts.len() as u64);
    for &h in &unique_hosts {
        assert!(!rem.contains(h));
    }
}

// ---------------------------------------------------------------------------
// Featureset 1: --invert, --gaps, --within
// ---------------------------------------------------------------------------

#[test]
fn invert_range_set_v4_edges() {
    let empty_inv = invert_range_set(RangeSetBlaze::<u32>::new());
    assert_eq!(
        strs(&sorted_ranges_to_netblocks::<NetblockV4>(empty_inv.into_ranges())),
        ["0.0.0.0/0"]
    );

    let full_inv = invert_range_set(build_range_set(l4(&["0.0.0.0/0"])));
    assert!(full_inv.is_empty());

    let half_inv = invert_range_set(build_range_set(l4(&["0.0.0.0/1"])));
    assert_eq!(
        strs(&sorted_ranges_to_netblocks::<NetblockV4>(half_inv.into_ranges())),
        ["128.0.0.0/1"]
    );

    let zero_inv = invert_range_set(build_range_set(l4(&["0.0.0.0/32"])));
    assert_eq!(zero_inv.first(), Some(1));
    assert_eq!(zero_inv.last(), Some(u32::MAX));
    assert_eq!(zero_inv.len(), (1u64 << 32) - 1);

    let max_inv = invert_range_set(build_range_set(l4(&["255.255.255.255/32"])));
    assert_eq!(max_inv.first(), Some(0));
    assert_eq!(max_inv.last(), Some(u32::MAX - 1));
    assert_eq!(max_inv.len(), (1u64 << 32) - 1);
}

#[test]
fn invert_range_set_v6_edges() {
    let empty_inv = invert_range_set(RangeSetBlaze::<u128>::new());
    assert_eq!(strs(&sorted_ranges_to_netblocks::<NetblockV6>(empty_inv.into_ranges())), ["::/0"]);

    let full_inv = invert_range_set(build_range_set(l6(&["::/0"])));
    assert!(full_inv.is_empty());

    let half_inv = invert_range_set(build_range_set(l6(&["::/1"])));
    assert_eq!(
        strs(&sorted_ranges_to_netblocks::<NetblockV6>(half_inv.into_ranges())),
        ["8000::/1"]
    );
}

#[test]
fn gaps_of_range_set_v4_and_v6() {
    // Empty or single contiguous range has no interior gaps
    assert!(gaps_of_range_set(RangeSetBlaze::<u32>::new()).is_empty());
    assert!(gaps_of_range_set(build_range_set(l4(&["10.0.0.0/24", "10.0.1.0/24"]))).is_empty());

    // Interior holes between disjoint ranges
    let set = build_range_set(l4(&["10.0.0.0/24", "10.0.2.0/24", "10.0.4.0/24"]));
    let gaps = gaps_of_range_set(set);
    assert_eq!(
        strs(&sorted_ranges_to_netblocks::<NetblockV4>(gaps.into_ranges())),
        ["10.0.1.0/24", "10.0.3.0/24"]
    );

    // Extreme endpoints: 0.0.0.0 and 255.255.255.255 leave 0.0.0.1..=255.255.255.254
    let extremes = build_range_set(l4(&["0.0.0.0/32", "255.255.255.255/32"]));
    let ext_gaps = gaps_of_range_set(extremes);
    assert_eq!(ext_gaps.first(), Some(1));
    assert_eq!(ext_gaps.last(), Some(u32::MAX - 1));
    assert_eq!(ext_gaps.len(), (1u64 << 32) - 2);

    // IPv6 gaps
    let set6 = build_range_set(l6(&["2001:db8:0::/48", "2001:db8:2::/48"]));
    let gaps6 = gaps_of_range_set(set6);
    assert_eq!(
        strs(&sorted_ranges_to_netblocks::<NetblockV6>(gaps6.into_ranges())),
        ["2001:db8:1::/48"]
    );
}

#[test]
fn parse_within_specs_accepts_all_formats_and_rejects_bad_input() {
    let specs = vec![
        "10.0.0.0/24".to_string(),
        "10.0.1.0-10.0.1.255".to_string(),
        "192.168.1.0/255.255.255.0".to_string(),
        "2001:db8::/32".to_string(),
    ];
    let (w4, w6) = parse_within_specs(&specs, false, true, true).unwrap();
    assert_eq!(
        strs(&sorted_ranges_to_netblocks::<NetblockV4>(w4.into_ranges())),
        ["10.0.0.0/23", "192.168.1.0/24"]
    );
    assert_eq!(
        strs(&sorted_ranges_to_netblocks::<NetblockV6>(w6.into_ranges())),
        ["2001:db8::/32"]
    );

    // Rejects wrong family when gated
    assert!(parse_within_specs(&["2001:db8::/32".to_string()], false, true, false).is_err());
    assert!(parse_within_specs(&["10.0.0.0/8".to_string()], false, false, true).is_err());

    // Rejects non-canonical when --ignore-invalid is set
    assert!(parse_within_specs(&["10.0.0.5/24".to_string()], true, true, true).is_err());
    assert!(parse_within_specs(&["10.0.0.5/24".to_string()], false, true, true).is_ok());

    // Rejects empty / garbage
    assert!(parse_within_specs(&["".to_string()], false, true, true).is_err());
    assert!(parse_within_specs(&["not-an-ip".to_string()], false, true, true).is_err());
}

#[test]
fn cli_parses_invert_gaps_and_repeatable_within() {
    let c = Cli::try_parse_from([
        "raggre",
        "-4",
        "--invert",
        "--within",
        "10.0.0.0/8",
        "--within",
        "172.16.0.0/12",
    ])
    .unwrap();
    assert!(c.invert);
    assert!(!c.gaps);
    assert_eq!(c.within, ["10.0.0.0/8", "172.16.0.0/12"]);

    let g = Cli::try_parse_from(["raggre", "-4", "--gaps"]).unwrap();
    assert!(g.gaps);
    assert!(!g.invert);
}

#[test]
fn property_invert_is_involution_and_gaps_partition_span() {
    let mut rng = StdRng::seed_from_u64(0x147E_A76A);
    for _ in 0..1000 {
        let blocks = rand_set_v4(&mut rng, 8);
        let set = build_range_set(blocks);

        // Double complement equals the original set.
        let double_inv = invert_range_set(invert_range_set(set.clone()));
        assert_eq!(double_inv, set);

        // Gaps are disjoint from the set and together tile first..=last.
        let gaps = gaps_of_range_set(set.clone());
        assert!(set.is_disjoint(&gaps));
        if let (Some(first), Some(last)) = (set.first(), set.last()) {
            let combined = &set | &gaps;
            let expected = RangeSetBlaze::from_iter([first..=last]);
            assert_eq!(combined, expected);
        } else {
            assert!(gaps.is_empty());
        }
    }
}

// ---------------------------------------------------------------------------
// Featureset 2: repeatable --exclude/--intersect, --intersect-union, --intersect-all
// ---------------------------------------------------------------------------

#[test]
fn multiway_intersect_v4_and_v6() {
    assert!(multiway_intersect::<u32>(Vec::new()).is_empty());

    let a = build_range_set(l4(&["10.0.0.0/22"]));
    let b = build_range_set(l4(&["10.0.1.0/24", "10.0.2.0/24", "192.168.0.0/24"]));
    let c = build_range_set(l4(&["10.0.2.0/23"]));
    let common = multiway_intersect(vec![a.clone(), b.clone(), c]);
    assert_eq!(
        strs(&sorted_ranges_to_netblocks::<NetblockV4>(common.into_ranges())),
        ["10.0.2.0/24"]
    );

    // Any empty input short-circuits to empty
    assert!(multiway_intersect(vec![a, RangeSetBlaze::new(), b]).is_empty());

    // IPv6 3-way intersection
    let v6_a = build_range_set(l6(&["2001:db8::/32"]));
    let v6_b = build_range_set(l6(&["2001:db8:1::/48", "2001:db8:2::/48"]));
    let v6_c = build_range_set(l6(&["2001:db8:2::/47"]));
    let common6 = multiway_intersect(vec![v6_a, v6_b, v6_c]);
    assert_eq!(
        strs(&sorted_ranges_to_netblocks::<NetblockV6>(common6.into_ranges())),
        ["2001:db8:2::/48"]
    );
}

#[test]
fn cli_parses_repeatable_filters_and_intersect_modes() {
    let c = Cli::try_parse_from([
        "raggre",
        "-4",
        "--exclude",
        "e1.txt",
        "--exclude",
        "e2.txt",
        "--intersect",
        "i1.txt",
        "--intersect",
        "i2.txt",
        "--intersect-union",
        "main.txt",
    ])
    .unwrap();
    assert_eq!(c.exclude, ["e1.txt", "e2.txt"]);
    assert_eq!(c.intersect, ["i1.txt", "i2.txt"]);
    assert!(c.intersect_union);
    assert!(!c.intersect_all);

    let all = Cli::try_parse_from(["raggre", "-4", "--intersect-all", "a.txt", "b.txt", "c.txt"])
        .unwrap();
    assert!(all.intersect_all);
    assert_eq!(all.input, ["a.txt", "b.txt", "c.txt"]);
}

#[test]
fn property_multiway_intersect_matches_pairwise_intersection() {
    let mut rng = StdRng::seed_from_u64(0x147E_A110);
    for _ in 0..1000 {
        let a = build_range_set(rand_set_v4(&mut rng, 6));
        let b = build_range_set(rand_set_v4(&mut rng, 6));
        let c = build_range_set(rand_set_v4(&mut rng, 6));
        let expected = intersect_range_sets(intersect_range_sets(a.clone(), b.clone()), c.clone());
        let actual = multiway_intersect(vec![a, b, c]);
        assert_eq!(actual, expected);
    }
}

// ---------------------------------------------------------------------------
// Featureset 3: --xor / --sym-diff, --xor-csv, --xor-all
// ---------------------------------------------------------------------------

#[test]
fn multiway_xor_v4_and_v6() {
    assert!(multiway_xor::<u32>(Vec::new()).is_empty());

    let a = build_range_set(l4(&["10.0.0.0/24", "10.0.1.0/24"]));
    let b = build_range_set(l4(&["10.0.1.0/24", "10.0.2.0/24"]));
    // Identical pair cancels to empty
    assert!(multiway_xor(vec![a.clone(), a.clone()]).is_empty());

    // 2-way XOR keeps addresses unique to either set
    let xor2 = multiway_xor(vec![a.clone(), b.clone()]);
    assert_eq!(
        strs(&sorted_ranges_to_netblocks::<NetblockV4>(xor2.into_ranges())),
        ["10.0.0.0/24", "10.0.2.0/24"]
    );

    // 3-way XOR keeps addresses in an odd number of sets (1 or 3)
    let c = build_range_set(l4(&["10.0.1.0/24", "10.0.3.0/24"]));
    let xor3 = multiway_xor(vec![a, b, c]);
    assert_eq!(
        strs(&sorted_ranges_to_netblocks::<NetblockV4>(xor3.into_ranges())),
        ["10.0.0.0/22"]
    );

    // IPv6 2-way XOR
    let v6_a = build_range_set(l6(&["2001:db8::/32"]));
    let v6_b = build_range_set(l6(&["2001:db8::/33", "2001:db9::/32"]));
    let xor6 = multiway_xor(vec![v6_a, v6_b]);
    assert_eq!(
        strs(&sorted_ranges_to_netblocks::<NetblockV6>(xor6.into_ranges())),
        ["2001:db8:8000::/33", "2001:db9::/32"]
    );
}

#[test]
fn cli_parses_xor_and_sym_diff_aliases() {
    let c = Cli::try_parse_from([
        "raggre",
        "-4",
        "--xor",
        "x1.txt",
        "--sym-diff",
        "x2.txt",
        "--csv-field-number",
        "1",
        "--xor-csv",
        "c1.csv",
        "--sym-diff-csv",
        "c2.csv",
        "main.txt",
    ])
    .unwrap();
    assert_eq!(c.xor, ["x1.txt", "x2.txt"]);
    assert_eq!(c.xor_csv, ["c1.csv", "c2.csv"]);
    assert!(!c.xor_all);

    let all = Cli::try_parse_from(["raggre", "-4", "--sym-diff-all", "a.txt", "b.txt"]).unwrap();
    assert!(all.xor_all);
}

#[test]
fn property_multiway_xor_identities() {
    let mut rng = StdRng::seed_from_u64(0x573D_1FF0);
    for _ in 0..1000 {
        let a = build_range_set(rand_set_v4(&mut rng, 6));
        let b = build_range_set(rand_set_v4(&mut rng, 6));
        let c = build_range_set(rand_set_v4(&mut rng, 6));

        // 2-way XOR equals (a - b) | (b - a)
        let left_only = subtract_range_sets(a.clone(), b.clone());
        let right_only = subtract_range_sets(b.clone(), a.clone());
        let expected2 = &left_only | &right_only;
        assert_eq!(multiway_xor(vec![a.clone(), b.clone()]), expected2);

        // Self-inverse: a ^ b ^ b == a
        assert_eq!(multiway_xor(vec![a.clone(), b.clone(), b.clone()]), a);

        // Associativity: multiway_xor([a, b, c]) == (a ^ b) ^ c
        let ab = multiway_xor(vec![a.clone(), b.clone()]);
        assert_eq!(multiway_xor(vec![a, b, c.clone()]), multiway_xor(vec![ab, c]));
    }
}

// ---------------------------------------------------------------------------
// Featureset 4: --contains, --lookup, --explain, --quiet
// ---------------------------------------------------------------------------

#[test]
fn eval_range_query_v4_and_v6_match_miss_and_partial() {
    // Adjacent /24s merge into 10.0.0.0..=10.0.1.255, which fully covers 10.0.0.0/23.
    let set4 = build_range_set(l4(&["10.0.0.0/24", "10.0.1.0/24"]));
    let (s_host, e_host) = n4("10.0.0.42/32").to_range_endpoints();
    assert_eq!(
        eval_range_query(&set4, s_host, e_host),
        QueryOutcome::Match(0x0a00_0000..=0x0a00_01ff)
    );

    let (s_23, e_23) = n4("10.0.0.0/23").to_range_endpoints();
    assert_eq!(eval_range_query(&set4, s_23, e_23), QueryOutcome::Match(0x0a00_0000..=0x0a00_01ff));

    // Partial coverage: 10.0.0.0/22 starts inside set4, then hits gap at 10.0.2.0..=255.255.255.255
    let (s_22, e_22) = n4("10.0.0.0/22").to_range_endpoints();
    assert_eq!(eval_range_query(&set4, s_22, e_22), QueryOutcome::Miss(0x0a00_0200..=u32::MAX));

    // Complete miss inside leading gap
    let (s_miss, e_miss) = n4("1.2.3.4/32").to_range_endpoints();
    assert_eq!(eval_range_query(&set4, s_miss, e_miss), QueryOutcome::Miss(0..=0x09ff_ffff));

    // IPv6 match & miss
    let set6 = build_range_set(l6(&["2001:db8::/32"]));
    let (s6, e6) = n6("2001:db8:1::/48").to_range_endpoints();
    let (net6_s, net6_e) = n6("2001:db8::/32").to_range_endpoints();
    assert_eq!(eval_range_query(&set6, s6, e6), QueryOutcome::Match(net6_s..=net6_e));

    let (m6_s, m6_e) = n6("2001:db9::1/128").to_range_endpoints();
    assert!(matches!(eval_range_query(&set6, m6_s, m6_e), QueryOutcome::Miss(_)));
}

#[test]
fn read_lookup_queries_handles_bom_and_invalid_utf8() {
    let mut data = Vec::new();
    data.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    data.extend_from_slice(
        b"10.0.0.1\n\xff\xfeinvalid\n  \njunk\n10.0.0.0-10.0.0.10\n2001:db8::1\n",
    );
    let mut reader = io::BufReader::new(&data[..]);
    let queries = read_lookup_queries(&mut reader, false, true, true).unwrap();
    assert_eq!(queries.len(), 3);
    assert!(matches!(&queries[0], QueryTarget::V4 { raw, .. } if raw == "10.0.0.1"));
    assert!(matches!(&queries[1], QueryTarget::V4 { raw, .. } if raw == "10.0.0.0-10.0.0.10"));
    assert!(matches!(&queries[2], QueryTarget::V6 { raw, .. } if raw == "2001:db8::1"));
}

#[test]
fn run_queries_formats_plain_explain_quiet_and_json() {
    let set4 = build_range_set(l4(&["10.0.0.0/24"]));
    let set6 = RangeSetBlaze::<u128>::new();
    let queries =
        parse_contains_specs(&["10.0.0.5".to_string(), "10.0.5.1".to_string()], false, true, true)
            .unwrap();

    // Default plain: grep-like matching queries only
    let mut plain = Vec::new();
    let (m, t) = run_queries(&queries, &set4, &set6, false, false, false, &mut plain).unwrap();
    assert_eq!((m, t), (1, 2));
    assert_eq!(String::from_utf8(plain).unwrap(), "10.0.0.5\n");

    // --explain: tab-separated match/miss with covering range or gap
    let mut explained = Vec::new();
    run_queries(&queries, &set4, &set6, true, false, false, &mut explained).unwrap();
    assert_eq!(
        String::from_utf8(explained).unwrap(),
        "10.0.0.5\tmatch\t10.0.0.0-10.0.0.255\n10.0.5.1\tmiss\t10.0.1.0-255.255.255.255\n"
    );

    // -q/--quiet: no stdout output
    let mut quiet = Vec::new();
    let (qm, qt) = run_queries(&queries, &set4, &set6, true, true, false, &mut quiet).unwrap();
    assert_eq!((qm, qt), (1, 2));
    assert!(quiet.is_empty());

    // --json: structured objects and summary
    let mut js = Vec::new();
    run_queries(&queries, &set4, &set6, false, false, true, &mut js).unwrap();
    let js_str = String::from_utf8(js).unwrap();
    assert!(js_str.contains("\"matched\": true"));
    assert!(js_str.contains("\"range\": \"10.0.0.0-10.0.0.255\""));
    assert!(js_str.contains("\"gap\": \"10.0.1.0-255.255.255.255\""));
    assert!(js_str.contains("\"total\": 2"));

    // Propagates write errors
    assert!(run_queries(&queries, &set4, &set6, false, false, false, &mut FailingWriter).is_err());
}

#[test]
fn cli_parses_contains_lookup_explain_and_quiet() {
    let c = Cli::try_parse_from([
        "raggre",
        "-4",
        "--contains",
        "10.0.0.1",
        "--contains",
        "10.0.0.0/24",
        "--explain",
        "-q",
    ])
    .unwrap();
    assert_eq!(c.contains, ["10.0.0.1", "10.0.0.0/24"]);
    assert!(c.explain);
    assert!(c.quiet);

    let l = Cli::try_parse_from(["raggre", "-4", "--lookup", "q.txt", "blocks.txt"]).unwrap();
    assert_eq!(l.lookup, ["q.txt"]);
}

#[test]
fn property_eval_range_query_matches_exact_containment() {
    let mut rng = StdRng::seed_from_u64(0x1004_0900);
    for _ in 0..1000 {
        let blocks = rand_set_v4(&mut rng, 8);
        let covered = covered_v4(&blocks);
        let set = build_range_set(blocks);

        // Query a random sub-range inside 10.0.0.0/24
        let base = u32::from(Ipv4Addr::new(10, 0, 0, 0));
        let a = base + rand_below(&mut rng, 256);
        let b = base + rand_below(&mut rng, 256);
        let (start, end) = if a <= b { (a, b) } else { (b, a) };

        let all_in = (start..=end).all(|ip| covered.contains(&ip));
        match eval_range_query(&set, start, end) {
            QueryOutcome::Match(span) => {
                assert!(all_in);
                assert!(*span.start() <= start && end <= *span.end());
            }
            QueryOutcome::Miss(gap) => {
                assert!(!all_in);
                // Every address in the reported gap must be absent from `set`
                assert!(set.is_disjoint(&RangeSetBlaze::from_iter([gap])));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Featureset 5: set-relation predicates (--is-subset, --is-superset, --is-disjoint,
//               --is-equal, --is-universal)
// ---------------------------------------------------------------------------

#[test]
fn eval_binary_predicate_v4_and_v6_all_variants() {
    let sub = build_range_set(l4(&["10.0.0.0/24"]));
    let sup = build_range_set(l4(&["10.0.0.0/16"]));
    let other = build_range_set(l4(&["192.168.0.0/24"]));
    let mixed = build_range_set(l4(&["10.0.0.0/24", "192.168.0.0/24"]));

    // Subset
    assert_eq!(eval_binary_predicate(Predicate::Subset(""), &sub, &sup, true).0, true);
    let (ok, viol) = eval_binary_predicate(Predicate::Subset(""), &mixed, &sup, true);
    assert!(!ok);
    assert_eq!(
        strs(&sorted_ranges_to_netblocks::<NetblockV4>(viol.into_ranges())),
        ["192.168.0.0/24"]
    );

    // Superset
    assert!(eval_binary_predicate(Predicate::Superset(""), &sup, &sub, true).0);
    let (ok, viol) = eval_binary_predicate(Predicate::Superset(""), &sub, &mixed, true);
    assert!(!ok);
    assert_eq!(
        strs(&sorted_ranges_to_netblocks::<NetblockV4>(viol.into_ranges())),
        ["192.168.0.0/24"]
    );

    // Disjoint
    assert!(eval_binary_predicate(Predicate::Disjoint(""), &sub, &other, true).0);
    let (ok, viol) = eval_binary_predicate(Predicate::Disjoint(""), &mixed, &sup, true);
    assert!(!ok);
    assert_eq!(
        strs(&sorted_ranges_to_netblocks::<NetblockV4>(viol.into_ranges())),
        ["10.0.0.0/24"]
    );

    // Equal (same coverage with different prefix granularity)
    let split = build_range_set(l4(&["10.0.0.0/25", "10.0.0.128/25"]));
    assert!(eval_binary_predicate(Predicate::Equal(""), &sub, &split, true).0);
    let (ok, viol) = eval_binary_predicate(Predicate::Equal(""), &sub, &mixed, true);
    assert!(!ok);
    assert_eq!(
        strs(&sorted_ranges_to_netblocks::<NetblockV4>(viol.into_ranges())),
        ["192.168.0.0/24"]
    );

    // Universal (v4 and v6)
    let full4 = build_range_set(l4(&["0.0.0.0/1", "128.0.0.0/1"]));
    assert!(eval_binary_predicate(Predicate::Universal, &full4, &RangeSetBlaze::new(), true).0);
    let half6 = build_range_set(l6(&["::/1"]));
    let (ok6, viol6) =
        eval_binary_predicate(Predicate::Universal, &half6, &RangeSetBlaze::new(), true);
    assert!(!ok6);
    assert_eq!(strs(&sorted_ranges_to_netblocks::<NetblockV6>(viol6.into_ranges())), ["8000::/1"]);
}

#[test]
fn write_predicate_output_modes() {
    let viol4 = build_range_set(l4(&["192.168.0.0/24"]));
    let empty6 = RangeSetBlaze::<u128>::new();

    // Default silent
    let mut out = Vec::new();
    write_predicate_output(
        Predicate::Subset("a"),
        false,
        &viol4,
        &empty6,
        false,
        false,
        false,
        OutputFormat::Cidr,
        &mut out,
    )
    .unwrap();
    assert!(out.is_empty());

    // --explain emits violations on failure, empty on success
    let mut out = Vec::new();
    write_predicate_output(
        Predicate::Subset("a"),
        false,
        &viol4,
        &empty6,
        true,
        false,
        false,
        OutputFormat::Cidr,
        &mut out,
    )
    .unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), "192.168.0.0/24\n");

    let mut out = Vec::new();
    write_predicate_output(
        Predicate::Subset("a"),
        true,
        &RangeSetBlaze::new(),
        &empty6,
        true,
        false,
        false,
        OutputFormat::Cidr,
        &mut out,
    )
    .unwrap();
    assert!(out.is_empty());

    // --json without --explain
    let mut out = Vec::new();
    write_predicate_output(
        Predicate::Disjoint("b"),
        true,
        &RangeSetBlaze::new(),
        &empty6,
        false,
        false,
        true,
        OutputFormat::Cidr,
        &mut out,
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "{\n  \"predicate\": \"is_disjoint\",\n  \"result\": true\n}\n"
    );

    // --json with --explain includes violations4/violations6
    let mut out = Vec::new();
    write_predicate_output(
        Predicate::Subset("a"),
        false,
        &viol4,
        &empty6,
        true,
        false,
        true,
        OutputFormat::Range,
        &mut out,
    )
    .unwrap();
    let s = String::from_utf8(out).unwrap();
    assert!(s.contains("\"predicate\": \"is_subset\""));
    assert!(s.contains("\"result\": false"));
    assert!(s.contains("\"192.168.0.0-192.168.0.255\""));

    // -q suppresses JSON too
    let mut out = Vec::new();
    write_predicate_output(
        Predicate::Equal("a"),
        false,
        &viol4,
        &empty6,
        true,
        true,
        true,
        OutputFormat::Cidr,
        &mut out,
    )
    .unwrap();
    assert!(out.is_empty());

    // Write errors propagate
    assert!(
        write_predicate_output(
            Predicate::Subset("a"),
            false,
            &viol4,
            &empty6,
            true,
            false,
            false,
            OutputFormat::Cidr,
            &mut FailingWriter,
        )
        .is_err()
    );
}

#[test]
fn cli_parses_predicate_flags() {
    assert_eq!(
        Cli::try_parse_from(["raggre", "--is-subset", "ref.txt"]).unwrap().is_subset.as_deref(),
        Some("ref.txt")
    );
    assert_eq!(
        Cli::try_parse_from(["raggre", "--is-superset", "ref.txt"]).unwrap().is_superset.as_deref(),
        Some("ref.txt")
    );
    assert_eq!(
        Cli::try_parse_from(["raggre", "--is-disjoint", "ref.txt"]).unwrap().is_disjoint.as_deref(),
        Some("ref.txt")
    );
    assert_eq!(
        Cli::try_parse_from(["raggre", "--is-equal", "ref.txt"]).unwrap().is_equal.as_deref(),
        Some("ref.txt")
    );
    assert!(Cli::try_parse_from(["raggre", "-4", "--is-universal"]).unwrap().is_universal);
}

#[test]
fn property_predicates_match_set_identities() {
    let mut rng = StdRng::seed_from_u64(0x9A3D_1CA7);
    for _ in 0..1000 {
        let a = build_range_set(rand_set_v4(&mut rng, 6));
        let b = build_range_set(rand_set_v4(&mut rng, 6));

        let diff_ab = subtract_range_sets(a.clone(), b.clone());
        let diff_ba = subtract_range_sets(b.clone(), a.clone());
        let inter = intersect_range_sets(a.clone(), b.clone());
        let xor_ab = multiway_xor(vec![a.clone(), b.clone()]);

        let (sub_ok, sub_v) = eval_binary_predicate(Predicate::Subset(""), &a, &b, true);
        assert_eq!(sub_ok, diff_ab.is_empty());
        assert_eq!(sub_v, diff_ab);

        let (sup_ok, sup_v) = eval_binary_predicate(Predicate::Superset(""), &a, &b, true);
        assert_eq!(sup_ok, diff_ba.is_empty());
        assert_eq!(sup_v, diff_ba);

        let (dis_ok, dis_v) = eval_binary_predicate(Predicate::Disjoint(""), &a, &b, true);
        assert_eq!(dis_ok, inter.is_empty());
        assert_eq!(dis_v, inter);

        let (eq_ok, eq_v) = eval_binary_predicate(Predicate::Equal(""), &a, &b, true);
        assert_eq!(eq_ok, xor_ab.is_empty());
        assert_eq!(eq_v, xor_ab);
    }
}
