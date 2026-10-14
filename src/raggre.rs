use clap::Parser;
use std::error::Error;
use std::fmt;
use std::io::{self, BufRead, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::ExitCode;
use std::str::FromStr;
use unicode_segmentation::UnicodeSegmentation;

// ---------------------------------------------------------------------------
// Exit statuses
// ---------------------------------------------------------------------------

/// Generic failure (matches `ExitCode::FAILURE`).
const EXIT_ERROR: u8 = 1;

/// --diff/--diff-aggregated: differences were found.
const EXIT_DIFF_FOUND: u8 = 1;

/// --diff/--diff-aggregated: the comparison could not be performed. Errors use
/// a separate status so callers can tell them apart from "differences found".
const EXIT_DIFF_ERROR: u8 = 2;

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

#[derive(Parser)]
#[command(
    name = "raggre",
    version,
    author = "Sami Farin",
    about = "Aggregates IPv4 and IPv6 netblocks"
)]
struct Cli {
    /// Process IPv4 addresses. Giving both -4 and -6 is the same as giving
    /// neither: both address families are processed.
    #[arg(short = '4')]
    ipv4_only: bool,

    /// Process IPv6 addresses. Giving both -4 and -6 is the same as giving
    /// neither: both address families are processed.
    #[arg(short = '6')]
    ipv6_only: bool,

    /// Expect IP ranges (start-end) instead of CIDR prefixes.
    /// Cannot be combined with --input-netmask.
    #[arg(long)]
    input_range: bool,

    /// Expect network/netmask input (e.g. 10.0.0.0/255.255.255.0 or, for IPv6,
    /// 2001:db8::/ffff:ffff::) instead of CIDR prefixes; bare addresses are
    /// still accepted. Non-contiguous masks such as 255.0.255.0 are rejected.
    /// Cannot be combined with --input-range.
    #[arg(long)]
    input_netmask: bool,

    /// Output aggregated results as IP ranges instead of CIDR prefixes
    #[arg(long)]
    output_range: bool,

    /// Output as network/netmask (e.g. 10.0.0.0/255.255.255.0). For IPv6 the
    /// mask is the full address form (e.g. 2001:db8::/ffff:ffff::).
    #[arg(long)]
    output_netmask: bool,

    /// Output as Cisco-style "network wildcard" (e.g. 10.0.0.0 0.0.0.255).
    /// IPv6 has no wildcard-mask convention, so IPv6 blocks fall back to CIDR.
    #[arg(long)]
    output_wildcard: bool,

    /// Emit results as JSON: IPv4 in "results4", IPv6 in "results6". With
    /// --stats, statistics are placed in a separate "stats" object.
    /// --diff includes removed4/added4/removed6/added6.
    #[arg(long)]
    json: bool,

    /// Skip addresses that don't match their prefix
    /// (e.g. 1.2.3.4/24 must have last 8 bits zero)
    #[arg(long)]
    ignore_invalid: bool,

    /// Set maximum prefix length (longer prefixes are truncated to this length).
    /// Applies to the main input only: --exclude/--intersect files are never
    /// truncated (that would silently widen the set they describe), and the
    /// option is ignored in --diff/--diff-aggregated mode.
    #[arg(short = 'm', long = "max-length", value_name = "N")]
    max_length: Option<u8>,

    /// Subtract netblocks listed in FILE from the result. The file is always
    /// parsed in plain line mode and accepts every supported input format on
    /// any line — CIDR prefix, bare address, start-end range, or
    /// network/netmask — regardless of --input-range/--input-netmask,
    /// --csv-* and --delimiter/--fields.
    #[arg(long, value_name = "FILE")]
    exclude: Option<String>,

    /// Like --exclude, but FILE is parsed as CSV using the active
    /// --csv-field-number/--csv-field-name options (one of them is required)
    #[arg(long, value_name = "FILE")]
    exclude_csv: Option<String>,

    /// Keep only netblocks that overlap with those in FILE. The file is always
    /// parsed in plain line mode and accepts every supported input format on
    /// any line — CIDR prefix, bare address, start-end range, or
    /// network/netmask — regardless of --input-range/--input-netmask,
    /// --csv-* and --delimiter/--fields.
    #[arg(long, value_name = "FILE")]
    intersect: Option<String>,

    /// Like --intersect, but FILE is parsed as CSV using the active
    /// --csv-field-number/--csv-field-name options (one of them is required)
    #[arg(long, value_name = "FILE")]
    intersect_csv: Option<String>,

    /// Compare two files and show differences (requires exactly two input
    /// files). Exit status is 1 when differences are found, 0 when the inputs
    /// are identical, and 2 when the comparison failed.
    #[arg(long)]
    diff: bool,

    /// Like --diff, but netblocks are aggregated before comparison, so lists
    /// with identical coverage but different granularity compare as equal
    #[arg(long)]
    diff_aggregated: bool,

    /// Print aggregation statistics to stderr, and with --json stats go into the JSON document (stdout)
    #[arg(long)]
    stats: bool,

    /// Field delimiter: a single UTF-8 character or U+XXXX / UXXXX specification.
    /// CESU-8 surrogate code points are rejected.
    /// Must be used together with --fields.
    #[arg(short = 'd', long, value_name = "CHAR")]
    delimiter: Option<String>,

    /// Comma-separated list of 1-based field numbers to extract after splitting
    /// by --delimiter. Negative numbers count from the end of the line (-1 = last).
    /// Each extracted field is tried as an IP address or netblock.
    /// Must be used together with --delimiter.
    #[arg(short = 'f', long, value_name = "FIELDS", allow_negative_numbers = true)]
    fields: Option<String>,

    /// Read input as CSV and extract the field at this 1-based column number.
    /// Assumes no header row. Cannot be combined with --delimiter/--fields
    /// or --csv-field-name.
    #[arg(long, value_name = "N")]
    csv_field_number: Option<usize>,

    /// Read input as CSV and extract the field under this column header name.
    /// The header name may contain whitespace. Cannot be combined with
    /// --delimiter/--fields or --csv-field-number.
    #[arg(long, value_name = "NAME")]
    csv_field_name: Option<String>,

    /// Allow CSV rows whose field count differs from the first row
    /// (csv "flexible" mode). Requires --csv-field-number or --csv-field-name.
    #[arg(long)]
    flexible_csv: bool,

    /// Input file(s) to process; all files are read and merged, and standard
    /// input is read when no files are given. Files that cannot be read are
    /// reported to stderr and skipped (exit status 1). --diff requires
    /// exactly two files.
    #[arg(value_name = "FILE")]
    input: Vec<String>,
}

impl Cli {
    /// Accept IPv4 unless -6 was given on its own. Giving both -4 and -6 is
    /// allowed and means the same as giving neither: accept both families.
    #[inline]
    fn accept_v4(&self) -> bool {
        !self.ipv6_only || self.ipv4_only
    }

    /// Accept IPv6 unless -4 was given on its own. Giving both -4 and -6 is
    /// allowed and means the same as giving neither: accept both families.
    #[inline]
    fn accept_v6(&self) -> bool {
        !self.ipv4_only || self.ipv6_only
    }
}

// ---------------------------------------------------------------------------
// Input format selection
// ---------------------------------------------------------------------------

/// How a line of input is interpreted.
#[derive(Clone, Copy, PartialEq, Eq)]
enum InputFormat {
    /// CIDR prefixes and bare addresses (e.g. "10.0.0.0/8", "10.0.0.1")
    Cidr,
    /// start-end ranges (e.g. "10.0.0.0-10.0.0.255")
    Range,
    /// network/netmask plus bare addresses (e.g. "10.0.0.0/255.255.255.0")
    Netmask,
    /// Any of the above, decided per line. Used for --exclude/--intersect
    /// files so they accept every supported format no matter which format was
    /// selected for the main input.
    Any,
}

// ---------------------------------------------------------------------------
// Trait for generic aggregation and set operations
// ---------------------------------------------------------------------------

trait Aggregateable: Ord + Copy + fmt::Display {
    /// Return a copy of this netblock with all host bits beyond `prefix_len` cleared.
    fn canonical(self) -> Self;

    /// Return true if `other` is a subnet of `self`.
    fn contains(&self, other: &Self) -> bool;

    /// Combine sibling netblocks into one, if possible.
    fn aggregate(&self, other: &Self) -> Option<Self>;

    /// Split a netblock into its two child halves (prefix_len + 1).
    /// Returns None if already at maximum prefix length.
    fn split_halves(&self) -> Option<(Self, Self)>;

    /// Format just the first address of this prefix.
    fn display_start(&self) -> String;

    /// Format just the last address of this prefix.
    fn display_end(&self) -> String;

    /// Format as network/netmask (family-specific mask representation).
    fn display_netmask(&self) -> String;

    /// Format as a Cisco-style "network wildcard" pair (IPv4); IPv6
    /// implementations fall back to CIDR since wildcard masks are IPv4-only.
    fn display_wildcard(&self) -> String;

    /// Return true if the last address of self is immediately followed
    /// by the first address of `next` (i.e., they form a contiguous range).
    fn is_contiguous_with(&self, next: &Self) -> bool;

    /// Number of addresses covered by this prefix, as an exact u128.
    /// Returns None only for the whole IPv6 space (/0), whose count is 2^128
    /// and therefore one larger than u128::MAX.
    fn address_count(&self) -> Option<u128>;
}

// ---------------------------------------------------------------------------
// Custom error for parsing netblocks
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct NetblockParseError;

impl fmt::Display for NetblockParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid netblock format")
    }
}

impl Error for NetblockParseError {}

/// Strictly parse a prefix length: ASCII digits only (no sign, no leading
/// zeros except "0" itself), and the value must not exceed `max`.
/// Rejects forms like "+24" and "024" that u8::from_str would accept.
fn parse_prefix_strict(s: &str, max: u8) -> Option<u8> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    let prefix = s.parse::<u8>().ok()?;
    if prefix <= max { Some(prefix) } else { None }
}

/// Convert an IPv4 netmask into its prefix length.
/// Only contiguous masks are valid, which holds exactly when every set bit is
/// part of the leading run of ones; 255.0.255.0 and friends are rejected.
fn netmask_to_prefix_v4(mask: u32) -> Option<u8> {
    let ones = mask.leading_ones();
    if mask.count_ones() == ones { Some(ones as u8) } else { None }
}

/// Convert an IPv6 netmask into its prefix length (see `netmask_to_prefix_v4`).
fn netmask_to_prefix_v6(mask: u128) -> Option<u8> {
    let ones = mask.leading_ones();
    if mask.count_ones() == ones { Some(ones as u8) } else { None }
}

// ---------------------------------------------------------------------------
// NetblockV4
// ---------------------------------------------------------------------------

#[derive(Debug, Eq, PartialEq, Ord, PartialOrd, Clone, Copy)]
struct NetblockV4 {
    network: Ipv4Addr,
    prefix_len: u8,
}

impl NetblockV4 {
    /// Zero out bits beyond `prefix_len`.
    #[inline]
    fn new(network: Ipv4Addr, prefix_len: u8) -> Self {
        let masked = if prefix_len == 0 {
            0
        } else {
            let shift = 32 - prefix_len;
            (u32::from(network) >> shift) << shift
        };
        Self { network: Ipv4Addr::from(masked), prefix_len }
    }

    /// Return true if both have the same prefix_len and differ only
    /// in the last bit of the prefix (siblings in the address space).
    #[inline]
    fn aggregateable_with(&self, other: &NetblockV4) -> bool {
        if self.prefix_len != other.prefix_len || self.prefix_len == 0 {
            return false;
        }
        let shift = 32 - self.prefix_len;
        let s = u32::from(self.network) >> shift;
        let o = u32::from(other.network) >> shift;
        (s ^ o) == 1 // Ensures they differ by EXACTLY the last bit of the prefix
    }

    /// Check if a network address is canonical (i.e., all bits beyond prefix are zero)
    #[inline]
    fn is_canonical(&self) -> bool {
        if self.prefix_len == 0 {
            return u32::from(self.network) == 0;
        }
        let shift = 32 - self.prefix_len;
        let bits = u32::from(self.network);
        let masked = (bits >> shift) << shift;
        masked == bits
    }
}

impl Aggregateable for NetblockV4 {
    #[inline]
    fn canonical(self) -> Self {
        Self::new(self.network, self.prefix_len)
    }

    /// Return true if `other` is a subnet of `self`.
    #[inline]
    fn contains(&self, other: &Self) -> bool {
        if self.prefix_len > other.prefix_len {
            return false;
        }
        if self.prefix_len == 0 {
            return true; // /0 contains everything
        }
        let shift = 32 - self.prefix_len;
        ((u32::from(self.network) ^ u32::from(other.network)) >> shift) == 0
    }

    /// Combine sibling netblocks into one with prefix_len - 1.
    #[inline]
    fn aggregate(&self, other: &Self) -> Option<Self> {
        if self.aggregateable_with(other) {
            Some(Self::new(self.network, self.prefix_len - 1))
        } else {
            None
        }
    }

    #[inline]
    fn split_halves(&self) -> Option<(Self, Self)> {
        if self.prefix_len >= 32 {
            return None;
        }
        let new_len = self.prefix_len + 1;
        let left = Self::new(self.network, new_len);
        let right_bits = u32::from(self.network) | (1u32 << (31 - self.prefix_len));
        let right = Self::new(Ipv4Addr::from(right_bits), new_len);
        Some((left, right))
    }

    fn display_start(&self) -> String {
        format!("{}", self.network)
    }

    fn display_end(&self) -> String {
        let start = u32::from(self.network);
        let end = if self.prefix_len == 0 {
            u32::MAX
        } else {
            start | ((1u32 << (32 - self.prefix_len)) - 1)
        };
        format!("{}", Ipv4Addr::from(end))
    }

    fn display_netmask(&self) -> String {
        // prefix_len == 0 must be special-cased: `u32::MAX << 32` would overflow.
        let mask = if self.prefix_len == 0 { 0 } else { u32::MAX << (32 - self.prefix_len) };
        format!("{}/{}", self.network, Ipv4Addr::from(mask))
    }

    fn display_wildcard(&self) -> String {
        let mask = if self.prefix_len == 0 { 0 } else { u32::MAX << (32 - self.prefix_len) };
        let wildcard = !mask;
        format!("{} {}", self.network, Ipv4Addr::from(wildcard))
    }

    fn is_contiguous_with(&self, next: &Self) -> bool {
        let start = u32::from(self.network);
        let end = if self.prefix_len == 0 {
            u32::MAX
        } else {
            start | ((1u32 << (32 - self.prefix_len)) - 1)
        };
        end < u32::MAX && end + 1 == u32::from(next.network)
    }

    #[inline]
    fn address_count(&self) -> Option<u128> {
        // IPv4 maxes out at 2^32 addresses, which always fits in u128.
        Some(1u128 << (32 - self.prefix_len))
    }
}

impl FromStr for NetblockV4 {
    type Err = NetblockParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some((ip_str, prefix_str)) = s.split_once('/') {
            let ip = Ipv4Addr::from_str(ip_str).map_err(|_| NetblockParseError)?;
            // Strict prefix parsing: rejects "+24", "024", and values > 32
            let prefix = parse_prefix_strict(prefix_str, 32).ok_or(NetblockParseError)?;
            return Ok(Self { network: ip, prefix_len: prefix });
        }
        // No /prefix => assume /32
        if let Ok(ip) = Ipv4Addr::from_str(s) {
            return Ok(Self { network: ip, prefix_len: 32 });
        }
        Err(NetblockParseError)
    }
}

impl fmt::Display for NetblockV4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// Parse "network/netmask" (e.g. "10.0.0.0/255.255.255.0").
/// The returned netblock is not masked, so the caller can still check
/// `is_canonical()` for --ignore-invalid.
fn parse_netmask_v4(s: &str) -> Option<NetblockV4> {
    let (ip_str, mask_str) = s.split_once('/')?;
    let ip = Ipv4Addr::from_str(ip_str.trim()).ok()?;
    let mask = Ipv4Addr::from_str(mask_str.trim()).ok()?;
    let prefix = netmask_to_prefix_v4(u32::from(mask))?;
    Some(NetblockV4 { network: ip, prefix_len: prefix })
}

/// Parse a bare IPv4 address (no prefix and no mask) as a /32 netblock.
fn parse_bare_v4(s: &str) -> Option<NetblockV4> {
    Ipv4Addr::from_str(s).ok().map(|ip| NetblockV4 { network: ip, prefix_len: 32 })
}

/// Try to parse `line` as a single IPv4 netblock in the formats allowed by
/// `fmt`. Ranges are handled by the caller because one range can expand into
/// several netblocks. The formats are syntactically distinct — a netmask never
/// parses as a prefix length and vice versa — so `Any` can try them in turn
/// without ambiguity.
fn parse_netblock_v4(line: &str, fmt: InputFormat) -> Option<NetblockV4> {
    match fmt {
        InputFormat::Range => None,
        InputFormat::Cidr => line.parse::<NetblockV4>().ok(),
        InputFormat::Netmask => parse_netmask_v4(line).or_else(|| parse_bare_v4(line)),
        InputFormat::Any => parse_netmask_v4(line).or_else(|| line.parse::<NetblockV4>().ok()),
    }
}

/// Convert an arbitrary IPv4 range [start, end] into the minimal set of CIDR prefixes.
fn range_to_prefixes_v4(start: u32, end: u32) -> Vec<NetblockV4> {
    let mut prefixes = Vec::new();
    let mut cur = start;

    while cur <= end {
        // Find how many trailing zero bits `cur` has — this limits alignment
        let trailing = if cur == 0 { 32 } else { cur.trailing_zeros() };

        // Find the largest block size (power of 2) that fits within [cur, end]
        let max_size_bits = if end - cur == u32::MAX { 32 } else { (end - cur + 1).ilog2() };

        let bits = std::cmp::min(trailing, max_size_bits);
        let prefix_len = 32 - bits as u8;

        prefixes.push(NetblockV4::new(Ipv4Addr::from(cur), prefix_len));

        // Advance past this block
        let block_size: u64 = 1u64 << bits;
        let next = cur as u64 + block_size;
        if next > u32::MAX as u64 {
            break; // We've covered through 255.255.255.255
        }
        cur = next as u32;
    }

    prefixes
}

/// Parse an IPv4 range line of the form "A.B.C.D-E.F.G.H"
fn parse_range_v4(s: &str) -> Option<(u32, u32)> {
    let (start_str, end_str) = s.split_once('-')?;
    let start = Ipv4Addr::from_str(start_str.trim()).ok()?;
    let end = Ipv4Addr::from_str(end_str.trim()).ok()?;
    let start_u32 = u32::from(start);
    let end_u32 = u32::from(end);
    if start_u32 > end_u32 {
        return None;
    }
    Some((start_u32, end_u32))
}

// ---------------------------------------------------------------------------
// NetblockV6
// ---------------------------------------------------------------------------

#[derive(Debug, Eq, PartialEq, Ord, PartialOrd, Clone, Copy)]
struct NetblockV6 {
    network: Ipv6Addr,
    prefix_len: u8,
}

impl NetblockV6 {
    /// Create a new `NetblockV6`, zeroing out bits beyond `prefix_len`.
    #[inline]
    fn new(network: Ipv6Addr, prefix_len: u8) -> Self {
        // Shift-based masking
        let masked = if prefix_len == 0 {
            0
        } else {
            let shift = 128 - prefix_len;
            let bits = u128::from(network);
            (bits >> shift) << shift
        };
        Self { network: Ipv6Addr::from(masked), prefix_len }
    }

    /// True if both have the same prefix_len and differ only in the last bit of that prefix.
    #[inline]
    fn aggregateable_with(&self, other: &NetblockV6) -> bool {
        // /0 cannot be aggregated further, and prefixes must match
        if self.prefix_len != other.prefix_len || self.prefix_len == 0 {
            return false;
        }
        let shift = 128 - self.prefix_len;
        let s = u128::from(self.network) >> shift;
        let o = u128::from(other.network) >> shift;
        // XORing them should result in exactly 1 if they are perfect siblings
        (s ^ o) == 1
    }

    /// Check if an IPv6 address is canonical for its prefix (all bits beyond prefix are zero)
    #[inline]
    fn is_canonical(&self) -> bool {
        if self.prefix_len == 0 {
            return u128::from(self.network) == 0;
        }
        let shift = 128 - self.prefix_len;
        let bits = u128::from(self.network);
        let masked = (bits >> shift) << shift;
        masked == bits
    }
}

impl Aggregateable for NetblockV6 {
    #[inline]
    fn canonical(self) -> Self {
        Self::new(self.network, self.prefix_len)
    }

    /// True if `other` is fully contained in `self`.
    #[inline]
    fn contains(&self, other: &Self) -> bool {
        if self.prefix_len > other.prefix_len {
            return false;
        }
        if self.prefix_len == 0 {
            return true; // /0 contains all of IPv6 space
        }
        let shift = 128 - self.prefix_len;
        ((u128::from(self.network) ^ u128::from(other.network)) >> shift) == 0
    }

    /// Merge two siblings into a single netblock with prefix_len - 1, if possible.
    #[inline]
    fn aggregate(&self, other: &Self) -> Option<Self> {
        if self.aggregateable_with(other) {
            // We create the bigger block by using `self.network` and prefix_len - 1
            Some(Self::new(self.network, self.prefix_len - 1))
        } else {
            None
        }
    }

    #[inline]
    fn split_halves(&self) -> Option<(Self, Self)> {
        if self.prefix_len >= 128 {
            return None;
        }
        let new_len = self.prefix_len + 1;
        let left = Self::new(self.network, new_len);
        let right_bits = u128::from(self.network) | (1u128 << (127 - self.prefix_len));
        let right = Self::new(Ipv6Addr::from(right_bits), new_len);
        Some((left, right))
    }

    fn display_start(&self) -> String {
        format!("{}", self.network)
    }

    fn display_end(&self) -> String {
        let start = u128::from(self.network);
        let end = if self.prefix_len == 0 {
            u128::MAX
        } else {
            start | ((1u128 << (128 - self.prefix_len)) - 1)
        };
        format!("{}", Ipv6Addr::from(end))
    }

    fn display_netmask(&self) -> String {
        // prefix_len == 0 must be special-cased: `u128::MAX << 128` would overflow.
        let mask = if self.prefix_len == 0 { 0 } else { u128::MAX << (128 - self.prefix_len) };
        format!("{}/{}", self.network, Ipv6Addr::from(mask))
    }

    fn display_wildcard(&self) -> String {
        // IPv6 has no Cisco-style wildcard-mask convention; fall back to CIDR.
        format!("{}/{}", self.network, self.prefix_len)
    }

    fn is_contiguous_with(&self, next: &Self) -> bool {
        let start = u128::from(self.network);
        let end = if self.prefix_len == 0 {
            u128::MAX
        } else {
            start | ((1u128 << (128 - self.prefix_len)) - 1)
        };
        end < u128::MAX && end + 1 == u128::from(next.network)
    }

    #[inline]
    fn address_count(&self) -> Option<u128> {
        // A /0 covers 2^128 addresses, which is one more than u128::MAX,
        // so it cannot be represented; the caller treats None as 2^128.
        if self.prefix_len == 0 { None } else { Some(1u128 << (128 - self.prefix_len)) }
    }
}

impl FromStr for NetblockV6 {
    type Err = NetblockParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some((ip_str, prefix_str)) = s.split_once('/') {
            let ip = Ipv6Addr::from_str(ip_str).map_err(|_| NetblockParseError)?;
            // Strict prefix parsing: rejects "+64", "064", and values > 128
            let prefix = parse_prefix_strict(prefix_str, 128).ok_or(NetblockParseError)?;
            return Ok(Self { network: ip, prefix_len: prefix });
        }
        // No prefix => assume /128
        if let Ok(ip) = Ipv6Addr::from_str(s) {
            return Ok(Self { network: ip, prefix_len: 128 });
        }
        Err(NetblockParseError)
    }
}

impl fmt::Display for NetblockV6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// Parse "network/netmask" (e.g. "2001:db8::/ffff:ffff::").
/// The returned netblock is not masked, so the caller can still check
/// `is_canonical()` for --ignore-invalid.
fn parse_netmask_v6(s: &str) -> Option<NetblockV6> {
    let (ip_str, mask_str) = s.split_once('/')?;
    let ip = Ipv6Addr::from_str(ip_str.trim()).ok()?;
    let mask = Ipv6Addr::from_str(mask_str.trim()).ok()?;
    let prefix = netmask_to_prefix_v6(u128::from(mask))?;
    Some(NetblockV6 { network: ip, prefix_len: prefix })
}

/// Parse a bare IPv6 address (no prefix and no mask) as a /128 netblock.
fn parse_bare_v6(s: &str) -> Option<NetblockV6> {
    Ipv6Addr::from_str(s).ok().map(|ip| NetblockV6 { network: ip, prefix_len: 128 })
}

/// Try to parse `line` as a single IPv6 netblock in the formats allowed by
/// `fmt` (see `parse_netblock_v4`).
fn parse_netblock_v6(line: &str, fmt: InputFormat) -> Option<NetblockV6> {
    match fmt {
        InputFormat::Range => None,
        InputFormat::Cidr => line.parse::<NetblockV6>().ok(),
        InputFormat::Netmask => parse_netmask_v6(line).or_else(|| parse_bare_v6(line)),
        InputFormat::Any => parse_netmask_v6(line).or_else(|| line.parse::<NetblockV6>().ok()),
    }
}

/// Convert an arbitrary IPv6 range [start, end] into the minimal set of CIDR prefixes.
fn range_to_prefixes_v6(start: u128, end: u128) -> Vec<NetblockV6> {
    let mut prefixes = Vec::new();
    let mut cur = start;

    while cur <= end {
        // Find how many trailing zero bits `cur` has — this limits alignment
        let trailing = if cur == 0 { 128 } else { cur.trailing_zeros() };

        // Find the largest block size (power of 2) that fits within [cur, end]
        let max_size_bits = if end - cur == u128::MAX { 128 } else { (end - cur + 1).ilog2() };

        let bits = std::cmp::min(trailing, max_size_bits);
        let prefix_len = 128 - bits as u8;

        prefixes.push(NetblockV6::new(Ipv6Addr::from(cur), prefix_len));

        // A /0 covers the entire space in one block; computing block_size below
        // as `1u128 << 128` would overflow the shift, so stop once it is emitted.
        if bits >= 128 {
            break;
        }

        // Advance past this block
        let block_size: u128 = 1u128 << bits;
        match cur.checked_add(block_size) {
            Some(next) => cur = next,
            None => break, // We've covered through ffff:...:ffff
        }
    }

    prefixes
}

/// Parse an IPv6 range line of the form "addr1-addr2"
fn parse_range_v6(s: &str) -> Option<(u128, u128)> {
    let (start_str, end_str) = s.split_once('-')?;
    let start = Ipv6Addr::from_str(start_str.trim()).ok()?;
    let end = Ipv6Addr::from_str(end_str.trim()).ok()?;
    let start_u128 = u128::from(start);
    let end_u128 = u128::from(end);
    if start_u128 > end_u128 {
        return None;
    }
    Some((start_u128, end_u128))
}

// ---------------------------------------------------------------------------
// Generic aggregation — single implementation for both address families
// ---------------------------------------------------------------------------

/// Sort `netblocks` and drop every netblock that is contained in another one.
///
/// Containment implies sort order: if A contains B then A compares less than B
/// (either A.network < B.network, or the networks are equal and A has the
/// shorter prefix). A contained block can therefore only ever follow its
/// container, so comparing each element against the last kept one is enough.
/// The result is sorted and pairwise disjoint, which is the precondition of
/// `subtract_set` and `intersect_sets`.
fn dedup_contained<T: Aggregateable>(mut netblocks: Vec<T>) -> Vec<T> {
    for nb in &mut netblocks {
        *nb = nb.canonical();
    }

    if netblocks.len() <= 1 {
        return netblocks;
    }

    netblocks.sort_unstable();

    let mut deduped = Vec::with_capacity(netblocks.len());
    let mut prev = netblocks[0];

    for &current in &netblocks[1..] {
        if !prev.contains(&current) {
            deduped.push(prev);
            prev = current;
        }
        // If contained, skip current and keep prev
    }
    deduped.push(prev);
    deduped
}

/// Sort and remove contained (duplicate/subset) netblocks without merging
/// siblings.  Used by --diff so that individual prefixes are compared as-is
/// rather than being collapsed into larger blocks first (--diff-aggregated
/// aggregates the lists with aggregate_netblocks instead).
fn normalize_netblocks<T: Aggregateable>(netblocks: Vec<T>) -> Vec<T> {
    dedup_contained(netblocks)
}

/// Merge netblocks until no more merges are possible.
fn aggregate_netblocks<T: Aggregateable>(netblocks: Vec<T>) -> Vec<T> {
    if netblocks.len() <= 1 {
        return dedup_contained(netblocks);
    }

    // First pass: sort and remove contained netblocks
    let mut deduped = dedup_contained(netblocks);

    // Second pass: iteratively aggregate siblings.
    //
    // `scratch` is allocated once, before the loop, and reused as the output
    // buffer of every pass: `clear()` keeps its capacity, and the swap below
    // hands the previous pass's buffer back to be reused next time. Only two
    // buffers are ever allocated no matter how many passes are needed.
    let mut scratch: Vec<T> = Vec::with_capacity(deduped.len());

    loop {
        scratch.clear();
        let mut changed = false;
        let mut i = 0;

        while i < deduped.len() {
            let current = deduped[i];

            // Try to aggregate with next element
            if i + 1 < deduped.len()
                && let Some(aggregated) = current.aggregate(&deduped[i + 1])
            {
                scratch.push(aggregated);
                changed = true;
                i += 2; // Skip both elements
                continue;
            }

            scratch.push(current);
            i += 1;
        }

        if !changed {
            return scratch;
        }

        // Swap for the next pass: `deduped` becomes this pass's output and the
        // now-stale buffer becomes the scratch space, so neither reallocates.
        std::mem::swap(&mut deduped, &mut scratch);

        // Re-sort only if we made changes
        deduped.sort_unstable();
    }
}

// ---------------------------------------------------------------------------
// Set operations — generic for both address families
// ---------------------------------------------------------------------------

/// Return true if the two netblocks share at least one address. Two CIDR
/// blocks are either disjoint or one contains the other, so overlap is the
/// same as containment in either direction.
#[inline]
fn overlaps<T: Aggregateable>(a: &T, b: &T) -> bool {
    a.contains(b) || b.contains(a)
}

/// Return true if `a` lies entirely before `b` in the address space.
/// For disjoint blocks the derived sort order (network, then prefix length)
/// matches address order, so a plain comparison is enough.
#[inline]
fn ends_before<T: Aggregateable>(a: &T, b: &T) -> bool {
    !overlaps(a, b) && a < b
}

/// Return true if `a` lies entirely after `b` in the address space.
#[inline]
fn starts_after<T: Aggregateable>(a: &T, b: &T) -> bool {
    !overlaps(a, b) && a > b
}

/// Remove a single netblock from `block`, returning the remaining fragments.
/// Recursively splits `block` until the excluded region is carved out.
fn subtract_single<T: Aggregateable>(block: T, excl: &T) -> Vec<T> {
    if excl.contains(&block) {
        // Entire block is excluded
        return vec![];
    }
    if !block.contains(excl) {
        // No overlap at all
        return vec![block];
    }
    // block contains excl — split into halves and recurse
    let (left, right) = block.split_halves().expect("block must be larger than excl");
    let mut result = subtract_single(left, excl);
    result.extend(subtract_single(right, excl));
    result
}

/// Subtract all `excludes` from `blocks`, returning the remaining netblocks.
///
/// Both arguments must be sorted and pairwise disjoint (i.e. the output of
/// `aggregate_netblocks`), which lets this walk the two lists in parallel
/// instead of rescanning every exclude for every block. `cursor` only ever
/// moves forward, past excludes that end before the current block starts, and
/// those can never overlap a later block either since `blocks` is sorted.
fn subtract_set<T: Aggregateable>(blocks: Vec<T>, excludes: &[T]) -> Vec<T> {
    if blocks.is_empty() || excludes.is_empty() {
        return blocks;
    }

    let mut result = Vec::with_capacity(blocks.len());
    let mut cursor = 0usize;
    // Surviving fragments of the block being processed; reused across blocks.
    let mut pieces: Vec<T> = Vec::new();
    let mut carved: Vec<T> = Vec::new();

    for block in blocks {
        // Skip excludes that are done with: they end before this block starts.
        while cursor < excludes.len() && ends_before(&excludes[cursor], &block) {
            cursor += 1;
        }

        pieces.clear();
        pieces.push(block);

        // Carve out every exclude overlapping this block. `cursor` itself is
        // not advanced here: one exclude can cover several consecutive blocks,
        // so it must stay visible to the next iteration.
        let mut i = cursor;
        while i < excludes.len() && !pieces.is_empty() {
            let excl = excludes[i];
            if starts_after(&excl, &block) {
                break; // this and every later exclude are past the block
            }
            carved.clear();
            for piece in pieces.drain(..) {
                carved.extend(subtract_single(piece, &excl));
            }
            std::mem::swap(&mut pieces, &mut carved);
            i += 1;
        }

        result.extend(pieces.iter().copied());
    }

    // Re-aggregate to merge any newly-adjacent siblings
    aggregate_netblocks(result)
}

/// Intersect two sets of netblocks, keeping only the overlapping regions.
///
/// Both arguments must be sorted and pairwise disjoint (i.e. the output of
/// `aggregate_netblocks`). Because two CIDR blocks either nest or are
/// disjoint, the intersection of an overlapping pair is simply the smaller of
/// the two, and the lists can be merged in one linear pass.
fn intersect_sets<T: Aggregateable>(a: &[T], b: &[T]) -> Vec<T> {
    let mut result = Vec::new();
    let mut i = 0;
    let mut j = 0;

    while i < a.len() && j < b.len() {
        let x = a[i];
        let y = b[j];

        if x.contains(&y) {
            // y is the intersection; x may still contain further b entries
            result.push(y);
            j += 1;
        } else if y.contains(&x) {
            // x is the intersection; y may still contain further a entries
            result.push(x);
            i += 1;
        } else if x < y {
            // Disjoint and x comes first, so x cannot meet any later b entry
            i += 1;
        } else {
            j += 1;
        }
    }

    // Re-aggregate to merge siblings that became adjacent
    aggregate_netblocks(result)
}

/// Compare two sorted, deduplicated lists and write differences to `out`.
/// Lines only in `old` are prefixed with "- ", lines only in `new` with "+ ".
/// Each emitted netblock is rendered using `fmt`.
/// Returns the number of differences written.
fn diff_sorted<T: Aggregateable>(
    old: &[T],
    new: &[T],
    fmt: OutputFormat,
    out: &mut impl Write,
) -> io::Result<usize> {
    let mut diffs = 0;
    let mut i = 0;
    let mut j = 0;
    while i < old.len() && j < new.len() {
        if old[i] == new[j] {
            i += 1;
            j += 1;
        } else if old[i] < new[j] {
            writeln!(out, "- {}", format_block(&old[i], fmt))?;
            diffs += 1;
            i += 1;
        } else {
            writeln!(out, "+ {}", format_block(&new[j], fmt))?;
            diffs += 1;
            j += 1;
        }
    }
    while i < old.len() {
        writeln!(out, "- {}", format_block(&old[i], fmt))?;
        diffs += 1;
        i += 1;
    }
    while j < new.len() {
        writeln!(out, "+ {}", format_block(&new[j], fmt))?;
        diffs += 1;
        j += 1;
    }
    Ok(diffs)
}

/// Compare two sorted, deduplicated lists and collect the differences.
/// Returns (removed, added): netblocks only in `old`, and only in `new`.
fn diff_collect<T: Aggregateable>(old: &[T], new: &[T]) -> (Vec<T>, Vec<T>) {
    let mut removed = Vec::new();
    let mut added = Vec::new();
    let mut i = 0;
    let mut j = 0;
    while i < old.len() && j < new.len() {
        if old[i] == new[j] {
            i += 1;
            j += 1;
        } else if old[i] < new[j] {
            removed.push(old[i]);
            i += 1;
        } else {
            added.push(new[j]);
            j += 1;
        }
    }
    while i < old.len() {
        removed.push(old[i]);
        i += 1;
    }
    while j < new.len() {
        added.push(new[j]);
        j += 1;
    }
    (removed, added)
}

// ---------------------------------------------------------------------------
// Output helpers
// ---------------------------------------------------------------------------

/// Selected output rendering for netblocks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    /// network/prefix (e.g. 10.0.0.0/8)
    Cidr,
    /// start-end ranges, merging contiguous blocks
    Range,
    /// network/netmask (e.g. 10.0.0.0/255.0.0.0)
    Netmask,
    /// Cisco "network wildcard" (e.g. 10.0.0.0 0.255.255.255)
    Wildcard,
}

/// Render a single netblock in the given format.
/// Range mode renders this block's own span; contiguous merging across blocks
/// is only performed by `format_blocks`.
fn format_block<T: Aggregateable>(nb: &T, fmt: OutputFormat) -> String {
    match fmt {
        OutputFormat::Cidr => nb.to_string(),
        OutputFormat::Netmask => nb.display_netmask(),
        OutputFormat::Wildcard => nb.display_wildcard(),
        OutputFormat::Range => format!("{}-{}", nb.display_start(), nb.display_end()),
    }
}

/// Render aggregated netblocks into one output string per line.
/// In range mode, adjacent CIDRs are merged into contiguous ranges.
fn format_blocks<T: Aggregateable>(blocks: &[T], fmt: OutputFormat) -> Vec<String> {
    if fmt != OutputFormat::Range {
        return blocks.iter().map(|nb| format_block(nb, fmt)).collect();
    }

    let mut out = Vec::new();
    if blocks.is_empty() {
        return out;
    }
    let mut range_start = blocks[0].display_start();
    let mut range_end = blocks[0].display_end();
    for pair in blocks.windows(2) {
        if pair[0].is_contiguous_with(&pair[1]) {
            // Extend the current range
            range_end = pair[1].display_end();
        } else {
            // Emit the completed range and start a new one
            out.push(format!("{}-{}", range_start, range_end));
            range_start = pair[1].display_start();
            range_end = pair[1].display_end();
        }
    }
    // Emit the final range
    out.push(format!("{}-{}", range_start, range_end));
    out
}

/// Write pre-rendered output lines to `out`.
/// Write errors are propagated so a truncated result cannot be mistaken for a
/// successful run.
fn write_lines(lines: &[String], out: &mut impl Write) -> io::Result<()> {
    for line in lines {
        writeln!(out, "{}", line)?;
    }
    Ok(())
}

/// Sum address counts across all netblocks, returning an exact decimal string.
/// Counts are accumulated in u128; the only total that does not fit is the
/// whole IPv6 space (2^128 = u128::MAX + 1), which is reported as such.
fn total_addresses_string<T: Aggregateable>(blocks: &[T]) -> String {
    // 2^128 in decimal (u128::MAX + 1); the single value that overflows u128.
    const FULL_IPV6_SPACE: &str = "340282366920938463463374607431768211456";

    let mut sum: u128 = 0;
    for b in blocks {
        match b.address_count() {
            // None marks the IPv6 /0 block, whose count is exactly 2^128.
            None => return FULL_IPV6_SPACE.to_string(),
            Some(c) => match sum.checked_add(c) {
                Some(s) => sum = s,
                // Non-overlapping blocks total at most 2^128; overflowing u128
                // therefore means the sum is exactly 2^128.
                None => return FULL_IPV6_SPACE.to_string(),
            },
        }
    }
    sum.to_string()
}

// ---------------------------------------------------------------------------
// JSON output (dependency-free; results are arrays of plain strings)
// ---------------------------------------------------------------------------

/// Escape a string for safe inclusion inside a JSON string literal.
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// `"key": [ ... ]` member with each element on its own line, indented.
fn json_array_member(key: &str, items: &[String], indent: usize) -> String {
    let pad = "  ".repeat(indent);
    if items.is_empty() {
        return format!("{}\"{}\": []", pad, json_escape(key));
    }
    let ipad = "  ".repeat(indent + 1);
    let body = items
        .iter()
        .map(|it| format!("{}\"{}\"", ipad, json_escape(it)))
        .collect::<Vec<_>>()
        .join(",\n");
    format!("{}\"{}\": [\n{}\n{}]", pad, json_escape(key), body, pad)
}

/// `"key": <number>` member.
fn json_num_member(key: &str, val: u64, indent: usize) -> String {
    format!("{}\"{}\": {}", "  ".repeat(indent), json_escape(key), val)
}

/// `"key": "<string>"` member.
fn json_str_member(key: &str, val: &str, indent: usize) -> String {
    format!("{}\"{}\": \"{}\"", "  ".repeat(indent), json_escape(key), json_escape(val))
}

/// `"key": { ... }` member from already-rendered inner members.
fn json_object_member(key: &str, inner: &[String], indent: usize) -> String {
    let pad = "  ".repeat(indent);
    if inner.is_empty() {
        return format!("{}\"{}\": {{}}", pad, json_escape(key));
    }
    format!("{}\"{}\": {{\n{}\n{}}}", pad, json_escape(key), inner.join(",\n"), pad)
}

/// Wrap top-level members into a complete JSON object document.
fn json_document(members: &[String]) -> String {
    if members.is_empty() {
        return "{}\n".to_string();
    }
    format!("{{\n{}\n}}\n", members.join(",\n"))
}

/// Build the per-family stats sub-object (input/aggregated/addresses).
/// "aggregated" is the number of emitted result entries and always matches
/// the results arrays (with --output-range this counts merged ranges).
/// Address counts are emitted as strings because IPv6 totals exceed the range
/// of a JSON-safe integer.
fn json_family_stats(key: &str, input: usize, aggregated: usize, addresses: &str) -> String {
    let inner = vec![
        json_num_member("input", input as u64, 3),
        json_num_member("aggregated", aggregated as u64, 3),
        json_str_member("addresses", addresses, 3),
    ];
    json_object_member(key, &inner, 2)
}

// ---------------------------------------------------------------------------
// Delimiter/field extraction (cut-like UTF-8 aware processing)
// ---------------------------------------------------------------------------

/// Options for delimiter-based field extraction (cut-like mode).
struct FieldOptions {
    delimiter: char,
    fields: Vec<i32>,
}

/// Parse a delimiter specification into a single Unicode scalar value.
/// Accepts:
///   - A single UTF-8 character (e.g. ":" or "→")
///   - UXXXX or U+XXXX hex notation (e.g. "U003A" or "U+003A" for ':')
///     Exactly four hex digits are required; shorter or longer forms such as
///     "U41" or "U+00000041" are rejected.
///     Rejects CESU-8 surrogate code points (U+D800..U+DFFF).
///   - Newline (U+000A) is rejected in both notations: input is split into
///     lines before the delimiter is applied, so it could never match.
fn parse_delimiter(s: &str) -> Result<char, String> {
    // Try U+XXXX or UXXXX format
    let hex_str = if let Some(stripped) = s.strip_prefix("U+") {
        Some(stripped)
    } else {
        s.strip_prefix('U').filter(|&stripped| {
            !stripped.is_empty() && stripped.chars().all(|c| c.is_ascii_hexdigit())
        })
    };

    if let Some(hex) = hex_str {
        if hex.is_empty() {
            return Err("empty code point after 'U' prefix".to_string());
        }
        // U+XXXX means exactly four hex digits: reject "U41"-style shortcuts
        // instead of silently interpreting them as U+0041.
        if hex.len() != 4 {
            return Err(format!(
                "Unicode escape must be exactly four hex digits (U+XXXX or UXXXX): {}",
                s
            ));
        }
        // from_str_radix would accept a leading sign, which is not a code point
        if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("invalid Unicode escape: {}", s));
        }
        let code_point =
            u32::from_str_radix(hex, 16).map_err(|_| format!("invalid Unicode escape: {}", s))?;
        // Reject CESU-8 surrogates
        if (0xD800..=0xDFFF).contains(&code_point) {
            return Err(format!("CESU-8 surrogate code point U+{:04X} is not allowed", code_point));
        }
        let ch = char::from_u32(code_point)
            .ok_or_else(|| format!("invalid Unicode code point: U+{:04X}", code_point))?;
        // Newline can never match: the input is split into lines first.
        if ch == '\n' {
            return Err("newline (U+000A) cannot be used as a delimiter".to_string());
        }
        Ok(ch)
    } else {
        // Must be exactly one Unicode scalar value (one grapheme cluster of one code point)
        let graphemes: Vec<&str> = s.graphemes(true).collect();
        if graphemes.len() != 1 {
            return Err(format!(
                "delimiter must be a single character, got {} grapheme cluster(s): {:?}",
                graphemes.len(),
                s
            ));
        }
        let mut chars = graphemes[0].chars();
        let ch = chars.next().ok_or_else(|| "empty delimiter".to_string())?;
        if chars.next().is_some() {
            return Err(format!(
                "delimiter must be a single code point, \
                 {:?} is a multi-code-point grapheme cluster",
                graphemes[0]
            ));
        }
        // Same guard for a literal newline passed on the command line.
        if ch == '\n' {
            return Err("newline cannot be used as a delimiter".to_string());
        }
        Ok(ch)
    }
}

/// Parse a comma-separated list of 1-based field numbers.
/// Positive numbers index from the start (1 = first).
/// Negative numbers index from the end (-1 = last).
/// Zero is not a valid field number.
fn parse_field_spec(s: &str) -> Result<Vec<i32>, String> {
    let mut fields = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let n: i32 = part.parse().map_err(|_| format!("invalid field number: {:?}", part))?;
        if n == 0 {
            return Err("field numbers are 1-based, 0 is not valid".to_string());
        }
        fields.push(n);
    }
    if fields.is_empty() {
        return Err("no fields specified".to_string());
    }
    Ok(fields)
}

/// Extract a single field from a line split by delimiter.
/// Positive field numbers are 1-based from the start.
/// Negative field numbers count from the end (-1 = last field).
fn extract_field<'a>(parts: &[&'a str], field: i32) -> Option<&'a str> {
    let index = if field > 0 {
        (field - 1) as usize
    } else {
        // Negative: count from end (-1 = last element).
        let abs_field = field.unsigned_abs() as usize;
        if abs_field > parts.len() {
            return None;
        }
        parts.len() - abs_field
    };
    parts.get(index).copied()
}

// ---------------------------------------------------------------------------
// CSV field extraction
// ---------------------------------------------------------------------------

/// Specifies which column to extract from CSV input.
enum CsvOptions {
    /// Column by 0-based index (user provides 1-based, converted before storing).
    ByNumber(usize),
    /// Column by header name (first row is the header).
    ByName(String),
}

/// Wrap `reader` so a leading UTF-8 BOM (U+FEFF, EF BB BF) is consumed before
/// the CSV parser sees it (the csv crate does not strip it itself). Streams
/// without a BOM, or shorter than 3 bytes, are passed through byte-for-byte.
fn strip_bom_reader(mut reader: Box<dyn io::Read>) -> io::Result<Box<dyn io::Read>> {
    let mut head_bytes = [0u8; 3];
    let mut n = 0;
    // Read up to the 3 BOM bytes; the stream may legitimately be shorter.
    while n < head_bytes.len() {
        match reader.read(&mut head_bytes[n..]) {
            Ok(0) => break, // end of stream
            Ok(m) => n += m,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let head = if n == 3 && head_bytes == [0xEF, 0xBB, 0xBF] {
        Vec::new() // BOM recognized: drop all three bytes
    } else {
        head_bytes[..n].to_vec()
    };
    Ok(Box::new(io::Cursor::new(head).chain(reader)))
}

/// Read netblocks from a CSV source using the `csv` crate.
/// Extracts the specified column from each row and feeds it through `process_line`.
/// `flexible` allows rows whose field count differs from the first row.
fn read_netblocks_csv(
    reader: Box<dyn io::Read>,
    csv_opts: &CsvOptions,
    input_fmt: InputFormat,
    ignore_invalid: bool,
    accept_v4: bool,
    accept_v6: bool,
    flexible: bool,
) -> Result<ParseResult, Box<dyn Error>> {
    let mut result = ParseResult::new();

    // Strip a leading UTF-8 BOM so the first header name (--csv-field-name)
    // and the first row's first field are not misparsed.
    let reader = strip_bom_reader(reader)?;

    match csv_opts {
        CsvOptions::ByNumber(idx) => {
            let col_index = *idx;
            let mut rdr =
                csv::ReaderBuilder::new().has_headers(false).flexible(flexible).from_reader(reader);

            for row_result in rdr.records() {
                let record = match row_result {
                    Ok(r) => r,
                    Err(e) => {
                        // csv::Error can be an I/O error, a UTF-8 error, or a parse error
                        match e.kind() {
                            csv::ErrorKind::Io(_) => return Err(e.into()),
                            csv::ErrorKind::Utf8 { .. } => result.utf8_invalid_lines += 1,
                            _ => result.invalid_lines += 1,
                        }
                        continue;
                    }
                };
                result.total_lines += 1;

                if let Some(field_val) = record.get(col_index) {
                    let trimmed = field_val.trim();
                    if !trimmed.is_empty() {
                        let parsed = process_line(
                            trimmed,
                            input_fmt,
                            ignore_invalid,
                            accept_v4,
                            accept_v6,
                            &mut result.v4,
                            &mut result.v6,
                        );
                        if !parsed {
                            result.invalid_lines += 1;
                        }
                    } else {
                        result.invalid_lines += 1;
                    }
                } else {
                    result.invalid_lines += 1;
                }
            }
        }
        CsvOptions::ByName(name) => {
            let mut rdr =
                csv::ReaderBuilder::new().has_headers(true).flexible(flexible).from_reader(reader);

            // Find the column index from the header row
            let headers = rdr.headers()?.clone();
            let col_index =
                headers.iter().position(|h| h.trim() == name.trim()).ok_or_else(|| {
                    format!(
                        "CSV header {:?} not found (available: {})",
                        name,
                        headers.iter().map(|h| format!("{:?}", h)).collect::<Vec<_>>().join(", ")
                    )
                })?;

            for row_result in rdr.records() {
                let record = match row_result {
                    Ok(r) => r,
                    Err(e) => {
                        match e.kind() {
                            csv::ErrorKind::Io(_) => return Err(e.into()),
                            csv::ErrorKind::Utf8 { .. } => result.utf8_invalid_lines += 1,
                            _ => result.invalid_lines += 1,
                        }
                        continue;
                    }
                };
                result.total_lines += 1;

                if let Some(field_val) = record.get(col_index) {
                    let trimmed = field_val.trim();
                    if !trimmed.is_empty() {
                        let parsed = process_line(
                            trimmed,
                            input_fmt,
                            ignore_invalid,
                            accept_v4,
                            accept_v6,
                            &mut result.v4,
                            &mut result.v6,
                        );
                        if !parsed {
                            result.invalid_lines += 1;
                        }
                    } else {
                        result.invalid_lines += 1;
                    }
                } else {
                    result.invalid_lines += 1;
                }
            }
        }
    }

    Ok(result)
}

/// Open a file and read netblocks from it in CSV mode.
fn read_netblocks_csv_from_file(
    path: &str,
    csv_opts: &CsvOptions,
    input_fmt: InputFormat,
    ignore_invalid: bool,
    accept_v4: bool,
    accept_v6: bool,
    flexible: bool,
) -> Result<ParseResult, Box<dyn Error>> {
    // Include the file name in open and read errors for a readable message
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {}", path, e))?;
    read_netblocks_csv(
        Box::new(file),
        csv_opts,
        input_fmt,
        ignore_invalid,
        accept_v4,
        accept_v6,
        flexible,
    )
    .map_err(|e| format!("{}: {}", path, e).into())
}

// ---------------------------------------------------------------------------
// Input processing
// ---------------------------------------------------------------------------

/// Collected parse results from reading an input source.
#[derive(Debug)]
struct ParseResult {
    v4: Vec<NetblockV4>,
    v6: Vec<NetblockV6>,
    /// Non-empty lines / CSV records that were processed (lines skipped for
    /// invalid UTF-8 or CSV parse errors are not included)
    total_lines: usize,
    invalid_lines: usize,
    /// Lines or CSV records skipped because they contained invalid UTF-8
    /// (counted in all input modes)
    utf8_invalid_lines: usize,
}

impl ParseResult {
    /// Empty result with all counters at zero.
    fn new() -> Self {
        Self {
            v4: Vec::new(),
            v6: Vec::new(),
            total_lines: 0,
            invalid_lines: 0,
            utf8_invalid_lines: 0,
        }
    }

    /// Fold another input source's results into this one
    /// (used when multiple input files are given).
    fn merge(&mut self, other: ParseResult) {
        self.v4.extend(other.v4);
        self.v6.extend(other.v6);
        self.total_lines += other.total_lines;
        self.invalid_lines += other.invalid_lines;
        self.utf8_invalid_lines += other.utf8_invalid_lines;
    }
}

/// Apply --max-length clamping to a vector of IPv4 netblocks.
fn apply_max_length_v4(blocks: &mut [NetblockV4], max_len: u8) {
    let max = max_len.min(32);
    for nb in blocks.iter_mut() {
        if nb.prefix_len > max {
            *nb = NetblockV4::new(nb.network, max);
        }
    }
}

/// Apply --max-length clamping to a vector of IPv6 netblocks.
fn apply_max_length_v6(blocks: &mut [NetblockV6], max_len: u8) {
    let max = max_len.min(128);
    for nb in blocks.iter_mut() {
        if nb.prefix_len > max {
            *nb = NetblockV6::new(nb.network, max);
        }
    }
}

/// Try to parse a single line, dispatching to the appropriate address family.
/// Returns true if the line was successfully parsed into at least one netblock.
fn process_line(
    line: &str,
    input_fmt: InputFormat,
    ignore_invalid: bool,
    accept_v4: bool,
    accept_v6: bool,
    v4: &mut Vec<NetblockV4>,
    v6: &mut Vec<NetblockV6>,
) -> bool {
    // Ranges expand into several netblocks, so they are handled separately.
    // A range always contains '-', which no other accepted form does, so
    // trying it first is unambiguous even in InputFormat::Any.
    if matches!(input_fmt, InputFormat::Range | InputFormat::Any) {
        // Try IPv4 range first (dotted-decimal never contains ':')
        if accept_v4 && let Some((start, end)) = parse_range_v4(line) {
            v4.extend(range_to_prefixes_v4(start, end));
            return true;
        }
        if accept_v6 && let Some((start, end)) = parse_range_v6(line) {
            v6.extend(range_to_prefixes_v6(start, end));
            return true;
        }
    }

    // Single netblock: CIDR prefix, bare address or network/netmask,
    // depending on input_fmt. IPv4 is tried first.
    if accept_v4
        && let Some(nb) = parse_netblock_v4(line, input_fmt)
        && (!ignore_invalid || nb.is_canonical())
    {
        v4.push(NetblockV4::new(nb.network, nb.prefix_len));
        return true;
    }
    if accept_v6
        && let Some(nb) = parse_netblock_v6(line, input_fmt)
        && (!ignore_invalid || nb.is_canonical())
    {
        v6.push(NetblockV6::new(nb.network, nb.prefix_len));
        return true;
    }
    false
}

/// Read netblocks from a `BufRead` source, tracking line counts.
fn read_netblocks(
    reader: &mut dyn BufRead,
    input_fmt: InputFormat,
    ignore_invalid: bool,
    accept_v4: bool,
    accept_v6: bool,
    field_opts: Option<&FieldOptions>,
) -> Result<ParseResult, Box<dyn Error>> {
    let mut result = ParseResult::new();
    let mut buf = Vec::new();

    // UTF-8 BOM (U+FEFF) that some input files start with.
    const BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
    let mut first_line = true;

    // Read lines as raw bytes to handle non-UTF8 content
    loop {
        buf.clear();
        let bytes_read = reader.read_until(b'\n', &mut buf)?;
        if bytes_read == 0 {
            break; // End of input
        }

        if first_line {
            first_line = false;
            if buf.starts_with(&BOM) {
                buf.drain(..BOM.len());
            }
        }

        if let Some(fopts) = field_opts {
            // Delimiter/fields mode: strict UTF-8 validation
            let line_str = match std::str::from_utf8(&buf) {
                Ok(s) => s,
                Err(_) => {
                    // Invalid UTF-8: skip and count as utf8 error
                    result.utf8_invalid_lines += 1;
                    continue;
                }
            };
            // Note: the whole line is trimmed before splitting, so when the
            // delimiter itself is whitespace, leading/trailing delimiter
            // characters are removed and field numbering differs from cut(1),
            // which would see empty fields at the start/end of the line.
            let line = line_str.trim();
            if line.is_empty() {
                continue;
            }
            result.total_lines += 1;

            let parts: Vec<&str> = line.split(fopts.delimiter).collect();
            let mut any_parsed = false;

            for &field_num in &fopts.fields {
                if let Some(field_val) = extract_field(&parts, field_num) {
                    let trimmed = field_val.trim();
                    if !trimmed.is_empty() {
                        let parsed = process_line(
                            trimmed,
                            input_fmt,
                            ignore_invalid,
                            accept_v4,
                            accept_v6,
                            &mut result.v4,
                            &mut result.v6,
                        );
                        if parsed {
                            any_parsed = true;
                        }
                    }
                }
            }

            if !any_parsed {
                result.invalid_lines += 1;
            }
        } else {
            // Original mode: no delimiter/fields

            match std::str::from_utf8(&buf) {
                Ok(line_str) => {
                    let line = line_str.trim();
                    if !line.is_empty() {
                        result.total_lines += 1;
                        let parsed = process_line(
                            line,
                            input_fmt,
                            ignore_invalid,
                            accept_v4,
                            accept_v6,
                            &mut result.v4,
                            &mut result.v6,
                        );
                        if !parsed {
                            result.invalid_lines += 1;
                        }
                    }
                }
                Err(_) => {
                    // Invalid UTF-8: skip the line but count it
                    result.utf8_invalid_lines += 1;
                }
            }
        }
    }

    Ok(result)
}

/// Open a file and read netblocks from it.
fn read_netblocks_from_file(
    path: &str,
    input_fmt: InputFormat,
    ignore_invalid: bool,
    accept_v4: bool,
    accept_v6: bool,
    field_opts: Option<&FieldOptions>,
) -> Result<ParseResult, Box<dyn Error>> {
    // Include the file name in open and read errors for a readable message
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {}", path, e))?;
    let mut reader = io::BufReader::new(file);
    read_netblocks(&mut reader, input_fmt, ignore_invalid, accept_v4, accept_v6, field_opts)
        .map_err(|e| format!("{}: {}", path, e).into())
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

/// Print a validation error and terminate with `code`.
fn fail(code: u8, msg: &str) -> ! {
    eprintln!("error: {}", msg);
    std::process::exit(code as i32)
}

/// Exit code for diff mode: 0 when the inputs are identical, 1 when
/// differences were found. Errors use EXIT_DIFF_ERROR instead.
fn diff_exit_code(diff_count: usize) -> ExitCode {
    if diff_count > 0 { ExitCode::from(EXIT_DIFF_FOUND) } else { ExitCode::SUCCESS }
}

/// Exit code for normal mode: FAILURE when any input file could not be read
/// (the remaining files are still processed), SUCCESS otherwise.
fn input_exit_code(failed_files: usize) -> ExitCode {
    if failed_files > 0 { ExitCode::from(EXIT_ERROR) } else { ExitCode::SUCCESS }
}

/// Read one input file with the active parsing options (CSV or line mode).
fn read_input_file(
    cli: &Cli,
    path: &str,
    input_fmt: InputFormat,
    csv_opts: Option<&CsvOptions>,
    field_opts: Option<&FieldOptions>,
) -> Result<ParseResult, Box<dyn Error>> {
    if let Some(copts) = csv_opts {
        read_netblocks_csv_from_file(
            path,
            copts,
            input_fmt,
            cli.ignore_invalid,
            cli.accept_v4(),
            cli.accept_v6(),
            cli.flexible_csv,
        )
    } else {
        read_netblocks_from_file(
            path,
            input_fmt,
            cli.ignore_invalid,
            cli.accept_v4(),
            cli.accept_v6(),
            field_opts,
        )
    }
}

/// Read an auxiliary netblock set for --exclude/--intersect (and their --*-csv
/// variants) and return it aggregated per address family.
///
/// Auxiliary files always use `InputFormat::Any`, so every supported format is
/// accepted on any line no matter how the main input is parsed. --max-length is
/// deliberately not applied here: truncating a prefix widens the block it
/// describes, which would silently exclude (or keep) far more than the file asks
/// for.
fn read_aux_set(
    cli: &Cli,
    plain_path: Option<&String>,
    csv_path: Option<&String>,
    csv_opts: Option<&CsvOptions>,
) -> Result<(Vec<NetblockV4>, Vec<NetblockV6>), Box<dyn Error>> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();

    if let Some(path) = plain_path {
        let parsed = read_netblocks_from_file(
            path,
            InputFormat::Any,
            cli.ignore_invalid,
            cli.accept_v4(),
            cli.accept_v6(),
            None,
        )?;
        v4.extend(parsed.v4);
        v6.extend(parsed.v6);
    }

    if let Some(path) = csv_path {
        // Validated earlier: CSV options are present when --exclude-csv or
        // --intersect-csv is given
        let copts = csv_opts.expect("--exclude-csv/--intersect-csv requires CSV options");
        let parsed = read_netblocks_csv_from_file(
            path,
            copts,
            InputFormat::Any,
            cli.ignore_invalid,
            cli.accept_v4(),
            cli.accept_v6(),
            cli.flexible_csv,
        )?;
        v4.extend(parsed.v4);
        v6.extend(parsed.v6);
    }

    Ok((aggregate_netblocks(v4), aggregate_netblocks(v6)))
}

fn main() -> ExitCode {
    #[cfg(all(unix, not(miri)))]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }

    match run() {
        Ok(code) => code,
        // Errors are printed via Display for readable messages
        // (returning them from main would print the Debug representation).
        Err(e) => {
            eprintln!("error: {}", e);
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn run() -> Result<ExitCode, Box<dyn Error>> {
    let cli = Cli::parse();

    // --diff-aggregated implies diff mode
    let diff_mode = cli.diff || cli.diff_aggregated;

    // In diff mode every failure must be distinguishable from "differences
    // found", so validation errors use EXIT_DIFF_ERROR there.
    let err_code = if diff_mode { EXIT_DIFF_ERROR } else { EXIT_ERROR };

    // Validate --diff and --diff-aggregated are not combined: --diff compares
    // prefixes as-is while --diff-aggregated merges them first, so accepting
    // both would silently pick one behavior.
    if cli.diff && cli.diff_aggregated {
        fail(err_code, "--diff and --diff-aggregated cannot be used together");
    }

    // Validate flag combinations
    if diff_mode
        && (cli.exclude.is_some()
            || cli.exclude_csv.is_some()
            || cli.intersect.is_some()
            || cli.intersect_csv.is_some())
    {
        fail(
            err_code,
            "--diff/--diff-aggregated cannot be combined with \
             --exclude/--exclude-csv/--intersect/--intersect-csv",
        );
    }
    if diff_mode && cli.input.len() != 2 {
        fail(err_code, "--diff/--diff-aggregated requires exactly two input files");
    }
    if diff_mode && cli.output_range {
        fail(err_code, "--diff/--diff-aggregated cannot be combined with --output-range");
    }

    // Validate input formats are mutually exclusive
    if cli.input_range && cli.input_netmask {
        fail(err_code, "--input-range and --input-netmask are mutually exclusive");
    }

    // Validate output formats are mutually exclusive
    let fmt_count =
        [cli.output_range, cli.output_netmask, cli.output_wildcard].iter().filter(|&&b| b).count();
    if fmt_count > 1 {
        fail(
            err_code,
            "--output-range, --output-netmask, and --output-wildcard are mutually exclusive",
        );
    }

    // Validate --delimiter and --fields must be used together
    if cli.delimiter.is_some() != cli.fields.is_some() {
        fail(err_code, "--delimiter and --fields must be specified together");
    }

    // Validate --csv-field-number and --csv-field-name are mutually exclusive
    if cli.csv_field_number.is_some() && cli.csv_field_name.is_some() {
        fail(err_code, "--csv-field-number and --csv-field-name cannot be used together");
    }

    // Validate CSV options are not combined with delimiter/fields
    let has_csv = cli.csv_field_number.is_some() || cli.csv_field_name.is_some();
    let has_delim = cli.delimiter.is_some();
    if has_csv && has_delim {
        fail(
            err_code,
            "--csv-field-number/--csv-field-name cannot be combined with --delimiter/--fields",
        );
    }

    // Validate --flexible-csv requires CSV mode
    if cli.flexible_csv && !has_csv {
        fail(err_code, "--flexible-csv requires --csv-field-number or --csv-field-name");
    }

    // Validate --exclude-csv/--intersect-csv require CSV mode
    if (cli.exclude_csv.is_some() || cli.intersect_csv.is_some()) && !has_csv {
        fail(
            err_code,
            "--exclude-csv/--intersect-csv require --csv-field-number or --csv-field-name",
        );
    }

    // Validate --csv-field-number is >= 1 (1-based)
    if let Some(n) = cli.csv_field_number
        && n < 1
    {
        fail(err_code, "--csv-field-number is 1-based, 0 is not valid");
    }

    // Parse delimiter and fields into FieldOptions
    let field_opts = match (&cli.delimiter, &cli.fields) {
        (Some(delim_str), Some(fields_str)) => {
            let delimiter = match parse_delimiter(delim_str) {
                Ok(ch) => ch,
                Err(e) => fail(err_code, &format!("invalid delimiter: {}", e)),
            };
            let fields = match parse_field_spec(fields_str) {
                Ok(f) => f,
                Err(e) => fail(err_code, &format!("invalid field specification: {}", e)),
            };
            Some(FieldOptions { delimiter, fields })
        }
        _ => None,
    };

    // Parse CSV options
    let csv_opts = if let Some(n) = cli.csv_field_number {
        Some(CsvOptions::ByNumber(n - 1)) // Convert 1-based to 0-based
    } else {
        cli.csv_field_name.as_ref().map(|name| CsvOptions::ByName(name.clone()))
    };

    // Resolve input format for the main input (flags already validated as
    // mutually exclusive). --exclude/--intersect files always use
    // InputFormat::Any instead; see read_aux_set.
    let in_fmt = if cli.input_range {
        InputFormat::Range
    } else if cli.input_netmask {
        InputFormat::Netmask
    } else {
        InputFormat::Cidr
    };

    // Resolve output format (flags already validated as mutually exclusive).
    let out_fmt = if cli.output_range {
        OutputFormat::Range
    } else if cli.output_netmask {
        OutputFormat::Netmask
    } else if cli.output_wildcard {
        OutputFormat::Wildcard
    } else {
        OutputFormat::Cidr
    };

    if diff_mode {
        // Any failure during the comparison exits with EXIT_DIFF_ERROR so it
        // cannot be confused with the "differences found" status.
        return match run_diff(&cli, in_fmt, out_fmt, csv_opts.as_ref(), field_opts.as_ref()) {
            Ok(code) => Ok(code),
            Err(e) => {
                eprintln!("error: {}", e);
                Ok(ExitCode::from(EXIT_DIFF_ERROR))
            }
        };
    }

    run_aggregate(&cli, in_fmt, out_fmt, csv_opts.as_ref(), field_opts.as_ref())
}

// ---------------------------------------------------------------------------
// Diff mode — compare two files
// ---------------------------------------------------------------------------

fn run_diff(
    cli: &Cli,
    in_fmt: InputFormat,
    out_fmt: OutputFormat,
    csv_opts: Option<&CsvOptions>,
    field_opts: Option<&FieldOptions>,
) -> Result<ExitCode, Box<dyn Error>> {
    let accept_v4 = cli.accept_v4();
    let accept_v6 = cli.accept_v6();

    // --max-length is not applied here: both sides must be compared exactly as
    // written, and truncating prefixes would change what is being compared.
    let old = read_input_file(cli, &cli.input[0], in_fmt, csv_opts, field_opts)?;
    let new = read_input_file(cli, &cli.input[1], in_fmt, csv_opts, field_opts)?;

    // --diff compares prefixes as-is (contained duplicates removed);
    // --diff-aggregated merges siblings first so lists with identical
    // coverage but different granularity compare as equal.
    let (old_v4, new_v4, old_v6, new_v6) = if cli.diff_aggregated {
        (
            aggregate_netblocks(old.v4),
            aggregate_netblocks(new.v4),
            aggregate_netblocks(old.v6),
            aggregate_netblocks(new.v6),
        )
    } else {
        (
            normalize_netblocks(old.v4),
            normalize_netblocks(new.v4),
            normalize_netblocks(old.v6),
            normalize_netblocks(new.v6),
        )
    };

    // Buffered: stdout is line-buffered by default, which would cost one
    // write(2) syscall per emitted netblock.
    let mut stdout = io::BufWriter::new(io::stdout().lock());

    if cli.json {
        // JSON diff: removed/added per family, with optional per-file stats.
        let (rem4, add4) = diff_collect(&old_v4, &new_v4);
        let (rem6, add6) = diff_collect(&old_v6, &new_v6);
        let diff_count = rem4.len() + add4.len() + rem6.len() + add6.len();

        let mut members = vec![
            json_array_member("removed4", &format_blocks(&rem4, out_fmt), 1),
            json_array_member("added4", &format_blocks(&add4, out_fmt), 1),
            json_array_member("removed6", &format_blocks(&rem6, out_fmt), 1),
            json_array_member("added6", &format_blocks(&add6, out_fmt), 1),
        ];

        if cli.stats {
            let old_inner = vec![
                json_str_member("file", &cli.input[0], 3),
                json_num_member("lines", old.total_lines as u64, 3),
                json_num_member("invalid", old.invalid_lines as u64, 3),
                json_num_member("utf8_errors", old.utf8_invalid_lines as u64, 3),
                json_num_member("ipv4", old_v4.len() as u64, 3),
                json_num_member("ipv6", old_v6.len() as u64, 3),
            ];
            let new_inner = vec![
                json_str_member("file", &cli.input[1], 3),
                json_num_member("lines", new.total_lines as u64, 3),
                json_num_member("invalid", new.invalid_lines as u64, 3),
                json_num_member("utf8_errors", new.utf8_invalid_lines as u64, 3),
                json_num_member("ipv4", new_v4.len() as u64, 3),
                json_num_member("ipv6", new_v6.len() as u64, 3),
            ];
            let stats_inner = vec![
                json_object_member("old", &old_inner, 2),
                json_object_member("new", &new_inner, 2),
            ];
            members.push(json_object_member("stats", &stats_inner, 1));
        }

        write!(stdout, "{}", json_document(&members))?;
        stdout.flush()?;
        return Ok(diff_exit_code(diff_count));
    }

    let mut diff_count = 0;
    if accept_v4 {
        diff_count += diff_sorted(&old_v4, &new_v4, out_fmt, &mut stdout)?;
    }
    if accept_v6 {
        diff_count += diff_sorted(&old_v6, &new_v6, out_fmt, &mut stdout)?;
    }
    // Flush before the stats go to stderr so the two streams stay in order
    stdout.flush()?;

    // Statistics are informational; a failure to write them to stderr does not
    // invalidate the result, so those errors stay ignored.
    if cli.stats {
        let mut stderr = io::stderr().lock();
        let _ = writeln!(stderr, "--- {}", cli.input[0]);
        let _ = writeln!(
            stderr,
            "  Lines: {}  Invalid: {}  UTF-8 errors: {}  IPv4: {}  IPv6: {}",
            old.total_lines,
            old.invalid_lines,
            old.utf8_invalid_lines,
            old_v4.len(),
            old_v6.len()
        );
        let _ = writeln!(stderr, "+++ {}", cli.input[1]);
        let _ = writeln!(
            stderr,
            "  Lines: {}  Invalid: {}  UTF-8 errors: {}  IPv4: {}  IPv6: {}",
            new.total_lines,
            new.invalid_lines,
            new.utf8_invalid_lines,
            new_v4.len(),
            new_v6.len()
        );
    }

    Ok(diff_exit_code(diff_count))
}

// ---------------------------------------------------------------------------
// Normal mode — aggregate (with optional exclude / intersect)
// ---------------------------------------------------------------------------

fn run_aggregate(
    cli: &Cli,
    in_fmt: InputFormat,
    out_fmt: OutputFormat,
    csv_opts: Option<&CsvOptions>,
    field_opts: Option<&FieldOptions>,
) -> Result<ExitCode, Box<dyn Error>> {
    let accept_v4 = cli.accept_v4();
    let accept_v6 = cli.accept_v6();

    // Number of input files that could not be read; they are reported to
    // stderr but do not abort processing of the remaining files
    let mut failed_files = 0usize;

    // Read all input files (or stdin when none are given) and merge them
    let mut parsed = if cli.input.is_empty() {
        if let Some(copts) = csv_opts {
            read_netblocks_csv(
                Box::new(io::stdin()),
                copts,
                in_fmt,
                cli.ignore_invalid,
                accept_v4,
                accept_v6,
                cli.flexible_csv,
            )?
        } else {
            let mut reader = io::BufReader::new(io::stdin());
            read_netblocks(
                &mut reader,
                in_fmt,
                cli.ignore_invalid,
                accept_v4,
                accept_v6,
                field_opts,
            )?
        }
    } else {
        let mut acc = ParseResult::new();
        for path in &cli.input {
            match read_input_file(cli, path, in_fmt, csv_opts, field_opts) {
                Ok(parsed) => acc.merge(parsed),
                // Report the failing file but keep processing the rest
                Err(e) => {
                    eprintln!("error: {}", e);
                    failed_files += 1;
                }
            }
        }
        acc
    };

    // Apply --max-length clamping if requested. This is done here, on the main
    // input only, so it can never widen an --exclude/--intersect set.
    if let Some(max_len) = cli.max_length {
        apply_max_length_v4(&mut parsed.v4, max_len);
        apply_max_length_v6(&mut parsed.v6, max_len);
    }

    let v4_before = parsed.v4.len();
    let v6_before = parsed.v6.len();

    let mut result_v4 = aggregate_netblocks(parsed.v4);
    let mut result_v6 = aggregate_netblocks(parsed.v6);

    // Apply --exclude / --exclude-csv if specified.
    // --exclude is always parsed in plain line mode accepting any supported
    // format; --exclude-csv uses the active --csv-field-number/--csv-field-name
    // options to pick the column and then parses it the same way.
    if cli.exclude.is_some() || cli.exclude_csv.is_some() {
        let (excl_v4, excl_v6) =
            read_aux_set(cli, cli.exclude.as_ref(), cli.exclude_csv.as_ref(), csv_opts)?;

        if accept_v4 && !excl_v4.is_empty() {
            result_v4 = subtract_set(result_v4, &excl_v4);
        }
        if accept_v6 && !excl_v6.is_empty() {
            result_v6 = subtract_set(result_v6, &excl_v6);
        }
    }

    // Apply --intersect / --intersect-csv if specified.
    // --intersect is always parsed in plain line mode accepting any supported
    // format; --intersect-csv uses the active
    // --csv-field-number/--csv-field-name options.
    if cli.intersect.is_some() || cli.intersect_csv.is_some() {
        let (isect_v4, isect_v6) =
            read_aux_set(cli, cli.intersect.as_ref(), cli.intersect_csv.as_ref(), csv_opts)?;

        // An empty intersect set removes everything, which is easy to cause by
        // pointing at the wrong file, so say so instead of printing nothing.
        if accept_v4 && isect_v4.is_empty() && !result_v4.is_empty() {
            eprintln!("warning: no IPv4 netblocks read for --intersect; dropping all IPv4 results");
        }
        if accept_v6 && isect_v6.is_empty() && !result_v6.is_empty() {
            eprintln!("warning: no IPv6 netblocks read for --intersect; dropping all IPv6 results");
        }

        if accept_v4 {
            result_v4 = intersect_sets(&result_v4, &isect_v4);
        }
        if accept_v6 {
            result_v6 = intersect_sets(&result_v6, &isect_v6);
        }
    }

    // Render output lines once so the emitted results and the "aggregated"
    // stats report the same entry counts (with --output-range, contiguous
    // CIDRs merge into fewer range entries than there are netblocks).
    let out4 = if accept_v4 { format_blocks(&result_v4, out_fmt) } else { Vec::new() };
    let out6 = if accept_v6 { format_blocks(&result_v6, out_fmt) } else { Vec::new() };

    // Output aggregated netblocks to stdout. Buffered: stdout is line-buffered
    // by default, which would cost one write(2) syscall per emitted netblock.
    let mut stdout = io::BufWriter::new(io::stdout().lock());

    if cli.json {
        // JSON: results4 / results6 arrays, plus an optional separate stats object.
        let mut members =
            vec![json_array_member("results4", &out4, 1), json_array_member("results6", &out6, 1)];

        if cli.stats {
            let mut stats_inner = vec![
                json_num_member("lines", parsed.total_lines as u64, 2),
                json_num_member("invalid", parsed.invalid_lines as u64, 2),
                json_num_member("utf8_errors", parsed.utf8_invalid_lines as u64, 2),
            ];
            if accept_v4 {
                stats_inner.push(json_family_stats(
                    "ipv4",
                    v4_before,
                    out4.len(),
                    &total_addresses_string(&result_v4),
                ));
            }
            if accept_v6 {
                stats_inner.push(json_family_stats(
                    "ipv6",
                    v6_before,
                    out6.len(),
                    &total_addresses_string(&result_v6),
                ));
            }
            members.push(json_object_member("stats", &stats_inner, 1));
        }

        write!(stdout, "{}", json_document(&members))?;
        stdout.flush()?;
        return Ok(input_exit_code(failed_files));
    }

    write_lines(&out4, &mut stdout)?;
    write_lines(&out6, &mut stdout)?;
    // Flush before the stats go to stderr so the two streams stay in order
    stdout.flush()?;

    // Print statistics to stderr if requested. These are informational, so a
    // failure to write them does not invalidate the result already on stdout.
    if cli.stats {
        let mut stderr = io::stderr().lock();
        let _ = writeln!(
            stderr,
            "Lines: {}  Invalid: {}  UTF-8 errors: {}",
            parsed.total_lines, parsed.invalid_lines, parsed.utf8_invalid_lines
        );
        if accept_v4 {
            let _ = writeln!(
                stderr,
                "IPv4: {} -> {} aggregated ({} addresses)",
                v4_before,
                out4.len(),
                total_addresses_string(&result_v4)
            );
        }
        if accept_v6 {
            let _ = writeln!(
                stderr,
                "IPv6: {} -> {} aggregated ({} addresses)",
                v6_before,
                out6.len(),
                total_addresses_string(&result_v6)
            );
        }
    }

    Ok(input_exit_code(failed_files))
}

#[cfg(test)]
mod tests;
