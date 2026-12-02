use clap::Parser;
use range_set_blaze::{
    CheckSortedDisjoint, Integer, MultiwayRangeSetBlaze, RangeOnce, RangeSetBlaze, UIntPlusOne,
};
use std::error::Error;
use std::fmt;
use std::io::{self, BufRead, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;
use std::process::ExitCode;
use std::str::FromStr;
use unicode_segmentation::UnicodeSegmentation;

/// Buffer size (64 KiB) used for buffered file/stdin reads and stdout writes.
const IO_BUF_CAPACITY: usize = 64 * 1024;

/// 2^128 in decimal (`u128::MAX + 1`); the single IPv6 total that overflows `u128`.
const FULL_IPV6_SPACE: &str = "340282366920938463463374607431768211456";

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

/// --contains/--lookup: query did not match.
const EXIT_QUERY_MISS: u8 = 1;

/// --contains/--lookup: query could not be evaluated (validation/I/O error).
const EXIT_QUERY_ERROR: u8 = 2;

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

    /// Subtract netblocks listed in FILE from the result (repeatable). Each
    /// file is always parsed in plain line mode and accepts every supported
    /// input format on any line — CIDR prefix, bare address, start-end range,
    /// or network/netmask — regardless of --input-range/--input-netmask,
    /// --csv-* and --delimiter/--fields.
    #[arg(long, value_name = "FILE")]
    exclude: Vec<String>,

    /// Like --exclude, but FILE is parsed as CSV using the active
    /// --csv-field-number/--csv-field-name options (repeatable; one of the CSV
    /// field options is required).
    #[arg(long, value_name = "FILE")]
    exclude_csv: Vec<String>,

    /// Keep only netblocks that overlap with those in FILE (repeatable). When
    /// repeated, each file narrows the result sequentially (AND: `main & F1 & F2`);
    /// add --intersect-union to merge filter files by union (OR: `main & (F1 | F2)`).
    /// Always parsed in plain line mode accepting every supported input format.
    #[arg(long, value_name = "FILE")]
    intersect: Vec<String>,

    /// Like --intersect, but FILE is parsed as CSV using the active
    /// --csv-field-number/--csv-field-name options (repeatable; one of the CSV
    /// field options is required).
    #[arg(long, value_name = "FILE")]
    intersect_csv: Vec<String>,

    /// Combine multiple --intersect / --intersect-csv files by union (OR:
    /// `main & (F1 | F2 | ...)`) instead of intersecting sequentially (AND).
    /// Requires at least one --intersect or --intersect-csv option.
    #[arg(long)]
    intersect_union: bool,

    /// Compute the multiway intersection across all positional input files
    /// (`file1 & file2 & ...`) instead of their union. Requires at least two
    /// input files. Cannot be combined with --xor-all or
    /// --diff/--diff-aggregated.
    #[arg(long)]
    intersect_all: bool,

    /// Compute the symmetric difference (XOR) with netblocks in FILE
    /// (repeatable; alias: --sym-diff). Emits addresses present in an odd
    /// number of sets (`main ^ F1 ^ F2 ...`). Always parsed in plain line mode
    /// accepting every supported input format. Cannot be combined with
    /// --diff/--diff-aggregated.
    #[arg(long, visible_alias = "sym-diff", value_name = "FILE")]
    xor: Vec<String>,

    /// Like --xor, but FILE is parsed as CSV using the active
    /// --csv-field-number/--csv-field-name options (repeatable; alias:
    /// --sym-diff-csv; one of the CSV field options is required).
    #[arg(long, visible_alias = "sym-diff-csv", value_name = "FILE")]
    xor_csv: Vec<String>,

    /// Compute the multiway symmetric difference (XOR) across all positional
    /// input files (`file1 ^ file2 ^ ...`) instead of their union (alias:
    /// --sym-diff-all). Emits addresses present in an odd number of files.
    /// Requires at least two input files. Cannot be combined with
    /// --intersect-all or --diff/--diff-aggregated.
    #[arg(long, visible_alias = "sym-diff-all")]
    xor_all: bool,

    /// Output the complement of the aggregated result (all addresses not in the
    /// result). With --within, computes `within \ result` instead of inverting
    /// across the full /0 space. When neither -4 nor -6 is specified, only
    /// address families present in the input are inverted. Cannot be combined
    /// with --gaps or --diff/--diff-aggregated.
    #[arg(long)]
    invert: bool,

    /// Output uncovered interior gaps strictly between the first and last
    /// covered address of each address family. With --within, restricts input
    /// to --within before computing interior gaps. Cannot be combined with
    /// --invert or --diff/--diff-aggregated.
    #[arg(long)]
    gaps: bool,

    /// Restrict output to addresses within the given CIDR, bare IP, netmask, or
    /// start-end range (repeatable). Standalone, acts as an inline intersection;
    /// with --invert, computes `within \ result`; with --gaps, finds interior
    /// gaps inside the bounded space. Cannot be combined with
    /// --diff/--diff-aggregated.
    #[arg(long, value_name = "SPEC")]
    within: Vec<String>,

    /// Check whether the aggregated result contains every specified IP, CIDR,
    /// netmask, or range (repeatable). Emits matching queries by default; use
    /// --explain for match/miss + covering range or gap, -q/--quiet for exit
    /// status only, or --json for structured output. Exit status: 0 if all
    /// queries match, 1 if any misses, 2 on error. Cannot be combined with
    /// --lookup or --diff/--diff-aggregated.
    #[arg(long, value_name = "SPEC")]
    contains: Vec<String>,

    /// Batch-lookup queries from FILE (one IP, CIDR, netmask, or range per
    /// line; repeatable). Emits matching query lines by default (grep-like);
    /// use --explain for match/miss + covering range or gap, -q/--quiet for
    /// exit status only, or --json for structured output. Exit status: 0 if at
    /// least one query matches, 1 if none match, 2 on error. Cannot be combined
    /// with --contains or --diff/--diff-aggregated.
    #[arg(long, value_name = "FILE")]
    lookup: Vec<String>,

    /// Show detailed match/miss explanations (including the covering range or
    /// uncovered gap) for --contains/--lookup queries, or violating/missing
    /// blocks for --is-* predicates.
    #[arg(long)]
    explain: bool,

    /// Suppress standard output for --contains/--lookup queries and --is-*
    /// predicates (exit status only).
    #[arg(short = 'q', long)]
    quiet: bool,

    /// Test whether the aggregated result is a subset of FILE (every address
    /// in the result is also covered by FILE). Exits 0 if true, 1 if false,
    /// 2 on error. Silent by default; use --explain for violating blocks or
    /// --json for JSON output.
    #[arg(long, value_name = "FILE")]
    is_subset: Option<String>,

    /// Test whether the aggregated result is a superset of FILE (every address
    /// in FILE is covered by the result). Exits 0 if true, 1 if false, 2 on
    /// error. Silent by default; use --explain for missing blocks or --json
    /// for JSON output.
    #[arg(long, value_name = "FILE")]
    is_superset: Option<String>,

    /// Test whether the aggregated result is disjoint from FILE (zero shared
    /// addresses). Exits 0 if true, 1 if false, 2 on error. Silent by default;
    /// use --explain for overlapping blocks or --json for JSON output.
    #[arg(long, value_name = "FILE")]
    is_disjoint: Option<String>,

    /// Test whether the aggregated result covers the exact same addresses as
    /// FILE. Exits 0 if true, 1 if false, 2 on error. Silent by default; use
    /// --explain for differing blocks or --json for JSON output.
    #[arg(long, value_name = "FILE")]
    is_equal: Option<String>,

    /// Test whether the aggregated result covers the entire active address
    /// space (0.0.0.0/0 and/or ::/0). Exits 0 if true, 1 if false, 2 on error.
    /// Silent by default; use --explain for uncovered blocks or --json for
    /// JSON output.
    #[arg(long)]
    is_universal: bool,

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
    /// Native integer address type used by `RangeSetBlaze`.
    type Addr: Integer;

    /// Lazy iterator yielding the minimal CIDR prefixes covering an inclusive range.
    type PrefixIter: Iterator<Item = Self>;

    /// Return a copy of this netblock with all host bits beyond `prefix_len` cleared.
    fn canonical(self) -> Self;

    /// Return true if `other` is a subnet of `self`.
    fn contains(&self, other: &Self) -> bool;

    /// Return the inclusive `(start, end)` address bounds covered by this netblock
    /// after masking off any host bits.
    fn to_range_endpoints(self) -> (Self::Addr, Self::Addr);

    /// Iterate over the minimal set of CIDR prefixes covering `start..=end`.
    fn range_prefixes(start: Self::Addr, end: Self::Addr) -> Self::PrefixIter;

    /// Format just the first address of this prefix.
    fn display_start(&self) -> String;

    /// Format just the last address of this prefix.
    fn display_end(&self) -> String;

    /// Format as network/netmask (family-specific mask representation).
    fn display_netmask(&self) -> String;

    /// Format as a Cisco-style "network wildcard" pair (IPv4); IPv6
    /// implementations fall back to CIDR since wildcard masks are IPv4-only.
    fn display_wildcard(&self) -> String;

    /// Write this netblock in `fmt` directly to `out` without intermediate `String` allocation.
    fn write_formatted(&self, fmt: OutputFormat, out: &mut impl Write) -> io::Result<()>;

    /// Write a merged inclusive address range `start..=end` directly to `out`.
    fn write_range(start: Self::Addr, end: Self::Addr, out: &mut impl Write) -> io::Result<()>;

    /// Return true if the last address of self is immediately followed
    /// by the first address of `next` (i.e., they form a contiguous range).
    fn is_contiguous_with(&self, next: &Self) -> bool;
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

/// Fixed-capacity stack byte buffer for panic-free, allocation-free formatting.
struct StackBuf<const N: usize> {
    data: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    #[inline]
    const fn new() -> Self {
        Self { data: [0; N], len: 0 }
    }

    #[inline]
    fn push(&mut self, byte: u8) {
        if let Some(slot) = self.data.get_mut(self.len) {
            *slot = byte;
            self.len += 1;
        }
    }

    #[inline]
    fn push_slice(&mut self, bytes: &[u8]) {
        if let Some(dst) = self.data.get_mut(self.len..self.len + bytes.len()) {
            dst.copy_from_slice(bytes);
            self.len += bytes.len();
        }
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        self.data.get(..self.len).unwrap_or(&self.data)
    }
}

/// Convert a 4-bit nibble (`0..=15`) to its lowercase ASCII hex byte.
#[inline]
const fn hex_digit(nibble: u8) -> u8 {
    if nibble < 10 { b'0' + nibble } else { b'a' + (nibble - 10) }
}

/// Write a `u8` in decimal into `buf`.
#[inline]
fn push_u8_dec<const N: usize>(val: u8, buf: &mut StackBuf<N>) {
    if val >= 100 {
        let rem = val % 100;
        buf.push_slice(&[b'0' + val / 100, b'0' + rem / 10, b'0' + rem % 10]);
    } else if val >= 10 {
        buf.push_slice(&[b'0' + val / 10, b'0' + val % 10]);
    } else {
        buf.push(b'0' + val);
    }
}

/// Write an IPv4 address in dotted-decimal form into `buf`.
#[inline]
fn push_ipv4<const N: usize>(ip: Ipv4Addr, buf: &mut StackBuf<N>) {
    let [a, b, c, d] = ip.octets();
    push_u8_dec(a, buf);
    buf.push(b'.');
    push_u8_dec(b, buf);
    buf.push(b'.');
    push_u8_dec(c, buf);
    buf.push(b'.');
    push_u8_dec(d, buf);
}

/// Write a `u16` in lowercase hexadecimal (no leading zeros) into `buf`.
#[inline]
fn push_u16_hex<const N: usize>(val: u16, buf: &mut StackBuf<N>) {
    let mut started = false;
    for shift in [12u32, 8, 4] {
        let nibble = ((val >> shift) & 0xf) as u8;
        if nibble != 0 || started {
            buf.push(hex_digit(nibble));
            started = true;
        }
    }
    buf.push(hex_digit((val & 0xf) as u8));
}

/// Write an IPv6 address in RFC 5952 canonical form directly to `out`.
/// Addresses with leading zero groups (`::/80`, covering `::`, `::1`, IPv4-compatible,
/// and IPv4-mapped forms) delegate to `Ipv6Addr::Display` so special dotted-quad
/// formatting stays identical to `std`.
#[inline]
fn write_ipv6_fast(ip: Ipv6Addr, out: &mut impl Write) -> io::Result<()> {
    let segs = ip.segments();
    if (segs[0] | segs[1] | segs[2] | segs[3] | segs[4]) == 0 {
        return write!(out, "{ip}");
    }
    // Find the longest run of consecutive zero segments (length >= 2); first run wins ties.
    let mut best_start = 0usize;
    let mut best_len = 0usize;
    let mut cur_start = 0usize;
    let mut cur_len = 0usize;
    for (i, &seg) in segs.iter().enumerate() {
        if seg == 0 {
            if cur_len == 0 {
                cur_start = i;
            }
            cur_len += 1;
            if cur_len > best_len {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            cur_len = 0;
        }
    }

    let mut buf = StackBuf::<40>::new();
    if best_len >= 2 {
        for (i, &seg) in segs.iter().take(best_start).enumerate() {
            if i > 0 {
                buf.push(b':');
            }
            push_u16_hex(seg, &mut buf);
        }
        buf.push_slice(b"::");
        for (i, &seg) in segs.iter().skip(best_start + best_len).enumerate() {
            if i > 0 {
                buf.push(b':');
            }
            push_u16_hex(seg, &mut buf);
        }
    } else {
        for (i, &seg) in segs.iter().enumerate() {
            if i > 0 {
                buf.push(b':');
            }
            push_u16_hex(seg, &mut buf);
        }
    }
    out.write_all(buf.as_slice())
}

/// Fast strict IPv4 parser matching `Ipv4Addr::from_str` (rejects leading zeros,
/// signs, out-of-range octets, and trailing characters).
#[inline]
fn parse_ipv4_fast(s: &str) -> Option<Ipv4Addr> {
    let bytes = s.as_bytes();
    if bytes.len() < 7 || bytes.len() > 15 {
        return None;
    }
    let mut octets = [0u8; 4];
    let mut idx = 0usize;
    for (i, octet) in octets.iter_mut().enumerate() {
        let start = idx;
        let first = *bytes.get(idx)?;
        if !first.is_ascii_digit() {
            return None;
        }
        let mut val = u16::from(first - b'0');
        idx += 1;
        if first != b'0' {
            while let Some(&b) = bytes.get(idx) {
                if !b.is_ascii_digit() {
                    break;
                }
                val = val * 10 + u16::from(b - b'0');
                idx += 1;
                if val > 255 || idx - start > 3 {
                    return None;
                }
            }
        }
        *octet = u8::try_from(val).ok()?;
        if i < 3 {
            if *bytes.get(idx)? != b'.' {
                return None;
            }
            idx += 1;
        }
    }
    if idx != bytes.len() {
        return None;
    }
    Some(Ipv4Addr::from(octets))
}

/// Lookup table mapping each byte to its hexadecimal digit value (`0..=15`),
/// or `0xFF` for non-hex bytes. Eliminates unpredictable `0-9` vs `a-f` branches
/// in `parse_ipv6_fast`.
#[rustfmt::skip]
const HEX_VAL: [u8; 256] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

/// Fast strict IPv6 parser matching `Ipv6Addr::from_str`. Pure hexadecimal
/// addresses are parsed directly using `HEX_VAL` without speculatively trying
/// an IPv4 tail; addresses containing `.` (IPv4-embedded forms) delegate to
/// `Ipv6Addr::from_str`.
#[inline]
fn parse_ipv6_fast(s: &str) -> Option<Ipv6Addr> {
    let bytes = s.as_bytes();
    if bytes.len() < 2 || bytes.len() > 45 {
        return None;
    }

    let mut groups = [0u16; 8];
    let mut count = 0usize;
    let mut compress_at: Option<usize> = None;
    let mut idx = 0usize;

    // Leading "::"
    if let Some(rest) = bytes.strip_prefix(b"::") {
        compress_at = Some(0);
        idx = 2;
        if rest.is_empty() {
            return Some(Ipv6Addr::UNSPECIFIED);
        }
    } else if bytes.starts_with(b":") {
        return None;
    }

    while idx < bytes.len() {
        let mut val = 0u16;
        let mut digits = 0usize;
        while let Some(&b) = bytes.get(idx) {
            let digit = HEX_VAL.get(usize::from(b)).copied().unwrap_or(0xFF);
            if digit == 0xFF {
                if b == b'.' {
                    return Ipv6Addr::from_str(s).ok();
                }
                break;
            }
            digits += 1;
            if digits > 4 {
                return None;
            }
            val = (val << 4) | u16::from(digit);
            idx += 1;
        }
        if digits == 0 {
            return None;
        }
        let slot = groups.get_mut(count)?;
        *slot = val;
        count += 1;

        match bytes.get(idx) {
            None => break,
            Some(&b':') => idx += 1,
            Some(_) => return None,
        }
        match bytes.get(idx) {
            // Single trailing ':' is invalid
            None => return None,
            Some(&b':') => {
                if compress_at.is_some() {
                    return None;
                }
                compress_at = Some(count);
                idx += 1;
                if idx == bytes.len() {
                    break;
                }
            }
            Some(_) => {}
        }
    }

    if let Some(pos) = compress_at {
        // "::" must replace at least one zero group, so total explicit groups must be < 8.
        if count >= 8 {
            return None;
        }
        let tail = count - pos;
        let mut expanded = [0u16; 8];
        for (dst, &src) in expanded.iter_mut().zip(groups.iter().take(pos)) {
            *dst = src;
        }
        for (dst, &src) in
            expanded.iter_mut().skip(8 - tail).zip(groups.iter().skip(pos).take(tail))
        {
            *dst = src;
        }
        Some(Ipv6Addr::from(expanded))
    } else if count == 8 {
        Some(Ipv6Addr::from(groups))
    } else {
        None
    }
}

/// Trim leading and trailing whitespace identically to `str::trim()`, using a
/// fast byte scan when the string is pure ASCII.
#[inline]
fn trim_ws(s: &str) -> &str {
    if !s.is_ascii() {
        return s.trim();
    }
    let is_ws = |b: u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C);
    let mut b = s.as_bytes();
    let mut start = 0usize;
    while let Some((&first, rest)) = b.split_first() {
        if !is_ws(first) {
            break;
        }
        b = rest;
        start += 1;
    }
    while let Some((&last, rest)) = b.split_last() {
        if !is_ws(last) {
            break;
        }
        b = rest;
    }
    s.get(start..start + b.len()).unwrap_or("")
}

/// Strictly parse a prefix length: ASCII digits only (no sign, no leading
/// zeros except "0" itself), and the value must not exceed `max`.
/// Rejects forms like "+24" and "024" that u8::from_str would accept.
#[inline]
fn parse_prefix_strict(s: &str, max: u8) -> Option<u8> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 3 {
        return None;
    }
    if bytes.len() > 1 && bytes.starts_with(b"0") {
        return None;
    }
    let mut val = 0u16;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val * 10 + u16::from(b - b'0');
    }
    u8::try_from(val).ok().filter(|&p| p <= max)
}

/// Convert an IPv4 netmask into its prefix length.
/// Only contiguous masks are valid, which holds exactly when every set bit is
/// part of the leading run of ones; 255.0.255.0 and friends are rejected.
fn netmask_to_prefix_v4(mask: u32) -> Option<u8> {
    let ones = mask.leading_ones();
    if mask.count_ones() == ones { u8::try_from(ones).ok() } else { None }
}

/// Convert an IPv6 netmask into its prefix length (see `netmask_to_prefix_v4`).
fn netmask_to_prefix_v6(mask: u128) -> Option<u8> {
    let ones = mask.leading_ones();
    if mask.count_ones() == ones { u8::try_from(ones).ok() } else { None }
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

/// Lazy iterator decomposing an inclusive IPv4 address range into minimal CIDR prefixes.
struct PrefixesV4 {
    cur: u32,
    end: u32,
    done: bool,
}

impl PrefixesV4 {
    #[inline]
    fn new(start: u32, end: u32) -> Self {
        Self { cur: start, end, done: start > end }
    }
}

impl Iterator for PrefixesV4 {
    type Item = NetblockV4;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let cur = self.cur;
        // 0u32.trailing_zeros() == 32, so alignment works for 0.0.0.0 without branching.
        let trailing = cur.trailing_zeros();
        let span = self.end - cur;
        let max_size_bits = if span == u32::MAX { 32 } else { (span + 1).ilog2() };
        let bits = trailing.min(max_size_bits);
        let prefix_len = u8::try_from(32 - bits).unwrap_or(0);
        // `bits <= trailing` guarantees the low `bits` bits of `cur` are already zero.
        let block = NetblockV4 { network: Ipv4Addr::from(cur), prefix_len };

        if bits == 32 {
            self.done = true;
        } else {
            let step = 1u32 << bits;
            match cur.checked_add(step) {
                Some(next) if next <= self.end => self.cur = next,
                _ => self.done = true,
            }
        }
        Some(block)
    }
}

impl Aggregateable for NetblockV4 {
    type Addr = u32;
    type PrefixIter = PrefixesV4;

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

    #[inline]
    fn to_range_endpoints(self) -> (u32, u32) {
        if self.prefix_len == 0 {
            return (0, u32::MAX);
        }
        let host_mask = (1u32 << (32 - self.prefix_len)) - 1;
        let start = u32::from(self.network) & !host_mask;
        (start, start | host_mask)
    }

    #[inline]
    fn range_prefixes(start: u32, end: u32) -> PrefixesV4 {
        PrefixesV4::new(start, end)
    }

    fn display_start(&self) -> String {
        format!("{}", self.network)
    }

    fn display_end(&self) -> String {
        let (_, end) = self.to_range_endpoints();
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

    #[inline]
    fn write_formatted(&self, fmt: OutputFormat, out: &mut impl Write) -> io::Result<()> {
        match fmt {
            OutputFormat::Cidr => {
                let mut buf = StackBuf::<20>::new();
                push_ipv4(self.network, &mut buf);
                buf.push(b'/');
                push_u8_dec(self.prefix_len, &mut buf);
                out.write_all(buf.as_slice())
            }
            OutputFormat::Netmask => {
                let mask =
                    if self.prefix_len == 0 { 0 } else { u32::MAX << (32 - self.prefix_len) };
                let mut buf = StackBuf::<32>::new();
                push_ipv4(self.network, &mut buf);
                buf.push(b'/');
                push_ipv4(Ipv4Addr::from(mask), &mut buf);
                out.write_all(buf.as_slice())
            }
            OutputFormat::Wildcard => {
                let mask =
                    if self.prefix_len == 0 { 0 } else { u32::MAX << (32 - self.prefix_len) };
                let mut buf = StackBuf::<32>::new();
                push_ipv4(self.network, &mut buf);
                buf.push(b' ');
                push_ipv4(Ipv4Addr::from(!mask), &mut buf);
                out.write_all(buf.as_slice())
            }
            OutputFormat::Range => {
                let (start, end) = self.to_range_endpoints();
                Self::write_range(start, end, out)
            }
        }
    }

    #[inline]
    fn write_range(start: u32, end: u32, out: &mut impl Write) -> io::Result<()> {
        let mut buf = StackBuf::<32>::new();
        push_ipv4(Ipv4Addr::from(start), &mut buf);
        buf.push(b'-');
        push_ipv4(Ipv4Addr::from(end), &mut buf);
        out.write_all(buf.as_slice())
    }

    fn is_contiguous_with(&self, next: &Self) -> bool {
        let (_, end) = self.to_range_endpoints();
        end < u32::MAX && end + 1 == u32::from(next.network)
    }
}

impl FromStr for NetblockV4 {
    type Err = NetblockParseError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some((ip_str, prefix_str)) = s.split_once('/') {
            let ip = parse_ipv4_fast(ip_str).ok_or(NetblockParseError)?;
            // Strict prefix parsing: rejects "+24", "024", and values > 32
            let prefix = parse_prefix_strict(prefix_str, 32).ok_or(NetblockParseError)?;
            return Ok(Self { network: ip, prefix_len: prefix });
        }
        // No /prefix => assume /32
        if let Some(ip) = parse_ipv4_fast(s) {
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
    let ip = parse_ipv4_fast(trim_ws(ip_str))?;
    let mask = parse_ipv4_fast(trim_ws(mask_str))?;
    let prefix = netmask_to_prefix_v4(u32::from(mask))?;
    Some(NetblockV4 { network: ip, prefix_len: prefix })
}

/// Parse a bare IPv4 address (no prefix and no mask) as a /32 netblock.
fn parse_bare_v4(s: &str) -> Option<NetblockV4> {
    parse_ipv4_fast(s).map(|ip| NetblockV4 { network: ip, prefix_len: 32 })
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

/// Parse an IPv4 range line of the form "A.B.C.D-E.F.G.H"
fn parse_range_v4(s: &str) -> Option<(u32, u32)> {
    let (start_str, end_str) = s.split_once('-')?;
    let start = parse_ipv4_fast(trim_ws(start_str))?;
    let end = parse_ipv4_fast(trim_ws(end_str))?;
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

/// Lazy iterator decomposing an inclusive IPv6 address range into minimal CIDR prefixes.
struct PrefixesV6 {
    cur: u128,
    end: u128,
    done: bool,
}

impl PrefixesV6 {
    #[inline]
    fn new(start: u128, end: u128) -> Self {
        Self { cur: start, end, done: start > end }
    }
}

impl Iterator for PrefixesV6 {
    type Item = NetblockV6;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let cur = self.cur;
        // 0u128.trailing_zeros() == 128, so alignment works for `::` without branching.
        let trailing = cur.trailing_zeros();
        let span = self.end - cur;
        let max_size_bits = if span == u128::MAX { 128 } else { (span + 1).ilog2() };
        let bits = trailing.min(max_size_bits);
        let prefix_len = u8::try_from(128 - bits).unwrap_or(0);
        // `bits <= trailing` guarantees the low `bits` bits of `cur` are already zero.
        let block = NetblockV6 { network: Ipv6Addr::from(cur), prefix_len };

        if bits == 128 {
            self.done = true;
        } else {
            let step = 1u128 << bits;
            match cur.checked_add(step) {
                Some(next) if next <= self.end => self.cur = next,
                _ => self.done = true,
            }
        }
        Some(block)
    }
}

impl Aggregateable for NetblockV6 {
    type Addr = u128;
    type PrefixIter = PrefixesV6;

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

    #[inline]
    fn to_range_endpoints(self) -> (u128, u128) {
        if self.prefix_len == 0 {
            return (0, u128::MAX);
        }
        let host_mask = (1u128 << (128 - self.prefix_len)) - 1;
        let start = u128::from(self.network) & !host_mask;
        (start, start | host_mask)
    }

    #[inline]
    fn range_prefixes(start: u128, end: u128) -> PrefixesV6 {
        PrefixesV6::new(start, end)
    }

    fn display_start(&self) -> String {
        format!("{}", self.network)
    }

    fn display_end(&self) -> String {
        let (_, end) = self.to_range_endpoints();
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

    #[inline]
    fn write_formatted(&self, fmt: OutputFormat, out: &mut impl Write) -> io::Result<()> {
        match fmt {
            OutputFormat::Cidr | OutputFormat::Wildcard => {
                write_ipv6_fast(self.network, out)?;
                let mut suffix = StackBuf::<4>::new();
                suffix.push(b'/');
                push_u8_dec(self.prefix_len, &mut suffix);
                out.write_all(suffix.as_slice())
            }
            OutputFormat::Netmask => {
                let mask =
                    if self.prefix_len == 0 { 0 } else { u128::MAX << (128 - self.prefix_len) };
                write_ipv6_fast(self.network, out)?;
                out.write_all(b"/")?;
                write_ipv6_fast(Ipv6Addr::from(mask), out)
            }
            OutputFormat::Range => {
                let (start, end) = self.to_range_endpoints();
                Self::write_range(start, end, out)
            }
        }
    }

    #[inline]
    fn write_range(start: u128, end: u128, out: &mut impl Write) -> io::Result<()> {
        write_ipv6_fast(Ipv6Addr::from(start), out)?;
        out.write_all(b"-")?;
        write_ipv6_fast(Ipv6Addr::from(end), out)
    }

    fn is_contiguous_with(&self, next: &Self) -> bool {
        let (_, end) = self.to_range_endpoints();
        end < u128::MAX && end + 1 == u128::from(next.network)
    }
}

impl FromStr for NetblockV6 {
    type Err = NetblockParseError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some((ip_str, prefix_str)) = s.split_once('/') {
            let ip = parse_ipv6_fast(ip_str).ok_or(NetblockParseError)?;
            // Strict prefix parsing: rejects "+64", "064", and values > 128
            let prefix = parse_prefix_strict(prefix_str, 128).ok_or(NetblockParseError)?;
            return Ok(Self { network: ip, prefix_len: prefix });
        }
        // No prefix => assume /128
        if let Some(ip) = parse_ipv6_fast(s) {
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
    let ip = parse_ipv6_fast(trim_ws(ip_str))?;
    let mask = parse_ipv6_fast(trim_ws(mask_str))?;
    let prefix = netmask_to_prefix_v6(u128::from(mask))?;
    Some(NetblockV6 { network: ip, prefix_len: prefix })
}

/// Parse a bare IPv6 address (no prefix and no mask) as a /128 netblock.
fn parse_bare_v6(s: &str) -> Option<NetblockV6> {
    parse_ipv6_fast(s).map(|ip| NetblockV6 { network: ip, prefix_len: 128 })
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

/// Parse an IPv6 range line of the form "addr1-addr2"
fn parse_range_v6(s: &str) -> Option<(u128, u128)> {
    let (start_str, end_str) = s.split_once('-')?;
    let start = parse_ipv6_fast(trim_ws(start_str))?;
    let end = parse_ipv6_fast(trim_ws(end_str))?;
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

    let mut iter = netblocks.into_iter();
    let Some(mut prev) = iter.next() else {
        return Vec::new();
    };
    let mut deduped = Vec::with_capacity(iter.len() + 1);

    for current in iter {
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

/// Merge an iterator of inclusive `(start, end)` ranges sorted by `start` into
/// sorted, strictly non-adjacent disjoint `RangeInclusive<T>` intervals.
struct MergedSortedRanges<T> {
    iter: std::vec::IntoIter<(T, T)>,
    current: Option<(T, T)>,
}

impl<T: Integer> Iterator for MergedSortedRanges<T> {
    type Item = RangeInclusive<T>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (cur_start, mut cur_end) = self.current.take().or_else(|| self.iter.next())?;
        for (next_start, next_end) in self.iter.by_ref() {
            // Merge overlapping or immediately adjacent intervals without overflowing T::max_value().
            if next_start <= cur_end
                || (cur_end < T::max_value() && next_start == cur_end.add_one())
            {
                if next_end > cur_end {
                    cur_end = next_end;
                }
            } else {
                self.current = Some((next_start, next_end));
                return Some(cur_start..=cur_end);
            }
        }
        Some(cur_start..=cur_end)
    }
}

impl<T: Integer> std::iter::FusedIterator for MergedSortedRanges<T> {}

/// Build a `RangeSetBlaze` from an arbitrary sequence of netblocks.
///
/// Sorts compact `(start, end)` pairs in place with `sort_unstable_by_key` and
/// bulk-loads the resulting sorted, disjoint intervals into `RangeSetBlaze`.
fn build_range_set<T: Aggregateable>(
    netblocks: impl IntoIterator<Item = T>,
) -> RangeSetBlaze<T::Addr> {
    let mut ranges: Vec<(T::Addr, T::Addr)> =
        netblocks.into_iter().map(T::to_range_endpoints).collect();
    if ranges.is_empty() {
        return RangeSetBlaze::new();
    }
    ranges.sort_unstable_by_key(|&(start, _)| start);
    let merged = MergedSortedRanges { iter: ranges.into_iter(), current: None };
    RangeSetBlaze::from_sorted_disjoint(CheckSortedDisjoint::new(merged))
}

/// Decompose a sorted, disjoint range iterator into its unique minimal CIDR list.
fn sorted_ranges_to_netblocks<T: Aggregateable>(
    ranges: impl Iterator<Item = RangeInclusive<T::Addr>>,
) -> Vec<T> {
    let mut out = Vec::new();
    for range in ranges {
        out.extend(T::range_prefixes(*range.start(), *range.end()));
    }
    out
}

/// Merge netblocks until no more merges are possible.
fn aggregate_netblocks<T: Aggregateable>(netblocks: Vec<T>) -> Vec<T> {
    if netblocks.len() <= 1 {
        return dedup_contained(netblocks);
    }
    let set = build_range_set(netblocks);
    sorted_ranges_to_netblocks(set.into_ranges())
}

// ---------------------------------------------------------------------------
// Set operations — backed by RangeSetBlaze
// ---------------------------------------------------------------------------

/// Subtract `excludes` from `main` in a single linear pass over sorted disjoint ranges.
fn subtract_range_sets<T: Integer>(
    main: RangeSetBlaze<T>,
    excludes: RangeSetBlaze<T>,
) -> RangeSetBlaze<T> {
    if main.is_empty() || excludes.is_empty() {
        return main;
    }
    RangeSetBlaze::from_sorted_disjoint(main.into_ranges() - excludes.into_ranges())
}

/// Intersect two `RangeSetBlaze` sets in a single linear pass over sorted disjoint ranges.
fn intersect_range_sets<T: Integer>(a: RangeSetBlaze<T>, b: RangeSetBlaze<T>) -> RangeSetBlaze<T> {
    if a.is_empty() || b.is_empty() {
        return RangeSetBlaze::new();
    }
    RangeSetBlaze::from_sorted_disjoint(a.into_ranges() & b.into_ranges())
}

/// Compute the multiway intersection of zero or more `RangeSetBlaze` sets in a
/// single pass. Returns an empty set if `sets` is empty or contains any empty set
/// (whereas `MultiwayRangeSetBlaze::intersection` returns the universal set on an
/// empty iterator).
fn multiway_intersect<T: Integer>(sets: Vec<RangeSetBlaze<T>>) -> RangeSetBlaze<T> {
    if sets.is_empty() || sets.iter().any(RangeSetBlaze::is_empty) {
        return RangeSetBlaze::new();
    }
    sets.intersection()
}

/// Compute the multiway symmetric difference (XOR) of zero or more
/// `RangeSetBlaze` sets in a single streaming pass (addresses present in an
/// odd number of input sets).
fn multiway_xor<T: Integer>(sets: Vec<RangeSetBlaze<T>>) -> RangeSetBlaze<T> {
    if sets.is_empty() {
        return RangeSetBlaze::new();
    }
    sets.symmetric_difference()
}

/// Return the complement of `set` over the full integer domain
/// (`T::min_value()..=T::max_value()`).
fn invert_range_set<T: Integer>(set: RangeSetBlaze<T>) -> RangeSetBlaze<T> {
    RangeSetBlaze::from_sorted_disjoint(!set.into_ranges())
}

/// Return the uncovered interior gaps strictly between `set.first()` and
/// `set.last()`. Returns an empty set when fewer than two disjoint ranges exist.
fn gaps_of_range_set<T: Integer>(set: RangeSetBlaze<T>) -> RangeSetBlaze<T> {
    if set.ranges_len() < 2 {
        return RangeSetBlaze::new();
    }
    let (Some(first), Some(last)) = (set.first(), set.last()) else {
        return RangeSetBlaze::new();
    };
    RangeSetBlaze::from_sorted_disjoint(RangeOnce::new(first..=last) - set.into_ranges())
}

/// Parse repeatable `--within` specifications (accepting every format under
/// `InputFormat::Any`) into per-family bounding `RangeSetBlaze` sets.
fn parse_within_specs(
    specs: &[String],
    ignore_invalid: bool,
    accept_v4: bool,
    accept_v6: bool,
) -> Result<(RangeSetBlaze<u32>, RangeSetBlaze<u128>), String> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for spec in specs {
        let trimmed = trim_ws(spec);
        if trimmed.is_empty()
            || !process_line(
                trimmed,
                InputFormat::Any,
                ignore_invalid,
                accept_v4,
                accept_v6,
                &mut v4,
                &mut v6,
            )
        {
            return Err(format!("invalid --within specification: {:?}", spec));
        }
    }
    Ok((build_range_set(v4), build_range_set(v6)))
}

/// Parsed target for `--contains` and `--lookup` queries.
#[derive(Debug, Clone, PartialEq, Eq)]
enum QueryTarget {
    V4 { raw: String, start: u32, end: u32 },
    V6 { raw: String, start: u128, end: u128 },
}

/// Result of evaluating a single query against a `RangeSetBlaze`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum QueryOutcome<T> {
    /// Query interval is completely contained in `span` (maximal contiguous range).
    Match(RangeInclusive<T>),
    /// Query interval is not fully contained; `gap` is the first uncovered gap.
    Miss(RangeInclusive<T>),
}

/// Evaluate whether `start..=end` is fully contained in `set` using
/// `RangeSetBlaze::range_or_gap_at` in O(log R) time.
fn eval_range_query<T: Integer>(set: &RangeSetBlaze<T>, start: T, end: T) -> QueryOutcome<T> {
    let (span, present) = set.range_or_gap_at(start);
    if present {
        if *span.end() >= end {
            QueryOutcome::Match(span)
        } else {
            // Partially covered: query starts inside `span` and hits a gap right after it.
            let (gap, _) = set.range_or_gap_at(span.end().add_one());
            QueryOutcome::Miss(gap)
        }
    } else {
        QueryOutcome::Miss(span)
    }
}

/// Parse a single query specification (IP, CIDR, netmask, or start-end range)
/// into a `QueryTarget`.
fn parse_query_spec(
    raw: &str,
    ignore_invalid: bool,
    accept_v4: bool,
    accept_v6: bool,
) -> Option<QueryTarget> {
    let trimmed = trim_ws(raw);
    if trimmed.is_empty() {
        return None;
    }
    let has_colon = trimmed.as_bytes().contains(&b':');
    let try_v4 = accept_v4 && (!accept_v6 || !has_colon);
    let try_v6 = accept_v6 && (!accept_v4 || has_colon);

    if try_v4 {
        if let Some((start, end)) = parse_range_v4(trimmed) {
            return Some(QueryTarget::V4 { raw: trimmed.to_string(), start, end });
        }
        if let Some(nb) = parse_netblock_v4(trimmed, InputFormat::Any)
            && (!ignore_invalid || nb.is_canonical())
        {
            let (start, end) = nb.to_range_endpoints();
            return Some(QueryTarget::V4 { raw: trimmed.to_string(), start, end });
        }
    }
    if try_v6 {
        if let Some((start, end)) = parse_range_v6(trimmed) {
            return Some(QueryTarget::V6 { raw: trimmed.to_string(), start, end });
        }
        if let Some(nb) = parse_netblock_v6(trimmed, InputFormat::Any)
            && (!ignore_invalid || nb.is_canonical())
        {
            let (start, end) = nb.to_range_endpoints();
            return Some(QueryTarget::V6 { raw: trimmed.to_string(), start, end });
        }
    }
    None
}

/// Parse inline `--contains` specifications, failing on any invalid entry.
fn parse_contains_specs(
    specs: &[String],
    ignore_invalid: bool,
    accept_v4: bool,
    accept_v6: bool,
) -> Result<Vec<QueryTarget>, String> {
    let mut queries = Vec::with_capacity(specs.len());
    for spec in specs {
        let Some(q) = parse_query_spec(spec, ignore_invalid, accept_v4, accept_v6) else {
            return Err(format!("invalid --contains specification: {:?}", spec));
        };
        queries.push(q);
    }
    Ok(queries)
}

/// Read batch `--lookup` query targets from a `BufRead` source.
/// Blank lines, invalid UTF-8 lines, and unparseable lines are skipped cleanly
/// (mirroring `read_netblocks` behavior for invalid UTF-8).
fn read_lookup_queries(
    reader: &mut dyn BufRead,
    ignore_invalid: bool,
    accept_v4: bool,
    accept_v6: bool,
) -> io::Result<Vec<QueryTarget>> {
    const BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
    let mut queries = Vec::new();
    let mut buf = Vec::with_capacity(256);
    let mut first_line = true;

    loop {
        buf.clear();
        let bytes_read = reader.read_until(b'\n', &mut buf)?;
        if bytes_read == 0 {
            break;
        }
        let slice = if first_line {
            first_line = false;
            buf.strip_prefix(&BOM).unwrap_or(&buf)
        } else {
            &buf
        };
        let Ok(line_str) = std::str::from_utf8(slice) else {
            continue;
        };
        let trimmed = trim_ws(line_str);
        if trimmed.is_empty() {
            continue;
        }
        if let Some(q) = parse_query_spec(trimmed, ignore_invalid, accept_v4, accept_v6) {
            queries.push(q);
        }
    }
    Ok(queries)
}

/// Evaluate and emit `--contains` / `--lookup` queries against `result_v4` /
/// `result_v6`, returning `(matched_count, total_count)`.
#[allow(clippy::too_many_arguments)]
fn run_queries(
    queries: &[QueryTarget],
    result_v4: &RangeSetBlaze<u32>,
    result_v6: &RangeSetBlaze<u128>,
    explain: bool,
    quiet: bool,
    json: bool,
    out: &mut impl Write,
) -> io::Result<(usize, usize)> {
    let mut matched = 0usize;
    let total = queries.len();

    if json && !quiet {
        out.write_all(b"{\n  \"matches\": [")?;
        if !queries.is_empty() {
            out.write_all(b"\n")?;
        }
    }

    for (idx, query) in queries.iter().enumerate() {
        let (raw, is_match, span_str) = match query {
            QueryTarget::V4 { raw, start, end } => {
                match eval_range_query(result_v4, *start, *end) {
                    QueryOutcome::Match(span) => (
                        raw.as_str(),
                        true,
                        format!(
                            "{}-{}",
                            Ipv4Addr::from(*span.start()),
                            Ipv4Addr::from(*span.end())
                        ),
                    ),
                    QueryOutcome::Miss(gap) => (
                        raw.as_str(),
                        false,
                        format!("{}-{}", Ipv4Addr::from(*gap.start()), Ipv4Addr::from(*gap.end())),
                    ),
                }
            }
            QueryTarget::V6 { raw, start, end } => {
                match eval_range_query(result_v6, *start, *end) {
                    QueryOutcome::Match(span) => (
                        raw.as_str(),
                        true,
                        format!(
                            "{}-{}",
                            Ipv6Addr::from(*span.start()),
                            Ipv6Addr::from(*span.end())
                        ),
                    ),
                    QueryOutcome::Miss(gap) => (
                        raw.as_str(),
                        false,
                        format!("{}-{}", Ipv6Addr::from(*gap.start()), Ipv6Addr::from(*gap.end())),
                    ),
                }
            }
        };

        if is_match {
            matched += 1;
        }

        if quiet {
            continue;
        }

        if json {
            if idx > 0 {
                out.write_all(b",\n")?;
            }
            let span_key = if is_match { "range" } else { "gap" };
            write!(
                out,
                "    {{\n      \"query\": \"{}\",\n      \"matched\": {},\n      \"{}\": \"{}\"\n    }}",
                json_escape(raw),
                is_match,
                span_key,
                span_str
            )?;
        } else if explain {
            let status = if is_match { "match" } else { "miss" };
            writeln!(out, "{}\t{}\t{}", raw, status, span_str)?;
        } else if is_match {
            writeln!(out, "{}", raw)?;
        }
    }

    if json && !quiet {
        let missed = total - matched;
        if !queries.is_empty() {
            out.write_all(b"\n  ],\n")?;
        } else {
            out.write_all(b"],\n")?;
        }
        writeln!(
            out,
            "  \"summary\": {{\n    \"total\": {},\n    \"matched\": {},\n    \"missed\": {}\n  }}\n}}",
            total, matched, missed
        )?;
    }

    Ok((matched, total))
}

/// Set-relation predicate selected on the CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Predicate<'a> {
    Subset(&'a str),
    Superset(&'a str),
    Disjoint(&'a str),
    Equal(&'a str),
    Universal,
}

impl Predicate<'_> {
    fn name(self) -> &'static str {
        match self {
            Self::Subset(_) => "is_subset",
            Self::Superset(_) => "is_superset",
            Self::Disjoint(_) => "is_disjoint",
            Self::Equal(_) => "is_equal",
            Self::Universal => "is_universal",
        }
    }
}

/// Evaluate a binary set-relation predicate between `main` and `other` for one
/// address family, returning `(holds, violations)` (computing `violations` only
/// when `need_violations && !holds`).
fn eval_binary_predicate<T: Integer>(
    pred: Predicate<'_>,
    main: &RangeSetBlaze<T>,
    other: &RangeSetBlaze<T>,
    need_violations: bool,
) -> (bool, RangeSetBlaze<T>) {
    let holds = match pred {
        Predicate::Subset(_) => main.is_subset(other),
        Predicate::Superset(_) => main.is_superset(other),
        Predicate::Disjoint(_) => main.is_disjoint(other),
        Predicate::Equal(_) => main == other,
        Predicate::Universal => main.is_universal(),
    };
    if holds || !need_violations {
        return (holds, RangeSetBlaze::new());
    }
    let violations = match pred {
        Predicate::Subset(_) => subtract_range_sets(main.clone(), other.clone()),
        Predicate::Superset(_) => subtract_range_sets(other.clone(), main.clone()),
        Predicate::Disjoint(_) => intersect_range_sets(main.clone(), other.clone()),
        Predicate::Equal(_) => multiway_xor(vec![main.clone(), other.clone()]),
        Predicate::Universal => invert_range_set(main.clone()),
    };
    (false, violations)
}

/// Write predicate output (JSON and/or `--explain` violating blocks) to `out`.
#[allow(clippy::too_many_arguments)]
fn write_predicate_output(
    pred: Predicate<'_>,
    holds: bool,
    viol_v4: &RangeSetBlaze<u32>,
    viol_v6: &RangeSetBlaze<u128>,
    explain: bool,
    quiet: bool,
    json: bool,
    out_fmt: OutputFormat,
    out: &mut impl Write,
) -> io::Result<()> {
    if quiet {
        return Ok(());
    }
    if json {
        out.write_all(b"{\n")?;
        writeln!(out, "  \"predicate\": \"{}\",", pred.name())?;
        if explain {
            writeln!(out, "  \"result\": {},", holds)?;
            write_json_range_set_member::<NetblockV4>("violations4", viol_v4, out_fmt, out)?;
            out.write_all(b",\n")?;
            write_json_range_set_member::<NetblockV6>("violations6", viol_v6, out_fmt, out)?;
            out.write_all(b"\n}\n")?;
        } else {
            writeln!(out, "  \"result\": {}", holds)?;
            out.write_all(b"}\n")?;
        }
    } else if explain && !holds {
        write_range_set::<NetblockV4>(viol_v4, out_fmt, out)?;
        write_range_set::<NetblockV6>(viol_v6, out_fmt, out)?;
    }
    Ok(())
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
    let mut old_iter = old.iter().peekable();
    let mut new_iter = new.iter().peekable();
    while let (Some(&o), Some(&n)) = (old_iter.peek(), new_iter.peek()) {
        match o.cmp(n) {
            std::cmp::Ordering::Equal => {
                old_iter.next();
                new_iter.next();
            }
            std::cmp::Ordering::Less => {
                out.write_all(b"- ")?;
                o.write_formatted(fmt, out)?;
                out.write_all(b"\n")?;
                diffs += 1;
                old_iter.next();
            }
            std::cmp::Ordering::Greater => {
                out.write_all(b"+ ")?;
                n.write_formatted(fmt, out)?;
                out.write_all(b"\n")?;
                diffs += 1;
                new_iter.next();
            }
        }
    }
    for o in old_iter {
        out.write_all(b"- ")?;
        o.write_formatted(fmt, out)?;
        out.write_all(b"\n")?;
        diffs += 1;
    }
    for n in new_iter {
        out.write_all(b"+ ")?;
        n.write_formatted(fmt, out)?;
        out.write_all(b"\n")?;
        diffs += 1;
    }
    Ok(diffs)
}

/// Compare two sorted, deduplicated lists and collect the differences.
/// Returns (removed, added): netblocks only in `old`, and only in `new`.
fn diff_collect<T: Aggregateable>(old: &[T], new: &[T]) -> (Vec<T>, Vec<T>) {
    let mut removed = Vec::new();
    let mut added = Vec::new();
    let mut old_iter = old.iter().peekable();
    let mut new_iter = new.iter().peekable();
    while let (Some(&o), Some(&n)) = (old_iter.peek(), new_iter.peek()) {
        match o.cmp(n) {
            std::cmp::Ordering::Equal => {
                old_iter.next();
                new_iter.next();
            }
            std::cmp::Ordering::Less => {
                removed.push(*o);
                old_iter.next();
            }
            std::cmp::Ordering::Greater => {
                added.push(*n);
                new_iter.next();
            }
        }
    }
    removed.extend(old_iter.copied());
    added.extend(new_iter.copied());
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
    let Some((first, rest)) = blocks.split_first() else {
        return out;
    };
    let mut prev = first;
    let mut range_start = first.display_start();
    let mut range_end = first.display_end();
    for cur in rest {
        if prev.is_contiguous_with(cur) {
            // Extend the current range
            range_end = cur.display_end();
        } else {
            // Emit the completed range and start a new one
            out.push(format!("{}-{}", range_start, range_end));
            range_start = cur.display_start();
            range_end = cur.display_end();
        }
        prev = cur;
    }
    // Emit the final range
    out.push(format!("{}-{}", range_start, range_end));
    out
}

/// Stream aggregated ranges directly to `out` in `fmt`, returning the number of
/// emitted lines (merged contiguous ranges in `OutputFormat::Range`, minimal
/// CIDR prefixes otherwise). Write errors are propagated so a truncated result
/// cannot be mistaken for a successful run.
fn write_range_set<T: Aggregateable>(
    set: &RangeSetBlaze<T::Addr>,
    fmt: OutputFormat,
    out: &mut impl Write,
) -> io::Result<usize> {
    let mut count = 0usize;
    if fmt == OutputFormat::Range {
        for range in set.ranges() {
            T::write_range(*range.start(), *range.end(), out)?;
            out.write_all(b"\n")?;
            count += 1;
        }
    } else {
        for range in set.ranges() {
            for nb in T::range_prefixes(*range.start(), *range.end()) {
                nb.write_formatted(fmt, out)?;
                out.write_all(b"\n")?;
                count += 1;
            }
        }
    }
    Ok(count)
}

/// Return the exact number of IPv4 addresses covered by `set` as a decimal string.
fn total_addresses_v4(set: &RangeSetBlaze<u32>) -> String {
    set.len().to_string()
}

/// Return the exact number of IPv6 addresses covered by `set` as a decimal string.
/// `UIntPlusOne::MaxPlusOne` represents the full `/0` space (2^128).
fn total_addresses_v6(set: &RangeSetBlaze<u128>) -> String {
    match set.len() {
        UIntPlusOne::UInt(n) => n.to_string(),
        UIntPlusOne::MaxPlusOne => FULL_IPV6_SPACE.to_string(),
    }
}

/// Stream a `"key": [ ... ]` JSON array member from a `RangeSetBlaze` directly
/// into `out`, returning the number of emitted entries.
fn write_json_range_set_member<T: Aggregateable>(
    key: &str,
    set: &RangeSetBlaze<T::Addr>,
    fmt: OutputFormat,
    out: &mut impl Write,
) -> io::Result<usize> {
    if set.is_empty() {
        write!(out, "  \"{}\": []", json_escape(key))?;
        return Ok(0);
    }
    writeln!(out, "  \"{}\": [", json_escape(key))?;
    let mut count = 0usize;
    if fmt == OutputFormat::Range {
        for range in set.ranges() {
            if count > 0 {
                out.write_all(b",\n")?;
            }
            out.write_all(b"    \"")?;
            T::write_range(*range.start(), *range.end(), out)?;
            out.write_all(b"\"")?;
            count += 1;
        }
    } else {
        for range in set.ranges() {
            for nb in T::range_prefixes(*range.start(), *range.end()) {
                if count > 0 {
                    out.write_all(b",\n")?;
                }
                out.write_all(b"    \"")?;
                nb.write_formatted(fmt, out)?;
                out.write_all(b"\"")?;
                count += 1;
            }
        }
    }
    out.write_all(b"\n  ]")?;
    Ok(count)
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
        let [grapheme] = graphemes.as_slice() else {
            return Err(format!(
                "delimiter must be a single character, got {} grapheme cluster(s): {:?}",
                graphemes.len(),
                s
            ));
        };
        let mut chars = grapheme.chars();
        let ch = chars.next().ok_or_else(|| "empty delimiter".to_string())?;
        if chars.next().is_some() {
            return Err(format!(
                "delimiter must be a single code point, \
                 {:?} is a multi-code-point grapheme cluster",
                grapheme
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
    while let Some(dst) = head_bytes.get_mut(n..) {
        if dst.is_empty() {
            break;
        }
        match reader.read(dst) {
            Ok(0) => break, // end of stream
            Ok(m) => n += m,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let head = if n == 3 && head_bytes == [0xEF, 0xBB, 0xBF] {
        Vec::new() // BOM recognized: drop all three bytes
    } else {
        head_bytes.get(..n).unwrap_or(&head_bytes).to_vec()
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

    let (mut rdr, col_index) = match csv_opts {
        CsvOptions::ByNumber(idx) => {
            let rdr = csv::ReaderBuilder::new()
                .has_headers(false)
                .flexible(flexible)
                .buffer_capacity(IO_BUF_CAPACITY)
                .from_reader(reader);
            (rdr, *idx)
        }
        CsvOptions::ByName(name) => {
            let mut rdr = csv::ReaderBuilder::new()
                .has_headers(true)
                .flexible(flexible)
                .buffer_capacity(IO_BUF_CAPACITY)
                .from_reader(reader);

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
            (rdr, col_index)
        }
    };

    // Reuse a single StringRecord buffer across all rows to avoid per-row allocations.
    let mut record = csv::StringRecord::new();
    loop {
        match rdr.read_record(&mut record) {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => {
                // csv::Error can be an I/O error, a UTF-8 error, or a parse error
                match e.kind() {
                    csv::ErrorKind::Io(_) => return Err(e.into()),
                    csv::ErrorKind::Utf8 { .. } => result.utf8_invalid_lines += 1,
                    _ => result.invalid_lines += 1,
                }
                continue;
            }
        }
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
    // IPv4 never contains ':' and IPv6 always contains ':'; use that to avoid
    // attempting the wrong family's parser in mixed v4+v6 mode.
    let try_v4 = accept_v4 && (!accept_v6 || !line.as_bytes().contains(&b':'));
    let try_v6 = accept_v6 && (!accept_v4 || line.as_bytes().contains(&b':'));

    // Ranges expand into several netblocks, so they are handled separately.
    // A range always contains '-', which no other accepted form does, so
    // trying it first is unambiguous even in InputFormat::Any.
    if matches!(input_fmt, InputFormat::Range | InputFormat::Any) {
        if try_v4 && let Some((start, end)) = parse_range_v4(line) {
            v4.extend(PrefixesV4::new(start, end));
            return true;
        }
        if try_v6 && let Some((start, end)) = parse_range_v6(line) {
            v6.extend(PrefixesV6::new(start, end));
            return true;
        }
    }

    // Single netblock: CIDR prefix, bare address or network/netmask,
    // depending on input_fmt.
    if try_v4
        && let Some(nb) = parse_netblock_v4(line, input_fmt)
        && (!ignore_invalid || nb.is_canonical())
    {
        v4.push(NetblockV4::new(nb.network, nb.prefix_len));
        return true;
    }
    if try_v6
        && let Some(nb) = parse_netblock_v6(line, input_fmt)
        && (!ignore_invalid || nb.is_canonical())
    {
        v6.push(NetblockV6::new(nb.network, nb.prefix_len));
        return true;
    }
    false
}

/// Process one raw line slice (without requiring a per-line copy), counting
/// invalid UTF-8 and invalid netblocks identically in plain and field modes.
#[inline]
#[allow(clippy::too_many_arguments)]
fn handle_raw_line(
    raw: &[u8],
    input_fmt: InputFormat,
    ignore_invalid: bool,
    accept_v4: bool,
    accept_v6: bool,
    single_pos_field: Option<(char, usize)>,
    field_opts: Option<&FieldOptions>,
    result: &mut ParseResult,
) {
    let line_str = match std::str::from_utf8(raw) {
        Ok(s) => s,
        Err(_) => {
            // Invalid UTF-8: skip the line and count it
            result.utf8_invalid_lines += 1;
            return;
        }
    };
    // Note: the whole line is trimmed before splitting, so when the
    // delimiter itself is whitespace, leading/trailing delimiter
    // characters are removed and field numbering differs from cut(1),
    // which would see empty fields at the start/end of the line.
    let line = trim_ws(line_str);
    if line.is_empty() {
        return;
    }
    result.total_lines += 1;

    if let Some((delim, idx)) = single_pos_field {
        let parsed = line.split(delim).nth(idx).map(trim_ws).filter(|s| !s.is_empty()).is_some_and(
            |field_val| {
                process_line(
                    field_val,
                    input_fmt,
                    ignore_invalid,
                    accept_v4,
                    accept_v6,
                    &mut result.v4,
                    &mut result.v6,
                )
            },
        );
        if !parsed {
            result.invalid_lines += 1;
        }
    } else if let Some(fopts) = field_opts {
        let parts: Vec<&str> = line.split(fopts.delimiter).collect();
        let mut any_parsed = false;

        for &field_num in &fopts.fields {
            if let Some(field_val) = extract_field(&parts, field_num) {
                let trimmed = trim_ws(field_val);
                if !trimmed.is_empty()
                    && process_line(
                        trimmed,
                        input_fmt,
                        ignore_invalid,
                        accept_v4,
                        accept_v6,
                        &mut result.v4,
                        &mut result.v6,
                    )
                {
                    any_parsed = true;
                }
            }
        }

        if !any_parsed {
            result.invalid_lines += 1;
        }
    } else {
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

/// Read netblocks from a `BufRead` source, tracking line counts.
/// Scans lines directly inside `reader`'s buffer to avoid per-line copies,
/// falling back to a reusable scratch buffer only for lines spanning buffer
/// boundaries (and for the first line, to handle short reads before a BOM).
fn read_netblocks(
    reader: &mut dyn BufRead,
    input_fmt: InputFormat,
    ignore_invalid: bool,
    accept_v4: bool,
    accept_v6: bool,
    field_opts: Option<&FieldOptions>,
) -> Result<ParseResult, Box<dyn Error>> {
    let mut result = ParseResult::new();
    let mut carry = Vec::with_capacity(256);

    // UTF-8 BOM (U+FEFF) that some input files start with.
    const BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

    // Fast path for a single positive field index: avoids allocating a Vec<&str> per line.
    let single_pos_field = field_opts.and_then(|fopts| match fopts.fields.as_slice() {
        &[f] if f > 0 => Some((fopts.delimiter, usize::try_from(f - 1).ok()?)),
        _ => None,
    });

    // Read the first line via read_until so short reads never split the 3-byte BOM.
    {
        let bytes_read = reader.read_until(b'\n', &mut carry)?;
        if bytes_read == 0 {
            return Ok(result);
        }
        let line_slice = carry.strip_prefix(&BOM).unwrap_or(&carry);
        handle_raw_line(
            line_slice,
            input_fmt,
            ignore_invalid,
            accept_v4,
            accept_v6,
            single_pos_field,
            field_opts,
            &mut result,
        );
        carry.clear();
    }

    // Stream remaining lines directly from the BufRead internal buffer.
    loop {
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if available.is_empty() {
            if !carry.is_empty() {
                handle_raw_line(
                    &carry,
                    input_fmt,
                    ignore_invalid,
                    accept_v4,
                    accept_v6,
                    single_pos_field,
                    field_opts,
                    &mut result,
                );
                carry.clear();
            }
            break;
        }

        let len = available.len();
        let mut rem = available;
        while !rem.is_empty() {
            if let Some(nl) = rem.iter().position(|&b| b == b'\n') {
                let (line, after_nl) = rem.split_at_checked(nl).unwrap_or((rem, &[]));
                if carry.is_empty() {
                    handle_raw_line(
                        line,
                        input_fmt,
                        ignore_invalid,
                        accept_v4,
                        accept_v6,
                        single_pos_field,
                        field_opts,
                        &mut result,
                    );
                } else {
                    carry.extend_from_slice(line);
                    handle_raw_line(
                        &carry,
                        input_fmt,
                        ignore_invalid,
                        accept_v4,
                        accept_v6,
                        single_pos_field,
                        field_opts,
                        &mut result,
                    );
                    carry.clear();
                }
                rem = after_nl.split_first().map_or(&[], |(_, rest)| rest);
            } else {
                // Partial line at the end of the buffer; carry it into the next refill.
                carry.extend_from_slice(rem);
                break;
            }
        }
        reader.consume(len);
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
    let mut reader = io::BufReader::with_capacity(IO_BUF_CAPACITY, file);
    read_netblocks(&mut reader, input_fmt, ignore_invalid, accept_v4, accept_v6, field_opts)
        .map_err(|e| format!("{}: {}", path, e).into())
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

/// Print a validation error and return the corresponding `ExitCode`.
fn fail(code: u8, msg: &str) -> ExitCode {
    eprintln!("error: {}", msg);
    ExitCode::from(code)
}

/// Return true if `err` is an `io::Error` with `ErrorKind::BrokenPipe`.
fn is_broken_pipe(err: &(dyn Error + 'static)) -> bool {
    err.downcast_ref::<io::Error>().is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe)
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

/// Read a single plain or CSV auxiliary file (always using `InputFormat::Any`
/// and never applying `--max-length`) into per-family `RangeSetBlaze` sets.
fn read_single_aux_set(
    cli: &Cli,
    path: &str,
    is_csv: bool,
    csv_opts: Option<&CsvOptions>,
) -> Result<(RangeSetBlaze<u32>, RangeSetBlaze<u128>), Box<dyn Error>> {
    let parsed = if is_csv {
        let copts =
            csv_opts.ok_or("--exclude-csv/--intersect-csv/--xor-csv requires CSV options")?;
        read_netblocks_csv_from_file(
            path,
            copts,
            InputFormat::Any,
            cli.ignore_invalid,
            cli.accept_v4(),
            cli.accept_v6(),
            cli.flexible_csv,
        )?
    } else {
        read_netblocks_from_file(
            path,
            InputFormat::Any,
            cli.ignore_invalid,
            cli.accept_v4(),
            cli.accept_v6(),
            None,
        )?
    };
    Ok((build_range_set(parsed.v4), build_range_set(parsed.v6)))
}

/// Read one or more auxiliary files for `--exclude` / `--intersect` (and their
/// `--*-csv` variants) and return their combined union per address family.
///
/// Auxiliary files always use `InputFormat::Any`, so every supported format is
/// accepted on any line no matter how the main input is parsed. `--max-length`
/// is deliberately not applied here: truncating a prefix widens the block it
/// describes, which would silently exclude (or keep) far more than the file
/// asks for.
fn read_aux_union(
    cli: &Cli,
    plain_paths: &[String],
    csv_paths: &[String],
    csv_opts: Option<&CsvOptions>,
) -> Result<(RangeSetBlaze<u32>, RangeSetBlaze<u128>), Box<dyn Error>> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();

    for path in plain_paths {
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

    if !csv_paths.is_empty() {
        let copts = csv_opts.ok_or("--exclude-csv/--intersect-csv requires CSV options")?;
        for path in csv_paths {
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
    }

    Ok((build_range_set(v4), build_range_set(v6)))
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        // Exit silently when a downstream pipe consumer closes stdout early.
        Err(e) if is_broken_pipe(e.as_ref()) => ExitCode::SUCCESS,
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
    let query_mode = !cli.contains.is_empty() || !cli.lookup.is_empty();
    let pred_count = [
        cli.is_subset.is_some(),
        cli.is_superset.is_some(),
        cli.is_disjoint.is_some(),
        cli.is_equal.is_some(),
        cli.is_universal,
    ]
    .iter()
    .filter(|&&b| b)
    .count();
    let predicate_mode = pred_count > 0;

    // In diff, query, and predicate modes every failure must be distinguishable
    // from "differences found" / "miss" / "false" (exit 1), so errors exit with 2.
    let err_code = if diff_mode {
        EXIT_DIFF_ERROR
    } else if query_mode || predicate_mode {
        EXIT_QUERY_ERROR
    } else {
        EXIT_ERROR
    };

    // Validate --diff and --diff-aggregated are not combined: --diff compares
    // prefixes as-is while --diff-aggregated merges them first, so accepting
    // both would silently pick one behavior.
    if cli.diff && cli.diff_aggregated {
        return Ok(fail(err_code, "--diff and --diff-aggregated cannot be used together"));
    }

    // Validate flag combinations
    if diff_mode
        && (!cli.exclude.is_empty()
            || !cli.exclude_csv.is_empty()
            || !cli.intersect.is_empty()
            || !cli.intersect_csv.is_empty()
            || cli.intersect_union
            || cli.intersect_all
            || !cli.xor.is_empty()
            || !cli.xor_csv.is_empty()
            || cli.xor_all)
    {
        return Ok(fail(
            err_code,
            "--diff/--diff-aggregated cannot be combined with \
             --exclude/--exclude-csv/--intersect/--intersect-csv/--intersect-union/\
             --intersect-all/--xor/--xor-csv/--xor-all",
        ));
    }
    if cli.intersect_union && cli.intersect.is_empty() && cli.intersect_csv.is_empty() {
        return Ok(fail(err_code, "--intersect-union requires --intersect or --intersect-csv"));
    }
    if cli.intersect_all && cli.xor_all {
        return Ok(fail(err_code, "--intersect-all and --xor-all cannot be used together"));
    }
    if cli.intersect_all && cli.input.len() < 2 {
        return Ok(fail(err_code, "--intersect-all requires at least two input files"));
    }
    if cli.xor_all && cli.input.len() < 2 {
        return Ok(fail(err_code, "--xor-all requires at least two input files"));
    }
    if cli.invert && cli.gaps {
        return Ok(fail(err_code, "--invert and --gaps cannot be used together"));
    }
    if pred_count > 1 {
        return Ok(fail(
            err_code,
            "--is-subset, --is-superset, --is-disjoint, --is-equal, and --is-universal are mutually exclusive",
        ));
    }
    if predicate_mode && query_mode {
        return Ok(fail(err_code, "--is-* predicates cannot be combined with --contains/--lookup"));
    }
    if !cli.contains.is_empty() && !cli.lookup.is_empty() {
        return Ok(fail(err_code, "--contains and --lookup cannot be used together"));
    }
    if diff_mode && (query_mode || predicate_mode || cli.explain || cli.quiet) {
        return Ok(fail(
            err_code,
            "--diff/--diff-aggregated cannot be combined with \
             --contains/--lookup/--is-*/--explain/--quiet",
        ));
    }
    if (cli.explain || cli.quiet) && !query_mode && !predicate_mode {
        return Ok(fail(
            err_code,
            "--explain and --quiet require --contains, --lookup, or an --is-* predicate",
        ));
    }
    if diff_mode && (cli.invert || cli.gaps || !cli.within.is_empty()) {
        return Ok(fail(
            err_code,
            "--diff/--diff-aggregated cannot be combined with --invert/--gaps/--within",
        ));
    }
    if diff_mode && cli.input.len() != 2 {
        return Ok(fail(err_code, "--diff/--diff-aggregated requires exactly two input files"));
    }
    if diff_mode && cli.output_range {
        return Ok(fail(
            err_code,
            "--diff/--diff-aggregated cannot be combined with --output-range",
        ));
    }

    // Validate input formats are mutually exclusive
    if cli.input_range && cli.input_netmask {
        return Ok(fail(err_code, "--input-range and --input-netmask are mutually exclusive"));
    }

    // Validate output formats are mutually exclusive
    let fmt_count =
        [cli.output_range, cli.output_netmask, cli.output_wildcard].iter().filter(|&&b| b).count();
    if fmt_count > 1 {
        return Ok(fail(
            err_code,
            "--output-range, --output-netmask, and --output-wildcard are mutually exclusive",
        ));
    }

    // Validate --delimiter and --fields must be used together
    if cli.delimiter.is_some() != cli.fields.is_some() {
        return Ok(fail(err_code, "--delimiter and --fields must be specified together"));
    }

    // Validate --csv-field-number and --csv-field-name are mutually exclusive
    if cli.csv_field_number.is_some() && cli.csv_field_name.is_some() {
        return Ok(fail(
            err_code,
            "--csv-field-number and --csv-field-name cannot be used together",
        ));
    }

    // Validate CSV options are not combined with delimiter/fields
    let has_csv = cli.csv_field_number.is_some() || cli.csv_field_name.is_some();
    let has_delim = cli.delimiter.is_some();
    if has_csv && has_delim {
        return Ok(fail(
            err_code,
            "--csv-field-number/--csv-field-name cannot be combined with --delimiter/--fields",
        ));
    }

    // Validate --flexible-csv requires CSV mode
    if cli.flexible_csv && !has_csv {
        return Ok(fail(
            err_code,
            "--flexible-csv requires --csv-field-number or --csv-field-name",
        ));
    }

    // Validate --exclude-csv/--intersect-csv/--xor-csv require CSV mode
    if (!cli.exclude_csv.is_empty() || !cli.intersect_csv.is_empty() || !cli.xor_csv.is_empty())
        && !has_csv
    {
        return Ok(fail(
            err_code,
            "--exclude-csv/--intersect-csv/--xor-csv require --csv-field-number or --csv-field-name",
        ));
    }

    // Validate --csv-field-number is >= 1 (1-based)
    if let Some(n) = cli.csv_field_number
        && n < 1
    {
        return Ok(fail(err_code, "--csv-field-number is 1-based, 0 is not valid"));
    }

    // Parse delimiter and fields into FieldOptions
    let field_opts = match (&cli.delimiter, &cli.fields) {
        (Some(delim_str), Some(fields_str)) => {
            let delimiter = match parse_delimiter(delim_str) {
                Ok(ch) => ch,
                Err(e) => return Ok(fail(err_code, &format!("invalid delimiter: {}", e))),
            };
            let fields = match parse_field_spec(fields_str) {
                Ok(f) => f,
                Err(e) => {
                    return Ok(fail(err_code, &format!("invalid field specification: {}", e)));
                }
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

    // Parse and validate --within bounds up front before reading large inputs.
    let within_bounds = if cli.within.is_empty() {
        None
    } else {
        match parse_within_specs(&cli.within, cli.ignore_invalid, cli.accept_v4(), cli.accept_v6())
        {
            Ok(bounds) => Some(bounds),
            Err(e) => return Ok(fail(err_code, &e)),
        }
    };

    // Parse and validate inline --contains queries up front before reading inputs.
    let inline_queries = if cli.contains.is_empty() {
        None
    } else {
        match parse_contains_specs(
            &cli.contains,
            cli.ignore_invalid,
            cli.accept_v4(),
            cli.accept_v6(),
        ) {
            Ok(q) => Some(q),
            Err(e) => return Ok(fail(err_code, &e)),
        }
    };

    if diff_mode {
        let [old_path, new_path] = cli.input.as_slice() else {
            return Ok(fail(err_code, "--diff/--diff-aggregated requires exactly two input files"));
        };
        // Any failure during the comparison exits with EXIT_DIFF_ERROR so it
        // cannot be confused with the "differences found" status.
        return match run_diff(
            &cli,
            old_path,
            new_path,
            in_fmt,
            out_fmt,
            csv_opts.as_ref(),
            field_opts.as_ref(),
        ) {
            Ok(code) => Ok(code),
            Err(e) if is_broken_pipe(e.as_ref()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("error: {}", e);
                Ok(ExitCode::from(EXIT_DIFF_ERROR))
            }
        };
    }

    let predicate = if let Some(path) = cli.is_subset.as_deref() {
        Some(Predicate::Subset(path))
    } else if let Some(path) = cli.is_superset.as_deref() {
        Some(Predicate::Superset(path))
    } else if let Some(path) = cli.is_disjoint.as_deref() {
        Some(Predicate::Disjoint(path))
    } else if let Some(path) = cli.is_equal.as_deref() {
        Some(Predicate::Equal(path))
    } else if cli.is_universal {
        Some(Predicate::Universal)
    } else {
        None
    };

    let agg_res = run_aggregate(
        &cli,
        in_fmt,
        out_fmt,
        csv_opts.as_ref(),
        field_opts.as_ref(),
        within_bounds,
        inline_queries,
        predicate,
    );
    if query_mode || predicate_mode {
        return match agg_res {
            Ok(code) => Ok(code),
            Err(e) if is_broken_pipe(e.as_ref()) => Ok(ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("error: {}", e);
                Ok(ExitCode::from(EXIT_QUERY_ERROR))
            }
        };
    }
    agg_res
}

// ---------------------------------------------------------------------------
// Diff mode — compare two files
// ---------------------------------------------------------------------------

fn run_diff(
    cli: &Cli,
    old_path: &str,
    new_path: &str,
    in_fmt: InputFormat,
    out_fmt: OutputFormat,
    csv_opts: Option<&CsvOptions>,
    field_opts: Option<&FieldOptions>,
) -> Result<ExitCode, Box<dyn Error>> {
    let accept_v4 = cli.accept_v4();
    let accept_v6 = cli.accept_v6();

    // --max-length is not applied here: both sides must be compared exactly as
    // written, and truncating prefixes would change what is being compared.
    let old = read_input_file(cli, old_path, in_fmt, csv_opts, field_opts)?;
    let new = read_input_file(cli, new_path, in_fmt, csv_opts, field_opts)?;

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
    let mut stdout = io::BufWriter::with_capacity(IO_BUF_CAPACITY, io::stdout().lock());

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
                json_str_member("file", old_path, 3),
                json_num_member("lines", old.total_lines as u64, 3),
                json_num_member("invalid", old.invalid_lines as u64, 3),
                json_num_member("utf8_errors", old.utf8_invalid_lines as u64, 3),
                json_num_member("ipv4", old_v4.len() as u64, 3),
                json_num_member("ipv6", old_v6.len() as u64, 3),
            ];
            let new_inner = vec![
                json_str_member("file", new_path, 3),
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
        let _ = writeln!(stderr, "--- {}", old_path);
        let _ = writeln!(
            stderr,
            "  Lines: {}  Invalid: {}  UTF-8 errors: {}  IPv4: {}  IPv6: {}",
            old.total_lines,
            old.invalid_lines,
            old.utf8_invalid_lines,
            old_v4.len(),
            old_v6.len()
        );
        let _ = writeln!(stderr, "+++ {}", new_path);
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

#[allow(clippy::too_many_arguments)]
fn run_aggregate(
    cli: &Cli,
    in_fmt: InputFormat,
    out_fmt: OutputFormat,
    csv_opts: Option<&CsvOptions>,
    field_opts: Option<&FieldOptions>,
    within_bounds: Option<(RangeSetBlaze<u32>, RangeSetBlaze<u128>)>,
    inline_queries: Option<Vec<QueryTarget>>,
    predicate: Option<Predicate<'_>>,
) -> Result<ExitCode, Box<dyn Error>> {
    let accept_v4 = cli.accept_v4();
    let accept_v6 = cli.accept_v6();
    let query_mode = inline_queries.is_some() || !cli.lookup.is_empty();

    // Number of input files that could not be read; in normal union mode they
    // are reported to stderr without aborting the remaining files.
    let mut failed_files = 0usize;

    let (
        total_lines,
        invalid_lines,
        utf8_invalid_lines,
        v4_before,
        v6_before,
        mut result_v4,
        mut result_v6,
    ) = if cli.intersect_all || cli.xor_all {
        // Multiway intersection or symmetric difference across all positional
        // input files. Any unreadable file aborts immediately so missing inputs
        // never silently alter the set result.
        let mut sets_v4 = Vec::with_capacity(cli.input.len());
        let mut sets_v6 = Vec::with_capacity(cli.input.len());
        let mut total_lines = 0usize;
        let mut invalid_lines = 0usize;
        let mut utf8_invalid_lines = 0usize;
        let mut v4_before = 0usize;
        let mut v6_before = 0usize;

        for path in &cli.input {
            let mut file_parsed = read_input_file(cli, path, in_fmt, csv_opts, field_opts)?;
            if let Some(max_len) = cli.max_length {
                apply_max_length_v4(&mut file_parsed.v4, max_len);
                apply_max_length_v6(&mut file_parsed.v6, max_len);
            }
            total_lines += file_parsed.total_lines;
            invalid_lines += file_parsed.invalid_lines;
            utf8_invalid_lines += file_parsed.utf8_invalid_lines;
            v4_before += file_parsed.v4.len();
            v6_before += file_parsed.v6.len();
            if accept_v4 {
                sets_v4.push(build_range_set(file_parsed.v4));
            }
            if accept_v6 {
                sets_v6.push(build_range_set(file_parsed.v6));
            }
        }

        let (combined_v4, combined_v6) = if cli.xor_all {
            (multiway_xor(sets_v4), multiway_xor(sets_v6))
        } else {
            (multiway_intersect(sets_v4), multiway_intersect(sets_v6))
        };

        (
            total_lines,
            invalid_lines,
            utf8_invalid_lines,
            v4_before,
            v6_before,
            combined_v4,
            combined_v6,
        )
    } else {
        // Read all input files (or stdin when none are given) and union them.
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
                let stdin = io::stdin();
                let mut reader = io::BufReader::with_capacity(IO_BUF_CAPACITY, stdin.lock());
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

        (
            parsed.total_lines,
            parsed.invalid_lines,
            parsed.utf8_invalid_lines,
            v4_before,
            v6_before,
            build_range_set(parsed.v4),
            build_range_set(parsed.v6),
        )
    };

    // Apply --exclude / --exclude-csv if specified (repeatable; all excluded
    // files are unioned and subtracted in one pass).
    if !cli.exclude.is_empty() || !cli.exclude_csv.is_empty() {
        let (excl_v4, excl_v6) = read_aux_union(cli, &cli.exclude, &cli.exclude_csv, csv_opts)?;

        if accept_v4 {
            result_v4 = subtract_range_sets(result_v4, excl_v4);
        }
        if accept_v6 {
            result_v6 = subtract_range_sets(result_v6, excl_v6);
        }
    }

    // Apply --intersect / --intersect-csv if specified. By default each filter
    // file narrows the result sequentially (AND); with --intersect-union all
    // filter files are unioned first (OR).
    if !cli.intersect.is_empty() || !cli.intersect_csv.is_empty() {
        if cli.intersect_union {
            let (isect_v4, isect_v6) =
                read_aux_union(cli, &cli.intersect, &cli.intersect_csv, csv_opts)?;

            if accept_v4 && isect_v4.is_empty() && !result_v4.is_empty() {
                eprintln!(
                    "warning: no IPv4 netblocks read for --intersect; dropping all IPv4 results"
                );
            }
            if accept_v6 && isect_v6.is_empty() && !result_v6.is_empty() {
                eprintln!(
                    "warning: no IPv6 netblocks read for --intersect; dropping all IPv6 results"
                );
            }

            if accept_v4 {
                result_v4 = intersect_range_sets(result_v4, isect_v4);
            }
            if accept_v6 {
                result_v6 = intersect_range_sets(result_v6, isect_v6);
            }
        } else {
            let filter_sources = cli
                .intersect
                .iter()
                .map(|p| (p.as_str(), false))
                .chain(cli.intersect_csv.iter().map(|p| (p.as_str(), true)));

            let mut sets_v4 = vec![result_v4];
            let mut sets_v6 = vec![result_v6];
            let mut warned_v4 = false;
            let mut warned_v6 = false;
            let main_had_v4 = sets_v4.first().is_some_and(|s| !s.is_empty());
            let main_had_v6 = sets_v6.first().is_some_and(|s| !s.is_empty());

            for (path, is_csv) in filter_sources {
                let (isect_v4, isect_v6) = read_single_aux_set(cli, path, is_csv, csv_opts)?;
                if accept_v4 && isect_v4.is_empty() && main_had_v4 && !warned_v4 {
                    eprintln!(
                        "warning: no IPv4 netblocks read for --intersect; dropping all IPv4 results"
                    );
                    warned_v4 = true;
                }
                if accept_v6 && isect_v6.is_empty() && main_had_v6 && !warned_v6 {
                    eprintln!(
                        "warning: no IPv6 netblocks read for --intersect; dropping all IPv6 results"
                    );
                    warned_v6 = true;
                }
                if accept_v4 {
                    sets_v4.push(isect_v4);
                }
                if accept_v6 {
                    sets_v6.push(isect_v6);
                }
            }

            result_v4 = if accept_v4 { multiway_intersect(sets_v4) } else { RangeSetBlaze::new() };
            result_v6 = if accept_v6 { multiway_intersect(sets_v6) } else { RangeSetBlaze::new() };
        }
    }

    // Apply --xor / --xor-csv if specified (multiway symmetric difference across
    // the current result and every XOR filter file).
    if !cli.xor.is_empty() || !cli.xor_csv.is_empty() {
        let xor_sources = cli
            .xor
            .iter()
            .map(|p| (p.as_str(), false))
            .chain(cli.xor_csv.iter().map(|p| (p.as_str(), true)));

        let mut sets_v4 = vec![result_v4];
        let mut sets_v6 = vec![result_v6];

        for (path, is_csv) in xor_sources {
            let (xor_v4, xor_v6) = read_single_aux_set(cli, path, is_csv, csv_opts)?;
            if accept_v4 {
                sets_v4.push(xor_v4);
            }
            if accept_v6 {
                sets_v6.push(xor_v6);
            }
        }

        result_v4 = if accept_v4 { multiway_xor(sets_v4) } else { RangeSetBlaze::new() };
        result_v6 = if accept_v6 { multiway_xor(sets_v6) } else { RangeSetBlaze::new() };
    }

    // Apply --within, --invert, and --gaps after --exclude / --intersect / --xor.
    if cli.invert {
        if let Some((within_v4, within_v6)) = within_bounds {
            if accept_v4 {
                result_v4 = subtract_range_sets(within_v4, result_v4);
            }
            if accept_v6 {
                result_v6 = subtract_range_sets(within_v6, result_v6);
            }
        } else {
            // Invert families explicitly requested via -4/-6 (even when empty),
            // or families present in the input when neither flag was given.
            let invert_v4 = cli.ipv4_only || (!cli.ipv6_only && v4_before > 0);
            let invert_v6 = cli.ipv6_only || (!cli.ipv4_only && v6_before > 0);
            if invert_v4 {
                result_v4 = invert_range_set(result_v4);
            }
            if invert_v6 {
                result_v6 = invert_range_set(result_v6);
            }
        }
    } else {
        if let Some((within_v4, within_v6)) = within_bounds {
            if accept_v4 {
                result_v4 = intersect_range_sets(result_v4, within_v4);
            }
            if accept_v6 {
                result_v6 = intersect_range_sets(result_v6, within_v6);
            }
        }
        if cli.gaps {
            if accept_v4 {
                result_v4 = gaps_of_range_set(result_v4);
            }
            if accept_v6 {
                result_v6 = gaps_of_range_set(result_v6);
            }
        }
    }

    // Output aggregated netblocks to stdout (or evaluate --contains / --lookup queries).
    // Buffered: stdout is line-buffered by default, which would cost one write(2)
    // syscall per emitted netblock.
    let mut stdout = io::BufWriter::with_capacity(IO_BUF_CAPACITY, io::stdout().lock());

    if query_mode {
        // In query mode, any unreadable input file must surface as an error
        // (exit 2) rather than silently evaluating against a partial set.
        if failed_files > 0 {
            return Ok(ExitCode::from(EXIT_QUERY_ERROR));
        }
        let is_contains = inline_queries.is_some();
        let queries = if let Some(q) = inline_queries {
            q
        } else {
            let mut batch = Vec::new();
            for path in &cli.lookup {
                let file = std::fs::File::open(path).map_err(|e| format!("{}: {}", path, e))?;
                let mut reader = io::BufReader::with_capacity(IO_BUF_CAPACITY, file);
                let file_queries =
                    read_lookup_queries(&mut reader, cli.ignore_invalid, accept_v4, accept_v6)
                        .map_err(|e| format!("{}: {}", path, e))?;
                batch.extend(file_queries);
            }
            batch
        };

        let (matched, total) = run_queries(
            &queries,
            &result_v4,
            &result_v6,
            cli.explain,
            cli.quiet,
            cli.json,
            &mut stdout,
        )?;
        stdout.flush()?;

        if cli.stats {
            let mut stderr = io::stderr().lock();
            let _ = writeln!(
                stderr,
                "Queries: {}  Matched: {}  Missed: {}",
                total,
                matched,
                total - matched
            );
        }

        let ok = if is_contains { matched == total } else { matched > 0 };
        return Ok(if ok { ExitCode::SUCCESS } else { ExitCode::from(EXIT_QUERY_MISS) });
    }

    if let Some(pred) = predicate {
        // Any unreadable input file must surface as an error (exit 2) rather
        // than evaluating the predicate against a partial set.
        if failed_files > 0 {
            return Ok(ExitCode::from(EXIT_QUERY_ERROR));
        }

        let need_violations = cli.explain && !cli.quiet;
        let (holds, viol_v4, viol_v6) = match pred {
            Predicate::Universal => {
                // Check families explicitly requested via -4/-6, or families
                // present in the input when neither flag was given. Empty input
                // with neither flag is not universal.
                let check_v4 = cli.ipv4_only || (!cli.ipv6_only && v4_before > 0);
                let check_v6 = cli.ipv6_only || (!cli.ipv4_only && v6_before > 0);
                if !check_v4 && !check_v6 {
                    let v4 = if need_violations {
                        invert_range_set(RangeSetBlaze::<u32>::new())
                    } else {
                        RangeSetBlaze::new()
                    };
                    let v6 = if need_violations {
                        invert_range_set(RangeSetBlaze::<u128>::new())
                    } else {
                        RangeSetBlaze::new()
                    };
                    (false, v4, v6)
                } else {
                    let (ok4, v4) = if check_v4 {
                        eval_binary_predicate(
                            pred,
                            &result_v4,
                            &RangeSetBlaze::new(),
                            need_violations,
                        )
                    } else {
                        (true, RangeSetBlaze::new())
                    };
                    let (ok6, v6) = if check_v6 {
                        eval_binary_predicate(
                            pred,
                            &result_v6,
                            &RangeSetBlaze::new(),
                            need_violations,
                        )
                    } else {
                        (true, RangeSetBlaze::new())
                    };
                    (ok4 && ok6, v4, v6)
                }
            }
            Predicate::Subset(path)
            | Predicate::Superset(path)
            | Predicate::Disjoint(path)
            | Predicate::Equal(path) => {
                let (other_v4, other_v6) = read_single_aux_set(cli, path, false, None)?;
                let (ok4, v4) = if accept_v4 {
                    eval_binary_predicate(pred, &result_v4, &other_v4, need_violations)
                } else {
                    (true, RangeSetBlaze::new())
                };
                let (ok6, v6) = if accept_v6 {
                    eval_binary_predicate(pred, &result_v6, &other_v6, need_violations)
                } else {
                    (true, RangeSetBlaze::new())
                };
                (ok4 && ok6, v4, v6)
            }
        };

        write_predicate_output(
            pred,
            holds,
            &viol_v4,
            &viol_v6,
            cli.explain,
            cli.quiet,
            cli.json,
            out_fmt,
            &mut stdout,
        )?;
        stdout.flush()?;

        if cli.stats {
            let mut stderr = io::stderr().lock();
            let _ = writeln!(stderr, "Predicate: {}  Result: {}", pred.name(), holds);
        }

        return Ok(if holds { ExitCode::SUCCESS } else { ExitCode::from(EXIT_QUERY_MISS) });
    }

    if cli.json {
        // JSON: results4 / results6 arrays streamed directly, plus an optional
        // separate stats object.
        stdout.write_all(b"{\n")?;
        let count4 = if accept_v4 {
            write_json_range_set_member::<NetblockV4>("results4", &result_v4, out_fmt, &mut stdout)?
        } else {
            stdout.write_all(b"  \"results4\": []")?;
            0
        };
        stdout.write_all(b",\n")?;
        let count6 = if accept_v6 {
            write_json_range_set_member::<NetblockV6>("results6", &result_v6, out_fmt, &mut stdout)?
        } else {
            stdout.write_all(b"  \"results6\": []")?;
            0
        };

        if cli.stats {
            let mut stats_inner = vec![
                json_num_member("lines", total_lines as u64, 2),
                json_num_member("invalid", invalid_lines as u64, 2),
                json_num_member("utf8_errors", utf8_invalid_lines as u64, 2),
            ];
            if accept_v4 {
                stats_inner.push(json_family_stats(
                    "ipv4",
                    v4_before,
                    count4,
                    &total_addresses_v4(&result_v4),
                ));
            }
            if accept_v6 {
                stats_inner.push(json_family_stats(
                    "ipv6",
                    v6_before,
                    count6,
                    &total_addresses_v6(&result_v6),
                ));
            }
            write!(stdout, ",\n{}", json_object_member("stats", &stats_inner, 1))?;
        }

        stdout.write_all(b"\n}\n")?;
        stdout.flush()?;
        return Ok(input_exit_code(failed_files));
    }

    let count4 = if accept_v4 {
        write_range_set::<NetblockV4>(&result_v4, out_fmt, &mut stdout)?
    } else {
        0
    };
    let count6 = if accept_v6 {
        write_range_set::<NetblockV6>(&result_v6, out_fmt, &mut stdout)?
    } else {
        0
    };
    // Flush before the stats go to stderr so the two streams stay in order
    stdout.flush()?;

    // Print statistics to stderr if requested. These are informational, so a
    // failure to write them does not invalidate the result already on stdout.
    if cli.stats {
        let mut stderr = io::stderr().lock();
        let _ = writeln!(
            stderr,
            "Lines: {}  Invalid: {}  UTF-8 errors: {}",
            total_lines, invalid_lines, utf8_invalid_lines
        );
        if accept_v4 {
            let _ = writeln!(
                stderr,
                "IPv4: {} -> {} aggregated ({} addresses)",
                v4_before,
                count4,
                total_addresses_v4(&result_v4)
            );
        }
        if accept_v6 {
            let _ = writeln!(
                stderr,
                "IPv6: {} -> {} aggregated ({} addresses)",
                v6_before,
                count6,
                total_addresses_v6(&result_v6)
            );
        }
    }

    Ok(input_exit_code(failed_files))
}

#[cfg(test)]
mod tests;
