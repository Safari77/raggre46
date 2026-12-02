#!/bin/bash

# known feature: uses raggre found from path

_FAIL_COUNT=0
_TEST_COUNT=0
cd . || exit 1
_TMPDIR=$(mktemp -d tmp.raggre-test.XXXXXX) || exit 1

cleanup() {
  rm -rf "${_TMPDIR}"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $1"
  (( _FAIL_COUNT++ ))
}

run() {
  (( _TEST_COUNT++ ))
}

if [ ! -f test4.txt ]; then
  echo test4.txt missing
  exit 1
fi
run
_TMP4="${_TMPDIR}/test4.out"
raggre -4 test4.txt > "${_TMP4}"
cmp test4-ok.txt "${_TMP4}" || fail "test4.txt aggregation differs from test4-ok.txt"

if [ ! -f test4invalid.txt ]; then
  echo test4invalid.txt missing
  exit 1
fi
run
_TMP4="${_TMPDIR}/test4invalid.out"
raggre -4 --ignore-invalid test4invalid.txt > "${_TMP4}"
cmp test4invalid-ok.txt "${_TMP4}" || fail "test4invalid.txt --ignore-invalid differs from test4invalid-ok.txt"

if [ ! -f test4-0000.txt ]; then
  echo test4-0000.txt missing
  exit 1
fi
run
_TMP4="${_TMPDIR}/test4-0000.out"
raggre -4 test4-0000.txt > "${_TMP4}"
cmp test4-0000-ok.txt "${_TMP4}" || fail "test4-0000.txt aggregation differs from test4-0000-ok.txt"

if [ ! -f test6.txt ]; then
  echo test6.txt missing
  exit 1
fi
run
_TMP6="${_TMPDIR}/test6.out"
raggre -6 test6.txt > "${_TMP6}"
cmp test6-ok.txt "${_TMP6}" || fail "test6.txt aggregation differs from test6-ok.txt"

if [ ! -f test6invalid.txt ]; then
  echo test6invalid.txt missing
  exit 1
fi
run
_TMP6="${_TMPDIR}/test6invalid.out"
raggre -6 --ignore-invalid test6invalid.txt > "${_TMP6}"
cmp test6invalid-ok.txt "${_TMP6}" || fail "test6invalid.txt --ignore-invalid differs from test6invalid-ok.txt"

if [ ! -f test6-0.txt ]; then
  echo test6-0.txt missing
  exit 1
fi
run
_TMP6="${_TMPDIR}/test6-0.out"
raggre -6 test6-0.txt > "${_TMP6}"
cmp test6-0-ok.txt "${_TMP6}" || fail "test6-0.txt aggregation differs from test6-0-ok.txt"

for ipv6test in "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" "::1-ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe" "ffff:ffff::fff-ffff:ffff:ffff:ffff:ffff:f:ffff:ffff"  "2010:3939:dead::beef-2939:0:0:42::69"; do
  run
  echo "${ipv6test}" | raggre -6 --input-range|raggre -6 --output-range|grep -qx "${ipv6test}" || fail "ipv6 input-range/output-range roundtrip for \"${ipv6test}\""
done

for ipv4test in "0.0.0.0-255.255.255.255" "0.0.0.1-255.255.255.254" "29.4.5.66-191.253.44.19"; do
  run
  echo "${ipv4test}" | raggre -4 --input-range|raggre -4 --output-range|grep -qx "${ipv4test}" || fail "ipv4 input-range/output-range roundtrip for \"${ipv4test}\""
done

# ---------------------------------------------------------------------------
# stdin input (no file argument)
# ---------------------------------------------------------------------------

run
_RESULT=$(printf '10.0.0.0/24\n10.0.1.0/24\n' | raggre -4)
[ "${_RESULT}" = "10.0.0.0/23" ] || fail "stdin input: got '${_RESULT}', expected '10.0.0.0/23'"

# ---------------------------------------------------------------------------
# mixed v4+v6 (no -4 or -6 flag)
# ---------------------------------------------------------------------------

run
_RESULT=$(printf '10.0.0.0/24\n2001:db8::/32\n' | raggre | wc -l | tr -d ' ')
[ "${_RESULT}" = "2" ] || fail "mixed v4+v6: expected 2 lines, got ${_RESULT}"

# ---------------------------------------------------------------------------
# --max-length
# ---------------------------------------------------------------------------

# /32 hosts should be clamped to /24
run
_RESULT=$(printf '10.1.2.3\n10.1.2.4\n' | raggre -4 -m 24)
[ "${_RESULT}" = "10.1.2.0/24" ] || fail "--max-length /24: got '${_RESULT}'"

# /128 hosts clamped to /48
run
_RESULT=$(printf '2001:db8:1::1\n2001:db8:1::ffff\n' | raggre -6 -m 48)
[ "${_RESULT}" = "2001:db8:1::/48" ] || fail "--max-length v6 /48: got '${_RESULT}'"

# two /32s in same /31 should aggregate after clamping to /31
run
_RESULT=$(printf '10.0.0.0/32\n10.0.0.1/32\n' | raggre -4 -m 31)
[ "${_RESULT}" = "10.0.0.0/31" ] || fail "--max-length /31 aggregate: got '${_RESULT}'"

# --ignore-invalid with /0 netblocks
run
_RESULT=$(printf '10.20.30.0/0\n5.4.4.4/32\n' | raggre -4 --ignore-invalid)
[ "${_RESULT}" = "5.4.4.4/32" ] || fail "--ignore-invalid -4 and invalid /0: got '${_RESULT}'"

run
_RESULT=$(printf '2009::42/0\n2020::68/127\n' | raggre -6 --ignore-invalid)
[ "${_RESULT}" = "2020::68/127" ] || fail "--ignore-invalid -6 and invalid /0: got '${_RESULT}'"
# ---------------------------------------------------------------------------
# --exclude
# ---------------------------------------------------------------------------

run
_TMPA="${_TMPDIR}/excl_a.txt"
_TMPB="${_TMPDIR}/excl_b.txt"
echo "10.0.0.0/8" > "${_TMPA}"
echo "10.1.0.0/16" > "${_TMPB}"
_RESULT=$(raggre -4 --exclude "${_TMPB}" "${_TMPA}" | wc -l | tr -d ' ')
# /8 minus /16 should produce multiple prefixes
[ "${_RESULT}" -gt 1 ] || fail "--exclude should split /8 into multiple prefixes, got ${_RESULT} lines"

run
# the excluded /16 must not appear in the result
raggre -4 --exclude "${_TMPB}" "${_TMPA}" | grep -q "10.1.0.0/16" && fail "--exclude did not remove 10.1.0.0/16"

# ---------------------------------------------------------------------------
# --intersect
# ---------------------------------------------------------------------------

run
_TMPA="${_TMPDIR}/isect_a.txt"
_TMPB="${_TMPDIR}/isect_b.txt"
echo "10.0.0.0/8" > "${_TMPA}"
echo "10.1.0.0/16" > "${_TMPB}"
_RESULT=$(raggre -4 --intersect "${_TMPB}" "${_TMPA}")
[ "${_RESULT}" = "10.1.0.0/16" ] || fail "--intersect: got '${_RESULT}', expected '10.1.0.0/16'"

# intersect with no overlap should produce empty output
run
_TMPA="${_TMPDIR}/isect_noa.txt"
_TMPB="${_TMPDIR}/isect_nob.txt"
echo "10.0.0.0/8" > "${_TMPA}"
echo "172.16.0.0/12" > "${_TMPB}"
_RESULT=$(raggre -4 --intersect "${_TMPB}" "${_TMPA}")
[ -z "${_RESULT}" ] || fail "--intersect no overlap should be empty, got '${_RESULT}'"

# ---------------------------------------------------------------------------
# --diff
# ---------------------------------------------------------------------------

# basic diff: common prefix should not appear, unique ones should
run
_TMPA="${_TMPDIR}/diff_a.txt"
_TMPB="${_TMPDIR}/diff_b.txt"
printf '10.0.0.0/24\n10.0.1.0/24\n' > "${_TMPA}"
printf '10.0.0.0/24\n10.0.2.0/24\n' > "${_TMPB}"
_RESULT=$(raggre -4 --diff "${_TMPA}" "${_TMPB}")
echo "${_RESULT}" | grep -q '^- 10.0.1.0/24' || fail "--diff missing '- 10.0.1.0/24', got: ${_RESULT}"

run
echo "${_RESULT}" | grep -q '^+ 10.0.2.0/24' || fail "--diff missing '+ 10.0.2.0/24', got: ${_RESULT}"

run
# 10.0.0.0/24 is in both, should NOT appear in diff output at all
echo "${_RESULT}" | grep -q '10.0.0.0/24' && fail "--diff should not list common prefix 10.0.0.0/24, got: ${_RESULT}"

# diff must NOT aggregate siblings — the two /24s should stay separate, not merge into /23
run
echo "${_RESULT}" | grep -q '/23' && fail "--diff should not aggregate siblings into /23, got: ${_RESULT}"

# diff with identical files should produce no output
run
_TMPA="${_TMPDIR}/diff_same_a.txt"
_TMPB="${_TMPDIR}/diff_same_b.txt"
printf '10.0.0.0/24\n10.0.1.0/24\n' > "${_TMPA}"
printf '10.0.0.0/24\n10.0.1.0/24\n' > "${_TMPB}"
_RESULT=$(raggre -4 --diff "${_TMPA}" "${_TMPB}")
[ -z "${_RESULT}" ] || fail "--diff identical files should produce empty output, got: ${_RESULT}"

# diff with completely disjoint files
run
_TMPA="${_TMPDIR}/diff_dis_a.txt"
_TMPB="${_TMPDIR}/diff_dis_b.txt"
printf '10.0.0.0/24\n' > "${_TMPA}"
printf '192.168.0.0/24\n' > "${_TMPB}"
_RESULT=$(raggre -4 --diff "${_TMPA}" "${_TMPB}")
echo "${_RESULT}" | grep -q '^- 10.0.0.0/24' || fail "--diff disjoint: missing '- 10.0.0.0/24'"

run
echo "${_RESULT}" | grep -q '^+ 192.168.0.0/24' || fail "--diff disjoint: missing '+ 192.168.0.0/24'"

# diff should still deduplicate (remove contained prefixes)
run
_TMPA="${_TMPDIR}/diff_dedup_a.txt"
_TMPB="${_TMPDIR}/diff_dedup_b.txt"
printf '10.0.0.0/8\n10.0.1.0/24\n' > "${_TMPA}"
printf '10.0.0.0/8\n' > "${_TMPB}"
_RESULT=$(raggre -4 --diff "${_TMPA}" "${_TMPB}")
# /24 is contained within /8, so after dedup both sides have just /8 — diff should be empty
[ -z "${_RESULT}" ] || fail "--diff should dedup contained prefixes, got: ${_RESULT}"

# diff with IPv6
run
_TMPA="${_TMPDIR}/diff_v6_a.txt"
_TMPB="${_TMPDIR}/diff_v6_b.txt"
printf '2001:db8::/32\n' > "${_TMPA}"
printf '2001:db8:1::/48\n' > "${_TMPB}"
_RESULT=$(raggre -6 --diff "${_TMPA}" "${_TMPB}")
echo "${_RESULT}" | grep -q '^- 2001:db8::/32' || fail "--diff v6: missing '- 2001:db8::/32'"

run
echo "${_RESULT}" | grep -q '^+ 2001:db8:1::/48' || fail "--diff v6: missing '+ 2001:db8:1::/48'"

# ---------------------------------------------------------------------------
# --stats
# ---------------------------------------------------------------------------

run
_RESULT=$(printf '10.0.0.0/24\n10.0.1.0/24\njunk\n' | raggre -4 --stats 2>&1 >/dev/null)
echo "${_RESULT}" | grep -q 'Lines: 3' || fail "--stats line count: ${_RESULT}"

run
echo "${_RESULT}" | grep -q 'Invalid: 1' || fail "--stats invalid count: ${_RESULT}"

run
echo "${_RESULT}" | grep -q 'IPv4:.*2 -> 1 aggregated' || fail "--stats aggregation count: ${_RESULT}"

# stats should show 0 addresses without negative zero
run
_RESULT=$(printf '' | raggre -4 --stats 2>&1 >/dev/null)
echo "${_RESULT}" | grep -q '\-0' && fail "--stats shows negative zero: ${_RESULT}"

# ---------------------------------------------------------------------------
# --delimiter and --fields
# ---------------------------------------------------------------------------

# basic cut-like extraction: field 2 from colon-delimited
run
_RESULT=$(printf 'junk:10.0.0.0/24:more\njunk:10.0.1.0/24:more\n' | raggre -4 -d : -f 2)
[ "${_RESULT}" = "10.0.0.0/23" ] || fail "-d : -f 2: got '${_RESULT}', expected '10.0.0.0/23'"

# field 1
run
_RESULT=$(printf '192.168.1.0/24:garbage\n' | raggre -4 -d : -f 1)
[ "${_RESULT}" = "192.168.1.0/24" ] || fail "-d : -f 1: got '${_RESULT}'"

# negative field: -1 = last
run
_RESULT=$(printf 'a:b:10.0.0.0/24\n' | raggre -4 -d : -f=-1)
[ "${_RESULT}" = "10.0.0.0/24" ] || fail "-d : -f -1: got '${_RESULT}'"

# negative field: -2 = second-to-last
run
_RESULT=$(printf 'a:10.0.0.0/24:c\n' | raggre -4 -d : -f=-2)
[ "${_RESULT}" = "10.0.0.0/24" ] || fail "-d : -f=-2: got '${_RESULT}'"

# multiple fields: extract v4 from field 1 and v6 from field 3
run
_RESULT=$(printf '10.0.0.0/24:junk:2001:db8::/32\n' | raggre -d : -f 1,-1)
echo "${_RESULT}" | grep -q '10.0.0.0/24' || fail "multi-field v4 missing: got '${_RESULT}'"

# tab delimiter
run
_RESULT=$(printf '10.0.0.0/24\tgarbage\n10.0.1.0/24\tmore\n' | raggre -4 -d "$(printf '\t')" -f 1)
[ "${_RESULT}" = "10.0.0.0/23" ] || fail "tab delimiter: got '${_RESULT}'"

# U+XXXX delimiter specification (U002C = comma)
run
_RESULT=$(printf '10.0.0.0/24,garbage\n' | raggre -4 -d U002C -f 1)
[ "${_RESULT}" = "10.0.0.0/24" ] || fail "U002C delimiter: got '${_RESULT}'"

# U+XXXX with plus sign
run
_RESULT=$(printf '10.0.0.0/24,junk\n' | raggre -4 -d U+002C -f 1)
[ "${_RESULT}" = "10.0.0.0/24" ] || fail "U+002C delimiter: got '${_RESULT}'"

# invalid UTF-8 lines should be skipped and counted in stats
run
_RESULT=$(printf '10.0.0.0/24\n' | cat - /dev/urandom | head -c 4096 | raggre -4 -d : -f 1 --stats 2>&1 >/dev/null)
echo "${_RESULT}" | grep -q 'UTF-8 errors:' || fail "--stats missing UTF-8 errors count with delimiter mode"

# BOM test
_RESULT=$(printf '\xef\xbb\xbf5.1.2.0/24\n' | raggre -4)
[ "${_RESULT}" = "5.1.2.0/24" ] || fail "UTF-8 BOM not processed"

# BOM test, CSV
_RESULT=$(printf '\xef\xbb\xbfa,b,5.5.5.5/32,9.50.2.0/24\n' | raggre -4 --csv-field-number 3)
[ "${_RESULT}" = "5.5.5.5/32" ] || fail "UTF-8 BOM/CSV not processed"

# --delimiter without --fields should fail
run
raggre -4 -d : < /dev/null 2>/dev/null && fail "-d without -f should fail"

# --fields without --delimiter should fail
run
raggre -4 -f 1 < /dev/null 2>/dev/null && fail "-f without -d should fail"

# field 0 should be rejected
run
raggre -4 -d : -f 0 < /dev/null 2>/dev/null && fail "-f 0 should be rejected"

# CESU-8 surrogate delimiter should be rejected (U+D800)
run
raggre -4 -d UD800 -f 1 < /dev/null 2>/dev/null && fail "surrogate U+D800 should be rejected"

# out-of-range field should silently produce no match (not crash)
run
_RESULT=$(printf 'a:b\n' | raggre -4 -d : -f 99)
[ -z "${_RESULT}" ] || fail "out-of-range field should produce empty output, got '${_RESULT}'"

# negative out-of-range field should also work
run
_RESULT=$(printf 'a:b\n' | raggre -4 -d : -f=-99)
[ -z "${_RESULT}" ] || fail "negative out-of-range field should produce empty output, got '${_RESULT}'"

# bare IP addresses (no CIDR) with delimiter
run
_RESULT=$(printf 'host1:10.0.0.1\nhost2:10.0.0.2\n' | raggre -4 -d : -f 2 | wc -l | tr -d ' ')
[ "${_RESULT}" = "2" ] || fail "bare IPs with delimiter: expected 2 lines, got ${_RESULT}"

# delimiter with --input-range
run
_RESULT=$(printf 'name:10.0.0.0-10.0.0.255\n' | raggre -4 -d : -f 2 --input-range)
[ "${_RESULT}" = "10.0.0.0/24" ] || fail "delimiter + --input-range: got '${_RESULT}'"

# ---------------------------------------------------------------------------
# --csv-field-number  (CSV without header)
# ---------------------------------------------------------------------------

# basic: extract column 2 from CSV
run
_RESULT=$(printf 'junk,10.0.0.0/24,more\njunk,10.0.1.0/24,more\n' | raggre -4 --csv-field-number 2)
[ "${_RESULT}" = "10.0.0.0/23" ] || fail "--csv-field-number 2: got '${_RESULT}', expected '10.0.0.0/23'"

# column 1
run
_RESULT=$(printf '192.168.1.0/24,garbage\n' | raggre -4 --csv-field-number 1)
[ "${_RESULT}" = "192.168.1.0/24" ] || fail "--csv-field-number 1: got '${_RESULT}'"

# third column
run
_RESULT=$(printf 'a,b,10.0.0.0/24\n' | raggre -4 --csv-field-number 3)
[ "${_RESULT}" = "10.0.0.0/24" ] || fail "--csv-field-number 3: got '${_RESULT}'"

# last field
run
_RESULT=$(printf 'a,2.2.2.2/32,10.0.0.0/24\n' | raggre -4 -f -1 --delimiter ',')
[ "${_RESULT}" = "10.0.0.0/24" ] || fail "--fields -1 (last col): got '${_RESULT}'"

# quoted fields containing commas
run
_RESULT=$(printf '"hello, world",10.0.0.0/24\n' | raggre -4 --csv-field-number 2)
[ "${_RESULT}" = "10.0.0.0/24" ] || fail "csv quoted field: got '${_RESULT}'"

# quoted field with the IP itself
run
_RESULT=$(printf '"10.0.0.0/24",junk\n' | raggre -4 --csv-field-number 1)
[ "${_RESULT}" = "10.0.0.0/24" ] || fail "csv quoted IP: got '${_RESULT}'"

# out-of-range column should produce no output (not crash)
run
_RESULT=$(printf 'a,b\n' | raggre -4 --csv-field-number 99)
[ -z "${_RESULT}" ] || fail "csv out-of-range column should produce empty output, got '${_RESULT}'"

# CSV with --input-range
run
_RESULT=$(printf 'name,10.0.0.0-10.0.0.255\n' | raggre -4 --csv-field-number 2 --input-range)
[ "${_RESULT}" = "10.0.0.0/24" ] || fail "csv + --input-range: got '${_RESULT}'"

# CSV with --stats
run
_RESULT=$(printf 'a,10.0.0.0/24\nb,10.0.1.0/24\nc,junk\n' | raggre -4 --csv-field-number 2 --stats 2>&1 >/dev/null)
echo "${_RESULT}" | grep -q 'Lines: 3' || fail "csv --stats line count: ${_RESULT}"

run
echo "${_RESULT}" | grep -q 'Invalid: 1' || fail "csv --stats invalid count: ${_RESULT}"

# ---------------------------------------------------------------------------
# --csv-field-name  (CSV with header)
# ---------------------------------------------------------------------------

# basic: extract by header name
run
_RESULT=$(printf 'name,network,comment\njunk,10.0.0.0/24,more\njunk,10.0.1.0/24,more\n' | raggre -4 --csv-field-name network)
[ "${_RESULT}" = "10.0.0.0/23" ] || fail "--csv-field-name network: got '${_RESULT}', expected '10.0.0.0/23'"

# header name with whitespace
run
_RESULT=$(printf '"IP Address",name\n10.0.0.0/24,foo\n10.0.1.0/24,bar\n' | raggre -4 --csv-field-name "IP Address")
[ "${_RESULT}" = "10.0.0.0/23" ] || fail "--csv-field-name with spaces: got '${_RESULT}'"

# header not found should fail
run
raggre -4 --csv-field-name nonexistent < /dev/null 2>/dev/null
_RC=$?
[ "${_RC}" -ne 0 ] || fail "--csv-field-name nonexistent should fail"

# header row is not counted as a data row (only 1 data line)
run
_RESULT=$(printf 'net\n10.0.0.0/24\n' | raggre -4 --csv-field-name net --stats 2>&1 >/dev/null)
echo "${_RESULT}" | grep -q 'Lines: 1' || fail "csv header should not count as data line: ${_RESULT}"

# ---------------------------------------------------------------------------
# CSV mutual exclusion validation
# ---------------------------------------------------------------------------

# --csv-field-number + --csv-field-name together should fail
run
raggre -4 --csv-field-number 1 --csv-field-name net < /dev/null 2>/dev/null && fail "--csv-field-number + --csv-field-name should fail"

# --csv-field-number + --delimiter should fail
run
raggre -4 --csv-field-number 1 -d : -f 1 < /dev/null 2>/dev/null && fail "--csv-field-number + -d should fail"

# --csv-field-name + --delimiter should fail
run
raggre -4 --csv-field-name net -d : -f 1 < /dev/null 2>/dev/null && fail "--csv-field-name + -d should fail"

# --csv-field-number 0 should be rejected (1-based)
run
raggre -4 --csv-field-number 0 < /dev/null 2>/dev/null && fail "--csv-field-number 0 should be rejected"

# ---------------------------------------------------------------------------
# --invert, --gaps, and --within (Featureset 1)
# ---------------------------------------------------------------------------

if [ ! -f test_invert_gaps_v4.txt ]; then
  echo test_invert_gaps_v4.txt missing
  exit 1
fi
if [ ! -f test_invert_gaps_v6.txt ]; then
  echo test_invert_gaps_v6.txt missing
  exit 1
fi

# --invert basic v4 & v6
run
_RESULT=$(printf '0.0.0.0/1\n' | raggre -4 --invert)
[ "${_RESULT}" = "128.0.0.0/1" ] || fail "--invert 0.0.0.0/1: got '${_RESULT}'"

run
_RESULT=$(printf '0.0.0.0/0\n' | raggre -4 --invert)
[ -z "${_RESULT}" ] || fail "--invert 0.0.0.0/0 should be empty, got '${_RESULT}'"

run
_RESULT=$(raggre -4 --invert < /dev/null)
[ "${_RESULT}" = "0.0.0.0/0" ] || fail "--invert empty -4: got '${_RESULT}'"

run
_RESULT=$(printf '::/1\n' | raggre -6 --invert)
[ "${_RESULT}" = "8000::/1" ] || fail "--invert ::/1: got '${_RESULT}'"

run
_RESULT=$(raggre -6 --invert < /dev/null)
[ "${_RESULT}" = "::/0" ] || fail "--invert empty -6: got '${_RESULT}'"

# --invert double complement round-trips to original aggregated set
run
_ORIG="${_TMPDIR}/inv4_orig.out"
_RT="${_TMPDIR}/inv4_rt.out"
raggre -4 test_invert_gaps_v4.txt > "${_ORIG}"
raggre -4 --invert test_invert_gaps_v4.txt | raggre -4 --invert > "${_RT}"
cmp "${_ORIG}" "${_RT}" || fail "--invert v4 round-trip mismatch"

run
_ORIG="${_TMPDIR}/inv6_orig.out"
_RT="${_TMPDIR}/inv6_rt.out"
raggre -6 test_invert_gaps_v6.txt > "${_ORIG}"
raggre -6 --invert test_invert_gaps_v6.txt | raggre -6 --invert > "${_RT}"
cmp "${_ORIG}" "${_RT}" || fail "--invert v6 round-trip mismatch"

# --invert without -4/-6 does not emit ::/0 for IPv4-only input, but -4 -6 does
run
raggre --invert test_invert_gaps_v4.txt | grep -qx '::/0' && fail "--invert on v4-only input should not emit ::/0"

run
raggre -4 -6 --invert test_invert_gaps_v4.txt | grep -qx '::/0' || fail "-4 -6 --invert should emit ::/0 when IPv6 is empty"

# --within standalone (single, repeatable, and range form)
run
_RESULT=$(raggre -4 --within 10.0.0.0/16 test_invert_gaps_v4.txt)
_EXPECTED=$(printf '10.0.0.0/24\n10.0.2.0/24\n10.0.4.0/24')
[ "${_RESULT}" = "${_EXPECTED}" ] || fail "--within 10.0.0.0/16: got '${_RESULT}'"

run
_RESULT=$(raggre -4 --within 10.0.0.0/24 --within 192.168.1.0/24 test_invert_gaps_v4.txt)
_EXPECTED=$(printf '10.0.0.0/24\n192.168.1.0/24')
[ "${_RESULT}" = "${_EXPECTED}" ] || fail "repeatable --within: got '${_RESULT}'"

run
_RESULT=$(raggre -4 --within 10.0.0.0-10.0.2.255 test_invert_gaps_v4.txt)
_EXPECTED=$(printf '10.0.0.0/24\n10.0.2.0/24')
[ "${_RESULT}" = "${_EXPECTED}" ] || fail "--within range form: got '${_RESULT}'"

# --invert combined with --within computes `within \ input`
run
_RESULT=$(raggre -4 --invert --within 10.0.0.0/21 --output-range test_invert_gaps_v4.txt)
_EXPECTED=$(printf '10.0.1.0-10.0.1.255\n10.0.3.0-10.0.3.255\n10.0.5.0-10.0.7.255')
[ "${_RESULT}" = "${_EXPECTED}" ] || fail "--invert --within v4: got '${_RESULT}'"

run
_RESULT=$(raggre -6 --invert --within 2001:db8::/45 test_invert_gaps_v6.txt)
_EXPECTED=$(printf '2001:db8:1::/48\n2001:db8:3::/48\n2001:db8:5::/48\n2001:db8:6::/47')
[ "${_RESULT}" = "${_EXPECTED}" ] || fail "--invert --within v6: got '${_RESULT}'"

# --gaps (interior holes only)
run
_RESULT=$(raggre -4 --gaps --within 10.0.0.0/16 test_invert_gaps_v4.txt)
_EXPECTED=$(printf '10.0.1.0/24\n10.0.3.0/24')
[ "${_RESULT}" = "${_EXPECTED}" ] || fail "--gaps --within v4: got '${_RESULT}'"

run
_RESULT=$(raggre -6 --gaps test_invert_gaps_v6.txt)
_EXPECTED=$(printf '2001:db8:1::/48\n2001:db8:3::/48')
[ "${_RESULT}" = "${_EXPECTED}" ] || fail "--gaps v6: got '${_RESULT}'"

run
_RESULT=$(printf '10.0.0.0/24\n10.0.1.0/24\n' | raggre -4 --gaps)
[ -z "${_RESULT}" ] || fail "--gaps contiguous input should be empty, got '${_RESULT}'"

# --gaps with --json and --stats
run
_RESULT=$(raggre -4 --gaps --within 10.0.0.0/16 --json --stats test_invert_gaps_v4.txt)
echo "${_RESULT}" | grep -q '"10.0.1.0/24"' || fail "--gaps --json missing 10.0.1.0/24: ${_RESULT}"

# Validation errors for --invert, --gaps, --within
run
raggre -4 --invert --gaps test_invert_gaps_v4.txt 2>/dev/null && fail "--invert --gaps should fail"

run
raggre -4 --within not-a-cidr test_invert_gaps_v4.txt 2>/dev/null && fail "invalid --within should fail"

run
raggre -4 --diff --invert test_invert_gaps_v4.txt test_invert_gaps_v4.txt 2>/dev/null
_RC=$?
[ "${_RC}" -eq 2 ] || fail "--diff --invert should exit 2, got ${_RC}"

run
raggre -4 --diff --gaps test_invert_gaps_v4.txt test_invert_gaps_v4.txt 2>/dev/null
_RC=$?
[ "${_RC}" -eq 2 ] || fail "--diff --gaps should exit 2, got ${_RC}"

run
raggre -4 --diff --within 10.0.0.0/8 test_invert_gaps_v4.txt test_invert_gaps_v4.txt 2>/dev/null
_RC=$?
[ "${_RC}" -eq 2 ] || fail "--diff --within should exit 2, got ${_RC}"

# ---------------------------------------------------------------------------
# Repeatable --exclude/--intersect, --intersect-union, --intersect-all (Featureset 2)
# ---------------------------------------------------------------------------

for _f in test_multi_a.txt test_multi_b.txt test_multi_c.txt test_multi_filter.csv; do
  if [ ! -f "${_f}" ]; then
    echo "${_f} missing"
    exit 1
  fi
done

# Repeatable --exclude subtracts all excluded files
run
_RESULT=$(raggre -4 --within 10.0.0.0/22 --exclude test_multi_b.txt --exclude test_multi_c.txt test_multi_a.txt)
[ "${_RESULT}" = "10.0.0.0/24" ] || fail "repeatable --exclude v4: got '${_RESULT}', expected '10.0.0.0/24'"

run
_RESULT=$(raggre -6 --within 2001:db8::/46 --exclude test_multi_b.txt --exclude test_multi_c.txt test_multi_a.txt)
[ "${_RESULT}" = "2001:db8::/48" ] || fail "repeatable --exclude v6: got '${_RESULT}', expected '2001:db8::/48'"

# Repeatable --intersect defaults to AND (main & F1 & F2)
run
_RESULT=$(raggre -4 --intersect test_multi_b.txt --intersect test_multi_c.txt test_multi_a.txt)
_EXPECTED=$(printf '10.0.2.0/24\n192.168.1.0/25')
[ "${_RESULT}" = "${_EXPECTED}" ] || fail "repeatable --intersect AND v4: got '${_RESULT}'"

run
_RESULT=$(raggre -6 --intersect test_multi_b.txt --intersect test_multi_c.txt test_multi_a.txt)
[ "${_RESULT}" = "2001:db8:2::/48" ] || fail "repeatable --intersect AND v6: got '${_RESULT}'"

# Repeatable --intersect with --intersect-union uses OR (main & (F1 | F2))
run
_RESULT=$(raggre -4 --intersect test_multi_b.txt --intersect test_multi_c.txt --intersect-union test_multi_a.txt)
_EXPECTED=$(printf '10.0.1.0/24\n10.0.2.0/23\n192.168.1.0/24')
[ "${_RESULT}" = "${_EXPECTED}" ] || fail "repeatable --intersect-union v4: got '${_RESULT}'"

run
_RESULT=$(raggre -6 --intersect test_multi_b.txt --intersect test_multi_c.txt --intersect-union test_multi_a.txt)
_EXPECTED=$(printf '2001:db8:1::/48\n2001:db8:2::/47')
[ "${_RESULT}" = "${_EXPECTED}" ] || fail "repeatable --intersect-union v6: got '${_RESULT}'"

# Repeatable --exclude-csv and --intersect-csv
run
_RESULT=$(raggre -4 --csv-field-name net --intersect test_multi_b.txt --intersect-csv test_multi_filter.csv test_multi_filter.csv)
_EXPECTED=$(printf '10.0.2.0/24\n192.168.1.0/25')
[ "${_RESULT}" = "${_EXPECTED}" ] || fail "--intersect + --intersect-csv AND: got '${_RESULT}'"

run
_RESULT=$(raggre -4 --csv-field-name net --exclude-csv test_multi_filter.csv --exclude test_multi_c.txt test_multi_filter.csv)
[ -z "${_RESULT}" ] || fail "--exclude-csv + --exclude should drop all entries, got '${_RESULT}'"

# --intersect-all across 3 positional files (v4, v6, and mixed)
run
_RESULT=$(raggre -4 --intersect-all test_multi_a.txt test_multi_b.txt test_multi_c.txt)
_EXPECTED=$(printf '10.0.2.0/24\n192.168.1.0/25')
[ "${_RESULT}" = "${_EXPECTED}" ] || fail "--intersect-all v4: got '${_RESULT}'"

run
_RESULT=$(raggre -6 --intersect-all test_multi_a.txt test_multi_b.txt test_multi_c.txt)
[ "${_RESULT}" = "2001:db8:2::/48" ] || fail "--intersect-all v6: got '${_RESULT}'"

run
_RESULT=$(raggre --intersect-all test_multi_a.txt test_multi_b.txt test_multi_c.txt)
_EXPECTED=$(printf '10.0.2.0/24\n192.168.1.0/25\n2001:db8:2::/48')
[ "${_RESULT}" = "${_EXPECTED}" ] || fail "--intersect-all mixed: got '${_RESULT}'"

# --intersect-all composes with --within, --exclude, and --stats
run
_RESULT=$(raggre -4 --intersect-all --within 10.0.0.0/8 test_multi_a.txt test_multi_b.txt test_multi_c.txt)
[ "${_RESULT}" = "10.0.2.0/24" ] || fail "--intersect-all + --within: got '${_RESULT}'"

run
_TMPE="${_TMPDIR}/multi_excl.txt"
echo "192.168.0.0/16" > "${_TMPE}"
_RESULT=$(raggre -4 --intersect-all --exclude "${_TMPE}" test_multi_a.txt test_multi_b.txt test_multi_c.txt)
[ "${_RESULT}" = "10.0.2.0/24" ] || fail "--intersect-all + --exclude: got '${_RESULT}'"

run
_STATS=$(raggre -4 --intersect-all --stats test_multi_a.txt test_multi_b.txt test_multi_c.txt 2>&1 >/dev/null)
echo "${_STATS}" | grep -q 'IPv4: 7 -> 2 aggregated' || fail "--intersect-all --stats: got '${_STATS}'"

# --intersect-all with a missing file must fail rather than widening the intersection
run
raggre -4 --intersect-all test_multi_a.txt "${_TMPDIR}/does-not-exist.txt" 2>/dev/null && fail "--intersect-all with missing file should fail"

# Validation errors for --intersect-union and --intersect-all
run
raggre -4 --intersect-union test_multi_a.txt 2>/dev/null && fail "--intersect-union without --intersect should fail"

run
raggre -4 --intersect-all test_multi_a.txt 2>/dev/null && fail "--intersect-all with 1 file should fail"

run
raggre -4 --diff --intersect-all test_multi_a.txt test_multi_b.txt 2>/dev/null
_RC=$?
[ "${_RC}" -eq 2 ] || fail "--diff --intersect-all should exit 2, got ${_RC}"

run
raggre -4 --diff --intersect-union --intersect test_multi_c.txt test_multi_a.txt test_multi_b.txt 2>/dev/null
_RC=$?
[ "${_RC}" -eq 2 ] || fail "--diff --intersect-union should exit 2, got ${_RC}"

# ---------------------------------------------------------------------------
# --xor / --sym-diff, --xor-csv, --xor-all (Featureset 3)
# ---------------------------------------------------------------------------

for _f in test_xor_a.txt test_xor_b.txt test_xor_c.txt test_xor_b.csv; do
  if [ ! -f "${_f}" ]; then
    echo "${_f} missing"
    exit 1
  fi
done

# 2-way --xor (v4, v6, and self-cancellation)
run
_RESULT=$(raggre -4 --xor test_xor_b.txt test_xor_a.txt)
_EXPECTED=$(printf '10.0.0.0/24\n10.0.2.0/24')
[ "${_RESULT}" = "${_EXPECTED}" ] || fail "--xor v4: got '${_RESULT}'"

run
_RESULT=$(raggre -6 --xor test_xor_b.txt test_xor_a.txt)
_EXPECTED=$(printf '2001:db8:8000::/33\n2001:db9::/32')
[ "${_RESULT}" = "${_EXPECTED}" ] || fail "--xor v6: got '${_RESULT}'"

run
_RESULT=$(raggre -4 --xor test_xor_a.txt test_xor_a.txt)
[ -z "${_RESULT}" ] || fail "--xor identical files should be empty, got '${_RESULT}'"

# --sym-diff alias
run
_RESULT=$(raggre -4 --sym-diff test_xor_b.txt test_xor_a.txt)
_EXPECTED=$(printf '10.0.0.0/24\n10.0.2.0/24')
[ "${_RESULT}" = "${_EXPECTED}" ] || fail "--sym-diff alias: got '${_RESULT}'"

# Repeatable --xor (3-way odd parity merges 10.0.0..3/24 into 10.0.0.0/22)
run
_RESULT=$(raggre -4 --xor test_xor_b.txt --xor test_xor_c.txt test_xor_a.txt)
[ "${_RESULT}" = "10.0.0.0/22" ] || fail "repeatable --xor 3-way v4: got '${_RESULT}'"

# --xor-csv and --sym-diff-csv
run
_RESULT=$(raggre -4 --csv-field-name prefix --xor-csv test_xor_b.csv test_xor_b.csv)
[ -z "${_RESULT}" ] || fail "--xor-csv self-cancel should be empty, got '${_RESULT}'"

run
_RESULT=$(printf 'label,prefix\na,10.0.0.0/24\nb,10.0.1.0/24\n' | raggre -4 --csv-field-name prefix --sym-diff-csv test_xor_b.csv)
_EXPECTED=$(printf '10.0.0.0/24\n10.0.2.0/24')
[ "${_RESULT}" = "${_EXPECTED}" ] || fail "--sym-diff-csv: got '${_RESULT}'"

# --xor-all and --sym-diff-all across 3 positional files
run
_RESULT=$(raggre -4 --xor-all test_xor_a.txt test_xor_b.txt test_xor_c.txt)
[ "${_RESULT}" = "10.0.0.0/22" ] || fail "--xor-all v4: got '${_RESULT}'"

run
_RESULT=$(raggre -6 --sym-diff-all test_xor_a.txt test_xor_b.txt test_xor_c.txt)
[ "${_RESULT}" = "2001:db8:8000::/33" ] || fail "--sym-diff-all v6: got '${_RESULT}'"

run
_RESULT=$(raggre --xor-all test_xor_a.txt test_xor_b.txt test_xor_c.txt)
_EXPECTED=$(printf '10.0.0.0/22\n2001:db8:8000::/33')
[ "${_RESULT}" = "${_EXPECTED}" ] || fail "--xor-all mixed: got '${_RESULT}'"

# --xor-all composes with --within and fails on missing file
run
_RESULT=$(raggre -4 --xor-all --within 10.0.0.0/23 test_xor_a.txt test_xor_b.txt test_xor_c.txt)
[ "${_RESULT}" = "10.0.0.0/23" ] || fail "--xor-all + --within: got '${_RESULT}'"

run
raggre -4 --xor-all test_xor_a.txt "${_TMPDIR}/missing.txt" 2>/dev/null && fail "--xor-all with missing file should fail"

# Validation errors for --xor / --xor-csv / --xor-all
run
raggre -4 --xor-all --intersect-all test_xor_a.txt test_xor_b.txt 2>/dev/null && fail "--xor-all --intersect-all should fail"

run
raggre -4 --xor-all test_xor_a.txt 2>/dev/null && fail "--xor-all with 1 file should fail"

run
raggre -4 --xor-csv test_xor_b.csv test_xor_a.txt 2>/dev/null && fail "--xor-csv without CSV options should fail"

run
raggre -4 --diff --xor test_xor_c.txt test_xor_a.txt test_xor_b.txt 2>/dev/null
_RC=$?
[ "${_RC}" -eq 2 ] || fail "--diff --xor should exit 2, got ${_RC}"

run
raggre -4 --diff --xor-all test_xor_a.txt test_xor_b.txt 2>/dev/null
_RC=$?
[ "${_RC}" -eq 2 ] || fail "--diff --xor-all should exit 2, got ${_RC}"

# ---------------------------------------------------------------------------
# --contains, --lookup, --explain, and -q/--quiet (Featureset 4)
# ---------------------------------------------------------------------------

for _f in test_lookup_set.txt test_lookup_queries.txt; do
  if [ ! -f "${_f}" ]; then
    echo "${_f} missing"
    exit 1
  fi
done

# --contains matches single IP and merged /23 CIDR (exit 0)
run
_RESULT=$(raggre -4 --contains 10.0.0.42 --contains 10.0.0.0/23 test_lookup_set.txt)
_RC=$?
_EXPECTED=$(printf '10.0.0.42\n10.0.0.0/23')
[ "${_RC}" -eq 0 ] && [ "${_RESULT}" = "${_EXPECTED}" ] || fail "--contains all match: rc=${_RC} out='${_RESULT}'"

# --contains exits 1 when any query misses (even if another matched)
run
_RESULT=$(raggre -4 --contains 10.0.0.42 --contains 10.0.0.0/22 test_lookup_set.txt)
_RC=$?
[ "${_RC}" -eq 1 ] && [ "${_RESULT}" = "10.0.0.42" ] || fail "--contains partial miss: rc=${_RC} out='${_RESULT}'"

# --contains with -q/--quiet suppresses stdout
run
_RESULT=$(raggre -4 -q --contains 10.0.0.42 test_lookup_set.txt)
_RC=$?
[ "${_RC}" -eq 0 ] && [ -z "${_RESULT}" ] || fail "--contains -q match: rc=${_RC} out='${_RESULT}'"

run
_RESULT=$(raggre -4 --quiet --contains 172.16.0.1 test_lookup_set.txt)
_RC=$?
[ "${_RC}" -eq 1 ] && [ -z "${_RESULT}" ] || fail "--contains --quiet miss: rc=${_RC} out='${_RESULT}'"

# --contains with --explain prints tab-separated match/miss and covering range or gap
run
_RESULT=$(raggre -4 --explain --contains 10.0.0.42 --contains 10.0.0.0/22 test_lookup_set.txt)
_RC=$?
echo "${_RESULT}" | grep -q $'^10.0.0.42\tmatch\t10.0.0.0-10.0.1.255$' || fail "--contains --explain match line: '${_RESULT}'"

run
echo "${_RESULT}" | grep -q $'^10.0.0.0/22\tmiss\t10.0.2.0-192.168.9.255$' || fail "--contains --explain miss gap line: '${_RESULT}'"

# --contains with IPv6 and --invert composition
run
raggre -6 -q --contains 2001:db8:1::/48 test_lookup_set.txt || fail "--contains v6 should match"

run
raggre -4 -q --invert --contains 172.16.0.1 test_lookup_set.txt || fail "--invert --contains should match uncovered IP"

# --lookup default (grep-like) emits only matching queries and exits 0 if >= 1 matches
run
_RESULT=$(raggre --lookup test_lookup_queries.txt test_lookup_set.txt)
_RC=$?
_EXPECTED=$(printf '10.0.0.42\n10.0.0.0/23\n192.168.10.1-192.168.10.20\n2001:db8:1::1')
[ "${_RC}" -eq 0 ] && [ "${_RESULT}" = "${_EXPECTED}" ] || fail "--lookup mixed: rc=${_RC} out='${_RESULT}'"

# --lookup exits 1 when nothing matches
run
_TMPQ="${_TMPDIR}/miss_queries.txt"
printf '172.16.0.1\n172.16.0.2\n' > "${_TMPQ}"
_RESULT=$(raggre -4 --lookup "${_TMPQ}" test_lookup_set.txt)
_RC=$?
[ "${_RC}" -eq 1 ] && [ -z "${_RESULT}" ] || fail "--lookup all miss: rc=${_RC} out='${_RESULT}'"

# --lookup with --json and --stats
run
_RESULT=$(raggre -4 --lookup test_lookup_queries.txt --json test_lookup_set.txt)
echo "${_RESULT}" | grep -q '"matched": 3' || fail "--lookup --json summary: '${_RESULT}'"

run
_STATS=$(raggre -4 --lookup test_lookup_queries.txt --stats test_lookup_set.txt 2>&1 >/dev/null)
echo "${_STATS}" | grep -q 'Queries: 5  Matched: 3  Missed: 2' || fail "--lookup --stats: '${_STATS}'"

# --lookup skips invalid UTF-8 lines cleanly
run
_TMPUTF="${_TMPDIR}/utf8_queries.txt"
printf '10.0.0.42\n\xff\xfe\n172.16.0.1\n' > "${_TMPUTF}"
_RESULT=$(raggre -4 --lookup "${_TMPUTF}" test_lookup_set.txt)
[ "${_RESULT}" = "10.0.0.42" ] || fail "--lookup invalid utf8: got '${_RESULT}'"

# Validation and error exit codes (must exit 2, never 1)
run
raggre -4 --contains not-an-ip test_lookup_set.txt 2>/dev/null
_RC=$?
[ "${_RC}" -eq 2 ] || fail "invalid --contains should exit 2, got ${_RC}"

run
raggre -4 --lookup "${_TMPDIR}/no_such_query_file.txt" test_lookup_set.txt 2>/dev/null
_RC=$?
[ "${_RC}" -eq 2 ] || fail "missing --lookup file should exit 2, got ${_RC}"

run
raggre -4 --contains 10.0.0.1 "${_TMPDIR}/no_such_input.txt" 2>/dev/null
_RC=$?
[ "${_RC}" -eq 2 ] || fail "missing input file in --contains mode should exit 2, got ${_RC}"

run
raggre -4 --contains 10.0.0.1 --lookup test_lookup_queries.txt test_lookup_set.txt 2>/dev/null
_RC=$?
[ "${_RC}" -eq 2 ] || fail "--contains + --lookup should exit 2, got ${_RC}"

run
raggre -4 --explain test_lookup_set.txt 2>/dev/null && fail "--explain without query mode should fail"

run
raggre -4 --diff --contains 10.0.0.1 test_lookup_set.txt test_lookup_set.txt 2>/dev/null
_RC=$?
[ "${_RC}" -eq 2 ] || fail "--diff --contains should exit 2, got ${_RC}"

# ---------------------------------------------------------------------------
# Set-relation predicates: --is-subset, --is-superset, --is-disjoint,
#                          --is-equal, --is-universal (Featureset 5)
# ---------------------------------------------------------------------------

for _f in test_pred_approved.txt test_pred_allowlist.txt test_pred_bogons.txt; do
  if [ ! -f "${_f}" ]; then
    echo "${_f} missing"
    exit 1
  fi
done

# --is-subset (true via file and stdin, silent stdout; false with --explain)
run
_RESULT=$(raggre --is-subset test_pred_approved.txt test_pred_allowlist.txt)
_RC=$?
[ "${_RC}" -eq 0 ] && [ -z "${_RESULT}" ] || fail "--is-subset true: rc=${_RC} out='${_RESULT}'"

run
printf '10.0.1.0/24\n' | raggre -4 --is-subset test_pred_approved.txt || fail "--is-subset stdin should succeed"

run
_RESULT=$(printf '10.0.1.0/24\n192.0.2.0/24\n' | raggre -4 --is-subset test_pred_approved.txt --explain)
_RC=$?
[ "${_RC}" -eq 1 ] && [ "${_RESULT}" = "192.0.2.0/24" ] || fail "--is-subset false --explain: rc=${_RC} out='${_RESULT}'"

# --is-superset (true and false with --explain)
run
raggre --is-superset test_pred_allowlist.txt test_pred_approved.txt || fail "--is-superset true failed"

run
_RESULT=$(raggre -4 --is-superset test_pred_approved.txt test_pred_allowlist.txt --explain)
_RC=$?
[ "${_RC}" -eq 1 ] && echo "${_RESULT}" | grep -q '10.0.0.0/24' || fail "--is-superset false --explain: rc=${_RC} out='${_RESULT}'"

# --is-disjoint (true and false with --explain)
run
raggre --is-disjoint test_pred_bogons.txt test_pred_allowlist.txt || fail "--is-disjoint true failed"

run
_RESULT=$(printf '10.0.1.0/24\n192.0.2.128/25\n' | raggre -4 --is-disjoint test_pred_bogons.txt --explain)
_RC=$?
[ "${_RC}" -eq 1 ] && [ "${_RESULT}" = "192.0.2.128/25" ] || fail "--is-disjoint false --explain: rc=${_RC} out='${_RESULT}'"

# --is-equal (same coverage with split prefixes, and --json --explain on failure)
run
printf '10.0.0.0/17\n10.0.128.0/17\n' | raggre -4 --is-equal test_pred_approved.txt || fail "--is-equal split halves should succeed"

run
_RESULT=$(printf '10.0.0.0/17\n' | raggre -4 --is-equal test_pred_approved.txt --json --explain)
_RC=$?
[ "${_RC}" -eq 1 ] && echo "${_RESULT}" | grep -q '"predicate": "is_equal"' && echo "${_RESULT}" | grep -q '"10.0.128.0/17"' || fail "--is-equal --json --explain: rc=${_RC} out='${_RESULT}'"

# --is-universal (v4, v6, partial --explain, empty, and --stats)
run
printf '0.0.0.0/1\n128.0.0.0/1\n' | raggre -4 --is-universal || fail "--is-universal v4 should succeed"

run
printf '::/1\n8000::/1\n' | raggre -6 --is-universal || fail "--is-universal v6 should succeed"

run
_RESULT=$(printf '0.0.0.0/1\n' | raggre -4 --is-universal --explain)
_RC=$?
[ "${_RC}" -eq 1 ] && [ "${_RESULT}" = "128.0.0.0/1" ] || fail "--is-universal partial --explain: rc=${_RC} out='${_RESULT}'"

run
raggre --is-universal < /dev/null
_RC=$?
[ "${_RC}" -eq 1 ] || fail "--is-universal empty should exit 1, got ${_RC}"

run
_STATS=$(printf '0.0.0.0/0\n' | raggre -4 --is-universal --stats 2>&1 >/dev/null)
echo "${_STATS}" | grep -q 'Predicate: is_universal  Result: true' || fail "--is-universal --stats: '${_STATS}'"

# Predicate error exit code 2 (missing files and invalid flag combinations)
run
raggre -4 --is-subset "${_TMPDIR}/missing_ref.txt" test_pred_allowlist.txt 2>/dev/null
_RC=$?
[ "${_RC}" -eq 2 ] || fail "--is-subset missing ref should exit 2, got ${_RC}"

run
raggre -4 --is-subset test_pred_approved.txt "${_TMPDIR}/missing_in.txt" 2>/dev/null
_RC=$?
[ "${_RC}" -eq 2 ] || fail "--is-subset missing input should exit 2, got ${_RC}"

run
raggre -4 --is-subset test_pred_approved.txt --is-disjoint test_pred_bogons.txt test_pred_allowlist.txt 2>/dev/null
_RC=$?
[ "${_RC}" -eq 2 ] || fail "combining two predicates should exit 2, got ${_RC}"

run
raggre -4 --is-subset test_pred_approved.txt --contains 10.0.1.1 test_pred_allowlist.txt 2>/dev/null
_RC=$?
[ "${_RC}" -eq 2 ] || fail "predicate + --contains should exit 2, got ${_RC}"

run
raggre -4 --diff --is-equal test_pred_approved.txt test_pred_allowlist.txt test_pred_allowlist.txt 2>/dev/null
_RC=$?
[ "${_RC}" -eq 2 ] || fail "--diff + predicate should exit 2, got ${_RC}"

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

echo ""
if [ "${_FAIL_COUNT}" -eq 0 ]; then
  echo "All ${_TEST_COUNT} tests passed."
else
  echo "${_FAIL_COUNT} of ${_TEST_COUNT} tests FAILED."
  exit 1
fi
