// Package pseudonym finds the pseudonyms of the privacyfilter in a text, in
// two ways. By shape, for the shapes no real value has, as ShapedSpans in
// pseudo/shapes.go of the privacyfilter does: one of the prefixes h-, d-,
// f-, u- and PF_ with twelve lower-case hex digits, and an address of the
// filter's marker ranges, 100.64.0.0/10 and fdff:5046:5346::/48, in canonical
// spelling with the tag of address_tags behind it, "~" and four hex digits.
// And by a table of the pseudonyms the audit log names, for the shapes real
// values share, names of people, MAC addresses, addresses without tag,
// IBANs, machine identifiers, and for the whole of a pseudonym whose shape
// covers only its beginning: a domain with .invalid, a file name with its
// extension, an e-mail address.
//
// A pseudonym stands on word boundaries: a letter, digit or mark of any
// script next to it makes it part of a longer word, unless a percent escape
// such as %20 ends in front of it. The privacyfilter takes every byte of a
// multi-byte rune for a letter; here a quotation mark such as „ or a dash
// in front of a pseudonym is a boundary, so the tab also shows a pseudonym
// the filter's boundary rule would pass over on the way back.
//
// Of overlapping pseudonyms the one that begins first wins, and of those
// the longest.
package pseudonym

import (
	"net/netip"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	hexWidth     = 12    // HexShort and HexSecret of the privacyfilter
	prefixSecret = "PF_" // PrefixSecret
	tagSep       = '~'   // detect.AddressTagSep
	tagLen       = 1 + 4 // the separator and detect.AddressTagHex digits
	maxAddrText  = len("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
)

// The marker ranges of the privacyfilter, cgnatPrefix and ulaPseudoPrefix in
// pseudo/render.go.
var (
	cgnatRange = netip.MustParsePrefix("100.64.0.0/10")
	ulaRange   = netip.MustParsePrefix("fdff:5046:5346::/48")
)

// Table holds the pseudonyms the audit log names. A nil *Table finds by
// shape alone.
type Table struct {
	set   map[string]bool
	lens  []int     // the lengths in set, longest first
	first [256]bool // the bytes a pseudonym in set begins with
}

// NewTable returns the table of list; empty strings are left out.
func NewTable(list []string) *Table {
	t := &Table{set: make(map[string]bool, len(list))}
	lens := map[int]bool{}
	for _, p := range list {
		if p == "" || t.set[p] {
			continue
		}
		t.set[p] = true
		t.first[p[0]] = true
		if !lens[len(p)] {
			lens[len(p)] = true
			t.lens = append(t.lens, len(p))
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(t.lens)))
	return t
}

// Len is the number of pseudonyms in the table.
func (t *Table) Len() int {
	if t == nil {
		return 0
	}
	return len(t.set)
}

// Spans returns the byte spans of the pseudonyms in text, in order and
// without overlap.
func (t *Table) Spans(text string) [][2]int {
	spans := append(hexSpans(text), taggedSpans(text)...)
	return settle(append(spans, t.tableSpans(text)...))
}

// Count returns the number of pseudonyms in text.
func (t *Table) Count(text string) int { return len(t.Spans(text)) }

// Find returns the pseudonyms in text, in order, repetitions included.
func (t *Table) Find(text string) []string {
	spans := t.Spans(text)
	out := make([]string, len(spans))
	for i, s := range spans {
		out[i] = text[s[0]:s[1]]
	}
	return out
}

// tableSpans returns the spans of the pseudonyms of the table, the longest
// that fits at each place.
func (t *Table) tableSpans(text string) [][2]int {
	if t == nil || len(t.set) == 0 {
		return nil
	}
	var out [][2]int
	for i := 0; i < len(text); i++ {
		if !t.first[text[i]] || !opens(text, i) {
			continue
		}
		for _, n := range t.lens {
			end := i + n
			if end > len(text) || !closes(text, end) || !t.set[text[i:end]] {
				continue
			}
			out = append(out, [2]int{i, end})
			i = end - 1
			break
		}
	}
	return out
}

// hexSpans returns the spans of the tokens with a prefix and hex digits.
func hexSpans(text string) [][2]int {
	var out [][2]int
	for i := 0; i < len(text); i++ {
		var n int
		switch {
		case i+1 < len(text) && text[i+1] == '-' && strings.IndexByte("hdfu", text[i]) >= 0:
			n = 2
		case strings.HasPrefix(text[i:], prefixSecret):
			n = len(prefixSecret)
		default:
			continue
		}
		end := i + n + hexWidth
		if end > len(text) || !opens(text, i) || !isLowerHex(text[i+n:end]) || !closes(text, end) {
			continue
		}
		out = append(out, [2]int{i, end})
		i = end - 1
	}
	return out
}

// taggedSpans returns the spans of the tagged address pseudonyms: an
// address of a marker range in canonical spelling, the separator and four
// lower-case hex digits. A prefix length behind the tag is not part of the
// span; the table has the whole of a network pseudonym.
func taggedSpans(text string) [][2]int {
	if strings.IndexByte(text, tagSep) < 0 {
		return nil
	}
	var out [][2]int
	for i := 0; i+tagLen <= len(text); i++ {
		if text[i] != tagSep {
			continue
		}
		end := i + tagLen
		if !isLowerHex(text[i+1:end]) || !closes(text, end) {
			continue
		}
		start := i
		for start > 0 && i-start < maxAddrText && addressByte(text[start-1]) {
			start--
		}
		for s := start; s < i; s++ {
			if !opens(text, s) {
				continue
			}
			if a := text[s:i]; isCGNAT(a) || isULA(a) {
				out = append(out, [2]int{s, end})
				break
			}
		}
	}
	return out
}

// settle sorts spans by their beginning, the longest first, and drops every
// span that overlaps one kept before it.
func settle(spans [][2]int) [][2]int {
	if len(spans) < 2 {
		return spans
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i][0] != spans[j][0] {
			return spans[i][0] < spans[j][0]
		}
		return spans[i][1] > spans[j][1]
	})
	out := make([][2]int, 0, len(spans))
	for _, s := range spans {
		if len(out) == 0 || s[0] >= out[len(out)-1][1] {
			out = append(out, s)
		}
	}
	return out
}

// opens reports whether a pseudonym may begin at text[i]: nothing in front,
// a character that does not continue a word, or the end of a percent escape.
func opens(text string, i int) bool {
	if i == 0 {
		return true
	}
	r, _ := utf8.DecodeLastRuneInString(text[:i])
	return !continuesWord(r) || percentEscapeEnds(text[:i])
}

// closes reports whether a pseudonym may end in front of text[end].
func closes(text string, end int) bool {
	if end == len(text) {
		return true
	}
	r, _ := utf8.DecodeRuneInString(text[end:])
	return !continuesWord(r)
}

// continuesWord reports whether r binds to a neighbouring pseudonym: a
// letter, digit or mark of any script.
func continuesWord(r rune) bool {
	if r < utf8.RuneSelf {
		return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9'
	}
	return unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.IsMark(r)
}

// percentEscapeEnds reports whether s ends with a percent escape, "%20".
func percentEscapeEnds(s string) bool {
	n := len(s)
	return n >= 3 && s[n-3] == '%' && isHexByte(s[n-2]) && isHexByte(s[n-1])
}

// isCGNAT reports whether s is the canonical spelling of an address in
// 100.64.0.0/10.
func isCGNAT(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4() && cgnatRange.Contains(a) && a.String() == s
}

// isULA reports whether s is the canonical spelling of an address in the
// IPv6 marker range.
func isULA(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is6() && !a.Is4In6() && ulaRange.Contains(a) && a.String() == s
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return s != ""
}

func isHexByte(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// addressByte reports whether c can be part of an address in canonical
// spelling.
func addressByte(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || c == '.' || c == ':'
}
