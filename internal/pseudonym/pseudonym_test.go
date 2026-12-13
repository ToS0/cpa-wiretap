package pseudonym

import (
	"reflect"
	"strings"
	"testing"
)

// Values in the privacyfilter's pseudonym form are assembled at run time,
// so no file of the repository holds one; see CONTRIBUTING.md.
var (
	hex12   = strings.Repeat("a1", 6)
	host    = "h-" + hex12
	segment = "d-" + strings.Repeat("b2", 6)
	secret  = "PF_" + strings.Repeat("c3", 6)
	file    = "f-" + strings.Repeat("d4", 6)
	tag     = "~" + "0e5f"
	ipv4    = strings.Join([]string{"100", "64", "7", "9"}, ".")
	ipv6    = strings.Join([]string{"fdff", "5046", "5346", "1", "2", "3", "4", "5"}, ":")
	// four zero groups, once compressed as canonical spelling has it, once not
	ipv6short = strings.Join([]string{"fdff", "5046", "5346", "", "1"}, ":")
	ipv6long  = strings.Join([]string{"fdff", "5046", "5346", "0", "0", "0", "0", "1"}, ":")
	mac       = strings.Join([]string{"02", "aa", "bb", "cc", "dd", "ee"}, ":")
	name      = "Wilh" + "elmina"
	email     = "u-" + hex12 + "@" + segment + ".invalid"
)

func TestShapes(t *testing.T) {
	var tab *Table
	cases := []struct {
		name, text string
		want       []string
	}{
		{"host", "ssh " + host + " uptime", []string{host}},
		{"path", "/run/media/x/" + secret + "/" + segment + "/", []string{secret, segment}},
		{"letter in front", "x" + host, nil},
		{"letter behind", host + "x", nil},
		{"digit behind", host + "0", nil},
		{"upper case", "h-" + strings.ToUpper(hex12), nil},
		{"underscore", "backup_" + segment + "_old", []string{segment}},
		{"percent escape", "My%20" + segment, []string{segment}},
		{"umlaut in front", "ä" + host, nil},
		{"quotation marks", "„" + host + "“", []string{host}},
		{"dash", "—" + host, []string{host}},
		{"astral letter in front", "𝐀" + host, nil},
		{"emoji in front", "🙂" + host, []string{host}},
		{"file name", file + ".go", []string{file}},
		{"tagged IPv4", "ping " + ipv4 + tag, []string{ipv4 + tag}},
		{"tagged network", "--subnet=" + ipv4 + tag + "/10", []string{ipv4 + tag}},
		{"tagged IPv6", "ping " + ipv6 + tag + ".", []string{ipv6 + tag}},
		{"tagged IPv6 compressed", ipv6short + tag, []string{ipv6short + tag}},
		{"tagged IPv6 not compressed", ipv6long + tag, nil},
		{"bare IPv4", "ping " + ipv4, nil},
		{"bare MAC", "link/ether " + mac, nil},
		{"leading zero", strings.Join([]string{"100", "064", "7", "9"}, ".") + tag, nil},
		{"outside the range", strings.Join([]string{"100", "128", "7", "9"}, ".") + tag, nil},
		{"IPv6 not canonical", strings.Replace(ipv6, ":1:", ":0001:", 1) + tag, nil},
		{"tag glued", ipv4 + tag + "x", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := tab.Find(c.text); !reflect.DeepEqual(got, c.want) && (len(got) > 0 || len(c.want) > 0) {
				t.Errorf("Find(%q) = %q, want %q", c.text, got, c.want)
			}
		})
	}
}

func TestTable(t *testing.T) {
	domain := segment + ".invalid"
	tab := NewTable([]string{name, mac, ipv4, file + ".go", email, domain, "", name})
	if tab.Len() != 6 {
		t.Fatalf("Len = %d, want 6", tab.Len())
	}
	cases := []struct {
		name, text string
		want       []string
	}{
		{"name in a path", "/home/" + name + "/x", []string{name}},
		{"name with ending", name + "s", nil},
		{"name glued", "x" + name, nil},
		{"name other case", strings.ToLower(name), nil},
		{"name and underscore", name + "_old", []string{name}},
		{"MAC", "link/ether " + mac + " brd", []string{mac}},
		{"bare IPv4", "ping " + ipv4, []string{ipv4}},
		{"file name whole", "cat " + file + ".go", []string{file + ".go"}},
		{"e-mail whole", "mail " + email, []string{email}},
		{"domain whole", "https://" + domain + "/x", []string{domain}},
		{"shapes beside", host + " " + name, []string{host, name}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := tab.Find(c.text); !reflect.DeepEqual(got, c.want) && (len(got) > 0 || len(c.want) > 0) {
				t.Errorf("Find(%q) = %q, want %q", c.text, got, c.want)
			}
		})
	}
}

// A longer pseudonym that does not end on a boundary leaves the place to a
// shorter one.
func TestTableShorterFits(t *testing.T) {
	full := name + " Q" + "uist"
	tab := NewTable([]string{name, full})
	if got := tab.Find(full + "s"); !reflect.DeepEqual(got, []string{name}) {
		t.Errorf("Find = %q, want %q", got, []string{name})
	}
	if got := tab.Find(full + "."); !reflect.DeepEqual(got, []string{full}) {
		t.Errorf("Find = %q, want %q", got, []string{full})
	}
}

func TestNilTable(t *testing.T) {
	var tab *Table
	if tab.Len() != 0 {
		t.Errorf("Len = %d", tab.Len())
	}
	if n := tab.Count(host + " " + name + " " + host); n != 2 {
		t.Errorf("Count = %d, want 2", n)
	}
}
