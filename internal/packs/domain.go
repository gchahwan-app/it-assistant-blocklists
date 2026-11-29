package packs

import "strings"

// CleanDomain turns a line from a block list, or something a person typed,
// into a plain lower-case domain. It returns "" when the text is not a domain.
func CleanDomain(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if i := strings.IndexAny(s, "#"); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	if s == "" {
		return ""
	}
	// hosts-file lines: "0.0.0.0 example.com"
	if f := strings.Fields(s); len(f) == 2 && (f[0] == "0.0.0.0" || f[0] == "127.0.0.1" || f[0] == "::" || f[0] == "::1") {
		s = f[1]
	} else if len(f) != 1 {
		return ""
	}
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 || s == "localhost" {
		return ""
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 {
			return ""
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok {
				return ""
			}
		}
	}
	// A bare IPv4 address is not a domain.
	digits := true
	for i := 0; i < len(s); i++ {
		if (s[i] < '0' || s[i] > '9') && s[i] != '.' {
			digits = false
			break
		}
	}
	if digits {
		return ""
	}
	return s
}

// Suffixes returns the domain and each parent, longest first:
// "a.b.com" gives "a.b.com", "b.com", "com".
func Suffixes(domain string) []string {
	out := make([]string, 0, 4)
	for {
		out = append(out, domain)
		i := strings.IndexByte(domain, '.')
		if i < 0 {
			return out
		}
		domain = domain[i+1:]
	}
}
