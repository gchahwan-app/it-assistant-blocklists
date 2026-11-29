package packs

import "testing"

func TestPack(t *testing.T) {
	set := map[string]struct{}{}
	for _, d := range []string{"a.test", "b.test", "c.test", "a.test"} {
		set[d] = struct{}{}
	}
	b, n := Build(set)
	if n != 3 {
		t.Fatalf("count %d", n)
	}
	p, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Has(KeyOf("b.test")) || p.Has(KeyOf("d.test")) {
		t.Fatal("lookup wrong")
	}
	if _, err := Parse(b[:len(b)-1]); err == nil {
		t.Fatal("short pack accepted")
	}
	b[len(b)-1] ^= 1
	b[len(Magic)+4] = 0xff
	if _, err := Parse(b); err == nil {
		t.Fatal("unsorted pack accepted")
	}
	empty, _ := Build(nil)
	if p, err := Parse(empty); err != nil || p.Has(KeyOf("a.test")) {
		t.Fatal("empty pack")
	}
}

func TestCleanDomain(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM": "example.com", "*.example.com": "example.com", "0.0.0.0 ads.example.com": "ads.example.com",
		"# comment": "", "example.com # note": "example.com", "1.2.3.4": "", "bad domain here": "", "exa$mple.com": "",
		"example.com.": "example.com", "": "", "xn--bcher-kva.example": "xn--bcher-kva.example", "localhost": "", "zip": "zip",
	} {
		if got := CleanDomain(in); got != want {
			t.Errorf("CleanDomain(%q) = %q, want %q", in, got, want)
		}
	}
	s := Suffixes("a.b.com")
	if len(s) != 3 || s[0] != "a.b.com" || s[2] != "com" {
		t.Fatalf("suffixes %v", s)
	}
}
