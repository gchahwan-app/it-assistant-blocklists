// Downloads the public block lists, turns them into packs and signs the
// index. It runs nightly on GitHub Actions.
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"blocklists/internal/packs"
)

// Manifest describes one published set of block lists.
type Manifest struct {
	Version       string              `json:"version"`
	Built         int64               `json:"built"`
	SafetyRemoved int                 `json:"safety_removed"`
	Packs         map[string]PackInfo `json:"packs"`
	Sources       []Source            `json:"sources"`
}

type PackInfo struct {
	File   string `json:"file"`
	Count  int    `json:"count"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type Source struct {
	Name    string `json:"name"`
	Covers  string `json:"covers"`
	Licence string `json:"licence"`
	Count   int    `json:"count"`
	OK      bool   `json:"ok"`
	Fetched int64  `json:"fetched"`
}

type source struct {
	Cat     string `json:"cat"`
	Name    string `json:"name"`
	URL     string `json:"url"`
	Licence string `json:"licence"`
}

const (
	hagezi = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/"
	blp    = "https://raw.githubusercontent.com/blocklistproject/Lists/master/alt-version/"
	ut1    = "https://raw.githubusercontent.com/olbat/ut1-blacklists/master/blacklists/"
)

// AllowPack is an extra pack: well-known sites on abused endings that the
// abused-endings rule must not catch.
const allowPack = "abused_tlds_allow"

var defaultSources = []source{
	{"malware", "HaGeZi Threat Intelligence Feeds (medium)", hagezi + "tif.medium-onlydomains.txt", "GPL-3.0"},
	{"malware", "UT1 cryptojacking", ut1 + "cryptojacking/domains", "CC BY-SA 4.0"},
	{"ransomware", "Block List Project ransomware", blp + "ransomware-nl.txt", "MIT"},
	{"abused_tlds", "HaGeZi most abused TLDs", hagezi + "spam-tlds-onlydomains.txt", "GPL-3.0"},
	{allowPack, "HaGeZi most abused TLDs allowlist", hagezi + "spam-tlds-allow-onlydomains.txt", "GPL-3.0"},
	{"bypass", "HaGeZi DoH, VPN, Tor and proxy bypass", hagezi + "doh-vpn-proxy-bypass-onlydomains.txt", "GPL-3.0"},
	{"adult", "HaGeZi NSFW", hagezi + "nsfw-onlydomains.txt", "GPL-3.0"},
	{"adult", "Block List Project porn", blp + "porn-nl.txt", "MIT"},
	{"gambling", "HaGeZi gambling (medium)", hagezi + "gambling.medium-onlydomains.txt", "GPL-3.0"},
	{"gambling", "Block List Project gambling", blp + "gambling-nl.txt", "MIT"},
	{"social", "HaGeZi social networks", hagezi + "social-onlydomains.txt", "GPL-3.0"},
	{"social", "UT1 social networks", ut1 + "social_networks/domains", "CC BY-SA 4.0"},
	{"games", "UT1 games", ut1 + "games/domains", "CC BY-SA 4.0"},
	{"dating", "UT1 dating", ut1 + "dating/domains", "CC BY-SA 4.0"},
	{"piracy", "HaGeZi anti-piracy", hagezi + "anti.piracy-onlydomains.txt", "GPL-3.0"},
	{"piracy", "Block List Project piracy", blp + "piracy-nl.txt", "MIT"},
	{"piracy", "Block List Project torrent", blp + "torrent-nl.txt", "MIT"},
	{"drugs", "Block List Project drugs", blp + "drugs-nl.txt", "MIT"},
	{"drugs", "UT1 drugs", ut1 + "drogue/domains", "CC BY-SA 4.0"},
	{"filesharing", "UT1 file hosting", ut1 + "filehosting/domains", "CC BY-SA 4.0"},
	{"filesharing", "HaGeZi file hosters", hagezi + "hoster-onlydomains.txt", "GPL-3.0"},
	{"streaming", "UT1 audio and video", ut1 + "audio-video/domains", "CC BY-SA 4.0"},
	{"shopping", "UT1 shopping", ut1 + "shopping/domains", "CC BY-SA 4.0"},
	{"ads", "HaGeZi Light", hagezi + "light-onlydomains.txt", "GPL-3.0"},
}

// safety lists names that must never end up in a pack. If a public list ever
// carried one of these by mistake, every PC would lose something essential.
var safety = []string{
	"microsoft.com", "windows.com", "windows.net", "windowsupdate.com", "microsoftonline.com", "msftconnecttest.com",
	"msftncsi.com", "office.com", "office.net", "office365.com", "live.com", "outlook.com", "sharepoint.com",
	"msauth.net", "msftauth.net", "azure.com", "azureedge.net", "digicert.com", "google.com", "gstatic.com",
	"googleapis.com", "apple.com", "icloud.com", "github.com", "githubusercontent.com", "chahwan.com", "chahwan.com.au",
	"cloudflare.com", "amazonaws.com", "akamai.net", "akamaiedge.net", "xero.com", "myob.com", "ato.gov.au",
	"my.gov.au", "service.nsw.gov.au", "commbank.com.au", "nab.com.au", "anz.com.au", "westpac.com.au",
	// Ordinary endings no list should block wholesale.
	"com", "net", "org", "au", "com.au", "net.au", "org.au", "gov.au", "edu.au", "io", "co", "uk", "co.uk", "nz", "co.nz", "us", "ca", "de", "fr", "eu", "info", "app", "dev",
}

func fetch(hc *http.Client, url string) ([]byte, error) {
	if strings.HasPrefix(url, "file://") {
		return os.ReadFile(strings.TrimPrefix(url, "file://"))
	}
	var last error
	for try := 0; try < 3; try++ {
		req, _ := http.NewRequest(http.MethodGet, url, nil)
		req.Header.Set("User-Agent", "ITAssistant-blocklists/1")
		res, err := hc.Do(req)
		if err != nil {
			last = err
			time.Sleep(3 * time.Second)
			continue
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, 200<<20))
		res.Body.Close()
		if res.StatusCode != 200 {
			last = fmt.Errorf("status %d", res.StatusCode)
			time.Sleep(3 * time.Second)
			continue
		}
		if err != nil {
			last = err
			continue
		}
		return b, nil
	}
	return nil, last
}

func parse(b []byte, into map[string]struct{}) int {
	n := 0
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		if d := packs.CleanDomain(sc.Text()); d != "" {
			if _, dup := into[d]; !dup {
				into[d] = struct{}{}
				n++
			}
		}
	}
	return n
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	v := strings.TrimSpace(os.Getenv("FEED_SIGNING_KEY"))
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		v = strings.TrimSpace(string(b))
	}
	seed, err := hex.DecodeString(v)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("the signing key must be %d hex characters (set FEED_SIGNING_KEY or -key-file)", ed25519.SeedSize*2)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func main() {
	out := flag.String("out", "packs", "folder to write")
	keyFile := flag.String("key-file", "", "file holding the signing key (hex); default is the FEED_SIGNING_KEY variable")
	srcFile := flag.String("sources", "", "JSON file of sources to use instead of the built-in list")
	genkey := flag.Bool("genkey", false, "print a new signing key pair and stop")
	flag.Parse()

	if *genkey {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		fmt.Printf("private (keep secret, goes in the FEED_SIGNING_KEY secret): %s\n", hex.EncodeToString(priv.Seed()))
		fmt.Printf("public  (paste into MSP Tracker, IT Assistant, Setup):     %s\n", hex.EncodeToString(pub))
		return
	}
	key, err := loadKey(*keyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	sources := defaultSources
	if *srcFile != "" {
		b, err := os.ReadFile(*srcFile)
		if err != nil || json.Unmarshal(b, &sources) != nil {
			fmt.Fprintln(os.Stderr, "the sources file could not be read")
			os.Exit(2)
		}
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	hc := &http.Client{Timeout: 5 * time.Minute}
	sets := map[string]map[string]struct{}{}
	okCount := map[string]int{}
	var report []Source
	for _, s := range sources {
		if sets[s.Cat] == nil {
			sets[s.Cat] = map[string]struct{}{}
		}
		rep := Source{Name: s.Name, Covers: s.Cat, Licence: s.Licence, Fetched: time.Now().Unix()}
		b, err := fetch(hc, s.URL)
		if err != nil {
			fmt.Printf("FAILED  %-12s %s: %v\n", s.Cat, s.Name, err)
		} else {
			rep.Count = parse(b, sets[s.Cat])
			rep.OK = rep.Count > 0
			if rep.OK {
				okCount[s.Cat]++
			}
			fmt.Printf("ok      %-12s %-45s %8d\n", s.Cat, s.Name, rep.Count)
		}
		report = append(report, rep)
	}
	// If every source of a category failed, stop: publishing an empty list
	// would quietly switch that protection off on every PC.
	for cat := range sets {
		if okCount[cat] == 0 {
			fmt.Fprintf(os.Stderr, "no source for %q could be read; nothing was published\n", cat)
			os.Exit(1)
		}
	}

	safe := map[string]struct{}{}
	for _, d := range safety {
		safe[d] = struct{}{}
	}
	removed := 0
	man := Manifest{Version: time.Now().UTC().Format("2006.01.02-1504"), Built: time.Now().Unix(), Packs: map[string]PackInfo{}, Sources: report}
	cats := make([]string, 0, len(sets))
	for c := range sets {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	for _, cat := range cats {
		set := sets[cat]
		if cat != allowPack {
			for d := range set {
				if _, bad := safe[d]; bad {
					delete(set, d)
					removed++
				}
			}
		}
		data, n := packs.Build(set)
		file := cat + ".pack"
		if err := os.WriteFile(filepath.Join(*out, file), data, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		sum := sha256.Sum256(data)
		man.Packs[cat] = PackInfo{File: file, Count: n, Bytes: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}
		fmt.Printf("pack    %-18s %9d names %8.1f MB\n", cat, n, float64(len(data))/1e6)
	}
	man.SafetyRemoved = removed
	mb, _ := json.Marshal(man)
	sig := ed25519.Sign(key, mb)
	if err := os.WriteFile(filepath.Join(*out, "manifest.json"), mb, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(filepath.Join(*out, "manifest.sig"), []byte(hex.EncodeToString(sig)), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var md strings.Builder
	md.WriteString("# Sources\n\nBuilt " + time.Now().UTC().Format("2 Jan 2006 15:04 UTC") + " from these public lists. Each keeps its own licence.\n\n| List | Used for | Licence | Names |\n|---|---|---|---|\n")
	for _, r := range report {
		md.WriteString(fmt.Sprintf("| %s | %s | %s | %d |\n", r.Name, r.Covers, r.Licence, r.Count))
	}
	md.WriteString("\nSources: https://github.com/hagezi/dns-blocklists · https://github.com/blocklistproject/Lists · https://dsi.ut-capitole.fr/blacklists/ (mirror: https://github.com/olbat/ut1-blacklists)\n")
	os.WriteFile(filepath.Join(*out, "SOURCES.md"), []byte(md.String()), 0o644)
	fmt.Printf("done    version %s, %d essential names kept out, public key %s\n", man.Version, removed, hex.EncodeToString(key.Public().(ed25519.PublicKey)))
}
