package conf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
)

const accessCfg = `role: server
transport:
  protocol: kcp
  kcp:
    block: aes-128-gcm
    key: "owner-key"
users:
  - name: ali
    outbound: direct
  - name: reza
    key: "reza-key"
    outbound: proton
  - name: sara
    key: "sara-key"
    outbound: xray
outbounds:
  - name: proton
    type: direct
    interface: wg-proton
    mark: 0x50
    dns: "10.2.0.1:53"
  - name: xray
    type: socks5
    addr: "127.0.0.1:10808"
    username: "{user}"
  - name: web
    type: http
    addr: "10.0.0.5:3128"
rules:
  - port: [25, "465", "587-588"]
    outbound: block
  - users: [reza, sara]
    domain: [".ir", "full:example.com", "keyword:bank", "regexp:^ads?\\."]
    outbound: direct
  - ip: [private, "1.1.1.1", "2001:db8::/32"]
    network: udp
    outbound: block
  - port: 53
    redirect: "127.0.0.1:5353"
`

func parseAccess(t *testing.T, src string) (*Conf, []error) {
	t.Helper()
	var c Conf
	if err := yaml.Unmarshal([]byte(src), &c); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	c.Transport.setDefaults("server")
	c.Transport.KCP.keyOptional = c.Access.Enabled()
	if errs := c.Transport.validate(); len(errs) > 0 {
		return &c, errs
	}
	return &c, c.Access.validate(c.Transport.KCP)
}

func TestAccessParses(t *testing.T) {
	if keys := unknownKeys([]byte(accessCfg)); len(keys) > 0 {
		t.Fatalf("unknown keys: %v", keys)
	}
	src := accessCfg
	if !socketOptsSupported {
		src = strings.NewReplacer("    interface: wg-proton\n", "", "    mark: 0x50\n", "").Replace(src)
	}
	c, errs := parseAccess(t, src)
	if len(errs) > 0 {
		t.Fatalf("validate: %v", errs)
	}
	if len(c.Users) != 3 {
		t.Fatalf("users = %d, want 3 (ali claims transport.kcp.key, so no implicit default)", len(c.Users))
	}
	if c.Users[0].Block == nil || c.Users[1].Block == nil || c.Users[2].Block == nil {
		t.Fatal("user blocks not built")
	}
	if c.Users[0].Fingerprint == c.Users[1].Fingerprint {
		t.Fatal("distinct keys must give distinct fingerprints")
	}
	var proton *Outbound
	for i := range c.Outbounds {
		if c.Outbounds[i].Name == "proton" {
			proton = &c.Outbounds[i]
		}
	}
	if proton == nil || (socketOptsSupported && (proton.Mark != 0x50 || proton.Interface != "wg-proton")) {
		t.Fatalf("proton outbound = %+v", proton)
	}
	names := map[string]bool{}
	for _, o := range c.Outbounds {
		names[o.Name] = true
	}
	if !names["direct"] || !names["block"] {
		t.Fatal("direct and block must be implicit")
	}
	r := c.Rules[0]
	if !r.Port.Match(25) || !r.Port.Match(465) || !r.Port.Match(588) || r.Port.Match(589) || r.Port.Match(80) {
		t.Fatalf("ports = %+v", r.Port)
	}
	if len(c.Rules[1].DomainM) != 4 {
		t.Fatal("domains not parsed")
	}
	if got := len(c.Rules[2].Prefixes); got != len(PrivateRanges)+2 {
		t.Fatalf("prefixes = %d", got)
	}
	if !c.Rules[3].Port.Match(53) {
		t.Fatal("single port not parsed")
	}
}

func TestImplicitDefaultUser(t *testing.T) {
	src := `role: server
transport: {protocol: kcp, kcp: {block: aes-128-gcm, key: "main"}}
users:
  - {name: friend, key: "f", outbound: direct}
`
	c, errs := parseAccess(t, src)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if len(c.Users) != 2 || c.Users[1].Name != DefaultUser || c.Users[1].Outbound != "direct" {
		t.Fatalf("users = %+v: transport.kcp.key must stay usable as %q", c.Users, DefaultUser)
	}
}

func TestUsersWithoutMainKey(t *testing.T) {
	src := `role: server
transport: {protocol: kcp, kcp: {block: aes-128-gcm}}
users:
  - {name: a, key: "1"}
`
	c, errs := parseAccess(t, src)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if len(c.Users) != 1 {
		t.Fatalf("users = %+v", c.Users)
	}
}

func TestAccessErrors(t *testing.T) {
	cases := map[string]string{
		"same key":          "users: [{name: a, key: x}, {name: b, key: x}]",
		"is defined twice":  "users: [{name: a, key: x}, {name: a, key: y}]",
		"name":              "users: [{name: 'bad name', key: x}]",
		"not defined":       "users: [{name: a, key: x, outbound: nope}]",
		"needs an outbound": "rules: [{port: 1}]",
		"user \"zed\"":      "users: [{name: a, key: x}]\nrules: [{users: [zed], outbound: direct}]",
		"invalid ip":        "rules: [{ip: [300.1.1.1], outbound: direct}]",
		"invalid domain":    "rules: [{domain: ['bogus:x'], outbound: direct}]",
		"redirect":          "rules: [{redirect: nohost}]",
		"addr is required":  "outbounds: [{name: s, type: socks5}]",
		"type must be":      "outbounds: [{name: s, type: vless}]",
		"defined twice":     "outbounds: [{name: s, type: block}, {name: s, type: block}]",
		"direct outbounds":  "outbounds: [{name: s, type: socks5, addr: 'a:1', mark: 5}]",
		"network must":      "rules: [{network: icmp, outbound: direct}]",
	}
	for want, extra := range cases {
		src := "role: server\ntransport: {protocol: kcp, kcp: {block: aes-128-gcm, key: main}}\n" + extra + "\n"
		var c Conf
		if err := yaml.Unmarshal([]byte(src), &c); err != nil {
			if strings.Contains(err.Error(), "port") && want == "invalid ip" {
				continue
			}
			t.Errorf("%s: unmarshal: %v", want, err)
			continue
		}
		c.Transport.setDefaults("server")
		errs := c.Access.validate(c.Transport.KCP)
		joined := ""
		for _, e := range errs {
			joined += e.Error() + "\n"
		}
		if !strings.Contains(joined, want) {
			t.Errorf("%q: errors = %q", want, joined)
		}
	}
}

func TestUsersNeedAEAD(t *testing.T) {
	for _, block := range []string{"aes", "none", "salsa20"} {
		_, errs := parseAccess(t, "role: server\ntransport: {protocol: kcp, kcp: {block: "+block+", key: main}}\nusers: [{name: a, key: x}]\n")
		if len(errs) != 1 || !strings.Contains(errs[0].Error(), "authenticated cipher") {
			t.Errorf("block %s: errors = %v", block, errs)
		}
	}
}

func TestBadPortsRejected(t *testing.T) {
	for _, p := range []string{"0", "70000", "\"9-1\"", "\"x\""} {
		var r Rule
		if err := yaml.Unmarshal([]byte("port: ["+p+"]\noutbound: direct\n"), &r); err == nil {
			t.Errorf("port %s accepted", p)
		}
	}
}

func TestDomainMatch(t *testing.T) {
	cases := []struct {
		rule, host string
		want       bool
	}{
		{"example.com", "example.com", true},
		{"example.com", "a.b.example.com", true},
		{"example.com", "badexample.com", false},
		{".ir", "digikala.ir", true},
		{"ir", "ir", true},
		{"ir", "fair", false},
		{"full:example.com", "www.example.com", false},
		{"full:example.com", "example.com", true},
		{"keyword:bank", "mybank.co", true},
		{"regexp:^ads?\\.", "ad.x.com", true},
		{"regexp:^ads?\\.", "bad.x.com", false},
		{"Example.COM.", "example.com", true},
	}
	for _, tc := range cases {
		m, err := parseDomain(tc.rule)
		if err != nil {
			t.Fatal(err)
		}
		if got := m.Match(tc.host); got != tc.want {
			t.Errorf("%q vs %q = %v, want %v", tc.rule, tc.host, got, tc.want)
		}
	}
}

func TestAccessFileMerged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.yaml")
	os.WriteFile(path, []byte("users:\n  - {name: f, key: fk, outbound: s}\noutbounds:\n  - {name: s, type: socks5, addr: '127.0.0.1:1080'}\n"), 0o600)
	a, err := loadAccessFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var c Conf
	yaml.Unmarshal([]byte("role: server\ntransport: {protocol: kcp, kcp: {block: aes-128-gcm, key: main}}\nusers: [{name: me, outbound: direct}]\n"), &c)
	c.Access.merge(a)
	c.Transport.setDefaults("server")
	if errs := c.Access.validate(c.Transport.KCP); len(errs) > 0 {
		t.Fatal(errs)
	}
	if len(c.Users) != 2 || c.Users[1].Outbound != "s" {
		t.Fatalf("users = %+v", c.Users)
	}
}

func TestAccessFilePathOrList(t *testing.T) {
	var c struct {
		A Paths `yaml:"a"`
		B Paths `yaml:"b"`
	}
	if err := yaml.Unmarshal([]byte("a: /x.yaml\nb: [/y.yaml, /z.yaml]\n"), &c); err != nil {
		t.Fatal(err)
	}
	if len(c.A) != 1 || c.A[0] != "/x.yaml" || len(c.B) != 2 || c.B[1] != "/z.yaml" {
		t.Fatalf("%+v", c)
	}
}
