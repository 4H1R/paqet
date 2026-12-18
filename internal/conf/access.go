package conf

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/xtaci/kcp-go/v5"
)

// Access is the server's multi-user and routing configuration: who may
// connect (users) and where each connection leaves the server (outbounds,
// chosen by rules). It is the only part of a config that a running server
// reloads (SIGHUP).
type Access struct {
	Users     []User     `yaml:"users"`
	Outbounds []Outbound `yaml:"outbounds"`
	Rules     []Rule     `yaml:"rules"`
}

// DefaultUser is the name given to transport.kcp.key when users are
// configured and no user claims that key.
const DefaultUser = "default"

// User is one client identity. A user is recognised by its key: the server
// accepts a connection under the first user whose key decrypts its packets,
// so clients need no change beyond using their own key.
type User struct {
	Name     string `yaml:"name"`
	Key      string `yaml:"key"`      // empty: transport.kcp.key
	Outbound string `yaml:"outbound"` // empty: "direct"

	Block kcp.BlockCrypt `yaml:"-"`
	// Fingerprint identifies the effective key. A reload keeps a user's
	// live sessions only if it is unchanged.
	Fingerprint string `yaml:"-"`
}

// UsersBlock is the cipher multi-user mode needs: users are told apart by
// which key opens a packet, which takes an authenticated (AEAD) cipher;
// the others only carry a CRC32.
const UsersBlock = "aes-128-gcm"

const (
	OutDirect = "direct"
	OutSOCKS5 = "socks5"
	OutHTTP   = "http"
	OutBlock  = "block"
)

// Outbound is a named way out of the server.
type Outbound struct {
	Name string `yaml:"name"`
	Type string `yaml:"type"`

	// direct
	Interface string `yaml:"interface"` // SO_BINDTODEVICE (Linux)
	Mark      uint32 `yaml:"mark"`      // SO_MARK, for policy routing (Linux)
	Source    string `yaml:"source"`    // local source IP
	DNS       string `yaml:"dns"`       // resolve hostnames via this server (host:port), sent the same way

	// socks5, http
	Addr     string `yaml:"addr"`
	Username string `yaml:"username"` // "{user}" is replaced with the paqet user name
	Password string `yaml:"password"`

	Timeout int `yaml:"timeout"` // dial timeout in seconds, default 8
}

// Rule sends matching connections to an outbound. Rules are checked in
// order and the first match wins; a connection no rule matches uses its
// user's outbound. Every condition that is set must match; a rule with no
// conditions matches everything.
type Rule struct {
	Users   []string `yaml:"users"`
	Network string   `yaml:"network"` // tcp or udp
	Domain  []string `yaml:"domain"`
	IP      []string `yaml:"ip"`
	Port    Ports    `yaml:"port"`

	Outbound string `yaml:"outbound"`
	Redirect string `yaml:"redirect"` // host:port or :port; the connection goes there instead

	DomainM  []DomainMatcher `yaml:"-"`
	Prefixes []netip.Prefix  `yaml:"-"`
}

// Paths is a file path or a list of them.
type Paths []string

func (p *Paths) UnmarshalYAML(unmarshal func(any) error) error {
	var list []string
	if err := unmarshal(&list); err == nil {
		*p = list
		return nil
	}
	var one string
	if err := unmarshal(&one); err != nil {
		return fmt.Errorf("access_file must be a path or a list of paths")
	}
	if one != "" {
		*p = Paths{one}
	}
	return nil
}

// PortRange is an inclusive port range.
type PortRange struct{ Lo, Hi uint16 }

// Ports is a list of ports and ranges, written as numbers or strings:
// [53, 443, "8000-9000"].
type Ports []PortRange

func (p *Ports) UnmarshalYAML(unmarshal func(any) error) error {
	var raw []any
	if err := unmarshal(&raw); err != nil {
		var one any
		if err2 := unmarshal(&one); err2 != nil {
			return err
		}
		raw = []any{one}
	}
	out := make(Ports, 0, len(raw))
	for _, v := range raw {
		var s string
		switch x := v.(type) {
		case string:
			s = x
		case int, int64, uint64, uint32, int32, float64:
			s = fmt.Sprint(x)
		default:
			return fmt.Errorf("invalid port %v", v)
		}
		for _, part := range strings.Split(s, ",") {
			r, err := parsePortRange(strings.TrimSpace(part))
			if err != nil {
				return err
			}
			out = append(out, r)
		}
	}
	*p = out
	return nil
}

func parsePortRange(s string) (PortRange, error) {
	lo, hi, isRange := strings.Cut(s, "-")
	a, err := strconv.ParseUint(strings.TrimSpace(lo), 10, 16)
	if err != nil || a == 0 {
		return PortRange{}, fmt.Errorf("invalid port %q", s)
	}
	b := a
	if isRange {
		b, err = strconv.ParseUint(strings.TrimSpace(hi), 10, 16)
		if err != nil || b < a {
			return PortRange{}, fmt.Errorf("invalid port range %q", s)
		}
	}
	return PortRange{uint16(a), uint16(b)}, nil
}

func (p Ports) Match(port int) bool {
	for _, r := range p {
		if port >= int(r.Lo) && port <= int(r.Hi) {
			return true
		}
	}
	return false
}

// Domain match kinds.
const (
	domSuffix  = iota // "example.com": example.com and its subdomains
	domFull           // "full:example.com"
	domKeyword        // "keyword:google"
	domRegexp         // "regexp:^ads?\\."
)

type DomainMatcher struct {
	kind int
	s    string
	re   *regexp.Regexp
}

func parseDomain(s string) (DomainMatcher, error) {
	kind, val := domSuffix, s
	if k, v, ok := strings.Cut(s, ":"); ok {
		switch k {
		case "full":
			kind = domFull
		case "domain":
			kind = domSuffix
		case "keyword":
			kind = domKeyword
		case "regexp":
			re, err := regexp.Compile(v)
			if err != nil {
				return DomainMatcher{}, fmt.Errorf("invalid domain regexp %q: %v", v, err)
			}
			return DomainMatcher{kind: domRegexp, re: re}, nil
		default:
			return DomainMatcher{}, fmt.Errorf("invalid domain %q (prefixes: full:, domain:, keyword:, regexp:)", s)
		}
		val = v
	}
	val = strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(val)), "."), ".")
	if val == "" {
		return DomainMatcher{}, fmt.Errorf("empty domain in %q", s)
	}
	return DomainMatcher{kind: kind, s: val}, nil
}

// Match reports whether host (lower case, no trailing dot) matches.
func (m DomainMatcher) Match(host string) bool {
	switch m.kind {
	case domFull:
		return host == m.s
	case domKeyword:
		return strings.Contains(host, m.s)
	case domRegexp:
		return m.re.MatchString(host)
	default:
		return host == m.s || (strings.HasSuffix(host, m.s) && host[len(host)-len(m.s)-1] == '.')
	}
}

// PrivateRanges are what the "private" ip keyword stands for: loopback,
// RFC 1918, CGNAT, link-local (cloud metadata), unique-local and the like.
var PrivateRanges = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
	"::/128", "::1/128", "fe80::/10", "fec0::/10", "fc00::/7", "ff00::/8",
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// Enabled reports whether a server runs in multi-user mode.
func (a *Access) Enabled() bool { return len(a.Users) > 0 }

func (a *Access) HasRouting() bool {
	return len(a.Users) > 0 || len(a.Outbounds) > 0 || len(a.Rules) > 0
}

func (a *Access) merge(b *Access) {
	a.Users = append(a.Users, b.Users...)
	a.Outbounds = append(a.Outbounds, b.Outbounds...)
	a.Rules = append(a.Rules, b.Rules...)
}

func loadAccessFile(path string) (*Access, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var a Access
	if err := yaml.Unmarshal(data, &a); err != nil {
		return nil, fmt.Errorf("invalid access file %s: %w", path, err)
	}
	return &a, nil
}

type errList []error

func (e *errList) add(format string, args ...any) { *e = append(*e, fmt.Errorf(format, args...)) }

// validate checks a and fills its derived fields. kcpCfg supplies the
// default cipher and key.
func (a *Access) validate(kcpCfg *KCP) []error {
	var errs errList
	outbounds := a.validateOutbounds(&errs)
	if len(a.Users) > 0 && kcpCfg == nil {
		errs.add("users require transport.kcp")
		return errs
	}
	users := a.validateUsers(kcpCfg, outbounds, &errs)
	a.validateRules(users, outbounds, &errs)
	return errs
}

// validateOutbounds returns the outbound names, after adding the implicit
// "direct" and "block" unless they are redefined.
func (a *Access) validateOutbounds(errs *errList) map[string]bool {
	names := map[string]bool{}
	for i := range a.Outbounds {
		o := &a.Outbounds[i]
		p := fmt.Sprintf("outbounds[%d]", i)
		if !nameRe.MatchString(o.Name) {
			errs.add("%s name %q is invalid (letters, digits, _ . -)", p, o.Name)
		} else if names[o.Name] {
			errs.add("%s name %q is defined twice", p, o.Name)
		}
		names[o.Name] = true
		for _, e := range o.validate() {
			errs.add("%s (%s) %v", p, o.Name, e)
		}
	}
	for _, def := range []string{OutDirect, OutBlock} {
		if !names[def] {
			a.Outbounds = append(a.Outbounds, Outbound{Name: def, Type: def})
			names[def] = true
		}
	}
	return names
}

// validateUsers builds every user's cipher and returns the user names. The
// main key becomes the implicit DefaultUser unless a user already has it.
func (a *Access) validateUsers(kcpCfg *KCP, outbounds map[string]bool, errs *errList) map[string]bool {
	if len(a.Users) == 0 {
		return map[string]bool{}
	}
	if kcpCfg.Block_ != UsersBlock {
		errs.add("users need transport.kcp.block %q (an authenticated cipher), not %q; clients must use it too", UsersBlock, kcpCfg.Block_)
		return map[string]bool{}
	}
	if kcpCfg.Key != "" && !slices.ContainsFunc(a.Users, func(u User) bool { return u.Key == "" }) {
		a.Users = append(a.Users, User{Name: DefaultUser})
	}
	names := map[string]bool{}
	keys := map[string]string{}
	for i := range a.Users {
		u := &a.Users[i]
		p := fmt.Sprintf("users[%d] (%s)", i, u.Name)
		if !nameRe.MatchString(u.Name) {
			errs.add("users[%d] name %q is invalid (letters, digits, _ . -)", i, u.Name)
		} else if names[u.Name] {
			errs.add("users[%d] name %q is defined twice", i, u.Name)
		}
		names[u.Name] = true
		if u.Outbound == "" {
			u.Outbound = OutDirect
		}
		if !outbounds[u.Outbound] {
			errs.add("%s outbound %q is not defined", p, u.Outbound)
		}

		key := cmp.Or(u.Key, kcpCfg.Key)
		if key == "" {
			errs.add("%s key is required (or set transport.kcp.key)", p)
			continue
		}
		if other, dup := keys[key]; dup {
			errs.add("%s has the same key as user %q: every user needs a distinct key", p, other)
			continue
		}
		keys[key] = u.Name
		b, err := newBlock(UsersBlock, key)
		if err != nil {
			errs.add("%s %v", p, err)
			continue
		}
		u.Block, u.Fingerprint = b, key
	}
	return names
}

func (a *Access) validateRules(users, outbounds map[string]bool, errs *errList) {
	for i := range a.Rules {
		r := &a.Rules[i]
		p := fmt.Sprintf("rules[%d]", i)
		if r.Outbound == "" && r.Redirect == "" {
			errs.add("%s needs an outbound or a redirect", p)
		}
		if r.Outbound != "" && !outbounds[r.Outbound] {
			errs.add("%s outbound %q is not defined", p, r.Outbound)
		}
		for _, n := range r.Users {
			if !users[n] {
				errs.add("%s user %q is not defined", p, n)
			}
		}
		if r.Network != "" && r.Network != "tcp" && r.Network != "udp" {
			errs.add("%s network must be tcp or udp", p)
		}
		r.DomainM = r.DomainM[:0]
		for _, d := range r.Domain {
			m, err := parseDomain(d)
			if err != nil {
				errs.add("%s %v", p, err)
				continue
			}
			r.DomainM = append(r.DomainM, m)
		}
		r.Prefixes = r.Prefixes[:0]
		for _, s := range r.IP {
			if s == "private" {
				for _, pr := range PrivateRanges {
					r.Prefixes = append(r.Prefixes, netip.MustParsePrefix(pr))
				}
				continue
			}
			pfx, err := parsePrefix(s)
			if err != nil {
				errs.add("%s invalid ip %q (an address, a CIDR or \"private\")", p, s)
				continue
			}
			r.Prefixes = append(r.Prefixes, pfx)
		}
		if r.Redirect != "" {
			if err := validateRedirect(r.Redirect); err != nil {
				errs.add("%s %v", p, err)
			}
		}
	}
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func validateRedirect(s string) error {
	_, port, err := net.SplitHostPort(s)
	if err != nil {
		return fmt.Errorf("redirect %q must be host:port or :port", s)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("redirect %q has an invalid port", s)
	}
	return nil
}

func (o *Outbound) validate() []error {
	var errs errList
	errf := errs.add
	if o.Timeout < 0 || o.Timeout > 300 {
		errf("timeout must be between 0-300 seconds")
	}
	switch o.Type {
	case OutDirect:
		if o.Addr != "" || o.Username != "" || o.Password != "" {
			errf("addr, username and password are for socks5 and http outbounds")
		}
		if o.Source != "" {
			if _, err := netip.ParseAddr(o.Source); err != nil {
				errf("source %q is not an IP address", o.Source)
			}
		}
		if o.DNS != "" {
			if err := validateHostPort(o.DNS, true); err != nil {
				errf("dns: %v", err)
			}
		}
		if (o.Interface != "" || o.Mark != 0) && !socketOptsSupported {
			errf("interface and mark are only supported on Linux")
		}
	case OutSOCKS5, OutHTTP:
		if o.Addr == "" {
			errf("addr is required")
		} else if err := validateHostPort(o.Addr, true); err != nil {
			errf("addr: %v", err)
		}
		if o.Interface != "" || o.Mark != 0 || o.Source != "" || o.DNS != "" {
			errf("interface, mark, source and dns are for direct outbounds")
		}
		if o.Type == OutSOCKS5 && (len(o.Username) > 255 || len(o.Password) > 255) {
			errf("socks5 username and password are limited to 255 bytes")
		}
	case OutBlock:
	default:
		errf("type must be one of: direct, socks5, http, block")
	}
	return errs
}

// ValidateAccess validates a on its own (outside a config file), with
// kcpCfg supplying the default cipher and key. It is used by tests and tools.
func ValidateAccess(a *Access, kcpCfg *KCP) []error {
	if kcpCfg != nil && a.Enabled() {
		kcpCfg.keyOptional = true
	}
	return a.validate(kcpCfg)
}
