// Package check validates a configuration file and shows how a server
// would route connections, without starting anything.
package check

import (
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"paqet/internal/conf"
	"paqet/internal/route"
)

var (
	confPath string
	routes   []string
	quiet    bool
	egress   bool
)

func init() {
	Cmd.Flags().StringVarP(&confPath, "config", "c", "config.yaml", "Path to the configuration file")
	Cmd.Flags().StringArrayVarP(&routes, "route", "r", nil, `Show where a connection goes: "USER tcp|udp HOST:PORT" (repeatable)`)
	Cmd.Flags().BoolVarP(&quiet, "quiet", "q", false, "Only report errors")
	Cmd.Flags().BoolVar(&egress, "egress", false, `Print what outbounds connect to themselves (proxies, DNS servers), one "tcp|udp IP PORT|*" per line`)
}

var Cmd = &cobra.Command{
	Use:   "check",
	Short: "Validates a configuration file and shows its users and routing",
	Long: `The 'check' command loads and validates a configuration file, including
users, outbounds, rules and access_file, without starting paqet. It exits
non-zero if the file is invalid, so it can guard a reload:

  paqet check -c config.yaml && systemctl reload paqet

With --route it prints the outbound a connection would use:

  paqet check -c config.yaml -r "reza tcp example.com:443"`,
	Run: func(cmd *cobra.Command, args []string) {
		cfg, err := conf.LoadFromFile(confPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", confPath, err)
			os.Exit(1)
		}
		r, err := route.New(&cfg.Access)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", confPath, err)
			os.Exit(1)
		}
		if egress {
			for _, a := range egressTargets(cfg) {
				fmt.Println(a)
			}
			return
		}
		if !quiet {
			describe(cfg)
		}
		for _, spec := range routes {
			f := strings.Fields(spec)
			if len(f) != 3 || (f[1] != route.TCP && f[1] != route.UDP) {
				fmt.Fprintf(os.Stderr, "--route %q: want \"USER tcp|udp HOST:PORT\"\n", spec)
				os.Exit(2)
			}
			user := f[0]
			if user == "-" {
				user = ""
			}
			d, err := r.Route(user, f[1], f[2])
			if err != nil {
				fmt.Fprintf(os.Stderr, "--route %q: %v\n", spec, err)
				os.Exit(2)
			}
			why := "user default"
			if d.Rule >= 0 {
				why = fmt.Sprintf("rules[%d]", d.Rule)
			}
			fmt.Printf("route %s %s %s -> %s (%s) %s, by %s\n", f[0], f[1], f[2], d.Outbound.Name(), d.Outbound.Type(), d.Addr, why)
		}
	},
}

func describe(cfg *conf.Conf) {
	fmt.Printf("%s: OK (%s)\n", confPath, cfg.Role)
	if cfg.Role != "server" {
		return
	}
	if !cfg.Access.Enabled() {
		fmt.Println("mode: single key (transport.kcp.key)")
	} else {
		fmt.Printf("mode: multi-user (%s), %d users\n", conf.UsersBlock, len(cfg.Users))
		for _, u := range cfg.Users {
			key := "own key"
			if u.Key == "" {
				key = "transport.kcp.key"
			}
			fmt.Printf("  user %-16s -> %-12s %s\n", u.Name, u.Outbound, key)
		}
	}
	for _, o := range cfg.Outbounds {
		detail := ""
		switch o.Type {
		case conf.OutDirect:
			var p []string
			if o.Interface != "" {
				p = append(p, "interface "+o.Interface)
			}
			if o.Mark != 0 {
				p = append(p, fmt.Sprintf("mark %#x", o.Mark))
			}
			if o.Source != "" {
				p = append(p, "source "+o.Source)
			}
			if o.DNS != "" {
				p = append(p, "dns "+o.DNS)
			}
			detail = strings.Join(p, ", ")
		case conf.OutSOCKS5, conf.OutHTTP:
			detail = o.Addr
			if o.Username != "" {
				detail += " (auth)"
			}
		}
		fmt.Printf("  outbound %-12s %-6s %s\n", o.Name, o.Type, detail)
	}
	for i, r := range cfg.Rules {
		var c []string
		if len(r.Users) > 0 {
			c = append(c, "users="+strings.Join(r.Users, ","))
		}
		if r.Network != "" {
			c = append(c, "network="+r.Network)
		}
		if len(r.Domain) > 0 {
			c = append(c, "domain="+strings.Join(r.Domain, ","))
		}
		if len(r.IP) > 0 {
			c = append(c, "ip="+strings.Join(r.IP, ","))
		}
		if len(r.Port) > 0 {
			var ps []string
			for _, p := range r.Port {
				if p.Lo == p.Hi {
					ps = append(ps, fmt.Sprint(p.Lo))
				} else {
					ps = append(ps, fmt.Sprintf("%d-%d", p.Lo, p.Hi))
				}
			}
			c = append(c, "port="+strings.Join(ps, ","))
		}
		if len(c) == 0 {
			c = append(c, "everything")
		}
		action := r.Outbound
		if r.Redirect != "" {
			action = strings.TrimSpace(action + " redirect " + r.Redirect)
		}
		fmt.Printf("  rules[%d] %s -> %s\n", i, strings.Join(c, " "), action)
	}
}

// egressTargets lists where outbounds connect on their own behalf, as
// "tcp|udp IP PORT" lines (PORT "*" for any; host names are resolved), so a
// host firewall can let paqet reach them. Destinations that clients ask for
// are not included.
func egressTargets(cfg *conf.Conf) []string {
	var out []string
	seen := map[string]bool{}
	// add allows hostport over tcp and, if udpPort is set, udp to that port.
	add := func(hostport string, tcp bool, udpPort string) {
		host, port, err := net.SplitHostPort(hostport)
		if err != nil {
			return
		}
		ips := []string{host}
		if net.ParseIP(host) == nil {
			if ips, err = net.LookupHost(host); err != nil {
				fmt.Fprintf(os.Stderr, "cannot resolve %s: %v\n", host, err)
				return
			}
		}
		for _, ip := range ips {
			var lines []string
			if tcp {
				lines = append(lines, "tcp "+ip+" "+port)
			}
			if udpPort != "" {
				lines = append(lines, "udp "+ip+" "+udpPort)
			}
			for _, l := range lines {
				if !seen[l] {
					seen[l] = true
					out = append(out, l)
				}
			}
		}
	}
	for _, o := range cfg.Outbounds {
		switch o.Type {
		case conf.OutSOCKS5:
			add(o.Addr, true, "*") // UDP goes to a relay port the proxy picks
		case conf.OutHTTP:
			add(o.Addr, true, "")
		case conf.OutDirect:
			if _, port, err := net.SplitHostPort(o.DNS); err == nil {
				add(o.DNS, true, port)
			}
		}
	}
	return out
}
