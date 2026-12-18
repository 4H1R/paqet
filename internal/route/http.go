package route

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"paqet/internal/conf"
)

// httpProxy tunnels TCP through an HTTP proxy with CONNECT.
type httpProxy struct{ proxyBase }

func newHTTP(o *conf.Outbound) *httpProxy { return &httpProxy{newProxyBase(o)} }

func (h *httpProxy) Type() string { return conf.OutHTTP }

func (h *httpProxy) DialUDP(context.Context, string, string) (net.Conn, error) {
	return nil, ErrNoUDP
}

func (h *httpProxy) DialTCP(ctx context.Context, user, addr string) (net.Conn, error) {
	return h.connect(ctx, func(c net.Conn) error {
		req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n"
		if u, pw := h.creds(user); u != "" || pw != "" {
			req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(u+":"+pw)) + "\r\n"
		}
		req += "\r\n"
		if _, err := io.WriteString(c, req); err != nil {
			return err
		}
		// Read the response head byte by byte: anything after it belongs to
		// the tunnel and must stay in the socket.
		head, err := readHead(c)
		if err != nil {
			return err
		}
		resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(head)), nil)
		if err != nil {
			return fmt.Errorf("http proxy: %w", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("http proxy: %s", resp.Status)
		}
		return nil
	})
}

func readHead(r io.Reader) (string, error) {
	var b []byte
	var one [1]byte
	for len(b) < 16<<10 {
		if _, err := io.ReadFull(r, one[:]); err != nil {
			return "", err
		}
		b = append(b, one[0])
		if len(b) >= 4 && string(b[len(b)-4:]) == "\r\n\r\n" {
			return string(b), nil
		}
	}
	return "", errors.New("http proxy: response header too long")
}
