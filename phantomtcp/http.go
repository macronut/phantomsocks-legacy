package phantomtcp

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

type aheadConn struct {
	net.Conn
	ahead []byte
	off   int
}

func (c *aheadConn) Read(b []byte) (int, error) {
	if c.off < len(c.ahead) {
		n := copy(b, c.ahead[c.off:])
		c.off += n
		return n, nil
	}
	return c.Conn.Read(b)
}

func httpProxyAuth(header []byte, user, password string) bool {
	wantToken := []byte(base64.StdEncoding.EncodeToString([]byte(user + ":" + password)))
	for _, line := range bytes.Split(header, []byte("\n")) {
		line = bytes.TrimSuffix(line, []byte("\r"))
		i := bytes.IndexByte(line, ':')
		if i < 0 || !strings.EqualFold(string(bytes.TrimSpace(line[:i])), "Proxy-Authorization") {
			continue
		}
		fields := strings.Fields(string(line[i+1:]))
		if len(fields) != 2 || !strings.EqualFold(fields[0], "Basic") {
			return false
		}
		return subtle.ConstantTimeCompare([]byte(fields[1]), wantToken) == 1
	}
	return false
}

func readHTTPHeaders(client net.Conn) ([]byte, []byte, error) {
	const maxHeaderBytes = 16384
	buf := make([]byte, 0, 1500)
	var tmp [1500]byte
	for {
		n, err := client.Read(tmp[:])
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if idx := bytes.Index(buf, []byte("\r\n\r\n")); idx >= 0 {
				end := idx + 4
				return buf[:end], buf[end:], nil
			}
			if idx := bytes.Index(buf, []byte("\n\n")); idx >= 0 {
				end := idx + 2
				return buf[:end], buf[end:], nil
			}
			if len(buf) >= maxHeaderBytes {
				return nil, nil, errors.New("http proxy header too large")
			}
		}
		if err != nil {
			return nil, nil, err
		}
	}
}

func parseHTTPProxy(conn net.Conn, initial []byte) (header []byte, client net.Conn, err error) {
	br := bufio.NewReader(io.MultiReader(bytes.NewReader(initial), conn))
	req, err := http.ReadRequest(br)
	if err != nil {
		return nil, nil, err
	}

	body, err := io.ReadAll(req.Body)
	req.Body.Close()
	if err != nil {
		return nil, nil, err
	}
	req.Body = io.NopCloser(bytes.NewReader(body))

	if req.URL == nil || !req.URL.IsAbs() || req.URL.Scheme != "http" {
		return nil, nil, errors.New("bad request")
	}

	if req.Host == "" {
		req.Host = req.URL.Host
	}
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Authenticate")
	req.Header.Del("Keep-Alive")
	req.Header.Del("TE")
	req.Header.Del("Trailer")
	req.Header.Del("Transfer-Encoding")
	if !strings.EqualFold(req.Header.Get("Connection"), "upgrade") ||
		!strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		req.Header.Del("Connection")
	}

	var buf bytes.Buffer
	if err = req.Write(&buf); err != nil {
		return nil, nil, err
	}

	leftover := readLeftover(br)
	return buf.Bytes(), &aheadConn{Conn: conn, ahead: leftover}, nil
}

func readLeftover(br *bufio.Reader) []byte {
	if n := br.Buffered(); n > 0 {
		rest := make([]byte, n)
		br.Read(rest)
		return rest
	}
	return nil
}

func HTTPProxy(client net.Conn, user, password string) {
	defer client.Close()

	headerBlock, leftover, err := readHTTPHeaders(client)
	if err != nil {
		logPrintln(1, client.RemoteAddr(), err)
		return
	}

	end := bytes.IndexByte(headerBlock, '\n')
	if end < 0 {
		return
	}

	var method, target string
	fmt.Sscanf(string(headerBlock[:end]), "%s%s", &method, &target)

	if (user != "" || password != "") && !httpProxyAuth(headerBlock, user, password) {
		fmt.Fprint(client, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"phantomsocks\"\r\nConnection: close\r\n\r\n")
		return
	}

	if method == "CONNECT" {
		host, port := splitHostPort(target)
		if port == 0 {
			port = 80
		}
		fmt.Fprint(client, "HTTP/1.1 200 Connection established\r\n\r\n")
		conn := client
		if len(leftover) > 0 {
			conn = &aheadConn{Conn: client, ahead: leftover}
		}
		tcp_redirect(conn, &net.TCPAddr{Port: port}, host, nil)
		return
	}

	authority := strings.TrimPrefix(target, "http://")
	if i := strings.IndexByte(authority, '/'); i >= 0 {
		authority = authority[:i]
	}
	host, port := splitHostPort(authority)
	if port == 0 {
		port = 80
	}

	initial := headerBlock
	if len(leftover) > 0 {
		initial = make([]byte, len(headerBlock)+len(leftover))
		copy(initial, headerBlock)
		copy(initial[len(headerBlock):], leftover)
	}
	header, proxy, err := parseHTTPProxy(client, initial)
	if err != nil {
		return
	}
	tcp_redirect(proxy, &net.TCPAddr{Port: port}, host, header)
}
