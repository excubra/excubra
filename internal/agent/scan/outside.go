package scan

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/wire"
)

// greetingWait is how long a service gets to speak first before we do.
const greetingWait = 1500 * time.Millisecond

// What an RDP server said about network-level authentication, as the banner.
const (
	RDPNLA      = "NLA required"
	RDPNoNLA    = "NLA not required"
	RDPStandard = "NLA not available, standard RDP security"
)

// silentPort reports the ports nothing is ever sent to: a network printer prints
// what arrives there.
func silentPort(port int) bool { return port >= 9100 && port <= 9107 }

type dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

// probeOutside is the probe for a public address. There a port number says nothing:
// a forwarding puts a remote desktop on any port that was free. A port the list
// knows is asked as usual; any other is asked what it is. Still nothing but the
// opening line of a protocol: no credential, no login.
func probeOutside(ctx context.Context, dial dialFunc, ip string, port int) (*wire.ScanService, error) {
	if portNames[port] != "" && port != 3389 {
		return probe(ctx, dial, ip, port)
	}
	conn, err := open(ctx, dial, ip, port)
	if err != nil {
		if closedOrFiltered(err) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	svc := &wire.ScanService{Port: port, Proto: "tcp", Name: portNames[port]}
	if silentPort(port) {
		return svc, nil
	}
	if port != 3389 {
		if greeted(conn, svc) {
			svc.Product, svc.Version = greetedProduct(svc)
			return svc, nil
		}
	}
	if nla, ok := rdpNegotiate(conn); ok {
		svc.Name, svc.Banner = "rdp", nla
		return svc, nil
	}
	if port == 3389 {
		return svc, nil
	}
	if c, err := open(ctx, dial, ip, port); err == nil {
		tc, info := handshake(ctx, c)
		if info != nil {
			svc.Name, svc.TLS = "", info
			_ = tc.SetDeadline(time.Now().Add(probeTimeout))
			httpProbe(tc, ip, svc)
			if svc.Name == "" {
				svc.Name = "tls"
			}
			_ = c.Close()
			svc.Product, svc.Version = parseBanner(svc.Name, svc.Banner)
			return svc, nil
		}
		_ = c.Close()
	}
	if c, err := open(ctx, dial, ip, port); err == nil {
		_ = c.SetDeadline(time.Now().Add(probeTimeout))
		httpProbe(c, ip, svc)
		_ = c.Close()
		svc.Product, svc.Version = parseBanner(svc.Name, svc.Banner)
	}
	return svc, nil
}

func open(ctx context.Context, dial dialFunc, ip string, port int) (net.Conn, error) {
	cctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	return dial(cctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
}

// greeted waits for a service that speaks first and names it by what it says.
func greeted(conn net.Conn, svc *wire.ScanService) bool {
	_ = conn.SetReadDeadline(time.Now().Add(greetingWait))
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	if n == 0 {
		return false
	}
	buf = buf[:n]
	// MySQL: three bytes length, sequence 0, protocol 10, the version up to a NUL
	if n > 5 && buf[3] == 0 && buf[4] == 10 && int(buf[0])|int(buf[1])<<8|int(buf[2])<<16 >= n-4 {
		version, _, _ := strings.Cut(string(buf[5:]), "\x00")
		svc.Name, svc.Version = "mysql", printable(version)
		svc.Banner = clip(svc.Version)
		return true
	}
	svc.Banner = clip(printable(firstLine(string(buf))))
	upper := strings.ToUpper(svc.Banner)
	switch {
	case strings.HasPrefix(upper, "SSH-"):
		svc.Name = "ssh"
	case strings.HasPrefix(upper, "RFB "):
		svc.Name = "vnc"
	case strings.HasPrefix(upper, "220") && strings.Contains(upper, "FTP"):
		svc.Name = "ftp"
	case strings.HasPrefix(upper, "220") && strings.Contains(upper, "SMTP"):
		svc.Name = "smtp"
	case strings.HasPrefix(upper, "+OK"):
		svc.Name = "pop3"
	case strings.HasPrefix(upper, "* OK"):
		svc.Name = "imap"
	case buf[0] == 0xff: // telnet option negotiation
		svc.Name = "telnet"
	}
	return true
}

// greetedProduct reads product and version out of a greeting.
func greetedProduct(svc *wire.ScanService) (product, version string) {
	if svc.Name == "mysql" {
		if strings.Contains(strings.ToLower(svc.Version), "mariadb") {
			return "MariaDB", svc.Version
		}
		return "MySQL", svc.Version
	}
	return parseBanner(svc.Name, svc.Banner)
}

// rdpRequest opens an RDP connection (MS-RDPBCGR 2.2.1.1: TPKT, X.224 connection
// request, negotiation request). It offers TLS alone, so a server that insists on
// network-level authentication says so.
var rdpRequest = []byte{
	0x03, 0x00, 0x00, 0x13, // TPKT, 19 bytes
	0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 connection request
	0x01, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 0x00, // negotiation request: TLS
}

// rdpNegotiate sends that request and reads the answer; it never goes further.
func rdpNegotiate(conn net.Conn) (nla string, ok bool) {
	_ = conn.SetDeadline(time.Now().Add(probeTimeout))
	if _, err := conn.Write(rdpRequest); err != nil {
		return "", false
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil || head[0] != 3 {
		return "", false
	}
	size := int(binary.BigEndian.Uint16(head[2:]))
	if size < 11 || size > 64 {
		return "", false
	}
	body := make([]byte, size-4)
	if _, err := io.ReadFull(conn, body); err != nil {
		return "", false
	}
	return parseRDPAnswer(body)
}

// parseRDPAnswer reads the X.224 connection confirm behind the TPKT header, with
// the negotiation response (2) or failure (3) a server since Windows 2003 SP1 adds.
func parseRDPAnswer(b []byte) (nla string, ok bool) {
	if len(b) < 7 || b[1]&0xf0 != 0xd0 {
		return "", false
	}
	neg := b[7:]
	if len(neg) < 8 {
		return RDPStandard, true
	}
	switch code := binary.LittleEndian.Uint32(neg[4:8]); {
	case neg[0] == 3 && code == 5: // HYBRID_REQUIRED_BY_SERVER
		return RDPNLA, true
	case neg[0] == 2 && code == 1: // the server took TLS: its login screen comes before any authentication
		return RDPNoNLA, true
	case neg[0] == 2 && code == 0, neg[0] == 3 && (code == 2 || code == 3): // TLS not allowed, or no certificate for it
		return RDPStandard, true
	}
	return "", true // it is RDP; what it wants is not one of the answers we know
}
