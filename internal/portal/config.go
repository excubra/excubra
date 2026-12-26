package portal

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/viico-labs/excubra/internal/envfile"
	"github.com/viico-labs/excubra/internal/portalwire"
	"github.com/viico-labs/excubra/internal/server/ownnet"
)

// DefaultEnvFile is read when it exists and no --env-file was given.
const DefaultEnvFile = "/etc/excubra/portal.env"

// Config is everything the portal reads from the environment. All the rest the server
// tells it.
type Config struct {
	URL           string // https://portal.example.com: what customers type, and what the server's messages have to name
	Key           string // the server's public key, as the console shows it
	Listen        string
	TLS           string // files | off
	Proxy         string // with TLS off: who stands in front, addresses or networks with commas; "" = this machine
	Cert          string
	CertKey       string
	DataDir       string
	SecretKeyFile string // key that seals the second factors at rest; "" = plain
	Timezone      string
	Update        string // on | off: whether it fetches the newer program the server names
	LogLevel      string
	LogFormat     string
}

// LoadConfig builds the configuration from an optional file and the environment.
func LoadConfig(path string, getenv func(string) string) (Config, error) {
	get, err := envfile.Load(path, DefaultEnvFile, getenv)
	if err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	c := Config{
		URL:           strings.TrimRight(get("EXCUBRA_PORTAL_URL", ""), "/"),
		Key:           get("EXCUBRA_PORTAL_KEY", ""),
		Listen:        get("EXCUBRA_PORTAL_LISTEN", ":443"),
		TLS:           get("EXCUBRA_PORTAL_TLS", "files"),
		Proxy:         get("EXCUBRA_PORTAL_PROXY", ""),
		Cert:          get("EXCUBRA_PORTAL_CERT", ""),
		CertKey:       get("EXCUBRA_PORTAL_CERT_KEY", ""),
		DataDir:       get("EXCUBRA_DATA_DIR", "/var/lib/excubra-portal"),
		SecretKeyFile: get("EXCUBRA_SECRET_KEY_FILE", ""),
		Timezone:      get("EXCUBRA_TIMEZONE", "Europe/Berlin"),
		Update:        get("EXCUBRA_SELF_UPDATE", "on"),
		LogLevel:      get("EXCUBRA_LOG_LEVEL", "info"),
		LogFormat:     get("EXCUBRA_LOG_FORMAT", "text"),
	}
	return c, c.Validate()
}

// Validate refuses what would send passwords through the internet in the clear, or cannot
// work.
func (c Config) Validate() error {
	var errs []error
	u, err := url.Parse(c.URL)
	switch {
	case c.URL == "":
		errs = append(errs, errors.New("EXCUBRA_PORTAL_URL is required (https://portal.example.com)"))
	case err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil:
		errs = append(errs, fmt.Errorf("EXCUBRA_PORTAL_URL %q is not https://host[:port]", c.URL))
	case u.Scheme == "http" && !loopback(u.Hostname()):
		errs = append(errs, fmt.Errorf("EXCUBRA_PORTAL_URL %q: without https only on this machine, for trying things out", c.URL))
	}
	if _, err := c.PublicKey(); err != nil {
		errs = append(errs, errors.New("EXCUBRA_PORTAL_KEY is required: the key the console shows under Einstellungen → Kundenportal"))
	}
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		errs = append(errs, fmt.Errorf("EXCUBRA_PORTAL_LISTEN %q is not [host]:port", c.Listen))
	}
	switch c.TLS {
	case "files":
		if c.Cert == "" || c.CertKey == "" {
			errs = append(errs, errors.New("EXCUBRA_PORTAL_TLS=files needs EXCUBRA_PORTAL_CERT and EXCUBRA_PORTAL_CERT_KEY"))
		}
		if c.Proxy != "" { // else everybody behind it would count as one
			errs = append(errs, errors.New("EXCUBRA_PORTAL_PROXY goes with EXCUBRA_PORTAL_TLS=off: a proxy in front does the encryption"))
		}
	case "off":
		if a, aerr := netip.ParseAddr(host); err == nil && (aerr != nil || !ownnet.Is(a)) {
			errs = append(errs, fmt.Errorf("EXCUBRA_PORTAL_TLS=off: %q must be an address of this machine or of an own network, with a proxy in front that does the encryption", c.Listen))
		} else if err == nil && !a.IsLoopback() && c.Proxy == "" {
			errs = append(errs, fmt.Errorf("EXCUBRA_PORTAL_PROXY is required: %q can be reached by others, and only the proxy may come in", c.Listen))
		}
		if _, err := c.Proxies(); err != nil {
			errs = append(errs, err)
		}
	default:
		errs = append(errs, fmt.Errorf("EXCUBRA_PORTAL_TLS %q must be files or off", c.TLS))
	}
	if c.Update != "on" && c.Update != "off" {
		errs = append(errs, fmt.Errorf("EXCUBRA_SELF_UPDATE %q must be on or off", c.Update))
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, fmt.Errorf("EXCUBRA_LOG_LEVEL %q must be debug, info, warn or error", c.LogLevel))
	}
	switch c.LogFormat {
	case "text", "json":
	default:
		errs = append(errs, fmt.Errorf("EXCUBRA_LOG_FORMAT %q must be text or json", c.LogFormat))
	}
	if _, err := time.LoadLocation(c.Timezone); err != nil {
		errs = append(errs, fmt.Errorf("EXCUBRA_TIMEZONE %q is not a known IANA zone", c.Timezone))
	}
	return errors.Join(errs...)
}

// PublicKey is the server's.
func (c Config) PublicKey() (ed25519.PublicKey, error) { return portalwire.PublicKey(c.Key) }

// Proxies are who may say on whose behalf they come. None without TLS=off: there customers
// come by themselves.
func (c Config) Proxies() ([]netip.Prefix, error) {
	if c.TLS != "off" {
		return nil, nil
	}
	if c.Proxy == "" {
		return []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}, nil
	}
	var out []netip.Prefix
	for v := range strings.SplitSeq(c.Proxy, ",") {
		v = strings.TrimSpace(v)
		p, err := netip.ParsePrefix(v)
		if a, aerr := netip.ParseAddr(v); aerr == nil && a.Zone() == "" {
			p, err = a.Unmap().Prefix(a.Unmap().BitLen())
		}
		if err != nil || p.Addr().Is4In6() { // a network written that way would fit nobody
			return nil, fmt.Errorf("EXCUBRA_PORTAL_PROXY: %q is no address and no network", v)
		}
		out = append(out, p)
	}
	return out, nil
}

func loopback(host string) bool {
	a, err := netip.ParseAddr(host)
	return host == "localhost" || (err == nil && a.IsLoopback())
}
