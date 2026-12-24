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

	"github.com/excubra/excubra/internal/envfile"
	"github.com/excubra/excubra/internal/portalwire"
	"github.com/excubra/excubra/internal/server/ownnet"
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
	Cert          string
	CertKey       string
	DataDir       string
	SecretKeyFile string // key that seals the second factors at rest; "" = plain
	Timezone      string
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
		Cert:          get("EXCUBRA_PORTAL_CERT", ""),
		CertKey:       get("EXCUBRA_PORTAL_CERT_KEY", ""),
		DataDir:       get("EXCUBRA_DATA_DIR", "/var/lib/excubra-portal"),
		SecretKeyFile: get("EXCUBRA_SECRET_KEY_FILE", ""),
		Timezone:      get("EXCUBRA_TIMEZONE", "Europe/Berlin"),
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
	case "off":
		if a, aerr := netip.ParseAddr(host); err == nil && (aerr != nil || !ownnet.Is(a)) {
			errs = append(errs, fmt.Errorf("EXCUBRA_PORTAL_TLS=off: %q must be an address of this machine or of an own network, with a proxy in front that does the encryption", c.Listen))
		}
	default:
		errs = append(errs, fmt.Errorf("EXCUBRA_PORTAL_TLS %q must be files or off", c.TLS))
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

func loopback(host string) bool {
	a, err := netip.ParseAddr(host)
	return host == "localhost" || (err == nil && a.IsLoopback())
}
