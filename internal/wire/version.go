package wire

import (
	"regexp"
	"strings"
)

var (
	// "10.11.14" of a MariaDB, wherever it stands in the greeting
	mariaVer = regexp.MustCompile(`(\d+(?:\.\d+)+)-MariaDB`)
	// the letter some projects count their patch releases with: ProFTPD 1.3.5e, 1.3.6rc2
	patchLetter = regexp.MustCompile(`^(?:[a-z]|rc\d+)\b`)
)

// ServiceVersion is the version of a service without what its greeting wraps around
// it. The box and the server both use it: boxes on older versions report the greeting
// as it came.
//
//   - MariaDB 10 and later says "5.5.5-10.11.14-MariaDB-0+deb12u2". The 5.5.5 is there
//     for replicas of an old MySQL that refuse a two-digit version.
//   - OpenSSH on Windows says "OpenSSH_for_Windows_9.5".
//   - ProFTPD counts its patch releases with a letter that older boxes cut off.
func ServiceVersion(product, version, banner string) string {
	switch strings.ToLower(product) {
	case "mariadb":
		if m := mariaVer.FindStringSubmatch(version); m != nil {
			return m[1]
		}
	case "openssh":
		return strings.TrimPrefix(version, "for_Windows_")
	case "proftpd":
		if _, rest, ok := strings.Cut(banner, product+" "+version); ok && version != "" {
			return version + patchLetter.FindString(rest)
		}
	}
	return version
}
