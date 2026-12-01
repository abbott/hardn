package main

import (
	"os"
	"strings"

	"github.com/abbott/hardn/pkg/config"
)

// goldenPath is path, one of the gallery's goldens under testdata/golden.
// With config.DNSSupport on it is the file of that name under
// testdata/golden-dns where there is one: the screens that show DNS
// (pkg/ui/uitest's Variant, which the gallery's tests set).
func goldenPath(path string) string {
	alt := strings.Replace(path, "golden"+string(os.PathSeparator), "golden-dns"+string(os.PathSeparator), 1)
	if _, err := os.Stat(alt); !config.DNSSupport || err != nil {
		return path
	}
	return alt
}
