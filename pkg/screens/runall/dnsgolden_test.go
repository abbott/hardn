package runall_test

import (
	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/ui/uitest"
)

// With config.DNSSupport on, the screens that show DNS compare with their
// goldens under testdata/golden-dns (uitest.Variant).
func init() {
	if config.DNSSupport {
		uitest.Variant = "dns"
	}
}
