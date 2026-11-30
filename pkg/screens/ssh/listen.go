package ssh

import (
	"context"
	"net/netip"
	"slices"
	"strings"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/sshchange"
	"github.com/abbott/hardn/pkg/screens/screenkit"
	"github.com/abbott/hardn/pkg/ui/form"
	"github.com/abbott/hardn/pkg/ui/nav"
	"github.com/abbott/hardn/pkg/ui/screen"
)

// every are the addresses the field's "all" stands for: sshd's own
// default, every IPv4 and every IPv6 address.
var every = []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()}

// listenTyped reads the field: addresses separated by spaces or commas,
// each as hardn.yml's sshListenAddress takes one
// (config.ParseListenAddress), or the one word all, every address. words
// are why it is no list, "" where it is one: none typed, an entry that is
// no bare address, one twice.
func listenTyped(s string) (addrs []netip.Addr, words string) {
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
	if len(parts) == 0 {
		return nil, screen.SSHListenNone
	}
	if len(parts) == 1 && strings.EqualFold(parts[0], screen.SSHListenWord) {
		return slices.Clone(every), ""
	}
	why := func(err error) string {
		w := strings.TrimSuffix(err.Error(), ": "+config.ErrListenAddress.Error())
		return strings.TrimPrefix(w, "config: "+config.ListenAddressKey+": ") + "."
	}
	for _, p := range parts {
		a, err := config.ParseListenAddress(p)
		if err != nil {
			return nil, why(err)
		}
		addrs = append(addrs, a)
	}
	if err := new(config.Config).SetListen(addrs); err != nil {
		return nil, why(err)
	}
	return addrs, ""
}

// listenDefault is addrs as the field takes them back: "all", or each,
// separated by ", ".
func listenDefault(addrs []netip.Addr) string {
	if sshchange.ListenAll(addrs) {
		return screen.SSHListenWord
	}
	return listenValue(addrs)
}

// listen is item 8, Listen address
// (_internal/docs/engineering/engine/design-ssh-listen-address.md §3), from a fresh reading of
// the host, not the draw's: refused before its field as the control
// refuses any list (sshchange.Reading.ListenRefusal: on Proxmox VE, a
// ListenAddress line in another file). Then the addresses, separated by
// spaces or commas, or all, refused at the field where they are no list
// and as the engine refuses their plan (the session's own address not
// among them, one that is not the host's, a change waiting for hardn
// confirm), the addresses sshd has an empty plan, unless hardn.yml's
// sshListenAddress names others: then the plan is that line's save alone
// (sshchange.Listen's Plan), with no hostname typed. The default is
// hardn.yml's sshListenAddress where sshd's are not those. Then the plan from a fresh
// reading, of lockout risk, narrowing or widening; applied, hardn.yml's
// sshListenAddress is saved, as Allowed users saves its key.
func (r *runner) listen(ctx context.Context, _ reading) error {
	rd, err := sshchange.Read(ctx, r.o.System, r.o.Facts, r.o.Config, r.o.Session, r.o.Getenv)
	if err != nil {
		return err
	}
	if err := rd.ListenRefusal(); err != nil {
		return r.refuse(screenkit.RefusalWords(err))
	}
	now := rd.ListenNow()
	control := func(to []netip.Addr, cfg *config.Config) engine.Control { return sshchange.Listen{To: to, Save: cfg} }
	var value string
	def, about := "", screen.SSHListenAbout
	if asked, ok := r.cfg.ListenAsked(); ok && !sameNames(names(asked), names(now)) {
		def = listenDefault(asked)
		about = screen.SSHListenDefault(def)
	}
	field := &form.Text{Title: screen.SSHListenField, Description: about, Default: def, Value: &value, Validate: func(s string) error {
		to, words := listenTyped(s)
		if words != "" {
			return nav.Refuse(words)
		}
		cp := *r.cfg
		words, p, err := r.preplan(ctx, control(to, &cp), &cp)
		switch {
		case err != nil:
			return err
		case words != "":
			return nav.Refuse(words)
		case len(p.Changes) == 0:
			return nav.Warn(screen.SSHListenHave(sshchange.ListenWords(to)))
		}
		return nil
	}}
	typed := func() []netip.Addr {
		to, _ := listenTyped(value)
		return to
	}
	return r.changeWith(ctx, true, screen.SSHListenChange("").Step, func() screen.SSHChange { return screen.SSHListenChange(listenValue(typed())) },
		[]form.Field{field}, func(cfg *config.Config) engine.Control { return control(typed(), cfg) })
}

// names are addrs, each as netip writes it.
func names(addrs []netip.Addr) []string {
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = a.String()
	}
	return out
}
