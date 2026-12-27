//go:build harmony

package notifier

import (
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/netbirdio/netbird/client/internal/listener"
	"github.com/netbirdio/netbird/route"
)

type Notifier struct {
	mu              sync.Mutex
	currentPrefixes []string
	listener        listener.NetworkChangeListener
	batch           prefixBatch
}

func NewNotifier() *Notifier { return &Notifier{} }

func (n *Notifier) SetListener(l listener.NetworkChangeListener) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.listener = l
}

func (n *Notifier) NotifyRouteChange()      {}
func (n *Notifier) OnNewRoutes(route.HAMap) {}

// BeginBatch holds prefix announcements back until the matching EndBatch, which
// announces the newest set once. On HarmonyOS every announcement can lead the
// host to rebuild the VPN configuration, so per-prefix updates are coalesced.
func (n *Notifier) BeginBatch() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.batch.begin()
}

// EndBatch closes the batch opened by BeginBatch and announces the newest prefix
// set held since, if any.
func (n *Notifier) EndBatch() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if prefixes, ok := n.batch.end(); ok {
		n.announcePrefixesLocked(prefixes)
	}
}

func (n *Notifier) OnNewPrefixes(prefixes []netip.Prefix) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.batch.hold(prefixes) {
		return
	}
	n.announcePrefixesLocked(prefixes)
}

// announcePrefixesLocked hands the listener the sorted prefix set when it
// differs from the last one announced. Caller holds n.mu.
func (n *Notifier) announcePrefixesLocked(prefixes []netip.Prefix) {
	newNets := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		newNets = append(newNets, prefix.String())
	}
	sort.Strings(newNets)

	if slices.Equal(n.currentPrefixes, newNets) {
		return
	}
	n.currentPrefixes = newNets
	if n.listener != nil {
		n.listener.OnNetworkChanged(strings.Join(newNets, ","))
	}
}

func (n *Notifier) Close()                          {}
func (n *Notifier) GetInitialRouteRanges() []string { return nil }
