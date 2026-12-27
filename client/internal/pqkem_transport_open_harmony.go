//go:build harmony

package internal

import (
	"fmt"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal/pqkem"
)

// openPQTransport opens the ML-KEM transport on a private stack wired to the
// tunnel, as on iOS: protectProcessNet() keeps every socket of the HarmonyOS VPN
// process out of the tunnel, so an overlay-IP UDP bind cannot reach peers.
func (e *Engine) openPQTransport() (pqkem.Transport, error) {
	dev, wgDev := e.wgInterface.GetDevice(), e.wgInterface.GetWGDevice()
	if dev == nil || wgDev == nil {
		return nil, fmt.Errorf("tunnel device not available")
	}
	tr, err := openPQMemTransport(e.config.WgAddr.IP, e.wgInterface.MTU(), wgDev, dev)
	if err != nil {
		return nil, fmt.Errorf("in-memory transport: %w", err)
	}
	log.Infof("pqkem: using the in-memory transport")
	return tr, nil
}
