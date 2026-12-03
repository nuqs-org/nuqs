// Assets: every device the saved scans have seen, for the web UI and API.

package tools

import (
	"errors"

	"github.com/nuqs-org/nuqs/internal/store"
)

// ErrNoStore is returned for assets when scans aren't saved, since assets
// are put together from the saved scans.
var ErrNoStore = errors.New("assets come from saved scans, and this server doesn't save them")

// Assets lists every device the saved scans found up.
func (m *Scans) Assets() ([]store.Asset, error) {
	if m.Store == nil {
		return nil, ErrNoStore
	}
	return m.Store.Assets()
}

// Asset is one device and the scans that saw it, newest first.
func (m *Scans) Asset(address string) (store.Asset, []store.Sighting, bool, error) {
	if m.Store == nil {
		return store.Asset{}, nil, false, ErrNoStore
	}
	return m.Store.Asset(address)
}
