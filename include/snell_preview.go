//go:build xboard_snell_preview

package include

import (
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/protocol/snell"
)

func registerSnellPreview(registry *inbound.Registry) {
	snell.RegisterInbound(registry)
}
