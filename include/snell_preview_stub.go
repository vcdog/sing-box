//go:build !xboard_snell_preview

package include

import "github.com/sagernet/sing-box/adapter/inbound"

func registerSnellPreview(_ *inbound.Registry) {}
