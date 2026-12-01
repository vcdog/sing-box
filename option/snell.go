package option

// SnellInboundOptions is restricted to managed UserKey mode in the preview.
// There is intentionally no shared-PSK-only or unsafe-raw fallback.
type SnellInboundOptions struct {
	ListenOptions
	Version      int         `json:"version"`
	PSK          string      `json:"psk"`
	RequireUsers bool        `json:"require_users"`
	Mode         string      `json:"mode,omitempty"`
	Users        []SnellUser `json:"users"`
}

type SnellUser struct {
	Name    string `json:"name"`
	UserKey string `json:"userkey"`
}
