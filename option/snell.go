package option

// The PSK development branch accepts only independent per-user PSKs.
// Legacy fields are retained to reject mixed configurations explicitly.
type SnellInboundOptions struct {
	ListenOptions
	Version int `json:"version"`
	MultiUserAuthentication string `json:"multi_user_authentication"`
	PSK string `json:"psk,omitempty"`
	RequireUsers bool `json:"require_users"`
	Mode string `json:"mode,omitempty"`
	Users []SnellUser `json:"users"`
	ShadowTLS *SnellShadowTLSPreviewOptions `json:"shadowtls_preview,omitempty"`
}

type SnellUser struct {
	Name string `json:"name"`
	PSK string `json:"psk"`
	UserKey string `json:"userkey,omitempty"`
}

// Restricted loopback transport candidate. No public listener, arbitrary SNI,
// or untrusted handshake destination can be configured through this option.
type SnellShadowTLSPreviewOptions struct {
	Password string `json:"password"`
	HandshakePort uint16 `json:"handshake_port"`
}
