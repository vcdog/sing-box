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
	Obfs string `json:"obfs,omitempty"`
	Users []SnellUser `json:"users"`
	ShadowTLS *SnellShadowTLSPreviewOptions `json:"shadowtls_preview,omitempty"`
}

type SnellUser struct {
	Name string `json:"name"`
	PSK string `json:"psk"`
	UserKey string `json:"userkey,omitempty"`
}

// Explicit network mode may listen externally. The handshake backend remains
// operator-owned and is never chosen by the peer.
type SnellShadowTLSPreviewOptions struct {
	Password string `json:"password"`
	HandshakePort uint16 `json:"handshake_port"`
	HandshakeServer string `json:"handshake_server,omitempty"`
	NetworkMode bool `json:"network_mode,omitempty"`
}
