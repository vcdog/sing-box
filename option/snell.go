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
}

type SnellUser struct {
	Name string `json:"name"`
	PSK string `json:"psk"`
	UserKey string `json:"userkey,omitempty"`
}
