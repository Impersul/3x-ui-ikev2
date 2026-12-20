package model

// ExtTunnelProfile is one WatTunnel/Rakhsh sidecar profile.
// Spec JSON holds panel definition; Secret JSON holds keys and is
// never returned by list APIs.
type ExtTunnelProfile struct {
	Id        int    `json:"id" gorm:"primaryKey;autoIncrement"`
	Kind      string `json:"kind" gorm:"uniqueIndex:idx_ext_kind_name,priority:1;not null"`
	Name      string `json:"name" gorm:"uniqueIndex:idx_ext_kind_name,priority:2;not null"`
	Spec      string `json:"spec" gorm:"type:text;not null"`
	Secret    string `json:"-" gorm:"column:secret;type:text;not null"`
	Enabled   bool   `json:"enabled"`
	CreatedAt int64  `json:"createdAt" gorm:"column:created_at"`
	UpdatedAt int64  `json:"updatedAt" gorm:"column:updated_at"`
}

func (ExtTunnelProfile) TableName() string { return "ext_tunnel_profiles" }
