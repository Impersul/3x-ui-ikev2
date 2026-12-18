package model

// EzTunnel is one EZTunnel sidecar tunnel managed by the panel.
// Spec holds the panel-side definition as JSON (no key); Key is
// the shared tunnel secret and is never returned by list APIs.
type EzTunnel struct {
	Id        int    `json:"id" gorm:"primaryKey;autoIncrement"`
	Name      string `json:"name" gorm:"uniqueIndex;not null"`
	Spec      string `json:"spec" gorm:"type:text;not null"`
	Key       string `json:"-" gorm:"column:tunnel_key;not null"`
	Enabled   bool   `json:"enabled"`
	CreatedAt int64  `json:"createdAt" gorm:"column:created_at"`
	UpdatedAt int64  `json:"updatedAt" gorm:"column:updated_at"`
}

func (EzTunnel) TableName() string { return "ez_tunnels" }
