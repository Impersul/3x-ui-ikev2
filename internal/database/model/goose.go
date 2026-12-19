package model

// GooseProfile is one GooseRelay profile managed by the panel.
// Spec holds the panel-side definition as JSON (deployments included,
// they are needed to rewrite the client config); Key is the shared
// tunnel secret and is never returned by list APIs.
type GooseProfile struct {
	Id        int    `json:"id" gorm:"primaryKey;autoIncrement"`
	Name      string `json:"name" gorm:"uniqueIndex;not null"`
	Spec      string `json:"spec" gorm:"type:text;not null"`
	Key       string `json:"-" gorm:"column:tunnel_key;not null"`
	Enabled   bool   `json:"enabled"`
	CreatedAt int64  `json:"createdAt" gorm:"column:created_at"`
	UpdatedAt int64  `json:"updatedAt" gorm:"column:updated_at"`
}

func (GooseProfile) TableName() string { return "goose_profiles" }
