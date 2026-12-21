package model

// NipoProfile is one NipoVPN sidecar profile managed by the panel.
// Spec holds the panel-side definition as JSON; Secret holds user
// tokens and is never returned by list APIs.
type NipoProfile struct {
	Id        int    `json:"id" gorm:"primaryKey;autoIncrement"`
	Name      string `json:"name" gorm:"uniqueIndex;not null"`
	Spec      string `json:"spec" gorm:"type:text;not null"`
	Secret    string `json:"-" gorm:"column:secret;type:text;not null"`
	Enabled   bool   `json:"enabled"`
	CreatedAt int64  `json:"createdAt" gorm:"column:created_at"`
	UpdatedAt int64  `json:"updatedAt" gorm:"column:updated_at"`
}

func (NipoProfile) TableName() string { return "nipo_profiles" }
