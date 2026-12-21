package model

// VlessReverseProfile is one VLESS Reverse 3x-ui tunnel profile.
// Spec JSON holds definition + provisioned inbound IDs; Secret JSON
// holds UUIDs and is never returned by list APIs.
type VlessReverseProfile struct {
	Id        int    `json:"id" gorm:"primaryKey;autoIncrement"`
	Name      string `json:"name" gorm:"uniqueIndex;not null"`
	Spec      string `json:"spec" gorm:"type:text;not null"`
	Secret    string `json:"-" gorm:"column:secret;type:text;not null"`
	Enabled   bool   `json:"enabled"`
	CreatedAt int64  `json:"createdAt" gorm:"column:created_at"`
	UpdatedAt int64  `json:"updatedAt" gorm:"column:updated_at"`
}

func (VlessReverseProfile) TableName() string { return "vless_reverse_profiles" }
