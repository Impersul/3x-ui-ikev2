package model

// XdriveProfile is one XDRIVE (VLESS over Google Drive) tunnel
// profile. Spec JSON holds definition + provisioned inbound IDs;
// Secret holds an AES-GCM encrypted blob (uuid, encryption pair,
// Google credentials) and is never returned by list APIs.
type XdriveProfile struct {
	Id        int    `json:"id" gorm:"primaryKey;autoIncrement"`
	Name      string `json:"name" gorm:"uniqueIndex;not null"`
	Spec      string `json:"spec" gorm:"type:text;not null"`
	Secret    string `json:"-" gorm:"column:secret;type:text;not null"`
	Enabled   bool   `json:"enabled"`
	CreatedAt int64  `json:"createdAt" gorm:"column:created_at"`
	UpdatedAt int64  `json:"updatedAt" gorm:"column:updated_at"`
}

func (XdriveProfile) TableName() string { return "xdrive_profiles" }
