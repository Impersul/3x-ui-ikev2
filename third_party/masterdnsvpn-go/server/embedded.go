// Package server embeds isolated MasterDnsVPN accounts without binding ports,
// reading key files, logging credentials or changing system configuration.
package server

import "masterdnsvpn-go/internal/udpserver"

type Config = udpserver.EmbeddedConfig
type Server = udpserver.Embedded

var New = udpserver.NewEmbedded
