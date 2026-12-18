package controller

import (
	"context"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

var openvpnFilenameClean = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// getOpenvpnStatus reports OpenVPN installation/service/session state.
//
//	@Summary		Get OpenVPN service status
//	@Tags			Inbounds
//	@Produce		json
//	@Success		200	{object}	map[string]any
//	@Router			/panel/api/inbounds/openvpnStatus [get]
func (a *InboundController) getOpenvpnStatus(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	jsonObj(c, a.inboundService.OpenvpnStatus(ctx), nil)
}

// openvpnService runs start|stop|restart|reload on the OpenVPN service.
//
//	@Summary		Control the OpenVPN service
//	@Tags			Inbounds
//	@Produce		json
//	@Param			action	path		string	true	"start|stop|restart|reload"
//	@Success		200		{object}	map[string]any
//	@Router			/panel/api/inbounds/openvpnService/{action} [post]
func (a *InboundController) openvpnService(c *gin.Context) {
	action := c.Param("action")
	switch action {
	case "start", "stop", "restart", "reload":
	default:
		pureJsonMsg(c, http.StatusBadRequest, false, "openvpn: unknown service action")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 60*time.Second)
	defer cancel()
	err := a.inboundService.OpenvpnService(ctx, action)
	jsonMsg(c, "openvpn service "+action, err)
}

// getOpenvpnProfile downloads one client's .ovpn profile.
// The file embeds the client password, so it is never cached.
//
//	@Summary		Download a client's OpenVPN profile
//	@Tags			Inbounds
//	@Produce		application/x-openvpn-profile
//	@Param			id		path	int		true	"Inbound ID"
//	@Param			email	path	string	true	"Client email"
//	@Success		200		{file}	file
//	@Router			/panel/api/inbounds/openvpnProfile/{id}/{email} [get]
func (a *InboundController) getOpenvpnProfile(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		pureJsonMsg(c, http.StatusBadRequest, false, "openvpn: invalid inbound id")
		return
	}
	email := c.Param("email")
	profile, status, err := a.inboundService.OpenvpnProfile(id, email)
	if err != nil {
		if status == 0 {
			status = http.StatusInternalServerError
		}
		pureJsonMsg(c, status, false, err.Error())
		return
	}
	name := openvpnFilenameClean.ReplaceAllString(strings.TrimSpace(email), "-")
	name = strings.Trim(name, "-.")
	if name == "" {
		name = "openvpn-client"
	}
	c.Header("Content-Disposition", `attachment; filename="`+name+`.ovpn"`)
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "application/x-openvpn-profile", profile)
}
