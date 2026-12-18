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

var dnstunnelFilenameClean = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// getDnstunnelStatus reports Soar listener/client state.
//
//	@Summary		Get Soar service status
//	@Tags			Inbounds
//	@Produce		json
//	@Success		200	{object}	map[string]any
//	@Router			/panel/api/inbounds/dnstunnelStatus [get]
func (a *InboundController) getDnstunnelStatus(c *gin.Context) {
	jsonObj(c, a.inboundService.DnstunnelStatus(), nil)
}

// dnstunnelService runs start|stop|restart|reload on the Soar listener.
//
//	@Summary		Control the Soar service
//	@Tags			Inbounds
//	@Produce		json
//	@Param			action	path		string	true	"start|stop|restart|reload"
//	@Success		200		{object}	map[string]any
//	@Router			/panel/api/inbounds/dnstunnelService/{action} [post]
func (a *InboundController) dnstunnelService(c *gin.Context) {
	action := c.Param("action")
	switch action {
	case "start", "stop", "restart", "reload":
	default:
		pureJsonMsg(c, http.StatusBadRequest, false, "dnstunnel: unknown service action")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 60*time.Second)
	defer cancel()
	err := a.inboundService.DnstunnelService(ctx, action)
	jsonMsg(c, "soar service "+action, err)
}

// getDnstunnelProfile downloads one client's profile link for one engine as a text file.
// The body is exactly the link (no trailing newline) so the frontend
// can also fetch it as the QR/link string. It is a bearer credential,
// so it is never cached.
//
//	@Summary		Download a client's Soar profile link
//	@Tags			Inbounds
//	@Produce		text/plain
//	@Param			id		path	int		true	"Inbound ID"
//	@Param			email	path	string	true	"Client email"
//	@Success		200		{file}	file
//	@Router			/panel/api/inbounds/dnstunnelProfile/{id}/{email}/{engine} [get]
func (a *InboundController) getDnstunnelProfile(c *gin.Context) {
	id, email, ok := dnstunnelProfileParams(c)
	if !ok {
		return
	}
	link, status, err := a.inboundService.DnstunnelProfile(id, email, c.Param("engine"))
	if err != nil {
		if status == 0 {
			status = http.StatusInternalServerError
		}
		pureJsonMsg(c, status, false, err.Error())
		return
	}
	name := dnstunnelFilenameClean.ReplaceAllString(strings.TrimSpace(email), "-") + "." + c.Param("engine")
	name = strings.Trim(name, "-.")
	if name == "" {
		name = "soar-client"
	}
	c.Header("Content-Disposition", `attachment; filename="`+name+`.dnstunnel.txt"`)
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "text/plain; charset=utf-8", []byte(link))
}

// dnstunnelRotate revokes one client's profile (new zone+key) and returns
// the replacement link as the JSON message object.
//
//	@Summary		Rotate a client's Soar profile
//	@Tags			Inbounds
//	@Produce		json
//	@Param			id		path	int		true	"Inbound ID"
//	@Param			email	path	string	true	"Client email"
//	@Success		200		{object}	map[string]any
//	@Router			/panel/api/inbounds/dnstunnelRotate/{id}/{email} [post]
func (a *InboundController) dnstunnelRotate(c *gin.Context) {
	id, email, ok := dnstunnelProfileParams(c)
	if !ok {
		return
	}
	links, status, err := a.inboundService.DnstunnelRotate(id, email)
	if err != nil {
		if status == 0 {
			status = http.StatusInternalServerError
		}
		pureJsonMsg(c, status, false, err.Error())
		return
	}
	jsonObj(c, map[string]any{"links": links}, nil)
}

func dnstunnelProfileParams(c *gin.Context) (int, string, bool) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		pureJsonMsg(c, http.StatusBadRequest, false, "dnstunnel: invalid inbound id")
		return 0, "", false
	}
	return id, c.Param("email"), true
}
