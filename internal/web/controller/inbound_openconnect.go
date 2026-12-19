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

var openconnectFilenameClean = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// getOpenconnectStatus reports OpenConnect installation/service/session state.
//
//	@Summary		Get OpenConnect service status
//	@Tags			Inbounds
//	@Produce		json
//	@Success		200	{object}	map[string]any
//	@Router			/panel/api/inbounds/openconnectStatus [get]
func (a *InboundController) getOpenconnectStatus(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	jsonObj(c, a.inboundService.OpenconnectStatus(ctx), nil)
}

// openconnectService runs start|stop|restart|reload on the OpenConnect service.
//
//	@Summary		Control the OpenConnect service
//	@Tags			Inbounds
//	@Produce		json
//	@Param			action	path		string	true	"start|stop|restart|reload"
//	@Success		200		{object}	map[string]any
//	@Router			/panel/api/inbounds/openconnectService/{action} [post]
func (a *InboundController) openconnectService(c *gin.Context) {
	action := c.Param("action")
	switch action {
	case "start", "stop", "restart", "reload":
	default:
		pureJsonMsg(c, http.StatusBadRequest, false, "openconnect: unknown service action")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 60*time.Second)
	defer cancel()
	err := a.inboundService.OpenconnectService(ctx, action)
	jsonMsg(c, "openconnect service "+action, err)
}

// getOpenconnectProfile downloads one client's .txt instructions.
// The file embeds the client password, so it is never cached.
//
//	@Summary		Download a client's OpenConnect profile
//	@Tags			Inbounds
//	@Produce		text/plain
//	@Param			id		path	int		true	"Inbound ID"
//	@Param			email	path	string	true	"Client email"
//	@Success		200		{file}	file
//	@Router			/panel/api/inbounds/openconnectProfile/{id}/{email} [get]
func (a *InboundController) getOpenconnectProfile(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		pureJsonMsg(c, http.StatusBadRequest, false, "openconnect: invalid inbound id")
		return
	}
	email := c.Param("email")
	profile, status, err := a.inboundService.OpenconnectProfile(id, email)
	if err != nil {
		if status == 0 {
			status = http.StatusInternalServerError
		}
		pureJsonMsg(c, status, false, err.Error())
		return
	}
	name := openconnectFilenameClean.ReplaceAllString(strings.TrimSpace(email), "-")
	name = strings.Trim(name, "-.")
	if name == "" {
		name = "openconnect-client"
	}
	c.Header("Content-Disposition", `attachment; filename="`+name+`.txt"`)
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "text/plain; charset=utf-8", profile)
}

// getOpenconnectLogs returns recent ocserv journal lines, redacted.
//
//	@Summary		Get OpenConnect service logs
//	@Tags			Inbounds
//	@Produce		json
//	@Success		200	{object}	map[string]any
//	@Router			/panel/api/inbounds/openconnectLogs [get]
func (a *InboundController) getOpenconnectLogs(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	logs, err := a.inboundService.OpenconnectLogs(ctx)
	jsonObj(c, logs, err)
}
