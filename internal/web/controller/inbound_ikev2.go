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

var ikev2FilenameClean = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// getIkev2Status reports strongSwan installation/service/session state.
func (a *InboundController) getIkev2Status(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	jsonObj(c, a.inboundService.Ikev2Status(ctx), nil)
}

// ikev2Service runs start|stop|restart|reload on the strongSwan service.
func (a *InboundController) ikev2Service(c *gin.Context) {
	action := c.Param("action")
	switch action {
	case "start", "stop", "restart", "reload":
	default:
		pureJsonMsg(c, http.StatusBadRequest, false, "ikev2: unknown service action")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 60*time.Second)
	defer cancel()
	err := a.inboundService.Ikev2Service(ctx, action)
	jsonMsg(c, "ikev2 service "+action, err)
}

// getIkev2Profile downloads one client's native iOS .mobileconfig profile.
// The file embeds the client password, so it is never cached.
func (a *InboundController) getIkev2Profile(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		pureJsonMsg(c, http.StatusBadRequest, false, "ikev2: invalid inbound id")
		return
	}
	email := c.Param("email")
	profile, status, err := a.inboundService.Ikev2Profile(id, email)
	if err != nil {
		if status == 0 {
			status = http.StatusInternalServerError
		}
		pureJsonMsg(c, status, false, err.Error())
		return
	}
	name := ikev2FilenameClean.ReplaceAllString(strings.TrimSpace(email), "-")
	name = strings.Trim(name, "-.")
	if name == "" {
		name = "ikev2-client"
	}
	c.Header("Content-Disposition", `attachment; filename="`+name+`.mobileconfig"`)
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "application/x-apple-aspen-config", profile)
}
