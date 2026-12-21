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

// ikev2DownloadName sanitizes a client email into a safe download filename
// base (no path separators, quotes, or header-breaking characters).
func ikev2DownloadName(email string) string {
	name := ikev2FilenameClean.ReplaceAllString(strings.TrimSpace(email), "-")
	name = strings.Trim(name, "-.")
	if name == "" {
		name = "ikev2-client"
	}
	return name
}

// ikev2Download serves one per-client IKEv2 file. The .mobileconfig, .sswan,
// .rsc and .ps1 files embed the client password, so none of them is ever cached.
// These routes live in the same authenticated panel API group as the
// original .mobileconfig download.
func (a *InboundController) ikev2Download(c *gin.Context, ext, contentType string,
	render func(id int, email string) ([]byte, int, error),
) {
	c.Header("Cache-Control", "no-store")
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		pureJsonMsg(c, http.StatusBadRequest, false, "ikev2: invalid inbound id")
		return
	}
	email := c.Param("email")
	body, status, err := render(id, email)
	if err != nil {
		if status == 0 {
			status = http.StatusInternalServerError
		}
		pureJsonMsg(c, status, false, err.Error())
		return
	}
	c.Header("Content-Disposition",
		`attachment; filename="`+ikev2DownloadName(email)+ext+`"`)
	c.Data(http.StatusOK, contentType, body)
}

// getIkev2Profile downloads one client's native iOS .mobileconfig profile.
func (a *InboundController) getIkev2Profile(c *gin.Context) {
	a.ikev2Download(c, ".mobileconfig", "application/x-apple-aspen-config",
		a.inboundService.Ikev2Profile)
}

// getIkev2AndroidProfile downloads one client's strongSwan Android .sswan
// profile (JSON with embedded CA and cleartext password).
func (a *InboundController) getIkev2AndroidProfile(c *gin.Context) {
	a.ikev2Download(c, ".sswan", "application/vnd.strongswan.profile",
		a.inboundService.Ikev2AndroidProfile)
}

// getIkev2Mikrotik downloads one client's MikroTik RouterOS .rsc script
// (cleartext password inside; CA certificate is a separate download).
func (a *InboundController) getIkev2Mikrotik(c *gin.Context) {
	a.ikev2Download(c, ".rsc", "text/plain; charset=utf-8",
		a.inboundService.Ikev2MikrotikScript)
}

// getIkev2Windows downloads one client's Windows built-in IKEv2 setup
// script (.ps1, embedded CA + cleartext password; run as Administrator,
// delete after running).
func (a *InboundController) getIkev2Windows(c *gin.Context) {
	a.ikev2Download(c, "-windows-ikev2.ps1", "text/plain; charset=utf-8",
		a.inboundService.Ikev2WindowsScript)
}

// getIkev2CA downloads the panel CA certificate as ikev2-ca.crt (PEM) for
// manual import on Android native VPN, MikroTik, or Windows.
func (a *InboundController) getIkev2CA(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		pureJsonMsg(c, http.StatusBadRequest, false, "ikev2: invalid inbound id")
		return
	}
	body, status, err := a.inboundService.Ikev2CACert(id)
	if err != nil {
		if status == 0 {
			status = http.StatusInternalServerError
		}
		pureJsonMsg(c, status, false, err.Error())
		return
	}
	c.Header("Content-Disposition", `attachment; filename="ikev2-ca.crt"`)
	c.Data(http.StatusOK, "application/x-x509-ca-cert", body)
}
