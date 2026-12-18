package controller

import (
	"strconv"

	"github.com/mhsanaei/3x-ui/v3/internal/eztunnel"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"

	"github.com/gin-gonic/gin"
)

// TunnelController serves the EZTunnel Tunnels page API under
// /panel/api/tunnels. Pairing codes and keys are secrets: they
// are only returned by the explicit pairing/import endpoints and
// are never logged.
type TunnelController struct {
	tunnelService *service.EzTunnelService
}

func NewTunnelController(g *gin.RouterGroup) *TunnelController {
	a := &TunnelController{tunnelService: service.NewEzTunnelService()}
	a.initRouter(g)
	return a
}

func (a *TunnelController) initRouter(g *gin.RouterGroup) {
	g.GET("/list", a.list)
	g.GET("/env", a.env)
	g.GET("/logs/:id", a.logs)
	g.GET("/pairing/:id", a.pairing)
	g.GET("/check", a.checkState)

	g.POST("/add", a.add)
	g.POST("/update/:id", a.update)
	g.POST("/del/:id", a.del)
	g.POST("/service/:id/:action", a.serviceAction)
	g.POST("/import", a.importPreview)
	g.POST("/check/start", a.checkStart)
	g.POST("/check/stop", a.checkStop)
}

type tunnelRequest struct {
	Spec *eztunnel.Spec `json:"spec"`
	Key  string         `json:"key,omitempty"`
}

func (a *TunnelController) list(c *gin.Context) {
	views, err := a.tunnelService.List(c.Request.Context())
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.list"), err)
		return
	}
	jsonObj(c, views, nil)
}

func (a *TunnelController) env(c *gin.Context) {
	jsonObj(c, a.tunnelService.Env(c.Request.Context()), nil)
}

func (a *TunnelController) add(c *gin.Context) {
	var req tunnelRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.Spec == nil {
		jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.add"), err)
		return
	}
	view, err := a.tunnelService.Create(c.Request.Context(), req.Spec, req.Key)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.add"), err)
		return
	}
	jsonMsgObj(c, I18nWeb(c, "pages.tunnels.toasts.add"), view, nil)
}

func (a *TunnelController) update(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.update"), err)
		return
	}
	var req tunnelRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.Spec == nil {
		jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.update"), err)
		return
	}
	view, err := a.tunnelService.Update(c.Request.Context(), id, req.Spec, req.Key)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.update"), err)
		return
	}
	jsonMsgObj(c, I18nWeb(c, "pages.tunnels.toasts.update"), view, nil)
}

func (a *TunnelController) del(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.delete"), err)
		return
	}
	if err := a.tunnelService.Delete(c.Request.Context(), id); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.delete"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.delete"), nil)
}

func (a *TunnelController) serviceAction(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.service"), err)
		return
	}
	if err := a.tunnelService.ServiceAction(c.Request.Context(), id, c.Param("action")); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.service"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.service"), nil)
}

func (a *TunnelController) logs(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.logs"), err)
		return
	}
	logs, err := a.tunnelService.Logs(c.Request.Context(), id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.logs"), err)
		return
	}
	jsonObj(c, logs, nil)
}

// pairing returns the ezt1- code; the response is a secret.
func (a *TunnelController) pairing(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.pairing"), err)
		return
	}
	code, err := a.tunnelService.PairingCode(id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.pairing"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, code, nil)
}

func (a *TunnelController) importPreview(c *gin.Context) {
	var req struct {
		Code string `json:"code"`
		Name string `json:"name,omitempty"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.import"), err)
		return
	}
	spec, key, err := a.tunnelService.ImportPreview(req.Code, req.Name)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.import"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, map[string]any{"spec": spec, "key": key}, nil)
}

func (a *TunnelController) checkState(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	jsonObj(c, a.tunnelService.CheckState(), nil)
}

func (a *TunnelController) checkStart(c *gin.Context) {
	var req eztunnel.CheckRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.check"), err)
		return
	}
	if err := a.tunnelService.CheckStart(req); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.check"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.check"), nil)
}

func (a *TunnelController) checkStop(c *gin.Context) {
	a.tunnelService.CheckStop()
	jsonMsg(c, I18nWeb(c, "pages.tunnels.toasts.check"), nil)
}
