package controller

import (
	"strconv"

	"github.com/mhsanaei/3x-ui/v3/internal/exttunnel"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"

	"github.com/gin-gonic/gin"
)

// ExtTunnelController serves WatTunnel/Rakhsh APIs. Pairing codes
// and secrets only via explicit pairing/import, no-store.
type ExtTunnelController struct {
	kind string
	svc  *service.ExtTunnelService
}

func NewExtTunnelController(g *gin.RouterGroup, kind string) *ExtTunnelController {
	a := &ExtTunnelController{kind: kind, svc: service.NewExtTunnelService()}
	g.GET("/list", a.list)
	g.GET("/env", a.env)
	g.GET("/logs/:id", a.logs)
	g.GET("/pairing/:id", a.pairing)
	g.POST("/add", a.add)
	g.POST("/update/:id", a.update)
	g.POST("/del/:id", a.del)
	g.POST("/service/:id/:action", a.serviceAction)
	g.POST("/import", a.importPreview)
	g.POST("/test/:id", a.test)
	return a
}

func (a *ExtTunnelController) toast(c *gin.Context, key string) string {
	return I18nWeb(c, "pages."+a.kind+".toasts."+key)
}

func (a *ExtTunnelController) list(c *gin.Context) {
	views, err := a.svc.List(c.Request.Context(), a.kind)
	if err != nil {
		jsonMsg(c, a.toast(c, "list"), err)
		return
	}
	jsonObj(c, views, nil)
}

func (a *ExtTunnelController) env(c *gin.Context) {
	jsonObj(c, a.svc.Env(c.Request.Context(), a.kind), nil)
}

type extRequest struct {
	Spec   *exttunnel.Spec   `json:"spec"`
	Secret *exttunnel.Secret `json:"secret,omitempty"`
}

func (a *ExtTunnelController) add(c *gin.Context) {
	var req extRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.Spec == nil {
		jsonMsg(c, a.toast(c, "add"), err)
		return
	}
	req.Spec.Kind = a.kind
	view, err := a.svc.Create(c.Request.Context(), req.Spec, req.Secret)
	if err != nil {
		jsonMsg(c, a.toast(c, "add"), err)
		return
	}
	jsonMsgObj(c, a.toast(c, "add"), view, nil)
}

func (a *ExtTunnelController) update(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "update"), err)
		return
	}
	var req extRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.Spec == nil {
		jsonMsg(c, a.toast(c, "update"), err)
		return
	}
	view, err := a.svc.Update(c.Request.Context(), a.kind, id, req.Spec, req.Secret)
	if err != nil {
		jsonMsg(c, a.toast(c, "update"), err)
		return
	}
	jsonMsgObj(c, a.toast(c, "update"), view, nil)
}

func (a *ExtTunnelController) del(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "delete"), err)
		return
	}
	if err := a.svc.Delete(c.Request.Context(), a.kind, id); err != nil {
		jsonMsg(c, a.toast(c, "delete"), err)
		return
	}
	jsonMsg(c, a.toast(c, "delete"), nil)
}

func (a *ExtTunnelController) serviceAction(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "service"), err)
		return
	}
	if err := a.svc.ServiceAction(c.Request.Context(), a.kind, id, c.Param("action")); err != nil {
		jsonMsg(c, a.toast(c, "service"), err)
		return
	}
	jsonMsg(c, a.toast(c, "service"), nil)
}

func (a *ExtTunnelController) logs(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "logs"), err)
		return
	}
	logs, err := a.svc.Logs(c.Request.Context(), a.kind, id)
	if err != nil {
		jsonMsg(c, a.toast(c, "logs"), err)
		return
	}
	jsonObj(c, logs, nil)
}

func (a *ExtTunnelController) pairing(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "pairing"), err)
		return
	}
	code, err := a.svc.PairingCode(a.kind, id)
	if err != nil {
		jsonMsg(c, a.toast(c, "pairing"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, code, nil)
}

func (a *ExtTunnelController) importPreview(c *gin.Context) {
	var req struct {
		Code string `json:"code"`
		Name string `json:"name,omitempty"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, a.toast(c, "import"), err)
		return
	}
	spec, sec, err := a.svc.ImportPreview(a.kind, req.Code, req.Name)
	if err != nil {
		jsonMsg(c, a.toast(c, "import"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, map[string]any{"spec": spec, "secret": sec}, nil)
}

func (a *ExtTunnelController) test(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "test"), err)
		return
	}
	result, err := a.svc.Test(c.Request.Context(), a.kind, id)
	if err != nil {
		jsonMsg(c, a.toast(c, "test"), err)
		return
	}
	jsonMsgObj(c, a.toast(c, "test"), result, nil)
}
