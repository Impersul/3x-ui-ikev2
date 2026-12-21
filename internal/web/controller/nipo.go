package controller

import (
	"strconv"

	"github.com/mhsanaei/3x-ui/v3/internal/nipo"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"

	"github.com/gin-gonic/gin"
)

// NipoController serves the NipoVPN API under /panel/api/nipo.
// Pairing codes, tokens and agent exports are secrets: only the
// explicit pairing/import/export endpoints return them, no-store,
// never logged.
type NipoController struct {
	svc *service.NipoService
}

func NewNipoController(g *gin.RouterGroup) *NipoController {
	a := &NipoController{svc: service.NewNipoService()}
	g.GET("/list", a.list)
	g.GET("/env", a.env)
	g.GET("/logs/:id", a.logs)
	g.GET("/pairing/:id", a.pairing)
	g.POST("/add", a.add)
	g.POST("/update/:id", a.update)
	g.POST("/del/:id", a.del)
	g.POST("/service/:id/:action", a.serviceAction)
	g.POST("/import", a.importPreview)
	g.POST("/export/:id", a.exportAgent)
	g.POST("/test/:id", a.test)
	// Entry fixed forwards live in this process; restore after restart.
	go a.svc.Reconcile()
	return a
}

func (a *NipoController) toast(c *gin.Context, key string) string {
	return I18nWeb(c, "pages.nipo.toasts."+key)
}

func (a *NipoController) list(c *gin.Context) {
	views, err := a.svc.List(c.Request.Context())
	if err != nil {
		jsonMsg(c, a.toast(c, "list"), err)
		return
	}
	jsonObj(c, views, nil)
}

func (a *NipoController) env(c *gin.Context) {
	jsonObj(c, a.svc.Env(), nil)
}

type nipoRequest struct {
	Spec   *nipo.Spec   `json:"spec"`
	Secret *nipo.Secret `json:"secret,omitempty"`
}

func (a *NipoController) add(c *gin.Context) {
	var req nipoRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.Spec == nil {
		jsonMsg(c, a.toast(c, "add"), err)
		return
	}
	view, err := a.svc.Create(c.Request.Context(), req.Spec, req.Secret)
	if err != nil {
		jsonMsg(c, a.toast(c, "add"), err)
		return
	}
	jsonMsgObj(c, a.toast(c, "add"), view, nil)
}

func (a *NipoController) update(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "update"), err)
		return
	}
	var req nipoRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.Spec == nil {
		jsonMsg(c, a.toast(c, "update"), err)
		return
	}
	view, err := a.svc.Update(c.Request.Context(), id, req.Spec, req.Secret)
	if err != nil {
		jsonMsg(c, a.toast(c, "update"), err)
		return
	}
	jsonMsgObj(c, a.toast(c, "update"), view, nil)
}

func (a *NipoController) del(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "delete"), err)
		return
	}
	if err := a.svc.Delete(c.Request.Context(), id); err != nil {
		jsonMsg(c, a.toast(c, "delete"), err)
		return
	}
	jsonMsg(c, a.toast(c, "delete"), nil)
}

func (a *NipoController) serviceAction(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "service"), err)
		return
	}
	if err := a.svc.ServiceAction(c.Request.Context(), id, c.Param("action")); err != nil {
		jsonMsg(c, a.toast(c, "service"), err)
		return
	}
	jsonMsg(c, a.toast(c, "service"), nil)
}

func (a *NipoController) logs(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "logs"), err)
		return
	}
	logs, err := a.svc.Logs(c.Request.Context(), id)
	if err != nil {
		jsonMsg(c, a.toast(c, "logs"), err)
		return
	}
	jsonObj(c, logs, nil)
}

func (a *NipoController) pairing(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "pairing"), err)
		return
	}
	code, err := a.svc.PairingCode(id, c.Query("user"))
	if err != nil {
		jsonMsg(c, a.toast(c, "pairing"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, code, nil)
}

func (a *NipoController) importPreview(c *gin.Context) {
	var req struct {
		Code string `json:"code"`
		Name string `json:"name,omitempty"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, a.toast(c, "import"), err)
		return
	}
	spec, sec, err := a.svc.ImportPreview(req.Code, req.Name)
	if err != nil {
		jsonMsg(c, a.toast(c, "import"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, map[string]any{"spec": spec, "secret": sec}, nil)
}

// exportAgent returns PC config.yaml + Android nipovpn:// link.
func (a *NipoController) exportAgent(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "export"), err)
		return
	}
	var req struct {
		User      string `json:"user,omitempty"`
		AgentPort int    `json:"agentPort,omitempty"`
	}
	_ = c.ShouldBindJSON(&req)
	export, err := a.svc.ExportAgent(c.Request.Context(), id, req.User, req.AgentPort)
	if err != nil {
		jsonMsg(c, a.toast(c, "export"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, export, nil)
}

func (a *NipoController) test(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "test"), err)
		return
	}
	result, err := a.svc.Test(c.Request.Context(), id)
	if err != nil {
		jsonMsg(c, a.toast(c, "test"), err)
		return
	}
	jsonMsgObj(c, a.toast(c, "test"), result, nil)
}
