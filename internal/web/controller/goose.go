package controller

import (
	"strconv"

	"github.com/mhsanaei/3x-ui/v3/internal/goose"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"

	"github.com/gin-gonic/gin"
)

// GooseController serves the GooseRelay backup-carrier API under
// /panel/api/goose. Pairing codes and keys are secrets: only the
// explicit pairing/import endpoints return them, never logged.
type GooseController struct {
	gooseService *service.GooseService
}

func NewGooseController(g *gin.RouterGroup) *GooseController {
	a := &GooseController{gooseService: service.NewGooseService()}
	a.initRouter(g)
	// Entry fixed forwards live in this process; restore after restart.
	go a.gooseService.Reconcile()
	return a
}

func (a *GooseController) initRouter(g *gin.RouterGroup) {
	g.GET("/list", a.list)
	g.GET("/env", a.env)
	g.GET("/logs/:id", a.logs)
	g.GET("/pairing/:id", a.pairing)
	g.GET("/appsScript/:id", a.appsScript)

	g.POST("/add", a.add)
	g.POST("/update/:id", a.update)
	g.POST("/del/:id", a.del)
	g.POST("/service/:id/:action", a.serviceAction)
	g.POST("/import", a.importPreview)
	g.POST("/pcConfig/:id", a.pcConfig)
	g.POST("/test/:id", a.test)
}

type gooseRequest struct {
	Spec *goose.Spec `json:"spec"`
	Key  string      `json:"key,omitempty"`
}

func (a *GooseController) list(c *gin.Context) {
	views, err := a.gooseService.List(c.Request.Context())
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.list"), err)
		return
	}
	jsonObj(c, views, nil)
}

func (a *GooseController) env(c *gin.Context) {
	jsonObj(c, a.gooseService.Env(c.Request.Context()), nil)
}

func (a *GooseController) add(c *gin.Context) {
	var req gooseRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.Spec == nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.add"), err)
		return
	}
	view, err := a.gooseService.Create(c.Request.Context(), req.Spec, req.Key)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.add"), err)
		return
	}
	jsonMsgObj(c, I18nWeb(c, "pages.goose.toasts.add"), view, nil)
}

func (a *GooseController) update(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.update"), err)
		return
	}
	var req gooseRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.Spec == nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.update"), err)
		return
	}
	view, err := a.gooseService.Update(c.Request.Context(), id, req.Spec, req.Key)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.update"), err)
		return
	}
	jsonMsgObj(c, I18nWeb(c, "pages.goose.toasts.update"), view, nil)
}

func (a *GooseController) del(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.delete"), err)
		return
	}
	if err := a.gooseService.Delete(c.Request.Context(), id); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.delete"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.goose.toasts.delete"), nil)
}

func (a *GooseController) serviceAction(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.service"), err)
		return
	}
	if err := a.gooseService.ServiceAction(c.Request.Context(), id, c.Param("action")); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.service"), err)
		return
	}
	jsonMsg(c, I18nWeb(c, "pages.goose.toasts.service"), nil)
}

func (a *GooseController) logs(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.logs"), err)
		return
	}
	logs, err := a.gooseService.Logs(c.Request.Context(), id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.logs"), err)
		return
	}
	jsonObj(c, logs, nil)
}

// pairing returns the goose1- code; the response is a secret.
func (a *GooseController) pairing(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.pairing"), err)
		return
	}
	code, err := a.gooseService.PairingCode(id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.pairing"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, code, nil)
}

func (a *GooseController) appsScript(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.appsScript"), err)
		return
	}
	code, err := a.gooseService.AppsScript(id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.appsScript"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, code, nil)
}

func (a *GooseController) importPreview(c *gin.Context) {
	var req struct {
		Code string `json:"code"`
		Name string `json:"name,omitempty"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.import"), err)
		return
	}
	spec, key, err := a.gooseService.ImportPreview(req.Code, req.Name)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.import"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, map[string]any{"spec": spec, "key": key}, nil)
}

// pcConfig exports a ready PC client_config.json. Secret response:
// explicit admin action only, no-store, never logged.
func (a *GooseController) pcConfig(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.pcConfig"), err)
		return
	}
	var req struct {
		SocksPort   int                `json:"socksPort,omitempty"`
		Deployments []goose.Deployment `json:"deployments,omitempty"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.pcConfig"), err)
		return
	}
	export, err := a.gooseService.PCClientConfig(id, req.SocksPort, req.Deployments)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.pcConfig"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, export, nil)
}

func (a *GooseController) test(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.test"), err)
		return
	}
	result, err := a.gooseService.Test(c.Request.Context(), id)
	if err != nil {
		jsonMsg(c, I18nWeb(c, "pages.goose.toasts.test"), err)
		return
	}
	jsonMsgObj(c, I18nWeb(c, "pages.goose.toasts.test"), result, nil)
}
