package controller

import (
	"strconv"

	"github.com/mhsanaei/3x-ui/v3/internal/vlessreverse"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"

	"github.com/gin-gonic/gin"
)

// VlessReverseController serves VLESS Reverse 3x-ui APIs. Pairing
// codes, secrets and client links only via explicit endpoints, no-store.
type VlessReverseController struct {
	svc *service.VlessReverseService
}

func NewVlessReverseController(g *gin.RouterGroup) *VlessReverseController {
	a := &VlessReverseController{svc: service.NewVlessReverseService()}
	g.GET("/list", a.list)
	g.GET("/env", a.env)
	g.GET("/logs/:id", a.logs)
	g.GET("/pairing/:id", a.pairing)
	g.GET("/clientLink/:id", a.clientLink)
	g.POST("/add", a.add)
	g.POST("/update/:id", a.update)
	g.POST("/del/:id", a.del)
	g.POST("/service/:id/:action", a.serviceAction)
	g.POST("/import", a.importPreview)
	g.POST("/test/:id", a.test)
	go a.svc.Reconcile()
	return a
}

func (a *VlessReverseController) toast(c *gin.Context, key string) string {
	return I18nWeb(c, "pages.vlessReverse.toasts."+key)
}

func (a *VlessReverseController) list(c *gin.Context) {
	views, err := a.svc.List()
	if err != nil {
		jsonMsg(c, a.toast(c, "list"), err)
		return
	}
	jsonObj(c, views, nil)
}

func (a *VlessReverseController) env(c *gin.Context) {
	jsonObj(c, a.svc.Env(), nil)
}

type vlessReverseRequest struct {
	Spec   *vlessreverse.Spec   `json:"spec"`
	Secret *vlessreverse.Secret `json:"secret,omitempty"`
}

func (a *VlessReverseController) add(c *gin.Context) {
	var req vlessReverseRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.Spec == nil {
		jsonMsg(c, a.toast(c, "add"), err)
		return
	}
	view, err := a.svc.Create(req.Spec, req.Secret)
	if err != nil {
		jsonMsg(c, a.toast(c, "add"), err)
		return
	}
	jsonObj(c, view, nil)
}

func (a *VlessReverseController) update(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "update"), err)
		return
	}
	var req vlessReverseRequest
	if err := c.ShouldBindJSON(&req); err != nil || req.Spec == nil {
		jsonMsg(c, a.toast(c, "update"), err)
		return
	}
	view, err := a.svc.Update(id, req.Spec, req.Secret)
	if err != nil {
		jsonMsg(c, a.toast(c, "update"), err)
		return
	}
	jsonObj(c, view, nil)
}

func (a *VlessReverseController) del(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "delete"), err)
		return
	}
	if err := a.svc.Delete(id); err != nil {
		jsonMsg(c, a.toast(c, "delete"), err)
		return
	}
	jsonMsg(c, a.toast(c, "delete"), nil)
}

func (a *VlessReverseController) serviceAction(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "service"), err)
		return
	}
	if err := a.svc.ServiceAction(id, c.Param("action")); err != nil {
		jsonMsg(c, a.toast(c, "service"), err)
		return
	}
	jsonMsg(c, a.toast(c, "service"), nil)
}

func (a *VlessReverseController) logs(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "logs"), err)
		return
	}
	logs, err := a.svc.Logs(id)
	if err != nil {
		jsonMsg(c, a.toast(c, "logs"), err)
		return
	}
	jsonObj(c, logs, nil)
}

func (a *VlessReverseController) pairing(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "pairing"), err)
		return
	}
	code, err := a.svc.PairingCode(id)
	if err != nil {
		jsonMsg(c, a.toast(c, "pairing"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, code, nil)
}

func (a *VlessReverseController) clientLink(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "pairing"), err)
		return
	}
	link, err := a.svc.ClientLink(id)
	if err != nil {
		jsonMsg(c, a.toast(c, "pairing"), err)
		return
	}
	c.Header("Cache-Control", "no-store")
	jsonObj(c, link, nil)
}

func (a *VlessReverseController) importPreview(c *gin.Context) {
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

func (a *VlessReverseController) test(c *gin.Context) {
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
