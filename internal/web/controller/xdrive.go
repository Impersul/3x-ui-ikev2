package controller

import (
	"strconv"

	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
	"github.com/mhsanaei/3x-ui/v3/internal/xdrive"

	"github.com/gin-gonic/gin"
)

// XdriveController serves XDRIVE (VLESS over Google Drive) APIs.
// Pairing codes, imported secrets, credential tests and PC configs
// only via explicit endpoints, no-store.
type XdriveController struct {
	svc *service.XdriveService
}

func NewXdriveController(g *gin.RouterGroup) *XdriveController {
	a := &XdriveController{svc: service.NewXdriveService()}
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
	g.POST("/testCredentials", a.testCredentials)
	g.POST("/pcConfig/:id", a.pcConfig)
	go a.svc.Reconcile()
	return a
}

func (a *XdriveController) toast(c *gin.Context, key string) string {
	return I18nWeb(c, "pages.xdrive.toasts."+key)
}

func (a *XdriveController) list(c *gin.Context) {
	views, err := a.svc.List()
	if err != nil {
		jsonMsg(c, a.toast(c, "list"), err)
		return
	}
	jsonObj(c, views, nil)
}

func (a *XdriveController) env(c *gin.Context) {
	jsonObj(c, a.svc.Env(), nil)
}

type xdriveRequest struct {
	Spec   *xdrive.Spec   `json:"spec"`
	Secret *xdrive.Secret `json:"secret,omitempty"`
}

func (a *XdriveController) add(c *gin.Context) {
	var req xdriveRequest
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

func (a *XdriveController) update(c *gin.Context) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "update"), err)
		return
	}
	var req xdriveRequest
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

func (a *XdriveController) del(c *gin.Context) {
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

func (a *XdriveController) serviceAction(c *gin.Context) {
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

func (a *XdriveController) logs(c *gin.Context) {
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

func (a *XdriveController) pairing(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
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
	jsonObj(c, code, nil)
}

func (a *XdriveController) importPreview(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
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
	jsonObj(c, map[string]any{"spec": spec, "secret": sec}, nil)
}

func (a *XdriveController) test(c *gin.Context) {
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

func (a *XdriveController) testCredentials(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var req service.XdriveTestCredentialsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, a.toast(c, "testCredentials"), err)
		return
	}
	result, err := a.svc.TestCredentials(c.Request.Context(), req)
	if err != nil {
		jsonMsg(c, a.toast(c, "testCredentials"), err)
		return
	}
	jsonObj(c, result, nil)
}

func (a *XdriveController) pcConfig(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		jsonMsg(c, a.toast(c, "pcConfig"), err)
		return
	}
	var req struct {
		Kind      string `json:"kind,omitempty"`
		SocksPort int    `json:"socksPort,omitempty"`
	}
	_ = c.ShouldBindJSON(&req)
	result, err := a.svc.PcConfig(id, req.Kind, req.SocksPort)
	if err != nil {
		jsonMsg(c, a.toast(c, "pcConfig"), err)
		return
	}
	jsonObj(c, result, nil)
}
