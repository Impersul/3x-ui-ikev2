package controller

import (
	"context"
	"net/http"
	"strconv"
	"time"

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
	g.POST("/ssl/issue", a.sslIssue)
	g.POST("/ssl/verify", a.sslVerify)
	g.POST("/ssl/renew", a.sslRenew)
	g.POST("/ssl/import", a.sslImport)
	g.POST("/ssl/export", a.sslExport)
	g.POST("/ssl/status", a.sslStatus)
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

// sslLongContext detaches long ACME issuance (DNS propagation +
// validation can exceed the panel's 30s WriteTimeout) from the
// request context and best-effort extends the write deadline. If the
// response still times out, issuance completes server-side and the
// frontend should poll /ssl/status.
func sslLongContext(c *gin.Context) (context.Context, context.CancelFunc) {
	_ = http.NewResponseController(c.Writer).SetWriteDeadline(time.Now().Add(8 * time.Minute))
	return context.WithTimeout(context.Background(), 8*time.Minute)
}

// SSL endpoints: all no-store (tokens/codes/keys in transit).
func (a *VlessReverseController) sslIssue(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var req service.VlessReverseSslIssueRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, a.toast(c, "sslIssue"), err)
		return
	}
	ctx, cancel := sslLongContext(c)
	defer cancel()
	result, err := a.svc.SslIssue(ctx, req)
	if err != nil {
		jsonMsg(c, a.toast(c, "sslIssue"), err)
		return
	}
	jsonObj(c, result, nil)
}

func (a *VlessReverseController) sslVerify(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var req service.VlessReverseSslVerifyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, a.toast(c, "sslVerify"), err)
		return
	}
	ctx, cancel := sslLongContext(c)
	defer cancel()
	result, err := a.svc.SslVerify(ctx, req)
	if err != nil {
		jsonMsg(c, a.toast(c, "sslVerify"), err)
		return
	}
	jsonObj(c, result, nil)
}

func (a *VlessReverseController) sslRenew(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var req service.VlessReverseSslRenewRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, a.toast(c, "sslRenew"), err)
		return
	}
	ctx, cancel := sslLongContext(c)
	defer cancel()
	result, err := a.svc.SslRenew(ctx, req)
	if err != nil {
		jsonMsg(c, a.toast(c, "sslRenew"), err)
		return
	}
	jsonObj(c, result, nil)
}

func (a *VlessReverseController) sslImport(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var req service.VlessReverseSslImportRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, a.toast(c, "sslImport"), err)
		return
	}
	result, err := a.svc.SslImport(req)
	if err != nil {
		jsonMsg(c, a.toast(c, "sslImport"), err)
		return
	}
	jsonObj(c, result, nil)
}

func (a *VlessReverseController) sslExport(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var req service.VlessReverseSslExportRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, a.toast(c, "sslExport"), err)
		return
	}
	result, err := a.svc.SslExport(req)
	if err != nil {
		jsonMsg(c, a.toast(c, "sslExport"), err)
		return
	}
	jsonObj(c, result, nil)
}

func (a *VlessReverseController) sslStatus(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var req service.VlessReverseSslStatusRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		jsonMsg(c, a.toast(c, "sslStatus"), err)
		return
	}
	result, err := a.svc.SslStatus(req)
	if err != nil {
		jsonMsg(c, a.toast(c, "sslStatus"), err)
		return
	}
	jsonObj(c, result, nil)
}
