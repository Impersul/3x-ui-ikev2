package job

import (
	"context"
	"errors"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/openconnectserver"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

// OpenconnectJob reconciles OpenConnect against the enabled openconnect inbound and folds
// per-client session byte deltas into the usual traffic accounting. The daemon is
// a system service: panel shutdown deliberately leaves it running.
type OpenconnectJob struct {
	inboundService service.InboundService
}

// NewOpenconnectJob creates a new openconnect reconcile/traffic job instance.
func NewOpenconnectJob() *OpenconnectJob {
	return new(OpenconnectJob)
}

// Run reconciles the desired openconnect instance and records traffic/online state.
func (j *OpenconnectJob) Run() {
	desired, err := j.inboundService.DesiredOpenconnectInstance()
	if err != nil {
		logger.Warning("openconnect job: get desired instance failed:", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	mgr := openconnectserver.GetManager()
	if err := mgr.Reconcile(ctx, desired); err != nil {
		if errors.Is(err, openconnectserver.ErrNotInstalled) {
			logger.Debug("openconnect job:", err)
		} else {
			logger.Warning("openconnect job: reconcile failed:", err)
		}
		return
	}
	deltas, online, err := mgr.CollectTraffic(ctx)
	if err != nil {
		if !errors.Is(err, openconnectserver.ErrNotInstalled) {
			logger.Warning("openconnect job: collect traffic failed:", err)
		}
		return
	}
	traffics, clientTraffics := rollUpOpenconnectTraffic(deltas)
	if len(traffics) > 0 || len(clientTraffics) > 0 {
		if _, _, err := j.inboundService.AddTraffic(traffics, clientTraffics); err != nil {
			logger.Warning("openconnect job: add traffic failed:", err)
		}
	}
	var tags []string
	if desired != nil {
		tags = []string{desired.Tag}
	}
	j.inboundService.RefreshLocalOnlineClients(online, tags)
}

func rollUpOpenconnectTraffic(deltas []openconnectserver.Traffic) ([]*xray.Traffic, []*xray.ClientTraffic) {
	clientTraffics := make([]*xray.ClientTraffic, 0, len(deltas))
	inboundUp := make(map[string]int64)
	inboundDown := make(map[string]int64)
	for _, d := range deltas {
		clientTraffics = append(clientTraffics, &xray.ClientTraffic{
			Email: d.Email, Up: d.Up, Down: d.Down,
		})
		inboundUp[d.Tag] += d.Up
		inboundDown[d.Tag] += d.Down
	}
	traffics := make([]*xray.Traffic, 0, len(inboundUp))
	for tag, up := range inboundUp {
		traffics = append(traffics, &xray.Traffic{
			IsInbound: true, Tag: tag, Up: up, Down: inboundDown[tag],
		})
	}
	return traffics, clientTraffics
}
