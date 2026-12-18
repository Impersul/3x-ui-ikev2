package job

import (
	"context"
	"errors"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/dnstunnel"
	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

// DnstunnelJob reconciles the in-process Soar listener against the enabled
// soar inbound and folds per-client metered byte deltas into the
// usual traffic accounting. It also runs once at panel startup, which
// is what starts the listener after a restart.
type DnstunnelJob struct {
	inboundService service.InboundService
}

// NewDnstunnelJob creates a new soar reconcile/traffic job instance.
func NewDnstunnelJob() *DnstunnelJob {
	return new(DnstunnelJob)
}

// Run reconciles the desired soar instance and records traffic/online state.
func (j *DnstunnelJob) Run() {
	desired, err := j.inboundService.DesiredDnstunnelInstance()
	if err != nil {
		logger.Warning("dnstunnel job: get desired instance failed:", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	mgr := dnstunnel.GetManager()
	if err := mgr.Reconcile(ctx, desired); err != nil {
		if errors.Is(err, dnstunnel.ErrNotConfigured) {
			logger.Debug("dnstunnel job:", err)
		} else {
			logger.Warning("dnstunnel job: reconcile failed:", err)
		}
		// Still drain traffic below: bytes counted before a bind
		// failure must not be stranded.
	}
	deltas, online := mgr.CollectTraffic()
	traffics, clientTraffics := rollUpDnstunnelTraffic(deltas)
	if len(traffics) > 0 || len(clientTraffics) > 0 {
		if _, _, err := j.inboundService.AddTraffic(traffics, clientTraffics); err != nil {
			logger.Warning("dnstunnel job: add traffic failed:", err)
		}
	}
	var tags []string
	if desired != nil {
		tags = []string{desired.Tag}
	}
	j.inboundService.RefreshLocalOnlineClients(online, tags)
}

func rollUpDnstunnelTraffic(deltas []dnstunnel.Traffic) ([]*xray.Traffic, []*xray.ClientTraffic) {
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
