package job

import (
	"context"
	"errors"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/strongswan"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

// Ikev2Job reconciles strongSwan against the enabled ikev2 inbound and folds
// per-client SA byte deltas into the usual traffic accounting. The daemon is
// a system service: panel shutdown deliberately leaves it running.
type Ikev2Job struct {
	inboundService service.InboundService
}

// NewIkev2Job creates a new ikev2 reconcile/traffic job instance.
func NewIkev2Job() *Ikev2Job {
	return new(Ikev2Job)
}

// Run reconciles the desired ikev2 instance and records traffic/online state.
func (j *Ikev2Job) Run() {
	desired, err := j.inboundService.DesiredIkev2Instance()
	if err != nil {
		logger.Warning("ikev2 job: get desired instance failed:", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	mgr := strongswan.GetManager()
	if err := mgr.Reconcile(ctx, desired); err != nil {
		if errors.Is(err, strongswan.ErrNotInstalled) {
			logger.Debug("ikev2 job:", err)
		} else {
			logger.Warning("ikev2 job: reconcile failed:", err)
		}
		return
	}
	deltas, online, err := mgr.CollectTraffic(ctx)
	if err != nil {
		if !errors.Is(err, strongswan.ErrNotInstalled) {
			logger.Warning("ikev2 job: collect traffic failed:", err)
		}
		return
	}
	traffics, clientTraffics := rollUpIkev2Traffic(deltas)
	if len(traffics) > 0 || len(clientTraffics) > 0 {
		if _, _, err := j.inboundService.AddTraffic(traffics, clientTraffics); err != nil {
			logger.Warning("ikev2 job: add traffic failed:", err)
		}
	}
	var tags []string
	if desired != nil {
		tags = []string{desired.Tag}
	}
	j.inboundService.RefreshLocalOnlineClients(online, tags)
}

func rollUpIkev2Traffic(deltas []strongswan.Traffic) ([]*xray.Traffic, []*xray.ClientTraffic) {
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
