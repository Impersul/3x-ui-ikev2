package job

import (
	"context"
	"errors"
	"time"

	"github.com/mhsanaei/3x-ui/v3/internal/logger"
	"github.com/mhsanaei/3x-ui/v3/internal/openvpnserver"
	"github.com/mhsanaei/3x-ui/v3/internal/web/service"
	"github.com/mhsanaei/3x-ui/v3/internal/xray"
)

// OpenvpnJob reconciles OpenVPN against the enabled openvpn inbound and folds
// per-client session byte deltas into the usual traffic accounting. The daemon is
// a system service: panel shutdown deliberately leaves it running.
type OpenvpnJob struct {
	inboundService service.InboundService
}

// NewOpenvpnJob creates a new openvpn reconcile/traffic job instance.
func NewOpenvpnJob() *OpenvpnJob {
	return new(OpenvpnJob)
}

// Run reconciles the desired openvpn instance and records traffic/online state.
func (j *OpenvpnJob) Run() {
	desired, err := j.inboundService.DesiredOpenvpnInstance()
	if err != nil {
		logger.Warning("openvpn job: get desired instance failed:", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	mgr := openvpnserver.GetManager()
	if err := mgr.Reconcile(ctx, desired); err != nil {
		if errors.Is(err, openvpnserver.ErrNotInstalled) {
			logger.Debug("openvpn job:", err)
		} else {
			logger.Warning("openvpn job: reconcile failed:", err)
		}
		return
	}
	deltas, online, err := mgr.CollectTraffic(ctx)
	if err != nil {
		if !errors.Is(err, openvpnserver.ErrNotInstalled) {
			logger.Warning("openvpn job: collect traffic failed:", err)
		}
		return
	}
	traffics, clientTraffics := rollUpOpenvpnTraffic(deltas)
	if len(traffics) > 0 || len(clientTraffics) > 0 {
		if _, _, err := j.inboundService.AddTraffic(traffics, clientTraffics); err != nil {
			logger.Warning("openvpn job: add traffic failed:", err)
		}
	}
	var tags []string
	if desired != nil {
		tags = []string{desired.Tag}
	}
	j.inboundService.RefreshLocalOnlineClients(online, tags)
}

func rollUpOpenvpnTraffic(deltas []openvpnserver.Traffic) ([]*xray.Traffic, []*xray.ClientTraffic) {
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
