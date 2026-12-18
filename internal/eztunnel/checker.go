package eztunnel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// CheckRequest starts or joins an upstream transport check.
type CheckRequest struct {
	Role        string `json:"role"` // iran|foreign (this server)
	ThisIP      string `json:"thisIp"`
	PeerIP      string `json:"peerIp,omitempty"`
	Preset      string `json:"preset,omitempty"`   // quick|standard|thorough
	JoinCode    string `json:"joinCode,omitempty"` // ezc1-... to join instead
	ControlPort int    `json:"controlPort,omitempty"`
}

// CheckResult is one transport/direction row for the simple table.
type CheckResult struct {
	Transport string  `json:"transport"`
	Direction string  `json:"direction"`
	Works     bool    `json:"works"`
	PingMs    float64 `json:"pingMs,omitempty"`
	DownMbps  float64 `json:"downMbps,omitempty"`
	UpMbps    float64 `json:"upMbps,omitempty"`
	Note      string  `json:"note,omitempty"`
}

// CheckState is the in-memory state of a running check.
type CheckState struct {
	Running   bool          `json:"running"`
	JoinCode  string        `json:"joinCode,omitempty"` // secret-ish: show once to operator
	Progress  string        `json:"progress,omitempty"`
	Results   []CheckResult `json:"results,omitempty"`
	Error     string        `json:"error,omitempty"`
	StartedAt time.Time     `json:"startedAt,omitempty"`
	DoneAt    time.Time     `json:"doneAt,omitempty"`
}

var joinCodeRe = regexp.MustCompile(`ezc1-[A-Za-z0-9_-]+`)

// Checker runs at most one upstream check at a time per panel.
type Checker struct {
	mu     sync.Mutex
	state  CheckState
	cancel context.CancelFunc
	binary string
}

func NewChecker(binary string) *Checker {
	if binary == "" {
		binary = BinaryPath
	}
	return &Checker{binary: binary}
}

// State returns a copy of the current check state.
func (c *Checker) State() CheckState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state
}

// Start launches `eztunnel check start|join` in the background.
// The join code is captured from stderr and exposed via State so
// the operator can paste it into the other panel; it is never
// logged.
func (c *Checker) Start(req CheckRequest) error {
	if _, err := os.Stat(c.binary); err != nil {
		return errors.New("eztunnel binary is not installed; run x-ui menu 33 first")
	}
	c.mu.Lock()
	if c.state.Running {
		c.mu.Unlock()
		return errors.New("a transport test is already running")
	}
	c.mu.Unlock()

	var args []string
	if req.JoinCode != "" {
		if !joinCodeRe.MatchString(req.JoinCode) {
			return errors.New("check code must start with ezc1-")
		}
		args = []string{"check", "join", strings.TrimSpace(req.JoinCode)}
		if req.ThisIP != "" {
			args = append(args, "--this-ip", req.ThisIP)
		}
	} else {
		if req.Role != RoleEntry && req.Role != RoleExit {
			return errors.New("role must be iran or foreign")
		}
		if req.ThisIP == "" || req.PeerIP == "" {
			return errors.New("this server IP and other server IP are required")
		}
		preset := req.Preset
		if preset == "" {
			preset = "quick"
		}
		switch preset {
		case "quick", "standard", "thorough":
		default:
			return errors.New("preset must be quick, standard or thorough")
		}
		args = []string{
			"check", "start", "--role", req.Role,
			"--this-ip", req.ThisIP, "--peer-ip", req.PeerIP,
			"--preset", preset, "--directions", "both",
		}
	}
	if req.ControlPort > 0 {
		args = append(args, "--control-port", fmt.Sprint(req.ControlPort))
	}
	reportFile, err := os.CreateTemp("", "eztunnel-check-report-*.json")
	if err != nil {
		return err
	}
	reportPath := reportFile.Name()
	_ = reportFile.Close()
	args = append(args, "--json", reportPath)

	ctx, cancel := context.WithCancel(context.Background())
	c.mu.Lock()
	c.state = CheckState{Running: true, StartedAt: time.Now(), Progress: "starting"}
	c.cancel = cancel
	c.mu.Unlock()

	go c.run(ctx, args, reportPath)
	return nil
}

// Stop cancels a running check.
func (c *Checker) Stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cancel != nil {
		c.cancel()
	}
}

func (c *Checker) run(ctx context.Context, args []string, reportPath string) {
	defer func() { _ = os.Remove(reportPath) }()
	cmd := exec.CommandContext(ctx, c.binary, args...)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		c.finish(nil, err)
		return
	}
	var stdout strings.Builder
	cmd.Stdout = &stdout
	if err := cmd.Start(); err != nil {
		c.finish(nil, err)
		return
	}
	buf := make([]byte, 4096)
	var tail string
	for {
		n, rerr := stderr.Read(buf)
		if n > 0 {
			chunk := string(buf[:n])
			tail += chunk
			if len(tail) > 8192 {
				tail = tail[len(tail)-8192:]
			}
			c.mu.Lock()
			if code := joinCodeRe.FindString(tail); code != "" {
				c.state.JoinCode = code
			}
			lines := strings.Split(strings.TrimSpace(chunk), "\n")
			if last := strings.TrimSpace(lines[len(lines)-1]); last != "" && !strings.Contains(last, "ezc1-") {
				c.state.Progress = last
			}
			c.mu.Unlock()
		}
		if rerr != nil {
			break
		}
	}
	runErr := cmd.Wait()
	results := parseCheckReport(reportPath, stdout.String())
	c.finish(results, runErr)
}

func (c *Checker) finish(results []CheckResult, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state.Running = false
	c.state.DoneAt = time.Now()
	c.state.Results = results
	c.state.Progress = ""
	if err != nil && len(results) == 0 {
		c.state.Error = "transport test failed: " + err.Error()
	} else {
		c.state.Error = ""
	}
}

// parseCheckReport reads the upstream JSON report defensively:
// field names vary by version, so walk generic maps.
func parseCheckReport(path, stdout string) []CheckResult {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		data = []byte(stdout)
	}
	var root any
	if json.Unmarshal(data, &root) != nil {
		return nil
	}
	var out []CheckResult
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case []any:
			for _, item := range t {
				walk(item)
			}
		case map[string]any:
			if transport, ok := t["transport"].(string); ok {
				r := CheckResult{Transport: transport}
				r.Direction, _ = t["direction"].(string)
				if okv, isBool := t["ok"].(bool); isBool {
					r.Works = okv
				}
				if w, isBool := t["works"].(bool); isBool {
					r.Works = w
				}
				r.PingMs = firstNumber(t, "ping_ms", "rtt_ms", "latency_ms", "ping")
				r.DownMbps = firstNumber(t, "down_mbps", "download_mbps", "down", "speed_mbps")
				r.UpMbps = firstNumber(t, "up_mbps", "upload_mbps", "up")
				if note, ok := t["error"].(string); ok {
					r.Note = note
				}
				if note, ok := t["note"].(string); ok && r.Note == "" {
					r.Note = note
				}
				out = append(out, r)
				return
			}
			for _, item := range t {
				walk(item)
			}
		}
	}
	walk(root)
	return out
}

func firstNumber(m map[string]any, keys ...string) float64 {
	for _, k := range keys {
		if v, ok := m[k].(float64); ok {
			return v
		}
	}
	return 0
}
