package nipo

import (
	"fmt"
	"strconv"
	"strings"
)

// RenderOptions carries paths/addresses only known at apply time.
type RenderOptions struct {
	ServerIP       string // resolved IPv4 for agent.serverIp
	AgentListenIP  string // default 127.0.0.1
	AgentPort      int    // default spec.SocksPort
	Token          string // agent token override (export); entry uses Secret.Token
	LogFile        string
	UsageFile      string
	CertFile       string // exit TLS cert (panel self-signed or custom)
	KeyFile        string
	ForExport      bool // PC/Android agent config: dummy server block, no users
	ExportUserName string
}

func yamlStr(s string) string { return strconv.Quote(s) }

func yamlList(b *strings.Builder, indent, key string, items []string) {
	fmt.Fprintf(b, "%s%s:\n", indent, key)
	for _, it := range items {
		fmt.Fprintf(b, "%s  - %s\n", indent, yamlStr(it))
	}
}

// RenderConfig renders the upstream YAML config. Both server and
// agent blocks are always present: upstream validation requires
// keys from both blocks in either mode. The unused side gets safe
// dummy values and never a real token.
func RenderConfig(spec *Spec, sec *Secret, opts RenderOptions) (string, error) {
	cp := *spec
	cp.Defaults()
	spec = &cp
	serverIP := opts.ServerIP
	if serverIP == "" {
		serverIP = "127.0.0.1"
	}
	agentIP := opts.AgentListenIP
	if agentIP == "" {
		agentIP = "127.0.0.1"
	}
	agentPort := opts.AgentPort
	if agentPort == 0 {
		agentPort = spec.SocksPort
	}
	logFile := opts.LogFile
	if logFile == "" {
		logFile = "nipovpn.log"
	}
	token := opts.Token
	if token == "" && spec.Role == RoleEntry {
		token = sec.Token
	}
	if token == "" {
		// Server mode never reads agent.token; keep a long dummy so
		// the same file also passes agent-mode validation shape.
		token = "panel-managed-not-used-on-server-0000"
	}
	certFile := opts.CertFile
	if certFile == "" {
		certFile = spec.TlsCertFile
	}
	keyFile := opts.KeyFile
	if keyFile == "" {
		keyFile = spec.TlsKeyFile
	}

	var b strings.Builder
	b.WriteString("# Managed by x-ui panel (NipoVPN sidecar). Do not edit by hand;\n")
	b.WriteString("# changes are overwritten from the panel profile. Contains secrets.\n")
	b.WriteString("general:\n")
	fmt.Fprintf(&b, "  aesEnable: %t\n", spec.Aes())
	fmt.Fprintf(&b, "  timeout: %d\n", spec.Timeout)
	fmt.Fprintf(&b, "  tunnelEnable: %t\n", spec.TunnelEnable)
	fmt.Fprintf(&b, "  tlsEnable: %t\n", spec.Tls())
	fmt.Fprintf(&b, "  traffic: %s\n", yamlStr(spec.Traffic))
	b.WriteString("log:\n")
	b.WriteString("  logLevel: \"INFO\"\n")
	fmt.Fprintf(&b, "  logFile: %s\n", yamlStr(logFile))
	b.WriteString("server:\n")
	fmt.Fprintf(&b, "  threads: %d\n", spec.Threads)
	if spec.Role == RoleExit && !opts.ForExport {
		b.WriteString("  listenIp: \"0.0.0.0\"\n")
	} else {
		b.WriteString("  listenIp: \"127.0.0.1\"\n")
	}
	fmt.Fprintf(&b, "  listenPort: %d\n", spec.ServerPort)
	b.WriteString("  bufferSize: 65536\n")
	fmt.Fprintf(&b, "  tlsCertFile: %s\n", yamlStr(certFile))
	fmt.Fprintf(&b, "  tlsKeyFile: %s\n", yamlStr(keyFile))
	if spec.Role == RoleExit && !opts.ForExport {
		if opts.UsageFile != "" {
			b.WriteString("  usage:\n")
			fmt.Fprintf(&b, "    file: %s\n", yamlStr(opts.UsageFile))
			fmt.Fprintf(&b, "    resetDay: %d\n", spec.UsageResetDay)
		}
		b.WriteString("  users:\n")
		for _, u := range spec.Users {
			tok := sec.UserTokens[u.Name]
			if tok == "" {
				return "", fmt.Errorf("token for user %s missing", u.Name)
			}
			fmt.Fprintf(&b, "    - name: %s\n", yamlStr(u.Name))
			fmt.Fprintf(&b, "      token: %s\n", yamlStr(tok))
			fmt.Fprintf(&b, "      enabled: %t\n", u.IsEnabled())
			if u.Limit != "" {
				fmt.Fprintf(&b, "      limit: %s\n", yamlStr(u.Limit))
			}
		}
	}
	b.WriteString("agent:\n")
	fmt.Fprintf(&b, "  threads: %d\n", spec.Threads)
	fmt.Fprintf(&b, "  listenIp: %s\n", yamlStr(agentIP))
	fmt.Fprintf(&b, "  listenPort: %d\n", agentPort)
	fmt.Fprintf(&b, "  protocol: %s\n", yamlStr(spec.Protocol))
	yamlList(&b, "  ", "fakeUrls", spec.FakeUrls)
	yamlList(&b, "  ", "methods", spec.Methods)
	yamlList(&b, "  ", "endPoints", spec.EndPoints)
	fmt.Fprintf(&b, "  pullTimeout: %d\n", spec.PullTimeout)
	fmt.Fprintf(&b, "  connectionReuse: %t\n", spec.Reuse())
	b.WriteString("  tlsVerifyPeer: false\n")
	b.WriteString("  tlsCaFile: \"\"\n")
	fmt.Fprintf(&b, "  serverIp: %s\n", yamlStr(serverIP))
	fmt.Fprintf(&b, "  serverPort: %d\n", spec.ServerPort)
	fmt.Fprintf(&b, "  httpVersion: %s\n", yamlStr(spec.HttpVersion))
	fmt.Fprintf(&b, "  userAgent: %s\n", yamlStr(spec.UserAgent))
	fmt.Fprintf(&b, "  token: %s\n", yamlStr(token))
	return b.String(), nil
}
