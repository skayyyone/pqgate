package config

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/skayyyone/pqgate/internal/algo"
	"github.com/skayyyone/pqgate/internal/model"
	"github.com/skayyyone/pqgate/internal/normalize"
)

// directive describes a config setting that lists algorithms.
type directive struct {
	re        *regexp.Regexp
	rule      string
	sep       string
	primitive model.Primitive
	what      string
}

var tlsDirectives = []directive{
	// nginx
	{regexp.MustCompile(`(?i)^\s*ssl_ecdh_curve\s+([^;#]+)`), "config.nginx.groups", ":", model.PrimitiveKeyAgree, "TLS key-exchange group"},
	{regexp.MustCompile(`(?i)^\s*ssl_conf_command\s+(?:Groups|Curves)\s+([^;#]+)`), "config.nginx.groups", ":", model.PrimitiveKeyAgree, "TLS key-exchange group"},
	// Apache httpd
	{regexp.MustCompile(`(?i)^\s*SSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+([^#]+)`), "config.apache.groups", ":", model.PrimitiveKeyAgree, "TLS key-exchange group"},
	// OpenSSL config
	{regexp.MustCompile(`(?i)^\s*(?:Groups|Curves)\s*=\s*([^#]+)`), "config.openssl.groups", ":", model.PrimitiveKeyAgree, "TLS key-exchange group"},
}

var protocolDirectives = []*regexp.Regexp{
	regexp.MustCompile(`(?i)^\s*ssl_protocols\s+([^;#]+)`),
	regexp.MustCompile(`(?i)^\s*SSLProtocol\s+([^#]+)`),
	regexp.MustCompile(`(?i)^\s*MinProtocol\s*=\s*([^#]+)`),
}

var sshDirectives = []directive{
	{regexp.MustCompile(`(?i)^\s*KexAlgorithms\s+([^#]+)`), "config.ssh.kex", ",", model.PrimitiveKeyAgree, "SSH key exchange"},
	{regexp.MustCompile(`(?i)^\s*(?:HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|CASignatureAlgorithms)\s+([^#]+)`), "config.ssh.hostkey", ",", model.PrimitiveSignature, "SSH signature algorithm"},
}

// ScanServerConfig reads TLS and SSH server configuration files.
func ScanServerConfig(rel string, data []byte, ctx model.Context) []*model.Asset {
	base := strings.ToLower(path.Base(rel))
	isSSH := base == "sshd_config" || base == "ssh_config" || (strings.Contains(rel, "ssh/") && strings.HasSuffix(base, ".conf"))
	dirs := tlsDirectives
	if isSSH {
		dirs = sshDirectives
	}
	var out []*model.Asset
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		for _, d := range dirs {
			m := d.re.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			var group []*model.Asset
			for _, name := range splitList(m[1], d.sep) {
				// OpenSSH list modifiers: "+name" appends and "^name" prepends
				// to the default list; "-name" removes, so it is not enabled.
				if strings.HasPrefix(name, "-") || strings.HasPrefix(name, "!") {
					continue
				}
				name = strings.TrimLeft(name, "+^?")
				if name == "" || strings.HasPrefix(name, "*") {
					continue
				}
				group = append(group, configAsset(rel, i+1, trimmed, name, d, ctx))
			}
			markFallbacks(group)
			out = append(out, group...)
		}
		if !isSSH {
			for _, re := range protocolDirectives {
				if m := re.FindStringSubmatch(line); m != nil {
					out = append(out, protocolAsset(rel, i+1, trimmed, m[1], ctx)...)
				}
			}
		}
	}
	return out
}

func splitList(v, sep string) []string {
	v = strings.Trim(strings.TrimSpace(v), `"'`)
	var out []string
	for _, part := range strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(sep+" \t", r) }) {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func configAsset(rel string, line int, snippet, name string, d directive, ctx model.Context) *model.Asset {
	ev := model.Evidence{
		RuleID: d.rule, Source: model.SourceConfig,
		Location:  model.Location{Path: rel, Line: line, Snippet: snippet},
		Algorithm: name, Primitive: d.primitive, Context: ctx, Confidence: 1,
		Message: fmt.Sprintf("%s %s enabled in configuration", d.what, name),
	}
	a := normalize.Algorithm(ev)
	if a.Family == "Unknown" {
		// TLS curve names alone ("prime256v1") resolve to curves.
		if c, ok := algo.LookupCurve(name); ok && d.primitive == model.PrimitiveKeyAgree {
			ev.Algorithm, ev.Params = "ECDH", map[string]string{"curve": c.Name}
			a = normalize.Algorithm(ev)
		}
	}
	return &model.Asset{ID: normalize.AssetID(a), Kind: model.AssetAlgorithm, Algorithm: a, Evidence: []model.Evidence{ev}}
}

var legacyProtocols = map[string]bool{"sslv2": true, "sslv3": true, "tlsv1": true, "tlsv1.0": true, "tlsv1.1": true, "all": false}

func protocolAsset(rel string, line int, snippet, value string, ctx model.Context) []*model.Asset {
	var out []*model.Asset
	for _, p := range splitList(value, " ") {
		l := strings.ToLower(strings.TrimLeft(p, "+"))
		if strings.HasPrefix(p, "-") || !legacyProtocols[l] {
			continue
		}
		p = strings.TrimLeft(p, "+")
		ev := model.Evidence{
			RuleID: "config.tls.legacy-protocol", Source: model.SourceConfig,
			Location:  model.Location{Path: rel, Line: line, Snippet: snippet},
			Algorithm: p, Context: ctx, Confidence: 1,
			Message: fmt.Sprintf("Legacy protocol %s enabled", p),
		}
		a := model.Algorithm{Name: p, Family: "TLS-Legacy", Primitive: model.PrimitiveOther, Quantum: model.ClassicallyBroken}
		out = append(out, &model.Asset{ID: "protocol/" + strings.ToLower(p), Kind: model.AssetProtocol, Algorithm: a,
			Protocol: &model.ProtocolInfo{Type: "tls", Versions: []string{p}}, Evidence: []model.Evidence{ev}})
	}
	return out
}

// markFallbacks flags classical key-exchange groups that are configured next
// to a post-quantum or hybrid one. They exist for clients that do not support
// PQ yet, so they are reported at low severity rather than failing the gate.
func markFallbacks(group []*model.Asset) {
	pq := ""
	for _, a := range group {
		if a.Algorithm.Quantum == model.QuantumSafe && (a.Algorithm.Primitive == model.PrimitiveKEM || a.Algorithm.Primitive == model.PrimitiveKeyAgree) {
			pq = a.Algorithm.Name
			break
		}
	}
	if pq == "" {
		return
	}
	for _, a := range group {
		if a.Algorithm.Quantum != model.QuantumVulnerable {
			continue
		}
		for i := range a.Evidence {
			ev := &a.Evidence[i]
			if ev.Params == nil {
				ev.Params = map[string]string{}
			}
			ev.Params[model.ParamFallback] = pq
			ev.Message += " (fallback next to " + pq + ")"
		}
	}
}
