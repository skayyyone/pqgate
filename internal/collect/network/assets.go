package network

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"

	"github.com/skayyyone/pqgate/internal/collect/config"
	"github.com/skayyyone/pqgate/internal/model"
	"github.com/skayyyone/pqgate/internal/normalize"
)

func x509VerifyOptions(st tls.ConnectionState, sni string) x509.VerifyOptions {
	pool := x509.NewCertPool()
	for _, c := range st.PeerCertificates[1:] {
		pool.AddCert(c)
	}
	return x509.VerifyOptions{DNSName: sni, Intermediates: pool}
}

func algAsset(endpoint, rule, name string, p model.Primitive, msg string) *model.Asset {
	ev := model.Evidence{
		RuleID: rule, Source: model.SourceNetwork, Location: model.Location{Endpoint: endpoint},
		Algorithm: name, Primitive: p, Context: model.ContextProduction, Confidence: 1, Message: msg,
	}
	a := normalize.Algorithm(ev)
	if a.Family == "Unknown" && p == model.PrimitiveKeyAgree {
		ev.Algorithm, ev.Params = "ECDH", map[string]string{"curve": name}
		if b := normalize.Algorithm(ev); b.Family != "Unknown" {
			a = b
		}
	}
	return &model.Asset{ID: normalize.AssetID(a), Kind: model.AssetAlgorithm, Algorithm: a, Evidence: []model.Evidence{ev}}
}

// TLSAssets converts a TLS probe result into assets and evidence. Only
// what a modern client would actually negotiate, the certificate and
// legacy protocol/cipher support produce findings; the full list of
// accepted groups and suites is kept on the protocol asset for the CBOM.
func TLSAssets(r *TLSResult) []*model.Asset {
	var out []*model.Asset
	ep := r.Endpoint
	proto := &model.Asset{
		ID: "protocol/tls/" + ep, Kind: model.AssetProtocol,
		Algorithm: model.Algorithm{Name: "TLS", Family: "TLS", Primitive: model.PrimitiveOther, Quantum: model.QuantumUnknown},
		Protocol: &model.ProtocolInfo{Type: "tls", Versions: r.Versions, Groups: r.Groups, CipherSuites: r.CipherSuites,
			Negotiated: strings.Join(nonEmpty(r.Negotiated.Version, r.Negotiated.CipherSuite, r.Negotiated.Group), " / ")},
		Evidence: []model.Evidence{{RuleID: "network.tls.endpoint", Source: model.SourceNetwork, Location: model.Location{Endpoint: ep},
			Algorithm: "TLS", Context: model.ContextProduction, Confidence: 1,
			Message: fmt.Sprintf("TLS endpoint: negotiated %s %s with group %s", r.Negotiated.Version, r.Negotiated.CipherSuite, orNone(r.Negotiated.Group))}},
	}
	out = append(out, proto)
	if r.Negotiated.Group != "" {
		msg := fmt.Sprintf("A modern client negotiates key exchange %s", r.Negotiated.Group)
		if !hasHybrid(r.Groups) {
			msg += "; the server accepts no post-quantum hybrid group"
		}
		out = append(out, algAsset(ep, "network.tls.key-exchange", r.Negotiated.Group, model.PrimitiveKeyAgree, msg))
	}
	for _, v := range r.Versions {
		if v == "TLS 1.0" || v == "TLS 1.1" || strings.HasPrefix(v, "SSL") {
			ev := model.Evidence{RuleID: "network.tls.legacy-version", Source: model.SourceNetwork, Location: model.Location{Endpoint: ep},
				Algorithm: v, Context: model.ContextProduction, Confidence: 1, Message: "Server accepts " + v}
			out = append(out, &model.Asset{ID: "protocol/" + strings.ToLower(strings.ReplaceAll(v, " ", "")), Kind: model.AssetProtocol,
				Algorithm: model.Algorithm{Name: v, Family: "TLS-Legacy", Primitive: model.PrimitiveOther, Quantum: model.ClassicallyBroken},
				Protocol:  &model.ProtocolInfo{Type: "tls", Versions: []string{v}}, Evidence: []model.Evidence{ev}})
		}
	}
	for _, s := range r.CipherSuites {
		switch {
		case strings.HasPrefix(s, "TLS_RSA_WITH_"):
			out = append(out, algAsset(ep, "network.tls.rsa-key-exchange", "RSA", model.PrimitivePKE,
				"Server accepts RSA key transport (no forward secrecy): "+s))
		case strings.Contains(s, "3DES"):
			out = append(out, algAsset(ep, "network.tls.weak-cipher", "3DES", "", "Server accepts "+s))
		case strings.Contains(s, "RC4"):
			out = append(out, algAsset(ep, "network.tls.weak-cipher", "RC4", "", "Server accepts "+s))
		}
	}
	for i, c := range r.Chain {
		info, _, _, err := config.CertFacts(c.Raw)
		if err != nil {
			continue
		}
		role := "leaf"
		if i > 0 {
			role = "chain"
		}
		m := config.ScanMaterial(ep, c.Raw, model.ContextProduction)
		for _, a := range m.Assets {
			a.Evidence[0].Source = model.SourceNetwork
			a.Evidence[0].Location = model.Location{Endpoint: ep}
			a.Evidence[0].RuleID = "network.tls.certificate"
			a.Evidence[0].Message = fmt.Sprintf("%s certificate %q: %s key, signed with %s, expires %s",
				role, info.Subject, info.PublicKeyAlgorithm, info.SignatureAlgorithm, info.NotAfter[:10])
			if a.Algorithm.Primitive == model.PrimitiveUnknown || a.Algorithm.Primitive == "" {
				a.Algorithm.Primitive = model.PrimitiveSignature
			}
			out = append(out, a)
		}
	}
	return out
}

// SSHAssets converts an SSH probe result into assets and evidence.
func SSHAssets(r *SSHResult) []*model.Asset {
	ep := r.Endpoint
	ki := r.KexInit
	var out []*model.Asset
	software := strings.TrimPrefix(strings.TrimPrefix(r.Banner, "SSH-2.0-"), "SSH-1.99-")
	out = append(out, &model.Asset{
		ID: "protocol/ssh/" + ep, Kind: model.AssetProtocol,
		Algorithm: model.Algorithm{Name: "SSH", Family: "SSH", Primitive: model.PrimitiveOther, Quantum: model.QuantumUnknown},
		Protocol: &model.ProtocolInfo{Type: "ssh", Versions: []string{"2.0"}, Groups: ki.Kex, HostKeys: ki.HostKey,
			CipherSuites: ki.CiphersS2C, Negotiated: ki.LikelyKex(), Software: software},
		Evidence: []model.Evidence{{RuleID: "network.ssh.endpoint", Source: model.SourceNetwork, Location: model.Location{Endpoint: ep},
			Algorithm: "SSH", Context: model.ContextProduction, Confidence: 1, Message: "SSH server " + software}},
	})
	if kex := ki.LikelyKex(); kex != "" {
		msg := "A modern SSH client negotiates key exchange " + kex
		out = append(out, algAsset(ep, "network.ssh.key-exchange", kex, model.PrimitiveKeyAgree, msg))
	}
	for _, k := range ki.Kex {
		if k == "diffie-hellman-group1-sha1" {
			out = append(out, algAsset(ep, "network.ssh.weak-kex", k, model.PrimitiveKeyAgree, "Server still offers "+k))
		}
	}
	seen := map[string]bool{}
	for _, h := range ki.HostKey {
		a := algAsset(ep, "network.ssh.host-key", h, model.PrimitiveSignature, "Server host key algorithm "+h)
		if seen[a.ID] {
			continue
		}
		seen[a.ID] = true
		out = append(out, a)
	}
	for _, c := range append(append([]string(nil), ki.CiphersS2C...), ki.CiphersC2S...) {
		if strings.HasPrefix(c, "3des") || strings.HasPrefix(c, "arcfour") || strings.HasPrefix(c, "blowfish") || strings.HasPrefix(c, "des-") {
			a := algAsset(ep, "network.ssh.weak-cipher", c, "", "Server offers cipher "+c)
			if !seen[a.ID] {
				seen[a.ID] = true
				out = append(out, a)
			}
		}
	}
	return out
}

func hasHybrid(groups []string) bool {
	for _, g := range groups {
		if strings.Contains(g, "MLKEM") {
			return true
		}
	}
	return false
}

func nonEmpty(s ...string) []string {
	var out []string
	for _, v := range s {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}
