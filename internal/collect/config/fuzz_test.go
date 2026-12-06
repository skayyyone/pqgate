package config

import (
	"testing"

	"github.com/skayyyone/pqgate/internal/model"
)

func FuzzScanMaterial(f *testing.F) {
	f.Add([]byte("-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA\n-----END PUBLIC KEY-----\n"))
	f.Add([]byte(`{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB"}]}`))
	f.Add([]byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA== x\n"))
	f.Add([]byte{0x30, 0x82, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) {
		_ = ScanMaterial("x.pem", b, model.ContextProduction)
		_ = ScanServerConfig("nginx.conf", b, model.ContextProduction)
		_ = ScanServerConfig("sshd_config", b, model.ContextProduction)
	})
}
