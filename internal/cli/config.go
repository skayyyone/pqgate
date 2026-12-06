package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/goccy/go-yaml"
)

// FileConfig is the optional .pqgate.yaml file. Flags override
// environment variables (PQGATE_*), which override this file.
type FileConfig struct {
	Policies    []string `yaml:"policies"`
	FailOn      string   `yaml:"fail_on"`
	Exclude     []string `yaml:"exclude"`
	Baseline    string   `yaml:"baseline"`
	GateTests   *bool    `yaml:"gate_tests"`
	TLSTargets  []string `yaml:"tls_targets"`
	SSHTargets  []string `yaml:"ssh_targets"`
	MaxFileSize int64    `yaml:"max_file_size"`
	CBOMVersion string   `yaml:"cbom_version"`
}

// DefaultConfigName is looked up in the scanned directory.
const DefaultConfigName = ".pqgate.yaml"

func loadFileConfig(path string, explicit bool) (*FileConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if !explicit && errors.Is(err, fs.ErrNotExist) {
			return &FileConfig{}, nil
		}
		return nil, err
	}
	var c FileConfig
	dec := yaml.NewDecoder(bytes.NewReader(data), yaml.DisallowUnknownField())
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return &c, nil
}
