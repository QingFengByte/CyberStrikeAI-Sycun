package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDefaultsProjectEnabledWhenOmitted(t *testing.T) {
	dir := t.TempDir()

	omittedPath := filepath.Join(dir, "omitted.yaml")
	if err := os.WriteFile(omittedPath, []byte("openai:\n  model: gpt-4o\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(omittedPath)
	if err != nil {
		t.Fatalf("Load omitted: %v", err)
	}
	if !cfg.Project.Enabled {
		t.Fatal("expected Project.Enabled to default to true when project section is omitted")
	}

	disabledPath := filepath.Join(dir, "disabled.yaml")
	if err := os.WriteFile(disabledPath, []byte("openai:\n  model: gpt-4o\nproject:\n  enabled: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfgDisabled, err := Load(disabledPath)
	if err != nil {
		t.Fatalf("Load disabled: %v", err)
	}
	if cfgDisabled.Project.Enabled {
		t.Fatal("expected explicit project.enabled: false to be preserved")
	}
}
