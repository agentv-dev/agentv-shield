package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const customRule = `id: custom.terraform_apply
description: An agent ran terraform apply.
severity: warn
mode: watch
actions: [exec]
when: 'cmds.exists(c, c.name == "terraform" && "apply" in c.args)'
explain: "terraform apply in {workspace}"
tests:
  tp:
    - {tool: Bash, input: {command: "terraform apply -auto-approve"}}
  fp:
    - {tool: Bash, input: {command: "terraform plan"}}
`

func TestUserRules(t *testing.T) {
	dir := t.TempDir()
	rd := UserRulesDir(dir)
	if err := os.MkdirAll(rd, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rd, "mine.yaml"), []byte(customRule), 0o600); err != nil {
		t.Fatal(err)
	}
	eng, err := LoadEngine(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range eng.Rules() {
		found = found || r.ID == "custom.terraform_apply"
	}
	if !found || CheckUserRules(dir) != nil {
		t.Fatal("custom rule not loaded")
	}

	// A custom rule may not replace a built-in one.
	dup := strings.Replace(customRule, "custom.terraform_apply", "secrets.file_read", 1)
	_ = os.WriteFile(filepath.Join(rd, "dup.yaml"), []byte(dup), 0o600)
	if CheckUserRules(dir) == nil {
		t.Fatal("duplicate rule id accepted")
	}
	// ... and a broken file leaves agentvd running on the default pack.
	eng, err = LoadEngine(dir, nil)
	if err != nil || len(eng.Rules()) == 0 {
		t.Fatalf("default pack not loaded: %v", err)
	}
	for _, r := range eng.Rules() {
		if r.ID == "custom.terraform_apply" {
			t.Fatal("custom rules used although they do not compile")
		}
	}
}
