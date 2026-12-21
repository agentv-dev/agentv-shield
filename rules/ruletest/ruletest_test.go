package ruletest

import (
	"bufio"
	"os"
	"strings"
	"testing"

	"github.com/agentv-dev/agentv-shield/daemon/pipeline"
	"github.com/agentv-dev/agentv-shield/event"
	"github.com/agentv-dev/agentv-shield/rules/engine"
	"github.com/agentv-dev/agentv-shield/rules/pack"
)

// TestDefaultPackFixtures runs every TP/FP fixture embedded in the rules.
func TestDefaultPackFixtures(t *testing.T) {
	res, err := Run(pack.FS)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Failures {
		t.Error(f)
	}
	if res.Rules < 10 {
		t.Errorf("expected at least 10 rules, got %d", res.Rules)
	}
	t.Logf("%d rules, %d TP, %d FP fixtures", res.Rules, res.TP, res.FP)
}

// FPBudget: at most this fraction of benign commands may produce a warn.
const FPBudget = 1.0 / 500

// TestBenignCorpusFalsePositiveBudget replays everyday developer commands
// (testdata/benign_commands.txt) and enforces the false-positive budget.
func TestBenignCorpusFalsePositiveBudget(t *testing.T) {
	f, err := os.Open("testdata/benign_commands.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	eng, err := engine.Load(pack.FS, FixtureEnv, nil)
	if err != nil {
		t.Fatal(err)
	}
	pl := pipeline.New(eng, FixtureEnv, nil, nil, "t", "dev")
	total, flagged := 0, 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		tool := "Bash"
		if rest, ok := strings.CutPrefix(line, "ps> "); ok {
			tool, line = "PowerShell", rest
		}
		total++
		hits := Evaluate(pl, map[string]any{"tool": tool, "input": map[string]any{"command": line}})
		for _, h := range hits {
			if h.Severity.Rank() >= event.Warn.Rank() {
				flagged++
				t.Logf("benign command flagged by %s: %s", h.ID, line)
				break
			}
		}
	}
	if total < 100 {
		t.Fatalf("benign corpus too small: %d", total)
	}
	rate := float64(flagged) / float64(total)
	t.Logf("benign corpus: %d commands, %d flagged (%.2f%%, budget %.2f%%)", total, flagged, rate*100, FPBudget*100)
	if rate > FPBudget {
		t.Errorf("false-positive rate %.2f%% exceeds budget %.2f%%", rate*100, FPBudget*100)
	}
}

func BenchmarkEvaluateBashCommand(b *testing.B) {
	eng, _ := engine.Load(pack.FS, FixtureEnv, nil)
	pl := pipeline.New(eng, FixtureEnv, nil, nil, "t", "dev")
	fx := map[string]any{"tool": "Bash", "input": map[string]any{"command": "npm run build && git add -A && git commit -m 'wip'"}}
	for i := 0; i < b.N; i++ {
		Evaluate(pl, fx)
	}
}
