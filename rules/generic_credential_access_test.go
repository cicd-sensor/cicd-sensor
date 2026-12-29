//go:build rules_validation

package rules_test

import (
	"slices"
	"testing"

	"github.com/cicd-sensor/cicd-sensor/internal/rule"           //nolint:depguard // The test evaluates the shipped rules.
	"github.com/cicd-sensor/cicd-sensor/internal/rule/celengine" //nolint:depguard // The test evaluates the shipped rules.
	"github.com/cicd-sensor/cicd-sensor/internal/rulesource"     //nolint:depguard // The test evaluates the shipped rules.
)

// TestServiceAccountTokenRead is the regression guard for issue #253. The agent
// reports the token's path with symlinks resolved, which puts a timestamped
// directory before the file name.
func TestServiceAccountTokenRead(t *testing.T) {
	t.Parallel()

	loaded, err := rulesource.LoadRulesFile("generic-credential-access.yaml")
	if err != nil {
		t.Fatalf("load credential access rules: %v", err)
	}

	if len(loaded.RuleSets) != 1 {
		t.Fatalf("expected 1 ruleset, got %d", len(loaded.RuleSets))
	}

	const (
		mount    = "/run/secrets/kubernetes.io/serviceaccount"
		resolved = "/..2026_01_02_03_04_05.1234567890"
	)

	tests := []struct {
		name      string
		path      string
		wantMatch bool
	}{
		{"path as mounted", mount + "/token", true},
		{"path with symlinks resolved", mount + resolved + "/token", true},
		{"other file in the resolved directory", mount + resolved + "/namespace", false},
		{"token of another projected volume", "/etc/app" + resolved + "/token", false},
		{"token below an ordinary directory", "/workspace/serviceaccount/testdata/token", false},
	}

	for _, ruleID := range []string{"kubernetes_credential_read", "anchored_credential_read"} {
		for _, test := range tests {
			t.Run(ruleID+"/"+test.name, func(t *testing.T) {
				t.Parallel()

				matched := matchesRead(t, loaded.RuleSets[0], ruleID, test.path)
				if matched != test.wantMatch {
					t.Fatalf("matched=%v, want %v", matched, test.wantMatch)
				}
			})
		}
	}
}

// matchesRead reports whether the rule matches a read of path by a program that
// a Python process started.
func matchesRead(t *testing.T, set rule.RuleSet, ruleID, path string) bool {
	t.Helper()

	index := slices.IndexFunc(set.Rules, func(candidate rule.Rule) bool { return candidate.RuleID == ruleID })
	if index < 0 {
		t.Fatalf("rule %q not present in shipped ruleset", ruleID)
	}

	env, err := celengine.NewEnv()
	if err != nil {
		t.Fatalf("new env: %v", err)
	}

	program, err := env.Compile(ruleID, set.Rules[index].EventType, set.Rules[index].Condition, set.Lists)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	lists, err := celengine.NewListActivation(rule.NormalizePredefinedLists(set.Lists))
	if err != nil {
		t.Fatalf("list activation: %v", err)
	}

	//nolint:exhaustruct,exhaustruct_v5 // A file read sets only these fields.
	input := celengine.CELInputEvent{
		Process: celengine.NewCELProcess("/usr/bin/cat", []string{"cat"}, []celengine.CELAncestor{
			{ExecPath: "/usr/bin/python3", Argv: []string{"python3", "setup.py"}},
		}),
		Path:   path,
		IsRead: true,
	}

	matched, err := program.EvalActivation(celengine.NewEventActivation(input).WithParent(lists))
	if err != nil {
		t.Fatalf("eval: %v", err)
	}

	return matched
}
