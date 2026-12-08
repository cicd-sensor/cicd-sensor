//go:build rules_validation

package rules_test

import (
	"testing"

	"github.com/cicd-sensor/cicd-sensor/internal/jobevent"
	"github.com/cicd-sensor/cicd-sensor/internal/rule"
	"github.com/cicd-sensor/cicd-sensor/internal/rule/celengine"
	"github.com/cicd-sensor/cicd-sensor/internal/rulesource"
)

func TestHashiCorpDecember2026Rules(t *testing.T) {
	t.Parallel()

	type ruleCase struct {
		name  string
		input celengine.CELInputEvent
		want  bool
	}
	tests := []struct {
		name      string
		ruleID    string
		eventType jobevent.Type
		action    rule.RuleAction
		cases     []ruleCase
	}{
		{
			name:      "campaign_ip",
			ruleID:    "hashicorp_dec2026_exfiltration_ip",
			eventType: jobevent.NetworkConnect, action: rule.RuleActionTerminate,
			cases: []ruleCase{
				{"exfiltration_endpoint_first_port", celengine.CELInputEvent{RemoteIP: "32.197.127.15", RemotePort: 8443, Protocol: "tcp", Family: "ipv4"}, true},
				{"exfiltration_endpoint_second_port", celengine.CELInputEvent{RemoteIP: "32.197.127.15", RemotePort: 18739, Protocol: "tcp", Family: "ipv4"}, true},
				{"attacker_test_origin", celengine.CELInputEvent{RemoteIP: "82.47.0.124", RemotePort: 443, Protocol: "tcp", Family: "ipv4"}, true},
				{"hashicorp_bulletin_ip_first", celengine.CELInputEvent{RemoteIP: "154.192.25.245", RemotePort: 443, Protocol: "tcp", Family: "ipv4"}, true},
				{"hashicorp_bulletin_ip_second", celengine.CELInputEvent{RemoteIP: "84.75.40.249", RemotePort: 80, Protocol: "tcp", Family: "ipv4"}, true},
				{"neighboring_bulletin_ip_is_not_ioc", celengine.CELInputEvent{RemoteIP: "154.192.25.246", RemotePort: 443, Protocol: "tcp", Family: "ipv4"}, false},
				{"changed_port_still_matches_ioc", celengine.CELInputEvent{RemoteIP: "32.197.127.15", RemotePort: 80, Protocol: "tcp", Family: "ipv4"}, true},
				{"neighboring_ip_is_not_ioc", celengine.CELInputEvent{RemoteIP: "32.197.127.16", RemotePort: 8443, Protocol: "tcp", Family: "ipv4"}, false},
				{"ipv6_is_outside_exact_ipv4_ioc", celengine.CELInputEvent{RemoteIP: "::ffff:32.197.127.15", RemotePort: 8443, Protocol: "tcp", Family: "ipv6"}, false},
				{"zero_event_does_not_match", celengine.CELInputEvent{}, false},
			},
		},
		{
			name:      "relay_domain",
			ruleID:    "hashicorp_dec2026_exfiltration_relay_domain",
			eventType: jobevent.Domain, action: rule.RuleActionTerminate,
			// Domain events are lowercased and have their trailing dot removed before evaluation.
			cases: []ruleCase{
				{"reported_lhr_tunnel", celengine.CELInputEvent{Domain: "7feffc3d6d4b50.app.lhr.life", Source: "dns"}, true},
				{"new_lhr_tunnel_name", celengine.CELInputEvent{Domain: "0123456789abcd.app.lhr.life", Source: "dns"}, true},
				{"lhr_apex", celengine.CELInputEvent{Domain: "lhr.life", Source: "dns"}, true},
				{"webhook_site_apex", celengine.CELInputEvent{Domain: "webhook.site", Source: "dns"}, true},
				{"webhook_site_subdomain", celengine.CELInputEvent{Domain: "example.webhook.site", Source: "dns"}, true},
				{"lookalike_prefix_is_not_lhr", celengine.CELInputEvent{Domain: "evillhr.life", Source: "dns"}, false},
				{"lookalike_prefix_is_not_webhook_site", celengine.CELInputEvent{Domain: "mywebhook.site", Source: "dns"}, false},
				{"lookalike_suffix_is_not_webhook_site", celengine.CELInputEvent{Domain: "webhook.site.example.com", Source: "dns"}, false},
				{"zero_event_does_not_match", celengine.CELInputEvent{}, false},
			},
		},
		{
			name:      "reported_domain",
			ruleID:    "hashicorp_dec2026_reported_domain",
			eventType: jobevent.Domain, action: rule.RuleActionTerminate,
			// Domain events are lowercased and have their trailing dot removed before evaluation.
			cases: []ruleCase{
				{"reported_apex", celengine.CELInputEvent{Domain: "euploading.com", Source: "dns"}, true},
				{"subdomain", celengine.CELInputEvent{Domain: "www.euploading.com", Source: "dns"}, true},
				{"lookalike_prefix_is_not_euploading", celengine.CELInputEvent{Domain: "xeuploading.com", Source: "dns"}, false},
				{"lookalike_suffix_is_not_euploading", celengine.CELInputEvent{Domain: "euploading.com.example.org", Source: "dns"}, false},
				{"different_tld_is_not_euploading", celengine.CELInputEvent{Domain: "euploading.net", Source: "dns"}, false},
				{"zero_event_does_not_match", celengine.CELInputEvent{}, false},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			loaded, err := rulesource.LoadRulesFile("ioc.yaml")
			if err != nil {
				t.Fatalf("load rules: %v", err)
			}
			if len(loaded.RuleSets) != 1 {
				t.Fatalf("expected one ruleset, got %d", len(loaded.RuleSets))
			}
			set := loaded.RuleSets[0]
			var target rule.Rule
			for _, candidate := range set.Rules {
				if candidate.RuleID == tt.ruleID {
					target = candidate
					break
				}
			}
			if target.RuleID == "" {
				t.Fatalf("rule %q missing from shipped rules", tt.ruleID)
			}
			if target.EventType != tt.eventType || target.Action != tt.action {
				t.Fatalf("event/action=%q/%q, want %q/%q", target.EventType, target.Action, tt.eventType, tt.action)
			}
			env, err := celengine.NewEnv()
			if err != nil {
				t.Fatalf("new env: %v", err)
			}
			prog, err := env.Compile(target.RuleID, target.EventType, target.Condition, set.Lists)
			if err != nil {
				t.Fatalf("compile rule: %v", err)
			}
			for _, tc := range tt.cases {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					got, err := prog.EvalActivation(celengine.NewEventActivation(tc.input))
					if err != nil {
						t.Fatalf("evaluate rule: %v", err)
					}
					if got != tc.want {
						t.Fatalf("matched=%v, want %v", got, tc.want)
					}
				})
			}
		})
	}
}
