package rules

import "testing"

func TestRunnerResolution(t *testing.T) {
	for _, tc := range []struct {
		label  string
		matrix string
		want   Severity
	}{
		{"${{ 'ubuntu-latest' }}", "", ""},
		{"${{ 'self-hosted' }}", "", Critical},
		{"${{ (inputs.arm || inputs.fast) && (inputs.mac && 'macos-15' || 'ubuntu-24.04-arm') || 'buildjet-4vcpu-ubuntu-2204' }}", "", ""},
		{"${{ inputs.runner || inputs.fast && 'ubuntu-latest' || 'windows-latest' }}", "", Medium},
		{"${{ github.event.pull_request.title == 'self-hosted' && 'ubuntu-latest' || 'macos-latest' }}", "", ""},
		{"${{ inputs.fast && 'ubuntu-latest' || 'self-hosted' }}", "", Critical},
		{"${{ matrix.os }}", "{os: [ubuntu-latest, windows-latest]}", ""},
		{"${{ matrix['os'] }}", "{os: [ubuntu-latest, self-hosted]}", Critical},
		{"${{ matrix.os }}", "{os: [ubuntu-latest, private-linux]}", Medium},
		{"${{ matrix.os }}", "{os: [ubuntu-latest], include: [{os: self-hosted}]}", Critical},
		{"${{ matrix.os }}", "{include: [{os: ubuntu-latest, other: self-hosted}]}", ""},
		{"${{ matrix.target.os }}", "{target: [{os: macos-latest}, {os: [linux, self-hosted]}]}", Critical},
		{"${{ matrix.os }}", "${{ fromJSON(inputs.matrix) }}", Medium},
		{"[linux, SELF-HOSTED]", "", Critical},
		{"{group: builders, labels: self-hosted}", "", Critical},
		{"{group: builders, labels: ubuntu-latest}", "", ""},
		{"{group: builders}", "", Medium},
	} {
		yml := "on: pull_request\njobs:\n  build:\n    runs-on: " + tc.label
		if tc.matrix != "" {
			yml += "\n    strategy:\n      matrix: " + tc.matrix
		}
		wf := parseWorkflowFromYAML(t, yml)
		got := checkSelfHostedRunnerSecurity(wf)
		if tc.want == "" {
			if len(got) != 0 || len(checkRunnerLabels(wf)) != 0 {
				t.Errorf("managed runner flagged: %s", yml)
			}
		} else if len(got) != 1 || got[0].Severity != tc.want || got[0].RuleID != "SELF_HOSTED_RUNNER_SECURITY" {
			t.Errorf("%s: want %s, got %+v", yml, tc.want, got)
		}
	}
}

func TestRunnerPolicyExposure(t *testing.T) {
	for _, tc := range []struct {
		on, label string
		want      Severity
	}{
		{"push", "self-hosted", Low},
		{"workflow_dispatch", "[self-hosted, linux]", Low},
		{"push", "${{ inputs.runner }}", ""},
		{"push", "custom-linux", ""},
		{"[push, pull_request]", "self-hosted", Critical},
		{"{issue_comment: {}}", "self-hosted", Medium},
	} {
		wf := parseWorkflowFromYAML(t, "on: "+tc.on+"\njobs:\n  build:\n    runs-on: "+tc.label)
		got := append(checkSelfHostedPolicy(wf), checkSelfHostedRunnerSecurity(wf)...)
		if tc.want == "" && len(got) == 0 {
			continue
		}
		if len(got) != 1 || got[0].Severity != tc.want || got[0].Category != AccessControl || (got[0].RuleID == "SELF_HOSTED_RUNNER_POLICY") != (tc.want == Low) {
			t.Errorf("%+v: got %+v", tc, got)
		}
	}
}
