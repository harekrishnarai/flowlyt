package rules

import (
	"slices"
	"testing"
)

func TestDistinctBotAndCredentialLocations(t *testing.T) {
	wf := parseWorkflowFromYAML(t, `on: pull_request_target
jobs:
  first:
    if: github.actor == 'app[bot]'
    container:
      image: vendor/tool
      credentials:
        password: same-value
    steps:
      - if: github['ACTOR'] == 'app[bot]'
        run: echo ok
      - if: github.actor == 'notabot'
        run: echo ok
      - if: "'app[bot]' == github.triggering_actor"
        run: echo ok
      - if: github.actor_id == 49699333
        run: echo ok
      - if: github.actor_id == 149699333
        run: echo ok
  second:
    if: github.actor == 'app[bot]'
    services:
      local:
        image: vendor/tool
        credentials:
          password: same-value
      safe:
        image: vendor/tool
        credentials:
          password: ${{ secrets['KEY'] }}
      numeric:
        image: vendor/tool
        credentials:
          password: 123456
`)
	got, err := NewRuleEngine(nil).ExecuteRules(wf, StandardRules())
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string][]int{
		"BOT_IDENTITY_CHECK":              {4, 10, 14, 16, 21},
		"HARDCODED_CONTAINER_CREDENTIALS": {8, 26, 34},
		"UNPINNED_CONTAINER_IMAGE":        {6, 24, 28, 32},
	} {
		var lines []int
		for _, f := range findingsWithRuleID(got, id) {
			lines = append(lines, f.LineNumber)
		}
		slices.Sort(lines)
		if !slices.Equal(lines, want) {
			t.Errorf("%s: got %v, want %v", id, lines, want)
		}
	}
}

func TestWorkflowPolicyLocations(t *testing.T) {
	workflow := parseWorkflowFromYAML(t, `on: push
env:
  ACTIONS_RUNNER_DEBUG: true
jobs:
  publish:
    runs-on: ubuntu-latest
    env:
      ACTIONS_STEP_DEBUG: 'true'
    steps:
      - uses: actions/checkout@v7
        with:
          allow-unsafe-pr-checkout: true
      - run: echo done
        env:
          ACTIONS_STEP_DEBUG: true
          AUTH: ${{ secrets['PUBLISH_KEY'] }}
      - run: echo done
        env:
          KEY: ${{ secrets.PUBLISH_KEY }}
  protected:
    runs-on: ubuntu-latest
    environment: {name: prod}
    env:
      AUTH: ${{ secrets.PUBLISH_KEY }}
    steps:
      - uses: actions/checkout@v7
        with:
          allow-unsafe-pr-checkout: false
          persist-credentials: ${{ false }}
  safe:
    runs-on: ubuntu-latest
    env:
      ACTIONS_STEP_DEBUG: false
      KEY: ${{ secrets.GITHUB_TOKEN }}
      DEMO: ${{ 'secrets.FAKE' }}
    steps:
      - uses: other/checkout@v7
        with:
          allow-unsafe-pr-checkout: true
      - run: echo fine
        env:
          ACTIONS_RUNNER_DEBUG: ${{ inputs.debug }}
`)
	findings, err := NewRuleEngine(nil).ExecuteRules(workflow, StandardRules())
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string][]int{
		"DEBUG_CONFIGURATION":            {3, 8, 15},
		"UNSAFE_PR_CHECKOUT":             {10},
		"CHECKOUT_CREDENTIALS_PERSISTED": {10},
		"JOB_SECRET_WITHOUT_ENVIRONMENT": {16},
	} {
		var got []int
		for _, f := range findingsWithRuleID(findings, id) {
			got = append(got, f.LineNumber)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: got lines %v, want %v", id, got, want)
		}
	}
}

func TestCheckoutPersistenceScope(t *testing.T) {
	wf := parseWorkflowFromYAML(t, `on: push
permissions: {contents: read}
jobs:
  end:
    permissions: write-all
    steps:
      - uses: actions/checkout@v4
  release:
    permissions: {contents: write}
    steps:
      - uses: actions/checkout@v6
      - run: make
  custom:
    steps:
      - uses: actions/checkout@v6
        with: {token: "${{ secrets.DEPLOY }}"}
      - run: make
  readonly:
    steps:
      - uses: actions/checkout@v4
      - run: make
  disabled:
    permissions: write-all
    steps:
      - uses: actions/checkout@v4
        with: {persist-credentials: false}
      - run: make
`)
	got := checkCheckoutPersistence(wf)
	if len(got) != 3 {
		t.Fatalf("wrong credential exposure scope: %+v", got)
	}
	want := map[string]Severity{"custom": Low, "release": Low, "end": Info}
	for _, f := range got {
		if want[f.JobName] != f.Severity {
			t.Errorf("%s: got %s, want %s", f.JobName, f.Severity, want[f.JobName])
		}
		delete(want, f.JobName)
	}
}

func TestInheritedSecretUse(t *testing.T) {
	wf := parseWorkflowFromYAML(t, `on: push
env:
  TOKEN: ${{ secrets.DEPLOY }}
jobs:
  use:
    steps:
      - run: deploy "$TOKEN"
  override:
    env: {TOKEN: other}
    steps:
      - run: deploy "$TOKEN"
  unused:
    steps:
      - run: echo "$TOKEN_NAME"
`)
	got := checkUnprotectedJobSecrets(wf)
	if len(got) != 1 || got[0].JobName != "use" {
		t.Fatalf("unexpected inherited secret use: %+v", got)
	}
}

func TestCheckoutUploadOrderAndStorage(t *testing.T) {
	for _, tc := range []struct {
		steps string
		want  Severity
	}{
		{"      - uses: actions/upload-artifact@v3\n        with: {path: .}\n      - uses: actions/checkout@v4", ""},
		{"      - uses: actions/checkout@v6\n      - uses: actions/upload-artifact@v3\n        with: {path: .}", Low},
		{"      - uses: actions/checkout@v4\n      - uses: actions/cache/save@v4\n        with: {path: .git/config}", High},
		{"      - uses: actions/checkout@v4\n      - uses: actions/cache/save@v4\n        with:\n          path: |\n            dist/\n            ~/.npm\n", ""},
	} {
		wf := parseWorkflowFromYAML(t, "on: push\njobs:\n  test:\n    steps:\n"+tc.steps)
		var got Severity
		for _, f := range checkArtipackedVulnerability(wf) {
			if f.RuleName == "Credential Persistence Risk" {
				got = f.Severity
			}
		}
		if got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.steps, got, tc.want)
		}
	}
}

func TestCheckoutCredentialExposureNotDuplicated(t *testing.T) {
	wf := parseWorkflowFromYAML(t, `on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: {persist-credentials: true}
      - uses: actions/upload-artifact@v3
        with: {path: '.'}`)
	if got := checkCheckoutPersistence(wf); len(got) != 0 {
		t.Fatalf("duplicated artifact warning: %+v", got)
	}
	for _, f := range checkArtipackedVulnerability(wf) {
		if f.LineNumber == 6 && f.Severity == High {
			return
		}
	}
	t.Fatal("missing credential persistence risk")
}
