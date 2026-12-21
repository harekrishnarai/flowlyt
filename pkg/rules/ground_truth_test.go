/*
Copyright 2025 Hare Krishna Rai

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package rules_test

import (
	"strings"
	"testing"

	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
)

// Ground-truth scenarios reproduced locally. Each case must produce at least
// one finding for the named class so that tightening a rule against the clean
// corpus cannot silently delete a genuine detection.
func TestGroundTruthClasses(t *testing.T) {
	tests := []struct {
		name     string
		ruleID   string
		yaml     string
		minSev   rules.Severity
		filter   func(rules.Finding) bool
		wantHits int
	}{
		{
			name:   "write-all permissions",
			ruleID: "BROAD_PERMISSIONS",
			yaml: `
name: write-all
on: push
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: make build
`,
			minSev:   rules.High,
			wantHits: 1,
		},
		{
			name:   "OIDC + contents over-permission",
			ruleID: "OIDC_OVERPERMISSION",
			yaml: `
name: oidc-overpermission
on: push
permissions:
  id-token: write
  contents: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: make build
`,
			minSev:   rules.High,
			wantHits: 1,
		},
		{
			name:   "secrets inherit on untrusted trigger",
			ruleID: "SECRETS_INHERIT",
			yaml: `
name: inherit-untrusted
on: pull_request_target
jobs:
  call:
    uses: org/repo/.github/workflows/deploy.yml@9f1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c
    secrets: inherit
`,
			minSev:   rules.High,
			wantHits: 1,
		},
		{
			name:   "secrets inherit on trusted trigger",
			ruleID: "SECRETS_INHERIT",
			yaml: `
name: inherit-trusted
on: push
jobs:
  call:
    uses: org/repo/.github/workflows/deploy.yml@9f1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c
    secrets: inherit
`,
			minSev:   rules.Medium,
			wantHits: 1,
		},
		{
			name:   "missing concurrency on deploy workflow",
			ruleID: "CONCURRENCY_LIMITS_MISSING",
			yaml: `
name: deploy
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: kubectl apply -f k8s/
`,
			minSev:   rules.Low,
			wantHits: 1,
		},
		{
			name:   "persisted checkout credentials with artifact upload",
			ruleID: "ARTIPACKED_VULNERABILITY",
			yaml: `
name: artifact
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/upload-artifact@v4
        with:
          path: .
          include-hidden-files: true
          retention-days: 1
`,
			minSev:   rules.High,
			filter:   func(f rules.Finding) bool { return strings.Contains(f.Description, "credentials") },
			wantHits: 1,
		},
		{
			name:   "cache write in PR with write permission",
			ruleID: "CACHE_WRITE_IN_PR_WORKFLOW",
			yaml: `
name: cache
on: pull_request
permissions:
  contents: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache@v4
        with:
          path: ~/.npm
          key: npm-${{ hashFiles('package-lock.json') }}
`,
			minSev:   rules.Low,
			wantHits: 1,
		},
		{
			name:   "PR data reaches a run step under pull_request_target",
			ruleID: "INSECURE_PULL_REQUEST_TARGET",
			yaml: `
name: prt
on: pull_request_target
permissions:
  contents: read
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "${{ github.event.pull_request.title }}"
`,
			minSev:   rules.High,
			wantHits: 1,
		},
		{
			name:   "untrusted trigger with PR data reaching a step",
			ruleID: "UNTRUSTED_TRIGGER",
			yaml: `
name: prt-trigger
on: pull_request_target
permissions:
  contents: read
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
`,
			minSev:   rules.Low,
			wantHits: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings := findingsFor(t, tt.ruleID, tt.yaml)
			hits := 0
			for _, f := range findings {
				if tt.filter != nil && !tt.filter(f) {
					continue
				}
				hits++
				if severityRank(f.Severity) < severityRank(tt.minSev) {
					t.Errorf("severity %s below expected minimum %s", f.Severity, tt.minSev)
				}
			}
			if hits != tt.wantHits {
				t.Fatalf("%s: want %d finding(s), got %d (%v)", tt.ruleID, tt.wantHits, hits, findings)
			}
		})
	}
}

func severityRank(s rules.Severity) int {
	switch s {
	case rules.Critical:
		return 5
	case rules.High:
		return 4
	case rules.Medium:
		return 3
	case rules.Low:
		return 2
	case rules.Info:
		return 1
	}
	return 0
}
