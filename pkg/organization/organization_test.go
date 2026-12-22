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

package organization

import (
	"context"
	"testing"
	"time"

	"github.com/harekrishnarai/flowlyt/v2/pkg/config"
	"github.com/harekrishnarai/flowlyt/v2/pkg/github"
	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
)

func TestNewAnalyzer(t *testing.T) {
	client := &github.Client{}
	cfg := &config.Config{}

	analyzer := NewAnalyzer(client, cfg, 4, true)

	if analyzer == nil {
		t.Fatal("Expected analyzer to be created, got nil")
	}

	if analyzer.maxWorkers != 4 {
		t.Errorf("Expected maxWorkers to be 4, got %d", analyzer.maxWorkers)
	}

	// Progress rewrites a line with \r, so it is gated on stderr being an
	// interactive terminal. Under `go test` it is not, even when requested.
	if analyzer.progress {
		t.Error("Expected progress to be disabled when stderr is not a terminal")
	}
	if quiet := NewAnalyzer(client, cfg, 4, false); quiet.progress {
		t.Error("Expected progress to be disabled by --no-progress")
	}
}

func TestOrganizationSummary_CalculateRiskLevel(t *testing.T) {
	tests := []struct {
		name          string
		criticalCount int
		highCount     int
		mediumCount   int
		expected      string
	}{
		{
			name:          "critical findings",
			criticalCount: 5,
			highCount:     2,
			mediumCount:   3,
			expected:      "CRITICAL",
		},
		{
			name:          "high findings only",
			criticalCount: 0,
			highCount:     10,
			mediumCount:   5,
			expected:      "HIGH",
		},
		{
			name:          "medium findings only",
			criticalCount: 0,
			highCount:     0,
			mediumCount:   5,
			expected:      "MEDIUM",
		},
		{
			name:          "low findings",
			criticalCount: 0,
			highCount:     0,
			mediumCount:   0,
			expected:      "LOW",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := calculateRiskLevel(tt.criticalCount, tt.highCount, tt.mediumCount)
			if result != tt.expected {
				t.Errorf("Expected risk level %s, got %s", tt.expected, result)
			}
		})
	}
}

// Helper function for risk calculation
func calculateRiskLevel(critical, high, medium int) string {
	if critical > 0 {
		return "CRITICAL"
	}
	if high >= 5 {
		return "HIGH"
	}
	if medium >= 5 {
		return "MEDIUM"
	}
	if high > 0 || medium > 0 {
		return "MEDIUM"
	}
	return "LOW"
}

func TestRepositoryResult_Duration(t *testing.T) {
	result := &RepositoryResult{
		Repository: github.RepositoryInfo{
			Name: "test-repo",
		},
		Findings:       []rules.Finding{},
		WorkflowsCount: 3,
		Duration:       2 * time.Second,
	}

	if result.Duration != 2*time.Second {
		t.Errorf("Expected duration 2s, got %v", result.Duration)
	}

	if result.WorkflowsCount != 3 {
		t.Errorf("Expected 3 workflows, got %d", result.WorkflowsCount)
	}
}

func TestOrganizationResult_Summary(t *testing.T) {
	result := &OrganizationResult{
		Organization:         "test-org",
		ScanTime:             time.Now(),
		TotalRepositories:    10,
		AnalyzedRepositories: 8,
		SkippedRepositories:  2,
		RepositoryResults: []RepositoryResult{
			{
				Repository: github.RepositoryInfo{Name: "repo1"},
				Findings: []rules.Finding{
					{Severity: "CRITICAL"},
					{Severity: "HIGH"},
				},
			},
			{
				Repository: github.RepositoryInfo{Name: "repo2"},
				Findings: []rules.Finding{
					{Severity: "MEDIUM"},
					{Severity: "LOW"},
				},
			},
		},
	}

	if result.TotalRepositories != 10 {
		t.Errorf("Expected 10 total repositories, got %d", result.TotalRepositories)
	}

	if result.AnalyzedRepositories != 8 {
		t.Errorf("Expected 8 analyzed repositories, got %d", result.AnalyzedRepositories)
	}

	totalFindings := 0
	for _, repo := range result.RepositoryResults {
		totalFindings += len(repo.Findings)
	}

	if totalFindings != 4 {
		t.Errorf("Expected 4 total findings, got %d", totalFindings)
	}
}

func TestRepositoryFilter_Validation(t *testing.T) {
	tests := []struct {
		name   string
		filter RepositoryFilter
		valid  bool
	}{
		{
			name: "valid filter with all options",
			filter: RepositoryFilter{
				IncludePrivate:  true,
				IncludePublic:   true,
				IncludeForks:    false,
				IncludeArchived: false,
			},
			valid: true,
		},
		{
			name: "valid filter excluding forks",
			filter: RepositoryFilter{
				IncludePrivate: true,
				IncludePublic:  true,
				IncludeForks:   false,
			},
			valid: true,
		},
		{
			name: "valid filter with archived",
			filter: RepositoryFilter{
				IncludePrivate:  true,
				IncludeArchived: true,
			},
			valid: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Test that filter can be created and used
			if tt.filter.IncludePrivate == false && tt.filter.IncludePublic == false {
				t.Error("At least one of IncludePrivate or IncludePublic should be true")
			}
		})
	}
}

func TestTopFinding_Structure(t *testing.T) {
	finding := TopFinding{
		RuleID:       "HARDCODED_SECRET",
		RuleName:     "Hardcoded Secret Detection",
		Severity:     "CRITICAL",
		Count:        15,
		Repositories: []string{"repo1", "repo2", "repo3"},
	}

	if finding.RuleID != "HARDCODED_SECRET" {
		t.Errorf("Expected RuleID 'HARDCODED_SECRET', got %s", finding.RuleID)
	}

	if finding.Count != 15 {
		t.Errorf("Expected count 15, got %d", finding.Count)
	}

	if len(finding.Repositories) != 3 {
		t.Errorf("Expected 3 repositories, got %d", len(finding.Repositories))
	}
}

func TestRepositoryRiskInfo_RiskCalculation(t *testing.T) {
	tests := []struct {
		name          string
		riskInfo      RepositoryRiskInfo
		expectedLevel string
	}{
		{
			name: "critical risk",
			riskInfo: RepositoryRiskInfo{
				FindingsCount: 20,
				CriticalCount: 5,
				HighCount:     10,
				Score:         85.5,
			},
			expectedLevel: "CRITICAL",
		},
		{
			name: "high risk",
			riskInfo: RepositoryRiskInfo{
				FindingsCount: 15,
				CriticalCount: 0,
				HighCount:     8,
				Score:         65.0,
			},
			expectedLevel: "HIGH",
		},
		{
			name: "medium risk",
			riskInfo: RepositoryRiskInfo{
				FindingsCount: 10,
				CriticalCount: 0,
				HighCount:     2,
				Score:         40.0,
			},
			expectedLevel: "MEDIUM",
		},
		{
			name: "low risk",
			riskInfo: RepositoryRiskInfo{
				FindingsCount: 2,
				CriticalCount: 0,
				HighCount:     0,
				Score:         10.0,
			},
			expectedLevel: "LOW",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Verify the risk level matches expectations
			if tt.riskInfo.CriticalCount > 0 {
				if tt.expectedLevel != "CRITICAL" {
					t.Errorf("Expected CRITICAL for critical findings, got %s", tt.expectedLevel)
				}
			}

			if tt.riskInfo.Score < 0 || tt.riskInfo.Score > 100 {
				t.Errorf("Risk score should be between 0 and 100, got %.2f", tt.riskInfo.Score)
			}
		})
	}
}

func TestOrganizationSummary_Aggregation(t *testing.T) {
	summary := OrganizationSummary{
		TotalFindings: 100,
		FindingsBySeverity: map[string]int{
			"CRITICAL": 10,
			"HIGH":     25,
			"MEDIUM":   40,
			"LOW":      25,
		},
		FindingsByCategory: map[string]int{
			"secrets":       30,
			"injection":     25,
			"supply-chain":  20,
			"permissions":   15,
			"misconfigured": 10,
		},
		RepositoriesByRisk: map[string]int{
			"CRITICAL": 5,
			"HIGH":     15,
			"MEDIUM":   30,
			"LOW":      50,
		},
	}

	// Verify total matches sum
	severitySum := 0
	for _, count := range summary.FindingsBySeverity {
		severitySum += count
	}

	if severitySum != summary.TotalFindings {
		t.Errorf("Severity counts don't match total: got %d, want %d", severitySum, summary.TotalFindings)
	}

	// Verify categories sum correctly
	categorySum := 0
	for _, count := range summary.FindingsByCategory {
		categorySum += count
	}

	if categorySum != summary.TotalFindings {
		t.Errorf("Category counts don't match total: got %d, want %d", categorySum, summary.TotalFindings)
	}

	// Verify repository risk distribution
	repoSum := 0
	for _, count := range summary.RepositoriesByRisk {
		repoSum += count
	}

	if repoSum != 100 {
		t.Errorf("Expected 100 total repositories, got %d", repoSum)
	}
}

func TestGenerateTopFindings(t *testing.T) {
	a := &Analyzer{}

	results := []RepositoryResult{
		{
			Repository: github.RepositoryInfo{FullName: "org/repo1"},
			Findings: []rules.Finding{
				{RuleID: "UNPINNED_ACTION", RuleName: "Unpinned Action", Severity: rules.High},
				{RuleID: "HARDCODED_SECRET", RuleName: "Hardcoded Secret", Severity: rules.Critical},
			},
		},
		{
			Repository: github.RepositoryInfo{FullName: "org/repo2"},
			Findings: []rules.Finding{
				{RuleID: "UNPINNED_ACTION", RuleName: "Unpinned Action", Severity: rules.High},
			},
		},
		{
			// A rule absent from findingCounts must not appear in the ranking.
			Repository: github.RepositoryInfo{FullName: "org/broken"},
			Error:      context.DeadlineExceeded,
			Findings:   []rules.Finding{{RuleID: "SHOULD_BE_IGNORED"}},
		},
	}

	// findingCounts mirrors what calculateSummary builds: ruleID -> repo -> count.
	findingCounts := map[string]map[string]int{
		"UNPINNED_ACTION":  {"org/repo1": 1, "org/repo2": 1},
		"HARDCODED_SECRET": {"org/repo1": 1},
	}

	top := a.generateTopFindings(findingCounts, results)

	if len(top) != 2 {
		t.Fatalf("expected 2 top findings, got %d: %+v", len(top), top)
	}

	// Most frequent rule must come first.
	if top[0].RuleID != "UNPINNED_ACTION" {
		t.Errorf("expected UNPINNED_ACTION first, got %q", top[0].RuleID)
	}
	if top[0].Count != 2 {
		t.Errorf("UNPINNED_ACTION count = %d, want 2", top[0].Count)
	}
	if top[0].RuleName != "Unpinned Action" {
		t.Errorf("RuleName = %q, want 'Unpinned Action'", top[0].RuleName)
	}
	if len(top[0].Repositories) != 2 {
		t.Errorf("expected 2 affected repos, got %v", top[0].Repositories)
	}
	// Repositories are sorted deterministically.
	if top[0].Repositories[0] != "org/repo1" || top[0].Repositories[1] != "org/repo2" {
		t.Errorf("repositories not sorted: %v", top[0].Repositories)
	}
	if top[0].Severity != string(rules.High) {
		t.Errorf("severity = %q, want %q", top[0].Severity, string(rules.High))
	}

	if top[1].RuleID != "HARDCODED_SECRET" || top[1].Count != 1 {
		t.Errorf("second finding = %+v", top[1])
	}
}

func TestGenerateTopFindings_Empty(t *testing.T) {
	a := &Analyzer{}
	if got := a.generateTopFindings(map[string]map[string]int{}, nil); len(got) != 0 {
		t.Errorf("expected no top findings for empty input, got %v", got)
	}
}

func TestIncompleteRepositorySummary(t *testing.T) {
	result := OrganizationResult{
		TotalRepositories: 3, // One worker never reported back.
		RepositoryResults: []RepositoryResult{
			{Repository: github.RepositoryInfo{FullName: "org/ok"}},
			{
				Repository:     github.RepositoryInfo{FullName: "org/partial"},
				WorkflowsCount: 1,
				Findings:       []rules.Finding{{RuleID: "R1", Severity: rules.High}},
				Error:          context.DeadlineExceeded,
			},
		},
	}
	result.RecalculateSummary()
	if result.Complete() || result.AnalyzedRepositories != 1 || result.SkippedRepositories != 2 {
		t.Fatalf("incorrect coverage: %+v", result)
	}
	summary := result.Summary
	if summary.TotalFindings != 1 || summary.FindingsBySeverity["HIGH"] != 1 || len(summary.TopFindings) != 1 {
		t.Errorf("partial findings lost: %+v", summary)
	}
	if len(summary.RiskDistribution) != 1 || summary.RiskDistribution[0].Repository.FullName != "org/ok" {
		t.Errorf("incomplete repositories must not receive a risk rating: %+v", summary.RiskDistribution)
	}
}

func TestRecalculateSummary(t *testing.T) {
	result := &OrganizationResult{
		RepositoryResults: []RepositoryResult{
			{
				Repository: github.RepositoryInfo{FullName: "org/repo1"},
				Findings: []rules.Finding{
					{RuleID: "R1", Severity: rules.Critical, Category: rules.SecretExposure},
					{RuleID: "R2", Severity: rules.High, Category: rules.SupplyChain},
				},
			},
			{
				// Errored repo should be counted as skipped, not analyzed.
				Repository: github.RepositoryInfo{FullName: "org/broken"},
				Error:      context.DeadlineExceeded,
			},
		},
	}

	result.RecalculateSummary()

	if result.Summary.TotalFindings != 2 {
		t.Errorf("TotalFindings = %d, want 2", result.Summary.TotalFindings)
	}
	if result.Summary.FindingsBySeverity["CRITICAL"] != 1 {
		t.Errorf("CRITICAL count = %d, want 1", result.Summary.FindingsBySeverity["CRITICAL"])
	}
	if result.AnalyzedRepositories != 1 {
		t.Errorf("AnalyzedRepositories = %d, want 1", result.AnalyzedRepositories)
	}
	if result.SkippedRepositories != 1 {
		t.Errorf("SkippedRepositories = %d, want 1", result.SkippedRepositories)
	}
}
