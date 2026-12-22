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
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/harekrishnarai/flowlyt/v2/pkg/analysis/astutil"
	"github.com/harekrishnarai/flowlyt/v2/pkg/config"
	"github.com/harekrishnarai/flowlyt/v2/pkg/github"
	"github.com/harekrishnarai/flowlyt/v2/pkg/parser"
	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
	"github.com/harekrishnarai/flowlyt/v2/pkg/shell"
	"github.com/harekrishnarai/flowlyt/v2/pkg/terminal"
)

// RepositoryFilter is now defined in the github package
type RepositoryFilter = github.RepositoryFilter

// RepositoryResult represents the analysis result for a single repository
type RepositoryResult struct {
	Repository     github.RepositoryInfo `json:"repository"`
	Findings       []rules.Finding       `json:"findings"`
	WorkflowsCount int                   `json:"workflows_count"`
	RulesCount     int                   `json:"rules_count"`
	Duration       time.Duration         `json:"duration"`
	Error          error                 `json:"error,omitempty"`
}

// OrganizationResult represents the analysis result for an entire organization
type OrganizationResult struct {
	Organization         string              `json:"organization"`
	ScanTime             time.Time           `json:"scan_time"`
	Duration             time.Duration       `json:"duration"`
	TotalRepositories    int                 `json:"total_repositories"`
	AnalyzedRepositories int                 `json:"analyzed_repositories"`
	SkippedRepositories  int                 `json:"skipped_repositories"`
	RepositoryResults    []RepositoryResult  `json:"repository_results"`
	Summary              OrganizationSummary `json:"summary"`
}

// OrganizationSummary provides aggregated statistics for an organization
type OrganizationSummary struct {
	TotalFindings      int                  `json:"total_findings"`
	FindingsBySeverity map[string]int       `json:"findings_by_severity"`
	FindingsByCategory map[string]int       `json:"findings_by_category"`
	RepositoriesByRisk map[string]int       `json:"repositories_by_risk"`
	TopFindings        []TopFinding         `json:"top_findings"`
	RiskDistribution   []RepositoryRiskInfo `json:"risk_distribution"`
}

// TopFinding represents frequently occurring security issues
type TopFinding struct {
	RuleID       string   `json:"rule_id"`
	RuleName     string   `json:"rule_name"`
	Severity     string   `json:"severity"`
	Count        int      `json:"count"`
	Repositories []string `json:"repositories"`
}

// RepositoryRiskInfo provides risk assessment for individual repositories
type RepositoryRiskInfo struct {
	Repository    github.RepositoryInfo `json:"repository"`
	RiskLevel     string                `json:"risk_level"` // LOW, MEDIUM, HIGH, CRITICAL
	FindingsCount int                   `json:"findings_count"`
	CriticalCount int                   `json:"critical_count"`
	HighCount     int                   `json:"high_count"`
	Score         float64               `json:"score"` // Risk score 0-100
}

// Analyzer handles organization-wide analysis
type Analyzer struct {
	client     *github.Client
	config     *config.Config
	maxWorkers int
	progress   bool
}

// NewAnalyzer creates a new organization analyzer
func NewAnalyzer(client *github.Client, cfg *config.Config, maxWorkers int, showProgress bool) *Analyzer {
	return &Analyzer{
		client:     client,
		config:     cfg,
		maxWorkers: maxWorkers,
		// Progress rewrites a line with \r, which only makes sense on an
		// interactive terminal; --no-progress arrives as showProgress=false.
		progress: showProgress && terminal.IsTerminalWriter(os.Stderr),
	}
}

// AnalyzeOrganization returns a partial result and an error when no repositories
// match or any selected repository could not be fully analyzed. Only discovery
// failures prevent a report from being produced.
func (a *Analyzer) AnalyzeOrganization(ctx context.Context, orgName string, filter RepositoryFilter) (*OrganizationResult, error) {
	startTime := time.Now()

	// Discover repositories
	repositories, err := a.client.DiscoverOrganizationRepositories(orgName, filter)
	if err != nil {
		return nil, fmt.Errorf("failed to discover repositories: %w", err)
	}

	if a.progress {
		fmt.Fprintf(os.Stderr, "📦 Discovered %d repositories in organization '%s'\n", len(repositories), orgName)
	}

	// Analyze repositories concurrently
	results := a.analyzeRepositoriesConcurrently(ctx, repositories)

	result := &OrganizationResult{
		Organization:      orgName,
		ScanTime:          startTime,
		TotalRepositories: len(repositories),
		RepositoryResults: results,
	}
	result.RecalculateSummary()
	result.Duration = time.Since(startTime)
	if !result.Complete() && ctx.Err() != nil {
		return result, ctx.Err()
	}
	err = result.coverageError()
	return result, err
}

// Complete reports whether every selected repository was analyzed successfully.
func (r *OrganizationResult) Complete() bool {
	return r.TotalRepositories > 0 && r.AnalyzedRepositories == r.TotalRepositories
}

func (r *OrganizationResult) coverageError() error {
	if r.Complete() {
		return nil
	}
	if r.TotalRepositories == 0 {
		return fmt.Errorf("organization analysis incomplete for %q: no repositories matched; check filters and access", r.Organization)
	}
	msg := fmt.Sprintf("organization analysis incomplete for %q: %d/%d repositories analyzed, %d skipped",
		r.Organization, r.AnalyzedRepositories, r.TotalRepositories, r.SkippedRepositories)
	for _, repo := range r.RepositoryResults {
		if repo.Error != nil {
			return fmt.Errorf("%s; %s: %v", msg, repo.Repository.FullName, repo.Error)
		}
	}
	return fmt.Errorf("%s", msg)
}

// analyzeRepositoriesConcurrently processes multiple repositories in parallel
func (a *Analyzer) analyzeRepositoriesConcurrently(ctx context.Context, repositories []github.RepositoryInfo) []RepositoryResult {
	// Create channels for job distribution
	jobs := make(chan github.RepositoryInfo, len(repositories))
	results := make(chan RepositoryResult, len(repositories))

	// Determine number of workers
	numWorkers := a.maxWorkers
	if numWorkers <= 0 {
		numWorkers = 4 // Default for organization analysis
	}
	if numWorkers > len(repositories) {
		numWorkers = len(repositories)
	}

	// Start workers
	var wg sync.WaitGroup
	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go a.repositoryWorker(ctx, &wg, jobs, results)
	}

	// Send jobs
	go func() {
		defer close(jobs)
		for _, repo := range repositories {
			select {
			case jobs <- repo:
			case <-ctx.Done():
				return
			}
		}
	}()

	// Collect results
	var repoResults []RepositoryResult
	completed := 0

	for completed < len(repositories) {
		select {
		case result := <-results:
			repoResults = append(repoResults, result)
			completed++

			if a.progress {
				fmt.Fprintf(os.Stderr, "\r🔍 Processed repositories: %d/%d", completed, len(repositories))
				if completed == len(repositories) {
					fmt.Fprintln(os.Stderr) // New line when complete
				}
			}

		case <-ctx.Done():
			// Context canceled, stop waiting
			return repoResults
		}
	}

	// Wait for all workers to finish
	wg.Wait()
	close(results)

	return repoResults
}

// repositoryWorker processes individual repository analysis jobs
func (a *Analyzer) repositoryWorker(ctx context.Context, wg *sync.WaitGroup, jobs <-chan github.RepositoryInfo, results chan<- RepositoryResult) {
	defer wg.Done()

	for repo := range jobs {
		select {
		case <-ctx.Done():
			return
		default:
		}

		result := a.analyzeRepository(ctx, repo)

		select {
		case results <- result:
		case <-ctx.Done():
			return
		}
	}
}

// analyzeRepository performs security analysis on a single repository
func (a *Analyzer) analyzeRepository(ctx context.Context, repo github.RepositoryInfo) RepositoryResult {
	startTime := time.Now()

	result := RepositoryResult{
		Repository: repo,
		Findings:   []rules.Finding{},
		Duration:   0,
	}

	// Parse repository URL to get owner and repo name
	owner, repoName, err := github.ParseRepositoryURL(repo.CloneURL)
	if err != nil {
		result.Error = fmt.Errorf("failed to parse repository URL: %w", err)
		result.Duration = time.Since(startTime)
		return result
	}

	// Fetch workflow files directly via API (much faster than cloning).
	// Organization scans always use each repository's default branch.
	workflowContents, err := a.client.GetWorkflowFilesContents(owner, repoName, "")
	if err != nil {
		result.Error = fmt.Errorf("failed to fetch workflow files: %w", err)
		result.Duration = time.Since(startTime)
		return result
	}

	workflowFiles := make([]parser.WorkflowFile, 0, len(workflowContents))
	for filename, content := range workflowContents {
		workflow := parser.Workflow{}
		if parseErr := yaml.Unmarshal(content, &workflow); parseErr != nil {
			// Keep scanning valid workflows, but don't count this repository as covered.
			if result.Error == nil {
				result.Error = fmt.Errorf("failed to parse %s: %w", filename, parseErr)
			}
			continue
		}

		workflowFiles = append(workflowFiles, parser.WorkflowFile{
			Path:            filename,
			Name:            filename,
			Content:         content,
			Workflow:        workflow,
			RepositoryOwner: owner, // Set the repository owner for internal action detection
		})
	}

	result.WorkflowsCount = len(workflowFiles)
	if result.WorkflowsCount == 0 {
		result.Duration = time.Since(startTime)
		return result
	}

	// Perform actual workflow analysis
	allFindings := []rules.Finding{}

	standardRules := rules.StandardRules()

	for _, workflowFile := range workflowFiles {
		for _, rule := range standardRules {
			if a.config.IsRuleEnabled(rule.ID) {
				findings := rule.Check(workflowFile)
				allFindings = append(allFindings, findings...)
			}
		}

		// Apply shell analysis
		shellAnalyzer := shell.NewAnalyzer()
		shellFindings := shellAnalyzer.Analyze(workflowFile)

		for _, finding := range shellFindings {
			if a.config.IsRuleEnabled(finding.RuleID) {
				allFindings = append(allFindings, finding)
			}
		}
	}

	// Enrich using AST insights (reachability, metadata, data flow)
	if insights := astutil.CollectInsights(workflowFiles); len(insights) > 0 {
		if filtered, suppressed := astutil.FilterFindingsByReachability(insights, allFindings); suppressed > 0 {
			allFindings = filtered
		}

		allFindings = astutil.EnrichFindingsWithMetadata(allFindings, insights)

		if astFlows := astutil.GenerateDataFlowFindings(insights); len(astFlows) > 0 {
			allFindings = append(allFindings, filterEnabledByRule(astFlows, a.config)...)
		}
	}

	// Enhance findings with GitHub URLs using branch/sha-aware builder
	repoRefURL := fmt.Sprintf("https://github.com/%s/%s", owner, repoName)
	// Use the default branch from repository info, fallback to "main" if not available
	branch := repo.DefaultBranch
	if strings.TrimSpace(branch) == "" {
		branch = "main"
	}
	for i := range allFindings {
		allFindings[i].GitHubURL = github.GenerateFileURLWithBranch(repoRefURL, allFindings[i].FilePath, allFindings[i].LineNumber, branch)
		// Extract context fields for AI analysis (simplified defaults)
		allFindings[i].Trigger = "push"
		allFindings[i].RunnerType = "github"
		allFindings[i].FileContext = fmt.Sprintf("Repository: %s/%s", owner, repoName)
	}

	result.Findings = allFindings
	result.RulesCount = len(standardRules)
	result.Duration = time.Since(startTime)
	return result
}

func filterEnabledByRule(findings []rules.Finding, cfg *config.Config) []rules.Finding {
	enabled := make([]rules.Finding, 0, len(findings))
	for _, finding := range findings {
		if cfg.IsRuleEnabled(finding.RuleID) {
			enabled = append(enabled, finding)
		}
	}
	return enabled
}

// RecalculateSummary recomputes the aggregated summary and repository counts
// from the current RepositoryResults. Call this after findings have been
// mutated in place (for example, by AI verification) so the summary reflects
// those changes. The summary is fully derived from the results and the
// calculation helpers hold no Analyzer state, so a zero-value Analyzer is safe.
func (r *OrganizationResult) RecalculateSummary() {
	var a Analyzer
	r.Summary = a.calculateSummary(r.RepositoryResults)
	r.AnalyzedRepositories = a.countAnalyzedRepositories(r.RepositoryResults)
	// Cancellation can leave selected repositories without a result.
	r.TotalRepositories = max(r.TotalRepositories, len(r.RepositoryResults))
	r.SkippedRepositories = r.TotalRepositories - r.AnalyzedRepositories
}

// calculateSummary computes organization-level statistics
func (a *Analyzer) calculateSummary(results []RepositoryResult) OrganizationSummary {
	summary := OrganizationSummary{
		FindingsBySeverity: make(map[string]int),
		FindingsByCategory: make(map[string]int),
		RepositoriesByRisk: make(map[string]int),
		TopFindings:        []TopFinding{},
		RiskDistribution:   []RepositoryRiskInfo{},
	}

	findingCounts := make(map[string]map[string]int) // ruleID -> repository -> count

	// Process each repository result
	for _, result := range results {
		// Keep findings from valid workflows even when another failed to parse.
		repoFindings := len(result.Findings)
		summary.TotalFindings += repoFindings

		criticalCount := 0
		highCount := 0

		for _, finding := range result.Findings {
			severity := string(finding.Severity)
			category := string(finding.Category)

			summary.FindingsBySeverity[severity]++
			summary.FindingsByCategory[category]++

			// Track finding frequencies
			if findingCounts[finding.RuleID] == nil {
				findingCounts[finding.RuleID] = make(map[string]int)
			}
			findingCounts[finding.RuleID][result.Repository.FullName]++

			// Count high-risk findings
			if severity == "CRITICAL" {
				criticalCount++
			} else if severity == "HIGH" {
				highCount++
			}
		}

		if result.Error != nil {
			continue // Incomplete repositories cannot be classified as clean.
		}

		// Calculate repository risk level
		riskLevel := a.calculateRepositoryRiskLevel(repoFindings, criticalCount, highCount)
		summary.RepositoriesByRisk[riskLevel]++

		// Add to risk distribution
		summary.RiskDistribution = append(summary.RiskDistribution, RepositoryRiskInfo{
			Repository:    result.Repository,
			RiskLevel:     riskLevel,
			FindingsCount: repoFindings,
			CriticalCount: criticalCount,
			HighCount:     highCount,
			Score:         a.calculateRiskScore(repoFindings, criticalCount, highCount),
		})
	}

	// Generate top findings
	summary.TopFindings = a.generateTopFindings(findingCounts, results)

	return summary
}

// calculateRepositoryRiskLevel determines the risk level for a repository
func (a *Analyzer) calculateRepositoryRiskLevel(totalFindings, criticalCount, highCount int) string {
	if criticalCount > 0 {
		return "CRITICAL"
	}
	if highCount > 2 {
		return "HIGH"
	}
	if totalFindings > 5 {
		return "MEDIUM"
	}
	if totalFindings > 0 {
		return "LOW"
	}
	return "CLEAN"
}

// calculateRiskScore computes a numerical risk score (0-100)
func (a *Analyzer) calculateRiskScore(totalFindings, criticalCount, highCount int) float64 {
	score := float64(totalFindings)
	score += float64(criticalCount * 10) // Critical findings are worth 10 points each
	score += float64(highCount * 5)      // High findings are worth 5 points each

	// Cap at 100
	if score > 100 {
		score = 100
	}

	return score
}

// generateTopFindings identifies the most common security issues across the
// organization, returning the most frequent rules (by total occurrence) along
// with the repositories they affect.
func (a *Analyzer) generateTopFindings(findingCounts map[string]map[string]int, results []RepositoryResult) []TopFinding {
	// Look up rule name/severity by rule ID from the actual findings.
	type ruleMeta struct {
		name     string
		severity string
	}
	meta := make(map[string]ruleMeta)
	for _, result := range results {
		for _, finding := range result.Findings {
			if _, ok := meta[finding.RuleID]; !ok {
				meta[finding.RuleID] = ruleMeta{
					name:     finding.RuleName,
					severity: string(finding.Severity),
				}
			}
		}
	}

	// Aggregate per-rule totals and the set of affected repositories.
	topFindings := make([]TopFinding, 0, len(findingCounts))
	for ruleID, repoCounts := range findingCounts {
		total := 0
		repos := make([]string, 0, len(repoCounts))
		for repo, count := range repoCounts {
			total += count
			repos = append(repos, repo)
		}
		sort.Strings(repos) // deterministic ordering
		topFindings = append(topFindings, TopFinding{
			RuleID:       ruleID,
			RuleName:     meta[ruleID].name,
			Severity:     meta[ruleID].severity,
			Count:        total,
			Repositories: repos,
		})
	}

	// Sort by frequency (descending), breaking ties by rule ID for stable output.
	sort.Slice(topFindings, func(i, j int) bool {
		if topFindings[i].Count != topFindings[j].Count {
			return topFindings[i].Count > topFindings[j].Count
		}
		return topFindings[i].RuleID < topFindings[j].RuleID
	})

	const maxTopFindings = 10
	if len(topFindings) > maxTopFindings {
		topFindings = topFindings[:maxTopFindings]
	}

	return topFindings
}

// Helper methods

func (a *Analyzer) countAnalyzedRepositories(results []RepositoryResult) int {
	count := 0
	for _, result := range results {
		if result.Error == nil {
			count++
		}
	}
	return count
}

// ApplyRepositoryFilter checks if a repository matches the filter criteria
func ApplyRepositoryFilter(repo github.RepositoryInfo, filter RepositoryFilter) bool {
	// Check visibility filters
	if repo.IsPrivate && !filter.IncludePrivate {
		return false
	}
	if !repo.IsPrivate && !filter.IncludePublic {
		return false
	}

	// Check special repository types
	if repo.IsFork && !filter.IncludeForks {
		return false
	}
	if repo.IsArchived && !filter.IncludeArchived {
		return false
	}

	// Apply name filter if specified
	if filter.NameFilter != "" {
		matched, err := regexp.MatchString(filter.NameFilter, repo.Name)
		if err != nil || !matched {
			return false
		}
	}

	return true
}
