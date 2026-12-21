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

package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/harekrishnarai/flowlyt/v2/pkg/opa"
	"github.com/harekrishnarai/flowlyt/v2/pkg/parser"
	"github.com/harekrishnarai/flowlyt/v2/pkg/platform"
	"github.com/harekrishnarai/flowlyt/v2/pkg/platform/github"
	"github.com/harekrishnarai/flowlyt/v2/pkg/platform/gitlab"
	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
)

// HybridEngine combines Go-native rules with OPA policies
type HybridEngine struct {
	platformRegistry *platform.PlatformRegistry
	goRuleEngine     *rules.RuleEngine
	opaEngine        *opa.Engine
	config           Config
}

// Config defines configuration for the hybrid engine
type Config struct {
	EnableGoRules   bool            `json:"enable_go_rules"`
	EnableOPARules  bool            `json:"enable_opa_rules"`
	GoRulesConfig   GoRulesConfig   `json:"go_rules_config"`
	OPARulesConfig  OPARulesConfig  `json:"opa_rules_config"`
	PlatformConfig  PlatformConfig  `json:"platform_config"`
	ReportingConfig ReportingConfig `json:"reporting_config"`
}

// GoRulesConfig configures Go-based rule execution
type GoRulesConfig struct {
	EnabledCategories []rules.Category `json:"enabled_categories"`
	DisabledRules     []string         `json:"disabled_rules"`
	CustomRules       []string         `json:"custom_rules"`
	PerformanceMode   bool             `json:"performance_mode"`
}

// OPARulesConfig configures OPA policy execution
type OPARulesConfig struct {
	PolicyPaths    []string `json:"policy_paths"`
	CustomPolicies []string `json:"custom_policies"`
	StrictMode     bool     `json:"strict_mode"`
}

// PlatformConfig configures platform support
type PlatformConfig struct {
	AutoDetect         bool     `json:"auto_detect"`
	SupportedPlatforms []string `json:"supported_platforms"`
	PreferredPlatform  string   `json:"preferred_platform"`
}

// ReportingConfig configures output and reporting
type ReportingConfig struct {
	Format          string `json:"format"`
	IncludeMetadata bool   `json:"include_metadata"`
	Verbose         bool   `json:"verbose"`
}

// AnalysisResult represents the combined analysis results
type AnalysisResult struct {
	Workflows        []*platform.Workflow `json:"workflows"`
	GoFindings       []rules.Finding      `json:"go_findings"`
	OPAFindings      []opa.Finding        `json:"opa_findings"`
	CombinedFindings []rules.Finding      `json:"combined_findings"`
	Statistics       Statistics           `json:"statistics"`
	Performance      PerformanceMetrics   `json:"performance"`
}

// Statistics provides analysis statistics
type Statistics struct {
	TotalWorkflows      int                    `json:"total_workflows"`
	PlatformBreakdown   map[string]int         `json:"platform_breakdown"`
	FindingsByCategory  map[rules.Category]int `json:"findings_by_category"`
	FindingsBySeverity  map[rules.Severity]int `json:"findings_by_severity"`
	GoRulesExecuted     int                    `json:"go_rules_executed"`
	OPAPoliciesExecuted int                    `json:"opa_policies_executed"`
}

// PerformanceMetrics tracks execution performance
type PerformanceMetrics struct {
	TotalExecutionTimeMs int64 `json:"total_execution_time_ms"`
	GoRulesTimeMs        int64 `json:"go_rules_time_ms"`
	OPATimeMs            int64 `json:"opa_time_ms"`
	PlatformDetectionMs  int64 `json:"platform_detection_ms"`
	WorkflowParsingMs    int64 `json:"workflow_parsing_ms"`
}

// NewHybridEngine creates a new hybrid engine
func NewHybridEngine(config Config) (*HybridEngine, error) {
	// Initialize platform registry
	registry := platform.NewPlatformRegistry()

	// Register supported platforms
	registry.Register(github.NewGitHubPlatform())
	registry.Register(gitlab.NewGitLabPlatform())

	// Initialize Go rule engine
	var goEngine *rules.RuleEngine
	if config.EnableGoRules {
		// This would normally use a config interface
		goEngine = rules.NewRuleEngine(nil) // For now, nil config
	}

	// Initialize OPA engine
	var opaEngine *opa.Engine
	if config.EnableOPARules {
		opaEngine = opa.NewEngine()

		// Load built-in policies
		if err := opaEngine.LoadPolicyFromFile(""); err != nil {
			return nil, fmt.Errorf("failed to load OPA policies: %w", err)
		}
	}

	return &HybridEngine{
		platformRegistry: registry,
		goRuleEngine:     goEngine,
		opaEngine:        opaEngine,
		config:           config,
	}, nil
}

// AnalyzeRepository analyzes a repository with both Go rules and OPA policies
func (he *HybridEngine) AnalyzeRepository(repoPath string) (*AnalysisResult, error) {
	result := &AnalysisResult{
		Statistics:  Statistics{PlatformBreakdown: make(map[string]int), FindingsByCategory: make(map[rules.Category]int), FindingsBySeverity: make(map[rules.Severity]int)},
		Performance: PerformanceMetrics{},
	}

	// Detect repository owner from git remote or path
	repoOwner := detectRepositoryOwner(repoPath)

	// Try each platform to find workflows
	var allWorkflows []*platform.Workflow

	for _, platformName := range he.platformRegistry.List() {
		platform, err := he.platformRegistry.Get(platformName)
		if err != nil {
			continue
		}

		workflowPaths, err := platform.DetectWorkflows(repoPath)
		if err != nil {
			continue // No workflows for this platform
		}

		// Parse workflows for this platform
		for _, workflowPath := range workflowPaths {
			workflow, err := platform.ParseWorkflow(workflowPath)
			if err != nil {
				continue // Skip invalid workflows
			}
			workflow.RepositoryOwner = repoOwner
			allWorkflows = append(allWorkflows, workflow)
			result.Statistics.PlatformBreakdown[workflow.Platform]++
		}
	}

	result.Workflows = allWorkflows
	result.Statistics.TotalWorkflows = len(result.Workflows)

	// Analyze with Go rules
	if he.config.EnableGoRules && he.goRuleEngine != nil {
		for _, workflow := range result.Workflows {
			goFindings, err := he.analyzeWithGoRules(workflow)
			if err != nil {
				return nil, fmt.Errorf("go rule analysis failed: %w", err)
			}
			result.GoFindings = append(result.GoFindings, goFindings...)
		}
	}

	// Analyze with OPA policies
	if he.config.EnableOPARules && he.opaEngine != nil {
		for _, workflow := range result.Workflows {
			opaFindings, err := he.opaEngine.EvaluateWorkflow(workflow)
			if err != nil {
				continue // Skip failed evaluations
			}
			result.OPAFindings = append(result.OPAFindings, opaFindings...)
		}
	}

	// Combine findings
	result.CombinedFindings = append(result.CombinedFindings, result.GoFindings...)
	for _, opaFinding := range result.OPAFindings {
		result.CombinedFindings = append(result.CombinedFindings, opaFinding.ToRulesFinding())
	}

	// Update statistics
	he.updateStatistics(&result.Statistics, result.CombinedFindings)

	return result, nil
}

// AnalyzeWorkflow analyzes a single workflow file
func (he *HybridEngine) AnalyzeWorkflow(workflowPath string) (*AnalysisResult, error) {
	result := &AnalysisResult{
		Statistics:  Statistics{PlatformBreakdown: make(map[string]int), FindingsByCategory: make(map[rules.Category]int), FindingsBySeverity: make(map[rules.Severity]int)},
		Performance: PerformanceMetrics{},
	}

	// Detect platform based on file path/name
	platformName := he.detectPlatformFromPath(workflowPath)
	detectedPlatform, err := he.platformRegistry.Get(platformName)
	if err != nil {
		return nil, fmt.Errorf("unsupported platform for workflow %s: %w", workflowPath, err)
	}

	// Parse workflow
	workflow, err := detectedPlatform.ParseWorkflow(workflowPath)
	if err != nil {
		return nil, fmt.Errorf("failed to parse workflow: %w", err)
	}

	// Attempt to set RepositoryOwner by walking up to find the repo root.
	// Terminate when filepath.Dir stops changing (the filesystem root), which
	// works on both Unix ("/") and Windows ("C:\\"). The previous `dir != "/"`
	// check never matched the Windows root and looped forever.
	if workflow.RepositoryOwner == "" {
		absPath, err := filepath.Abs(workflowPath)
		if err != nil {
			absPath = workflowPath
		}
		dir := filepath.Dir(absPath)
		for {
			if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
				workflow.RepositoryOwner = detectRepositoryOwner(dir)
				break
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break // reached the filesystem root
			}
			dir = parent
		}
	}

	result.Workflows = []*platform.Workflow{workflow}
	result.Statistics.TotalWorkflows = 1
	result.Statistics.PlatformBreakdown[workflow.Platform] = 1

	// Analyze with Go rules
	if he.config.EnableGoRules && he.goRuleEngine != nil {
		goFindings, err := he.analyzeWithGoRules(workflow)
		if err != nil {
			return nil, fmt.Errorf("go rule analysis failed: %w", err)
		}
		result.GoFindings = goFindings
	}

	// Analyze with OPA policies
	if he.config.EnableOPARules && he.opaEngine != nil {
		opaFindings, err := he.opaEngine.EvaluateWorkflow(workflow)
		if err == nil {
			result.OPAFindings = opaFindings
		}
	}

	// Combine findings
	result.CombinedFindings = append(result.CombinedFindings, result.GoFindings...)
	for _, opaFinding := range result.OPAFindings {
		result.CombinedFindings = append(result.CombinedFindings, opaFinding.ToRulesFinding())
	}

	// Update statistics
	he.updateStatistics(&result.Statistics, result.CombinedFindings)

	return result, nil
}

// analyzeWithGoRules analyzes a workflow using Go-based rules
func (he *HybridEngine) analyzeWithGoRules(workflow *platform.Workflow) ([]rules.Finding, error) {
	// Convert platform.Workflow to parser.WorkflowFile for compatibility
	// This is a bridge until we fully migrate to the new architecture
	workflowFile := he.convertToLegacyWorkflow(workflow)

	// Get standard rules
	standardRules := rules.StandardRules()

	// Execute rules
	if he.goRuleEngine != nil {
		return he.goRuleEngine.ExecuteRules(workflowFile, standardRules)
	}

	// Fallback: direct execution without config
	var allFindings []rules.Finding
	for _, rule := range standardRules {
		findings := rule.Check(workflowFile)
		allFindings = append(allFindings, findings...)
	}

	return allFindings, nil
}

// convertToLegacyWorkflow converts new platform.Workflow to legacy parser.WorkflowFile
func (he *HybridEngine) convertToLegacyWorkflow(workflow *platform.Workflow) parser.WorkflowFile {
	wf := parser.WorkflowFile{
		Path:            workflow.FilePath,
		Name:            workflow.Name,
		Content:         workflow.Content,
		RepositoryOwner: workflow.RepositoryOwner,
	}

	// Parse the YAML content into the Workflow struct for rule analysis
	if len(workflow.Content) > 0 {
		var parsed parser.Workflow
		if err := yaml.Unmarshal(workflow.Content, &parsed); err == nil {
			wf.Workflow = parsed
		}
	}

	return wf
}

// detectPlatformFromPath detects platform based on workflow file path
func (he *HybridEngine) detectPlatformFromPath(workflowPath string) string {
	path := strings.ToLower(workflowPath)

	if strings.Contains(path, ".github/workflows") {
		return "github-actions"
	}

	if strings.Contains(path, ".gitlab-ci.yml") || strings.Contains(path, ".gitlab-ci.yaml") {
		return "gitlab-ci"
	}

	// Check file extension and name patterns
	fileName := filepath.Base(path)
	if strings.HasPrefix(fileName, ".gitlab-ci") {
		return "gitlab-ci"
	}

	// Default to GitHub Actions for YAML files in workflows directory
	if strings.HasSuffix(fileName, ".yml") || strings.HasSuffix(fileName, ".yaml") {
		return "github-actions"
	}

	return "github-actions" // Default fallback
}

// updateStatistics updates analysis statistics
func (he *HybridEngine) updateStatistics(stats *Statistics, findings []rules.Finding) {
	for _, finding := range findings {
		stats.FindingsByCategory[finding.Category]++
		stats.FindingsBySeverity[finding.Severity]++
	}
}

// GetSupportedPlatforms returns list of supported platforms
func (he *HybridEngine) GetSupportedPlatforms() []string {
	return he.platformRegistry.List()
}

// GetGoRules returns available Go rules
func (he *HybridEngine) GetGoRules() []rules.Rule {
	return rules.StandardRules()
}

// GetOPAPolicies returns loaded OPA policies
func (he *HybridEngine) GetOPAPolicies() map[string]*opa.Policy {
	if he.opaEngine != nil {
		return he.opaEngine.GetPolicies()
	}
	return make(map[string]*opa.Policy)
}

// DefaultConfig returns a default configuration
func DefaultConfig() Config {
	return Config{
		EnableGoRules:  true,
		EnableOPARules: true,
		GoRulesConfig: GoRulesConfig{
			EnabledCategories: []rules.Category{
				rules.MaliciousPattern,
				rules.SecretExposure,
				rules.SupplyChain,
				rules.InjectionAttack,
				rules.PrivilegeEscalation,
			},
			PerformanceMode: false,
		},
		OPARulesConfig: OPARulesConfig{
			StrictMode: false,
		},
		PlatformConfig: PlatformConfig{
			AutoDetect:         true,
			SupportedPlatforms: []string{"github-actions", "gitlab-ci"},
		},
		ReportingConfig: ReportingConfig{
			Format:          "json",
			IncludeMetadata: true,
			Verbose:         false,
		},
	}
}

// detectRepositoryOwner attempts to determine the repository owner from
// the git remote URL. Falls back to the repository directory name if parsing fails.
func detectRepositoryOwner(repoPath string) string {
	// Try reading .git/config for remote origin URL
	gitConfigPath := filepath.Join(repoPath, ".git", "config")
	data, err := os.ReadFile(gitConfigPath)
	if err != nil {
		return ""
	}

	content := string(data)
	// Look for url = patterns in [remote "origin"] section
	lines := strings.Split(content, "\n")
	inOrigin := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == `[remote "origin"]` {
			inOrigin = true
			continue
		}
		if strings.HasPrefix(trimmed, "[") {
			inOrigin = false
			continue
		}
		if inOrigin && strings.HasPrefix(trimmed, "url") {
			// Extract URL
			parts := strings.SplitN(trimmed, "=", 2)
			if len(parts) != 2 {
				continue
			}
			url := strings.TrimSpace(parts[1])
			owner := ownerFromRemoteURL(url)
			if owner != "" {
				return owner
			}
		}
	}

	// Fallback: cannot determine owner without git remote — return empty
	// so same-org checks are skipped rather than making wrong assumptions
	return ""
}

// ownerFromRemoteURL extracts the owner/org from a git remote URL.
// Supports: https://github.com/owner/repo.git, git@github.com:owner/repo.git,
// ssh://git@github.com/owner/repo.git
func ownerFromRemoteURL(url string) string {
	// SSH scp-style format: git@github.com:owner/repo.git
	if strings.Contains(url, ":") && strings.Contains(url, "@") && !strings.HasPrefix(url, "ssh://") {
		colonIdx := strings.LastIndex(url, ":")
		path := url[colonIdx+1:]
		path = strings.TrimSuffix(path, ".git")
		parts := strings.Split(path, "/")
		if len(parts) >= 1 {
			return parts[0]
		}
	}

	// SSH URL format: ssh://git@github.com/owner/repo.git
	// HTTPS format: https://github.com/owner/repo.git
	url = strings.TrimSuffix(url, ".git")
	parts := strings.Split(url, "/")
	// URL like https://github.com/owner/repo → parts[len-2] is owner
	if len(parts) >= 4 {
		return parts[len(parts)-2]
	}

	return ""
}
