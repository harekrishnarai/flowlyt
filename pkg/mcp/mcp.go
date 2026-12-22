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

// Package mcp exposes Flowlyt's workflow analysis as a Model Context Protocol
// server over stdio (newline-delimited JSON-RPC 2.0).
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/harekrishnarai/flowlyt/v2/pkg/agentconfig"
	"github.com/harekrishnarai/flowlyt/v2/pkg/constants"
	"github.com/harekrishnarai/flowlyt/v2/pkg/dependabot"
	"github.com/harekrishnarai/flowlyt/v2/pkg/gitlab"
	"github.com/harekrishnarai/flowlyt/v2/pkg/parser"
	"github.com/harekrishnarai/flowlyt/v2/pkg/report"
	"github.com/harekrishnarai/flowlyt/v2/pkg/rules"
	"github.com/harekrishnarai/flowlyt/v2/pkg/suppress"
	"github.com/harekrishnarai/flowlyt/v2/pkg/taint"
)

// protocol versions this server understands.
const (
	latestProtocolVersion = "2025-06-18"
	// maxMessageSize bounds a single JSON-RPC line. Workflows are embedded in
	// tool arguments, so the default scanner limit (64 KiB) is too small.
	maxMessageSize = 16 << 20
)

var supportedProtocolVersions = map[string]bool{
	"2024-11-05": true,
	"2025-03-26": true,
	"2025-06-18": true,
}

// Server speaks MCP over a pair of streams. It is safe to embed in a CLI
// command: all diagnostics go to stderr, never to the protocol stream.
type Server struct {
	in       io.Reader
	out      io.Writer
	version  string
	writeErr error
}

// NewServer creates an MCP server reading requests from in and writing
// responses to out. version is reported as the serverInfo version.
func NewServer(in io.Reader, out io.Writer, version string) *Server {
	return &Server{in: in, out: out, version: version}
}

// Serve processes newline-delimited JSON-RPC messages until the input closes.
func (s *Server) Serve() error {
	return s.ServeContext(context.Background())
}

// ServeContext is Serve with cancellation. It returns ctx.Err() when ctx is
// done, which lets a signal handler stop the server even while stdin stays
// open (an MCP client may hold the pipe open indefinitely). The stdin reader
// stays blocked in the background until the process exits; that is expected,
// since a read from an open pipe cannot be canceled.
func (s *Server) ServeContext(ctx context.Context) error {
	type readResult struct {
		line []byte
		err  error
	}
	lines := make(chan readResult)
	go func() {
		scanner := bufio.NewScanner(s.in)
		scanner.Buffer(make([]byte, 64*1024), maxMessageSize)
		for scanner.Scan() {
			line := []byte(strings.TrimSpace(scanner.Text()))
			select {
			case lines <- readResult{line: line}:
			case <-ctx.Done():
				return
			}
		}
		err := scanner.Err()
		if err == nil {
			err = io.EOF
		}
		select {
		case lines <- readResult{err: err}:
		case <-ctx.Done():
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case result := <-lines:
			if result.err != nil {
				return s.handleReadError(result.err)
			}
			if len(result.line) == 0 {
				continue
			}
			s.handleLine(result.line)
			if s.writeErr != nil {
				// The client closed the stream; there is nobody left to answer.
				return s.writeErr
			}
		}
	}
}

// handleReadError converts a scanner failure into the server's exit behavior.
func (s *Server) handleReadError(err error) error {
	if err == nil || errors.Is(err, io.EOF) {
		return nil
	}
	if errors.Is(err, bufio.ErrTooLong) {
		// The line cannot be parsed, but the client still deserves a
		// JSON-RPC error rather than a silent disconnect.
		s.write(response{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32600, Message: "Invalid Request: message too large"},
		})
		return nil
	}
	if errors.Is(err, syscall.EPIPE) {
		return nil
	}
	return err
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  interface{}     `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (s *Server) handleLine(line []byte) {
	var req request
	if err := json.Unmarshal(line, &req); err != nil {
		s.write(response{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32700, Message: "Parse error: " + err.Error()},
		})
		return
	}

	// One malformed request must not take the whole server down with it.
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "flowlyt mcp: panic handling %q: %v\n", req.Method, r)
			if !req.isNotification() {
				s.write(response{
					JSONRPC: "2.0",
					ID:      req.ID,
					Error:   &rpcError{Code: -32603, Message: "Internal error"},
				})
			}
		}
	}()

	switch req.Method {
	case "initialize":
		s.respond(req, s.initialize(req.Params))
	case "notifications/initialized":
		// Notification: no response.
	case "ping":
		s.respond(req, map[string]interface{}{})
	case "tools/list":
		s.respond(req, map[string]interface{}{"tools": toolDefinitions()})
	case "tools/call":
		result, rpcErr := s.callTool(req.Params)
		if rpcErr != nil {
			s.respondError(req, rpcErr)
			return
		}
		s.respond(req, result)
	default:
		if !req.isNotification() {
			s.respondError(req, &rpcError{Code: -32601, Message: "Method not found: " + req.Method})
		}
	}
}

// isNotification reports whether the message has no request id. A JSON null id
// is a notification too: only an actual id expects a response.
func (r request) isNotification() bool {
	return r.ID == nil || string(r.ID) == "null"
}

// respond writes a result for requests. Notifications are silently dropped.
func (s *Server) respond(req request, result interface{}) {
	if req.isNotification() {
		return
	}
	s.write(response{JSONRPC: "2.0", ID: req.ID, Result: result})
}

func (s *Server) respondError(req request, rpcErr *rpcError) {
	if req.isNotification() {
		return
	}
	s.write(response{JSONRPC: "2.0", ID: req.ID, Error: rpcErr})
}

func (s *Server) write(resp response) {
	data, err := json.Marshal(resp)
	if err != nil {
		fmt.Fprintf(os.Stderr, "flowlyt mcp: failed to marshal response: %v\n", err)
		return
	}
	if _, err := s.out.Write(append(data, '\n')); err != nil {
		if errors.Is(err, syscall.EPIPE) {
			// The client went away; stop serving without a noisy error.
			s.writeErr = err
			return
		}
		fmt.Fprintf(os.Stderr, "flowlyt mcp: failed to write response: %v\n", err)
	}
}

func (s *Server) initialize(params json.RawMessage) map[string]interface{} {
	var initParams struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(params, &initParams); err != nil {
		fmt.Fprintf(os.Stderr, "flowlyt mcp: ignoring invalid initialize params: %v\n", err)
	}

	version := initParams.ProtocolVersion
	if !supportedProtocolVersions[version] {
		version = latestProtocolVersion
	}

	return map[string]interface{}{
		"protocolVersion": version,
		"capabilities": map[string]interface{}{
			"tools": map[string]interface{}{},
		},
		"serverInfo": map[string]interface{}{
			"name":    "flowlyt",
			"version": s.version,
		},
	}
}

// ---- tools ----

type toolDefinition struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	InputSchema map[string]interface{} `json:"inputSchema"`
}

var severityEnum = []string{
	constants.SeverityInfo,
	constants.SeverityLow,
	constants.SeverityMedium,
	constants.SeverityHigh,
	constants.SeverityCritical,
}

func toolDefinitions() []toolDefinition {
	return []toolDefinition{
		{
			Name: "scan_workflow",
			Description: "Scan a single CI/CD workflow's YAML content for security issues. " +
				"Use this when you have the workflow text in hand (from a file, a diff, or generated content) " +
				"and want Flowlyt's findings without touching the filesystem.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"workflow": map[string]interface{}{
						"type":        "string",
						"description": "Complete YAML content of the workflow to scan.",
					},
					"filename": map[string]interface{}{
						"type":        "string",
						"description": "Display name for the workflow, used in finding paths (default: workflow.yml).",
					},
					"platform": map[string]interface{}{
						"type":        "string",
						"enum":        []string{constants.PlatformGitHub, constants.PlatformGitLab},
						"default":     constants.PlatformGitHub,
						"description": "CI/CD platform the YAML belongs to.",
					},
					"min_severity": map[string]interface{}{
						"type":        "string",
						"enum":        severityEnum,
						"description": "Only return findings at or above this severity (case-insensitive).",
					},
				},
				"required":             []string{"workflow"},
				"additionalProperties": false,
			},
		},
		{
			Name: "scan_repo",
			Description: "Scan a local repository's CI/CD workflows, agent configuration and (on GitHub) Dependabot configuration for security issues. " +
				"Use this when you have a checkout on disk and want the same analysis Flowlyt's CLI performs, " +
				"including a severity summary.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path": map[string]interface{}{
						"type":        "string",
						"description": "Path to the repository directory.",
					},
					"platform": map[string]interface{}{
						"type":        "string",
						"enum":        []string{constants.PlatformGitHub, constants.PlatformGitLab},
						"default":     constants.PlatformGitHub,
						"description": "CI/CD platform to look for (GitHub Actions or GitLab CI).",
					},
					"min_severity": map[string]interface{}{
						"type":        "string",
						"enum":        severityEnum,
						"description": "Only return findings at or above this severity (case-insensitive).",
					},
				},
				"required":             []string{"path"},
				"additionalProperties": false,
			},
		},
		{
			Name: "list_rules",
			Description: "List the security rules Flowlyt can run, with their id, severity, category, platform, and description. " +
				"Use this to decide which rules apply before scanning or to explain a finding's rule id.",
			InputSchema: map[string]interface{}{
				"type":                 "object",
				"properties":           map[string]interface{}{},
				"additionalProperties": false,
			},
		},
	}
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolResult struct {
	Content []toolContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

func textResult(payload interface{}) toolResult {
	data, err := json.Marshal(payload)
	if err != nil {
		return errorResult(fmt.Sprintf("failed to encode result: %v", err))
	}
	return toolResult{Content: []toolContent{{Type: "text", Text: string(data)}}}
}

func errorResult(message string) toolResult {
	return toolResult{
		Content: []toolContent{{Type: "text", Text: message}},
		IsError: true,
	}
}

func (s *Server) callTool(params json.RawMessage) (toolResult, *rpcError) {
	var call struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &call); err != nil {
		return toolResult{}, &rpcError{Code: -32602, Message: "Invalid params: " + err.Error()}
	}
	if len(call.Arguments) == 0 {
		call.Arguments = json.RawMessage("{}")
	}

	switch call.Name {
	case "scan_workflow":
		return scanWorkflowTool(call.Arguments), nil
	case "scan_repo":
		return scanRepoTool(call.Arguments), nil
	case "list_rules":
		return listRulesTool(), nil
	default:
		return toolResult{}, &rpcError{Code: -32602, Message: "Unknown tool: " + call.Name}
	}
}

type scanOutput struct {
	Platform string               `json:"platform"`
	File     string               `json:"file,omitempty"`
	Path     string               `json:"path,omitempty"`
	Files    int                  `json:"workflowsScanned,omitempty"`
	Summary  report.ResultSummary `json:"summary"`
	Findings []rules.Finding      `json:"findings"`
}

func scanWorkflowTool(args json.RawMessage) toolResult {
	var input struct {
		Workflow    string `json:"workflow"`
		Filename    string `json:"filename"`
		Platform    string `json:"platform"`
		MinSeverity string `json:"min_severity"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return errorResult("invalid arguments: " + err.Error())
	}
	if strings.TrimSpace(input.Workflow) == "" {
		return errorResult("workflow is required and must be non-empty YAML")
	}

	platform, err := normalizePlatform(input.Platform)
	if err != nil {
		return errorResult(err.Error())
	}
	filename := input.Filename
	if filename == "" {
		filename = "workflow.yml"
	}

	content := []byte(input.Workflow)
	var workflow parser.WorkflowFile
	if platform == constants.PlatformGitLab {
		workflow, err = gitlab.ParseGitLabWorkflowContent(content, filename)
	} else {
		workflow = parser.WorkflowFile{Path: filename, Name: filename, Content: content}
		err = parser.ParseWorkflowYAML(&workflow)
	}
	if err != nil {
		return errorResult("failed to parse workflow: " + err.Error())
	}

	findings, err := executeRules([]parser.WorkflowFile{workflow}, platform)
	if err != nil {
		return errorResult(err.Error())
	}
	output := scanOutput{Platform: platform, File: filename, Findings: findings}
	return output.result(suppress.Sources{workflow.Path: workflow.Content}, input.MinSeverity)
}

func scanRepoTool(args json.RawMessage) toolResult {
	var input struct {
		Path        string `json:"path"`
		Platform    string `json:"platform"`
		MinSeverity string `json:"min_severity"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return errorResult("invalid arguments: " + err.Error())
	}
	if strings.TrimSpace(input.Path) == "" {
		return errorResult("path is required")
	}

	platform, err := normalizePlatform(input.Platform)
	if err != nil {
		return errorResult(err.Error())
	}

	// Agent configuration is independent of the CI platform and may be the
	// only thing a repository carries.
	agentFiles, agentErr := agentconfig.Discover(input.Path)
	if agentErr != nil {
		agentFiles = nil
	}

	var workflows []parser.WorkflowFile
	var configs []dependabot.ConfigFile
	if platform == constants.PlatformGitLab {
		workflows, err = gitlab.FindGitLabWorkflows(input.Path)
		if err != nil && len(agentFiles) == 0 {
			return errorResult("failed to load workflows: " + err.Error())
		}
	} else {
		configs, err = dependabot.FindConfigs(input.Path)
		if err != nil {
			return errorResult("failed to load Dependabot configuration: " + err.Error())
		}
		workflows, err = parser.FindWorkflows(input.Path)
		if err != nil && (!errors.Is(err, parser.ErrNoWorkflows) || len(agentFiles)+len(configs) == 0) {
			return errorResult("failed to load workflows: " + err.Error())
		}
	}

	findings, err := executeRules(workflows, platform)
	if err != nil {
		return errorResult(err.Error())
	}
	if len(agentFiles) > 0 {
		agentFindings, agentRuleErr := executeAgentConfigRules(agentFiles)
		if agentRuleErr != nil {
			return errorResult(agentRuleErr.Error())
		}
		findings = append(findings, agentFindings...)
	}
	if len(configs) > 0 {
		findings = append(findings, dependabot.CheckAll(configs, nil)...)
	}
	output := scanOutput{Platform: platform, Path: input.Path, Files: len(workflows), Findings: findings}
	return output.result(repoSources(workflows, agentFiles, configs), input.MinSeverity)
}

func (output scanOutput) result(sources suppress.Sources, minSeverity string) toolResult {
	findings := report.DeduplicateFindings(output.Findings)
	findings, suppressed := suppress.Apply(findings, sources, suppress.Options{})
	findings, err := filterBySeverity(findings, minSeverity)
	if err != nil {
		return errorResult(err.Error())
	}
	output.Findings = report.SortFindingsBySeverity(findings)
	output.Summary = report.CalculateSummary(output.Findings)
	output.Summary.Suppressed = suppressed
	return textResult(output)
}

// repoSources exposes loaded file content to inline suppression.
func repoSources(workflows []parser.WorkflowFile, agentFiles []agentconfig.File, configs []dependabot.ConfigFile) suppress.Sources {
	sources := make(suppress.Sources, len(workflows)+len(agentFiles)+len(configs))
	for _, workflow := range workflows {
		if workflow.Path != "" {
			sources[workflow.Path] = workflow.Content
		}
	}
	for _, file := range agentFiles {
		if file.Path != "" {
			sources[file.Path] = file.Content
		}
	}
	for _, file := range configs {
		sources[file.Path] = file.Content
	}
	return sources
}

type ruleInfo struct {
	ID          string         `json:"id"`
	Severity    rules.Severity `json:"severity"`
	Category    rules.Category `json:"category"`
	Platform    rules.Platform `json:"platform"`
	Description string         `json:"description"`
}

func listRulesTool() toolResult {
	all := append(rules.StandardRules(), gitlab.GitLabRules()...)
	infos := make([]ruleInfo, 0, len(all))
	for _, rule := range all {
		infos = append(infos, ruleInfo{
			ID:          rule.ID,
			Severity:    rule.Severity,
			Category:    rule.Category,
			Platform:    rule.Platform,
			Description: rule.Description,
		})
	}
	return textResult(infos)
}

// executeRules runs the rule engine over the given workflows.
func executeRules(workflows []parser.WorkflowFile, platform string) ([]rules.Finding, error) {
	if len(workflows) == 0 {
		return nil, nil
	}
	allRules := rules.StandardRules()
	if platform == constants.PlatformGitLab {
		allRules = append(allRules, gitlab.GitLabRules()...)
	}
	allRules = rules.FilterRulesByPlatform(allRules, rules.StringToPlatform(platform))

	engine := rules.NewRuleEngine(nil)
	var findings []rules.Finding
	for _, workflow := range workflows {
		ruleFindings, err := engine.ExecuteRules(workflow, allRules)
		if err != nil {
			return nil, fmt.Errorf("failed to scan %s: %w", workflow.Path, err)
		}
		findings = append(findings, ruleFindings...)
	}

	// Taint analysis is GitHub Actions specific (GitLab pipelines have no
	// steps[].run), and its findings are deduplicated against the
	// pattern-based injection rule before merging.
	if platform != constants.PlatformGitLab {
		findings = append(findings, taint.Dedupe(taint.AnalyzeAll(workflows), findings)...)
	}

	return findings, nil
}

// executeAgentConfigRules audits AI agent and MCP configuration through the
// same rule engine as workflows, restricted to the AI_AGENT rule subset.
func executeAgentConfigRules(files []agentconfig.File) ([]rules.Finding, error) {
	agentRules := rules.FilterRulesByCategory(rules.StandardRules(), rules.AIAgent)
	if len(agentRules) == 0 {
		return nil, nil
	}

	engine := rules.NewRuleEngine(nil)
	engine.SetContextAware(false)

	var findings []rules.Finding
	for _, file := range files {
		workflow := parser.WorkflowFile{Path: file.Path, Name: file.Name, Content: file.Content}
		ruleFindings, err := engine.ExecuteRules(workflow, agentRules)
		if err != nil {
			return nil, fmt.Errorf("failed to scan %s: %w", file.Path, err)
		}
		findings = append(findings, ruleFindings...)
	}
	return findings, nil
}

func normalizePlatform(platform string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "", constants.PlatformGitHub:
		return constants.PlatformGitHub, nil
	case constants.PlatformGitLab:
		return constants.PlatformGitLab, nil
	default:
		return "", fmt.Errorf("unsupported platform %q (use github or gitlab)", platform)
	}
}

func filterBySeverity(findings []rules.Finding, minSeverity string) ([]rules.Finding, error) {
	if strings.TrimSpace(minSeverity) == "" {
		return findings, nil
	}

	threshold, ok := constants.SeverityLevels[strings.ToUpper(strings.TrimSpace(minSeverity))]
	if !ok {
		return nil, fmt.Errorf("invalid min_severity %q", minSeverity)
	}

	filtered := make([]rules.Finding, 0, len(findings))
	for _, finding := range findings {
		level, known := constants.SeverityLevels[string(finding.Severity)]
		if !known || level >= threshold {
			filtered = append(filtered, finding)
		}
	}
	return filtered, nil
}
