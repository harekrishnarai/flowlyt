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

package parser

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// WorkflowFile represents a GitHub Actions workflow file
type WorkflowFile struct {
	Path            string
	Name            string
	Content         []byte
	Workflow        Workflow
	RepositoryOwner string // Owner/Organization of the repository
}

// Workflow represents the parsed structure of a GitHub Actions workflow file
type Workflow struct {
	Name        string                 `yaml:"name"`
	On          interface{}            `yaml:"on"`
	Env         map[string]string      `yaml:"env,omitempty"`
	Jobs        map[string]Job         `yaml:"jobs"`
	Permissions interface{}            `yaml:"permissions,omitempty"`
	Defaults    map[string]interface{} `yaml:"defaults,omitempty"`
	Concurrency interface{}            `yaml:"concurrency,omitempty"` // string group name or map with group/cancel-in-progress
}

// Job represents a job in a GitHub Actions workflow
type Job struct {
	Name            string                 `yaml:"name,omitempty"`
	RunsOn          interface{}            `yaml:"runs-on"`
	Permissions     interface{}            `yaml:"permissions,omitempty"`
	Needs           interface{}            `yaml:"needs,omitempty"`
	If              string                 `yaml:"if,omitempty"`
	Uses            string                 `yaml:"uses,omitempty"`
	With            map[string]interface{} `yaml:"with,omitempty"`
	Secrets         interface{}            `yaml:"secrets,omitempty"`
	Steps           []Step                 `yaml:"steps"`
	Env             map[string]string      `yaml:"env,omitempty"`
	Defaults        map[string]interface{} `yaml:"defaults,omitempty"`
	ContinueOnError interface{}            `yaml:"continue-on-error,omitempty"` // bool or ${{ }} expression
	Container       interface{}            `yaml:"container,omitempty"`
	Services        map[string]interface{} `yaml:"services,omitempty"`
	Strategy        map[string]interface{} `yaml:"strategy,omitempty"`
	Outputs         map[string]string      `yaml:"outputs,omitempty"`
	Environment     interface{}            `yaml:"environment,omitempty"`
	Concurrency     interface{}            `yaml:"concurrency,omitempty"` // string group name or map with group/cancel-in-progress
}

// Step represents a step in a GitHub Actions job
type Step struct {
	Name             string                 `yaml:"name,omitempty"`
	ID               string                 `yaml:"id,omitempty"`
	If               string                 `yaml:"if,omitempty"`
	Uses             string                 `yaml:"uses,omitempty"`
	UsesLine         int                    `yaml:"-" json:"-"`
	WithExpression   string                 `yaml:"-" json:"-"`
	EnvExpression    string                 `yaml:"-" json:"-"`
	Run              string                 `yaml:"run,omitempty"`
	Shell            string                 `yaml:"shell,omitempty"`
	With             map[string]interface{} `yaml:"with,omitempty"`
	Env              map[string]string      `yaml:"env,omitempty"`
	ContinueOnError  interface{}            `yaml:"continue-on-error,omitempty"` // bool or ${{ }} expression
	WorkingDirectory string                 `yaml:"working-directory,omitempty"`
}

// UnmarshalYAML keeps whole-map expressions separate from literal keys.
// An opaque env or with value must not discard the other steps in a workflow.
func (s *Step) UnmarshalYAML(node *yaml.Node) error {
	type plain Step
	*s = Step{}
	if node.Kind != yaml.MappingNode {
		return node.Decode((*plain)(s))
	}
	mapping := *node
	for i := 0; i < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]
		if key.Value == "uses" {
			s.UsesLine = key.Line
		}
		if (key.Value != "env" && key.Value != "with") || value.Kind != yaml.ScalarNode {
			continue
		}
		expr := strings.TrimSpace(value.Value)
		if !strings.HasPrefix(expr, "${{") || !strings.HasSuffix(expr, "}}") || strings.TrimSpace(expr[3:len(expr)-2]) == "" {
			continue
		}
		if s.EnvExpression == "" && s.WithExpression == "" {
			mapping.Content = append([]*yaml.Node(nil), node.Content...)
		}
		if key.Value == "env" {
			s.EnvExpression = expr
		} else {
			s.WithExpression = expr
		}
		// Keep the key so the decoder still rejects duplicate fields.
		mapping.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null"}
	}
	return mapping.Decode((*plain)(s))
}

// FindWorkflows searches for GitHub Actions workflow files in a repository
func FindWorkflows(repoPath string) ([]WorkflowFile, error) {
	workflowsDir := filepath.Join(repoPath, ".github", "workflows")

	// Check if workflows directory exists
	if _, err := os.Stat(workflowsDir); os.IsNotExist(err) {
		return nil, fmt.Errorf("no .github/workflows directory found in %s", repoPath)
	}

	// Find all YAML files in the workflows directory
	var workflows []WorkflowFile
	err := filepath.Walk(workflowsDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		// Skip directories
		if info.IsDir() {
			return nil
		}

		// Only process YAML files
		if !strings.HasSuffix(info.Name(), ".yml") && !strings.HasSuffix(info.Name(), ".yaml") {
			return nil
		}

		// Read the file
		content, err := os.ReadFile(path) //nolint:gosec // G122: scanning a trusted local path; the walk root is operator-controlled
		if err != nil {
			return fmt.Errorf("failed to read workflow file %s: %w", path, err)
		}

		// Parse the workflow. A single malformed file must not abort the whole
		// scan: skip it (with a warning) so the remaining workflows are analyzed.
		workflow := Workflow{}
		if err := yaml.Unmarshal(content, &workflow); err != nil {
			fmt.Fprintf(os.Stderr, "warning: skipping unparseable workflow %s: %v\n", path, err)
			return nil
		}

		// Add to the list of workflows
		workflows = append(workflows, WorkflowFile{
			Path:     path,
			Name:     info.Name(),
			Content:  content,
			Workflow: workflow,
		})

		return nil
	})

	if err != nil {
		return nil, fmt.Errorf("error searching for workflow files: %w", err)
	}

	if len(workflows) == 0 {
		return nil, fmt.Errorf("no workflow files found in %s", workflowsDir)
	}

	return workflows, nil
}

// ContinueOnErrorEnabled reports whether a continue-on-error value is
// statically true. GitHub Actions allows the field to be a boolean or a
// ${{ }} expression; expressions cannot be evaluated statically and are
// treated as not enabled.
func ContinueOnErrorEnabled(v interface{}) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return strings.EqualFold(strings.TrimSpace(t), "true")
	default:
		return false
	}
}

// ParseWorkflowYAML parses a workflow file's YAML content
func ParseWorkflowYAML(workflow *WorkflowFile) error {
	var parsedWorkflow Workflow

	if err := yaml.Unmarshal(workflow.Content, &parsedWorkflow); err != nil {
		return fmt.Errorf("failed to parse YAML: %w", err)
	}

	workflow.Workflow = parsedWorkflow
	return nil
}

// LoadWorkflowFromReader reads and parses a workflow from an arbitrary reader.
// It is the stdin-friendly counterpart of [LoadSingleWorkflow]: no filesystem
// access is involved and the caller supplies the display name used in findings.
func LoadWorkflowFromReader(r io.Reader, name string) ([]WorkflowFile, error) {
	content, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("failed to read workflow: %w", err)
	}

	if name == "" {
		name = "stdin.yml"
	}

	workflow := Workflow{}
	if err := yaml.Unmarshal(content, &workflow); err != nil {
		return nil, fmt.Errorf("failed to parse workflow %s: %w", name, err)
	}

	return []WorkflowFile{{
		Path:     name,
		Name:     filepath.Base(name),
		Content:  content,
		Workflow: workflow,
	}}, nil
}

// LoadSingleWorkflow loads and parses a single workflow file
func LoadSingleWorkflow(filePath string) ([]WorkflowFile, error) {
	// Check if file exists
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		return nil, fmt.Errorf("workflow file not found: %s", filePath)
	}

	// Read the file
	content, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read workflow file %s: %w", filePath, err)
	}

	// Make sure it's a YAML file
	if !strings.HasSuffix(filePath, ".yml") && !strings.HasSuffix(filePath, ".yaml") {
		return nil, fmt.Errorf("file %s does not have a YAML extension (.yml or .yaml)", filePath)
	}

	// Parse the workflow
	workflow := Workflow{}
	if err := yaml.Unmarshal(content, &workflow); err != nil {
		return nil, fmt.Errorf("failed to parse workflow file %s: %w", filePath, err)
	}

	// Create a workflow file object
	workflowFile := WorkflowFile{
		Path:     filePath,
		Name:     filepath.Base(filePath),
		Content:  content,
		Workflow: workflow,
	}

	return []WorkflowFile{workflowFile}, nil
}
