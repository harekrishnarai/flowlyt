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

package setup

import (
	"bytes"
	stderrors "errors"
	"os"
	"path/filepath"

	"github.com/harekrishnarai/flowlyt/v2/pkg/terminal"
	"github.com/harekrishnarai/flowlyt/v2/skills"
)

const (
	skillDirName  = "flowlyt"
	skillFileName = "SKILL.md"
)

// sharedSkillPath is the agent-agnostic skill location read by Codex and
// OpenCode (and any other tool following the .agents convention).
func sharedSkillPath(env environment) string {
	return filepath.Join(env.home, ".agents", "skills", skillDirName, skillFileName)
}

// claudeSkillPath is Claude Code's skill location.
func claudeSkillPath(env environment) string {
	return filepath.Join(env.home, ".claude", "skills", skillDirName, skillFileName)
}

// installSkills writes the embedded skill for the selected clients. Claude
// Code is linked to the shared file when the platform supports symlinks and
// copied otherwise. Repeated runs report unchanged files instead of rewriting.
func installSkills(t *terminal.Terminal, env environment, clients []Client, dryRun bool) error {
	shared, claude := skillConsumers(clients)
	if !shared && !claude {
		t.Info("Skill installation skipped: no agent client selected.")
		return nil
	}

	content := skills.Flowlyt
	sharedPath := sharedSkillPath(env)
	changed := false

	var errs []error
	if shared || claude {
		sharedChanged, err := installSkillFile(t, sharedPath, content, dryRun)
		changed = changed || sharedChanged
		errs = append(errs, err)
	}
	if claude {
		claudeChanged, err := installClaudeSkill(t, sharedPath, claudeSkillPath(env), content, dryRun)
		changed = changed || claudeChanged
		errs = append(errs, err)
	}

	if changed && !dryRun {
		for _, c := range clients {
			if hint := skillRestartHint(c); hint != "" {
				t.Printf("  %s\n", hint)
			}
		}
	}
	return stderrors.Join(errs...)
}

// skillConsumers reports whether the shared skill and the Claude Code skill
// are needed. With no detected client the shared, agent-agnostic location is
// still useful, so it is installed.
func skillConsumers(clients []Client) (shared, claude bool) {
	if len(clients) == 0 {
		return true, false
	}
	for _, c := range clients {
		switch c {
		case ClientCodex, ClientOpenCode:
			shared = true
		case ClientClaudeCode:
			shared, claude = true, true
		}
	}
	return shared, claude
}

// installSkillFile writes content to path when it differs and reports the
// outcome on the terminal. It reports whether the file changed.
func installSkillFile(t *terminal.Terminal, path string, content []byte, dryRun bool) (bool, error) {
	existing, err := os.ReadFile(path)
	switch {
	case err == nil && bytes.Equal(existing, content):
		t.Success("Agent skill")
		t.Printf("  Unchanged: %s\n", path)
		return false, nil
	case err != nil && !stderrors.Is(err, os.ErrNotExist):
		t.ErrorMsg("Agent skill")
		t.Errorf("  %s: %v\n", path, err)
		return false, err
	}

	if dryRun {
		t.Success("Agent skill [dry run]")
		t.Printf("  Would install to: %s\n", path)
		return true, nil
	}

	if err := writeFileAtomic(path, content, 0o644); err != nil {
		t.ErrorMsg("Agent skill")
		t.Errorf("  %s: %v\n", path, err)
		return false, err
	}
	t.Success("Agent skill")
	if existing != nil {
		t.Printf("  Updated: %s\n", path)
	} else {
		t.Printf("  Installed to: %s\n", path)
	}
	return true, nil
}

// installClaudeSkill makes Claude Code's skill path a symlink to the shared
// file when possible. An existing identical copy is left alone.
func installClaudeSkill(t *terminal.Terminal, sharedPath, path string, content []byte, dryRun bool) (bool, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			if target, err := os.Readlink(path); err == nil && filepath.Clean(target) == filepath.Clean(sharedPath) {
				t.Success("Agent skill (Claude Code)")
				t.Printf("  Unchanged: %s\n", path)
				return false, nil
			}
		} else if existing, err := os.ReadFile(path); err == nil && bytes.Equal(existing, content) {
			t.Success("Agent skill (Claude Code)")
			t.Printf("  Unchanged: %s\n", path)
			return false, nil
		}
	}

	if dryRun {
		t.Success("Agent skill (Claude Code) [dry run]")
		t.Printf("  Would link to: %s\n", sharedPath)
		return true, nil
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.ErrorMsg("Agent skill (Claude Code)")
		t.Errorf("  %s: %v\n", path, err)
		return false, err
	}
	// Replace a stale link or copy. A failed remove is only fatal if the
	// symlink attempt below also fails.
	_ = os.Remove(path)
	if err := os.Symlink(sharedPath, path); err == nil {
		t.Success("Agent skill (Claude Code)")
		t.Printf("  Linked to: %s\n", sharedPath)
		return true, nil
	}

	if err := writeFileAtomic(path, content, 0o644); err != nil {
		t.ErrorMsg("Agent skill (Claude Code)")
		t.Errorf("  %s: %v\n", path, err)
		return false, err
	}
	t.Success("Agent skill (Claude Code)")
	t.Printf("  Copied to: %s (symlinks unavailable)\n", path)
	return true, nil
}

// skillRestartHint tells the user how to pick up a newly installed skill.
func skillRestartHint(c Client) string {
	switch c {
	case ClientCodex:
		return "Restart your Codex session to load the Flowlyt skill."
	case ClientOpenCode:
		return "Restart your OpenCode session to load the Flowlyt skill."
	case ClientClaudeCode:
		return "Restart your Claude Code session to load the Flowlyt skill."
	default:
		return ""
	}
}
