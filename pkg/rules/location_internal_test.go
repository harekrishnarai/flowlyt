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

package rules

import "testing"

func TestBuildYAMLPathIndex(t *testing.T) {
	content := []byte(`name: CI
jobs:
  build:
    steps:
      - run: echo hi
`)
	index := buildYAMLPathIndex(content)

	tests := map[int]string{
		1: "name",
		2: "jobs",
		3: "jobs.build",
		4: "jobs.build.steps",
		5: "jobs.build.steps[0].run",
	}
	for line, want := range tests {
		if got := index[line]; got != want {
			t.Errorf("line %d = %q, want %q", line, got, want)
		}
	}
}

func TestMostSpecificPathLeavesTiesEmpty(t *testing.T) {
	if got := mostSpecificPath(map[string]struct{}{"ab": {}, "cd": {}}); got != "" {
		t.Errorf("tied paths = %q, want empty", got)
	}
	if got := mostSpecificPath(map[string]struct{}{"a": {}, "a.b": {}}); got != "a.b" {
		t.Errorf("path = %q, want a.b", got)
	}
}
