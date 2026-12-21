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
	index, _ := buildYAMLPathIndex(content)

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

func TestYAMLPathLeavesTiesEmpty(t *testing.T) {
	index, lines := buildYAMLPathIndex([]byte("a: {ab: 1, cd: 2}\nb: {ab: 1, cd: 2, xyz: 3}\n"))
	if lines["a.ab"] != 1 || lines["a.cd"] != 1 {
		t.Errorf("lost inline paths: %v", lines)
	}
	if index[1] != "" || index[2] != "b.xyz" {
		t.Errorf("want no path for tied keys and the longest path for line 2, got %v", index)
	}
}
