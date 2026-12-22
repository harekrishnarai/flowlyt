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
	"io"
	"strings"
	"testing"

	"github.com/harekrishnarai/flowlyt/v2/pkg/terminal"
)

func TestBannerContent(t *testing.T) {
	var out bytes.Buffer
	PrintBanner(terminal.New(&out, io.Discard), "2.3.1", "5b2b49d1a2c3")

	got := out.String()
	for _, want := range []string{
		"From Hare Krishna Rai (github.com/harekrishnarai)",
		"version: v2.3.1",
		"commit: 5b2b49d",
		wordmark[0],
		wordmark[len(wordmark)-1],
	} {
		if !strings.Contains(got, want) {
			t.Errorf("banner missing %q:\n%s", want, got)
		}
	}
	if strings.Count(got, "version:") != 1 {
		t.Errorf("banner repeats the version line:\n%s", got)
	}
}

func TestBannerUnknownMetadata(t *testing.T) {
	var out bytes.Buffer
	PrintBanner(terminal.New(&out, io.Discard), "", "")

	got := out.String()
	if !strings.Contains(got, "version: unknown") || !strings.Contains(got, "commit: unknown") {
		t.Errorf("banner should fall back to unknown:\n%s", got)
	}
}

func TestBannerDoesNotDoubleVPrefix(t *testing.T) {
	var out bytes.Buffer
	PrintBanner(terminal.New(&out, io.Discard), "v2.3.1", "abc1234")

	if strings.Contains(out.String(), "vv2.3.1") {
		t.Errorf("banner doubled the v prefix:\n%s", out.String())
	}
}

// NO_COLOR wins even over FORCE_COLOR, so the banner stays plain text in logs.
func TestBannerHonorsNoColor(t *testing.T) {
	t.Setenv("FORCE_COLOR", "1")
	t.Setenv("NO_COLOR", "1")

	var out bytes.Buffer
	PrintBanner(terminal.New(&out, io.Discard), "2.3.1", "abc1234")

	if strings.Contains(out.String(), "\x1b[") {
		t.Errorf("banner emitted ANSI escapes with NO_COLOR set:\n%q", out.String())
	}
}

// A non-terminal writer must never receive color codes.
func TestBannerPlainWhenNotTTY(t *testing.T) {
	var out bytes.Buffer
	PrintBanner(terminal.New(&out, io.Discard), "2.3.1", "abc1234")

	if strings.Contains(out.String(), "\x1b[") {
		t.Errorf("banner emitted ANSI escapes to a buffer:\n%q", out.String())
	}
}
