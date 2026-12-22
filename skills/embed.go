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

// Package skills embeds the agent skills shipped with Flowlyt so the CLI can
// install them without needing the source tree at runtime.
package skills

import _ "embed"

// Flowlyt is the content of skills/flowlyt/SKILL.md.
//
//go:embed flowlyt/SKILL.md
var Flowlyt []byte
