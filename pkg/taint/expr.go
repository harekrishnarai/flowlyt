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

package taint

import (
	"strings"

	"github.com/harekrishnarai/flowlyt/v2/pkg/analysis/jobgraph"
)

func evalExpression(expr string, st *store, guard string) Label {
	var label Label
	for _, ref := range jobgraph.References(expr) {
		if ref == guard {
			label = join(label, Safe)
		} else {
			label = join(label, st.resolve(ref))
		}
	}
	return label
}

// evalText returns the union of the labels of every expression in text.
func evalText(text string, st *store, guard string) Label {
	if !strings.Contains(text, "${{") {
		return 0
	}
	var label Label
	for _, span := range jobgraph.ExpressionSpans(text) {
		label = join(label, evalExpression(text[span[0]:span[1]], st, guard))
	}
	return label
}
