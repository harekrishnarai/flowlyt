package rules

import (
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/harekrishnarai/flowlyt/v2/pkg/github"
)

// One rule set owns one scan's client, quota and in-flight requests. Never
// reuse private metadata or stale tag resolutions across scans.
type actionMetadata struct {
	client   *github.Client
	slots    chan struct{}
	warn     sync.Once
	archived actionLookups[bool]
	tags     actionLookups[string]
	releases actionLookups[actionRelease]
}

type actionRelease struct {
	version   string
	published time.Time
}

func newActionMetadata() *actionMetadata {
	return &actionMetadata{client: github.NewClient(), slots: make(chan struct{}, 6)}
}

type actionLookups[T any] struct {
	pending sync.Map // key -> *actionResult[T]
}

type actionResult[T any] struct {
	ready      chan struct{}
	value      T
	err        error
	panicValue any
}

// Submit before waiting, then consume in workflow order, not completion order.
func (l *actionLookups[T]) start(m *actionMetadata, key string, fetch func() (T, error)) *actionResult[T] {
	result := &actionResult[T]{ready: make(chan struct{})}
	if existing, loaded := l.pending.LoadOrStore(key, result); loaded {
		return existing.(*actionResult[T])
	}
	m.slots <- struct{}{}
	go func() {
		defer func() {
			// Re-raise on the rule worker, inside its panic boundary.
			result.panicValue = recover()
			if result.err != nil || result.panicValue != nil {
				l.pending.Delete(key)
			}
			close(result.ready)
			<-m.slots
		}()
		result.value, result.err = fetch()
		if github.IsRateLimitError(result.err) {
			m.warn.Do(func() {
				fmt.Fprintln(os.Stderr, "GitHub API rate limit reached; action metadata checks are incomplete.")
			})
		}
	}()
	return result
}

func (r *actionResult[T]) get() (T, error) {
	<-r.ready
	if r.panicValue != nil {
		panic(r.panicValue)
	}
	return r.value, r.err
}
