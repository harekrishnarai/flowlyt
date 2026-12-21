package errors

import (
	"errors"
	"strings"
	"testing"
)

// UserFriendlyMessage must share the CLI's "flowlyt: error:" prefix and keep
// the underlying cause instead of dropping it.
func TestUserFriendlyMessageIncludesPrefixAndCause(t *testing.T) {
	cause := errors.New("open .flowlyt.yml: permission denied")
	err := NewConfigError("Failed to load configuration", cause, "Check the file permissions")

	msg := err.UserFriendlyMessage()
	if !strings.HasPrefix(msg, "flowlyt: error: ") {
		t.Errorf("message does not start with the flowlyt prefix: %q", msg)
	}
	if !strings.Contains(msg, "Failed to load configuration") {
		t.Errorf("message lost the summary: %q", msg)
	}
	if !strings.Contains(msg, cause.Error()) {
		t.Errorf("message dropped the cause %q: %q", cause, msg)
	}
	if !strings.Contains(msg, "Check the file permissions") {
		t.Errorf("message dropped the suggestion: %q", msg)
	}
}

// A FlowlytError without a cause should not print a dangling separator.
func TestUserFriendlyMessageWithoutCause(t *testing.T) {
	msg := NewValidationError("bad input", "", nil).UserFriendlyMessage()
	if strings.Contains(msg, ": \n") || strings.HasSuffix(msg, ": ") {
		t.Errorf("message has a dangling cause separator: %q", msg)
	}
}
