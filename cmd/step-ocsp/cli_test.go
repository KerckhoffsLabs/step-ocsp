package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestCLI_NoSubcommandExits2(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(context.Background(), nil, &out, &errb); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "run") {
		t.Errorf("help does not list run: %q", errb.String())
	}
}

func TestCLI_UnknownSubcommandExits2(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"bogus"}, &out, &errb); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
}

func TestCLI_RunMissingConfigExits1(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"run", "-c", "/nonexistent/c.yaml"}, &out, &errb); code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
}
