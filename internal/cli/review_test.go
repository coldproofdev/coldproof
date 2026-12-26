package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
)

func TestReviewDuplicateRegion(t *testing.T) {
	regions, err := resolveRegions(context.Background(), aws.Config{}, "us-east-1, us-east-1", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(regions) != 1 || regions[0] != "us-east-1" {
		t.Errorf("expected deduplication to [us-east-1], got %v", regions)
	}
}

func TestRootHelpDoesNotClaimRehearseSubcommand(t *testing.T) {
	cmd := NewRootCmd()
	if strings.Contains(strings.ToLower(cmd.Short), "rehearse") || strings.Contains(strings.ToLower(cmd.Long), "rehearsal") {
		t.Errorf("v0.1 root help text should not advertise unshipped rehearsal command:\nShort=%q\nLong=%q", cmd.Short, cmd.Long)
	}
}
