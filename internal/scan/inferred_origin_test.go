package scan

import (
	"strings"
	"testing"
	"time"
)

func TestInferredFailureOrigin(t *testing.T) {
	eol := time.Date(2026, 2, 28, 23, 59, 59, 0, time.UTC)
	lc := MajorLifecycle{StandardSupportEndDate: &eol}
	real := "Database instance is in a state that cannot be upgraded: Postgres cluster is in a state where pg_upgrade can not be completed successfully."

	cases := []struct {
		name string
		ev   upgradeFailureEvent
		lc   MajorLifecycle
		want string
	}{
		{"two days after end of standard support", upgradeFailureEvent{Message: real, Origin: "unknown", Date: eol.Add(48 * time.Hour)}, lc, OriginInferredLikelyAutomatic},
		{"29 days after", upgradeFailureEvent{Message: real, Origin: "unknown", Date: eol.Add(29 * 24 * time.Hour)}, lc, OriginInferredLikelyAutomatic},
		{"30 days after is outside the window", upgradeFailureEvent{Message: real, Origin: "unknown", Date: eol.Add(30 * 24 * time.Hour)}, lc, ""},
		{"ten months after", upgradeFailureEvent{Message: real, Origin: "unknown", Date: eol.Add(300 * 24 * time.Hour)}, lc, ""},
		{"before end of standard support", upgradeFailureEvent{Message: real, Origin: "unknown", Date: eol.Add(-time.Hour)}, lc, ""},
		{"event text says manual", upgradeFailureEvent{Message: "Manual major upgrade failed", Origin: "manual", Date: eol.Add(time.Hour)}, lc, ""},
		{"event text says automatic", upgradeFailureEvent{Message: "Automatic major upgrade failed", Origin: "automatic", Date: eol.Add(time.Hour)}, lc, ""},
		{"no event date", upgradeFailureEvent{Message: real, Origin: "unknown"}, lc, ""},
		{"no lifecycle date", upgradeFailureEvent{Message: real, Origin: "unknown", Date: eol.Add(time.Hour)}, MajorLifecycle{}, ""},
		{"no failure", upgradeFailureEvent{}, lc, ""},
	}
	for _, c := range cases {
		if got := inferredFailureOrigin(c.ev, c.lc); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// A failure of unknown origin shortly after standard support ended keeps the
// EXTENDED_SUPPORT_UPGRADE_FAILED state and says in the summary that the origin is inferred.
func TestClassifyStateNotesInferredOrigin(t *testing.T) {
	eol := time.Date(2026, 2, 28, 23, 59, 59, 0, time.UTC)
	yr3 := time.Date(2028, 3, 1, 0, 0, 0, 0, time.UTC)
	lc := MajorLifecycle{StandardSupportEndDate: &eol, Year3StartDate: &yr3}
	now := eol.Add(5 * 24 * time.Hour)
	ev := upgradeFailureEvent{Message: "The DB engine version upgrade failed. The engine version upgrade rollback succeeded.", Origin: "unknown", Date: eol.Add(36 * time.Hour)}

	state, summary, active, _, _ := classifyStateAndCost(now, "13", LifecycleExtendedEnabled, lc, "", ev, 146, 292)
	if state != StateExtendedUpgradeFailed {
		t.Fatalf("state = %s, want %s", state, StateExtendedUpgradeFailed)
	}
	if active != 146 {
		t.Errorf("active monthly = %v, want 146", active)
	}
	for _, want := range []string{"likely the AWS forced upgrade", "inferred from timing"} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary %q does not mention %q", summary, want)
		}
	}

	late := ev
	late.Date = eol.Add(200 * 24 * time.Hour)
	_, lateSummary, _, _, _ := classifyStateAndCost(eol.Add(201*24*time.Hour), "13", LifecycleExtendedEnabled, lc, "", late, 146, 292)
	if strings.Contains(lateSummary, "inferred") {
		t.Errorf("a failure 200 days after end of support must not be inferred automatic: %q", lateSummary)
	}
}
