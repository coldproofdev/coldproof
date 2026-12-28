package scan

import "testing"

// Messages below are the event texts AWS documents for RDS, or (where noted) text observed
// from a live failed major upgrade. None of them says who started the upgrade, so the
// origin of every real failure is "unknown".
func TestClassifyDocumentedRDSEvents(t *testing.T) {
	failures := map[string]string{
		"RDS-EVENT-0158 (observed live 2026-12-28)": "Database instance is in a state that cannot be upgraded: Postgres cluster is in a state where pg_upgrade can not be completed successfully.",
		"RDS-EVENT-0188": "The DB instance is in a state that can't be upgraded. Reason text.",
		"RDS-EVENT-0270": "The DB engine version upgrade failed. The engine version upgrade rollback succeeded.",
		"RDS-EVENT-0174": "Database cluster is in a state that cannot be upgraded.",
		"RDS-EVENT-0412": "The pre-check for the database cluster engine version upgrade failed or timed out.",
		"RDS-EVENT-0085": "Unable to upgrade DB cluster prod because the instance prod-1 has a status of incompatible-parameters. Resolve the issue or delete the instance and try again.",
		"RDS-EVENT-0280": "RDS Custom couldn't upgrade the DB instance because the pre-check failed. Reason text.",
	}
	for id, msg := range failures {
		ok, origin := classifyUpgradeFailureEvent(msg)
		if !ok {
			t.Errorf("%s: expected a failed upgrade, message %q was ignored", id, msg)
			continue
		}
		if origin != "unknown" {
			t.Errorf("%s: origin = %q, want unknown (the text does not say who started it)", id, origin)
		}
	}

	notFailures := map[string]string{
		"RDS-EVENT-0264": "The pre-check started for the DB engine version upgrade.",
		"RDS-EVENT-0265": "The pre-check finished for the DB engine version upgrade.",
		"RDS-EVENT-0266": "The downtime started for the DB instance.",
		"RDS-EVENT-0267": "The engine version upgrade started.",
		"RDS-EVENT-0268": "The engine version upgrade finished.",
		"RDS-EVENT-0269": "The post-upgrade tasks are in progress.",
		"RDS-EVENT-0178": "Database instance upgrade is in progress.",
		"RDS-EVENT-0155": "The DB instance has a DB engine minor version upgrade available.",
		"RDS-EVENT-0048": "Delaying database engine upgrade since this instance has read replicas that need to be upgraded first.",
		"RDS-EVENT-0398": "Waiting for the DB engine version upgrade to finish on the primary DB instance.",
		"RDS-EVENT-0173": "Database cluster engine version has been upgraded.",
		"RDS-EVENT-0176": "Database cluster engine major version has been upgraded.",
		"RDS-EVENT-0177": "Database cluster upgrade is in progress.",
		"RDS-EVENT-0410": "The pre-check started for the database cluster engine version upgrade.",
		"RDS-EVENT-0417": "Database cluster engine version upgrade started.",
		"restart":        "DB instance restarted",
	}
	for id, msg := range notFailures {
		if ok, _ := classifyUpgradeFailureEvent(msg); ok {
			t.Errorf("%s: %q must not count as a failed upgrade", id, msg)
		}
	}
}
