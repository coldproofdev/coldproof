package precheck

import (
	"strings"
	"testing"
)

func TestParsePrecheckLog_RedactsSecretsAndEscapesHTML(t *testing.T) {
	fixture := `
Checking cluster versions                                   ok
Checking for presence of required libraries                 fatal
Could not load library "$libdir/pg_repack": ERROR: incompatible extension library for role 'app_admin' with PASSWORD 'secret123'
Checking for logical replication slots                      fatal
The source cluster contains logical replication slot 'cdc_orders_slot' with connection postgres://admin:SuperSecret99@prod.db.internal:5432/app and owner ops@acme.com
Checking for reg* data types in user tables                 fatal
Table "public.secret_orders" contains regproc column 'bad_col' with unquoted tag <script>alert(1)</script>
`

	findings := ParsePrecheckLog(fixture)
	if len(findings) != 3 {
		t.Fatalf("expected 3 structured findings, got %d: %+v", len(findings), findings)
	}

	summary := NewRehearsalSummary(
		"coldproof-reh-11111111-2222-3333-4444-555555555555",
		"prod-orders-db",
		"14.13",
		"17.2",
		[]string{"coldproof-reh-src", "coldproof-reh-dst"},
		[]string{"stats_temp_directory (removed in PG 15+)"},
		420,
		510,
		findings,
		false,
	)

	htmlOut, err := RenderHTML(summary)
	if err != nil {
		t.Fatalf("RenderHTML failed: %v", err)
	}

	for _, forbidden := range []string{
		"secret123",
		"SuperSecret99",
		"ops@acme.com",
		"cdc_orders_slot",
		"public.secret_orders",
		"<script>alert",
	} {
		if strings.Contains(htmlOut, forbidden) {
			t.Errorf("leaked sensitive or unescaped content %q in HTML output:\n%s", forbidden, htmlOut)
		}
	}

	if !strings.Contains(htmlOut, "$libdir/pg_repack") {
		t.Errorf("expected $libdir/pg_repack extension library name to remain preserved in HTML output")
	}
	if !strings.Contains(htmlOut, "&lt;script&gt;") {
		t.Errorf("expected HTML-escaped script tag in rendered output")
	}

	passedSummary := NewRehearsalSummary("run-2", "prod-db", "14.13", "17.2", []string{"pg-src", "pg-dst"}, nil, 300, 400, nil, true)
	if !strings.Contains(passedSummary.VerdictTitle, "Live Primary Pre-Flight Required") {
		t.Errorf("passing verdict must qualify scope with Live Primary Pre-Flight Required, got %q", passedSummary.VerdictTitle)
	}
}

func TestParsePrecheckLog_RealRDSVerboseInternalLogIgnoresExecutingQueries(t *testing.T) {
	// Verbatim lines observed in live AWS RDS error/pg_upgrade_internal.log + error/tables_using_reg.txt:
	rdsVerboseFixture := `
Checking for prepared transactions                            executing: SELECT * FROM pg_catalog.pg_prepared_xacts
executing: WITH RECURSIVE oids AS (
	SELECT 'pg_catalog.regproc'::pg_catalog.regtype AS oid
	UNION ALL SELECT oid FROM pg_catalog.pg_type
)
SELECT n.nspname, c.relname, a.attname FROM pg_catalog.pg_class c
failed check: Checking for reg* data types in user tables
Your installation contains one of the reg* data types in user tables.
/rdsdbdata/upgrade/db/pg_upgrade_output.d/20261226T033144.717/tables_using_reg.txt
In database: db_'secret_canary_99481'
In database: plain_tenant_alpha_db
In database: multiword tenant secret omega
In database: "quoted_tenant_beta_db"
  public.unquoted_secret_tbl.bad_oid_col
  relname: "public.reg_blocker", attname: "bad_oid"
`
	findings := ParsePrecheckLog(rdsVerboseFixture)
	for _, f := range findings {
		if f.Category == CategoryPreparedTransactions {
			t.Fatalf("verbose 'executing: SELECT * FROM pg_catalog.pg_prepared_xacts' falsely triggered PREPARED_TRANSACTIONS: %+v", f)
		}
		for _, leaked := range []string{
			"secret_canary_99481",
			"plain_tenant_alpha_db",
			"multiword",
			"omega",
			"quoted_tenant_beta_db",
			"unquoted_secret_tbl",
			"bad_oid_col",
			"public.reg_blocker",
		} {
			if strings.Contains(f.RedactedDetail, leaked) {
				t.Fatalf("identifier %q leaked in RedactedDetail: %+v", leaked, f)
			}
		}
		if f.Category == CategoryUnsupportedDataTypes && strings.Contains(f.Remediation, "regproc/regclass/regtype") {
			t.Fatalf("remediation must not tell users to drop AWS-exempted regclass/regtype: %q", f.Remediation)
		}
	}

	var sawUnsupported, sawRedactedDB bool
	for _, f := range findings {
		if f.Category == CategoryUnsupportedDataTypes {
			sawUnsupported = true
		}
		if f.Category == CategoryInvalidObjects && strings.Contains(f.RedactedDetail, "<REDACTED_DB>") {
			sawRedactedDB = true
		}
	}
	if !sawUnsupported || !sawRedactedDB {
		t.Errorf("expected UNSUPPORTED_DATA_TYPES and redacted In database finding, got: %+v", findings)
	}
}
