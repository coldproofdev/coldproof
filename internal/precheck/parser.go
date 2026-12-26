package precheck

import (
	"bytes"
	"html/template"
	"regexp"
	"strings"
	"time"
)

type BlockerCategory string

const (
	CategoryLogicalReplicationSlots BlockerCategory = "LOGICAL_REPLICATION_SLOTS"
	CategoryIncompatibleExtension   BlockerCategory = "INCOMPATIBLE_EXTENSION"
	CategorySharedPreloadLibraries  BlockerCategory = "SHARED_PRELOAD_LIBRARIES"
	CategoryUnsupportedDataTypes    BlockerCategory = "UNSUPPORTED_DATA_TYPES"
	CategoryPreparedTransactions    BlockerCategory = "PREPARED_TRANSACTIONS"
	CategoryInvalidObjects          BlockerCategory = "INVALID_CATALOG_OBJECTS"
	CategoryGeneralPrecheckFailure  BlockerCategory = "GENERAL_PRECHECK_FAILURE"
)

// Finding is a structured, redacted blocker extracted from pg_upgrade_precheck.log.
type Finding struct {
	Category       BlockerCategory `json:"category"`
	Summary        string          `json:"summary"`
	RedactedDetail string          `json:"redacted_detail"`
	Remediation    string          `json:"remediation"`
}

// RehearsalSummary represents a sanitized rehearsal report (never includes postgresql.log by default).
type RehearsalSummary struct {
	RunID                 string    `json:"run_id"`
	GeneratedAt           time.Time `json:"generated_at"`
	SourceIdentifier      string    `json:"source_identifier"`
	SourceEngineVersion   string    `json:"source_engine_version"`
	TargetEngineVersion   string    `json:"target_engine_version"`
	ClonedParameterGroups []string  `json:"cloned_parameter_groups"`
	DeprecatedParameters  []string  `json:"deprecated_parameters,omitempty"`
	Passed                bool      `json:"passed"`
	VerdictTitle          string    `json:"verdict_title"`
	RestoreDurationSec    int       `json:"restore_duration_sec"`
	UpgradeDurationSec    int       `json:"upgrade_duration_sec"`
	Findings              []Finding `json:"findings,omitempty"`
	LivePrimaryChecklist  []string  `json:"live_primary_checklist"`
	TimingSkewNotes       []string  `json:"timing_skew_notes"`
}

var (
	reLibDir        = regexp.MustCompile(`"\$libdir/[a-zA-Z0-9_./\-]+"`)
	reSingleQuoted  = regexp.MustCompile(`'([^'\\]|\\.)*'`)
	reDoubleQuoted  = regexp.MustCompile(`"([^"\\]|\\.)*"`)
	reDatabaseLine  = regexp.MustCompile(`(?i)\b(in\s+database|database)\s*:\s*[^\r\n]+`)
	reLabeledIdent  = regexp.MustCompile(`(?i)\b(relname|attname|table|relation|column|role|user|owner|slot)\s*(:|=)\s*("[^"]*"|'[^']*'|[^\s,;]+)`)
	reDottedObjPath = regexp.MustCompile(`\b([a-zA-Z_][a-zA-Z0-9_$]*)\.([a-zA-Z_][a-zA-Z0-9_$]*)(?:\.([a-zA-Z_][a-zA-Z0-9_$]*))?\b`)
	rePgKeyVal      = regexp.MustCompile(`\(([^)]+)\)=\(([^)]+)\)`)
	rePasswordKV    = regexp.MustCompile(`(?i)(password|passwd|pwd|secret|token|api_key)\s*(=|:|\s+)\s*\S+`)
	reConnURI       = regexp.MustCompile(`(?i)postgres(?:ql)?://[^\s"']+`)
	reEmail         = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	reSQLTraceCont  = regexp.MustCompile(`(?i)^(select|from|where|and|or|union|with|join|inner|left|order|group|\(|\)|[a-z_]\.[a-z_])`)
)

// RedactLine strips multiword plain and quoted database names, unquoted dotted schema.table(.column)
// object paths, single/double-quoted literals, passwords, URIs, and emails while preserving $libdir/<ext>.
func RedactLine(line string) string {
	var preservedLibs []string
	out := reLibDir.ReplaceAllStringFunc(line, func(m string) string {
		preservedLibs = append(preservedLibs, m)
		return "__COLDPROOF_LIBDIR_" + string(rune('0'+len(preservedLibs)-1)) + "__"
	})
	out = reConnURI.ReplaceAllString(out, "postgres://<REDACTED>")
	out = reEmail.ReplaceAllString(out, "<REDACTED_EMAIL>")
	out = reDatabaseLine.ReplaceAllString(out, "$1: <REDACTED_DB>")
	out = reLabeledIdent.ReplaceAllString(out, "$1$2 <REDACTED_ID>")
	out = rePgKeyVal.ReplaceAllString(out, "($1)=(<REDACTED>)")
	out = reSingleQuoted.ReplaceAllString(out, "'<REDACTED>'")
	out = reDoubleQuoted.ReplaceAllString(out, `"<REDACTED_ID>"`)
	out = rePasswordKV.ReplaceAllString(out, "$1=<REDACTED>")
	out = reDottedObjPath.ReplaceAllStringFunc(out, func(m string) string {
		lower := strings.ToLower(m)
		if strings.HasPrefix(lower, "pg_catalog.") ||
			strings.HasSuffix(lower, ".log") ||
			strings.HasSuffix(lower, ".txt") ||
			strings.HasSuffix(lower, ".sql") ||
			strings.HasSuffix(lower, ".d") {
			return m
		}
		return "<REDACTED_OBJECT>"
	})
	for idx, lib := range preservedLibs {
		placeholder := "__COLDPROOF_LIBDIR_" + string(rune('0'+idx)) + "__"
		out = strings.ReplaceAll(out, placeholder, lib)
	}
	return strings.TrimSpace(out)
}

// ParsePrecheckLog extracts structured, sanitized blockers from pg_upgrade_precheck.log text.
func ParsePrecheckLog(rawLog string) []Finding {
	lines := strings.Split(rawLog, "\n")
	seen := make(map[string]bool)
	var findings []Finding

	add := func(cat BlockerCategory, summary, line, remediation string) {
		redacted := RedactLine(line)
		key := string(cat) + "|" + redacted
		if seen[key] {
			return
		}
		seen[key] = true
		findings = append(findings, Finding{
			Category:       cat,
			Summary:        summary,
			RedactedDetail: redacted,
			Remediation:    remediation,
		})
	}

	var fallbackFatalLines []string
	inVerboseSQL := false

	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			inVerboseSQL = false
			continue
		}
		lower := strings.ToLower(trimmed)

		// Skip pg_upgrade --verbose SQL trace lines ("executing: SELECT ...") and any multi-line
		// SQL continuations in pg_upgrade_internal.log so internal catalog queries never leak or misfire.
		if strings.Contains(lower, "executing:") {
			inVerboseSQL = true
			continue
		}
		if inVerboseSQL {
			if strings.HasPrefix(raw, "\t") || reSQLTraceCont.MatchString(lower) {
				continue
			}
			inVerboseSQL = false
		}

		// Defer generic pg_upgrade progress banners ("Checking ... fatal") so they only
		// surface if no specific detail line explains the failure.
		if strings.HasPrefix(lower, "checking ") && strings.HasSuffix(lower, "fatal") {
			fallbackFatalLines = append(fallbackFatalLines, trimmed)
			continue
		}

		switch {
		case strings.HasPrefix(lower, "in database:") || strings.HasPrefix(lower, "database:"):
			add(
				CategoryInvalidObjects,
				"Affected database reported by pg_upgrade diagnostic output",
				trimmed,
				"Inspect the reported database for incompatible catalog objects, data types, or extensions.",
			)
		case strings.Contains(lower, "logical replication slot") ||
			(strings.Contains(lower, "replication slots") && (strings.Contains(lower, "fatal") || strings.Contains(lower, "fail") || strings.Contains(lower, "must be dropped") || strings.Contains(lower, "unconsumed"))):
			add(
				CategoryLogicalReplicationSlots,
				"Logical replication slots block pg_upgrade (or hold unconsumed WAL on PG 17+)",
				trimmed,
				"Inspect pg_replication_slots on primary; drain/drop logical slots (or pause subscriptions and drain WAL on PG 17+) before upgrading.",
			)
		case strings.Contains(lower, "could not load library") ||
			strings.Contains(lower, "extension") && (strings.Contains(lower, "incompatible") || strings.Contains(lower, "not supported") || strings.Contains(lower, "must be upgraded") || strings.Contains(lower, "does not exist")):
			add(
				CategoryIncompatibleExtension,
				"Installed extension or shared library is incompatible with target PostgreSQL version",
				trimmed,
				"Run ALTER EXTENSION <name> UPDATE to a compatible version prior to major upgrade, or drop deprecated extensions (e.g., legacy pg_repack) and reinstall after cutover.",
			)
		case strings.Contains(lower, "shared_preload_libraries") && (strings.Contains(lower, "error") || strings.Contains(lower, "fatal") || strings.Contains(lower, "invalid")):
			add(
				CategorySharedPreloadLibraries,
				"Target parameter group contains an unsupported entry in shared_preload_libraries",
				trimmed,
				"Remove unsupported libraries from the target major-version DBParameterGroup before starting the upgrade.",
			)
		case strings.Contains(lower, "reg* data type") || strings.Contains(lower, "tables_using_reg") ||
			strings.Contains(lower, "regproc") || strings.Contains(lower, "regprocedure") ||
			strings.Contains(lower, "regoper") || strings.Contains(lower, "regoperator") ||
			strings.Contains(lower, "regconfig") || strings.Contains(lower, "regdictionary") ||
			strings.Contains(lower, "regnamespace") || strings.Contains(lower, "regcollation") ||
			strings.Contains(lower, "unknown data type") || strings.Contains(lower, "line data type"):
			add(
				CategoryUnsupportedDataTypes,
				"Unsupported OID-referencing catalog column (reg*) or deprecated data type blocks pg_upgrade",
				trimmed,
				"Convert or drop columns using unsupported OID-referencing reg* types (such as regproc, regprocedure, regoper, regoperator, regconfig, regdictionary, regnamespace, or regcollation; regclass and regtype are permitted).",
			)
		case strings.Contains(lower, "prepared transaction"):
			add(
				CategoryPreparedTransactions,
				"Open two-phase commit prepared transactions exist",
				trimmed,
				"Commit or roll back all entries in pg_prepared_xacts before initiating the major upgrade.",
			)
		case strings.Contains(lower, "fatal") || strings.Contains(lower, "check failed") || strings.HasSuffix(lower, "failed"):
			fallbackFatalLines = append(fallbackFatalLines, trimmed)
		}
	}

	if len(findings) == 0 {
		for _, fb := range fallbackFatalLines {
			add(
				CategoryGeneralPrecheckFailure,
				"pg_upgrade precheck reported a blocking condition",
				fb,
				"Review the structured precheck category and resolve catalog dependencies before retrying.",
			)
		}
	}
	return findings
}

// DefaultLivePrimaryChecklist enumerates production items a snapshot rehearsal cannot prove alone.
func DefaultLivePrimaryChecklist() []string {
	return []string{
		"Verify active/inactive logical replication slots on the live primary (SELECT slot_name, active FROM pg_replication_slots WHERE slot_type = 'logical').",
		"Plan post-upgrade extension catalog updates (ALTER EXTENSION <name> UPDATE) immediately after engine cutover.",
		"Run ANALYZE across user tables immediately post-upgrade (optimizer statistics are not carried across pg_upgrade on PostgreSQL <= 17).",
		"Verify pg_cron jobs, logical subscriptions, and in-Region read-replica upgrade duration impact before scheduling the maintenance window.",
	}
}

// DefaultTimingSkewNotes documents why rehearsal durations differ from production cutover windows.
func DefaultTimingSkewNotes() []string {
	return []string{
		"Snapshot restores load blocks lazily from Amazon S3; catalog reads during rehearsal pg_upgrade include cold-block fetch latency.",
		"In production, in-Region read replicas upgrade alongside the primary and block primary completion until replica upgrades finish.",
		"When BackupRetentionPeriod > 0, Amazon RDS takes pre-upgrade and post-upgrade snapshots during the upgrade window.",
	}
}

// NewRehearsalSummary constructs a safe report with explicit verdict framing.
func NewRehearsalSummary(runID, srcID, srcVer, dstVer string, clonedPGs, deprecatedParams []string, restoreSec, upgradeSec int, findings []Finding, passed bool) RehearsalSummary {
	verdict := "Snapshot pg_upgrade Precheck Failed — Blockers Detected"
	if passed {
		verdict = "Snapshot pg_upgrade & Parameter Check Passed — Live Primary Pre-Flight Required"
	}
	return RehearsalSummary{
		RunID:                 runID,
		GeneratedAt:           time.Now().UTC(),
		SourceIdentifier:      srcID,
		SourceEngineVersion:   srcVer,
		TargetEngineVersion:   dstVer,
		ClonedParameterGroups: clonedPGs,
		DeprecatedParameters:  deprecatedParams,
		Passed:                passed,
		VerdictTitle:          verdict,
		RestoreDurationSec:    restoreSec,
		UpgradeDurationSec:    upgradeSec,
		Findings:              findings,
		LivePrimaryChecklist:  DefaultLivePrimaryChecklist(),
		TimingSkewNotes:       DefaultTimingSkewNotes(),
	}
}

var htmlReportTmpl = template.Must(template.New("rehearsal").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Coldproof Rehearsal Report — {{.SourceIdentifier}}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; max-width: 900px; margin: 2rem auto; padding: 0 1rem; color: #111827; line-height: 1.5; }
  .badge { display: inline-block; padding: 0.35rem 0.75rem; border-radius: 6px; font-weight: 600; }
  .pass { background: #dcfce7; color: #166534; }
  .fail { background: #fee2e2; color: #991b1b; }
  table { width: 100%; border-collapse: collapse; margin: 1rem 0; }
  th, td { text-align: left; border: 1px solid #e5e7eb; padding: 0.6rem; vertical-align: top; }
  th { background: #f9fafb; }
  code { background: #f3f4f6; padding: 0.15rem 0.35rem; border-radius: 4px; font-size: 0.9em; }
</style>
</head>
<body>
  <h1>Coldproof Upgrade Rehearsal Report</h1>
  <p><span class="badge {{if .Passed}}pass{{else}}fail{{end}}">{{.VerdictTitle}}</span></p>
  <table>
    <tr><th>Run ID</th><td><code>{{.RunID}}</code></td></tr>
    <tr><th>Source Database</th><td><code>{{.SourceIdentifier}}</code> (PostgreSQL {{.SourceEngineVersion}} &rarr; {{.TargetEngineVersion}})</td></tr>
    <tr><th>Cloned Parameter Groups</th><td>{{range $i, $pg := .ClonedParameterGroups}}{{if $i}}, {{end}}<code>{{$pg}}</code>{{end}}</td></tr>
    <tr><th>Measured Snapshot Restore</th><td>{{.RestoreDurationSec}}s</td></tr>
    <tr><th>Measured Rehearsal Upgrade</th><td>{{.UpgradeDurationSec}}s <em>(see timing skew factors below)</em></td></tr>
  </table>

  {{if .DeprecatedParameters}}
  <h2>Parameter Group Differences (Source &rarr; Target)</h2>
  <ul>{{range .DeprecatedParameters}}<li><code>{{.}}</code></li>{{end}}</ul>
  {{end}}

  {{if .Findings}}
  <h2>Sanitized Precheck Blockers</h2>
  <table>
    <thead><tr><th>Category</th><th>Summary</th><th>Redacted Log Detail</th><th>Remediation</th></tr></thead>
    <tbody>
    {{range .Findings}}
      <tr>
        <td><code>{{.Category}}</code></td>
        <td>{{.Summary}}</td>
        <td><code>{{.RedactedDetail}}</code></td>
        <td>{{.Remediation}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{end}}

  <h2>Mandatory Live-Primary Pre-Flight Checklist</h2>
  <ul>{{range .LivePrimaryChecklist}}<li>{{.}}</li>{{end}}</ul>

  <h2>Timing Skew Factors</h2>
  <ul>{{range .TimingSkewNotes}}<li>{{.}}</li>{{end}}</ul>
</body>
</html>
`))

// RenderHTML safely renders the rehearsal summary using html/template contextual auto-escaping.
func RenderHTML(summary RehearsalSummary) (string, error) {
	var buf bytes.Buffer
	if err := htmlReportTmpl.Execute(&buf, summary); err != nil {
		return "", err
	}
	return buf.String(), nil
}
