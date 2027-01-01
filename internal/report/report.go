package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/lowlevelbtw/elsewhere/internal/classify"
	"github.com/lowlevelbtw/elsewhere/internal/experiment"
)

const (
	SchemaVersion         = "1.0"
	ToolVersion           = "1.1.0-rc.5"
	DefaultMaxReportBytes = 4 * 1024 * 1024
)

// Policy captures execution and privacy policy settings recorded in the report.
type Policy struct {
	Mode             string `json:"mode"`
	TimeoutSeconds   int    `json:"timeout_seconds"`
	TimeoutMs        int64  `json:"timeout_ms,omitempty"`
	MaxCandidates    int    `json:"max_candidates"`
	MaxTraceBytes    int64  `json:"max_trace_bytes,omitempty"`
	IncludeSystem    bool   `json:"include_system,omitempty"`
	OracleConfigured bool   `json:"oracle_configured,omitempty"`
	IsolationChecked bool   `json:"isolation_checked,omitempty"`
	ExpectedExitCode *int   `json:"expected_exit_code,omitempty"`
	NetworkDisabled  bool   `json:"network_disabled"`
	CollectFileBytes bool   `json:"collect_file_bytes"`
	PersistEnvValues bool   `json:"persist_env_values"`
	PersistRawStdout bool   `json:"persist_raw_stdout"`
}

// TraceStatus summarizes trace capture completeness.
type TraceStatus struct {
	NotPerformed           bool     `json:"not_performed,omitempty"`
	Complete               bool     `json:"complete"`
	Truncated              bool     `json:"truncated"`
	ProcessCount           int      `json:"process_count"`
	EventCount             int      `json:"event_count"`
	UnresolvedCount        int      `json:"unresolved_count"`
	UnsupportedCount       int      `json:"unsupported_count"`
	NonFileDescriptorCount int      `json:"non_file_descriptor_count,omitempty"`
	FilteredSystemCount    int      `json:"filtered_system_count,omitempty"`
	TotalCandidates        int      `json:"total_candidates,omitempty"`
	RetainedCandidates     int      `json:"retained_candidates,omitempty"`
	OmittedCandidates      int      `json:"omitted_candidates,omitempty"`
	Warnings               []string `json:"warnings,omitempty"`
}

// CandidateEntry is the redacted report representation of a classified candidate.
type CandidateEntry struct {
	PathAlias      string   `json:"path_alias"`
	LexicalAliases []string `json:"lexical_aliases,omitempty"`
	AccessTypes    []string `json:"access_types"`
	Classification string   `json:"classification"`
	Explanation    string   `json:"explanation"`
	Succeeded      bool     `json:"succeeded"`
	FailedOnly     bool     `json:"failed_only"`
	Errnos         []string `json:"errnos,omitempty"`
	Maskable       bool     `json:"maskable"`
	MaskSkipReason string   `json:"mask_skip_reason,omitempty"`
	Deleted        bool     `json:"deleted,omitempty"`
}

// Report is the v1 evidence schema.
type Report struct {
	SchemaVersion      string               `json:"schema_version"`
	ToolVersion        string               `json:"tool_version"`
	GeneratedAtUTC     string               `json:"generated_at_utc"`
	Platform           string               `json:"platform"`
	WorkloadID         string               `json:"workload_id"`
	SanitizedArgs      []string             `json:"sanitized_arguments"`
	ProjectRootAlias   string               `json:"project_root_alias"`
	Policy             Policy               `json:"policy"`
	TraceCompleteness  TraceStatus          `json:"trace_completeness"`
	Candidates         []CandidateEntry     `json:"candidates"`
	Experiments        []*experiment.Result `json:"experiments,omitempty"`
	OverallStatus      string               `json:"overall_status"`
	OverallReason      string               `json:"overall_reason"`
	Limitations        []string             `json:"limitations"`
}

var (
	secretPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(api[_-]?key|token|secret|password|passwd|auth|bearer)\s*[=:]\s*([^\s,'";]+)`),
		regexp.MustCompile(`\b(AKIA[0-9A-Z]{16})\b`),
		regexp.MustCompile(`\b(ghp_[A-Za-z0-9]{20,})\b`),
		regexp.MustCompile(`\b(sk-[A-Za-z0-9_-]{16,})\b`),
		regexp.MustCompile(`\b(Bearer\s+[A-Za-z0-9._\-]{12,})\b`),
	}
	ansiCSI = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
)

// Redactor replaces home directories, project root paths, and secret patterns.
type Redactor struct {
	homeDir          string
	projectRoot      string
	projectRootCanon string
}

// NewRedactor constructs a Redactor for the current user home and project root.
func NewRedactor(projectRoot string) *Redactor {
	home, _ := os.UserHomeDir()
	absRoot := ""
	canonRoot := ""
	if projectRoot != "" {
		if a, err := filepath.Abs(projectRoot); err == nil {
			absRoot = filepath.Clean(a)
			if eval, err := filepath.EvalSymlinks(absRoot); err == nil && eval != absRoot {
				canonRoot = filepath.Clean(eval)
			}
		}
	}
	return &Redactor{
		homeDir:          filepath.Clean(home),
		projectRoot:      absRoot,
		projectRootCanon: canonRoot,
	}
}

// RedactString redacts project root (lexical and canonical), home paths, and secret tokens from text.
func (r *Redactor) RedactString(s string) string {
	out := s
	if r.projectRoot != "" && r.projectRoot != "/" {
		out = strings.ReplaceAll(out, r.projectRoot, "<PROJECT_ROOT>")
	}
	if r.projectRootCanon != "" && r.projectRootCanon != "/" {
		out = strings.ReplaceAll(out, r.projectRootCanon, "<PROJECT_ROOT>")
	}
	if r.homeDir != "" && r.homeDir != "/" && r.homeDir != "." {
		out = strings.ReplaceAll(out, r.homeDir, "<HOME>")
	}
	// Fast path: skip 5 regex scans when no secret delimiter or token prefix is present.
	if strings.ContainsAny(out, "=:") || strings.Contains(out, "AKIA") || strings.Contains(out, "ghp_") || strings.Contains(out, "sk-") || strings.Contains(out, "Bearer") {
		for _, re := range secretPatterns {
			out = re.ReplaceAllStringFunc(out, func(m string) string {
				if idx := strings.IndexAny(m, "=:"); idx >= 0 {
					return m[:idx+1] + "<REDACTED>"
				}
				return "<REDACTED>"
			})
		}
	}
	return out
}

// SanitizeArgs redacts secrets and home/root paths from command arguments.
func (r *Redactor) SanitizeArgs(args []string) []string {
	out := make([]string, len(args))
	redactNext := false
	for i, a := range args {
		if redactNext {
			out[i] = "<REDACTED>"
			redactNext = false
			continue
		}
		lower := strings.ToLower(a)
		if lower == "--token" || lower == "--password" || lower == "--secret" || lower == "--api-key" || lower == "-p" {
			out[i] = a
			redactNext = true
			continue
		}
		out[i] = r.RedactString(a)
	}
	return out
}

// EscapeTerminal strips ANSI escape sequences and escapes non-printable control characters.
func EscapeTerminal(s string) string {
	s = ansiCSI.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' {
			b.WriteString(`\n`)
			continue
		}
		if r == '\r' {
			b.WriteString(`\r`)
			continue
		}
		if r == '\t' {
			b.WriteString(`\t`)
			continue
		}
		if unicode.IsControl(r) {
			fmt.Fprintf(&b, `\x%02x`, r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// BuildReport constructs a schema v1 Report with redacted paths and arguments.
func BuildReport(
	projectRoot string,
	rawArgs []string,
	policy Policy,
	traceStatus TraceStatus,
	candidates []classify.Candidate,
	experiments []*experiment.Result,
) *Report {
	red := NewRedactor(projectRoot)
	sanitizedArgs := red.SanitizeArgs(rawArgs)

	h := sha256.Sum256([]byte(strings.Join(sanitizedArgs, "\x00")))
	workloadID := "wl-" + hex.EncodeToString(h[:6])

	entries := make([]CandidateEntry, 0, len(candidates))
	for _, c := range candidates {
		at := make([]string, len(c.AccessTypes))
		for i, t := range c.AccessTypes {
			at[i] = string(t)
		}
		aliases := make([]string, len(c.LexicalAliases))
		for i, al := range c.LexicalAliases {
			aliases[i] = red.RedactString(al)
		}
		entries = append(entries, CandidateEntry{
			PathAlias:      red.RedactString(c.ResolvedPath),
			LexicalAliases: aliases,
			AccessTypes:    at,
			Classification: string(c.Classification),
			Explanation:    red.RedactString(c.Explanation),
			Succeeded:      c.Succeeded,
			FailedOnly:     c.FailedOnly,
			Errnos:         c.Errnos,
			Maskable:       c.Maskable,
			MaskSkipReason: red.RedactString(c.MaskSkipReason),
			Deleted:        c.Deleted,
		})
	}

	redactedExps := make([]*experiment.Result, 0, len(experiments))
	for _, ex := range experiments {
		if ex == nil {
			continue
		}
		cp := *ex
		cp.CandidatePath = red.RedactString(cp.CandidatePath)
		cp.Reason = red.RedactString(cp.Reason)
		redactPhase := func(po *experiment.PhaseOutcome) *experiment.PhaseOutcome {
			if po == nil {
				return nil
			}
			pcp := *po
			if pcp.MaskError != "" {
				pcp.MaskError = red.RedactString(pcp.MaskError)
			}
			if pcp.InfraError != "" {
				pcp.InfraError = red.RedactString(pcp.InfraError)
			}
			if pcp.OracleError != "" {
				pcp.OracleError = red.RedactString(pcp.OracleError)
			}
			if pcp.CleanupError != "" {
				pcp.CleanupError = red.RedactString(pcp.CleanupError)
			}
			return &pcp
		}
		cp.BaselineA1 = redactPhase(cp.BaselineA1)
		cp.BaselineA2 = redactPhase(cp.BaselineA2)
		cp.TreatmentB1 = redactPhase(cp.TreatmentB1)
		cp.TreatmentB2 = redactPhase(cp.TreatmentB2)
		cp.RestoredA3 = redactPhase(cp.RestoredA3)
		redactedExps = append(redactedExps, &cp)
	}

	overallStatus, overallReason := computeOverallStatus(policy.Mode, traceStatus, redactedExps)

	redactedWarnings := make([]string, len(traceStatus.Warnings))
	for i, w := range traceStatus.Warnings {
		redactedWarnings[i] = red.RedactString(w)
	}
	traceStatus.Warnings = redactedWarnings

	return &Report{
		SchemaVersion:     SchemaVersion,
		ToolVersion:       ToolVersion,
		GeneratedAtUTC:    time.Now().UTC().Format(time.RFC3339),
		Platform:          runtime.GOOS + "/" + runtime.GOARCH,
		WorkloadID:        workloadID,
		SanitizedArgs:     sanitizedArgs,
		ProjectRootAlias:  "<PROJECT_ROOT>",
		Policy:            policy,
		TraceCompleteness: traceStatus,
		Candidates:        entries,
		Experiments:       redactedExps,
		OverallStatus:     overallStatus,
		OverallReason:     overallReason,
		Limitations: buildReportLimitations(traceStatus),
	}
}

func buildReportLimitations(ts TraceStatus) []string {
	if ts.NotPerformed {
		return []string{
			"Workspace-copy mode is a trusted-workload experiment, NOT a security sandbox; it does not confine filesystem, process, or network access.",
			"Tracing was not performed; only explicitly named project-local regular files inside --root were tested, and hardcoded external paths are not masked.",
			"Integrity verification confirms only the target candidate SHA-256 and cross-phase workspace snapshot comparability, not the entire host filesystem.",
		}
	}
	return []string{
		"Observed file access is not proof of behavioral dependence without a matched verification experiment.",
		"Portability risk is a separate interpretation from behavioral dependence.",
		"Read-only host mounts inside Bubblewrap do not provide a confidentiality boundary against hostile code.",
	}
}

func isWorkspaceCopyOnly(mode string, exps []*experiment.Result) bool {
	if mode != "verify" || len(exps) == 0 {
		return false
	}
	for _, ex := range exps {
		if ex == nil || ex.Intervention != experiment.InterventionWorkspaceCopyEmptyFile {
			return false
		}
	}
	return true
}

func computeOverallStatus(mode string, ts TraceStatus, exps []*experiment.Result) (string, string) {
	if ts.NotPerformed {
		if ts.Truncated {
			return string(experiment.StatusInconclusive), "trace was marked truncated despite tracing not being performed"
		}
	} else if !ts.Complete || ts.Truncated {
		return string(experiment.StatusInconclusive), "trace was incomplete or truncated"
	}
	if len(exps) == 0 {
		return string(experiment.StatusObserved), "audit observed runtime file accesses without masking reruns"
	}
	hasConfirmed := false
	hasInconclusive := false
	hasUnsupported := false
	for _, ex := range exps {
		switch ex.Status {
		case experiment.StatusConfirmedBehavioralDependence:
			hasConfirmed = true
		case experiment.StatusInconclusive:
			hasInconclusive = true
		case experiment.StatusUnsupported:
			hasUnsupported = true
		}
	}
	if hasConfirmed {
		return string(experiment.StatusConfirmedBehavioralDependence), "at least one candidate showed repeatable behavioral dependence under verified masking"
	}
	if hasInconclusive {
		return string(experiment.StatusInconclusive), "verification was inconclusive for one or more candidates"
	}
	if hasUnsupported {
		return string(experiment.StatusUnsupported), "candidate target was unsupported for safe regular-file masking"
	}
	return string(experiment.StatusNoEffectObserved), "no behavioral change observed under verified empty-file masking for this workload"
}

// MarshalJSONBounded validates rep, marshals compact or pretty JSON with trailing newline,
// and enforces DefaultMaxReportBytes consistently across file and stdout output (R14).
func MarshalJSONBounded(rep *Report, pretty bool) ([]byte, error) {
	if err := ValidateReport(rep); err != nil {
		return nil, fmt.Errorf("invalid report: %w", err)
	}
	var (
		data []byte
		err  error
	)
	if pretty {
		data, err = json.MarshalIndent(rep, "", "  ")
	} else {
		data, err = json.Marshal(rep)
	}
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	if len(data) > DefaultMaxReportBytes {
		return nil, fmt.Errorf("report size %d exceeds max limit %d bytes", len(data), DefaultMaxReportBytes)
	}
	return data, nil
}

// WriteJSON writes the report JSON with enforced 0600 permissions and 4 MiB size cap.
func WriteJSON(path string, rep *Report) error {
	data, err := MarshalJSONBounded(rep, false)
	if err != nil {
		return err
	}
	return writePrivateFile(path, data)
}

// ValidateReport checks required v1 schema fields, valid status values, and internal consistency (E08).
func ValidateReport(rep *Report) error {
	if rep == nil {
		return fmt.Errorf("nil report")
	}
	if rep.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported report schema_version %q (expected %q)", rep.SchemaVersion, SchemaVersion)
	}
	if strings.TrimSpace(rep.ToolVersion) == "" {
		return fmt.Errorf("missing required field: tool_version")
	}
	if strings.TrimSpace(rep.GeneratedAtUTC) == "" {
		return fmt.Errorf("missing required field: generated_at_utc")
	}
	if _, err := time.Parse(time.RFC3339, rep.GeneratedAtUTC); err != nil {
		return fmt.Errorf("invalid generated_at_utc %q: %w", rep.GeneratedAtUTC, err)
	}
	if strings.TrimSpace(rep.Platform) == "" {
		return fmt.Errorf("missing required field: platform")
	}
	if strings.TrimSpace(rep.WorkloadID) == "" {
		return fmt.Errorf("missing required field: workload_id")
	}
	if strings.TrimSpace(rep.ProjectRootAlias) == "" {
		return fmt.Errorf("missing required field: project_root_alias")
	}
	if rep.Policy.Mode != "audit" && rep.Policy.Mode != "verify" {
		return fmt.Errorf("invalid policy.mode %q (expected audit or verify)", rep.Policy.Mode)
	}
	if rep.Policy.TimeoutSeconds < 0 || rep.Policy.TimeoutMs < 0 || rep.Policy.MaxCandidates < 0 || rep.Policy.MaxTraceBytes < 0 {
		return fmt.Errorf("negative policy resource limit")
	}
	// R09: Required report arrays must be present (intentional empty [] is non-nil; omitted JSON field is nil).
	if rep.SanitizedArgs == nil {
		return fmt.Errorf("missing required array field: sanitized_arguments")
	}
	if rep.Candidates == nil {
		return fmt.Errorf("missing required array field: candidates")
	}
	if rep.Limitations == nil {
		return fmt.Errorf("missing required array field: limitations")
	}
	// R08: Validate trace count domains and relationships.
	ts := rep.TraceCompleteness
	if ts.ProcessCount < 0 || ts.EventCount < 0 || ts.UnresolvedCount < 0 || ts.UnsupportedCount < 0 ||
		ts.NonFileDescriptorCount < 0 || ts.FilteredSystemCount < 0 ||
		ts.TotalCandidates < 0 || ts.RetainedCandidates < 0 || ts.OmittedCandidates < 0 {
		return fmt.Errorf("negative count in trace_completeness")
	}
	if ts.NotPerformed {
		if !isWorkspaceCopyOnly(rep.Policy.Mode, rep.Experiments) {
			return fmt.Errorf("inconsistent trace_completeness: not_performed=true is only valid for verify mode with workspace_copy_empty_file experiments")
		}
		if ts.Complete || ts.Truncated {
			return fmt.Errorf("inconsistent trace_completeness: not_performed=true requires complete=false and truncated=false")
		}
		if ts.ProcessCount != 0 || ts.EventCount != 0 || ts.UnresolvedCount != 0 || ts.UnsupportedCount != 0 ||
			ts.NonFileDescriptorCount != 0 || ts.FilteredSystemCount != 0 ||
			ts.TotalCandidates != 0 || ts.RetainedCandidates != 0 || ts.OmittedCandidates != 0 {
			return fmt.Errorf("inconsistent trace_completeness: not_performed=true must not report fabricated trace counts")
		}
	} else if ts.Complete && ts.ProcessCount == 0 {
		return fmt.Errorf("inconsistent trace_completeness: complete=true requires process_count >= 1")
	}
	if ts.TotalCandidates > 0 || ts.RetainedCandidates > 0 || ts.OmittedCandidates > 0 {
		if ts.TotalCandidates != ts.RetainedCandidates+ts.OmittedCandidates {
			return fmt.Errorf("inconsistent trace_completeness: total_candidates (%d) != retained_candidates (%d) + omitted_candidates (%d)",
				ts.TotalCandidates, ts.RetainedCandidates, ts.OmittedCandidates)
		}
		if ts.RetainedCandidates != len(rep.Candidates) {
			return fmt.Errorf("inconsistent trace_completeness: retained_candidates (%d) != len(candidates) (%d)",
				ts.RetainedCandidates, len(rep.Candidates))
		}
	}
	validStatuses := map[string]bool{
		string(experiment.StatusObserved):                      true,
		string(experiment.StatusConfirmedBehavioralDependence): true,
		string(experiment.StatusNoEffectObserved):              true,
		string(experiment.StatusInconclusive):                  true,
		string(experiment.StatusUnsupported):                   true,
	}
	if !validStatuses[rep.OverallStatus] {
		return fmt.Errorf("invalid overall_status %q", rep.OverallStatus)
	}
	if strings.TrimSpace(rep.OverallReason) == "" {
		return fmt.Errorf("missing required field: overall_reason")
	}
	if !ts.NotPerformed && (!ts.Complete || ts.Truncated) && rep.OverallStatus != string(experiment.StatusInconclusive) {
		return fmt.Errorf("inconsistent report: incomplete/truncated trace must have overall_status=inconclusive, got %q", rep.OverallStatus)
	}
	if rep.Policy.Mode == "verify" && len(rep.Experiments) == 0 {
		return fmt.Errorf("inconsistent report: verify mode requires at least one experiment")
	}
	hasConfirmed := false
	for i, ex := range rep.Experiments {
		if ex == nil {
			return fmt.Errorf("experiments[%d] is nil", i)
		}
		if strings.TrimSpace(ex.ExperimentID) == "" || strings.TrimSpace(ex.CandidatePath) == "" || strings.TrimSpace(ex.Intervention) == "" {
			return fmt.Errorf("experiments[%d] missing required id, candidate_path, or intervention", i)
		}
		if !validStatuses[string(ex.Status)] || ex.Status == experiment.StatusObserved {
			return fmt.Errorf("experiments[%d] has invalid experiment status %q", i, ex.Status)
		}
		// R10 + RC9: Definitive experiment statuses require complete tracing, complete matched phases, verified masks, original-file integrity, and required oracle observations.
		if ex.Status == experiment.StatusConfirmedBehavioralDependence || ex.Status == experiment.StatusNoEffectObserved {
			if !ts.NotPerformed && (!ts.Complete || ts.Truncated) {
				return fmt.Errorf("experiments[%d] cannot have definitive status %q when trace_completeness is incomplete or truncated", i, ex.Status)
			}
			if err := validateDefinitiveExperiment(ex, rep.Policy.OracleConfigured); err != nil {
				return fmt.Errorf("experiments[%d] invalid definitive evidence: %w", i, err)
			}
		}
		if ex.Status == experiment.StatusConfirmedBehavioralDependence {
			hasConfirmed = true
		}
	}
	if rep.OverallStatus == string(experiment.StatusConfirmedBehavioralDependence) && !hasConfirmed {
		return fmt.Errorf("inconsistent report: overall_status=confirmed_behavioral_dependence without a confirmed experiment")
	}
	expectedStatus, _ := computeOverallStatus(rep.Policy.Mode, ts, rep.Experiments)
	if rep.OverallStatus != expectedStatus {
		return fmt.Errorf("inconsistent report: overall_status=%q does not match trace/experiment evidence (expected %q)", rep.OverallStatus, expectedStatus)
	}
	return nil
}

func validateDefinitiveExperiment(ex *experiment.Result, oracleConfigured bool) error {
	if ex.BaselineA1 == nil || ex.BaselineA2 == nil || ex.TreatmentB1 == nil || ex.TreatmentB2 == nil || ex.RestoredA3 == nil {
		return fmt.Errorf("missing required matched phases (A1, A2, B1, B2, A3)")
	}
	if !ex.OriginalIntact || ex.OriginalHashBefore == "" || ex.OriginalHashAfter == "" || ex.OriginalHashBefore != ex.OriginalHashAfter {
		return fmt.Errorf("definitive status requires original_intact=true with matching before/after hashes")
	}
	if ex.BaselineA1.Masked || ex.BaselineA2.Masked || ex.RestoredA3.Masked {
		return fmt.Errorf("definitive status requires unmasked control phases A1, A2, and A3")
	}
	if !ex.TreatmentB1.Masked || !ex.TreatmentB1.MaskVerified || !ex.TreatmentB2.Masked || !ex.TreatmentB2.MaskVerified {
		return fmt.Errorf("definitive status requires verified masking on both B1 and B2")
	}
	for _, po := range []*experiment.PhaseOutcome{ex.BaselineA1, ex.BaselineA2, ex.TreatmentB1, ex.TreatmentB2, ex.RestoredA3} {
		if po.TimedOut || po.Interrupted || po.MaskError != "" || po.InfraError != "" || po.UnsupportedError != "" || po.CleanupError != "" || po.OracleTimedOut || po.OracleError != "" {
			return fmt.Errorf("phase %s has failure flag incompatible with definitive status", po.Phase)
		}
		if po.ExitCode < 0 {
			return fmt.Errorf("phase %s has abnormal negative exit_code %d incompatible with definitive status", po.Phase, po.ExitCode)
		}
		if oracleConfigured && po.OracleCode == nil {
			return fmt.Errorf("phase %s missing required oracle_code when policy.oracle_configured=true", po.Phase)
		}
		if po.OracleCode != nil && *po.OracleCode < 0 {
			return fmt.Errorf("phase %s has abnormal negative oracle_code %d incompatible with definitive status", po.Phase, *po.OracleCode)
		}
	}
	match := func(a, b *experiment.PhaseOutcome) bool {
		if a.ExitCode != b.ExitCode {
			return false
		}
		if (a.OracleCode == nil) != (b.OracleCode == nil) {
			return false
		}
		return a.OracleCode == nil || *a.OracleCode == *b.OracleCode
	}
	if !match(ex.BaselineA1, ex.BaselineA2) || !match(ex.BaselineA1, ex.RestoredA3) {
		return fmt.Errorf("controls A1, A2, and A3 do not match")
	}
	if !match(ex.TreatmentB1, ex.TreatmentB2) {
		return fmt.Errorf("treatments B1 and B2 do not match")
	}
	if ex.Status == experiment.StatusConfirmedBehavioralDependence && match(ex.BaselineA1, ex.TreatmentB1) {
		return fmt.Errorf("confirmed_behavioral_dependence requires treatment outcome to differ from baseline")
	}
	if ex.Status == experiment.StatusNoEffectObserved && !match(ex.BaselineA1, ex.TreatmentB1) {
		return fmt.Errorf("no_effect_observed requires treatment outcome to match baseline")
	}
	if ex.Intervention == experiment.InterventionWorkspaceCopyEmptyFile {
		snap := ex.BaselineA1.SnapshotHash
		if snap == "" {
			return fmt.Errorf("workspace_copy_empty_file definitive status requires non-empty snapshot_hash on all phases")
		}
		for _, po := range []*experiment.PhaseOutcome{ex.BaselineA2, ex.TreatmentB1, ex.TreatmentB2, ex.RestoredA3} {
			if po.SnapshotHash != snap {
				return fmt.Errorf("workspace_copy_empty_file definitive status requires matching snapshot_hash across phases (A1=%s vs %s=%s)", snap, po.Phase, po.SnapshotHash)
			}
		}
	}
	return nil
}

// ReadJSON reads and validates a schema v1 report from disk.
func ReadJSON(path string) (*Report, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Size() > DefaultMaxReportBytes {
		return nil, fmt.Errorf("report file size %d exceeds max limit %d bytes", fi.Size(), DefaultMaxReportBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rep Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, err
	}
	if err := ValidateReport(&rep); err != nil {
		return nil, err
	}
	return &rep, nil
}

// FormatTerminal renders a safe, control-character-escaped human-readable report.
func FormatTerminal(rep *Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "ELSEWHERE v%s (schema %s)\n", EscapeTerminal(rep.ToolVersion), EscapeTerminal(rep.SchemaVersion))
	fmt.Fprintf(&b, "Workload: %s | Platform: %s | Mode: %s\n", EscapeTerminal(rep.WorkloadID), EscapeTerminal(rep.Platform), EscapeTerminal(rep.Policy.Mode))
	fmt.Fprintf(&b, "Overall Status: %s\n", EscapeTerminal(rep.OverallStatus))
	fmt.Fprintf(&b, "Reason: %s\n", EscapeTerminal(rep.OverallReason))
	if rep.TraceCompleteness.NotPerformed {
		fmt.Fprintf(&b, "Trace: not performed (workspace-copy mode; no syscall capture)\n")
	} else {
		fmt.Fprintf(&b, "Trace: complete=%t truncated=%t processes=%d events=%d unresolved=%d\n",
			rep.TraceCompleteness.Complete,
			rep.TraceCompleteness.Truncated,
			rep.TraceCompleteness.ProcessCount,
			rep.TraceCompleteness.EventCount,
			rep.TraceCompleteness.UnresolvedCount,
		)
	}

	if len(rep.Candidates) > 0 {
		if rep.TraceCompleteness.OmittedCandidates > 0 {
			fmt.Fprintf(&b, "\nObserved Candidates (%d retained of %d total; %d omitted by cap):\n", rep.TraceCompleteness.RetainedCandidates, rep.TraceCompleteness.TotalCandidates, rep.TraceCompleteness.OmittedCandidates)
		} else {
			fmt.Fprintf(&b, "\nObserved Candidates (%d):\n", len(rep.Candidates))
		}
		for _, c := range rep.Candidates {
			statusTag := "read/meta"
			if c.FailedOnly {
				statusTag = "failed-lookup"
			}
			fmt.Fprintf(&b, "  [%s] %s (%s, maskable=%t)\n",
				EscapeTerminal(c.Classification),
				EscapeTerminal(c.PathAlias),
				statusTag,
				c.Maskable,
			)
		}
	}

	if len(rep.Experiments) > 0 {
		fmt.Fprintf(&b, "\nVerification Experiments (%d):\n", len(rep.Experiments))
		for _, ex := range rep.Experiments {
			fmt.Fprintf(&b, "  %s | %s | status=%s | intact=%t\n",
				EscapeTerminal(ex.ExperimentID),
				EscapeTerminal(ex.CandidatePath),
				EscapeTerminal(string(ex.Status)),
				ex.OriginalIntact,
			)
			fmt.Fprintf(&b, "    Intervention: %s\n", EscapeTerminal(ex.Intervention))
			fmt.Fprintf(&b, "    Reason: %s\n", EscapeTerminal(ex.Reason))
		}
	}

	if len(rep.Limitations) > 0 {
		fmt.Fprintf(&b, "\nLimitations:\n")
		for _, l := range rep.Limitations {
			fmt.Fprintf(&b, "  - %s\n", EscapeTerminal(l))
		}
	}
	return b.String()
}

var htmlTmpl = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>ELSEWHERE Report — {{.WorkloadID}}</title>
<style>
body { font-family: system-ui, -apple-system, sans-serif; max-width: 960px; margin: 2rem auto; padding: 0 1rem; color: #1f2937; line-height: 1.5; }
h1, h2 { color: #111827; }
.meta { background: #f3f4f6; padding: 1rem; border-radius: 6px; margin-bottom: 1.5rem; }
.badge { display: inline-block; padding: 0.15rem 0.5rem; border-radius: 4px; font-weight: 600; font-size: 0.85rem; background: #e5e7eb; }
table { width: 100%; border-collapse: collapse; margin: 1rem 0; font-size: 0.9rem; }
th, td { border: 1px solid #d1d5db; padding: 0.5rem; text-align: left; word-break: break-all; }
th { background: #f9fafb; }
</style>
</head>
<body>
<h1>ELSEWHERE Evidence Report</h1>
<div class="meta">
  <div><strong>Workload:</strong> {{.WorkloadID}} | <strong>Tool:</strong> v{{.ToolVersion}} (schema {{.SchemaVersion}}) | <strong>Platform:</strong> {{.Platform}}</div>
  <div><strong>Overall Status:</strong> <span class="badge">{{.OverallStatus}}</span> — {{.OverallReason}}</div>
  <div><strong>Trace:</strong> {{if .TraceCompleteness.NotPerformed}}not performed (workspace-copy mode; no syscall capture){{else}}complete={{.TraceCompleteness.Complete}}, truncated={{.TraceCompleteness.Truncated}}, processes={{.TraceCompleteness.ProcessCount}}, events={{.TraceCompleteness.EventCount}}, unresolved={{.TraceCompleteness.UnresolvedCount}}{{end}}</div>
</div>
{{if .Experiments}}
<h2>Verification Experiments</h2>
<table>
<thead><tr><th>ID</th><th>Candidate</th><th>Intervention</th><th>Status</th><th>Intact</th><th>Reason</th></tr></thead>
<tbody>
{{range .Experiments}}
<tr><td>{{.ExperimentID}}</td><td>{{.CandidatePath}}</td><td>{{.Intervention}}</td><td>{{.Status}}</td><td>{{.OriginalIntact}}</td><td>{{.Reason}}</td></tr>
{{end}}
</tbody>
</table>
{{end}}
{{if .Candidates}}
<h2>Observed Candidates{{if .TraceCompleteness.OmittedCandidates}} ({{.TraceCompleteness.RetainedCandidates}} retained of {{.TraceCompleteness.TotalCandidates}} total; {{.TraceCompleteness.OmittedCandidates}} omitted){{end}}</h2>
<table>
<thead><tr><th>Classification</th><th>Path Alias</th><th>Access</th><th>Succeeded</th><th>Maskable</th><th>Explanation</th></tr></thead>
<tbody>
{{range .Candidates}}
<tr><td>{{.Classification}}</td><td>{{.PathAlias}}</td><td>{{range .AccessTypes}}{{.}} {{end}}</td><td>{{.Succeeded}}</td><td>{{.Maskable}}</td><td>{{.Explanation}}</td></tr>
{{end}}
</tbody>
</table>
{{end}}
<h2>Limitations</h2>
<ul>
{{range .Limitations}}<li>{{.}}</li>{{end}}
</ul>
</body>
</html>
`))

// RenderHTML produces a self-contained, auto-escaped HTML report (no JS, no external assets).
func RenderHTML(rep *Report) (string, error) {
	if err := ValidateReport(rep); err != nil {
		return "", fmt.Errorf("invalid report: %w", err)
	}
	var buf bytes.Buffer
	if err := htmlTmpl.Execute(&buf, rep); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// WriteHTML writes the self-contained HTML report with restrictive 0600 permissions.
func WriteHTML(path string, rep *Report) error {
	if err := ValidateReport(rep); err != nil {
		return fmt.Errorf("invalid report: %w", err)
	}
	html, err := RenderHTML(rep)
	if err != nil {
		return err
	}
	if len(html) > DefaultMaxReportBytes {
		return fmt.Errorf("HTML report size %d exceeds max limit %d bytes", len(html), DefaultMaxReportBytes)
	}
	return writePrivateFile(path, []byte(html))
}
