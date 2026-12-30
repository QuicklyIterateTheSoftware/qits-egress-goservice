package secrets

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/peers"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
)

const (
	// ReasonRefused marks an issue opened because upstream repeatedly refused the secret (401).
	ReasonRefused = "REFUSED"
	// ReasonExpiring marks an issue opened because the token is expiring within the warning window.
	ReasonExpiring = "EXPIRING"

	// MaxIssueDescriptionRunes is the hard rune limit enforced by qits-projects for ISSUE descriptions.
	MaxIssueDescriptionRunes = 280
)

// IssueDesk is the minimal interface over peers.ProjectsClient for listing, filing, commenting on,
// and resolving issues.
type IssueDesk interface {
	ListOpenIssues(ctx context.Context) ([]peers.OpenIssue, error)
	CreateIssue(ctx context.Context, project, title, description string) (string, error)
	Comment(ctx context.Context, qualifiedID, text string) (bool, error)
	Resolve(ctx context.Context, qualifiedID, reason string) (bool, error)
}

// SecretsPageURL returns the canonical platform URL for viewing and replacing secretName.
func SecretsPageURL(domain, secretName string) string {
	d := strings.TrimSpace(domain)
	if d == "" {
		d = "local"
	}
	return fmt.Sprintf("https://qits.%s/system/egress/secrets#%s", d, secretName)
}

// SecretsPageLink returns the relative Markdown link for viewing and replacing secretName.
func SecretsPageLink(secretName string) string {
	return fmt.Sprintf("[Egress secrets](/system/egress/secrets#%s)", secretName)
}

// FormatIssueTitle returns the concise ISSUE title for secretName and reasonKind.
func FormatIssueTitle(secretName, reasonKind string, expiresAt *time.Time, now time.Time) string {
	if reasonKind == ReasonExpiring {
		if expiresAt != nil {
			if !expiresAt.After(now) {
				return fmt.Sprintf("Egress secret %s expired", secretName)
			}
			return fmt.Sprintf("Egress secret %s expires %s", secretName, expiresAt.UTC().Format("2006-01-02"))
		}
		return fmt.Sprintf("Egress secret %s expiring soon", secretName)
	}
	return fmt.Sprintf("Egress secret %s refused", secretName)
}

// FormatIssueDescription builds an ISSUE description strictly <= 280 runes containing:
// the secret name (+ project when scoped), what stops working, the exact single-statement CLI
// command, and the secrets page Markdown link. Never truncates the command or link; truncates
// only the impact phrase when needed.
func FormatIssueDescription(
	id SecretIdentity,
	reasonKind string,
	impact string,
	pageLink string,
	expiresAt *time.Time,
	now time.Time,
) string {
	var header string
	switch reasonKind {
	case ReasonExpiring:
		when := "soon"
		verb := "expires"
		if expiresAt != nil {
			when = expiresAt.UTC().Format("2006-01-02")
			if !expiresAt.After(now) {
				verb = "expired"
			}
		}
		if id.ProjectSlug != "" {
			header = fmt.Sprintf("Secret %s (project %s) %s %s.", id.Name, id.ProjectSlug, verb, when)
		} else {
			header = fmt.Sprintf("Secret %s %s %s.", id.Name, verb, when)
		}
	default:
		if id.ProjectSlug != "" {
			header = fmt.Sprintf("Secret %s (project %s) refused (401).", id.Name, id.ProjectSlug)
		} else {
			header = fmt.Sprintf("Secret %s refused (401).", id.Name)
		}
	}

	suffix := fmt.Sprintf(" Replace: %s %s", id.Command, pageLink)
	headerRunes := utf8.RuneCountInString(header)
	suffixRunes := utf8.RuneCountInString(suffix)

	cleanImpact := strings.Join(strings.Fields(strings.TrimSpace(impact)), " ")
	cleanImpact = strings.TrimRight(cleanImpact, ".")

	budget := MaxIssueDescriptionRunes - headerRunes - suffixRunes
	impactPart := ""
	if cleanImpact != "" && budget >= 12 {
		// " Affects <impact>."
		prefix := " Affects "
		avail := budget - utf8.RuneCountInString(prefix) - 1 // reserve trailing "."
		if avail >= 4 {
			fitted := truncateRunes(cleanImpact, avail)
			impactPart = prefix + fitted + "."
		}
	}

	out := header + impactPart + suffix
	if utf8.RuneCountInString(out) <= MaxIssueDescriptionRunes {
		return out
	}

	// Extreme fallback (very long secret name): shorten header while preserving
	// secret name, command, and Markdown link verbatim without chopping mid-link.
	compact := fmt.Sprintf("%s %s %s", id.Name, id.Command, pageLink)
	if utf8.RuneCountInString(compact) <= MaxIssueDescriptionRunes {
		return compact
	}
	cmdAndLink := fmt.Sprintf("%s %s", id.Command, pageLink)
	if utf8.RuneCountInString(cmdAndLink) <= MaxIssueDescriptionRunes {
		return cmdAndLink
	}
	if utf8.RuneCountInString(pageLink) <= MaxIssueDescriptionRunes {
		return pageLink
	}
	return truncateRunes(fmt.Sprintf("%s %s", id.Name, id.Command), MaxIssueDescriptionRunes)
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max == 1 {
		return "…"
	}
	return strings.TrimRight(string(r[:max-1]), " ,;:-") + "…"
}

// ImpactSummary builds a short human-readable description of what stops working for a secret.
func ImpactSummary(info TokenInfo, routes []*grants.CompiledRoute) string {
	if info.Description != "" {
		return info.Description
	}
	var parts []string
	seen := map[string]struct{}{}
	for _, r := range routes {
		if r == nil {
			continue
		}
		label := r.Name
		if r.Host != "" {
			label = fmt.Sprintf("%s (%s)", r.Name, r.Host)
		}
		if _, ok := seen[label]; !ok {
			seen[label] = struct{}{}
			parts = append(parts, label)
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

// FormatIssueComment builds the first Markdown comment with the prefilled creation link,
// GitHub's "All repositories" note when applicable, and the single-statement CLI command.
func FormatIssueComment(info TokenInfo, command, pageLink string) string {
	if info.CreateTokenURL == "" {
		return ""
	}
	label := "the provider"
	switch info.Provider {
	case "github":
		label = "GitHub"
	case "hetzner":
		label = "Hetzner"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "[Create the token on %s](%s)\n", label, info.CreateTokenURL)
	if info.CreateTokenNote != "" {
		note := info.CreateTokenNote
		if info.Provider == "github" && strings.Contains(note, "All repositories") && !strings.Contains(note, "**All repositories**") {
			note = strings.Replace(note, "All repositories", "**All repositories**", 1)
		}
		fmt.Fprintf(&b, "\n%s\n", note)
	}
	fmt.Fprintf(&b, "\nStore it with:\n```sh\n%s\n```\n", command)
	if pageLink != "" {
		fmt.Fprintf(&b, "\nStatus & details: %s\n", pageLink)
	}
	return strings.TrimSpace(b.String())
}

// FormatAcceptedResolution formats the auto-resolve reason when upstream accepts the secret again.
func FormatAcceptedResolution(targetHost string, status int, at time.Time) string {
	host := strings.TrimSpace(targetHost)
	if host == "" {
		host = "upstream"
	}
	return fmt.Sprintf("Accepted by %s (HTTP %d) at %s.", host, status, at.UTC().Format(time.RFC3339))
}

func newIssueRowID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Sweep reconciles open issues (auto-resolve on acceptance / route removal / periodic
// open-issue probe) and files at most one open issue per refused or expiring secret.
// Each secret runs in its own per-secret advisory-locked transaction so replicas never race
// on the same secret, an error on one secret never aborts another's transaction, and each
// egress_secret_issue row is committed BEFORE its prefilled-link comment is posted.
func (m *Manager) Sweep(ctx context.Context) error {
	if !m.opts.IssuesEnabled || m.opts.Desk == nil || m.opts.Repo == nil {
		return nil
	}
	m.sweepCount.Add(1)

	// Run any due periodic verification probes OUTSIDE any DB lock transaction so slow
	// external probes never hold a lock; then reconcile each secret independently under lock.
	m.runDueOpenIssueProbes(ctx)

	var table *grants.Table
	if m.opts.Grants != nil {
		table = m.opts.Grants.Current()
	}
	secretRoutes := map[string][]*grants.CompiledRoute{}
	if table != nil {
		secretRoutes = table.SecretRoutes()
	}

	openIssues, err := m.opts.Repo.ListOpenSecretIssues(ctx)
	if err != nil {
		return err
	}
	openSet := make(map[string]bool, len(openIssues))
	namesSet := make(map[string]struct{}, len(openIssues)+len(secretRoutes))
	for _, iss := range openIssues {
		openSet[iss.SecretName] = true
		namesSet[iss.SecretName] = struct{}{}
	}
	for name := range secretRoutes {
		namesSet[name] = struct{}{}
	}
	names := make([]string, 0, len(namesSet))
	for name := range namesSet {
		names = append(names, name)
	}
	sort.Strings(names)

	var errs []error
	for _, name := range names {
		if err := m.reconcileSecret(ctx, name, table, secretRoutes[name], true, openSet[name]); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) runDueOpenIssueProbes(ctx context.Context) {
	if m.opts.Prober == nil || m.opts.Secrets == nil || m.opts.Grants == nil {
		return
	}
	table := m.opts.Grants.Current()
	if table == nil {
		return
	}
	openIssues, err := m.opts.Repo.ListOpenSecretIssues(ctx)
	if err != nil || len(openIssues) == 0 {
		return
	}
	states, err := m.opts.Repo.ListSecretStates(ctx)
	if err != nil {
		return
	}
	byName := make(map[string]store.SecretState, len(states))
	for _, s := range states {
		byName[s.SecretName] = s
	}
	secretRoutes := table.SecretRoutes()
	now := m.now()

	for _, iss := range openIssues {
		routes := secretRoutes[iss.SecretName]
		if len(routes) == 0 {
			continue
		}
		val, ok := m.opts.Secrets.Get(iss.SecretName)
		if !ok {
			continue
		}
		st := byName[iss.SecretName]
		if st.LastProbeAt != nil && now.Sub(*st.LastProbeAt) < m.opts.OpenIssueProbeInterval {
			continue
		}
		res, err := m.opts.Prober.Probe(ctx, routes, val)
		if err != nil {
			m.log.Debug("periodic open-issue secret probe failed", "secret", iss.SecretName, "error", err)
			continue
		}
		probeTime := m.now()
		if err := m.opts.Repo.RecordSecretProbe(ctx, iss.SecretName, probeTime, int32(res.Status), res.Accepted, res.ExpiresAt); err != nil {
			m.log.Warn("failed persisting periodic secret probe result", "secret", iss.SecretName, "error", err)
			continue
		}
		if res.Accepted {
			m.rememberAccepted(iss.SecretName, res.TargetHost, res.Status, probeTime)
		}
	}
}

type pendingIssueComment struct {
	issue       string
	projectSlug string
	reasonKind  string
	body        string
	adopted     bool
}

func findOpenIssueByTitle(issues []peers.OpenIssue, project, title string) (string, bool) {
	for _, iss := range issues {
		if iss.Title != title {
			continue
		}
		if iss.ProjectSlug != "" && project != "" && !strings.EqualFold(iss.ProjectSlug, project) {
			continue
		}
		if qid := strings.TrimSpace(iss.QualifiedID); qid != "" {
			return qid, true
		}
	}
	return "", false
}

// reconcileSecret reconciles one secret in dedicated per-secret transactions guarded by a
// per-secret PostgreSQL advisory lock:
//  1. When checkResolve is true, resolves an open issue whose condition cleared (including
//     REFUSED -> EXPIRING transitions when accepted again with an expiring token) and commits.
//  2. If no open issue remains and the secret meets REFUSED or EXPIRING, checks qits-projects
//     for an existing open issue with the same title before calling CreateIssue, commits the
//     egress_secret_issue row, and ONLY AFTER COMMIT posts the prefilled-link comment.
func (m *Manager) reconcileSecret(
	ctx context.Context,
	name string,
	table *grants.Table,
	routes []*grants.CompiledRoute,
	tryOnly bool,
	checkResolve bool,
) error {
	if checkResolve {
		acquired, err := m.opts.Repo.WithSecretIssueLock(ctx, name, tryOnly, func(ctx context.Context, txRepo *store.Repository) error {
			now := m.now()
			iss, err := txRepo.GetOpenSecretIssue(ctx, name)
			if err != nil || iss == nil {
				return err
			}
			if table != nil && len(routes) == 0 {
				reason := fmt.Sprintf("No route in the adopted grant table references %s anymore (checked at %s).",
					iss.SecretName, now.UTC().Format(time.RFC3339))
				return m.resolveIssueLocked(ctx, txRepo, *iss, reason, now)
			}
			st, err := txRepo.GetSecretState(ctx, name)
			if err != nil || st == nil {
				return err
			}
			if m.canAutoResolve(*iss, *st, now) {
				host, status, at := m.lastAcceptedMeta(iss.SecretName, routes, *st)
				reason := FormatAcceptedResolution(host, status, at)
				return m.resolveIssueLocked(ctx, txRepo, *iss, reason, now)
			}
			return nil
		})
		if err != nil {
			m.log.Warn("failed resolving egress secret issue", "secret", name, "error", err)
			return err
		}
		if !acquired {
			return nil
		}
	}

	if table == nil || len(routes) == 0 {
		return nil
	}

	var postComment *pendingIssueComment
	_, err := m.opts.Repo.WithSecretIssueLock(ctx, name, tryOnly, func(ctx context.Context, txRepo *store.Repository) error {
		now := m.now()
		iss, err := txRepo.GetOpenSecretIssue(ctx, name)
		if err != nil {
			return err
		}
		if iss != nil {
			return nil
		}
		st, err := txRepo.GetSecretState(ctx, name)
		if err != nil || st == nil {
			return err
		}
		if !m.isConfigured(name, st) {
			return nil
		}
		reasonKind := ""
		switch {
		case m.isRefused(*st, now):
			reasonKind = ReasonRefused
		case m.isExpiring(*st, now):
			reasonKind = ReasonExpiring
		default:
			return nil
		}

		id := ResolveIdentity(name, routes)
		info := MergeTokenMetadata(id, routes)
		pageLink := SecretsPageLink(name)
		impact := ImpactSummary(info, routes)

		targetProject := m.opts.DefaultProject
		if id.ProjectSlug != "" {
			targetProject = id.ProjectSlug
		}
		title := FormatIssueTitle(name, reasonKind, st.ExpiresAt, now)
		desc := FormatIssueDescription(id, reasonKind, impact, pageLink, st.ExpiresAt, now)

		// Before calling CreateIssue, check qits-projects for an existing open issue with the
		// exact same title so a prior lost commit is adopted instead of filing a duplicate.
		existingIssues, err := m.opts.Desk.ListOpenIssues(ctx)
		if err != nil {
			return fmt.Errorf("list open issues before filing %s: %w", name, err)
		}
		qid, adopted := findOpenIssueByTitle(existingIssues, targetProject, title)
		if !adopted {
			qid, err = m.opts.Desk.CreateIssue(ctx, targetProject, title, desc)
			if err != nil {
				return fmt.Errorf("create issue for %s: %w", name, err)
			}
		}

		row := store.SecretIssue{
			ID:          newIssueRowID(),
			SecretName:  name,
			ProjectSlug: targetProject,
			ReasonKind:  reasonKind,
			Issue:       qid,
			OpenedAt:    now,
		}
		if err := txRepo.InsertSecretIssue(ctx, row); err != nil {
			return fmt.Errorf("persist issue %s for %s: %w", qid, name, err)
		}

		postComment = &pendingIssueComment{
			issue:       qid,
			projectSlug: targetProject,
			reasonKind:  reasonKind,
			body:        FormatIssueComment(info, id.Command, pageLink),
			adopted:     adopted,
		}
		return nil
	})
	if err != nil {
		m.log.Warn("failed filing egress secret issue", "secret", name, "error", err)
		return err
	}

	// Row is durably committed; now post the prefilled-link comment.
	if postComment != nil {
		if postComment.body != "" {
			if _, err := m.opts.Desk.Comment(ctx, postComment.issue, postComment.body); err != nil {
				m.log.Warn("failed posting token creation comment on secret issue", "secret", name, "issue", postComment.issue, "error", err)
			}
		}
		if postComment.adopted {
			m.log.Info("adopted existing open egress secret issue", "secret", name, "project", postComment.projectSlug, "reason", postComment.reasonKind, "issue", postComment.issue)
		} else {
			m.log.Info("filed egress secret issue", "secret", name, "project", postComment.projectSlug, "reason", postComment.reasonKind, "issue", postComment.issue)
		}
	}
	return nil
}

func (m *Manager) resolveIssueLocked(ctx context.Context, txRepo *store.Repository, iss store.SecretIssue, reason string, now time.Time) error {
	_, err := m.opts.Desk.Resolve(ctx, iss.Issue, reason)
	if err != nil {
		return err
	}
	if err := txRepo.ResolveSecretIssue(ctx, iss.ID, now, reason); err != nil {
		return err
	}
	m.log.Info("auto-resolved egress secret issue", "secret", iss.SecretName, "issue", iss.Issue, "reason", reason)
	return nil
}

func (m *Manager) isAcceptedSince(st store.SecretState, since time.Time) bool {
	if st.LastAcceptedAt == nil || st.Consecutive401 > 0 {
		return false
	}
	if st.LastAcceptedAt.Before(since) {
		return false
	}
	if st.LastProbeStatus != nil && *st.LastProbeStatus == http.StatusUnauthorized &&
		st.LastProbeAt != nil && st.LastProbeAt.After(*st.LastAcceptedAt) {
		return false
	}
	return true
}

func (m *Manager) canAutoResolve(iss store.SecretIssue, st store.SecretState, now time.Time) bool {
	if !m.isAcceptedSince(st, iss.OpenedAt) {
		return false
	}
	// An EXPIRING issue stays open while the token is still within the warning window.
	// A REFUSED issue resolves on acceptance even if the token is expiring (and reconcileSecret
	// then immediately files an EXPIRING issue so status and issue stay consistent).
	if iss.ReasonKind == ReasonExpiring && m.isExpiring(st, now) {
		return false
	}
	return true
}

func (m *Manager) isRefused(st store.SecretState, now time.Time) bool {
	if int(st.Consecutive401) >= m.opts.RefusedThreshold {
		return true
	}
	if st.Consecutive401 >= 2 && st.First401At != nil && now.Sub(*st.First401At) >= m.opts.ConfirmWindow {
		return true
	}
	return false
}

func (m *Manager) isExpiring(st store.SecretState, now time.Time) bool {
	return st.ExpiresAt != nil && st.ExpiresAt.Sub(now) <= m.opts.ExpiryWarning
}

// TryResolveImmediate reconciles an open issue for secretName immediately (e.g. after a stored
// probe succeeds), resolving a REFUSED issue (and opening EXPIRING if expiring within warning window).
func (m *Manager) TryResolveImmediate(ctx context.Context, secretName, targetHost string, status int, at time.Time, expiresAt *time.Time) {
	if !m.opts.IssuesEnabled || m.opts.Desk == nil || m.opts.Repo == nil {
		return
	}
	m.rememberAccepted(secretName, targetHost, status, at)
	var table *grants.Table
	var routes []*grants.CompiledRoute
	if m.opts.Grants != nil {
		table = m.opts.Grants.Current()
		if table != nil {
			routes = table.SecretRoutes()[secretName]
		}
	}
	if err := m.reconcileSecret(ctx, secretName, table, routes, false, true); err != nil {
		m.log.Warn("immediate auto-resolve failed; background sweep will retry", "secret", secretName, "error", err)
	}
}
