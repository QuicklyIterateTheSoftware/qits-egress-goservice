package secrets

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"qits.wohlben.eu/qits-egress-goservice/internal/grants"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
)

const (
	// ReasonRefused marks an issue opened because upstream repeatedly refused the secret (401).
	ReasonRefused = "REFUSED"
	// ReasonExpiring marks an issue opened because the token is expiring within the warning window.
	ReasonExpiring = "EXPIRING"

	// MaxIssueDescriptionRunes is the hard rune limit enforced by qits-projects for ISSUE descriptions.
	MaxIssueDescriptionRunes = 280

	// secretIssuesLockKey is a fixed PostgreSQL advisory lock key coordinating the 2 egress replicas.
	secretIssuesLockKey int64 = 0x5149545345475345 // "QITSEGSE"
)

// IssueDesk is the minimal interface over peers.ProjectsClient for filing, commenting on, and resolving issues.
type IssueDesk interface {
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
// command, and the secrets page URL. Never truncates the command or URL; truncates only the
// impact phrase when needed.
func FormatIssueDescription(
	id SecretIdentity,
	reasonKind string,
	impact string,
	pageURL string,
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

	suffix := fmt.Sprintf(" Replace: %s %s", id.Command, pageURL)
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

	// Extreme fallback (very long secret name + domain): shorten header while preserving
	// secret name, command, and page URL verbatim.
	compact := fmt.Sprintf("%s %s %s", id.Name, id.Command, pageURL)
	if utf8.RuneCountInString(compact) <= MaxIssueDescriptionRunes {
		return compact
	}
	return truncateRunes(compact, MaxIssueDescriptionRunes)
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
func FormatIssueComment(info TokenInfo, command, pageURL string) string {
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
	if pageURL != "" {
		fmt.Fprintf(&b, "\nStatus & details: %s\n", pageURL)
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

// Sweep acquires a PostgreSQL transaction-scoped advisory lock so the 2 replicas never
// double-file, then reconciles open issues (auto-resolve on acceptance / route removal /
// periodic open-issue probe) and files at most one open issue per refused or expiring secret.
func (m *Manager) Sweep(ctx context.Context) error {
	if !m.opts.IssuesEnabled || m.opts.Desk == nil || m.opts.Repo == nil {
		return nil
	}

	// First check if any open issues need a periodic verification probe OUTSIDE the advisory
	// lock transaction, so slow external probes never block the DB lock; then reconcile under lock.
	m.runDueOpenIssueProbes(ctx)

	_, err := m.opts.Repo.WithSecretIssuesLock(ctx, true, func(ctx context.Context, txRepo *store.Repository) error {
		return m.reconcileIssuesLocked(ctx, txRepo)
	})
	return err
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

func (m *Manager) reconcileIssuesLocked(ctx context.Context, txRepo *store.Repository) error {
	now := m.now()
	states, err := txRepo.ListSecretStates(ctx)
	if err != nil {
		return err
	}
	stateByName := make(map[string]store.SecretState, len(states))
	for _, s := range states {
		stateByName[s.SecretName] = s
	}

	openIssues, err := txRepo.ListOpenSecretIssues(ctx)
	if err != nil {
		return err
	}
	openByName := make(map[string]store.SecretIssue, len(openIssues))
	for _, iss := range openIssues {
		openByName[iss.SecretName] = iss
	}

	var table *grants.Table
	if m.opts.Grants != nil {
		table = m.opts.Grants.Current()
	}
	secretRoutes := map[string][]*grants.CompiledRoute{}
	if table != nil {
		secretRoutes = table.SecretRoutes()
	}

	// 1. Auto-resolve open issues whose secret is accepted again or removed from the grant table.
	for _, iss := range openIssues {
		routes := secretRoutes[iss.SecretName]
		if table != nil && len(routes) == 0 {
			reason := fmt.Sprintf("No route in the adopted grant table references %s anymore (checked at %s).",
				iss.SecretName, now.UTC().Format(time.RFC3339))
			if err := m.resolveIssueLocked(ctx, txRepo, iss, reason, now); err != nil {
				m.log.Warn("failed resolving removed-route secret issue", "secret", iss.SecretName, "issue", iss.Issue, "error", err)
				continue
			}
			delete(openByName, iss.SecretName)
			continue
		}

		st, hasState := stateByName[iss.SecretName]
		if !hasState {
			continue
		}
		// Resolve when secret has been accepted since issue opened (or consecutive_401 cleared with a recent acceptance)
		// AND token is not within the expiry warning window.
		if m.canAutoResolve(iss, st, now) {
			host, status, at := m.lastAcceptedMeta(iss.SecretName, routes, st)
			reason := FormatAcceptedResolution(host, status, at)
			if err := m.resolveIssueLocked(ctx, txRepo, iss, reason, now); err != nil {
				m.log.Warn("failed auto-resolving secret issue", "secret", iss.SecretName, "issue", iss.Issue, "error", err)
				continue
			}
			delete(openByName, iss.SecretName)
		}
	}

	if table == nil {
		return nil
	}

	// 2. Open at most one issue per secret meeting REFUSED or EXPIRING conditions.
	names := make([]string, 0, len(secretRoutes))
	for name := range secretRoutes {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		if _, alreadyOpen := openByName[name]; alreadyOpen {
			continue
		}
		st, ok := stateByName[name]
		if !ok {
			continue
		}
		if !m.isConfigured(name, &st) {
			continue
		}
		reasonKind := ""
		switch {
		case m.isRefused(st, now):
			reasonKind = ReasonRefused
		case m.isExpiring(st, now):
			reasonKind = ReasonExpiring
		default:
			continue
		}

		routes := secretRoutes[name]
		id := ResolveIdentity(name, routes)
		info := MergeTokenMetadata(id, routes)
		pageURL := SecretsPageURL(m.opts.Domain, name)
		impact := ImpactSummary(info, routes)

		targetProject := m.opts.DefaultProject
		if id.ProjectSlug != "" {
			targetProject = id.ProjectSlug
		}
		title := FormatIssueTitle(name, reasonKind, st.ExpiresAt, now)
		desc := FormatIssueDescription(id, reasonKind, impact, pageURL, st.ExpiresAt, now)

		qid, err := m.opts.Desk.CreateIssue(ctx, targetProject, title, desc)
		if err != nil {
			m.log.Warn("failed filing egress secret issue", "secret", name, "project", targetProject, "reason", reasonKind, "error", err)
			continue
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
			m.log.Warn("failed persisting filed egress secret issue", "secret", name, "issue", qid, "error", err)
			continue
		}
		openByName[name] = row

		if comment := FormatIssueComment(info, id.Command, pageURL); comment != "" {
			if _, err := m.opts.Desk.Comment(ctx, qid, comment); err != nil {
				m.log.Warn("failed posting token creation comment on secret issue", "secret", name, "issue", qid, "error", err)
			}
		}
		m.log.Info("filed egress secret issue", "secret", name, "project", targetProject, "reason", reasonKind, "issue", qid)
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

func (m *Manager) canAutoResolve(iss store.SecretIssue, st store.SecretState, now time.Time) bool {
	if st.LastAcceptedAt == nil {
		return false
	}
	if st.Consecutive401 > 0 {
		return false
	}
	if !st.LastAcceptedAt.After(iss.OpenedAt) && !st.LastAcceptedAt.Equal(iss.OpenedAt) {
		return false
	}
	if m.isExpiring(st, now) {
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

// TryResolveImmediate resolves an open issue for secretName immediately (e.g. after a stored probe succeeds).
func (m *Manager) TryResolveImmediate(ctx context.Context, secretName, targetHost string, status int, at time.Time, expiresAt *time.Time) {
	if !m.opts.IssuesEnabled || m.opts.Desk == nil || m.opts.Repo == nil {
		return
	}
	if expiresAt != nil && expiresAt.Sub(at) <= m.opts.ExpiryWarning {
		return
	}
	m.rememberAccepted(secretName, targetHost, status, at)
	_, err := m.opts.Repo.WithSecretIssuesLock(ctx, false, func(ctx context.Context, txRepo *store.Repository) error {
		iss, err := txRepo.GetOpenSecretIssue(ctx, secretName)
		if err != nil || iss == nil {
			return err
		}
		st, err := txRepo.GetSecretState(ctx, secretName)
		if err != nil {
			return err
		}
		if st != nil && m.isExpiring(*st, at) {
			return nil
		}
		reason := FormatAcceptedResolution(targetHost, status, at)
		return m.resolveIssueLocked(ctx, txRepo, *iss, reason, at)
	})
	if err != nil {
		m.log.Warn("immediate auto-resolve failed; background sweep will retry", "secret", secretName, "error", err)
	}
}
