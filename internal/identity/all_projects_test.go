package identity

import (
	"maps"
	"testing"
)

const (
	agentUUID = "0b5e2f7a-1111-4222-8333-444455556666"
	otherUUID = "1c6f308b-1111-4222-8333-444455556666"
)

// kindClaims are the claims of a token of a kind, with the roles qits-idp gives that kind.
func kindClaims(kind string, extra map[string]any, roles ...string) map[string]any {
	groups := []any{"clients/tok-1"}
	for _, r := range roles {
		groups = append(groups, r)
	}
	c := map[string]any{"sub": "tok-1", "groups": groups, "context_kind": kind}
	maps.Copy(c, extra)
	return c
}

func TestAgentsWithoutAProjectServeAllProjects(t *testing.T) {
	work := map[string]any{"agent": agentUUID, "agent_id": agentUUID}
	named := map[string]any{"agent_id": agentUUID}
	for _, tc := range []struct {
		name   string
		claims map[string]any
		want   string // without the project claim
		with   string // with it
	}{
		{"work agent", kindClaims("workspace", work, "qits:agent"), "agent:" + agentUUID, "agent:" + agentUUID},
		{"workspace container", kindClaims("workspace", map[string]any{"workspace": "w1"}, "qits:agent"), "subject:tok-1", "project:p1"},
		{"admin agent", kindClaims("workspace-admin", work, "qits:agent", "qits:admin-agent"), "agent:" + agentUUID, "agent:" + agentUUID},
		{"project agent", kindClaims("project-agent", named, "qits:agent"), "agent:" + agentUUID, "project:p1"},
		{"named agent", kindClaims("named-agent", named, "qits:agent"), "agent:" + agentUUID, "project:p1"},
		{"refinement", kindClaims("refinement", named, "qits:agent"), "agent:" + agentUUID, "project:p1"},
		{"desk session", kindClaims("desk-session", nil, "qits:agent"), "subject:tok-1", "project:p1"},
		{"delivery desk", kindClaims("desk-delivery", nil, "qits:agent", "qits:desk", "qits:desk-admin"), "subject:tok-1", "project:p1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for name, none := range map[string]any{"absent": nil, "null": nil, "blank": "  "} {
				c := maps.Clone(tc.claims)
				if name != "absent" {
					c["project"] = none
				}
				p := FromClaims(c, "dev")
				if p.String() != tc.want || !p.AllProjects() || !p.ServesProject() || p.Project() != "" {
					t.Errorf("%s: %+v, want %s of all projects", name, p, tc.want)
				}
			}
			for _, project := range []string{"p1", "*"} {
				c := maps.Clone(tc.claims)
				c["project"] = project
				p := FromClaims(c, "dev")
				if p.AllProjects() || !p.ServesProject() || p.Project() != project || project == "p1" && p.String() != tc.with {
					t.Errorf("project %q: %+v, want %s", project, p, tc.with)
				}
			}
			// A claim that is no text names no project, and is not the absence of one.
			for _, project := range []any{42, []any{}, []any{"p1"}, map[string]any{}, false} {
				c := maps.Clone(tc.claims)
				c["project"] = project
				if p := FromClaims(c, "dev"); p.AllProjects() || p.ServesProject() {
					t.Errorf("project %v: %+v", project, p)
				}
			}
		})
	}
}

func TestEveryOtherCallerWithoutAProjectStaysWithout(t *testing.T) {
	for name, claims := range map[string]map[string]any{
		"agent container":     kindClaims("agent-container", nil, "qits:agent"),
		"node mirror":         kindClaims("node-mirror", nil, "qits:agent"),
		"ci run":              kindClaims("ci-run", nil, "qits:ci-run"),
		"ci run with agent":   kindClaims("ci-run", nil, "qits:agent"),
		"bootstrap publish":   kindClaims("bootstrap-publish", nil, "qits:ci-run"),
		"repo read":           kindClaims("repo-read", nil, "qits:git-read"),
		"target runner":       kindClaims("target-runner", nil, "qits:target-runner"),
		"unknown kind":        kindClaims("workspaces", nil, "qits:agent"),
		"kind in other case":  kindClaims("Workspace", nil, "qits:agent"),
		"kind of other type":  {"sub": "tok-1", "groups": []any{"qits:agent"}, "context_kind": []any{"workspace"}},
		"no kind":             {"sub": "tok-1", "groups": []any{"qits:agent"}},
		"agent without kind":  {"sub": "tok-1", "groups": []any{"qits:agent"}, "agent": agentUUID},
		"no agent role":       kindClaims("workspace", nil),
		"person":              {"sub": "person", "groups": []any{"qits:admin", "qits:agent"}},
		"admin":               kindClaims("workspace", nil, "qits:agent", "qits:admin"),
		"system":              kindClaims("workspace", nil, "qits:agent", "qits:system"),
		"service":             {"sub": "dev-qits-dns", "groups": []any{"clients/dev-qits-dns", "qits:system"}},
		"two agents":          kindClaims("workspace", map[string]any{"agent": agentUUID, "agent_id": otherUUID}, "qits:agent"),
		"two agents, admin":   kindClaims("workspace-admin", map[string]any{"agent": agentUUID, "agent_id": otherUUID}, "qits:agent", "qits:admin-agent"),
		"agent of other type": kindClaims("workspace", map[string]any{"agent": 1, "agent_id": agentUUID}, "qits:agent"),
		"id of other type":    kindClaims("workspace", map[string]any{"agent": agentUUID, "agent_id": 1}, "qits:agent"),
	} {
		if p := FromClaims(claims, "dev"); p.AllProjects() || p.ServesProject() {
			t.Errorf("%s: %+v", name, p)
		}
	}

	// The ids are the same in another case, and a token with the claim is not asked for its ids.
	upper := kindClaims("workspace", map[string]any{"agent": agentUUID, "agent_id": "0B5E2F7A-1111-4222-8333-444455556666"}, "qits:agent")
	if p := FromClaims(upper, "dev"); !p.AllProjects() || p.String() != "agent:"+agentUUID {
		t.Errorf("ids in another case: %+v", p)
	}
	differ := kindClaims("workspace", map[string]any{"agent": agentUUID, "agent_id": otherUUID, "project": "p1"}, "qits:agent")
	if p := FromClaims(differ, "dev"); p.Project() != "p1" || p.String() != "agent:"+agentUUID || p.AllProjects() {
		t.Errorf("differing ids with a project: %+v", p)
	}
}
