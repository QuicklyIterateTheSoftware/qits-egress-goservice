package grants

import (
	"slices"
	"strings"
	"testing"
)

func TestAnAgentOfAllProjectsHoldsEveryProjectsRoutes(t *testing.T) {
	route := func(principal, name, target string) Route {
		return Route{Principal: strPtr(principal), Name: name, Target: target, Secret: strPtr("S"),
			Inject: strPtr("bearer"), Methods: []string{"GET"}}
	}
	routes := []Route{
		route("project:p-c", "only-c", "https://c.example"),
		route("project:p-b", "shared", "https://b.example"),
		route("project:p-a", "shared", "https://a.example"),
		route("project:p-a", "own", "https://a.example/own"),
		route("agent:a1", "own", "https://agent.example"),
		route("agent:a2", "foreign", "https://foreign.example"),
		route("application:qits-edge", "edge", "https://edge.example"),
	}
	agent := testPrincipal{kind: "agent", name: "a1", all: true}

	// The order of the push and the number of reloads do not matter.
	idx := NewIndex(Options{})
	for version := int64(1); version <= 20; version++ {
		slices.Reverse(routes)
		if version%3 == 0 {
			routes = append(routes[2:], routes[:2]...)
		}
		idx.Adopt(GrantTable{Version: version, Routes: slices.Clone(routes)})
		tbl := idx.Current()
		if got := strings.Join(tbl.Holders(agent), ","); got != "agent:a1,project:p-a,project:p-b,project:p-c" {
			t.Fatalf("holders %s", got)
		}
		union := tbl.Routes(agent)
		for name, host := range map[string]string{"own": "agent.example", "shared": "a.example", "only-c": "c.example"} {
			if r := tbl.Route(agent, name); r == nil || r.Host != host || union[name] != r {
				t.Fatalf("route %s: %+v, in the union %+v", name, r, union[name])
			}
		}
		if len(union) != 3 || tbl.Route(agent, "foreign") != nil || tbl.Route(agent, "edge") != nil {
			t.Fatalf("routes of others: %v", union)
		}
	}

	tbl := idx.Current()
	// A view per holder, the hidden "shared" of p-b among them.
	views := tbl.Views(agent)
	if len(views) != 4 || views[0]["own"].Host != "agent.example" || views[1]["shared"].Host != "a.example" ||
		views[2]["shared"].Host != "b.example" || views[3]["only-c"] == nil {
		t.Fatalf("views %v", views)
	}
	// Every other caller has one view: its routes.
	bound := testPrincipal{kind: "agent", name: "a1", project: "p-b"}
	if views := tbl.Views(bound); len(views) != 1 || len(views[0]) != 2 || views[0]["shared"].Host != "b.example" {
		t.Fatalf("views of a bound agent %v", views)
	}
	if got := tbl.Routes(testPrincipal{kind: "agent", name: "a9"}); len(got) != 0 {
		t.Fatalf("an agent without a project: %v", got)
	}
	// One without a name in the table and without own routes, as a workspace container.
	if r := tbl.Route(testPrincipal{kind: "subject", name: "tok-1", all: true}, "only-c"); r == nil {
		t.Fatal("a workspace of all projects has the projects' routes")
	}
	var none *Table
	if none.Route(agent, "own") != nil || none.Views(agent) != nil || len(none.Holders(agent)) != 1 {
		t.Fatal("a nil table grants nothing")
	}
}
