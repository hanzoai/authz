package authz

import (
	"encoding/json"
	"strings"
	"testing"
)

// iamRunner builds the claims IAM signs for an organization's CI runner, field for field,
// from iam internal/oidc runner.go: the account's own subject, the org alone with the role
// admin, scope `runner`, no `type`, and the marker.
func iamRunner(org string) *Claims {
	c := &Claims{
		Owner:     org,
		TokenType: "access-token",
		Scope:     "runner",
		Orgs:      []Membership{{Org: org, Role: Admin}},
		Runner:    &RunnerMark{For: org, Kind: "org", ID: "reg_x"},
	}
	c.Subject = org + "/" + org + "-runner"
	c.Audience = []string{"hanzo-git"}
	return c
}

// A runner holds an org's admin role in its token and is no administrator of it: the
// shape of a person who administers the org is its `orgs`, and the marker is what says
// this one is a program. The same claims without the marker are the person.
func TestRunnerIsNoOrgAdministrator(t *testing.T) {
	c := iamRunner("acme")
	if !c.Machine() {
		t.Fatal("a runner is not read as a machine")
	}
	if c.OrgAdmin("acme") {
		t.Error("a runner administers its org")
	}
	if c.Sudo() {
		t.Error("a runner holds platform sudo")
	}
	if p := c.Principal(); !p.Machine || p.Admin || p.Sudo {
		t.Errorf("principal = %+v, want a machine with neither admin scope", p)
	}

	person := iamRunner("acme")
	person.Runner = nil
	if person.Machine() || !person.OrgAdmin("acme") {
		t.Error("control: the same claims without the marker are not the org's administrator")
	}
}

// AdminOf is the one org-admin question CanEntity asks of every row an org owns, and the
// role in a runner's `orgs` must not answer it: a runner reads and writes no registry row
// of the org it works for. The same claims without the marker are the person, and an
// application principal is decided as it always was.
func TestRunnerIsNoAdminOf(t *testing.T) {
	c := iamRunner("acme")
	p := c.Principal()
	if p.AdminOf("acme") || p.Admin || p.Sudo {
		t.Errorf("runner principal: AdminOf(acme)=%v Admin=%v Sudo=%v, want all false", p.AdminOf("acme"), p.Admin, p.Sudo)
	}
	if c.CanEntity(Write, Entity{Kind: "users", Owner: "acme", Name: "alice"}, nil) {
		t.Error("a runner writes a user row of its org")
	}

	person := iamRunner("acme")
	person.Runner = nil
	if !person.Principal().AdminOf("acme") {
		t.Error("control: the person with the same claims is not the org's admin")
	}

	app := &Principal{Org: "acme", Machine: true, App: &App{Owner: "admin", Name: "acme-app"}, Orgs: map[string]Role{"acme": Admin}}
	if !app.AdminOf("acme") {
		t.Error("control: an application principal's AdminOf changed")
	}
}

// A platform org opens to its own machines and to people who run it. A runner holding
// the admin role in another platform org than the one it serves is neither.
func TestRunnerOpensItsOwnOrgOnly(t *testing.T) {
	c := iamRunner("acme")
	c.Orgs = append(c.Orgs, Membership{Org: "hanzo", Role: Admin})
	if _, switched := c.EffectiveOrg("hanzo"); switched {
		t.Error("a runner selected a platform org it does not serve")
	}
	for _, m := range c.Tenancy() {
		if m.Org == "hanzo" {
			t.Error("a platform org it does not serve is in the runner's tenancy")
		}
	}

	own := iamRunner("hanzo")
	if org, _ := own.EffectiveOrg(""); org != "hanzo" || len(own.Tenancy()) != 1 {
		t.Errorf("a runner for a platform org lost it: default=%q tenancy=%+v", org, own.Tenancy())
	}
}

// Whatever org a runner's token names, it is never platform authority: a runner for the
// admin org, which IAM refuses to mint, is still no SuperAdmin where one is read.
func TestRunnerIsNeverPlatformAuthority(t *testing.T) {
	c := iamRunner(AdminOrg)
	if c.Sudo() || c.OrgAdmin(AdminOrg) || !c.Machine() {
		t.Errorf("a runner for the admin org: sudo=%v orgAdmin=%v machine=%v", c.Sudo(), c.OrgAdmin(AdminOrg), c.Machine())
	}
	if _, switched := c.EffectiveOrg("victim"); switched {
		t.Error("a runner selected another org")
	}
}

// What the Factory reads is unchanged: the org is its home and its default, and opens.
func TestRunnerKeepsItsOrg(t *testing.T) {
	c := iamRunner("acme")
	if c.Home() != "acme" || c.Default() != "acme" {
		t.Errorf("home/default = %q/%q", c.Home(), c.Default())
	}
	if ten := c.Tenancy(); len(ten) != 1 || ten[0].Org != "acme" || !ten[0].Role.Admits(Write) {
		t.Errorf("tenancy = %+v", ten)
	}
}

// The marker is part of the claim contract: IAM's payload decodes into it, and what is
// decoded encodes back as it was written.
func TestRunnerMarkRoundTrips(t *testing.T) {
	const payload = `{"sub":"acme/acme-runner","orgs":[{"org":"acme","role":"admin"}],"hanzo_runner":{"for":"acme","kind":"org","id":"reg_x"}}`
	var c Claims
	if err := json.Unmarshal([]byte(payload), &c); err != nil {
		t.Fatal(err)
	}
	if c.Runner == nil || *c.Runner != (RunnerMark{For: "acme", Kind: "org", ID: "reg_x"}) || !c.Machine() {
		t.Fatalf("decoded = %+v", c.Runner)
	}
	out, err := json.Marshal(&c)
	if err != nil || !strings.Contains(string(out), `"hanzo_runner":{"for":"acme","kind":"org","id":"reg_x"}`) {
		t.Errorf("encoded = %s (%v)", out, err)
	}
	var plain Claims
	if err := json.Unmarshal([]byte(`{"sub":"acme/alice","orgs":[{"org":"acme","role":"admin"}]}`), &plain); err != nil || plain.Runner != nil || plain.Machine() {
		t.Errorf("a person's token reads as a runner: %+v (%v)", plain.Runner, err)
	}
}
