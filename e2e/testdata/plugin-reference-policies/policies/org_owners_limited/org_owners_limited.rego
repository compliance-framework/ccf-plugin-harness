package compliance_framework.org_owners_limited

title := "The organization has few owners"

description := "The organization has few owners"

risk_templates := [{
	"name": "too_many_owners",
	"title": "The organization has few owners",
	"statement": "It does not hold: The organization has few owners",
	"likelihood_hint": "moderate",
	"impact_hint": "moderate",
	"violation_ids": ["too_many_owners"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-250",
		"title": "CWE-250",
		"url": "https://cwe.mitre.org/data/definitions/250.html",
	}],
}]

skip_reason := "for another kind of subject" if input.kind != "organization"

default max_owners := 3

max_owners := data.max_owners

violation contains {"id": "too_many_owners"} if count([m | some m in input.members; m.role == "admin"]) > max_owners
