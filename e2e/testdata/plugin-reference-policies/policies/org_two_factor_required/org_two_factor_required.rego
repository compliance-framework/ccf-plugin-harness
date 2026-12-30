package compliance_framework.org_two_factor_required

title := "The organization requires a second factor"

description := "The organization requires a second factor"

risk_templates := [{
	"name": "two_factor_not_required",
	"title": "The organization requires a second factor",
	"statement": "It does not hold: The organization requires a second factor",
	"likelihood_hint": "moderate",
	"impact_hint": "moderate",
	"violation_ids": ["two_factor_not_required"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-308",
		"title": "CWE-308",
		"url": "https://cwe.mitre.org/data/definitions/308.html",
	}],
}]

skip_reason := "for another kind of subject" if input.kind != "organization"

violation contains {"id": "two_factor_not_required"} if input.settings.two_factor_requirement_enabled != true
