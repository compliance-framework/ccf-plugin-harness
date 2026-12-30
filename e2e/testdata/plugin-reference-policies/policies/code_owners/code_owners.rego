package compliance_framework.code_owners

title := "The repository says who owns its code"

description := "The repository says who owns its code"

risk_templates := [{
	"name": "no_code_owners",
	"title": "The repository says who owns its code",
	"statement": "It does not hold: The repository says who owns its code",
	"likelihood_hint": "moderate",
	"impact_hint": "moderate",
	"violation_ids": ["no_code_owners"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-1059",
		"title": "CWE-1059",
		"url": "https://cwe.mitre.org/data/definitions/1059.html",
	}],
}]

skip_reason := "for another kind of subject" if input.kind != "repository"

violation contains {"id": "no_code_owners"} if not input.code_owners
