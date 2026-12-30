package compliance_framework.org_addresses_named

title := "Every allowed address has a name"

description := "Every allowed address has a name"

risk_templates := [{
	"name": "address_without_name",
	"title": "Every allowed address has a name",
	"statement": "It does not hold: Every allowed address has a name",
	"likelihood_hint": "moderate",
	"impact_hint": "moderate",
	"violation_ids": ["address_without_name"],
	"threat_refs": [{
		"system": "https://cwe.mitre.org",
		"external_id": "CWE-1059",
		"title": "CWE-1059",
		"url": "https://cwe.mitre.org/data/definitions/1059.html",
	}],
}]

skip_reason := "for another kind of subject" if input.kind != "organization"

violation contains {"id": "address_without_name"} if {
	some address in input.addresses
	object.get(address, "name", "") == ""
}
