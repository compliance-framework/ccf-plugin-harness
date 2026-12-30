package compliance_framework.org_two_factor_required_test

import data.compliance_framework.org_two_factor_required

test_pass if count(org_two_factor_required.violation) == 0 with input as {"kind": "organization", "settings": {"two_factor_requirement_enabled": true}}

test_fail if count(org_two_factor_required.violation) == 1 with input as {"kind": "organization", "settings": {"two_factor_requirement_enabled": false}}

test_other_subject if org_two_factor_required.skip_reason with input as {"kind": "other"}
