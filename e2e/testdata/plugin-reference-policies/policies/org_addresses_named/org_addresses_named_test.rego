package compliance_framework.org_addresses_named_test

import data.compliance_framework.org_addresses_named

test_pass if count(org_addresses_named.violation) == 0 with input as {"kind": "organization", "addresses": [{"name": "a"}]}

test_fail if count(org_addresses_named.violation) == 1 with input as {"kind": "organization", "addresses": [{"name": "a"}, {}]}

test_other_subject if org_addresses_named.skip_reason with input as {"kind": "other"}
