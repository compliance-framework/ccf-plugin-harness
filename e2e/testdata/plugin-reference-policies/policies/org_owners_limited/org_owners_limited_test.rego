package compliance_framework.org_owners_limited_test

import data.compliance_framework.org_owners_limited

test_pass if count(org_owners_limited.violation) == 0 with input as {"kind": "organization", "members": [{"role": "admin"}]}

test_fail if count(org_owners_limited.violation) == 1 with input as {"kind": "organization", "members": [{"role": "admin", "n": 1}, {"role": "admin", "n": 2}, {"role": "admin", "n": 3}, {"role": "admin", "n": 4}]}

test_other_subject if org_owners_limited.skip_reason with input as {"kind": "other"}
