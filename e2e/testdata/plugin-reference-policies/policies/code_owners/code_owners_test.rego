package compliance_framework.code_owners_test

import data.compliance_framework.code_owners

test_pass if count(code_owners.violation) == 0 with input as {"kind": "repository", "code_owners": "* @a"}

test_fail if count(code_owners.violation) == 1 with input as {"kind": "repository"}

test_other_subject if code_owners.skip_reason with input as {"kind": "other"}
