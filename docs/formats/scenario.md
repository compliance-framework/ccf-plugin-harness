# scenario

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

A state of the vendor's product, baseline.yaml or a check's scenario. The schema is [contract/schemas/scenario.schema.json](../../contract/schemas/scenario.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `apiVersion` | `harness.ccf.dev/v1alpha1` | yes | The version of the format |
| `kind` | `Scenario` | yes | What the file is |
| `metadata` | object | yes | What the scenario is called, and what it is for |
| `metadata.name` | text | yes | What it is called, for a reader. --scenario and POST /_emu/reset take the name of its file |
| `metadata.description` | text | yes | The state in one line, for a reader |
| `extends` | `baseline` |  | The scenario this one is applied on |
| `clock` | date-time |  | The time that objects are stored at, for a scenario that extends nothing |
| `check` | object |  | What a check has to say of this state |
| `check.id` | text | yes | The check, as the plan calls it |
| `check.outcome` | `pass`, `fail`, `skip`, `not-sent` | yes | What its policy has to find for the subject. For harness policy check it can be skip too, when the skip_reason of the policy has to hold, and not-sent, when the plugin may send nothing of the policy, because it could not read the data |
| `check.subject` | by name: text | yes | The identity labels of the subject |
| `check.at` | date-time |  | The time that the policy takes for the present one. Only the policy gets it, and not the plugin. Without it the outcome is that of the evidence that was sent. It does not go with not-sent |
| `check.as` | text |  | For harness policy check: the credential of auth, by its name, that the plugin signs in with in this scenario. It stands in the place of the one that may do everything, in ${EMU_TOKEN} and the other variables with a credential |
| `check.agent` | `fails` |  | For harness policy check: the plugin has to end with an error, such as one that sends what it could read, and says at the end what it could not. What it sent is judged as in any other scenario. Without it such a run is not judged |
| `auth` | list: object |  | Credentials beside the ones that may do everything |
| `auth[].token` | text | yes | The name of the credential. creds.json has its value under actors |
| `auth[].permissions` | by name: `none`, `read`, `write`, `admin` | yes | By area of the vendor's product, how much it may do there. An area that is not listed is not limited. Handlers ask for it |
| `tokenLife` | text |  | For the auth oauth2-client-credentials: how long a token is good, in whole seconds such as 5s, in the place of expiresIn in harness.yaml. With a short one a client that never gets another is found |
| `state` | by name: list: object |  | By resource, what to change in this order. A scenario that extends another can do without it when it has faults, auth or tokenLife |
| `state.<name>[].key` | text |  | The object's key, with its parent's before it |
| `state.<name>[].parent` | text |  | The key of the object that a new one belongs to, for a resource with a parent |
| `state.<name>[].repeat` | integer, 1 to 1000 |  | Adds the object this many times; {{n}} counts from 1 |
| `state.<name>[].object` | object |  | A whole object; it replaces one that has the key |
| `state.<name>[].merge` | object |  | A JSON merge patch on the object that has the key. A null takes the field away; a field that is required and null needs a whole object |
| `state.<name>[].remove` | boolean |  | Takes the object with the key away |
| `faults` | list: object |  | Failures that the emulator plays |
| `faults[].kind` | `rate-limit`, `secondary-rate-limit`, `server-error`, `status`, `latency`, `disconnect`, `query-error` | yes | query-error is for GraphQL: the status 200, errors, and no data |
| `faults[].op` | text | yes | An operation's id, or * for all |
| `faults[].where` | by name: text, number or boolean |  | Only calls whose parameters have all of these values, such as { repo: app }. For REST a parameter is one of the path or the query, for GraphQL an argument, and for protobuf a field of the request. Without it every call of the operation is meant |
| `faults[].times` | integer, at least 0 |  | How many calls it hits; 0 is all. With where only the calls that fit count, here and for after |
| `faults[].after` | integer, at least 0 |  | How many calls of its operation it leaves alone first. Every call counts, also one that another fault answers |
| `faults[].status` | integer, 400 to 599 |  | For server-error and status |
| `faults[].code` | text |  | For server-error and status: the vendor's own code of the error, such as access_denied, where one status has several. It stands for {{.Code}} in the errorEnvelope. For protobuf it is the name of a gRPC code that has this status, such as FAILED_PRECONDITION |
| `faults[].resetIn` | text |  | For rate-limit |
| `faults[].retryAfter` | text |  | For secondary-rate-limit |
| `faults[].delay` | text |  | For latency. A little longer than the client's timeout is enough: the proxy goes on with a call whose client has gone, until the run ends |

The schema also says which of these fields go together.
