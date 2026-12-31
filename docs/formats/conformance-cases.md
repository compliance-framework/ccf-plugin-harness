# conformance-cases

<!-- Written by go generate ./internal/docs from the types in contract/. Do not edit. -->

What the conformance driver makes its cases from, cases.yaml. The schema is [contract/schemas/conformance-cases.schema.json](../../contract/schemas/conformance-cases.schema.json).

`[]` stands for an item of a list, and `<name>` for a key that the writer chooses.

| Field | Value | Needed | Meaning |
|---|---|---|---|
| `apiVersion` | `harness.ccf.dev/v1alpha1` | yes | The version of the format |
| `kind` | `ConformanceCases` | yes | What the file is |
| `region` | text |  | For a service of AWS: the region that the requests of this file are signed for. Without it that is us-east-1 |
| `operations` | by name: object | yes | By the id of an operation: a valid request, and what the answer has to hold |
| `operations.<name>.params` | object |  | A valid request. It can be left out for an operation that needs none |
| `operations.<name>.expect` | object |  | The seeded objects that the answer has to hold |
| `operations.<name>.expect.resource` | text | yes | The resource of harness.yaml that the objects belong to |
| `operations.<name>.expect.key` | text |  | The key of the one object that the answer is about. Without it the answer is a list |
| `operations.<name>.expect.parent` | text |  | For a list: the key of the object that all of them belong to |
| `operations.<name>.expect.at` | text |  | Where the answer has the object or the list, as a JSON pointer such as /data, when the specification does not show it. When each item of a list has the object inside it, that is the place in the item, such as /user |
| `operations.<name>.expect.where` | object |  | Only the objects with these values. A field in an object has a path, such as attributes.status |
| `operations.<name>.expect.as` | by name: text |  | GraphQL: the stored name of a field that the answer has under another one, such as id: node_id for a resource with the schema of a REST API |
| `operations.<name>.expect.empty` | boolean |  | The right answer has no object, such as that of a filter which nothing fits. Another case of the operation has to have objects |
| `operations.<name>.expect.fields` | object |  | The values of fields beside the list, such as a count, by their name or their path. What stands beside each object, in the item of a list or in the message of a stream, has a path such as *.time, and a value for each object by its key |
| `operations.<name>.notFound` | object, or list: object |  | Parameters that name nothing, or a list of such sets. One that changes a single parameter shows that the emulator looks at it |
| `operations.<name>.answers` | by name: object, or list: object |  | REST: the parameters that lead to a status, or a list of such sets, for an answer that is right without a body to compare. They are put over params |
| `operations.<name>.paginate` | object |  | For an operation with pages: how the driver gets more than one |
| `operations.<name>.paginate.pageSize` | integer, 1 to 100 | yes | How many objects the driver asks for on one page. It has to be less than repeat |
| `operations.<name>.paginate.repeat` | integer, 2 to 1000 | yes | How many objects to seed |
| `operations.<name>.paginate.resource` | text | yes | The resource whose objects are seeded. The baseline needs an entry of it with repeat |
| `operations.<name>.paginate.ofPage` | list: text |  | The numbers beside the list, by their paths such as meta.count, that count the objects of the page and not all of them |
| `operations.<name>.unchecked` | by name: text |  | Parameters of which no case shows the effect, each with the reason |
