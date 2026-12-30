package refgrpc

import (
	"io/fs"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/contract"
	"github.com/compliance-framework/ccf-plugin-harness/internal/protospec"
)

// The files agree with each other and with the .proto files that they are from.
func TestContract(t *testing.T) {
	folder, err := contract.Open(Contract)
	if err != nil {
		t.Fatal(err)
	}
	const root = "depot/v1/depot.proto"
	var files []protospec.File
	proto := os.DirFS("proto")
	err = fs.WalkDir(proto, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(proto, path)
		one := protospec.File{Path: path, Text: string(data)}
		if path == root {
			files = append([]protospec.File{one}, files...)
		} else {
			files = append(files, one)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := protospec.Join(files)
	if err != nil {
		t.Fatal(err)
	}
	spec := folder.Specs["depot"]
	if spec.Source.SHA256 != contract.Sum(bundle) || spec.Source.Bytes != int64(len(bundle)) || !strings.HasSuffix(spec.Source.File, "/proto/"+root) {
		t.Errorf("spec.lock has %+v, and the files are %s with %d bytes", spec.Source, contract.Sum(bundle), len(bundle))
	}
	full, err := protospec.Open(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(full.Operations(), spec.Index.Operations) {
		t.Errorf("the index has %+v", spec.Index.Operations)
	}
	subset, err := protospec.Open(spec.SubsetData)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range folder.Scope.Operations {
		if op.Spec == "depot" && subset.Method(op.ID) == nil { // the harness has the other, for the token
			t.Errorf("the subset lacks %s", op.ID)
		}
	}
	if subset.Method("depot.v1.Depot/Load") != nil {
		t.Error("the subset has what nobody scoped")
	}
	data, err := fs.ReadFile(Contract, "scenarios/baseline.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := contract.ParseScenario("baseline.yaml", data); err != nil {
		t.Error(err)
	}
}
