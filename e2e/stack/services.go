package stack

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// serviceSpec is a service of compose.yaml, for an engine without compose. A key that this cannot read is an error, so that nothing of
// the file is left out unseen.
type serviceSpec struct {
	Image       string
	Labels      map[string]string
	Ports       []string
	Environment map[string]string
	Healthcheck *struct {
		Test              []string
		Interval, Timeout duration
		Retries           int
	}
	DependsOn map[string]struct{ Condition string } `yaml:"depends_on"`
	Command   words
	Entry     words `yaml:"entrypoint"`
	User      string
	ReadOnly  bool `yaml:"read_only"`
	Tmpfs     []string
	Grace     duration `yaml:"stop_grace_period"`
	Volumes   []struct {
		Type, Source, Target string
		ReadOnly             bool `yaml:"read_only"`
	}
	Profiles  []string
	Networks  map[string]struct{ Aliases []string } // for compose alone: here all are in the one network of claim
	Container struct {
		Memory  string
		Root    bool
		Files   string
		In      []struct{ Source, Target string }
		Out     string
		Relay   string
		Command words
		Args    words
	} `yaml:"x-container"`
}

// words is a command: a list, or one text whose words have no quotes.
type words []string

func (w *words) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		if strings.ContainsAny(node.Value, `'"\`) {
			return errors.New("a command with quotes has to be a list")
		}
		*w = strings.Fields(node.Value)
		return nil
	}
	return node.Decode((*[]string)(w))
}

type duration time.Duration

func (d *duration) UnmarshalYAML(node *yaml.Node) error {
	value, err := time.ParseDuration(node.Value)
	*d = duration(value)
	return err
}

// readServices reads compose.yaml with the values of its variables.
func readServices(set map[string]string) (map[string]serviceSpec, error) {
	var tree yaml.Node
	if err := yaml.Unmarshal(composeYAML, &tree); err != nil {
		return nil, fmt.Errorf("compose.yaml: %w", err)
	}
	if err := interpolate(&tree, set); err != nil {
		return nil, fmt.Errorf("compose.yaml: %w", err)
	}
	text, err := yaml.Marshal(&tree) // only a decoder of text refuses keys that it does not know
	if err != nil {
		return nil, fmt.Errorf("compose.yaml: %w", err)
	}
	var file struct {
		Name     string
		Start    any `yaml:"x-start"`
		Networks map[string]struct {
			Internal bool
			Labels   map[string]string
		}
		Services map[string]serviceSpec
	}
	in := yaml.NewDecoder(bytes.NewReader(text))
	in.KnownFields(true)
	if err := in.Decode(&file); err != nil {
		return nil, fmt.Errorf("compose.yaml: %w", err)
	}
	return file.Services, nil
}

var variable = regexp.MustCompile(`\$\{([A-Z0-9_]+)(:?[-?])?([^}]*)\}`)

// interpolate fills in ${NAME}, ${NAME-other}, ${NAME:-other} and ${NAME:?} in every text of the file, as compose does.
func interpolate(node *yaml.Node, set map[string]string) error {
	var wrong error
	if node.Kind == yaml.ScalarNode && strings.Contains(node.Value, "${") {
		node.Value = variable.ReplaceAllStringFunc(node.Value, func(found string) string {
			part := variable.FindStringSubmatch(found)
			value, is := set[part[1]]
			switch {
			case is && (value != "" || part[2] == "-"):
			case strings.HasSuffix(part[2], "-"):
				value = part[3]
			default:
				wrong = errors.Join(wrong, fmt.Errorf("%s has no value", part[1]))
			}
			return value
		})
		node.Tag, node.Style = "!!str", yaml.DoubleQuotedStyle // a value has no meaning for the file
	}
	for _, below := range node.Content {
		wrong = errors.Join(wrong, interpolate(below, set))
	}
	return wrong
}

// before gives the services that one needs to be up, itself the last one.
func before(all map[string]serviceSpec, names ...string) []string {
	var out []string
	var add func(string)
	add = func(name string) {
		for _, needed := range sortedKeys(all[name].DependsOn) {
			add(needed)
		}
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	for _, name := range names {
		add(name)
	}
	return out
}
