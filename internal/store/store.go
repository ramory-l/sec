package store

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

var validEnvKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Entry represents a single key/value pair extracted from a YAML mapping.
type Entry struct {
	Key   string
	Value string
}

// ListMasked strips the top-level `sops` metadata block and masks every scalar
// leaf value with "<encrypted>" without decrypting the file.
func ListMasked(rawYAML []byte) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(rawYAML, &doc); err != nil {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return nil, nil
	}

	root := doc.Content[0]
	if root.Kind == yaml.MappingNode {
		filtered := make([]*yaml.Node, 0, len(root.Content))
		for i := 0; i+1 < len(root.Content); i += 2 {
			if root.Content[i].Value == "sops" {
				continue
			}
			filtered = append(filtered, root.Content[i], root.Content[i+1])
		}
		root.Content = filtered
	}

	maskScalars(root)

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		return nil, fmt.Errorf("encode yaml: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func maskScalars(n *yaml.Node) {
	switch n.Kind {
	case yaml.MappingNode:
		for i := 1; i < len(n.Content); i += 2 {
			maskScalars(n.Content[i])
		}
	case yaml.SequenceNode:
		for _, item := range n.Content {
			maskScalars(item)
		}
	case yaml.ScalarNode:
		if n.Tag != "!!null" {
			n.Style = 0
			n.Tag = "!!str"
			n.Value = "<encrypted>"
		}
	}
}

// Get retrieves a single scalar value at dotPath (e.g. "env.TAVILY_API_KEY").
func Get(decryptedYAML []byte, dotPath string) (string, error) {
	node, err := lookupPath(decryptedYAML, dotPath)
	if err != nil {
		return "", err
	}
	if node == nil || node.Tag == "!!null" {
		return "", fmt.Errorf("key not found: %s", dotPath)
	}
	if node.Kind != yaml.ScalarNode {
		return "", fmt.Errorf("key %q is not a scalar value", dotPath)
	}
	return node.Value, nil
}

// SectionMap extracts an ordered list of key/value pairs from the YAML mapping
// located at dotPath (e.g. "env" or "projects.vpnbot"). Missing or empty
// sections return an empty slice without error.
func SectionMap(decryptedYAML []byte, dotPath string) ([]Entry, error) {
	node, err := lookupPath(decryptedYAML, dotPath)
	if err != nil {
		return nil, err
	}
	if node == nil || node.Tag == "!!null" {
		return nil, nil
	}
	if node.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("section %q is not a mapping", dotPath)
	}

	entries := make([]Entry, 0, len(node.Content)/2)
	for i := 0; i+1 < len(node.Content); i += 2 {
		kNode := node.Content[i]
		vNode := node.Content[i+1]
		if vNode.Kind != yaml.ScalarNode {
			return nil, fmt.Errorf("key %q under %q is not a scalar value", kNode.Value, dotPath)
		}
		if vNode.Tag == "!!null" {
			continue
		}
		entries = append(entries, Entry{
			Key:   kNode.Value,
			Value: vNode.Value,
		})
	}
	return entries, nil
}

// FormatShellExports formats entries as POSIX-safe `export KEY='value'` lines.
func FormatShellExports(entries []Entry) (string, error) {
	var b strings.Builder
	for _, e := range entries {
		if !validEnvKey.MatchString(e.Key) {
			return "", fmt.Errorf("invalid environment variable name: %q", e.Key)
		}
		b.WriteString("export ")
		b.WriteString(e.Key)
		b.WriteByte('=')
		b.WriteString(ShellQuote(e.Value))
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// FormatFishExports formats entries as fish `set -gx KEY 'value'` lines.
func FormatFishExports(entries []Entry) (string, error) {
	var b strings.Builder
	for _, e := range entries {
		if !validEnvKey.MatchString(e.Key) {
			return "", fmt.Errorf("invalid environment variable name: %q", e.Key)
		}
		b.WriteString("set -gx ")
		b.WriteString(e.Key)
		b.WriteByte(' ')
		b.WriteString(fishQuote(e.Value))
		b.WriteByte('\n')
	}
	return b.String(), nil
}

func fishQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	return "'" + s + "'"
}

// ShellQuote wraps s in POSIX single quotes, escaping embedded single quotes.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func lookupPath(data []byte, dotPath string) (*yaml.Node, error) {
	parts := strings.Split(strings.TrimPrefix(dotPath, "."), ".")
	if len(parts) == 0 || parts[0] == "" {
		return nil, fmt.Errorf("empty key path")
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse yaml: %w", err)
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return nil, nil
	}

	curr := doc.Content[0]
	for _, part := range parts {
		if curr.Kind != yaml.MappingNode {
			return nil, nil
		}
		var next *yaml.Node
		for i := 0; i+1 < len(curr.Content); i += 2 {
			if curr.Content[i].Value == part {
				next = curr.Content[i+1]
				break
			}
		}
		if next == nil {
			return nil, nil
		}
		curr = next
	}
	return curr, nil
}
