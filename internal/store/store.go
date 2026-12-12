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

// Set creates or updates the scalar value at dotPath (creating intermediate
// mappings as needed) and returns the re-encoded YAML bytes.
func Set(decryptedYAML []byte, dotPath, value string) ([]byte, error) {
	parts, err := splitPath(dotPath)
	if err != nil {
		return nil, err
	}
	if err := validateTargetKey(parts); err != nil {
		return nil, err
	}

	doc, root, err := parseRootMapping(decryptedYAML)
	if err != nil {
		return nil, err
	}

	curr := root
	for _, part := range parts[:len(parts)-1] {
		next := findMappingValue(curr, part)
		if next == nil {
			next = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			curr.Style = 0
			curr.Content = append(curr.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: part},
				next,
			)
		} else if next.Kind == yaml.ScalarNode && next.Tag == "!!null" {
			next.Kind = yaml.MappingNode
			next.Tag = "!!map"
			next.Value = ""
			next.Style = 0
			next.Content = nil
		} else if next.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("path segment %q is not a mapping", part)
		}
		curr = next
	}

	leafKey := parts[len(parts)-1]
	valNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
	if strings.Contains(value, "\n") {
		valNode.Style = yaml.LiteralStyle
	}

	curr.Style = 0
	if existing := findMappingValue(curr, leafKey); existing != nil {
		*existing = *valNode
	} else {
		curr.Content = append(curr.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: leafKey},
			valNode,
		)
	}

	return encodeDocument(doc)
}

// Unset deletes the node at dotPath. Returns (updatedYAML, removed, error).
func Unset(decryptedYAML []byte, dotPath string) ([]byte, bool, error) {
	parts, err := splitPath(dotPath)
	if err != nil {
		return nil, false, err
	}

	doc, root, err := parseRootMapping(decryptedYAML)
	if err != nil {
		return nil, false, err
	}

	curr := root
	for _, part := range parts[:len(parts)-1] {
		next := findMappingValue(curr, part)
		if next == nil || next.Kind != yaml.MappingNode {
			return nil, false, nil
		}
		curr = next
	}

	leafKey := parts[len(parts)-1]
	removed := false
	filtered := make([]*yaml.Node, 0, len(curr.Content))
	for i := 0; i+1 < len(curr.Content); i += 2 {
		if curr.Content[i].Value == leafKey {
			removed = true
			continue
		}
		filtered = append(filtered, curr.Content[i], curr.Content[i+1])
	}
	if !removed {
		return nil, false, nil
	}
	curr.Content = filtered

	out, err := encodeDocument(doc)
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}

// ParseDotenv parses standard KEY=VALUE dotenv files (supporting comments,
// optional `export ` prefix, single/double quotes, and basic escape sequences).
func ParseDotenv(data []byte) ([]Entry, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	var entries []Entry
	indexByKey := make(map[string]int)

	for i, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected KEY=VALUE", i+1)
		}
		key = strings.TrimSpace(key)
		if !validEnvKey.MatchString(key) {
			return nil, fmt.Errorf("line %d: invalid environment variable name %q", i+1, key)
		}

		parsedVal, err := parseDotenvValue(strings.TrimSpace(val))
		if err != nil {
			return nil, fmt.Errorf("line %d (%s): %w", i+1, key, err)
		}

		if idx, exists := indexByKey[key]; exists {
			entries[idx].Value = parsedVal
		} else {
			indexByKey[key] = len(entries)
			entries = append(entries, Entry{Key: key, Value: parsedVal})
		}
	}

	return entries, nil
}

func parseDotenvValue(v string) (string, error) {
	if len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'' {
		return v[1 : len(v)-1], nil
	}
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		inner := v[1 : len(v)-1]
		var b strings.Builder
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) {
				i++
				switch inner[i] {
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				case 't':
					b.WriteByte('\t')
				case '"':
					b.WriteByte('"')
				case '\\':
					b.WriteByte('\\')
				default:
					b.WriteByte('\\')
					b.WriteByte(inner[i])
				}
				continue
			}
			b.WriteByte(inner[i])
		}
		return b.String(), nil
	}
	// Strip trailing inline comment preceded by whitespace on unquoted values.
	if idx := strings.Index(v, " #"); idx >= 0 {
		v = strings.TrimSpace(v[:idx])
	}
	return v, nil
}

func splitPath(dotPath string) ([]string, error) {
	cleaned := strings.TrimPrefix(strings.TrimSpace(dotPath), ".")
	if cleaned == "" {
		return nil, fmt.Errorf("empty key path")
	}
	parts := strings.Split(cleaned, ".")
	for _, p := range parts {
		if p == "" {
			return nil, fmt.Errorf("invalid key path: %q", dotPath)
		}
	}
	return parts, nil
}

func validateTargetKey(parts []string) error {
	// Keys under env.* or projects.<name>.* are exported as shell env vars.
	if (len(parts) == 2 && parts[0] == "env") || (len(parts) == 3 && parts[0] == "projects") {
		leaf := parts[len(parts)-1]
		if !validEnvKey.MatchString(leaf) {
			return fmt.Errorf("invalid environment variable name: %q", leaf)
		}
	}
	return nil
}

func parseRootMapping(data []byte) (*yaml.Node, *yaml.Node, error) {
	var doc yaml.Node
	if len(bytes.TrimSpace(data)) == 0 {
		root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{root}}
		return &doc, root, nil
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, nil, fmt.Errorf("parse yaml: %w", err)
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{root}}
		return &doc, root, nil
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, nil, fmt.Errorf("root YAML document is not a mapping")
	}
	return &doc, root, nil
}

func findMappingValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func encodeDocument(doc *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc.Content[0]); err != nil {
		return nil, fmt.Errorf("encode yaml: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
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
