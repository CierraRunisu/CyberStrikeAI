package runner

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"cyberstrike-ai/internal/pluginhub/manifest"

	"gopkg.in/yaml.v3"
)

type ModelConfig struct {
	Env               map[string]string
	Templates         []ModelTemplate
	GatewayRoot       string
	DockerHostMapping string
}

type ModelTemplate struct {
	Manifest manifest.ConfigTemplate
	Values   map[string]string
}

const modelSubdir = ".csai-model"

func renderModelConfig(spec Spec) (map[string]string, []string, error) {
	base := filepath.Join(spec.VersionDir(), modelSubdir)
	// This workspace contains only generated configuration for this generation.
	if err := os.RemoveAll(base); err != nil {
		return nil, nil, err
	}
	if spec.Model == nil {
		return nil, nil, nil
	}
	env := map[string]string{}
	var sensitive []string
	for k, v := range spec.Model.Env {
		env[k] = v
		sensitive = append(sensitive, v)
	}
	if len(spec.Model.Templates) > 0 {
		hasVersionTemplate := false
		for _, template := range spec.Model.Templates {
			target := filepath.FromSlash(template.Manifest.Path)
			if !filepath.IsLocal(target) {
				return nil, nil, fmt.Errorf("invalid plugin model template output path")
			}
			isDataDir := template.Manifest.TargetDir == "data"
			destBase := base
			if isDataDir {
				destBase = filepath.Join(spec.Root, "data")
			} else {
				hasVersionTemplate = true
			}
			if err := os.MkdirAll(destBase, 0700); err != nil {
				return nil, nil, err
			}
			root, err := os.OpenRoot(destBase)
			if err != nil {
				return nil, nil, err
			}
			data, renderErr := renderTemplate(spec.VersionDir(), root, target, template)
			if renderErr != nil {
				root.Close()
				return nil, nil, renderErr
			}
			if dir := filepath.Dir(target); dir != "." {
				if err := root.MkdirAll(dir, 0700); err != nil {
					root.Close()
					return nil, nil, err
				}
			}
			writeErr := writeRootFile(root, target, data, isDataDir || template.Manifest.Merge)
			root.Close()
			if writeErr != nil {
				return nil, nil, writeErr
			}
			for _, value := range template.Values {
				sensitive = append(sensitive, value)
			}
		}
		if hasVersionTemplate {
			env["CSAI_PLUGIN_MODEL_CONFIG_DIR"] = base
		}
	}
	return env, sensitive, nil
}

func writeRootFile(root *os.Root, target string, data []byte, allowReplace bool) error {
	if !allowReplace {
		f, err := root.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, writeErr := f.Write(data)
		closeErr := f.Close()
		if writeErr != nil {
			return writeErr
		}
		return closeErr
	}
	tmp := target + ".csai-tmp"
	_ = root.Remove(tmp)
	f, err := root.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		_ = root.Remove(tmp)
		if writeErr != nil {
			return writeErr
		}
		return closeErr
	}
	return root.Rename(tmp, target)
}

func renderTemplate(version string, destRoot *os.Root, target string, t ModelTemplate) ([]byte, error) {
	var original []byte
	if t.Manifest.Merge && destRoot != nil {
		if existing, err := destRoot.Open(target); err == nil {
			buf, readErr := io.ReadAll(io.LimitReader(existing, manifest.MaxDocumentBytes+1))
			existing.Close()
			if readErr == nil && len(buf) <= manifest.MaxDocumentBytes {
				original = buf
			}
		}
	}
	if len(original) == 0 && t.Manifest.SourcePath != "" {
		filename, err := existingPath(version, filepath.FromSlash(t.Manifest.SourcePath))
		if err != nil {
			return nil, err
		}
		file, err := os.Open(filename)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		original, err = io.ReadAll(io.LimitReader(file, manifest.MaxDocumentBytes+1))
		if err != nil || len(original) > manifest.MaxDocumentBytes {
			return nil, fmt.Errorf("plugin model template too large")
		}
	}
	if t.Manifest.Format == "env" {
		existingKeys := map[string]bool{}
		lines := strings.Split(strings.TrimSuffix(string(original), "\n"), "\n")
		var out strings.Builder
		for _, line := range lines {
			if strings.TrimSpace(line) == "" {
				continue
			}
			if key, _, ok := strings.Cut(line, "="); ok {
				trimmed := strings.TrimSpace(key)
				if _, replaced := t.Values[trimmed]; replaced {
					continue
				}
				existingKeys[trimmed] = true
			}
			out.WriteString(line + "\n")
		}
		if len(t.Manifest.Defaults) > 0 {
			defKeys := make([]string, 0, len(t.Manifest.Defaults))
			for k := range t.Manifest.Defaults {
				defKeys = append(defKeys, k)
			}
			sort.Strings(defKeys)
			for _, key := range defKeys {
				if existingKeys[key] {
					continue
				}
				if _, replaced := t.Values[key]; replaced {
					continue
				}
				val := fmt.Sprint(t.Manifest.Defaults[key])
				if strings.ContainsAny(key, "=\r\n") || strings.ContainsAny(val, "\r\n\x00") {
					return nil, fmt.Errorf("invalid model template default environment value")
				}
				out.WriteString(key + "=" + val + "\n")
			}
		}
		keys := make([]string, 0, len(t.Values))
		for k := range t.Values {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if strings.ContainsAny(key, "=\r\n") || strings.ContainsAny(t.Values[key], "\r\n\x00") {
				return nil, fmt.Errorf("invalid model template environment value")
			}
			out.WriteString(key + "=" + t.Values[key] + "\n")
		}
		return []byte(out.String()), nil
	}
	var document any = map[string]any{}
	if len(original) != 0 {
		var err error
		switch t.Manifest.Format {
		case "json":
			err = json.Unmarshal(original, &document)
		case "yaml":
			err = yaml.Unmarshal(original, &document)
		default:
			return nil, fmt.Errorf("unrecognized plugin model template format")
		}
		if err != nil {
			if t.Manifest.Merge {
				document = map[string]any{}
			} else {
				return nil, fmt.Errorf("invalid plugin model template")
			}
		}
		if document == nil {
			document = map[string]any{}
		}
	}
	if len(t.Manifest.Defaults) > 0 {
		defKeys := make([]string, 0, len(t.Manifest.Defaults))
		for k := range t.Manifest.Defaults {
			defKeys = append(defKeys, k)
		}
		sort.Strings(defKeys)
		for _, key := range defKeys {
			parts := splitPointer(key)
			next, err := setTemplateValue(document, parts, t.Manifest.Defaults[key], t.Manifest.Merge)
			if err != nil {
				return nil, err
			}
			document = next
		}
	}
	keys := make([]string, 0, len(t.Values))
	for k := range t.Values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		parts := splitPointer(key)
		next, err := setTemplateValue(document, parts, t.Values[key], false)
		if err != nil {
			return nil, err
		}
		document = next
	}
	if t.Manifest.Format == "yaml" {
		return yaml.Marshal(document)
	}
	return json.MarshalIndent(document, "", "  ")
}

func splitPointer(key string) []string {
	parts := strings.Split(strings.TrimPrefix(key, "/"), "/")
	for i, v := range parts {
		parts[i] = strings.ReplaceAll(strings.ReplaceAll(v, "~1", "/"), "~0", "~")
	}
	return parts
}

func setTemplateValue(node any, parts []string, value any, onlyIfMissing bool) (any, error) {
	switch current := node.(type) {
	case map[string]any:
		if len(parts) == 1 {
			if onlyIfMissing {
				if existing, ok := current[parts[0]]; ok && existing != nil {
					return current, nil
				}
			}
			current[parts[0]] = value
			return current, nil
		}
		child := current[parts[0]]
		if child == nil {
			if idx, err := strconv.Atoi(parts[1]); err == nil && idx == 0 {
				child = []any{}
			} else {
				child = map[string]any{}
			}
		}
		updated, err := setTemplateValue(child, parts[1:], value, onlyIfMissing)
		if err != nil {
			return nil, err
		}
		current[parts[0]] = updated
		return current, nil
	case []any:
		i, err := strconv.Atoi(parts[0])
		if err != nil || i < 0 || i > len(current) {
			return nil, fmt.Errorf("invalid plugin model template array index")
		}
		if len(parts) == 1 {
			if i == len(current) {
				current = append(current, value)
				return current, nil
			}
			if !onlyIfMissing || current[i] == nil {
				current[i] = value
			}
			return current, nil
		}
		var elem any
		if i == len(current) {
			if idx, err := strconv.Atoi(parts[1]); err == nil && idx == 0 {
				elem = []any{}
			} else {
				elem = map[string]any{}
			}
			current = append(current, elem)
		} else {
			elem = current[i]
			if elem == nil {
				elem = map[string]any{}
			}
		}
		updated, err := setTemplateValue(elem, parts[1:], value, onlyIfMissing)
		if err != nil {
			return nil, err
		}
		current[i] = updated
		return current, nil
	default:
		return nil, fmt.Errorf("invalid plugin model template pointer")
	}
}
