// Copyright 2018 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package sandbox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// jsonSchema enforces exact case-sensitive JSON key names, required key
// presence, nullability, and no duplicate keys at every nesting depth before
// Go's encoding/json decodes values (which otherwise matches struct tags
// case-insensitively).
type jsonSchema struct {
	required       []string
	allowed        map[string]*jsonSchema
	elemSchema     *jsonSchema
	mapValueScalar bool
	scalarOnly     bool
	allowNull      bool
}

var (
	jsonScalarNonNull = &jsonSchema{scalarOnly: true}
	jsonStringIntMap  = &jsonSchema{mapValueScalar: true}

	resumePublishReceiptSchema = &jsonSchema{
		required: []string{
			"version",
			"capture_id",
			"sandbox_id",
			"container_id",
			"container_created_at_unix_nano",
			"sandbox_start_time_unix_nano",
			"extent_mode",
			"image_files",
			"snapshot_files",
			"sidecar_bytes",
			"sidecar_sha256",
			"sidecar_dev",
			"sidecar_ino",
		},
		allowed: map[string]*jsonSchema{
			"version":                        jsonScalarNonNull,
			"capture_id":                     jsonScalarNonNull,
			"sandbox_id":                     jsonScalarNonNull,
			"container_id":                   jsonScalarNonNull,
			"container_created_at_unix_nano": jsonScalarNonNull,
			"sandbox_start_time_unix_nano":   jsonScalarNonNull,
			"extent_mode":                    jsonScalarNonNull,
			"extent_publisher":               jsonScalarNonNull,
			"snapshot_id":                    jsonScalarNonNull,
			"image_files":                    jsonStringIntMap,
			"snapshot_files":                 jsonStringIntMap,
			"sidecar_bytes":                  jsonScalarNonNull,
			"sidecar_sha256":                 jsonScalarNonNull,
			"sidecar_dev":                    jsonScalarNonNull,
			"sidecar_ino":                    jsonScalarNonNull,
		},
	}

	captureManifestSchema = &jsonSchema{
		required: []string{"snapshot_id", "images"},
		allowed: map[string]*jsonSchema{
			"snapshot_id": jsonScalarNonNull,
			"images":      jsonStringIntMap,
		},
	}

	filestoreExtentSchema = &jsonSchema{
		required: []string{"offset", "length"},
		allowed: map[string]*jsonSchema{
			"offset": jsonScalarNonNull,
			"length": jsonScalarNonNull,
			"zero":   jsonScalarNonNull,
		},
	}

	frozenLayerSchema = &jsonSchema{
		allowNull: true,
		required:  []string{"snapshot_id", "base_fingerprint", "base_size"},
		allowed: map[string]*jsonSchema{
			"snapshot_id":      jsonScalarNonNull,
			"base_inode":       jsonScalarNonNull,
			"base_fingerprint": jsonScalarNonNull,
			"base_size":        jsonScalarNonNull,
			"local_ranges":     {allowNull: true, elemSchema: filestoreExtentSchema},
		},
	}

	filestoreDeltaSchema = &jsonSchema{
		allowNull: true,
		allowed: map[string]*jsonSchema{
			"frozen":           frozenLayerSchema,
			"base_fingerprint": jsonScalarNonNull,
			"base_size":        jsonScalarNonNull,
			"base_read_bytes":  jsonScalarNonNull,
			"scanned_bytes":    jsonScalarNonNull,
			"extents":          {allowNull: true, elemSchema: filestoreExtentSchema},
		},
	}

	filestoreEntrySchema = &jsonSchema{
		required: []string{"file", "resource_container", "resource_path", "size_bytes"},
		allowed: map[string]*jsonSchema{
			"file":               jsonScalarNonNull,
			"resource_container": jsonScalarNonNull,
			"resource_path":      jsonScalarNonNull,
			"size_bytes":         jsonScalarNonNull,
			"chunk_count":        jsonScalarNonNull,
			"fingerprint":        jsonScalarNonNull,
			"delta":              filestoreDeltaSchema,
		},
	}

	filestoreSidecarSchema = &jsonSchema{
		required: []string{"filestores"},
		allowed: map[string]*jsonSchema{
			"filestores": {allowNull: true, elemSchema: filestoreEntrySchema},
		},
	}

	memoryDeltaRunSchema = &jsonSchema{
		required: []string{"out_logical_off", "parent_pages_off", "length"},
		allowed: map[string]*jsonSchema{
			"out_logical_off":  jsonScalarNonNull,
			"parent_pages_off": jsonScalarNonNull,
			"length":           jsonScalarNonNull,
		},
	}

	memoryDeltaSchema = &jsonSchema{
		required: []string{"generation", "main_logical_bytes"},
		allowed: map[string]*jsonSchema{
			"generation":         jsonScalarNonNull,
			"parent":             jsonScalarNonNull,
			"main_logical_bytes": jsonScalarNonNull,
			"inherited":          {allowNull: true, elemSchema: memoryDeltaRunSchema},
		},
	}
)

func validateJSONSchema(data []byte, schema *jsonSchema) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := validateJSONSchemaValue(dec, schema); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("unexpected trailing JSON data")
		}
		return err
	}
	return nil
}

func validateJSONSchemaValue(dec *json.Decoder, schema *jsonSchema) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		if schema != nil && schema.allowNull {
			return nil
		}
		return fmt.Errorf("unexpected JSON null")
	}
	if schema == nil || schema.scalarOnly {
		if _, isDelim := tok.(json.Delim); isDelim {
			return fmt.Errorf("expected JSON scalar value, got %v", tok)
		}
		return nil
	}
	if schema.mapValueScalar {
		if tok != json.Delim('{') {
			return fmt.Errorf("expected JSON object, got %v", tok)
		}
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return fmt.Errorf("expected string JSON object key")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[key] = struct{}{}
			if err := validateJSONSchemaValue(dec, jsonScalarNonNull); err != nil {
				return fmt.Errorf("field %q: %w", key, err)
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return fmt.Errorf("expected closing '}'")
		}
		return nil
	}
	if schema.elemSchema != nil {
		if tok != json.Delim('[') {
			return fmt.Errorf("expected JSON array, got %v", tok)
		}
		for dec.More() {
			if err := validateJSONSchemaValue(dec, schema.elemSchema); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return fmt.Errorf("expected closing ']'")
		}
		return nil
	}
	if tok != json.Delim('{') {
		return fmt.Errorf("expected JSON object, got %v", tok)
	}
	seen := make(map[string]struct{}, len(schema.allowed))
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return fmt.Errorf("expected string JSON object key")
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("duplicate JSON key %q", key)
		}
		seen[key] = struct{}{}
		childSchema, allowed := schema.allowed[key]
		if !allowed {
			return fmt.Errorf("unknown or improperly cased JSON key %q", key)
		}
		if err := validateJSONSchemaValue(dec, childSchema); err != nil {
			return fmt.Errorf("field %q: %w", key, err)
		}
	}
	end, err := dec.Token()
	if err != nil {
		return err
	}
	if end != json.Delim('}') {
		return fmt.Errorf("expected closing '}'")
	}
	for _, req := range schema.required {
		if _, ok := seen[req]; !ok {
			return fmt.Errorf("missing required JSON key %q", req)
		}
	}
	return nil
}

func decodeStrictJSONWithSchema(data []byte, schema *jsonSchema, dst any) error {
	if err := validateJSONSchema(data, schema); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("unexpected trailing JSON data")
	}
	return nil
}

func isLowerHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
