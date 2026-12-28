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

// objectSchema defaults required keys to non-null scalar values. Fields
// lists all other allowed keys and any non-scalar required values.
func objectSchema(required []string, fields map[string]*jsonSchema) *jsonSchema {
	if fields == nil {
		fields = make(map[string]*jsonSchema, len(required))
	}
	for _, key := range required {
		if fields[key] == nil {
			fields[key] = jsonScalarNonNull
		}
	}
	return &jsonSchema{required: required, allowed: fields}
}

var (
	jsonScalarNonNull = &jsonSchema{scalarOnly: true}
	jsonStringIntMap  = &jsonSchema{mapValueScalar: true}

	resumePublishReceiptSchema = objectSchema([]string{
		"version", "capture_id", "sandbox_id", "container_id",
		"container_created_at_unix_nano", "sandbox_start_time_unix_nano",
		"extent_mode", "image_files", "snapshot_files", "sidecar_bytes",
		"sidecar_sha256", "sidecar_dev", "sidecar_ino",
	}, map[string]*jsonSchema{
		"snapshot_id":    jsonScalarNonNull,
		"image_files":    jsonStringIntMap,
		"snapshot_files": jsonStringIntMap,
	})
	captureManifestSchema = objectSchema([]string{"snapshot_id", "images"}, map[string]*jsonSchema{
		"images": jsonStringIntMap,
	})
	filestoreExtentSchema = objectSchema([]string{"offset", "length"}, map[string]*jsonSchema{
		"zero": jsonScalarNonNull,
	})
	frozenLayerSchema = objectSchema([]string{"snapshot_id", "base_fingerprint", "base_size"}, map[string]*jsonSchema{
		"base_inode":   jsonScalarNonNull,
		"local_ranges": {allowNull: true, elemSchema: filestoreExtentSchema},
	})
	filestoreEntrySchema = objectSchema([]string{"file", "resource_container", "resource_path", "size_bytes"}, map[string]*jsonSchema{
		"chunk_count": jsonScalarNonNull,
		"fingerprint": jsonScalarNonNull,
		"delta":       {allowNull: true, required: []string{"frozen"}, allowed: map[string]*jsonSchema{"frozen": frozenLayerSchema}},
	})
	filestoreSidecarSchema = objectSchema([]string{"filestores"}, map[string]*jsonSchema{
		"filestores": {allowNull: true, elemSchema: filestoreEntrySchema},
	})
	memoryDeltaRunSchema = objectSchema([]string{"out_logical_off", "parent_pages_off", "length"}, nil)
	memoryDeltaSchema    = objectSchema([]string{"generation", "main_logical_bytes"}, map[string]*jsonSchema{
		"parent":    jsonScalarNonNull,
		"inherited": {allowNull: true, elemSchema: memoryDeltaRunSchema},
	})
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
		if schema.mapValueScalar {
			childSchema = jsonScalarNonNull
		} else if !allowed {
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
	// validateJSONSchema already consumed the complete stream through EOF.
	return dec.Decode(dst)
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
