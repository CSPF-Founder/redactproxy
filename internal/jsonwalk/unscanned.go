package jsonwalk

import (
	"slices"
	"strings"

	"github.com/tidwall/gjson"
)

// Some parts of a Messages request are left as they are, since their known
// fields hold no client data: settings, protocol values, the definitions of
// built-in tools, and what the provider made. That says nothing about a field
// that is added later. UnknownFields finds those, for the proxy to look at.

// leftAlone gives the known fields of such parts.
var leftAlone = map[string][]string{
	"metadata":                 {"user_id"},
	"thinking":                 {"type", "budget_tokens", "display"},
	"tool_choice":              {"type", "name", "disable_parallel_tool_use"},
	"output_config":            {"effort", "format", "task_budget"},
	"container":                {"id", "skills"},
	"context_management":       {"edits"},
	"context_management.edits": {"type", "trigger", "keep", "clear_at_least", "exclude_tools", "clear_tool_inputs", "pause_after_compaction"},
	"mcp_servers":              {"type", "url", "name", "authorization_token", "tool_configuration"},
	"tools": {"type", "name", "description", "input_schema", "cache_control", "strict", "defer_loading", "allowed_callers", "eager_input_streaming", "input_examples",
		"max_uses", "max_tokens", "max_content_tokens", "allowed_domains", "blocked_domains", "user_location", "citations", "model", "caching", "display_width_px", "display_height_px",
		"display_number", "enable_zoom", "max_characters", "mcp_server_name", "default_config", "configs", "response_inclusion", "use_cache"},
	"messages.content": {"type", "id", "tool_use_id", "name", "input", "caller", "content", "data", "source", "file_id", "cache_control", "is_error"},
}

// UnknownFields returns the text of each unknown field in the parts of a
// Messages request, or of a batch of them, that are left alone. The name of a
// field is its path without positions: "context_management.edits.instructions".
func UnknownFields(raw []byte) map[string]string {
	out := map[string]string{}
	root := gjson.ParseBytes(raw)
	unknownFields(root, out)
	root.Get("requests").ForEach(func(_, req gjson.Result) bool {
		unknownFields(req.Get("params"), out)
		return true
	})
	return out
}

func unknownFields(req gjson.Result, out map[string]string) {
	if !req.IsObject() {
		return
	}
	req.ForEach(func(key, val gjson.Result) bool {
		if name := key.String(); name == "messages" {
			val.ForEach(func(_, msg gjson.Result) bool {
				msg.Get("content").ForEach(func(_, block gjson.Result) bool {
					if block.IsObject() && skipBlockTypes[block.Get("type").String()] {
						unknownIn(block, "messages.content", out)
					}
					return true
				})
				return true
			})
		} else if leftAlone[name] != nil {
			unknownIn(val, name, out)
		}
		return true
	})
}

// unknownIn adds the unknown fields of v, the part of that name or a list of
// them.
func unknownIn(v gjson.Result, part string, out map[string]string) {
	if v.IsArray() {
		v.ForEach(func(_, item gjson.Result) bool {
			unknownIn(item, part, out)
			return true
		})
		return
	}
	if !v.IsObject() {
		return
	}
	v.ForEach(func(key, val gjson.Result) bool {
		name := part + "." + key.String()
		if leftAlone[name] != nil {
			unknownIn(val, name, out)
		} else if !slices.Contains(leftAlone[part], key.String()) {
			addText(val, name, out)
		}
		return true
	})
}

func addText(v gjson.Result, name string, out map[string]string) {
	switch {
	case v.Type == gjson.String:
		if s := v.String(); strings.TrimSpace(s) != "" {
			out[name] += s + "\n"
		}
	case v.IsArray():
		v.ForEach(func(_, item gjson.Result) bool {
			addText(item, name, out)
			return true
		})
	case v.IsObject():
		v.ForEach(func(key, val gjson.Result) bool {
			addText(val, name+"."+key.String(), out)
			return true
		})
	}
}
