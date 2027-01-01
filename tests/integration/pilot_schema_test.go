// Loaded by go test -overlay in the read-only MCP checkout.
package kernel

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/GioNob/ouf-mcp-server/internal/manifest"
	"github.com/GioNob/ouf-mcp-server/internal/orchestration"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestRehearsalArguments(t *testing.T) {
	for _, setting := range []string{manifest.RowModelSetting, manifest.RowModelV2Setting,
		manifest.CSVLocalKeySetting, manifest.CSVMissingTermsSetting, manifest.LiveCatalogsSetting,
		manifest.CSVVersionSetting, manifest.CSVPublicLinksSetting, manifest.ReferencesSetting,
		manifest.CodelistV3Setting, manifest.ColumnMeaningSetting, manifest.ExternalDiscoverySetting,
		"OUF_MCP_CSV_MEANING_REVIEW_ENABLED", "OUF_ANALYSIS_FILE_UNIT_BATCH_ENABLED"} {
		t.Setenv(setting, "true")
	}
	snapshot, err := manifest.Load()
	if err != nil {
		t.Fatal(err)
	}
	sdk := mcp.NewServer(&mcp.Implementation{Name: "offline", Version: "1"}, nil)
	server, err := newWorkflowServer(sdk, snapshot, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range snapshot.Capabilities {
		if c.CapabilityID == orchestration.HandoffIssueCapability {
			registerPickerUploadTool(server, c, nil)
		}
		switch c.ToolName {
		case "source.analysis.decide", "source.analysis.plan", "source.analysis.read", "urban.object.related_search",
			"semantic.propose", "semantic.review.prepare", "semantic.approval.request":
			registerGovernedTool(server, c, snapshot, nil)
		}
	}
	raw, err := os.ReadFile(os.Getenv("OUF_PILOT_CALLS"))
	if err != nil {
		t.Fatal(err)
	}
	var calls []struct {
		Tool      string
		Arguments map[string]any
	}
	if json.Unmarshal(raw, &calls) != nil || len(calls) == 0 {
		t.Fatal("missing calls")
	}
	for i, call := range calls {
		if call.Tool == "source.file.upload" && server.valid(call.Tool, map[string]any{"file": map[string]any{}}) {
			t.Error("picker admitted an attachment")
		}
		if !server.valid(call.Tool, call.Arguments) {
			t.Errorf("%d: %s rejected", i, call.Tool)
		}
		if call.Tool == "urban.object.related_search" {
			raw, err := json.Marshal(call.Arguments)
			var q relatedSearchInput
			if err != nil || json.Unmarshal(raw, &q) != nil || !validReferenceQuery(raw, q) {
				t.Errorf("%d: related search rejected", i)
			}
		}
		if plan, ok := call.Arguments["csvPlan"].(map[string]any); ok {
			fields, _ := plan["fields"].(map[string]any)
			hasLocalKey := false
			for _, field := range fields {
				target, _ := field.(map[string]any)["target"].(map[string]any)
				hasLocalKey = hasLocalKey || target["role"] == "LOCAL_KEY"
			}
			for _, local := range []bool{true, false} {
				if !local && hasLocalKey {
					continue
				}
				schema, err := manifest.ReadingSchema(local)
				if err != nil || schema.Validate(plan) != nil {
					t.Errorf("%d: csvPlan rejected (local=%v)", i, local)
				}
			}
		}
	}
	t.Logf("%d calls checked", len(calls))
}
