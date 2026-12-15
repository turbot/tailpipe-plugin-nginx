package nginx

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/turbot/tailpipe-plugin-nginx/tables/access_log"
	"github.com/turbot/tailpipe-plugin-sdk/plugin"
	"github.com/turbot/tailpipe-plugin-sdk/table"
)

// TestConformance runs the SDK's conformance checks. It calls them one by one rather than through
// plugin.Validate, because the SDK's TestTables only looks at tables registered with
// table.RegisterTable and fails for a plugin whose tables are all custom tables, as this one's is.
// testTables below covers the same ground for custom tables.
func TestConformance(t *testing.T) {
	p, err := NewPlugin()
	require.NoError(t, err)

	t.Run("TestIdentifier", func(t *testing.T) { plugin.TestIdentifier(t, p) })
	t.Run("TestDescribe", func(t *testing.T) { plugin.TestDescribe(t, p) })
	t.Run("TestTables", testTables)
	t.Run("TestSources", func(t *testing.T) { plugin.TestSources(t, p) })
}

// testTables checks that the plugin registers its access log table and that the table's schema
// builds and validates.
func testTables(t *testing.T) {
	schemas, err := table.Factory.GetSchema()
	require.NoError(t, err)
	require.NotEmpty(t, schemas, "the plugin must provide at least one table")

	s, ok := schemas[access_log.AccessLogTableIdentifier]
	require.True(t, ok, "table %s is not registered", access_log.AccessLogTableIdentifier)
	assert.NoError(t, s.Validate())
}

// TestConformance_UnregisteredTableIsNotFound checks the lookup the test above relies on does not
// pass for a table the plugin does not provide.
func TestConformance_UnregisteredTableIsNotFound(t *testing.T) {
	schemas, err := table.Factory.GetSchema()
	require.NoError(t, err)

	_, ok := schemas["nginx_error_log"]
	assert.False(t, ok)
}
