package authdb

import (
	"errors"
	"fmt"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/osquery/osquery-go/plugin/table"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetRuleNames(t *testing.T) {

	runner := utils.MockCmdRunner{
		Output: `[{"name":""},
		{"name":"_mbsetupuser-nonshared"},
		{"name":"admin"},
		{"name":"allow"},
		{"name":"app-specific-admin"},
		{"name":"appserver-admin"},
		{"name":"appserver-user"},
		{"name":"authenticate"},
		{"name":"authenticate-admin"},
		{"name":"authenticate-admin-30"},
		{"name":"authenticate-admin-extract"}]`,
		Err: nil,
	}

	expected := []string{
		"",
		"_mbsetupuser-nonshared",
		"admin",
		"allow",
		"app-specific-admin",
		"appserver-admin",
		"appserver-user",
		"authenticate",
		"authenticate-admin",
		"authenticate-admin-30",
		"authenticate-admin-extract",
	}

	r := utils.Runner{}
	r.Runner = runner
	out, err := getRuleNames(r)
	assert.NoError(t, err)
	assert.Equal(t, expected, out)

}

func TestGetRuleNamesErrors(t *testing.T) {
	t.Run("command error", func(t *testing.T) {
		r := utils.Runner{Runner: utils.MockCmdRunner{Err: errors.New("sqlite failed")}}
		out, err := getRuleNames(r)
		assert.Error(t, err)
		assert.Nil(t, out)
		assert.ErrorContains(t, err, "sqlite failed")
	})

	t.Run("invalid json", func(t *testing.T) {
		r := utils.Runner{Runner: utils.MockCmdRunner{Output: `not json`}}
		out, err := getRuleNames(r)
		assert.Error(t, err)
		assert.Nil(t, out)
	})
}

func TestGetRule(t *testing.T) {
	definition := definitionOf(`<?xml version="1.0" encoding="UTF-8"?>
		<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
		<plist version="1.0">
		<dict>
				<key>allow-root</key>
				<false/>
				<key>authenticate-user</key>
				<false/>
				<key>class</key>
				<string>user</string>
				<key>comment</key>
				<string>Succeeds if user is from _mbsetupuser group.</string>
				<key>created</key>
				<real>730353220.36463201</real>
				<key>group</key>
				<string>_mbsetupuser</string>
				<key>modified</key>
				<real>730353220.36463201</real>
				<key>session-owner</key>
				<false/>
				<key>shared</key>
				<false/>
				<key>timeout</key>
				<integer>30</integer>
				<key>tries</key>
				<integer>10000</integer>
				<key>version</key>
				<integer>0</integer>
		</dict>
		</plist>`)

	expected := AuthDBRight{
		Name:             "_mbsetupuser-nonshared",
		AllowRoot:        false,
		AuthenticateUser: false,
		Class:            "user",
		Comment:          "Succeeds if user is from _mbsetupuser group.",
		Created:          730353220.36463201,
		Group:            "_mbsetupuser",
		Modified:         730353220.36463201,
		SessionOwner:     false,
		Shared:           false,
		Timeout:          30,
		Tries:            10000,
		Version:          0,
	}

	out, err := getRule(definition, "_mbsetupuser-nonshared")
	assert.NoError(t, err)
	assert.Equal(t, expected, out)
}

func TestGetRuleErrors(t *testing.T) {
	t.Run("definition error", func(t *testing.T) {
		definition := func(string) ([]byte, error) { return nil, errors.New("AuthorizationRightGet admin: OSStatus -60005") }
		out, err := getRule(definition, "admin")
		assert.Error(t, err)
		assert.Equal(t, AuthDBRight{}, out)
		assert.ErrorContains(t, err, "OSStatus -60005")
	})

	t.Run("invalid plist", func(t *testing.T) {
		out, err := getRule(definitionOf(`not plist`), "admin")
		assert.Error(t, err)
		assert.Equal(t, AuthDBRight{}, out)
	})
}

func TestAuthDBColumns(t *testing.T) {
	expectedColumns := []table.ColumnDefinition{
		table.TextColumn("name", table.IndexColumn()),
		table.TextColumn("allow_root"),
		table.TextColumn("authenticate_user"),
		table.TextColumn("class"),
		table.TextColumn("comment"),
		table.TextColumn("created"),
		table.TextColumn("group"),
		table.TextColumn("mechanisms"),
		table.TextColumn("modified"),
		table.TextColumn("require_apple_signed"),
		table.TextColumn("rule"),
		table.TextColumn("session_owner"),
		table.TextColumn("shared"),
		table.TextColumn("timeout"),
		table.TextColumn("tries"),
		table.TextColumn("version"),
	}

	actualColumns := AuthDBColumns()

	assert.Equal(t, expectedColumns, actualColumns, "Expected columns to match")
}

func TestProcessContextConstraints(t *testing.T) {
	queryContext := table.QueryContext{
		Constraints: map[string]table.ConstraintList{
			"name": {
				Constraints: []table.Constraint{
					{
						Operator:   table.OperatorEquals,
						Expression: "testRule",
					},
				},
			},
		},
	}

	expectedRuleNames := []string{"testRule"}
	actualRuleNames := processContextConstraints(queryContext)

	assert.Equal(t, expectedRuleNames, actualRuleNames, "Expected rule names to match")

	// Test with no constraints
	queryContext = table.QueryContext{
		Constraints: map[string]table.ConstraintList{},
	}
	expectedRuleNames = []string(nil)
	actualRuleNames = processContextConstraints(queryContext)
	assert.Equal(t, expectedRuleNames, actualRuleNames, "Expected no rule names")
}

func TestProcessContextConstraintsIgnoresNonEqualsOperators(t *testing.T) {
	queryContext := table.QueryContext{
		Constraints: map[string]table.ConstraintList{
			"name": {
				Constraints: []table.Constraint{
					{
						Operator:   table.OperatorEquals,
						Expression: "firstRule",
					},
					{
						Operator:   table.OperatorLike,
						Expression: "ignored%",
					},
					{
						Operator:   table.OperatorEquals,
						Expression: "secondRule",
					},
				},
			},
			"class": {
				Constraints: []table.Constraint{
					{
						Operator:   table.OperatorEquals,
						Expression: "ignoredClass",
					},
				},
			},
		},
	}

	assert.Equal(t, []string{"firstRule", "secondRule"}, processContextConstraints(queryContext))
}

func TestGetRules(t *testing.T) {
	definition := definitionOf(`<?xml version="1.0" encoding="UTF-8"?>
		<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
		<plist version="1.0">
		<dict>
			<key>class</key>
			<string>evaluate-mechanisms</string>
			<key>comment</key>
			<string>Login mechanism based rule.  Not for general use, yet.</string>
			<key>created</key>
			<real>730353220.36463201</real>
			<key>mechanisms</key>
			<array>
				<string>builtin:prelogin</string>
				<string>builtin:policy-banner</string>
				<string>loginwindow:login</string>
				<string>builtin:login-begin</string>
				<string>builtin:reset-password,privileged</string>
				<string>loginwindow:FDESupport,privileged</string>
				<string>builtin:forward-login,privileged</string>
				<string>builtin:auto-login,privileged</string>
				<string>builtin:authenticate,privileged</string>
				<string>PKINITMechanism:auth,privileged</string>
				<string>builtin:login-success</string>
				<string>loginwindow:success</string>
				<string>HomeDirMechanism:login,privileged</string>
				<string>HomeDirMechanism:status</string>
				<string>MCXMechanism:login</string>
				<string>CryptoTokenKit:login</string>
				<string>Crypt:Check,privileged</string>
				<string>Crypt:CryptGUI</string>
				<string>Crypt:Enablement,privileged</string>
				<string>loginwindow:done</string>
			</array>
			<key>modified</key>
			<real>738007875.40967596</real>
			<key>shared</key>
			<true/>
			<key>tries</key>
			<integer>10000</integer>
			<key>version</key>
			<integer>11</integer>
		</dict>
		</plist>`)

	expected := []AuthDBRight{
		{
			Name:    "system.login.console",
			Class:   "evaluate-mechanisms",
			Comment: "Login mechanism based rule.  Not for general use, yet.",
			Created: 730353220.36463201,
			Mechanisms: []string{
				"builtin:prelogin",
				"builtin:policy-banner",
				"loginwindow:login",
				"builtin:login-begin",
				"builtin:reset-password,privileged",
				"loginwindow:FDESupport,privileged",
				"builtin:forward-login,privileged",
				"builtin:auto-login,privileged",
				"builtin:authenticate,privileged",
				"PKINITMechanism:auth,privileged",
				"builtin:login-success",
				"loginwindow:success",
				"HomeDirMechanism:login,privileged",
				"HomeDirMechanism:status",
				"MCXMechanism:login",
				"CryptoTokenKit:login",
				"Crypt:Check,privileged",
				"Crypt:CryptGUI",
				"Crypt:Enablement,privileged",
				"loginwindow:done",
			},
			Modified: 738007875.40967596,
			Shared:   true,
			Tries:    10000,
			Version:  11,
		},
	}

	out, err := getRules(definition, []string{"system.login.console"})
	assert.NoError(t, err)
	assert.Equal(t, expected, out)
}

func TestGetRulesPropagatesRuleError(t *testing.T) {
	definition := func(name string) ([]byte, error) {
		return nil, fmt.Errorf("AuthorizationRightGet %s: OSStatus -60005", name)
	}
	out, err := getRules(definition, []string{"admin", "system.login.console"})
	assert.Error(t, err)
	assert.Nil(t, out)
	assert.ErrorContains(t, err, "AuthorizationRightGet admin: OSStatus -60005")
}

func TestBuildOutput(t *testing.T) {
	rights := []AuthDBRight{
		{
			Name:               "testRule",
			AllowRoot:          true,
			AuthenticateUser:   false,
			Class:              "class",
			Comment:            "comment",
			Created:            1.0,
			Group:              "group",
			Mechanisms:         []string{"mechanism1", "mechanism2"},
			Modified:           2.0,
			RequireAppleSigned: true,
			Rule:               []string{"allow", "is-admin"},
			SessionOwner:       false,
			Shared:             true,
			Timeout:            10,
			Tries:              5,
			Version:            1,
		},
	}

	expectedOutput := []map[string]string{
		{
			"name":                 "testRule",
			"allow_root":           "true",
			"authenticate_user":    "false",
			"class":                "class",
			"comment":              "comment",
			"created":              "1.000000",
			"group":                "group",
			"mechanisms":           "mechanism1,mechanism2",
			"modified":             "2.000000",
			"rule":                 "allow,is-admin",
			"require_apple_signed": "true",
			"session_owner":        "false",
			"shared":               "true",
			"timeout":              "10",
			"tries":                "5",
			"version":              "1",
		},
	}

	actualOutput := buildOutput(rights)

	assert.Equal(t, expectedOutput, actualOutput, "Expected output to match")
}

func TestGetRuleWithRules(t *testing.T) {
	definition := definitionOf(`<?xml version="1.0" encoding="UTF-8"?>
		<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
		<plist version="1.0">
		<dict>
			<key>class</key>
			<string>rule</string>
			<key>created</key>
			<real>730353220.36463201</real>
			<key>modified</key>
			<real>738604357.04363894</real>
			<key>rule</key>
			<array>
				<string>allow</string>
			</array>
			<key>version</key>
			<integer>0</integer>
		</dict>
		</plist>`)

	expected := AuthDBRight{
		Name:     "system.preferences.datetime",
		Class:    "rule",
		Created:  730353220.36463201,
		Modified: 738604357.04363894,
		Rule:     []string{"allow"},
		Version:  0,
	}

	out, err := getRule(definition, "system.preferences.datetime")
	assert.NoError(t, err)
	assert.Equal(t, expected, out)
}

// definitionOf is a RightDefinition that returns output for every right.
func definitionOf(output string) func(string) ([]byte, error) {
	return func(string) ([]byte, error) { return []byte(output), nil }
}

func TestGetRulesFromDefinition(t *testing.T) {
	definitions := map[string]string{
		"system.preferences": `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>allow-root</key>
	<true/>
	<key>authenticate-user</key>
	<true/>
	<key>class</key>
	<string>user</string>
	<key>comment</key>
	<string>Checked by the Admin framework when making changes to certain System Preferences.</string>
	<key>created</key>
	<real>792457285.59115505</real>
	<key>group</key>
	<string>admin</string>
	<key>modified</key>
	<real>793925970.19868004</real>
	<key>session-owner</key>
	<false/>
	<key>shared</key>
	<false/>
	<key>timeout</key>
	<integer>2147483647</integer>
	<key>tries</key>
	<integer>10000</integer>
	<key>version</key>
	<integer>0</integer>
</dict>
</plist>
`,
		"system.preferences.datetime": `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>class</key>
	<string>rule</string>
	<key>created</key>
	<real>730353220.36463201</real>
	<key>default-prompt</key>
	<dict>
		<key></key>
		<string>prompt</string>
	</dict>
	<key>modified</key>
	<real>738604357.04363894</real>
	<key>rule</key>
	<array>
		<string>allow</string>
	</array>
	<key>version</key>
	<integer>0</integer>
</dict>
</plist>
`,
	}
	definition := func(name string) ([]byte, error) { return []byte(definitions[name]), nil }

	out, err := getRules(definition, []string{"system.preferences", "system.preferences.datetime"})
	require.NoError(t, err)
	assert.Equal(t, []AuthDBRight{
		{
			Name:             "system.preferences",
			AllowRoot:        true,
			AuthenticateUser: true,
			Class:            "user",
			Comment:          "Checked by the Admin framework when making changes to certain System Preferences.",
			Created:          792457285.59115505,
			Group:            "admin",
			Modified:         793925970.19868004,
			Timeout:          2147483647,
			Tries:            10000,
		},
		{
			Name:     "system.preferences.datetime",
			Class:    "rule",
			Created:  730353220.36463201,
			Modified: 738604357.04363894,
			Rule:     []string{"allow"},
		},
	}, out)
}

// When Security.framework or AuthorizationRightGet cannot be loaded, the query fails with that error and no rows, and no later right is asked for.
func TestGetRulesLoadErrorIsError(t *testing.T) {
	calls := 0
	definition := func(name string) ([]byte, error) {
		calls++
		return nil, fmt.Errorf("AuthorizationRightGet %s: resolving AuthorizationRightGet: symbol not found", name)
	}

	out, err := getRules(definition, []string{"system.preferences.datetime", "system.preferences.network"})
	assert.ErrorContains(t, err, "symbol not found")
	assert.Nil(t, out)
	assert.Equal(t, 1, calls)
}

// A call that timed out, or was not made because an earlier one is still out, fails the query.
func TestGetRulesDefinitionTimeoutIsError(t *testing.T) {
	errTimeout := errors.New("AuthorizationRightGet admin: no answer after 15s")
	definition := func(name string) ([]byte, error) {
		return nil, errTimeout
	}

	out, err := getRules(definition, []string{"admin"})
	assert.ErrorIs(t, err, errTimeout)
	assert.Nil(t, out)
}

// A value of the wrong type is an error.
func TestGetRuleTypeMismatch(t *testing.T) {
	_, err := getRule(definitionOf(`<plist version="1.0"><dict><key>timeout</key><string>soon</string></dict></plist>`), "admin")
	assert.ErrorContains(t, err, "cannot unmarshal")
}
