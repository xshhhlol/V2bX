// Adapted from HyNetworks/hysteria app/cmd/acl.go v2.14.1.
// Copyright 2023 Toby. MIT license, see ../../third_party/hysteria-core/LICENSE.md.
package hy2

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/apernet/hysteria/extras/v2/outbounds/acl"
	"go.yaml.in/yaml/v3"
)

// serverConfigACLRule is an entry of acl.rules (or of the list in acl.rulesFile).
// It is either an expr rule (outbound, plus optional match and hijack), or
// legacy rules (legacy or legacyFile) that are translated and spliced in place.
type serverConfigACLRule struct {
	Outbound   string `mapstructure:"outbound" yaml:"outbound,omitempty"`
	Match      string `mapstructure:"match" yaml:"match,omitempty"`
	Hijack     string `mapstructure:"hijack" yaml:"hijack,omitempty"`
	Legacy     string `mapstructure:"legacy" yaml:"legacy,omitempty"`
	LegacyFile string `mapstructure:"legacyFile" yaml:"legacyFile,omitempty"`
}

// aclRules converts the ACL config into a list of rules.
// field is the config field the rules came from, for error messages.
// If no ACL is configured, it returns nil rules and an empty field.
func (c *serverConfigACL) aclRules() (rules []acl.Rule, field string, err error) {
	set := 0
	for _, ok := range []bool{c.File != "", len(c.Inline) > 0, len(c.Rules) > 0, c.RulesFile != ""} {
		if ok {
			set++
		}
	}
	if set > 1 {
		return nil, "acl", errors.New("only one of acl.file, acl.inline, acl.rules and acl.rulesFile can be set")
	}
	switch {
	case c.File != "":
		bs, err := os.ReadFile(c.File)
		if err != nil {
			return nil, "acl.file", err
		}
		rules, err = acl.TranslateText(string(bs), "")
		return rules, "acl.file", err
	case len(c.Inline) > 0:
		rules, err = acl.TranslateText(strings.Join(c.Inline, "\n"), "")
		return rules, "acl.inline", err
	case len(c.Rules) > 0:
		rules, err = convertACLRules(c.Rules)
		return rules, "acl.rules", err
	case c.RulesFile != "":
		entries, err := loadACLRulesFile(c.RulesFile)
		if err != nil {
			return nil, "acl.rulesFile", err
		}
		rules, err = convertACLRules(entries)
		return rules, "acl.rulesFile", err
	default:
		return nil, "", nil
	}
}

func convertACLRules(entries []serverConfigACLRule) ([]acl.Rule, error) {
	var rules []acl.Rule
	for i, e := range entries {
		src := fmt.Sprintf("rules[%d]", i)
		isRule := e.Outbound != "" || e.Match != "" || e.Hijack != ""
		forms := 0
		for _, ok := range []bool{isRule, e.Legacy != "", e.LegacyFile != ""} {
			if ok {
				forms++
			}
		}
		if forms != 1 {
			return nil, fmt.Errorf("%s: exactly one of outbound, legacy and legacyFile must be set", src)
		}
		switch {
		case isRule:
			if e.Outbound == "" {
				return nil, fmt.Errorf("%s: outbound is required", src)
			}
			rules = append(rules, acl.Rule{
				Outbound: e.Outbound,
				Match:    e.Match,
				Hijack:   e.Hijack,
				Source:   src,
			})
		case e.Legacy != "":
			rs, err := acl.TranslateText(e.Legacy, src)
			if err != nil {
				return nil, err
			}
			rules = append(rules, rs...)
		case e.LegacyFile != "":
			bs, err := os.ReadFile(e.LegacyFile)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", src, err)
			}
			rs, err := acl.TranslateText(string(bs), fmt.Sprintf("%s (%s)", src, e.LegacyFile))
			if err != nil {
				return nil, err
			}
			rules = append(rules, rs...)
		}
	}
	return rules, nil
}

// loadACLRulesFile loads a YAML file containing a list of ACL rule entries.
// Unknown keys are rejected to catch typos.
func loadACLRulesFile(filename string) ([]serverConfigACLRule, error) {
	bs, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	var entries []serverConfigACLRule
	dec := yaml.NewDecoder(bytes.NewReader(bs))
	dec.KnownFields(true)
	if err := dec.Decode(&entries); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, errors.New("no rules in file")
	}
	return entries, nil
}
