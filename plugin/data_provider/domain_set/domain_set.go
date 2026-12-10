/*
 * Copyright (C) 2020-2022, IrineSistiana
 *
 * This file is part of mosdns.
 *
 * mosdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * mosdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package domain_set

import (
	"bytes"
	"fmt"
	"os"
	"sync/atomic"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/geodata"
	"github.com/IrineSistiana/mosdns/v5/pkg/matcher/domain"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider"
)

const PluginType = "domain_set"

func init() {
	coremain.RegNewPluginFunc(PluginType, Init, func() any { return new(Args) })
}

func Init(bp *coremain.BP, v any) (any, error) {
	args := v.(*Args)
	m, err := NewDomainSet(bp, args)
	if err != nil {
		return nil, err
	}
	data_provider.RegisterReloadAPI(bp, func() error {
		return m.reload(args, bp.M().Geodata().GeoSite)
	})
	return m, nil
}

type Args struct {
	Exps  []string `yaml:"exps"`
	Sets  []string `yaml:"sets"`
	Files []string `yaml:"files"`
}

var _ data_provider.DomainMatcherProvider = (*DomainSet)(nil)

type DomainSet struct {
	local atomic.Pointer[domain.MixMatcher[struct{}]]
	sets  MatcherGroup
}

func (d *DomainSet) GetDomainMatcher() domain.Matcher[struct{}] {
	return d
}

func (d *DomainSet) Match(name string) (struct{}, bool) {
	if _, ok := d.local.Load().Match(name); ok {
		return struct{}{}, true
	}
	return d.sets.Match(name)
}

func (d *DomainSet) reload(args *Args, geositePath string) error {
	m, err := LoadMatcher(args.Exps, args.Files, geositePath)
	if err != nil {
		return err
	}
	d.local.Store(m)
	return nil
}

// NewDomainSet inits a DomainSet from given args.
func NewDomainSet(bp *coremain.BP, args *Args) (*DomainSet, error) {
	ds := &DomainSet{}

	if err := ds.reload(args, bp.M().Geodata().GeoSite); err != nil {
		return nil, err
	}

	for _, tag := range args.Sets {
		provider, _ := bp.M().GetPlugin(tag).(data_provider.DomainMatcherProvider)
		if provider == nil {
			return nil, fmt.Errorf("%s is not a DomainMatcherProvider", tag)
		}
		m := provider.GetDomainMatcher()
		ds.sets = append(ds.sets, m)
	}
	return ds, nil
}

// LoadMatcher builds a domain matcher from inline expressions, GeoSite references and text files.
func LoadMatcher(exps, files []string, geositePath string) (*domain.MixMatcher[struct{}], error) {
	m := domain.NewDomainMixMatcher()
	if err := loadExps(exps, func(exp string) error {
		path, tag, err := geodata.ParseGeoSiteRef(exp, geositePath)
		if err != nil {
			return err
		}
		if path != "" {
			return geodata.LoadGeoSite(path, tag, m)
		}
		return m.Add(exp, struct{}{})
	}); err != nil {
		return nil, err
	}
	if err := LoadFiles(files, m); err != nil {
		return nil, err
	}
	return m, nil
}

func LoadExpsAndFiles(exps []string, fs []string, m *domain.MixMatcher[struct{}]) error {
	if err := LoadExps(exps, m); err != nil {
		return err
	}
	if err := LoadFiles(fs, m); err != nil {
		return err
	}
	return nil
}

func LoadExps(exps []string, m *domain.MixMatcher[struct{}]) error {
	return loadExps(exps, func(exp string) error { return m.Add(exp, struct{}{}) })
}

func loadExps(exps []string, add func(string) error) error {
	for i, exp := range exps {
		if err := add(exp); err != nil {
			return fmt.Errorf("failed to load expression #%d %s, %w", i, exp, err)
		}
	}
	return nil
}

func LoadFiles(fs []string, m *domain.MixMatcher[struct{}]) error {
	for i, f := range fs {
		if err := LoadFile(f, m); err != nil {
			return fmt.Errorf("failed to load file #%d %s, %w", i, f, err)
		}
	}
	return nil
}

func LoadFile(f string, m *domain.MixMatcher[struct{}]) error {
	if len(f) > 0 {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}

		if err := domain.LoadFromTextReader[struct{}](m, bytes.NewReader(b), nil); err != nil {
			return err
		}
	}
	return nil
}
