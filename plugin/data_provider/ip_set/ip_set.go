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

package ip_set

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/geodata"
	"github.com/IrineSistiana/mosdns/v5/pkg/matcher/netlist"
	"github.com/IrineSistiana/mosdns/v5/plugin/data_provider"
	"go4.org/netipx"
)

const PluginType = "ip_set"

func init() {
	coremain.RegNewPluginFunc(PluginType, Init, func() any { return new(Args) })
}

func Init(bp *coremain.BP, v any) (any, error) {
	args := v.(*Args)
	p, err := NewIPSet(bp, args)
	if err != nil {
		return nil, err
	}
	data_provider.RegisterReloadAPI(bp, func() error {
		return p.reload(args, bp.M().Geodata().GeoIP)
	})
	return p, nil
}

type Args struct {
	IPs   []string `yaml:"ips"`
	Sets  []string `yaml:"sets"`
	Files []string `yaml:"files"`
}

var _ data_provider.IPMatcherProvider = (*IPSet)(nil)

type IPSet struct {
	local atomic.Pointer[MatcherGroup]
	sets  MatcherGroup
}

func (d *IPSet) GetIPMatcher() netlist.Matcher {
	return d
}

func (d *IPSet) Match(addr netip.Addr) bool {
	return d.local.Load().Match(addr) || d.sets.Match(addr)
}

func (d *IPSet) reload(args *Args, geoipPath string) error {
	mg, err := LoadMatchers(args.IPs, args.Files, geoipPath)
	if err != nil {
		return err
	}
	d.local.Store(&mg)
	return nil
}

func NewIPSet(bp *coremain.BP, args *Args) (*IPSet, error) {
	p := &IPSet{}
	if err := p.reload(args, bp.M().Geodata().GeoIP); err != nil {
		return nil, err
	}
	for _, tag := range args.Sets {
		provider, _ := bp.M().GetPlugin(tag).(data_provider.IPMatcherProvider)
		if provider == nil {
			return nil, fmt.Errorf("%s is not an IPMatcherProvider", tag)
		}
		p.sets = append(p.sets, provider.GetIPMatcher())
	}
	return p, nil
}

// LoadMatchers builds matchers from inline IPs, CIDRs, GeoIP references and text files.
func LoadMatchers(ips, files []string, geoipPath string) (MatcherGroup, error) {
	l := netlist.NewList()
	builders := make(map[bool]*netipx.IPSetBuilder, 2)
	if err := loadIPs(ips, l, func(rule string) (bool, error) {
		path, tag, reverse, err := geodata.ParseGeoIPRef(rule, geoipPath)
		if err != nil || path == "" {
			return false, err
		}
		builder := builders[reverse]
		if builder == nil {
			builder = new(netipx.IPSetBuilder)
			builders[reverse] = builder
		}
		return true, geodata.LoadGeoIP(path, tag, builder.AddPrefix)
	}); err != nil {
		return nil, err
	}
	if err := LoadFromFiles(files, l); err != nil {
		return nil, err
	}
	var mg MatcherGroup
	l.Sort()
	if l.Len() > 0 {
		mg = append(mg, l)
	}
	// Xray combines negated GeoIP references before complementing their union.
	for _, reverse := range [...]bool{false, true} {
		if builder := builders[reverse]; builder != nil {
			set, err := builder.IPSet()
			if err != nil {
				return nil, err
			}
			mg = append(mg, geoIPMatcher{set: set, reverse: reverse})
		}
	}
	return mg, nil
}

func parseNetipPrefix(s string) (netip.Prefix, error) {
	if strings.ContainsRune(s, '/') {
		return netip.ParsePrefix(s)
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return addr.Prefix(addr.BitLen())
}

func LoadFromIPsAndFiles(ips []string, fs []string, l *netlist.List) error {
	if err := LoadFromIPs(ips, l); err != nil {
		return err
	}
	if err := LoadFromFiles(fs, l); err != nil {
		return err
	}
	return nil
}

func LoadFromIPs(ips []string, l *netlist.List) error {
	return loadIPs(ips, l, nil)
}

func loadIPs(ips []string, l *netlist.List, loadGeoIP func(string) (bool, error)) error {
	for i, s := range ips {
		if loadGeoIP != nil {
			loaded, err := loadGeoIP(s)
			if err != nil {
				return fmt.Errorf("invalid ip #%d %s, %w", i, s, err)
			}
			if loaded {
				continue
			}
		}
		p, err := parseNetipPrefix(s)
		if err != nil {
			return fmt.Errorf("invalid ip #%d %s, %w", i, s, err)
		}
		l.Append(p)
	}
	return nil
}

func LoadFromFiles(fs []string, l *netlist.List) error {
	for i, f := range fs {
		if err := LoadFromFile(f, l); err != nil {
			return fmt.Errorf("failed to load file #%d %s, %w", i, f, err)
		}
	}
	return nil
}

func LoadFromFile(f string, l *netlist.List) error {
	if len(f) > 0 {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		if err := netlist.LoadFromReader(l, bytes.NewReader(b)); err != nil {
			return err
		}
	}
	return nil
}

type geoIPMatcher struct {
	set     *netipx.IPSet
	reverse bool
}

func (m geoIPMatcher) Match(addr netip.Addr) bool {
	return addr.IsValid() && (m.set.Contains(addr.Unmap()) != m.reverse)
}

type MatcherGroup []netlist.Matcher

func (mg MatcherGroup) Match(addr netip.Addr) bool {
	for _, m := range mg {
		if m.Match(addr) {
			return true
		}
	}
	return false
}
