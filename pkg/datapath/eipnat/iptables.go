// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package eipnat

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
)

// Keep these outside the CILIUM_ prefix swept by the main iptables manager.
const (
	pre    = "MC-EIP-DNAT"
	post   = "MC-EIP-SNAT"
	source = "MC-EIP-SOURCE"
)

type IPTables struct{ Exclude []netip.Prefix }

func (b IPTables) Apply(ctx context.Context, rules Rules) error {
	out, err := exec.CommandContext(ctx, "iptables", "-w", "3", "-t", "nat", "-S").Output()
	if err != nil {
		return fmt.Errorf("list IPv4 NAT chains: %w", err)
	}
	transaction, err := restore(string(out), rules, b.Exclude)
	if err != nil || transaction == "" {
		return err
	}
	cmd := exec.CommandContext(ctx, "iptables-restore", "-w", "3", "--noflush")
	cmd.Stdin = strings.NewReader(transaction)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("restore EIP NAT: %w: %s", err, output)
	}
	return nil
}

func restore(current string, rules Rules, exclude []netip.Prefix) (string, error) {
	if exclude == nil {
		exclude = Exclusions(nil)
	}
	var lines []string
	for _, hook := range []struct{ parent, chain string }{{"PREROUTING", pre}, {"POSTROUTING", post}, {"", source}} {
		exists := false
		jump := hook.parent + " -j " + hook.chain
		for line := range strings.SplitSeq(current, "\n") {
			switch line {
			case "-N " + hook.chain:
				exists = true
			case "-A " + jump:
				lines = append(lines, "-D "+jump)
			}
		}
		if exists {
			lines = append(lines, "-F "+hook.chain)
			if len(rules.ByPod) == 0 {
				lines = append(lines, "-X "+hook.chain)
			}
		} else if len(rules.ByPod) > 0 {
			lines = append(lines, "-N "+hook.chain)
		}
		if hook.parent != "" && len(rules.ByPod) > 0 {
			lines = append(lines, "-I "+hook.parent+" 1 -j "+hook.chain)
		}
	}
	if len(lines) == 0 {
		return "", nil
	}
	if len(rules.ByPod) > 0 {
		var entries []string
		for pod, public := range rules.ByPod {
			// Before bypassing private destinations, recognize a local DNAT
			// by its original EIP. A direct connection to the Pod must not match.
			entries = append(entries,
				fmt.Sprintf("-A %s -d %s -j DNAT --to-destination %s", pre, public, pod),
				fmt.Sprintf("-A %s -d %s -m conntrack --ctstate DNAT --ctorigdst %s -g %s", post, pod, public, source),
				fmt.Sprintf("-A %s -s %s -j SNAT --to-source %s", source, pod, public))
		}
		slices.Sort(entries)
		lines = append(lines, entries...)
		for _, prefix := range exclude {
			lines = append(lines, fmt.Sprintf("-A %s -d %s -j RETURN", post, prefix))
		}
		lines = append(lines, "-A "+post+" -j "+source)
	}
	return "*nat\n" + strings.Join(append(lines, "COMMIT"), "\n") + "\n", nil
}
