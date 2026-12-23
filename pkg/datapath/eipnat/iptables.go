// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package eipnat

import (
	"context"
	"fmt"
	"os/exec"
	"slices"
	"strings"

	"github.com/cilium/cilium/pkg/u8proto"
)

// Keep these outside the CILIUM_ prefix swept by the main iptables manager.
const (
	pre  = "MC-EIP-DNAT"
	post = "MC-EIP-SNAT"
)

type IPTables struct{}

func (IPTables) Apply(ctx context.Context, rules Rules) error {
	out, err := exec.CommandContext(ctx, "iptables", "-w", "3", "-t", "nat", "-S").Output()
	if err != nil {
		return fmt.Errorf("list IPv4 NAT chains: %w", err)
	}
	transaction, err := restore(string(out), rules)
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

func restore(current string, rules Rules) (string, error) {
	var lines []string
	for _, hook := range []struct{ parent, chain string }{{"PREROUTING", pre}, {"POSTROUTING", post}} {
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
		if len(rules.ByPod) > 0 {
			lines = append(lines, "-I "+hook.parent+" 1 -j "+hook.chain)
		}
	}
	if len(lines) == 0 {
		return "", nil
	}
	var entries []string
	for pod, public := range rules.ByPod {
		policy := rules.Policy[pod]
		if policy.Protocol != u8proto.TCP {
			return "", fmt.Errorf("unsupported iptables EIP protocol %d", policy.Protocol)
		}
		for _, peer := range policy.Peers {
			src, dst, dnat := peer, public, pod
			snatDst, match := peer, ""
			if local, ok := rules.ByEIP[peer]; ok {
				src, dst, dnat = pod, peer, local
				snatDst = local
				// A private connection to the same Pod must retain its original source.
				match = " -m conntrack --ctstate DNAT --ctorigdst " + peer.String()
			}
			entries = append(entries,
				fmt.Sprintf("-A %s -s %s -d %s -p tcp --dport %d -j DNAT --to-destination %s", pre, src, dst, policy.Port, dnat),
				fmt.Sprintf("-A %s -s %s -d %s -p tcp --dport %d%s -j SNAT --to-source %s", post, pod, snatDst, policy.Port, match, public))
		}
	}
	slices.Sort(entries)
	return "*nat\n" + strings.Join(append(lines, entries...), "\n") + "\nCOMMIT\n", nil
}
