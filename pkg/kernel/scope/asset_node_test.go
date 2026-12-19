// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package scope_test

import (
	"strings"
	"testing"

	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/scope"
)

func load(t *testing.T, csv string) *scope.AssetPolicy {
	t.Helper()
	p, err := scope.LoadAssetPolicy(strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func keptOn(p *scope.AssetPolicy, node string) int {
	kept, _ := p.Apply(node, []*discoveryv1.Finding{openssl("libcrypto.so.3", "/usr/sbin/sshd")})
	return len(kept)
}

// pqcota#10: 「전체 관리, 한 노드만 제외」와 「전체 제외, 한 노드만 되살림」. 다른 노드는 영향이 없다.
func TestNodeRuleOnlyTouchesItsNode(t *testing.T) {
	only := load(t, "action,runtime,lib,app_key,note,node\nexclude,openssl,libcrypto*,,OS package,pay-db\n")
	if keptOn(only, "pay-db") != 0 || keptOn(only, "web-01") != 1 {
		t.Errorf("exclude on pay-db only: pay-db=%d web-01=%d", keptOn(only, "pay-db"), keptOn(only, "web-01"))
	}
	rescue := load(t, "action,runtime,lib,app_key,note,node\nexclude,openssl,libcrypto*,,,\ninclude,openssl,libcrypto*,,keep here,pay-db\n")
	if keptOn(rescue, "pay-db") != 1 || keptOn(rescue, "web-01") != 0 {
		t.Errorf("exclude everywhere, rescue pay-db: pay-db=%d web-01=%d", keptOn(rescue, "pay-db"), keptOn(rescue, "web-01"))
	}
	// 마지막 매치가 결정한다: 순서를 바꾸면 pay-db에서도 뒤의 전체 exclude가 이긴다.
	reversed := load(t, "action,runtime,lib,app_key,note,node\ninclude,openssl,libcrypto*,,keep here,pay-db\nexclude,openssl,libcrypto*,,,\n")
	if keptOn(reversed, "pay-db") != 0 {
		t.Error("with the node include first, the later exclude for every node must win on pay-db too")
	}
}

// 노드는 정확히 같아야 한다. 빈 칸만 모든 노드이고 `*`는 문자 그대로의 노드 ID다. `/`가 든 ID도 그대로 비교한다.
func TestNodeIsExactNotGlob(t *testing.T) {
	star := load(t, "action,runtime,lib,app_key,note,node\nexclude,*,*,*,,*\n")
	if keptOn(star, "web-01") != 1 || keptOn(star, "*") != 0 {
		t.Errorf("'*' must be a literal node ID: web-01=%d *=%d", keptOn(star, "web-01"), keptOn(star, "*"))
	}
	prefix := load(t, "action,runtime,lib,app_key,note,node\nexclude,*,*,*,,pay-*\n")
	if keptOn(prefix, "pay-db") != 1 {
		t.Error("a node pattern must not match by glob")
	}
	slash := load(t, "action,runtime,lib,app_key,note,node\nexclude,*,*,*,,dc1/web-01\n")
	if keptOn(slash, "dc1/web-01") != 0 || keptOn(slash, "dc1/web-02") != 1 || keptOn(slash, "web-01") != 1 {
		t.Error("a node ID with '/' must match only itself")
	}
	local := load(t, "action,runtime,lib,app_key,note,node\nexclude,*,*,*,,host://local\n")
	if keptOn(local, "host://local") != 0 || keptOn(local, "web-01") != 1 {
		t.Error("host://local is compared as written")
	}
	spaced := load(t, "action,runtime,lib,app_key,note,node\nexclude,*,*,*,, pay-db \n")
	if keptOn(spaced, "pay-db") != 0 {
		t.Error("spaces around the node cell are trimmed like the other cells")
	}
}

// 다섯 칸 파일은 예전과 같게 읽는다(노드 조건 없음 = 모든 노드).
func TestFiveColumnFileUnchanged(t *testing.T) {
	for _, csv := range []string{
		"action,runtime,lib,app_key,note\nexclude,openssl,libcrypto*,,OS package\n",
		"exclude,openssl,libcrypto*,,OS package\n",
		"exclude,openssl,libcrypto*\n",
		"action,runtime,lib,app_key,note,\nexclude,openssl,libcrypto*,,OS package,,,\n",
	} {
		p := load(t, csv)
		if len(p.Rules) != 1 || p.Rules[0].Node != "" || keptOn(p, "web-01") != 0 || keptOn(p, "pay-db") != 0 {
			t.Errorf("%q: a rule without a node must apply to every node: %+v", csv, p.Rules)
		}
	}
}

// 헤더의 이름·순서가 다르거나, 헤더가 밝힌 칸 밖(헤더가 없으면 여섯째 칸부터)에 값이 있으면 거부한다. 메모의
// 따옴표 없는 쉼표가 말없이 노드 조건이 되지 않는다.
func TestLoadRejectsMisalignedColumns(t *testing.T) {
	for name, csv := range map[string]string{
		"sixth value, no header":     "exclude,openssl,libcrypto*,,OS package, legacy\n",
		"seventh value, no header":   "exclude,openssl,libcrypto*,,note,pay-db,extra\n",
		"seventh value with header":  "action,runtime,lib,app_key,note,node\nexclude,openssl,libcrypto*,,note,pay-db,extra\n",
		"sixth value, 5-col header":  "action,runtime,lib,app_key,note\nexclude,openssl,libcrypto*,,note,pay-db\n",
		"reordered header":           "action,runtime,lib,note,app_key\nexclude,openssl,libcrypto*,,\n",
		"renamed header":             "action,runtime,lib,app,note,node\nexclude,openssl,libcrypto*,,,\n",
		"short header":               "action,runtime,lib,app_key\nexclude,openssl,libcrypto*,\n",
		"extra header column":        "action,runtime,lib,app_key,note,node,scope\n",
		"node before note in header": "action,runtime,lib,app_key,node,note\n",
	} {
		if _, err := scope.LoadAssetPolicy(strings.NewReader(csv)); err == nil {
			t.Errorf("%s: must be refused", name)
		}
	}
}

// ForNode는 그 노드에 적용되는 규칙만 원래 순서로 돌려준다. NamedNodes는 노드 조건이 가리키는 노드와 규칙 번호다.
func TestForNodeAndNamedNodes(t *testing.T) {
	p := load(t, "action,runtime,lib,app_key,note,node\nexclude,a,,,,\nexclude,b,,,,pay-db\nexclude,c,,,,web-01\ninclude,d,,,,\n")
	got := func(node string) string {
		var s []string
		for _, r := range p.ForNode(node) {
			s = append(s, r.Runtime)
		}
		return strings.Join(s, "")
	}
	if got("pay-db") != "abd" || got("web-01") != "acd" || got("other") != "ad" {
		t.Errorf("ForNode: pay-db=%q web-01=%q other=%q", got("pay-db"), got("web-01"), got("other"))
	}
	n := p.NamedNodes()
	if len(n) != 2 || len(n["pay-db"]) != 1 || n["pay-db"][0] != 2 || n["web-01"][0] != 3 {
		t.Errorf("NamedNodes: %v", n)
	}
}

// 거부 문구는 메모의 쉼표에 따옴표를 쓰라고, 다섯 칸 파일이면 node 헤더를 쓰라고 안내한다. 따옴표로 감싼 메모는 받는다.
func TestCommaInNoteIsGuided(t *testing.T) {
	_, err := scope.LoadAssetPolicy(strings.NewReader("exclude,openssl,libcrypto*,,OS package, legacy\n"))
	if err == nil || !strings.Contains(err.Error(), "double quotes") || !strings.Contains(err.Error(), "action,runtime,lib,app_key,note,node") ||
		!strings.Contains(err.Error(), "row 1: column 6") {
		t.Errorf("error: %v", err)
	}
	p := load(t, "exclude,openssl,libcrypto*,,\"OS package, legacy\"\n")
	if len(p.Rules) != 1 || p.Rules[0].Node != "" || p.Rules[0].Note != "OS package, legacy" {
		t.Errorf("a quoted note: %+v", p.Rules)
	}
}
