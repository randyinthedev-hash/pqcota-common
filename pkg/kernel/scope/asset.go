// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package scope

import (
	"encoding/csv"
	"fmt"
	"io"
	"path"
	"strings"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
)

// 자산 스코프 (인벤토리 설계 §8) — 노드 게이트(§1.4)를 **자산 단위로** 넓힌 것.
//
// 노드를 등재해도 그 안에서 관측되는 것 전부가 관리 대상은 아니다. 시스템 기본 라이브러리,
// 패키지 매니저가 딸려 넣은 런타임, 일회성 프로세스 따위가 섞이면 인벤토리가 잡음에 묻혀
// 못 쓰게 된다. 무엇을 계속 볼지는 **사용자가 선언**하고, 도구는 그 선언을 집행한다(§1.1 —
// 판단은 마에스트로, 집행은 단원).
//
// ★ 제외는 "없음"이 아니다. 정책으로 뺀 자산을 표시 없이 사라지게 하면 인벤토리는 "그런 게
// 없다"고 거짓말한다 — §2.6이 금지하는 바로 그것이다. 그래서 Apply는 제외분을 **세어서
// 돌려주고**, 스냅샷·뷰가 "정책 제외 N건"으로 고지한다.

// AssetRule — 자산 한 부류를 가리키는 규칙. 빈 칸은 "*"(모두)와 같다.
// 패턴은 glob(path.Match) — `libcrypto.so.*`, `/usr/bin/python*`처럼 쓴다.
type AssetRule struct {
	Exclude bool   // false면 include(제외를 되돌리는 예외)
	Runtime string // openssl | jca | * — Finding.crypto_runtime
	Lib     string // 자산 이름 glob (openssl은 lib, jca는 provider 이름)
	AppKey  string // 쓰는 앱 glob. 하나라도 맞으면 매치
	Note    string // 왜 이 규칙을 뒀는지(사람용, 판정에 영향 없음)
	// Node — 이 규칙을 적용할 노드(v0.27.0, pqcota#10). **빈 값만** 모든 노드다. 값이 있으면 스냅샷의 노드 ID와
	// 정확히 같을 때만 적용한다. glob이 아니다 — `*`도 문자 그대로의 노드 ID다. 노드 ID에 `/`가 들어갈 수 있어
	// path.Match의 `*`가 「모든 노드」가 되지 못하고, 한 노드만 겨냥하는 조건이 패턴으로 넓게 걸리면 안 된다.
	Node string
}

// AppliesTo — 이 규칙이 노드 nodeID의 스냅샷에 적용되는지(노드 조건만 본다).
func (r AssetRule) AppliesTo(nodeID string) bool { return r.Node == "" || r.Node == nodeID }

// AssetPolicy — 자산 스코프 정책. 규칙이 없으면 **전부 관리 대상**이다(기본 포함).
//
// 판정 순서: 기본 포함 → 규칙을 **순서대로** 적용, **뒤 규칙이 우선한다**(매치되는 마지막 규칙이
// 결정). 그래서 include를 exclude "뒤에" 두면 "이 계열은 전부 빼되 이것만 예외"가 된다 — 무조건
// 우선이 아니라 순서 기반이다(include를 앞에 두면 뒤의 exclude가 우선한다).
//
// ★ 공유 .so 주의: 쓰는 앱이 여럿이라(§1.5) 한 앱만 겨냥해 exclude해도 그 .so를 함께 쓰는
// 다른 앱 자산까지 빠진다(matches가 app_key 하나만 맞아도 참). 운영 앱을 지키려면 그 앱을
// 되살리는 include를 exclude 뒤에 둔다.
type AssetPolicy struct {
	Rules []AssetRule
}

// ForNode — 노드 nodeID에 적용되는 규칙만, 원래 순서로. 처리 조건 지문이 이것만 담는다(다른 노드의 규칙을
// 고쳐도 이 노드의 지문은 그대로다).
func (p *AssetPolicy) ForNode(nodeID string) []AssetRule {
	if p == nil {
		return nil
	}
	var out []AssetRule
	for _, r := range p.Rules {
		if r.AppliesTo(nodeID) {
			out = append(out, r)
		}
	}
	return out
}

// NamedNodes — 노드 조건이 있는 규칙이 가리키는 노드 ID와 그 규칙의 번호(1부터, Rules의 순서). 적재기가 이번
// 적재에 없는 노드를 가리키는 규칙을 알리는 데 쓴다.
func (p *AssetPolicy) NamedNodes() map[string][]int {
	if p == nil {
		return nil
	}
	out := map[string][]int{}
	for i, r := range p.Rules {
		if r.Node != "" {
			out[r.Node] = append(out[r.Node], i+1)
		}
	}
	return out
}

// Managed — 노드 nodeID의 스냅샷에서 이 finding을 계속 관리(수집·적재)할 대상으로 볼지.
func (p *AssetPolicy) Managed(nodeID string, f *discoveryv1.Finding) bool {
	if p == nil || len(p.Rules) == 0 {
		return true
	}
	managed := true
	for _, r := range p.Rules {
		if !r.AppliesTo(nodeID) || !r.matches(f) {
			continue
		}
		managed = !r.Exclude // exclude면 false, include면 true(뒤 규칙이 우선한다)
	}
	return managed
}

// Apply — findings를 관리 대상만 남기고 거른다. 제외분은 **버리지 않고 세어서** 돌려준다
// (호출자가 "정책 제외 N건"으로 고지해야 한다 — 제외 ≠ 부재).
// nodeID는 이 findings가 속한 스냅샷의 노드 ID다.
func (p *AssetPolicy) Apply(nodeID string, fs []*discoveryv1.Finding) (kept []*discoveryv1.Finding, excluded int) {
	if p == nil || len(p.Rules) == 0 {
		return fs, 0
	}
	for _, f := range fs {
		if p.Managed(nodeID, f) {
			kept = append(kept, f)
		} else {
			excluded++
		}
	}
	return kept, excluded
}

func (r AssetRule) matches(f *discoveryv1.Finding) bool {
	if !globOK(r.Runtime, runtimeName(f.GetCryptoRuntime())) {
		return false
	}
	if !globOK(r.Lib, assetName(f)) {
		return false
	}
	if star(r.AppKey) {
		return true
	}
	for _, ak := range f.GetAppKeys() {
		if globOK(r.AppKey, ak) {
			return true
		}
	}
	return false
}

// assetName — 규칙이 가리키는 "자산 이름". openssl은 라이브러리 soname, jca는 provider 목록
// (하나라도 맞으면 매치되도록 호출부에서 합쳐 쓴다).
func assetName(f *discoveryv1.Finding) string {
	if o := f.GetOpenssl(); o != nil {
		return o.GetLib()
	}
	if j := f.GetJca(); j != nil {
		return strings.Join(j.GetProviderSet(), ",")
	}
	return ""
}

func runtimeName(r commonv1.CryptoRuntime) string {
	return strings.ToLower(strings.TrimPrefix(r.String(), "CRYPTO_RUNTIME_"))
}

func star(pattern string) bool { return pattern == "" || pattern == "*" }

// globOK — 빈 칸·"*"는 모두 매치. jca provider_set처럼 콤마로 합쳐진 값은 원소별로도 본다.
func globOK(pattern, value string) bool {
	if star(pattern) {
		return true
	}
	if ok, _ := path.Match(pattern, value); ok {
		return true
	}
	for _, part := range strings.Split(value, ",") {
		if ok, _ := path.Match(pattern, strings.TrimSpace(part)); ok {
			return true
		}
	}
	return false
}

// 정책 CSV의 칸 이름. 헤더가 있으면 이 순서·이름 그대로여야 한다(다섯 칸 또는 node까지 여섯 칸).
var assetColumns = []string{"action", "runtime", "lib", "app_key", "note", "node"}

// LoadAssetPolicy — CSV로 정책을 읽는다. 헤더: action,runtime,lib,app_key,note[,node]
//
//	action,runtime,lib,app_key,note,node
//	exclude,openssl,libcrypto.so.*,/usr/bin/python*,python 런타임 — 관리 대상 아님,
//	exclude,*,*,/usr/sbin/sshd,sshd는 OS 패치로 관리,
//	include,openssl,libssl.so.3,*,결제 게이트웨이 — 위 제외의 예외,
//	exclude,openssl,libcrypto*,,"OS 패키지, pay-db에서만",pay-db
//
// node 칸을 쓰는 마지막 줄은 첫 줄의 여섯 칸 헤더가 있어야 읽힌다. 헤더가 없으면 다섯 칸까지만 받으므로 그 줄은
// 거부된다. 메모에 쉼표가 있으면 큰따옴표로 감싼다.
//
// 칸 수는 헤더가 정한다(v0.27.0부터). **`node` 칸은 헤더에 `node`를 적었을 때만** 읽는다. 헤더가 없거나 헤더가
// 다섯 칸이면 다섯 칸까지만 받는다. 받지 않는 꼴: 헤더의 칸 이름·순서가 위와 다름, 그 칸 수를 넘는 칸에 값이 있음.
// 예전에는 다섯째 칸 뒤를 말없이 버렸다. 그 값(대개 메모의 따옴표 없는 쉼표 뒤)을 이제 와서 노드 조건으로 읽으면
// 기존 정책의 적용 범위가 말없이 달라지므로, 버리지도 읽지도 않고 거부한다. 끝에 붙은 빈 칸(줄 끝 쉼표)은 받는다.
func LoadAssetPolicy(r io.Reader) (*AssetPolicy, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = true
	rows, err := cr.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("asset scope CSV: %w", err)
	}
	p := &AssetPolicy{}
	width := 5 // 헤더가 없으면 다섯 칸까지. node 칸은 헤더에 적어야 읽는다
	seenRow := false
	for i, row := range rows {
		if len(row) == 0 || strings.HasPrefix(strings.TrimSpace(row[0]), "#") {
			continue
		}
		first := !seenRow
		seenRow = true
		action := strings.ToLower(strings.TrimSpace(row[0]))
		if first && action == "action" {
			names := trimTrailingEmpty(row)
			if len(names) < 5 || len(names) > len(assetColumns) {
				return nil, fmt.Errorf("asset scope row %d: the header must be %s or %s (got %q)",
					i+1, strings.Join(assetColumns[:5], ","), strings.Join(assetColumns, ","), strings.Join(row, ","))
			}
			for c, n := range names {
				if strings.ToLower(strings.TrimSpace(n)) != assetColumns[c] {
					return nil, fmt.Errorf("asset scope row %d: header column %d must be %q (got %q); the header must be %s or %s",
						i+1, c+1, assetColumns[c], n, strings.Join(assetColumns[:5], ","), strings.Join(assetColumns, ","))
				}
			}
			width = len(names)
			continue
		}
		if n := len(trimTrailingEmpty(row)); n > width {
			hint := "if the note contains a comma, put the note in double quotes"
			if width == 5 {
				hint += `; to give a node, use the header "` + strings.Join(assetColumns, ",") + `"`
			}
			return nil, fmt.Errorf("asset scope row %d: column %d has a value, but rules have %d columns (%s) — %s",
				i+1, n, width, strings.Join(assetColumns[:width], ","), hint)
		}
		var rule AssetRule
		switch action {
		case "exclude":
			rule.Exclude = true
		case "include":
		case "":
			continue
		default:
			return nil, fmt.Errorf("asset scope row %d: action must be exclude|include (got %q)", i+1, row[0])
		}
		get := func(n int) string {
			if n < len(row) {
				return strings.TrimSpace(row[n])
			}
			return ""
		}
		rule.Runtime, rule.Lib, rule.AppKey, rule.Note, rule.Node = get(1), get(2), get(3), get(4), get(5)
		p.Rules = append(p.Rules, rule)
	}
	return p, nil
}

// trimTrailingEmpty — 끝에 붙은 빈 칸(공백뿐인 칸 포함)을 뗀다.
func trimTrailingEmpty(row []string) []string {
	n := len(row)
	for n > 0 && strings.TrimSpace(row[n-1]) == "" {
		n--
	}
	return row[:n]
}
