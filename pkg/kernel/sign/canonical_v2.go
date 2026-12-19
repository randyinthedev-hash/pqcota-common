// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// PrefixV2 — 정준형 v2로 만든 서명의 접두어. envelope.signature = "ed25519-c2:<base64>".
//
// 접두어가 정준형의 판을 밝힌다. 검증하는 쪽이 어느 바이트로 서명했는지 짐작하지 않는다. 이 접두어를 모르는
// 옛 적재기(v0.26.0 이하)는 [Prefix]가 아니므로 「서명 없음」으로 거부한다. 다른 바이트로 조용히 통과시키지 않는다.
const PrefixV2 = "ed25519-c2:"

// CanonicalV2Format — 정준형 v2의 판 표지. 바이트의 맨 앞에 들어가고, 원천 결과 해시의 규칙 이름과 같다.
const CanonicalV2Format = "pqcota-result-canonical/v2"

// CanonicalV2 — CollectionResult의 서명 대상 바이트, 판 2. 덮는 필드는 [Canonical](v1)과 같다.
//
// v1은 필드를 구분자(NUL, `|`, `/`, 줄바꿈)로 잇고 길이를 적지 않는다. 그래서 값 속에 같은 구분자가 있으면 경계가
// 옮겨져, 서로 다른 결과가 같은 바이트가 될 수 있다. v2는 모든 값 앞에 바이트 수를 적는다(`<수>:<값>`).
//   - 정수와 열거형은 10진 문자열로 같은 꼴에 담는다. 열거형은 이름이 아니라 번호다.
//   - 시각·메시지(봉투, 머신, 완전성)는 있음 표지(`0`/`1`)를 앞에 둔다. 「없음」과 「빈 값」, 「없음」과
//     「1970-01-01 정각」이 서로 다르다. 시각은 초와 나노초를 정규화하지 않고 그대로 적는다.
//   - 반복 필드는 개수를 먼저 적는다. 기록·IP·계층은 순서와 무관하게 정렬한다(v1과 같다). 기록은 하나씩 v2
//     바이트로 만든 뒤 바이트 순으로 정렬한다.
//
// 기록 목록에 nil이 있으면 그 자리는 빈 기록으로 적힌다. 그런 결과는 [Sign]이 서명하지 않고 검증도 거부한다
// ([CheckFormat]). JSON에서 읽은 결과에는 생기지 않는다.
//
// ★ 계약에 필드를 더하면 [Canonical]과 함께 여기도 갱신한다. `TestCanonicalCoversAllFields`가 두 판을 함께 본다.
// 바이트 배치를 바꾸면 v2로 서명한 결과와 v2 원천 결과 해시가 모두 무효가 된다 — 바꿔야 하면 v3을 만든다.
// `TestCanonicalV2Golden`이 고정 입력의 값을 잰다.
func CanonicalV2(res *discoveryv1.CollectionResult) []byte {
	var e enc
	e.str(CanonicalV2Format)

	env := res.GetEnvelope()
	e.flag(env != nil)
	e.str(env.GetCollectorId())
	e.str(env.GetCollectorVersion())
	e.num(int64(env.GetDetectionMethod()))
	e.ts(env.GetCollectedAt())
	e.str(env.GetTargetNodeId())
	e.str(env.GetScopeMasterRef())
	e.str(env.GetCollectorLicense())
	m := env.GetMachine()
	e.flag(m != nil)
	if m != nil {
		e.str(m.GetMachineId())
		e.str(m.GetHardwareUuid())
		e.str(m.GetCloudInstanceId())
		e.str(m.GetFqdn())
		ips := append([]string(nil), m.GetIps()...)
		sort.Strings(ips)
		e.num(int64(len(ips)))
		for _, ip := range ips {
			e.str(ip)
		}
		e.str(m.GetSelfAssignedId())
		e.str(m.GetDerivedFrom())
	}

	e.str(res.GetRawFormat())
	e.str(res.GetCyclonedxSpecVersion())
	e.bytes(res.GetCbomCyclonedx())
	e.bytes(res.GetRawCapture())

	c := res.GetCompleteness()
	e.flag(c != nil)
	if c != nil {
		for _, ls := range [][]int64{layerNums(c.GetLayersCovered()), layerNums(c.GetLayersMissing())} {
			e.num(int64(len(ls)))
			for _, l := range ls {
				e.num(l)
			}
		}
		e.str(c.GetNote())
	}

	edges := make([][]byte, 0, len(res.GetObservedEdges()))
	for _, ed := range res.GetObservedEdges() {
		edges = append(edges, edgeV2(ed))
	}
	sort.Slice(edges, func(i, j int) bool { return bytes.Compare(edges[i], edges[j]) < 0 })
	e.num(int64(len(edges)))
	for _, b := range edges {
		e.bytes(b)
	}
	return e.b
}

func edgeV2(ed *discoveryv1.ObservedEdge) []byte {
	var e enc
	e.str(ed.GetSrcNodeId())
	e.str(ed.GetDstNodeId())
	e.str(ed.GetDstAddr())
	e.unum(uint64(ed.GetPort()))
	e.num(int64(ed.GetProtocol()))
	e.num(int64(ed.GetRole()))
	e.str(ed.GetNegotiatedGroup())
	e.str(ed.GetCipher())
	e.num(int64(ed.GetDetectionMethod()))
	e.unum(ed.GetObservedCount())
	e.ts(ed.GetFirstSeen())
	e.ts(ed.GetLastSeen())
	e.str(ed.GetAppKey())
	e.str(ed.GetAppKeyKind())
	return e.b
}

func layerNums[T ~int32](ls []T) []int64 {
	out := make([]int64, 0, len(ls))
	for _, l := range ls {
		out = append(out, int64(l))
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// enc — 길이를 붙여 적는 버퍼. 값마다 `<10진 바이트 수>:<값>`이다.
type enc struct{ b []byte }

func (e *enc) bytes(p []byte) {
	e.b = strconv.AppendInt(e.b, int64(len(p)), 10)
	e.b = append(e.b, ':')
	e.b = append(e.b, p...)
}
func (e *enc) str(s string)  { e.bytes([]byte(s)) }
func (e *enc) num(n int64)   { e.str(strconv.FormatInt(n, 10)) }
func (e *enc) unum(n uint64) { e.str(strconv.FormatUint(n, 10)) }
func (e *enc) flag(on bool) {
	if on {
		e.str("1")
	} else {
		e.str("0")
	}
}
func (e *enc) ts(t *timestamppb.Timestamp) {
	e.flag(t != nil)
	if t != nil {
		e.num(t.GetSeconds())
		e.num(int64(t.GetNanos()))
	}
}

// ErrV1Ambiguous — v1(`ed25519:`) 서명을 받지 않은 이유: 그 결과에서는 v1 정준형의 경계가 하나로 정해지지 않는다.
// [errors.Is]로 가를 수 있다. 사유에는 어긴 필드의 경로가 붙는다.
var ErrV1Ambiguous = errors.New("the v1 signed form of this result is ambiguous")

// ErrNilEdge — 기록 목록에 nil이 있다. 정준형으로 적을 수 없어 서명하지도 받지도 않는다.
var ErrNilEdge = errors.New("the result has a nil observed edge")

// CheckFormat — 결과의 서명 형식을 받을 수 있는지 본다. 키로 검증하기 **전에** 부른다.
//   - 서명이 [PrefixV2]면 기록 목록에 nil이 없어야 한다.
//   - 서명이 [Prefix](v1)면 [CheckV1]을 지나야 한다. 어기면 [ErrV1Ambiguous]를 감싼 오류다.
//   - 둘 다 아니면 [ErrNoSignature]다.
func CheckFormat(res *discoveryv1.CollectionResult) error {
	s := res.GetEnvelope().GetSignature()
	switch {
	case strings.HasPrefix(s, PrefixV2):
		return checkNilEdges(res)
	case strings.HasPrefix(s, Prefix):
		return CheckV1(res)
	default:
		return ErrNoSignature
	}
}

func checkNilEdges(res *discoveryv1.CollectionResult) error {
	for i, ed := range res.GetObservedEdges() {
		if ed == nil {
			return fmt.Errorf("%w: observed_edges[%d]", ErrNilEdge, i)
		}
	}
	return nil
}

// CheckV1 — v1 정준형([Canonical])이 이 결과에서 경계를 하나로 정하는지 본다. 정하면 nil이다.
//
// v1을 받는 것은 v0.26.0 이하 수집기가 낸 결과 때문이다. 정상 수집기가 내는 꼴만 받는다. 아래를 모두 지키면 v1
// 바이트에서 필드를 하나로 되읽을 수 있다(되읽기 함수와 함께 `canonical_v1_unique_test.go`가 잰다).
//   - 봉투·형식 문자열, 머신 필드, 완전성 메모, 기록의 문자열에 NUL이 없다. CBOM 바이트에 NUL이 없다(올바른 JSON은
//     NUL을 그대로 담지 못한다). 원시 캡처에는 조건이 없다 — 뒤따르는 영역에 NUL이 없으니 끝에서부터 경계가 정해진다.
//   - 머신 필드에 `|`가 없다. IP는 비어 있지 않고 `,`·`|`가 없다(`[]`와 `[""]`가 같은 바이트가 된다).
//   - 기록마다: 출발 노드에 `>`가 없고, 상대 노드에 `@`가 없다. 주소·그룹·cipher·앱 키 종류에 `/`가 없다. 모든
//     문자열에 줄바꿈이 없다. 기록이 nil이 아니다. 노드 ID의 `/`는 받는다(`host://local`, CMDB 경로형 ID) — 첫 `>`와
//     그 뒤 첫 `@`가 노드를 정하고, 머리의 끝은 `@` 뒤의 첫 `/`라서 노드 안의 `/`가 경계를 흐리지 않는다.
//   - 있는 시각은 올바른 Timestamp이고 1970-01-01T00:00:00Z 정각이 아니다. 범위 밖 나노초는 다른 값과,
//     1970 정각은 「없음」과 같은 바이트가 된다.
//
// 이 조건으로 경계를 옮긴 결과가 걸리는 이유: 경계를 옮기면 바꾼 결과의 어떤 필드에 구분자가 생긴다. 기록 안에서
// `/`가 들어갈 수 있는 필드를 앱 키와 (머리 앞쪽의) 노드로 두면, 나머지 경계는 고정된 필드로 정해진다.
func CheckV1(res *discoveryv1.CollectionResult) error {
	bad := func(path, what string) error { return fmt.Errorf("%w: %s %s", ErrV1Ambiguous, path, what) }
	noAny := func(path, s, chars string) error {
		for _, ch := range chars {
			if strings.ContainsRune(s, ch) {
				return bad(path, "contains "+strconv.QuoteRune(ch))
			}
		}
		return nil
	}
	tsOK := func(path string, t *timestamppb.Timestamp) error {
		if t == nil {
			return nil
		}
		if err := t.CheckValid(); err != nil {
			return bad(path, "is not a valid timestamp")
		}
		if t.GetSeconds() == 0 && t.GetNanos() == 0 {
			return bad(path, "is 1970-01-01T00:00:00Z, which the v1 form cannot tell from no time")
		}
		return nil
	}
	env := res.GetEnvelope()
	for _, f := range []struct{ path, v string }{
		{"envelope.collector_id", env.GetCollectorId()}, {"envelope.collector_version", env.GetCollectorVersion()},
		{"envelope.target_node_id", env.GetTargetNodeId()}, {"envelope.scope_master_ref", env.GetScopeMasterRef()},
		{"envelope.collector_license", env.GetCollectorLicense()},
		{"raw_format", res.GetRawFormat()}, {"cyclonedx_spec_version", res.GetCyclonedxSpecVersion()},
		{"completeness.note", res.GetCompleteness().GetNote()},
	} {
		if err := noAny(f.path, f.v, "\x00"); err != nil {
			return err
		}
	}
	if bytes.IndexByte(res.GetCbomCyclonedx(), 0) >= 0 {
		return bad("cbom_cyclonedx", "contains a NUL byte")
	}
	if err := tsOK("envelope.collected_at", env.GetCollectedAt()); err != nil {
		return err
	}
	if m := env.GetMachine(); m != nil {
		for _, f := range []struct{ path, v string }{
			{"envelope.machine.machine_id", m.GetMachineId()}, {"envelope.machine.hardware_uuid", m.GetHardwareUuid()},
			{"envelope.machine.cloud_instance_id", m.GetCloudInstanceId()}, {"envelope.machine.fqdn", m.GetFqdn()},
			{"envelope.machine.self_assigned_id", m.GetSelfAssignedId()}, {"envelope.machine.derived_from", m.GetDerivedFrom()},
		} {
			if err := noAny(f.path, f.v, "\x00|"); err != nil {
				return err
			}
		}
		for i, ip := range m.GetIps() {
			path := fmt.Sprintf("envelope.machine.ips[%d]", i)
			if ip == "" {
				return bad(path, "is empty")
			}
			if err := noAny(path, ip, "\x00|,"); err != nil {
				return err
			}
		}
	}
	for i, ed := range res.GetObservedEdges() {
		p := fmt.Sprintf("observed_edges[%d]", i)
		if ed == nil {
			return fmt.Errorf("%w: %s", ErrNilEdge, p)
		}
		for _, f := range []struct{ name, v, chars string }{
			{"src_node_id", ed.GetSrcNodeId(), "\x00\n>"},
			{"dst_node_id", ed.GetDstNodeId(), "\x00\n@"},
			{"dst_addr", ed.GetDstAddr(), "\x00\n/"},
			{"negotiated_group", ed.GetNegotiatedGroup(), "\x00\n/"},
			{"cipher", ed.GetCipher(), "\x00\n/"},
			{"app_key", ed.GetAppKey(), "\x00\n"},
			{"app_key_kind", ed.GetAppKeyKind(), "\x00\n/"},
		} {
			if err := noAny(p+"."+f.name, f.v, f.chars); err != nil {
				return err
			}
		}
		if err := tsOK(p+".first_seen", ed.GetFirstSeen()); err != nil {
			return err
		}
		if err := tsOK(p+".last_seen", ed.GetLastSeen()); err != nil {
			return err
		}
	}
	return nil
}

// signedMessage — 서명의 형식에 맞는 정준 바이트와 서명 값. 형식을 받을 수 없으면 [CheckFormat]의 오류다.
func signedMessage(res *discoveryv1.CollectionResult) (msg []byte, sigB64 string, err error) {
	if err := CheckFormat(res); err != nil {
		return nil, "", err
	}
	s := res.GetEnvelope().GetSignature()
	if strings.HasPrefix(s, PrefixV2) {
		return CanonicalV2(res), strings.TrimPrefix(s, PrefixV2), nil
	}
	return Canonical(res), strings.TrimPrefix(s, Prefix), nil
}
