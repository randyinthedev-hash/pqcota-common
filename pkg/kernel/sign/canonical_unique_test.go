// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package sign

// 정준형의 경계가 하나로 정해지는지 잰다(v0.26.1 보안 수정의 완료 기준 S1·S2·S3).
//
//   - S1: v1 허용 조건(CheckV1)을 지키는 결과는, v1 바이트에서 되읽은 값이 원래 값과 같다(decodeV1). 되읽기가
//     함수이므로, 조건을 지키는 두 결과가 같은 v1 바이트를 내면 둘은 같은 결과다.
//   - S2: 같은 v1 바이트를 내는 **다른 결과를 모두 찾아(shifts)**, 그 가운데 원래와 다른 것은 하나도 빠짐없이
//     조건에서 거부되는지 본다. 봉투·형식 필드·CBOM·원시 바이트·완전성 사이(NUL), 머신 필드 사이(`|`·`,`), 완전성
//     안(`|`), 기록과 기록 사이(줄바꿈), 기록 안 필드 사이(`/`·`>`·`@`·`:`), 시각의 표기가 같은 다른 값까지 경계를 옮긴다.
//   - S3: v2 바이트는 조건 없이 되읽힌다(decodeV2). S2에서 찾은 다른 결과는 v2 바이트가 다르다.
//
// 「같다」의 범위(설계 §4.1): 기록·IP·계층의 순서는 따지지 않는다. bytes 필드의 nil과 빈 값은 같다(proto3).
// v1에서는 봉투가 늘 있다고 본다(서명이 봉투 안에 있다). 이 밖의 차이 — 메시지 없음과 빈 메시지, 시각 없음과
// 1970 정각, 잘못된 Timestamp, IP `[]`와 `[""]`, 기록 목록의 nil — 는 모두 다른 결과로 센다.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// ── 정규형 ────────────────────────────────────────────────────────────────

type nTS struct {
	Present bool
	Sec     int64
	Nanos   int32
}

type nEdge struct {
	Src, Dst, Addr string
	Port           uint32
	Proto, Role    int32
	Group, Cipher  string
	Det            int32
	Count          uint64
	First, Last    nTS
	App, Kind      string
}

type nRes struct {
	EnvPresent                                  bool
	CollectorID, Version                        string
	Det                                         int32
	Collected                                   nTS
	Target, Scope, License                      string
	MachinePresent                              bool
	MachineID, HW, Cloud, FQDN, SelfID, Derived string
	IPs                                         []string
	RawFormat, Spec, CBOM, Raw                  string
	ComplPresent                                bool
	Covered, Missing                            []int32
	Note                                        string
	Edges                                       []nEdge
}

func tsN(t *timestamppb.Timestamp) nTS {
	if t == nil {
		return nTS{}
	}
	return nTS{true, t.GetSeconds(), t.GetNanos()}
}

func norm(r *discoveryv1.CollectionResult) nRes {
	env := r.GetEnvelope()
	n := nRes{
		EnvPresent: env != nil, CollectorID: env.GetCollectorId(), Version: env.GetCollectorVersion(),
		Det: int32(env.GetDetectionMethod()), Collected: tsN(env.GetCollectedAt()), Target: env.GetTargetNodeId(),
		Scope: env.GetScopeMasterRef(), License: env.GetCollectorLicense(),
		RawFormat: r.GetRawFormat(), Spec: r.GetCyclonedxSpecVersion(),
		CBOM: string(r.GetCbomCyclonedx()), Raw: string(r.GetRawCapture()),
	}
	if m := env.GetMachine(); m != nil {
		n.MachinePresent = true
		n.MachineID, n.HW, n.Cloud, n.FQDN = m.GetMachineId(), m.GetHardwareUuid(), m.GetCloudInstanceId(), m.GetFqdn()
		n.SelfID, n.Derived = m.GetSelfAssignedId(), m.GetDerivedFrom()
		n.IPs = append(n.IPs, m.GetIps()...)
	}
	if c := r.GetCompleteness(); c != nil {
		n.ComplPresent = true
		for _, l := range c.GetLayersCovered() {
			n.Covered = append(n.Covered, int32(l))
		}
		for _, l := range c.GetLayersMissing() {
			n.Missing = append(n.Missing, int32(l))
		}
		n.Note = c.GetNote()
	}
	for _, e := range r.GetObservedEdges() {
		n.Edges = append(n.Edges, nEdge{
			Src: e.GetSrcNodeId(), Dst: e.GetDstNodeId(), Addr: e.GetDstAddr(), Port: e.GetPort(),
			Proto: int32(e.GetProtocol()), Role: int32(e.GetRole()), Group: e.GetNegotiatedGroup(), Cipher: e.GetCipher(),
			Det: int32(e.GetDetectionMethod()), Count: e.GetObservedCount(), First: tsN(e.GetFirstSeen()),
			Last: tsN(e.GetLastSeen()), App: e.GetAppKey(), Kind: e.GetAppKeyKind(),
		})
	}
	return canon(n)
}

// canon — 「같다」의 범위대로 순서를 지운다.
func canon(n nRes) nRes {
	n.IPs = sortedStrings(n.IPs)
	n.Covered, n.Missing = sortedInts(n.Covered), sortedInts(n.Missing)
	es := append([]nEdge{}, n.Edges...)
	sort.Slice(es, func(i, j int) bool { return fmt.Sprintf("%#v", es[i]) < fmt.Sprintf("%#v", es[j]) })
	n.Edges = es
	return n
}

func sortedStrings(s []string) []string {
	out := append([]string{}, s...)
	sort.Strings(out)
	return out
}

func sortedInts(s []int32) []int32 {
	out := append([]int32{}, s...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// ── v1 되읽기 ─────────────────────────────────────────────────────────────

const epochText = "1970-01-01T00:00:00Z"

var errNotEnum = errors.New("not an enum value")

func enumNum(s string, names map[string]int32) (int32, error) {
	if v, ok := names[s]; ok {
		return v, nil
	}
	v, err := strconv.ParseInt(s, 10, 32)
	if err != nil {
		return 0, errNotEnum
	}
	return int32(v), nil
}

func tsFromV1(s string) (nTS, error) {
	if s == epochText {
		return nTS{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return nTS{}, err
	}
	return nTS{true, t.Unix(), int32(t.Nanosecond())}, nil
}

// decodeV1 — 허용 조건을 지키는 결과의 v1 바이트를 필드로 되읽는다. 조건 밖의 입력에서는 틀릴 수 있다(그래서 조건이다).
func decodeV1(b []byte) (nRes, error) {
	n := nRes{EnvPresent: true}
	var tok []string
	rest := b
	for i := 0; i < 11; i++ { // 봉투 7, 머신, 형식, 판, CBOM — 모두 NUL이 없다
		j := bytes.IndexByte(rest, 0)
		if j < 0 {
			return n, errors.New("short")
		}
		tok = append(tok, string(rest[:j]))
		rest = rest[j+1:]
	}
	last := bytes.LastIndexByte(rest, 0) // 완전성 끝. 기록 영역에는 NUL이 없다
	if last < 0 {
		return n, errors.New("no completeness")
	}
	prev := bytes.LastIndexByte(rest[:last], 0) // 원시 캡처 끝. 완전성에는 NUL이 없다
	if prev < 0 {
		return n, errors.New("no raw capture")
	}
	raw, compl, edges := rest[:prev], string(rest[prev+1:last]), string(rest[last+1:])
	var err error
	n.CollectorID, n.Version = tok[0], tok[1]
	if n.Det, err = enumNum(tok[2], commonv1.DetectionMethod_value); err != nil {
		return n, err
	}
	if n.Collected, err = tsFromV1(tok[3]); err != nil {
		return n, err
	}
	n.Target, n.Scope, n.License = tok[4], tok[5], tok[6]
	if tok[7] != "" {
		p := strings.Split(tok[7], "|")
		if len(p) != 7 {
			return n, errors.New("machine fields")
		}
		n.MachinePresent = true
		n.MachineID, n.HW, n.Cloud, n.FQDN, n.SelfID, n.Derived = p[0], p[1], p[2], p[3], p[5], p[6]
		if p[4] != "" {
			n.IPs = strings.Split(p[4], ",")
		}
	}
	n.RawFormat, n.Spec, n.CBOM, n.Raw = tok[8], tok[9], tok[10], string(raw)
	if compl != "" {
		p := strings.SplitN(compl, "|", 3)
		if len(p) != 3 {
			return n, errors.New("completeness fields")
		}
		n.ComplPresent = true
		for i, part := range p[:2] {
			if part == "" {
				continue
			}
			for _, name := range strings.Split(part, ",") {
				v, err := enumNum(name, commonv1.CollectionLayer_value)
				if err != nil {
					return n, err
				}
				if i == 0 {
					n.Covered = append(n.Covered, v)
				} else {
					n.Missing = append(n.Missing, v)
				}
			}
		}
		n.Note = p[2]
	}
	if edges != "" {
		for _, line := range strings.Split(edges, "\n") {
			e, err := decodeV1Edge(line)
			if err != nil {
				return n, err
			}
			n.Edges = append(n.Edges, e)
		}
	}
	return canon(n), nil
}

func decodeV1Edge(line string) (nEdge, error) {
	var e nEdge
	// 출발 노드에는 `>`가, 상대 노드에는 `@`가 없다. 머리의 끝은 `@` 뒤의 첫 `/`다(주소·포트에 `/`가 없다).
	j := strings.IndexByte(line, '>')
	if j < 0 {
		return e, errors.New("edge >")
	}
	e.Src = line[:j]
	k := strings.IndexByte(line[j+1:], '@')
	if k < 0 {
		return e, errors.New("edge @")
	}
	k += j + 1
	e.Dst = line[j+1 : k]
	i := strings.IndexByte(line[k+1:], '/')
	if i < 0 {
		return e, errors.New("edge head")
	}
	i += k + 1
	head, rest := line[k+1:i], line[i+1:]
	l := strings.LastIndexByte(head, ':')
	if l < 0 {
		return e, errors.New("edge :")
	}
	e.Addr = head[:l]
	port, err := strconv.ParseUint(head[l+1:], 10, 32)
	if err != nil {
		return e, err
	}
	e.Port = uint32(port)
	p := strings.Split(rest, "/")
	if len(p) < 10 {
		return e, errors.New("edge fields")
	}
	if e.Proto, err = enumNum(p[0], discoveryv1.NetworkProtocol_value); err != nil {
		return e, err
	}
	if e.Role, err = enumNum(p[1], discoveryv1.EdgeRole_value); err != nil {
		return e, err
	}
	e.Group, e.Cipher = p[2], p[3]
	if e.Det, err = enumNum(p[4], commonv1.DetectionMethod_value); err != nil {
		return e, err
	}
	if e.Count, err = strconv.ParseUint(p[5], 10, 64); err != nil {
		return e, err
	}
	if e.First, err = tsFromV1(p[6]); err != nil {
		return e, err
	}
	if e.Last, err = tsFromV1(p[7]); err != nil {
		return e, err
	}
	e.Kind = p[len(p)-1]
	e.App = strings.Join(p[8:len(p)-1], "/")
	return e, nil
}

// ── v2 되읽기 ─────────────────────────────────────────────────────────────

type dec struct {
	b   []byte
	err error
}

func (d *dec) bytes() []byte {
	if d.err != nil {
		return nil
	}
	i := bytes.IndexByte(d.b, ':')
	if i <= 0 {
		d.err = errors.New("no length")
		return nil
	}
	n, err := strconv.Atoi(string(d.b[:i]))
	if err != nil || n < 0 || i+1+n > len(d.b) {
		d.err = errors.New("bad length")
		return nil
	}
	v := d.b[i+1 : i+1+n]
	d.b = d.b[i+1+n:]
	return v
}
func (d *dec) str() string { return string(d.bytes()) }
func (d *dec) num() int64 {
	v, err := strconv.ParseInt(d.str(), 10, 64)
	if err != nil && d.err == nil {
		d.err = err
	}
	return v
}
func (d *dec) unum() uint64 {
	v, err := strconv.ParseUint(d.str(), 10, 64)
	if err != nil && d.err == nil {
		d.err = err
	}
	return v
}
func (d *dec) flag() bool {
	switch d.str() {
	case "1":
		return true
	case "0":
		return false
	}
	if d.err == nil {
		d.err = errors.New("bad flag")
	}
	return false
}
func (d *dec) ts() nTS {
	if !d.flag() {
		return nTS{}
	}
	return nTS{true, d.num(), int32(d.num())}
}

func decodeV2(b []byte) (nRes, error) {
	d := &dec{b: b}
	var n nRes
	if d.str() != CanonicalV2Format {
		return n, errors.New("format tag")
	}
	n.EnvPresent = d.flag()
	n.CollectorID, n.Version = d.str(), d.str()
	n.Det = int32(d.num())
	n.Collected = d.ts()
	n.Target, n.Scope, n.License = d.str(), d.str(), d.str()
	if n.MachinePresent = d.flag(); n.MachinePresent {
		n.MachineID, n.HW, n.Cloud, n.FQDN = d.str(), d.str(), d.str(), d.str()
		for k := d.num(); k > 0 && d.err == nil; k-- {
			n.IPs = append(n.IPs, d.str())
		}
		n.SelfID, n.Derived = d.str(), d.str()
	}
	n.RawFormat, n.Spec, n.CBOM, n.Raw = d.str(), d.str(), d.str(), d.str()
	if n.ComplPresent = d.flag(); n.ComplPresent {
		for k := d.num(); k > 0 && d.err == nil; k-- {
			n.Covered = append(n.Covered, int32(d.num()))
		}
		for k := d.num(); k > 0 && d.err == nil; k-- {
			n.Missing = append(n.Missing, int32(d.num()))
		}
		n.Note = d.str()
	}
	for k := d.num(); k > 0 && d.err == nil; k-- {
		ed := &dec{b: d.bytes()}
		e := nEdge{Src: ed.str(), Dst: ed.str(), Addr: ed.str(), Port: uint32(ed.unum()), Proto: int32(ed.num()),
			Role: int32(ed.num()), Group: ed.str(), Cipher: ed.str(), Det: int32(ed.num()), Count: ed.unum()}
		e.First, e.Last = ed.ts(), ed.ts()
		e.App, e.Kind = ed.str(), ed.str()
		if ed.err != nil || len(ed.b) != 0 {
			return n, errors.New("edge bytes")
		}
		n.Edges = append(n.Edges, e)
	}
	if d.err != nil {
		return n, d.err
	}
	if len(d.b) != 0 {
		return n, errors.New("trailing bytes")
	}
	return canon(n), nil
}

// ── 생성기 ────────────────────────────────────────────────────────────────

var (
	cleanTokens = []string{"", "a", "nginx", "node-a", "x25519", "X25519MLKEM768", "TLS_AES_128_GCM_SHA256", "0xc02b",
		"10.0.0.5", "::1", "fe80::1%eth0", "exe-path", "systemd-unit", "é", "a b", "a:b"}
	wildTokens = []string{"/", "|", ">", "@", ",", "\n", "\x00", ":", "/usr/sbin/nginx", "a|b", "x/y", "\x00\x00", "a>b", "a@b"}
	pathTokens = []string{"/usr/sbin/nginx", "/opt/app/bin/x", "/", "nginx.service", "", "/a/b"}
	nodeTokens = []string{"node-a", "host://local", "dc1/web-01", "node:3f9a1c", "", "a/b/c", "x>y", "x@y"}
	noteTokens = []string{"", "network layer not collected", "a|b", "|", "x"}
	ipTokens   = []string{"10.0.0.1", "10.0.0.2", "::1", "fe80::1"}
)

type gen struct {
	r    *rand.Rand
	wild bool // 조건을 어기는 값도 섞는다
}

func (g gen) pick(s []string) string { return s[g.r.Intn(len(s))] }

func (g gen) str() string {
	var b strings.Builder
	for k := g.r.Intn(3); k >= 0; k-- {
		if g.wild && g.r.Intn(4) == 0 {
			b.WriteString(g.pick(wildTokens))
		} else {
			b.WriteString(g.pick(cleanTokens))
		}
	}
	return b.String()
}

// node — 노드 ID. `/`가 든 정상 ID(host://local, 경로형 CMDB ID)와 `>`·`@`가 든 값을 섞는다.
func (g gen) node() string {
	s := g.pick(nodeTokens)
	if g.wild && g.r.Intn(5) == 0 {
		s += g.pick(wildTokens)
	}
	return s
}

func (g gen) app() string {
	s := g.pick(pathTokens)
	if g.wild && g.r.Intn(5) == 0 {
		s += g.pick(wildTokens)
	}
	return s
}

func (g gen) ts() *timestamppb.Timestamp {
	choices := 3
	if g.wild {
		choices = 8
	}
	switch g.r.Intn(choices) {
	case 0:
		return nil
	case 1:
		return &timestamppb.Timestamp{Seconds: 1_700_000_000 + g.r.Int63n(1_000_000), Nanos: int32(g.r.Intn(1_000_000_000))}
	case 2:
		return &timestamppb.Timestamp{Seconds: 1_700_000_000 + g.r.Int63n(1_000_000)}
	case 3:
		return &timestamppb.Timestamp{} // 1970 정각
	case 4:
		return &timestamppb.Timestamp{Seconds: 1_700_000_000, Nanos: 1_000_000_005} // 범위 밖 나노초
	case 5:
		return &timestamppb.Timestamp{Seconds: 1_700_000_000, Nanos: -1}
	case 6:
		return &timestamppb.Timestamp{Seconds: 253_402_300_800} // 10000년
	default:
		return &timestamppb.Timestamp{Seconds: -62_135_596_801} // 1년 이전
	}
}

func (g gen) raw() []byte {
	alphabet := []byte{0, 'a', '|', '/', '\n', 0}
	n := g.r.Intn(10)
	out := make([]byte, n)
	for i := range out {
		out[i] = alphabet[g.r.Intn(len(alphabet))]
	}
	return out
}

func (g gen) edge() *discoveryv1.ObservedEdge {
	ports := []uint32{0, 443, 4433, 65535, 4294967295}
	counts := []uint64{0, 1, 7, 1 << 63}
	return &discoveryv1.ObservedEdge{
		SrcNodeId: g.node(), DstNodeId: g.node(), DstAddr: g.str(), Port: ports[g.r.Intn(len(ports))],
		Protocol:        discoveryv1.NetworkProtocol([]int32{0, 1, 2, 99}[g.r.Intn(4)]),
		Role:            discoveryv1.EdgeRole([]int32{0, 1, 2, 77}[g.r.Intn(4)]),
		NegotiatedGroup: g.str(), Cipher: g.str(),
		DetectionMethod: commonv1.DetectionMethod([]int32{0, 1, 2, 3, 99}[g.r.Intn(5)]),
		ObservedCount:   counts[g.r.Intn(len(counts))], FirstSeen: g.ts(), LastSeen: g.ts(),
		AppKey: g.app(), AppKeyKind: g.str(),
	}
}

// result — 임의 결과. withEnv가 거짓이면 봉투 없음·빈 봉투도 낸다(v2에서만 쓴다).
func (g gen) result(withEnv bool) *discoveryv1.CollectionResult {
	r := &discoveryv1.CollectionResult{RawFormat: g.str(), CyclonedxSpecVersion: g.str(), RawCapture: g.raw()}
	switch g.r.Intn(3) {
	case 0:
	case 1:
		r.CbomCyclonedx = []byte(`{"bomFormat":"CycloneDX"}`)
	default:
		r.CbomCyclonedx = []byte(g.str())
	}
	env := &commonv1.Envelope{
		CollectorId: g.str(), CollectorVersion: g.str(),
		DetectionMethod: commonv1.DetectionMethod([]int32{0, 1, 2, 3, 99}[g.r.Intn(5)]),
		CollectedAt:     g.ts(), TargetNodeId: g.str(), ScopeMasterRef: g.str(), CollectorLicense: g.str(),
	}
	switch g.r.Intn(4) {
	case 0:
	case 1:
		env.Machine = &commonv1.MachineIdentity{}
	default:
		m := &commonv1.MachineIdentity{MachineId: g.str(), HardwareUuid: g.str(), CloudInstanceId: g.str(),
			Fqdn: g.str(), SelfAssignedId: g.str(), DerivedFrom: g.str()}
		for k := g.r.Intn(4); k > 0; k-- {
			ip := g.pick(ipTokens)
			if g.wild && g.r.Intn(4) == 0 {
				ip = g.pick([]string{"", ",", "a|b", "10.0.0.1,10.0.0.2"})
			}
			m.Ips = append(m.Ips, ip)
		}
		env.Machine = m
	}
	r.Envelope = env
	if !withEnv {
		switch g.r.Intn(10) {
		case 0:
			r.Envelope = nil
		case 1:
			r.Envelope = &commonv1.Envelope{}
		}
	}
	switch g.r.Intn(3) {
	case 0:
	case 1:
		r.Completeness = &commonv1.Completeness{}
	default:
		c := &commonv1.Completeness{Note: g.pick(noteTokens)}
		layers := []int32{0, 1, 2, 3, 4, 99}
		for k := g.r.Intn(3); k > 0; k-- {
			c.LayersCovered = append(c.LayersCovered, commonv1.CollectionLayer(layers[g.r.Intn(len(layers))]))
		}
		for k := g.r.Intn(3); k > 0; k-- {
			c.LayersMissing = append(c.LayersMissing, commonv1.CollectionLayer(layers[g.r.Intn(len(layers))]))
		}
		r.Completeness = c
	}
	for k := g.r.Intn(4); k > 0; k-- {
		if len(r.ObservedEdges) > 0 && g.r.Intn(5) == 0 {
			r.ObservedEdges = append(r.ObservedEdges, r.ObservedEdges[0]) // 같은 기록 둘
			continue
		}
		r.ObservedEdges = append(r.ObservedEdges, g.edge())
	}
	return r
}

// ── S1 ────────────────────────────────────────────────────────────────────

// S1: 허용 조건을 지키는 결과는 v1 바이트에서 원래 값으로 되읽힌다.
func TestV1AcceptedDecodesBack(t *testing.T) {
	r := rand.New(rand.NewSource(26_1))
	seen := map[string]int{}
	accepted := 0
	for i := 0; i < 40_000; i++ {
		g := gen{r: r, wild: i%3 == 0}
		res := g.result(true)
		if CheckV1(res) != nil {
			continue
		}
		accepted++
		got, err := decodeV1(Canonical(res))
		if err != nil {
			t.Fatalf("sample %d: decode failed: %v\n%#v", i, err, norm(res))
		}
		if want := norm(res); !reflect.DeepEqual(got, want) {
			t.Fatalf("sample %d: decoded value differs\n got  %#v\n want %#v", i, got, want)
		}
		// 덮은 경우를 센다 — 시험이 빈 껍데기가 되지 않게
		if bytes.IndexByte(res.GetRawCapture(), 0) >= 0 {
			seen["raw capture with NUL"]++
		}
		if len(res.GetObservedEdges()) >= 2 {
			seen["two or more edges"]++
		}
		for _, e := range res.GetObservedEdges() {
			if strings.Count(e.GetAppKey(), "/") >= 2 {
				seen["app key with several /"]++
			}
			if strings.Contains(e.GetSrcNodeId(), "/") && strings.Contains(e.GetDstNodeId(), "/") {
				seen["node IDs with /"]++
			}
			if strings.Contains(e.GetDstAddr(), ":") {
				seen["address with :"]++
			}
		}
		if m := res.GetEnvelope().GetMachine(); m != nil && m.GetMachineId() == "" && len(m.GetIps()) == 0 {
			seen["empty machine"]++
		}
		if res.GetEnvelope().GetMachine() == nil {
			seen["no machine"]++
		}
		if c := res.GetCompleteness(); c != nil && strings.Contains(c.GetNote(), "|") {
			seen["note with |"]++
		}
		if res.GetCompleteness() == nil {
			seen["no completeness"]++
		}
		if len(res.GetCbomCyclonedx()) == 0 {
			seen["empty CBOM"]++
		}
		if res.GetEnvelope().GetCollectedAt() == nil {
			seen["no time"]++
		}
		if res.GetEnvelope().GetCollectorId() == "" {
			seen["empty string"]++
		}
	}
	if accepted < 5_000 {
		t.Fatalf("only %d samples met the v1 conditions — the generator does not cover enough", accepted)
	}
	for _, k := range []string{"raw capture with NUL", "two or more edges", "app key with several /", "node IDs with /", "address with :",
		"empty machine", "no machine", "note with |", "no completeness", "empty CBOM", "no time", "empty string"} {
		if seen[k] == 0 {
			t.Errorf("no accepted sample had %s", k)
		}
	}
	t.Logf("accepted %d of 40000; %v", accepted, seen)
}

// S1: v1에서 구분할 수 없는 입력 쌍은 적어도 한쪽이 조건에서 거부된다.
func TestV1IndistinguishablePairsAreRefused(t *testing.T) {
	base := func() *discoveryv1.CollectionResult {
		return &discoveryv1.CollectionResult{
			Envelope: &commonv1.Envelope{CollectorId: "netcap-a", CollectedAt: &timestamppb.Timestamp{Seconds: 1_700_000_000},
				Machine: &commonv1.MachineIdentity{MachineId: "m"}},
			ObservedEdges: []*discoveryv1.ObservedEdge{{SrcNodeId: "n1", DstAddr: "10.0.0.5", Port: 443,
				FirstSeen: &timestamppb.Timestamp{Seconds: 1_700_000_000}, AppKey: "/usr/sbin/nginx", AppKeyKind: "exe-path"}},
		}
	}
	pairs := map[string]func(a, b *discoveryv1.CollectionResult){
		"ips [] and [\"\"]": func(a, b *discoveryv1.CollectionResult) { b.Envelope.Machine.Ips = []string{""} },
		"no time and 1970": func(a, b *discoveryv1.CollectionResult) {
			a.Envelope.CollectedAt = nil
			b.Envelope.CollectedAt = &timestamppb.Timestamp{}
		},
		"nanos out of range": func(a, b *discoveryv1.CollectionResult) {
			a.Envelope.CollectedAt = &timestamppb.Timestamp{Seconds: 1_700_000_001}
			b.Envelope.CollectedAt = &timestamppb.Timestamp{Seconds: 1_700_000_000, Nanos: 1_000_000_000}
		},
		"edge time none and 1970": func(a, b *discoveryv1.CollectionResult) {
			a.ObservedEdges[0].FirstSeen = nil
			b.ObservedEdges[0].FirstSeen = &timestamppb.Timestamp{}
		},
		"nil edge and empty edge": func(a, b *discoveryv1.CollectionResult) {
			a.ObservedEdges = append(a.ObservedEdges, &discoveryv1.ObservedEdge{})
			b.ObservedEdges = append(b.ObservedEdges, nil)
		},
		"app key and kind boundary": func(a, b *discoveryv1.CollectionResult) {
			b.ObservedEdges[0].AppKey, b.ObservedEdges[0].AppKeyKind = "/usr/sbin", "nginx/exe-path"
		},
		"machine field boundary": func(a, b *discoveryv1.CollectionResult) {
			a.Envelope.Machine.MachineId, a.Envelope.Machine.HardwareUuid = "m|x", "h"
			b.Envelope.Machine.MachineId, b.Envelope.Machine.HardwareUuid = "m", "x|h"
		},
		"envelope NUL boundary": func(a, b *discoveryv1.CollectionResult) {
			a.Envelope.CollectorId, a.Envelope.CollectorVersion = "netcap-a\x00v", "1"
			b.Envelope.CollectorId, b.Envelope.CollectorVersion = "netcap-a", "v\x001"
		},
	}
	for name, mk := range pairs {
		a, b := base(), base()
		mk(a, b)
		if !bytes.Equal(Canonical(a), Canonical(b)) {
			t.Errorf("%s: the pair is not indistinguishable in v1 — fix the test", name)
			continue
		}
		if CheckV1(a) == nil && CheckV1(b) == nil {
			t.Errorf("%s: both sides pass the v1 conditions", name)
		}
		if name == "nil edge and empty edge" {
			// v2도 nil 자리를 빈 기록으로 적는다. 대신 서명과 검증이 둘 다 거부한다.
			if err := CheckFormat(withSig(b, PrefixV2)); !errors.Is(err, ErrNilEdge) {
				t.Errorf("%s: a v2 signature over a nil edge must be refused, got %v", name, err)
			}
			continue
		}
		if bytes.Equal(CanonicalV2(a), CanonicalV2(b)) {
			t.Errorf("%s: v2 does not tell the pair apart", name)
		}
	}
}

func withSig(r *discoveryv1.CollectionResult, prefix string) *discoveryv1.CollectionResult {
	r.Envelope.Signature = prefix + "AAAA"
	return r
}

// ── S2 ────────────────────────────────────────────────────────────────────

// shifts — v1 바이트 b를 문법이 허락하는 모든 방법으로 다시 읽은 결과를 구성 요소별로 모은다(경계를 옮긴 결과).
//
// v1 바이트는 구성 요소의 조각을 잇는다: 봉투·형식 문자열과 CBOM·원시 캡처(NUL로 끝난다), 수집 시각, 탐지 방법,
// 머신(`|`), 완전성(`|`), 기록 영역(줄바꿈). NUL 자리를 고르면 조각이 정해지고, 조각마다 같은 바이트를 내는
// 요소를 따로 구한다. 다른 결과는 요소 가운데 적어도 하나가 다르다.
//
// [CheckV1]은 필드마다 따로 보는 조건의 논리곱이다. 그래서 「같은 바이트를 내면서 조건을 지나는 다른 결과」가 있으면,
// 그 결과의 요소는 각각 조건을 지나고 그 가운데 하나는 원래와 다르다. 요소마다 조건을 지나는 대안을 따로 보면
// 모든 조합을 만들지 않고도 빠짐없이 확인된다.
type shiftSet struct {
	strs     [11]string // 봉투 문자열 7(탐지·시각 자리는 비움), 형식, 판, CBOM, 원시 캡처
	dets     []int32
	times    []*timestamppb.Timestamp
	machines []*commonv1.MachineIdentity
	compls   []*commonv1.Completeness
	edges    [][]*discoveryv1.ObservedEdge
}

func shifts(b []byte, limit int) []shiftSet {
	var nuls []int
	for i, c := range b {
		if c == 0 {
			nuls = append(nuls, i)
		}
	}
	machMemo := map[string][]*commonv1.MachineIdentity{}
	complMemo := map[string][]*commonv1.Completeness{}
	edgeMemo := map[string][][]*discoveryv1.ObservedEdge{}
	var out []shiftSet
	combos(len(nuls), 13, func(idx []int) bool {
		var seg [13]string
		start := 0
		for i, k := range idx {
			seg[i] = string(b[start:nuls[k]])
			start = nuls[k] + 1
		}
		tail := string(b[start:])
		s := shiftSet{}
		s.dets = enumAlts(seg[2], commonv1.DetectionMethod_value, func(v int32) string { return commonv1.DetectionMethod(v).String() })
		s.times = tsAlts(seg[3])
		if len(s.dets) == 0 || len(s.times) == 0 {
			return true
		}
		var ok bool
		if s.machines, ok = machMemo[seg[7]]; !ok {
			for _, m := range machineAlts(seg[7]) {
				if machineCanon(m) == seg[7] {
					s.machines = append(s.machines, m)
				}
			}
			machMemo[seg[7]] = s.machines
		}
		if s.compls, ok = complMemo[seg[12]]; !ok {
			for _, c := range complAlts(seg[12]) {
				if completenessCanon(c) == seg[12] {
					s.compls = append(s.compls, c)
				}
			}
			complMemo[seg[12]] = s.compls
		}
		if s.edges, ok = edgeMemo[tail]; !ok {
			for _, es := range edgeSetAlts(tail, limit) {
				lines := make([]string, 0, len(es))
				for _, e := range es {
					lines = append(lines, edgeCanon(e))
				}
				sort.Strings(lines)
				if strings.Join(lines, "\n") == tail {
					s.edges = append(s.edges, es)
				}
			}
			edgeMemo[tail] = s.edges
		}
		if len(s.machines) == 0 || len(s.compls) == 0 || len(s.edges) == 0 {
			return true
		}
		copy(s.strs[:2], seg[:2])
		copy(s.strs[4:], seg[4:7])
		s.strs[7], s.strs[8], s.strs[9], s.strs[10] = seg[8], seg[9], seg[10], seg[11]
		out = append(out, s)
		return true
	})
	return out
}

// build — 요소를 골라 결과를 짠다.
func (s shiftSet) build(det int32, t *timestamppb.Timestamp, m *commonv1.MachineIdentity, c *commonv1.Completeness,
	es []*discoveryv1.ObservedEdge) *discoveryv1.CollectionResult {
	return &discoveryv1.CollectionResult{
		Envelope: &commonv1.Envelope{CollectorId: s.strs[0], CollectorVersion: s.strs[1],
			DetectionMethod: commonv1.DetectionMethod(det), CollectedAt: t, TargetNodeId: s.strs[4],
			ScopeMasterRef: s.strs[5], CollectorLicense: s.strs[6], Machine: m},
		RawFormat: s.strs[7], CyclonedxSpecVersion: s.strs[8],
		CbomCyclonedx: []byte(s.strs[9]), RawCapture: []byte(s.strs[10]),
		Completeness: c, ObservedEdges: es,
	}
}

// 요소 하나만 담은 결과 — 요소별 조건과 요소별 비교에 쓴다. 다른 필드는 비어 있어 조건을 늘 지난다.
func onlyStrs(s shiftSet) *discoveryv1.CollectionResult {
	r := s.build(0, nil, nil, nil, nil)
	return r
}
func onlyTime(t *timestamppb.Timestamp) *discoveryv1.CollectionResult {
	return &discoveryv1.CollectionResult{Envelope: &commonv1.Envelope{CollectedAt: t}}
}
func onlyMachine(m *commonv1.MachineIdentity) *discoveryv1.CollectionResult {
	return &discoveryv1.CollectionResult{Envelope: &commonv1.Envelope{Machine: m}}
}
func onlyCompl(c *commonv1.Completeness) *discoveryv1.CollectionResult {
	return &discoveryv1.CollectionResult{Envelope: &commonv1.Envelope{}, Completeness: c}
}
func onlyEdges(es []*discoveryv1.ObservedEdge) *discoveryv1.CollectionResult {
	return &discoveryv1.CollectionResult{Envelope: &commonv1.Envelope{}, ObservedEdges: es}
}

// combos — 0..n-1에서 k개를 오름차순으로 고르는 모든 경우. f가 false면 멈춘다.
func combos(n, k int, f func([]int) bool) {
	if k > n {
		return
	}
	idx := make([]int, k)
	for i := range idx {
		idx[i] = i
	}
	for {
		if !f(idx) {
			return
		}
		i := k - 1
		for i >= 0 && idx[i] == n-k+i {
			i--
		}
		if i < 0 {
			return
		}
		idx[i]++
		for j := i + 1; j < k; j++ {
			idx[j] = idx[j-1] + 1
		}
	}
}

func positions(s string, ch byte) []int {
	var out []int
	for i := 0; i < len(s); i++ {
		if s[i] == ch {
			out = append(out, i)
		}
	}
	return out
}

// splitAt — s를 고른 구분자 자리에서 자른다.
func splitAt(s string, pos []int) []string {
	var out []string
	start := 0
	for _, p := range pos {
		out = append(out, s[start:p])
		start = p + 1
	}
	return append(out, s[start:])
}

func enumAlts(s string, names map[string]int32, str func(int32) string) []int32 {
	v, err := enumNum(s, names)
	if err != nil || str(v) != s {
		return nil
	}
	return []int32{v}
}

// tsAlts — v1 표기가 s인 시각들. 1970 정각 표기는 「없음」과 0초, 그 밖의 표기는 올바른 값과 범위 밖 나노초 꼴.
func tsAlts(s string) []*timestamppb.Timestamp {
	if s == epochText {
		return []*timestamppb.Timestamp{nil, {}, {Seconds: -1, Nanos: 1_000_000_000}}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.UTC().Format(time.RFC3339Nano) != s {
		return nil
	}
	sec, ns := t.Unix(), int32(t.Nanosecond())
	return []*timestamppb.Timestamp{{Seconds: sec, Nanos: ns}, {Seconds: sec - 1, Nanos: ns + 1_000_000_000}}
}

func subsets(pos []int, f func([]int)) {
	if len(pos) > 8 {
		pos = pos[:8] // 경우의 수 상한
	}
	for mask := 0; mask < 1<<len(pos); mask++ {
		var pick []int
		for i, p := range pos {
			if mask&(1<<i) != 0 {
				pick = append(pick, p)
			}
		}
		f(pick)
	}
}

func machineAlts(s string) []*commonv1.MachineIdentity {
	if s == "" {
		return []*commonv1.MachineIdentity{nil}
	}
	var out []*commonv1.MachineIdentity
	bars := positions(s, '|')
	combos(len(bars), 6, func(idx []int) bool {
		var pick []int
		for _, k := range idx {
			pick = append(pick, bars[k])
		}
		p := splitAt(s, pick)
		var ipLists [][]string
		if p[4] == "" {
			ipLists = [][]string{nil, {""}}
		} else {
			subsets(positions(p[4], ','), func(cut []int) { ipLists = append(ipLists, splitAt(p[4], cut)) })
		}
		for _, ips := range ipLists {
			out = append(out, &commonv1.MachineIdentity{MachineId: p[0], HardwareUuid: p[1], CloudInstanceId: p[2],
				Fqdn: p[3], Ips: ips, SelfAssignedId: p[5], DerivedFrom: p[6]})
		}
		return true
	})
	return out
}

func complAlts(s string) []*commonv1.Completeness {
	if s == "" {
		return []*commonv1.Completeness{nil}
	}
	var out []*commonv1.Completeness
	bars := positions(s, '|')
	combos(len(bars), 2, func(idx []int) bool {
		p := splitAt(s, []int{bars[idx[0]], bars[idx[1]]})
		c := &commonv1.Completeness{Note: p[2]}
		for i, part := range p[:2] {
			if part == "" {
				continue
			}
			for _, name := range strings.Split(part, ",") {
				v := enumAlts(name, commonv1.CollectionLayer_value, func(v int32) string { return commonv1.CollectionLayer(v).String() })
				if v == nil {
					return true
				}
				if i == 0 {
					c.LayersCovered = append(c.LayersCovered, commonv1.CollectionLayer(v[0]))
				} else {
					c.LayersMissing = append(c.LayersMissing, commonv1.CollectionLayer(v[0]))
				}
			}
		}
		out = append(out, c)
		return true
	})
	return out
}

func edgeSetAlts(tail string, limit int) [][]*discoveryv1.ObservedEdge {
	if tail == "" {
		return [][]*discoveryv1.ObservedEdge{nil}
	}
	var out [][]*discoveryv1.ObservedEdge
	emptyLine := edgeCanon(&discoveryv1.ObservedEdge{})
	lineMemo := map[string][]*discoveryv1.ObservedEdge{}
	subsets(positions(tail, '\n'), func(cut []int) {
		lines := splitAt(tail, cut)
		sets := [][]*discoveryv1.ObservedEdge{nil}
		for _, line := range lines {
			alts, ok := lineMemo[line]
			if !ok {
				alts = edgeAlts(line)
				lineMemo[line] = alts
			}
			if line == emptyLine {
				alts = append(append([]*discoveryv1.ObservedEdge(nil), alts...), nil) // 목록의 nil 요소
			}
			var next [][]*discoveryv1.ObservedEdge
			for _, s := range sets {
				for _, e := range alts {
					next = append(next, append(append([]*discoveryv1.ObservedEdge(nil), s...), e))
					if len(next) >= limit {
						break
					}
				}
			}
			sets = next
		}
		out = append(out, sets...)
	})
	return out
}

// edgeAlts — 기록 한 줄을 다시 읽는 모든 방법. 열거형·개수·시각에는 `/`가 없으므로, 머리 끝·그룹 끝·cipher 끝·앱 키
// 끝 네 자리만 고르면 나머지 경계가 정해진다.
func edgeAlts(line string) []*discoveryv1.ObservedEdge {
	var out []*discoveryv1.ObservedEdge
	slashes := positions(line, '/')
	next := func(p int) int { // p 뒤의 첫 `/`, 없으면 -1
		j := strings.IndexByte(line[p+1:], '/')
		if j < 0 {
			return -1
		}
		return p + 1 + j
	}
	after := func(p int) []int {
		k := sort.SearchInts(slashes, p+1)
		return slashes[k:]
	}
	for _, h := range slashes { // 머리 끝
		r1 := next(h)
		if r1 < 0 {
			break
		}
		r2 := next(r1)
		if r2 < 0 {
			break
		}
		protos := enumAlts(line[h+1:r1], discoveryv1.NetworkProtocol_value, func(v int32) string { return discoveryv1.NetworkProtocol(v).String() })
		roles := enumAlts(line[r1+1:r2], discoveryv1.EdgeRole_value, func(v int32) string { return discoveryv1.EdgeRole(v).String() })
		if protos == nil || roles == nil {
			continue
		}
		heads := headAlts(line[:h])
		if len(heads) == 0 {
			continue
		}
		for _, g := range after(r2) { // 그룹 끝
			for _, c := range after(g) { // cipher 끝
				d := next(c)
				if d < 0 {
					continue
				}
				e := next(d)
				if e < 0 {
					continue
				}
				f := next(e)
				if f < 0 {
					continue
				}
				l := next(f)
				if l < 0 {
					continue
				}
				dets := enumAlts(line[c+1:d], commonv1.DetectionMethod_value, func(v int32) string { return commonv1.DetectionMethod(v).String() })
				count, err := strconv.ParseUint(line[d+1:e], 10, 64)
				if dets == nil || err != nil || strconv.FormatUint(count, 10) != line[d+1:e] {
					continue
				}
				firsts, lasts := tsAlts(line[e+1:f]), tsAlts(line[f+1:l])
				for _, k := range after(l) { // 앱 키 끝
					for _, hd := range heads {
						for _, fs := range firsts {
							for _, ls := range lasts {
								out = append(out, &discoveryv1.ObservedEdge{
									SrcNodeId: hd.src, DstNodeId: hd.dst, DstAddr: hd.addr, Port: hd.port,
									Protocol: discoveryv1.NetworkProtocol(protos[0]), Role: discoveryv1.EdgeRole(roles[0]),
									NegotiatedGroup: line[r2+1 : g], Cipher: line[g+1 : c], DetectionMethod: commonv1.DetectionMethod(dets[0]),
									ObservedCount: count, FirstSeen: fs, LastSeen: ls, AppKey: line[l+1 : k], AppKeyKind: line[k+1:],
								})
							}
						}
					}
				}
			}
		}
	}
	return out
}

type head struct {
	src, dst, addr string
	port           uint32
}

// headAlts — `src>dst@addr:port`를 다시 읽는 모든 방법.
func headAlts(h string) []head {
	var out []head
	for _, gt := range positions(h, '>') {
		for _, at := range positions(h, '@') {
			if at < gt {
				continue
			}
			for _, colon := range positions(h, ':') {
				if colon < at {
					continue
				}
				port, err := strconv.ParseUint(h[colon+1:], 10, 32)
				if err != nil || strconv.FormatUint(port, 10) != h[colon+1:] {
					continue
				}
				out = append(out, head{h[:gt], h[gt+1 : at], h[at+1 : colon], uint32(port)})
			}
		}
	}
	return out
}

// classOf — 다른 결과가 원래와 어디서 갈렸나.
func classOf(a, b nRes) string {
	switch {
	case a.CollectorID != b.CollectorID || a.Version != b.Version || a.Target != b.Target || a.Scope != b.Scope ||
		a.License != b.License || a.RawFormat != b.RawFormat || a.Spec != b.Spec || a.CBOM != b.CBOM || a.Raw != b.Raw:
		return "envelope, format, CBOM and raw capture (NUL)"
	case a.Collected != b.Collected:
		return "envelope time"
	case !reflect.DeepEqual([]any{a.MachinePresent, a.MachineID, a.HW, a.Cloud, a.FQDN, a.IPs, a.SelfID, a.Derived},
		[]any{b.MachinePresent, b.MachineID, b.HW, b.Cloud, b.FQDN, b.IPs, b.SelfID, b.Derived}):
		return "machine (|, ,)"
	case !reflect.DeepEqual([]any{a.ComplPresent, a.Covered, a.Missing, a.Note}, []any{b.ComplPresent, b.Covered, b.Missing, b.Note}):
		return "completeness (|)"
	case len(a.Edges) != len(b.Edges):
		return "edge lines (newline)"
	}
	for i := range a.Edges {
		x, y := a.Edges[i], b.Edges[i]
		switch {
		case x.App != y.App || x.Kind != y.Kind:
			return "app key and kind (/)"
		case x.Src != y.Src || x.Dst != y.Dst || x.Addr != y.Addr || x.Port != y.Port:
			return "edge head (>, @, :)"
		case x.First != y.First || x.Last != y.Last:
			return "edge times"
		}
	}
	return "edge fields (/)"
}

// S2(+S3 뒷부분): 같은 v1 바이트를 내는 다른 결과는 모두 v1 조건에서 거부되고, v2 바이트는 다르다.
func TestV1BoundaryShiftsAreRefused(t *testing.T) {
	r := rand.New(rand.NewSource(26_2))
	classes := map[string]int{}
	samples, alts := 0, 0
	for i := 0; samples < 600 && i < 200_000; i++ {
		g := gen{r: r, wild: i%3 == 0} // 조건을 어기는 값도 섞는다 — 조건이 느슨해지면 그런 원래 결과가 통과해 대안이 생긴다
		res := g.result(true)
		if i%2 == 0 { // 경계를 옮길 여지를 일부러 만든다: 원시 캡처의 NUL
			res.RawCapture = append(res.RawCapture, 0, 'x', 0)
		}
		if CheckV1(res) != nil || len(res.GetObservedEdges()) > 3 {
			continue
		}
		samples++
		b := Canonical(res)
		want := norm(res)
		v2 := CanonicalV2(res)
		env := res.GetEnvelope()
		baseChecks := 0
		same := func(x, y *discoveryv1.CollectionResult) bool { return reflect.DeepEqual(norm(x), norm(y)) }
		for _, s := range shifts(b, 5_000) {
			// 요소마다: 같은 조각을 내는 대안 가운데 조건을 지나는 것, 그리고 그 가운데 원래와 다른 것
			strsDiffer := !same(onlyStrs(s), (shiftSet{strs: [11]string{env.GetCollectorId(), env.GetCollectorVersion(), "", "",
				env.GetTargetNodeId(), env.GetScopeMasterRef(), env.GetCollectorLicense(), res.GetRawFormat(),
				res.GetCyclonedxSpecVersion(), string(res.GetCbomCyclonedx()), string(res.GetRawCapture())}}).build(0, nil, nil, nil, nil))
			strsPass := CheckV1(onlyStrs(s)) == nil
			var tp, tdiff, mp, mdiff, cp, cdiff, ep, ediff int
			for _, x := range s.times {
				if CheckV1(onlyTime(x)) == nil {
					tp++
					if !same(onlyTime(x), onlyTime(env.GetCollectedAt())) {
						tdiff++
					}
				}
			}
			for _, x := range s.machines {
				if CheckV1(onlyMachine(x)) == nil {
					mp++
					if !same(onlyMachine(x), onlyMachine(env.GetMachine())) {
						mdiff++
					}
				}
			}
			for _, x := range s.compls {
				if CheckV1(onlyCompl(x)) == nil {
					cp++
					if !same(onlyCompl(x), onlyCompl(res.GetCompleteness())) {
						cdiff++
					}
				}
			}
			for _, x := range s.edges {
				if CheckV1(onlyEdges(x)) == nil {
					ep++
					if !same(onlyEdges(x), onlyEdges(res.GetObservedEdges())) {
						ediff++
					}
				}
			}
			detDiff := s.dets[0] != int32(env.GetDetectionMethod())
			if strsPass && tp > 0 && mp > 0 && cp > 0 && ep > 0 && (strsDiffer || detDiff || tdiff+mdiff+cdiff+ediff > 0) {
				t.Fatalf("a different result with the same v1 bytes passes the v1 conditions: strings differ %v, "+
					"different passing times %d, machines %d, completeness %d, edge sets %d\n original %#v", strsDiff(strsDiffer), tdiff, mdiff, cdiff, ediff, want)
			}

			// 다른 결과를 실제로 짜서 확인한다: 조건에서 거부되고, v1 바이트는 같고, v2 바이트는 다르다.
			check := func(alt *discoveryv1.CollectionResult) {
				if same(alt, res) {
					return
				}
				alts++
				cls := classOf(want, norm(alt))
				classes[cls]++
				if !bytes.Equal(Canonical(alt), b) {
					t.Fatalf("test bug: the shifted result does not give the same v1 bytes (%s)", cls)
				}
				if CheckV1(alt) == nil {
					t.Fatalf("a different result with the same v1 bytes passes the v1 conditions (%s)\n original %#v\n other    %#v",
						cls, want, norm(alt))
				}
				if bytes.Equal(CanonicalV2(alt), v2) {
					t.Fatalf("a different result has the same v2 bytes (%s)", cls)
				}
			}
			bt, bm, bc, be := s.times[0], s.machines[0], s.compls[0], s.edges[0]
			// NUL 자리를 옮긴 결과는 표본 하나에 수만 개가 나온다. 조건은 위에서 요소별로 모두 봤으므로, 실제로 짜서
			// 확인하는 것은 표본마다 앞의 300개로 줄인다.
			if baseChecks++; baseChecks <= 300 {
				check(s.build(s.dets[0], bt, bm, bc, be))
			}
			for _, x := range s.times[1:] {
				check(s.build(s.dets[0], x, bm, bc, be))
			}
			for _, x := range s.machines[1:] {
				check(s.build(s.dets[0], bt, x, bc, be))
			}
			for _, x := range s.compls[1:] {
				check(s.build(s.dets[0], bt, bm, x, be))
			}
			for k, x := range s.edges[1:] {
				if k > 200 {
					break
				}
				check(s.build(s.dets[0], bt, bm, bc, x))
			}
		}
	}
	// 완전성은 옮길 경계가 없다: 계층 이름에 `|`·`,`가 없고 메모가 맨 끝이라, 메모에 `|`가 있어도 앞의 두 `|`가 정해진다.
	// 그래서 완전성 대안은 원래 것 하나뿐이고 이 목록에 넣지 않는다(S1이 `|`가 든 메모를 되읽는다).
	for _, k := range []string{"envelope, format, CBOM and raw capture (NUL)", "envelope time", "machine (|, ,)",
		"edge lines (newline)", "app key and kind (/)", "edge times"} {
		if classes[k] == 0 {
			t.Errorf("no boundary shift of class %q was found — the samples do not exercise it", k)
		}
	}
	t.Logf("%d samples, %d different results with the same v1 bytes, all refused; by class %v", samples, alts, classes)
}

func strsDiff(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// ── S3 ────────────────────────────────────────────────────────────────────

// S3: v2 바이트는 조건 없이 원래 값으로 되읽힌다(봉투 없음·빈 봉투, 잘못된 시각, 빈 IP, NUL·구분자 포함).
func TestV2DecodesBack(t *testing.T) {
	r := rand.New(rand.NewSource(26_3))
	for i := 0; i < 40_000; i++ {
		g := gen{r: r, wild: true}
		res := g.result(false)
		got, err := decodeV2(CanonicalV2(res))
		if err != nil {
			t.Fatalf("sample %d: %v", i, err)
		}
		if want := norm(res); !reflect.DeepEqual(got, want) {
			t.Fatalf("sample %d: decoded value differs\n got  %#v\n want %#v", i, got, want)
		}
	}
}

// ── S5·S6·S7·S8 ───────────────────────────────────────────────────────────

func reproResult() *discoveryv1.CollectionResult {
	return &discoveryv1.CollectionResult{
		Envelope: &commonv1.Envelope{CollectorId: "netcap-a", TargetNodeId: "n1",
			CollectedAt: &timestamppb.Timestamp{Seconds: 1_766_000_000}},
		ObservedEdges: []*discoveryv1.ObservedEdge{{SrcNodeId: "n1", DstAddr: "10.0.0.5", Port: 443,
			Protocol: discoveryv1.NetworkProtocol_NETWORK_PROTOCOL_TLS, Role: discoveryv1.EdgeRole_EDGE_ROLE_SERVER,
			NegotiatedGroup: "X25519MLKEM768", Cipher: "TLS_AES_128_GCM_SHA256", ObservedCount: 2,
			FirstSeen: &timestamppb.Timestamp{Seconds: 1_766_000_000}, LastSeen: &timestamppb.Timestamp{Seconds: 1_766_000_030},
			AppKey: "/usr/sbin/nginx", AppKeyKind: "exe-path"}},
	}
}

// S5: 앱 키와 종류의 경계를 옮긴 결과는 v1 서명이면 조건에서, v2 서명이면 서명 불일치로 거부된다.
func TestAppKeyBoundaryShiftIsRefused(t *testing.T) {
	pub, priv, _ := Generate()
	for _, alt := range [][2]string{{"", "usr/sbin/nginx/exe-path"}, {"/usr/sbin", "nginx/exe-path"}} {
		for _, form := range []string{"v1", "v2"} {
			res := reproResult()
			if form == "v1" {
				res.Envelope.Signature = SignV1ForTest(priv, res)
			} else {
				sig, err := Sign(priv, res)
				if err != nil {
					t.Fatal(err)
				}
				res.Envelope.Signature = sig
			}
			if !Verify([]string{pub}, res) {
				t.Fatalf("%s: the unchanged result must verify", form)
			}
			res.ObservedEdges[0].AppKey, res.ObservedEdges[0].AppKeyKind = alt[0], alt[1]
			if Verify([]string{pub}, res) {
				t.Errorf("%s: app key %q, kind %q still verifies", form, alt[0], alt[1])
			}
			err := CheckFormat(res)
			switch form {
			case "v1":
				if !errors.Is(err, ErrV1Ambiguous) || !strings.Contains(err.Error(), "observed_edges[0].app_key_kind") {
					t.Errorf("v1: want the condition to name app_key_kind, got %v", err)
				}
			case "v2":
				if err != nil {
					t.Errorf("v2: the format is fine, only the signature must fail; got %v", err)
				}
			}
		}
	}
}

func goldenResult() *discoveryv1.CollectionResult {
	ts := &timestamppb.Timestamp{Seconds: 1_700_000_000, Nanos: 5}
	return &discoveryv1.CollectionResult{
		Envelope: &commonv1.Envelope{
			CollectorId: "netcap-a", CollectorVersion: "v0.26.1",
			DetectionMethod: commonv1.DetectionMethod_DETECTION_METHOD_RUNTIME_INTROSPECTION,
			CollectedAt:     ts, TargetNodeId: "node-a", ScopeMasterRef: "cmdb-42", CollectorLicense: "Apache-2.0",
			Machine: &commonv1.MachineIdentity{MachineId: "m-1", HardwareUuid: "hw-1", CloudInstanceId: "i-1",
				Fqdn: "a.example", Ips: []string{"10.0.0.2", "10.0.0.1"}, SelfAssignedId: "s", DerivedFrom: "machine-id"},
		},
		RawCapture: []byte("raw\x00bytes"), RawFormat: "netcap/native-v1",
		CbomCyclonedx: []byte(`{"bomFormat":"CycloneDX"}`), CyclonedxSpecVersion: "1.6",
		Completeness: &commonv1.Completeness{
			LayersCovered: []commonv1.CollectionLayer{commonv1.CollectionLayer_COLLECTION_LAYER_NETWORK},
			LayersMissing: []commonv1.CollectionLayer{commonv1.CollectionLayer_COLLECTION_LAYER_PROCESS},
			Note:          "a|b",
		},
		ObservedEdges: []*discoveryv1.ObservedEdge{
			{SrcNodeId: "node-a", DstAddr: "10.0.0.5", Port: 443, Protocol: discoveryv1.NetworkProtocol_NETWORK_PROTOCOL_TLS,
				Role: discoveryv1.EdgeRole_EDGE_ROLE_CLIENT, NegotiatedGroup: "X25519MLKEM768", Cipher: "TLS_AES_128_GCM_SHA256",
				ObservedCount: 2, FirstSeen: ts, LastSeen: ts, AppKey: "/usr/bin/openssl", AppKeyKind: "exe-path"},
			{SrcNodeId: "node-a", DstAddr: "10.0.0.6", Port: 22, Protocol: discoveryv1.NetworkProtocol_NETWORK_PROTOCOL_SSH},
		},
	}
}

// 고정값. 바뀌면 v2로 서명한 결과와 v2 원천 결과 해시가 모두 무효가 된다 — 바꿔야 하면 v3을 만든다.
const goldenV2 = "63fcdf489e8315da8b95f14d9b7f7e49d82b78ed9066e565bb169e3110dd959f"

// v1 고정값. v0.26.0과 같은 값이어야 한다(Canonical 본문은 v0.26.1에서 바뀌지 않았다).
const goldenV1 = "29d2c19d95dfc9de3d6591386495ea30df647c72c6f26b441cb38f3aeb377cc2"

// S6·S7
func TestCanonicalGoldens(t *testing.T) {
	sum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	if got := sum(CanonicalV2(goldenResult())); got != goldenV2 {
		t.Errorf("CanonicalV2 changed: %s (want %s)", got, goldenV2)
	}
	if got := sum(Canonical(goldenResult())); got != goldenV1 {
		t.Errorf("Canonical (v1) changed: %s (want %s)", got, goldenV1)
	}
}

// S8: 접두어가 정준형을 정한다. 섞어 받지 않는다.
func TestPrefixSelectsTheForm(t *testing.T) {
	pub, priv, _ := Generate()
	res := reproResult()
	v2sig, err := Sign(priv, res)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(v2sig, PrefixV2) {
		t.Fatalf("Sign must use %s, got %q", PrefixV2, v2sig[:12])
	}
	v1sig := SignV1ForTest(priv, res)
	for name, sig := range map[string]string{
		"v2 bytes under the v1 prefix": Prefix + strings.TrimPrefix(v2sig, PrefixV2),
		"v1 bytes under the v2 prefix": PrefixV2 + strings.TrimPrefix(v1sig, Prefix),
		"no prefix":                    strings.TrimPrefix(v2sig, PrefixV2),
	} {
		res.Envelope.Signature = sig
		if Verify([]string{pub}, res) {
			t.Errorf("%s verified", name)
		}
	}
	res.Envelope.Signature = "x"
	if err := CheckFormat(res); !errors.Is(err, ErrNoSignature) {
		t.Errorf("an unknown prefix must read as no signature, got %v", err)
	}
	res.ObservedEdges = append(res.ObservedEdges, nil)
	if _, err := Sign(priv, res); !errors.Is(err, ErrNilEdge) {
		t.Errorf("Sign must refuse a nil edge, got %v", err)
	}
}
