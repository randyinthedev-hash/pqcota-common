// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"

	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
)

// SignV1ForTest — v0.26.0 이하 수집기처럼 정준형 v1([Canonical])로 서명한다. 시험에서 옛 수집기의 결과를 만들 때만
// 쓴다. 제품 코드는 v1으로 서명하지 않는다.
func SignV1ForTest(privB64 string, res *discoveryv1.CollectionResult) string {
	sk, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privB64))
	if err != nil {
		panic(err)
	}
	return Prefix + base64.StdEncoding.EncodeToString(ed25519.Sign(ed25519.PrivateKey(sk), Canonical(res)))
}
