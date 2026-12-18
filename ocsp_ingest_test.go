package gosnowflake

import (
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

func countOCSPParses(t *testing.T) (unverified, verified *atomic.Int64) {
	t.Helper()
	unverified, verified = &atomic.Int64{}, &atomic.Int64{}
	origParse, origParseForCert := ocspParseResponse, ocspParseResponseForCert
	ocspParseResponse = func(b []byte, issuer *x509.Certificate) (*ocsp.Response, error) {
		unverified.Add(1)
		return origParse(b, issuer)
	}
	ocspParseResponseForCert = func(b []byte, cert, issuer *x509.Certificate) (*ocsp.Response, error) {
		verified.Add(1)
		return origParseForCert(b, cert, issuer)
	}
	t.Cleanup(func() {
		ocspParseResponse, ocspParseResponseForCert = origParse, origParseForCert
	})
	return unverified, verified
}

func ocspGoodTemplate(serial *big.Int) ocsp.Response {
	now := time.Now()
	return ocsp.Response{
		Status:       ocsp.Good,
		SerialNumber: serial,
		ThisUpdate:   now.Add(-time.Hour),
		NextUpdate:   now.Add(time.Hour),
	}
}

func ocspCertIDKeyFor(t *testing.T, subject, issuer *x509.Certificate) *certIDKey {
	t.Helper()
	req, err := ocsp.CreateRequest(subject, issuer, &ocsp.RequestOptions{Hash: crypto.SHA1})
	assertNilF(t, err)
	key, status := extractCertIDKeyFromRequest(req)
	assertEqualF(t, status.code, ocspSuccess)
	return key
}

func buildOCSPCacheEntries(t *testing.T, caCert *x509.Certificate, caKey *rsa.PrivateKey, n int) map[string]*certCacheValue {
	t.Helper()
	entries := make(map[string]*certCacheValue, n)
	ts := float64(time.Now().UTC().Unix())
	for i := 0; i < n; i++ {
		_, leaf := createLeafCert(t, caCert, caKey, 0)
		resp, err := ocsp.CreateResponse(caCert, caCert, ocspGoodTemplate(leaf.SerialNumber), caKey)
		assertNilF(t, err)
		key := encodeCertIDKey(ocspCertIDKeyFor(t, leaf, caCert))
		assertNotEqualF(t, key, "")
		entries[key] = &certCacheValue{ts, base64.StdEncoding.EncodeToString(resp)}
	}
	return entries
}

func ocspResponseCacheLen() int {
	ocspResponseCacheLock.RLock()
	defer ocspResponseCacheLock.RUnlock()
	return len(ocspResponseCache)
}

func TestOCSPCacheIngestDoesNotReparseUnchangedEntries(t *testing.T) {
	ocspCacheServerEnabled = true
	resetOCSPCachesForTest(t)
	caKey, caCert := createCa(t, nil, nil, "Ingest Test CA", 0)
	const n = 20
	entries := buildOCSPCacheEntries(t, caCert, caKey, n)
	unverified, verified := countOCSPParses(t)

	ingestOCSPCacheEntries(entries)
	assertEqualE(t, ocspResponseCacheLen(), n)
	assertEqualE(t, unverified.Load(), int64(n), "first ingest parses every entry once")

	ingestOCSPCacheEntries(entries)
	ingestOCSPCacheEntries(entries)
	assertEqualE(t, ocspResponseCacheLen(), n)
	assertEqualE(t, unverified.Load(), int64(n), "re-ingesting unchanged entries must not re-parse them")
	assertEqualE(t, verified.Load(), int64(0), "ingest never performs verified parses")

	clearOCSPCaches()
	ingestOCSPCacheEntries(entries)
	assertEqualE(t, unverified.Load(), int64(2*n), "after clearing, entries are parsed again")
}

func TestOCSPCacheIngestMemoRechecksValidity(t *testing.T) {
	ocspCacheServerEnabled = true
	resetOCSPCachesForTest(t)
	caKey, caCert := createCa(t, nil, nil, "Validity Test CA", 0)
	_, leaf := createLeafCert(t, caCert, caKey, 0)
	tmpl := ocspGoodTemplate(leaf.SerialNumber)
	tmpl.ThisUpdate = time.Now().Add(-72 * time.Hour)
	tmpl.NextUpdate = time.Now().Add(-48 * time.Hour)
	resp, err := ocsp.CreateResponse(caCert, caCert, tmpl, caKey)
	assertNilF(t, err)
	value := &certCacheValue{float64(time.Now().UTC().Unix()), base64.StdEncoding.EncodeToString(resp)}
	key := ocspCertIDKeyFor(t, leaf, caCert)

	unverified, _ := countOCSPParses(t)
	for i := 0; i < 3; i++ {
		status := extractOCSPCacheResponseValueWithoutSubject(key, value)
		assertEqualE(t, status.code, ocspInvalidValidity)
	}
	assertEqualE(t, unverified.Load(), int64(1))
}

// Ingest accepts a forged Good it can't verify; the handshake path must still reject it.
func TestOCSPUnverifiedIngestVerdictNotUsedOnHandshakePath(t *testing.T) {
	ocspCacheServerEnabled = true
	resetOCSPCachesForTest(t)
	caKey, caCert := createCa(t, nil, nil, "Real CA", 0)
	_, leaf := createLeafCert(t, caCert, caKey, 0)
	otherKey, otherCert := createCa(t, nil, nil, "Attacker CA", 0)

	forged, err := ocsp.CreateResponse(otherCert, otherCert, ocspGoodTemplate(leaf.SerialNumber), otherKey)
	assertNilF(t, err)
	key := ocspCertIDKeyFor(t, leaf, caCert)
	entries := map[string]*certCacheValue{
		encodeCertIDKey(key): {float64(time.Now().UTC().Unix()), base64.StdEncoding.EncodeToString(forged)},
	}

	unverified, verified := countOCSPParses(t)
	ingestOCSPCacheEntries(entries)
	ingestOCSPCacheEntries(entries)
	assertEqualE(t, unverified.Load(), int64(1))
	assertEqualE(t, ocspResponseCacheLen(), 1, "ingest admits the unverified entry")

	ov := newOcspValidator(&Config{OCSPFailOpen: OCSPFailOpenTrue})
	status := ov.checkOCSPResponseCache(key, leaf, caCert)
	assertEqualE(t, status.code, ocspFailedParseResponse, "forged response must not be trusted on the handshake path")
	assertEqualE(t, verified.Load(), int64(1), "handshake path must do its own verified parse")
	assertEqualE(t, ocspResponseCacheLen(), 0, "rejected entry is evicted")

	ocspParsedRespCacheLock.Lock()
	defer ocspParsedRespCacheLock.Unlock()
	assertEqualE(t, len(ocspParsedRespCache), 0)
}
